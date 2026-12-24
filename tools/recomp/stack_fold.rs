//! Fold runs of translated stack accesses onto one host address.
//! Build with rustc --edition=2021 -O stack_fold.rs. No external crates.
//! Requires the disp_fold memory contract (no valid stacks near 0 or 4 GiB).
use std::{env, fs, io, path::Path};

#[derive(Default, Debug)]
struct Counts {
    groups: usize,
    pushes: usize,
    pops: usize,
    calls: usize,
    indexed: usize,
    extended: bool,
}

const POP: &str = "{ uint32_t v = X86_MEM32(x86_esp); x86_esp += 4; ";

enum Op<'a> {
    Push,
    Pop,
    Call(&'a str),
}

// Only accept complete SDK statements. A call terminates the group, so even
// an unknown callee, exception or callback cannot invalidate a saved address.
fn register(s: &str) -> bool {
    matches!(
        s,
        "x86_eax"
            | "x86_ebx"
            | "x86_ecx"
            | "x86_edx"
            | "x86_esi"
            | "x86_edi"
            | "x86_ebp"
            | "x86_esp"
    )
}

fn address(s: &str) -> bool {
    if let Some((reg, displacement)) = s.split_once(" + ") {
        register(reg) && immediate(displacement)
    } else {
        register(s) || immediate(s)
    }
}

fn classify(line: &str) -> Option<Op<'_>> {
    let s = line.trim();
    if let Some(after) = s.strip_prefix(POP) {
        let reg = after.strip_suffix(" = (uint32_t)(v); }")?;
        return (register(reg) && reg != "x86_esp").then_some(Op::Pop);
    }
    if let Some(expr) = s
        .strip_prefix("{ uint32_t v = (uint32_t)(")
        .and_then(|s| s.strip_suffix("); X86_PUSHL(v); }"))
    {
        return (register(expr) || immediate(expr)).then_some(Op::Push);
    }
    if let Some(rest) = s.strip_prefix("{ uint32_t ea = (uint32_t)(") {
        let (ea, load) = rest.split_once("); ")?;
        if !address(ea) {
            return None;
        }
        if load == "uint32_t v = (uint32_t)(X86_MEM32(ea)); X86_PUSHL(v); }" {
            return Some(Op::Push);
        }
        let ep = load
            .strip_prefix("uint8_t* ep = X86_EP(")?
            .strip_suffix("); uint32_t v = (uint32_t)(X86_EMEM32(ep)); X86_PUSHL(v); }")?;
        return (ep.replace(", ", " + ") == ea).then_some(Op::Push);
    }
    let call = if let Some(rest) = s.strip_prefix("{ uint32_t t = X86_EMEM32(X86_EP(") {
        let (addr, suffix) = rest.split_once(")); ")?;
        let (reg, disp) = addr.split_once(", ")?;
        if !register(reg) || !immediate(disp) {
            return None;
        }
        suffix
    } else {
        s
    };
    let (pc, body) = call.strip_prefix("X86_PUSHL(")?.split_once("); { ")?;
    (immediate(pc)
        && body.ends_with('}')
        && !body.contains("X86_PUSHL")
        && body.matches('{').count() + 1 + usize::from(s != call) == body.matches('}').count())
    .then_some(Op::Call(pc))
}

fn immediate(s: &str) -> bool {
    s.strip_prefix("0x")
        .and_then(|s| s.strip_suffix('u'))
        .and_then(|s| u32::from_str_radix(s, 16).ok())
        .is_some()
}

// An exact register move can separate two stack operations. Do not span
// control flow or let a new stack pointer invalidate the group's anchor.
fn transparent(line: &str) -> bool {
    let Some(s) = line
        .trim()
        .strip_prefix("{ ")
        .and_then(|s| s.strip_suffix("); }"))
    else {
        return false;
    };
    let Some((dest, value)) = s.split_once(" = (uint32_t)(") else {
        return false;
    };
    register(dest) && dest != "x86_esp" && (register(value) || immediate(value))
}

// Preserve the 32-bit wrap of the index multiplication and addition. Only the
// small final displacement moves into host pointer arithmetic. Capture the
// address before the instruction in case it overwrites either input.
fn indexed(line: &str) -> Option<String> {
    let (expr, body) = line
        .trim()
        .strip_prefix("{ uint32_t ea = (uint32_t)(")?
        .split_once("); ")?;
    let (sum, offset) = expr.rsplit_once(" + ")?;
    let (base_reg, index) = sum.split_once(" + ")?;
    let index_reg = match index.split_once(" * ") {
        Some((r, "2u" | "4u" | "8u")) => r,
        None => index,
        _ => return None,
    };
    if !register(base_reg) || !register(index_reg) || !immediate(offset) {
        return None;
    }
    let displacement = u32::from_str_radix(&offset[2..offset.len() - 1], 16).ok()? as i32;
    if !(-65535..=65535).contains(&displacement) || body.contains("X86_EP(") {
        return None;
    }
    let mut rewritten = body.to_owned();
    for width in ["8", "16", "32", "64", "F32", "F64"] {
        rewritten = rewritten.replace(
            &format!("X86_MEM{width}(ea)"),
            &format!("X86_EMEM{width}(indexed_ptr)"),
        );
    }
    if rewritten == body
        || rewritten
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|word| word == "ea")
        || body.contains("indexed_ptr")
    {
        return None;
    }
    Some(format!(
        "\t{{ uint8_t* indexed_ptr = X86_EP(({sum}), {offset}); {rewritten}\n"
    ))
}

fn fold(input: &str, stats: &mut Counts) -> String {
    let normalized;
    let input = if stats.extended {
        normalized = input
            .split_inclusive('\n')
            .map(|line| {
                if let Some(new) = indexed(line) {
                    stats.indexed += 1;
                    std::borrow::Cow::Owned(new)
                } else {
                    std::borrow::Cow::Borrowed(line)
                }
            })
            .collect::<String>();
        &normalized
    } else {
        input
    };
    let lines: Vec<_> = input.split_inclusive('\n').collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < lines.len() {
        let start = i;
        let mut group = Vec::new();
        // Keep displacements small. Never step over labels, instrumentation,
        // unrelated assignments, unknown operands or a write to ESP by POP.
        while i < lines.len() && group.len() < 32 {
            if lines[i].trim_start().starts_with("// ") && !lines[i].trim_end().ends_with('\\') {
                i += 1;
                continue;
            }
            if stats.extended && !group.is_empty() && transparent(lines[i]) {
                i += 1;
                continue;
            }
            let Some(op) = classify(lines[i]) else { break };
            let last = matches!(op, Op::Call(_));
            group.push((i, op));
            i += 1;
            if last {
                break;
            }
        }
        if group.len() < 2 {
            i = i.max(start + 1);
            for s in &lines[start..i] {
                out.push_str(s);
            }
            continue;
        }
        stats.groups += 1;
        out.push_str("\t{ uint8_t* const stack_origin = base + (uint32_t)x86_esp;\n");
        let mut offset = 0i32;
        let mut cursor = start;
        for (index, op) in group {
            for s in &lines[cursor..index] {
                out.push_str(s);
            }
            let line = lines[index];
            // Keep each guest ESP update and every memory operation in order.
            // PUSH ESP must read the pre-decrement value.
            match op {
                Op::Pop => {
                    stats.pops += 1;
                    out.push_str(&line.replacen(
                        "X86_MEM32(x86_esp)",
                        &format!("X86_EMEM32(stack_origin + ({offset}))"),
                        1,
                    ));
                    offset += 4;
                }
                Op::Push | Op::Call(_) => {
                    offset -= 4;
                    let (needle, value) = match op {
                        Op::Call(pc) => {
                            stats.calls += 1;
                            (format!("X86_PUSHL({pc});"), pc)
                        }
                        _ => {
                            stats.pushes += 1;
                            ("X86_PUSHL(v);".to_owned(), "v")
                        }
                    };
                    out.push_str(&line.replacen(
                        &needle,
                        &format!("x86_esp -= 4; X86_EMEM32(stack_origin + ({offset})) = {value};"),
                        1,
                    ));
                }
            }
            cursor = index + 1;
        }
        out.push_str("\t}\n");
        for s in &lines[cursor..i] {
            out.push_str(s);
        }
    }
    out
}

fn main() -> io::Result<()> {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    let extended = args.first().is_some_and(|s| s == "--extended");
    if extended {
        args.remove(0);
    }
    if args.len() < 3 || args[0] != "--disp-fold" {
        eprintln!("usage: stack_fold [--extended] --disp-fold OUTPUT_DIR INPUT.cpp ...");
        std::process::exit(2);
    }
    let dir = Path::new(&args[1]);
    fs::create_dir_all(dir)?;
    let mut stats = Counts {
        extended,
        ..Counts::default()
    };
    let dir = dir.canonicalize()?;
    let mut names = std::collections::HashSet::new();
    for file in &args[2..] {
        let path = Path::new(file);
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("missing file name"))?;
        if !names.insert(name) {
            return Err(io::Error::other("duplicate partition file name"));
        }
        if path.canonicalize()?.parent() == Some(&dir) || dir.join(name).is_symlink() {
            return Err(io::Error::other(
                "use a separate output directory without symlinks",
            ));
        }
    }
    for file in &args[2..] {
        let path = Path::new(file);
        let source = fs::read_to_string(path)?;
        let result = fold(&source, &mut stats);
        let dest = dir.join(path.file_name().unwrap());
        if fs::read_to_string(&dest).ok().as_ref() != Some(&result) {
            // Preserve unchanged timestamps and never leave half a translation in the cache.
            use std::io::Write;
            let tmp = dir.join(format!(".stack_fold.{}.tmp", std::process::id()));
            let mut out = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)?;
            out.write_all(result.as_bytes())?;
            drop(out);
            fs::rename(tmp, dest)?;
        }
    }
    println!("stack_fold: {stats:?}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PUSH: &str = "\t{ uint32_t v = (uint32_t)(x86_esp); X86_PUSHL(v); }\n";
    const POP: &str =
        "\t{ uint32_t v = X86_MEM32(x86_esp); x86_esp += 4; x86_eax = (uint32_t)(v); }\n";
    const CALL: &str = "X86_PUSHL(0x801u); { sub_00000100(ctx, base); }\n";

    #[test]
    fn displacements_and_barriers() {
        let input = format!("{PUSH}// 00000100 push esp\n{PUSH}{POP}{CALL}{PUSH}");
        let mut stats = Counts::default();
        let out = fold(&input, &mut stats);
        assert_eq!(
            (stats.groups, stats.pushes, stats.pops, stats.calls),
            (1, 2, 1, 1)
        );
        assert_eq!(out.matches("stack_origin + (-8)").count(), 3);
        assert!(out.contains("stack_origin + (-4)) = v"));
        assert!(out.ends_with(PUSH));
        assert_eq!(out, fold(&out, &mut Counts::default()));
    }

    #[test]
    fn unsupported_cases_are_unchanged() {
        for barrier in [
            "loc_10:\n",
            "if (x) goto loc_10;\n",
            "trace(ctx);\n",
            "x86_esp = 42;\n",
            "#endif\n",
            &POP.replace("eax", "esp"),
            &PUSH.replace("x86_esp", "f()"),
            &PUSH.replace("x86_esp", "0x1FFFFFFFFu"),
        ] {
            let input = format!("{PUSH}{barrier}{POP}");
            assert_eq!(fold(&input, &mut Counts::default()), input);
        }
    }

    #[test]
    fn read_before_write() {
        let src = "{ uint32_t ea = (uint32_t)(x86_esp + 0x4u); uint8_t* ep = X86_EP(x86_esp, 0x4u); uint32_t v = (uint32_t)(X86_EMEM32(ep)); X86_PUSHL(v); }\n";
        let target =
            "{ uint32_t t = X86_EMEM32(X86_EP(x86_eax, 0x4u)); X86_PUSHL(0x222u); { fn(t); } }\n";
        let out = fold(&format!("{src}{target}"), &mut Counts::default());
        assert!(out.contains("X86_EMEM32(ep)); x86_esp -= 4;"));
        assert!(out.contains("0x4u)); x86_esp -= 4; X86_EMEM32(stack_origin + (-8)) = 0x222u;"));
    }
    #[test]
    fn extended_only() {
        let line = "{ uint32_t ea = (uint32_t)(x86_edi + x86_eax * 4u + 0xFFFFFFFCu); x86_eax = (uint32_t)(X86_MEM32(ea)); }\n";
        let mov = "{ x86_ecx = (uint32_t)(x86_esp); }\n";
        let input = format!("{line}{PUSH}{mov}{CALL}");
        assert_eq!(fold(&input, &mut Counts::default()), input);
        let mut stats = Counts {
            extended: true,
            ..Counts::default()
        };
        let result = fold(&input, &mut stats);
        assert!(result.contains("X86_EP((x86_edi + x86_eax * 4u), 0xFFFFFFFCu)"));
        assert_eq!((stats.indexed, stats.calls), (1, 1));
        for other in [
            line.replace("0xFFFFFFFCu", "0x10000u"),
            line.replace("4u +", "12u +"),
            line.replace("X86_MEM32(ea)", "X86_MEM32(ea) + ea"),
            input.replace("x86_ecx =", "x86_esp =").replace(line, ""),
        ] {
            assert_eq!(fold(&other, &mut stats), other);
        }
    }
}
