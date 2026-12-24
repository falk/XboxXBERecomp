"""Automatic per-caller Cortex-A57 selection using matched Clang assembly."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def counts(path):
    result = {}
    for key, body in re.findall(r'^(__imp__sub_[0-9A-F]{8}):.*?\n(.*?)^\.Lfunc_end', path.read_text(), re.M | re.S):
        ops = re.findall(r'^\t([a-z][a-z0-9.]*)(?=\s)', body, re.M)
        if not ops or key in result:
            raise ValueError(f'Cannot measure {key}')
        result[key] = (len(ops), sum(op.startswith(('ld','st')) for op in ops),
                       ops.count('bl') + ops.count('blr'), len(re.findall(r'Folded (?:Spill|Reload)', body)))
    return result


def choose(before, after):
    if before.keys() != after.keys():
        raise ValueError('Different caller sets')
    return sorted(k for k in before if after[k][0] < before[k][0] and
                  all(y <= x for x, y in zip(before[k][1:], after[k][1:])))


def policy(selected=None):
    text = '[xbe]\nauto_keep_gprs=true\nauto_loops=true\nauto_icalls=true\n'
    if selected is not None:
        text += 'auto_callers=[' + ','.join('0x' + k[-8:] for k in selected) + ']\n'
    return text


def functions(text):
    return dict(re.findall(r'X86_FUNC\((__imp__sub_[0-9A-F]{8})\)([^\n]*\n.*?\n\})', text, re.S))


def changed(before, after):
    names = lambda root: {p.name for p in root.glob('x86_recomp.*.cpp')}
    if not names(before) or names(before) != names(after):
        raise ValueError('Missing or inconsistent partitions')
    data = {}
    for name in sorted(names(before)):
        a, b = [(root / name).read_text() for root in (before, after)]
        if a == b:
            continue
        x, y = functions(a), functions(b)
        if x.keys() != y.keys():
            raise ValueError(f'Caller set changed in {name}')
        for k in x:
            if x[k] != y[k]:
                if k in data:
                    raise ValueError(f'Duplicate caller {k}')
                data[k] = (x[k], y[k])
    return data


def measure(data, folders, runtime, work):
    if not data:
        return []
    a64 = Path(os.environ.get('DEVKITPRO', '/opt/devkitpro')) / 'devkitA64'
    inc = a64 / 'aarch64-none-elf/include'
    ver = subprocess.check_output([a64 / 'bin/aarch64-none-elf-gcc', '-dumpversion'], text=True).strip()
    flags = ('--target=aarch64-none-elf -mcpu=cortex-a57 -std=gnu++20 -O3 -fno-omit-frame-pointer '
             '-fPIE -fno-strict-aliasing -ffp-contract=off -D__SWITCH__ -DNDEBUG -fvisibility=hidden '
             '-fno-trapping-math -DX86_X87_FAST_PREC -fno-math-errno -w -nostdinc++')
    results = []
    for i, folder in enumerate(folders):
        src, asm = work / f'probe{i}.cpp', work / f'probe{i}.s'
        with src.open('w') as stream:
            stream.write('#include "x86_recomp_shared.h"\n')
            # A partition-local cache is declared outside generated functions.
            # Only assembly is inspected. Keep the referenced offsets valid.
            slots = [int(slot) for row in data.values()
                     for slot in re.findall(r'\bx86_icache\[(\d+)\]', row[i])]
            if slots:
                stream.write(f'static uint64_t x86_icache[{max(slots) + 1}];\n')
            for k, pair in data.items():
                stream.write(f'X86_FUNC({k}){pair[i]}\n')
        subprocess.run(['clang++', *flags.split(), '-isystem', inc/'c++'/ver,
                        '-isystem', inc/'c++'/ver/'aarch64-none-elf', '-isystem', inc,
                        '-I', runtime, '-I', folder, '-S', src, '-o', asm], check=True)
        result = counts(asm)
        if result.keys() != data.keys():
            raise ValueError('Unmatched assembly symbols')
        results.append(result)
    return choose(*results)


def observed(log, baseline):
    # Reuse the SDK parser. No log collection or changes to runtime logging.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'harness/recomp_fuzz'))
    from icall_profile import snapshots, candidates, callable_sites
    with log.open(errors='replace') as stream:
        reports = snapshots(stream)
    if not reports:
        raise ValueError('No complete indirect-call snapshots')
    latest = max(reports.values(), key=lambda s: (s['snapshot'], s['thread']))
    sites, targets = callable_sites(baseline)
    pairs = {r['pc']: r['target'] for r in candidates(latest)
             if r['pc'] in sites and r['target'] in targets and r['target']}
    hints = {}
    for path in sorted(baseline.glob('x86_recomp.*.cpp')):
        for caller, body in functions(path.read_text()).items():
            for pc, emitted in re.findall(r'// ([0-9A-F]{8}) call [^\n]+\n([^\n]*)', body):
                at = int(pc, 16)
                if at in pairs and 'x86_icall' in emitted and 'if (t ==' not in emitted:
                    hints.setdefault(at, (caller, pairs[at]))
    return hints


def hints_for(hints, selected=None):
    return ''.join(f'[[icall_target]]\nat=0x{pc:X}\ntarget=0x{target:X}\n'
                   for pc, (caller, target) in sorted(hints.items())
                   if selected is None or caller in selected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tool', type=Path)
    parser.add_argument('config', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--xdk', type=Path, required=True)
    parser.add_argument('--runtime', type=Path, default=Path(__file__).resolve().parents[2]/'runtime')
    parser.add_argument('--icall-log', type=Path, help='optional matching SDK icall-profile log')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='a57-') as name:
        work = Path(name)
        before, after = work/'before', work/'after'
        def generate(folder, options):
            overlay = work/'policy.toml'
            overlay.write_text(options)
            subprocess.run([args.tool.resolve(), args.config, args.image, folder, '--xdk', args.xdk,
                            '--overlay', overlay], check=True)
        generate(before, policy([]))
        hints = observed(args.icall_log, before) if args.icall_log else {}
        generate(after, policy() + hints_for(hints))
        data = changed(before, after)
        selected = measure(data, (before, after), args.runtime, work)
        # Recheck the smaller cohort: Clang may outline helpers differently.
        set_selected = set(selected)
        subset = {k: v for k, v in data.items() if k in set_selected}
        selected = measure(subset, (before, after), args.runtime, work)
        print(f'A57 selected {len(selected)} of {len(data)} changed callers', flush=True)
        generate(args.output, policy(selected) + hints_for(hints, set(selected)))


if __name__ == '__main__':
    main()
