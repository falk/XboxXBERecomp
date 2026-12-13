"""Generate and run nested guest calls and check the final weak bindings."""

import argparse
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sdk = Path(__file__).resolve().parents[2]
check = [sys.executable, sdk / "tools/recomp/live_gprs.py", "--nm", "nm"]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--tool", type=Path, required=True)
parser.add_argument("--cxx", default="c++")
args = parser.parse_args()


def fixture(root):
    # Three functions. The leaf updates all three volatile registers. Its
    # callers use nested direct calls and preserve a guest stack slot.
    code = bytearray.fromhex("01 c8 31 c2 41 c3")
    for _ in range(2):
        code += bytes.fromhex("53 e8") + struct.pack(
            "<i", -12 if len(code) == 6 else -14
        )
        code += bytes.fromhex("5b c3")
    header = bytearray(4096)
    header[:4] = b"XBEH"
    for off, value in {
        0x104: 0x10000,
        0x108: 0x1000,
        0x10C: 0x10000,
        0x118: 0x10200,
        0x11C: 1,
        0x120: 0x10300,
        0x128: 0x1100E ^ 0xA8FC57AB,
        0x158: 0x15000 ^ 0x5B6D40B6,
        0x300: 4,
        0x304: 0x11000,
        0x308: len(code),
        0x30C: 0x1000,
        0x310: len(code),
        0x314: 0x10380,
    }.items():
        struct.pack_into("<I", header, off, value)
    header[0x380:0x386] = b".text\0"
    (root / "fixture.xbe").write_bytes(header + code)
    (root / "main.cpp").write_text(r"""
#include "x86_recomp_shared.h"
#include <cassert>
#include <cstdio>
int main() {
    for (unsigned i = 0; i < 256; ++i) {
        X86Context c{};
        uint8_t mem[128]{};
        c.eax = ~i; c.ecx = i*3; c.edx = i; c.ebx = 17; c.esp = 64;
        sub_0001100E(c, mem);
        assert(c.eax == ~i + i*3 && c.ecx == i*3+1 && c.edx == (i ^ c.eax));
        assert(c.esp == 68 && c.ebx == 17);
        fwrite(&c, sizeof c, 1, stdout);
        fwrite(mem, sizeof mem, 1, stdout);
    }
}
""")


def build(root, name, extra):
    gen = root / name
    config = root / (name + ".toml")
    config.write_text(f"""[xbe]
path = "{root}/fixture.xbe"
out = "{gen}"
partitions = 1
code_sections = [".text"]
hot_functions = [0x11000, 0x11006, 0x1100E]
gap_fill = false
pointer_seeds = false
{extra}
""")
    subprocess.run([args.tool, config], check=True, capture_output=True)
    exe = gen / "run"
    subprocess.run(
        [
            args.cxx,
            "-O2",
            "-std=c++20",
            "-I",
            sdk / "runtime",
            "-I",
            gen,
            root / "main.cpp",
            *gen.glob("*.cpp"),
            "-o",
            exe,
        ],
        check=True,
    )
    return exe


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    fixture(root)
    base = build(root, "base", "")
    manifest = root / "aliases"
    subprocess.run([*check, base, "--output", manifest], check=True)
    for summaries in ("true", "false"):
        for extended, stack in ((False, False), (True, False), (False, True), (True, True)):
            name = summaries + str(int(extended)) + str(int(stack))
            live = build(root, name, f"""live_gprs = "aliases"
call_summaries = {summaries}
live_extended = {str(extended).lower()}
live_stack = {str(stack).lower()}""")
            subprocess.run([*check, base, "--verify", live], check=True)
            assert subprocess.check_output([live]) == subprocess.check_output([base])
            assert subprocess.check_output(["nm", live]).count(b" live_sub_") == 2
            src = next((root / name).glob("x86_recomp.hot.*.cpp")).read_text()
            leaf = src.split("struct Ret_sub_00011000 {")[1].split("}")[0]
            nested = src.split("struct Ret_sub_00011006 {")[1].split("}")[0]
            assert ("esp" not in leaf) == stack
            assert "esp" in nested
            assert ("ebx" in nested) == extended
    # Select both nested edges. The local copy of the middle function
    # must call the regular leaf, limiting expansion to one level.
    edges = root / "edges"
    edges.write_text("0001100E 00011006\n00011006 00011000\n")
    for stack in ("true", "false"):
        name = "inline_" + stack
        binary = build(root, name, f"""live_gprs = "aliases"
live_inline_edges = "edges"
live_extended = true
live_stack = {stack}""")
        subprocess.run([*check, base, "--verify", binary], check=True)
        assert subprocess.check_output([binary]) == subprocess.check_output([base])
        src = "".join(f.read_text() for f in (root / name).glob("x86_recomp.hot.*.cpp"))
        assert src.count("auto result = local_sub_") == 2
        assert "auto result = live_sub_00011000(ctx, base, x86_" in src
        assert b" local_sub_" not in subprocess.check_output(["nm", binary])
    for bad in ("", "00011000", "00011006 00011006", "00011006 XXXXXXXX",
                "00011006 00011000\n00011006 00011000"):
        edges.write_text(bad)
        result = subprocess.run([args.tool, root / "inline_true.toml"], capture_output=True)
        assert result.returncode and b"live_inline_edges" in result.stderr
    # Change just the six-byte leaf. Exercise a nonzero immediate, a partial
    # SP write, an implicit push/pop and two paths with different RET sizes.
    image = root / "fixture.xbe"
    data = bytearray(image.read_bytes())
    for code, cleanup in [
        ("40 c2 08 00 90 90", 12),
        ("66 44 40 c3 90 90", 0),
        ("53 5b 40 c3 90 90", 0),
        ("e3 01 c3 c2 08 00", 0),
    ]:
        data[4096:4102] = bytes.fromhex(code)
        image.write_bytes(data)
        subprocess.run([args.tool, root / "true11.toml"], check=True, capture_output=True)
        src = "".join(f.read_text() for f in (root / "true11").glob("x86_recomp.hot.*.cpp"))
        leaf = src.split("struct Ret_sub_00011000 {")[1].split("}")[0]
        if cleanup:
            assert "esp" not in leaf and f"ctx.esp += {cleanup}u;" in src
            assert f"x86_esp += {cleanup}u;" in src
        else:
            assert "esp" in leaf
    for bad in ("", "zzzzzzzz", "00011000\n00011000"):
        manifest.write_text(bad)
        result = subprocess.run([args.tool, root / "true11.toml"], capture_output=True)
        assert result.returncode and b"live_gprs" in result.stderr
print("live_gprs passed 2560 full-state comparisons")
