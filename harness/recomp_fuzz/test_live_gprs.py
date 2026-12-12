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
        live = build(
            root, summaries, f'live_gprs = "aliases"\ncall_summaries = {summaries}'
        )
        subprocess.run([*check, base, "--verify", live], check=True)
        assert subprocess.check_output([live]) == subprocess.check_output([base])
        assert subprocess.check_output(["nm", live]).count(b" live_sub_") == 2
    for bad in ("", "zzzzzzzz", "00011000\n00011000"):
        manifest.write_text(bad)
        result = subprocess.run([args.tool, root / "true.toml"], capture_output=True)
        assert result.returncode and b"live_gprs" in result.stderr
print("live_gprs passed 512 full-state comparisons")
