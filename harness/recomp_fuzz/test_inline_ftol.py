#!/usr/bin/env python3
"""inline_ftol: the calls of _ftol2 it writes in place, and the same results as with the calls.

An assembled program holds the CRT's _ftol2 byte for byte and calls it from functions whose x87 stack is and is not in
locals. Each variant is generated, built and run over a real 4 GB window. With X86_KEEP_FTOL_FRAME everything must
agree, without it everything but the original's leftovers (ecx, the popped x87 slots, the dead stack). Needs GNU as,
ld, objcopy and nm for i386.
"""
import argparse
from pathlib import Path
import re
import shlex
import struct
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--tool', type=Path, required=True)
p.add_argument('--out', type=Path, required=True)
p.add_argument('--cxx', default='/usr/bin/c++')
p.add_argument('--runner', default='')
a = p.parse_args()
out = a.out.resolve(); out.mkdir(parents=True, exist_ok=True)

TEXT, DATA = 0x11000, 0x38000
FTOL2 = bytes.fromhex(
    '558bec83ec2083e4f0d9c0d9542418df7c2410df6c24108b5424188b44241085c0743cdee985d2791ed91c248b0c2481f10000008081c1ffffff'
    '7f83d0008b54241483d200eb2cd91c248b0c2481c1ffffff7f83d8008b54241483da00eb148b542414f7c2ffffff7f75b8d95c2418d95c2418c9c3')
FUNCS = {
    # values live below st0 across the calls, results used as 32 and 64 bits
    'locals': (f'push esi; mov esi,{DATA}; fld qword ptr [esi]; fld qword ptr [esi+8]; fld qword ptr [esi+16]; call ftol2; '
               'mov [esi+0x400],eax; mov [esi+0x404],edx; fadd st(0),st(1); fld st(0); call ftol2; mov [esi+0x408],eax; '
               'fxch st(1); call ftol2; mov [esi+0x40c],eax; mov [esi+0x410],edx; fstp qword ptr [esi+0x418]; pop esi; ret'),
    # an x87 depth that differs between paths keeps the x87 stack in ctx
    'dynamic': (f'fld qword ptr [{DATA}+0x20]; test byte ptr [{DATA}+0x28],1; jz 1f; fld1; 1:; fld qword ptr [{DATA}+0x30]; '
                f'call ftol2; mov [{DATA}+0x420],eax; mov [{DATA}+0x424],edx; ret'),
    # the value comes from a call, and the control word is not the one at entry
    'returns': (f'fld dword ptr [{DATA}+0x40]; ret'),
    'control': (f'sub esp,4; fnstcw [esp]; mov ax,[{DATA}+0x48]; and eax,0xf00; or eax,0x7f; mov [esp+2],ax; fldcw [esp+2]; '
                f'call returns; call ftol2; mov [{DATA}+0x428],eax; mov [{DATA}+0x42c],edx; fldcw [esp]; add esp,4; ret'),
    # a tail call stays a jump to the function
    'tail': (f'fld qword ptr [{DATA}+0x50]; jmp ftol2'),
}
source = ['.intel_syntax noprefix', '.text', '.globl entry', 'entry:', 'call locals; call dynamic; fninit; call control; call tail',
          f'mov [{DATA}+0x430],eax; mov [{DATA}+0x434],edx; ret']
for name, body in FUNCS.items():
    source += ['.balign 16', f'.globl {name}', f'{name}:', body]
source += ['.balign 16', '.globl ftol2', 'ftol2:', '.byte ' + ','.join(map(str, FTOL2))]
(out/'program.s').write_text('\n'.join(source).replace('; ', '\n').replace('1:;', '1:') + '\n')
subprocess.run(['as', '--32', '-o', str(out/'program.o'), str(out/'program.s')], check=True)
subprocess.run(['ld', '-m', 'elf_i386', '-Ttext', hex(TEXT), '-e', 'entry', '-o', str(out/'program.elf'), str(out/'program.o')], check=True)
subprocess.run(['objcopy', '-O', 'binary', '-j', '.text', str(out/'program.elf'), str(out/'program.bin')], check=True)
symbols = {n: int(v, 16) for v, _, n in (l.split() for l in subprocess.run(
    ['nm', str(out/'program.elf')], check=True, capture_output=True, text=True).stdout.splitlines())
    if n in FUNCS or n in ('entry', 'ftol2')}
code = (out/'program.bin').read_bytes().ljust(0x1000, b'\xCC')
header = bytearray(0x1000); header[:4] = b'XBEH'
for off, val in {0x104: 0x10000, 0x108: 0x1000, 0x10C: 0x40000, 0x118: 0x10200, 0x11C: 1, 0x120: 0x10300,
                 0x128: symbols['entry'] ^ 0xA8FC57AB, 0x158: 0x39000 ^ 0x5B6D40B6, 0x300: 4, 0x304: TEXT, 0x308: len(code),
                 0x30C: 0x1000, 0x310: len(code), 0x314: 0x10380}.items():
    struct.pack_into('<I', header, off, val)
header[0x380:0x386] = b'.text\0'
fixture = out/'fixture.xbe'; fixture.write_bytes(header + code)
FTOL = f'sub_{symbols["ftol2"]:08X}'

main = """#include "cpu/x86_ops.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <sys/mman.h>
X86Func* const* x86_icall_table = nullptr;
uint32_t x86_icall_lo = 0, x86_icall_count = 0;
extern "C" void ENTRY(X86Context&, uint8_t*);
void x86_icall(X86Context&, uint8_t*, uint32_t) { assert(false); }
void x86_kernel(X86Context&, uint8_t*, uint32_t) { assert(false); }
int main() {
    auto* base = static_cast<uint8_t*>(mmap(nullptr, 1ull << 32, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
    assert(base != MAP_FAILED);
    uint64_t seed = 88172645463325252ull;
    auto next = [&] { return seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17; };
    auto put = [&](uint32_t at, auto v) { std::memcpy(base + at, &v, sizeof v); };
    // magnitudes from 2^-8 to 2^66, now and then a half or no number
    auto value = [&] {
        uint64_t r = next();
        double v = std::ldexp(1.0 + double(r >> 12) / 4503599627370496.0, int(r % 75) - 8);
        if (r % 7 == 0) v = double(r >> 40) + 0.5;
        if (r % 97 == 0) v = std::numeric_limits<double>::quiet_NaN();
        return r & 0x800 ? -v : v;
    };
    for (int trial = 0; trial < 512; trial++) {
        X86Context c{};
        for (uint32_t* r : {&c.eax, &c.ecx, &c.edx, &c.ebx, &c.ebp, &c.esi, &c.edi}) *r = uint32_t(next());
        const uint16_t cw = uint16_t(0x7F | (trial & 15) << 8);
        c.fcw = cw, c.mxcsr = 0x1F80, c.top = trial & 7;
        const uint32_t top = 0x60000 + 4 * (trial & 3);
        c.esp = top;
        std::memset(base + 0x38000, 0, 0x1000);
        std::memset(base + 0x50000, 0, 0x20000);
        for (uint32_t at : {0x00, 0x08, 0x10, 0x20, 0x30, 0x50}) put(0x38000 + at, value());
        put(0x38040, float(value()));
        put(0x38028, uint32_t(trial >> 4 & 1));
        put(0x38048, uint32_t(next()));
        ENTRY(c, base);
        assert(c.esp == top + 4);
        c.cf = c.zf = c.sf = c.of = c.pf = 0;
        uint64_t h[2] = {1469598103934665603ull, 1469598103934665603ull};
        auto add = [](uint64_t& v, const void* p, size_t n) {
            for (auto* b = static_cast<const uint8_t*>(p); n--;) v = (v ^ *b++) * 1099511628211ull;
        };
        for (uint32_t r : {c.eax, c.edx, c.ebx, c.esp, c.ebp, c.esi, c.edi, c.top, uint32_t(c.fcw)}) add(h[0], &r, 4);
        add(h[0], base + 0x38000, 0x1000);
        add(h[0], base + c.esp, 0x70000 - c.esp);
        add(h[1], &c.ecx, 4);
        add(h[1], &c.st, sizeof c.st);
        add(h[1], base + 0x50000, c.esp - 0x50000);
        std::printf("%016llx %016llx\\n", (unsigned long long)h[0], (unsigned long long)h[1]);
    }
}
"""
(out/'test.cpp').write_text(main.replace('ENTRY', f'sub_{symbols["entry"]:08X}'))
native = out/'native'; native.mkdir(exist_ok=True)
(native/'hook.cpp').write_text(f'X86_FUNC({FTOL}) {{ __imp__{FTOL}(ctx, base); }}\n')
flags = ['-std=gnu++20', '-O2', '-w', '-fno-strict-aliasing', '-ffp-contract=off', '-I' + str(Path(__file__).resolve().parents[2]/'runtime')]


def generate(name, options, tables=''):
    cfg, gen = out/f'{name}.toml', out/name
    cfg.write_text(f'[xbe]\npath="{fixture}"\npartitions=1\ngap_fill=false\npointer_seeds=false\ncode_sections=[".text"]\n'
                   f'{options}\n[functions]\n' + ''.join(f'"0x{v:X}"="{n}"\n' for n, v in symbols.items()) + tables)
    r = subprocess.run([str(a.tool.resolve()), str(cfg), str(fixture), str(gen)], capture_output=True, text=True)
    return r, (gen/'x86_recomp.0.cpp').read_text() if not r.returncode else ''


def variant(name, options, *extra):
    r, body = generate(name, options)
    assert not r.returncode, r.stderr
    gen, exe = out/name, out/f'{name}.exe'
    subprocess.run(shlex.split(a.cxx) + flags + [*extra, '-I' + str(gen), str(out/'test.cpp'), str(gen/'x86_recomp.0.cpp'), '-o', str(exe)],
                   check=True)
    rows = subprocess.run(shlex.split(a.runner) + [str(exe)], check=True, capture_output=True, text=True).stdout.split('\n')[:-1]
    assert len(rows) == 512
    return body, [x.split() for x in rows]


calls = lambda body: len(re.findall(rf'\b{FTOL}\(ctx, base\)', body)) - body.count(f'__imp__{FTOL}(ctx, base)')
ALL = f'call_summaries=true\nflag_liveness=true\ndisp_fold=true\nhost_stack=true\nelide_return_pc=true\nnative_sources=["{native}"]'
STATIC, DYNAMIC = 'x87_static_ratio=0', 'x87_static_stack=false'
variants = 0
for name, options in [('static', STATIC), ('dynamic', DYNAMIC), ('all', f'{STATIC}\n{ALL}'), ('all-dynamic', f'{DYNAMIC}\n{ALL}')]:
    before, plain = variant(name, options, '-DX86_KEEP_RETURN_PC')
    assert 'X86_FTOL2' not in before
    on = options + '\ninline_ftol=true'
    body, kept = variant(f'{name}-kept', on, '-DX86_KEEP_RETURN_PC', '-DX86_KEEP_FTOL_FRAME')
    assert kept == plain, name
    assert calls(before) - calls(body) == 5 and calls(body) == 1, (name, calls(before), calls(body))  # the tail call stays
    static = body.count('X86_FTOL2_STATIC(')
    assert static == (4 if 'static_ratio' in options else 0) and static + body.count('X86_FTOL2(') == 5, (name, static)
    _, fast = variant(f'{name}-fast', on)
    assert [r[0] for r in fast] == [r[0] for r in plain], name
    assert [r[1] for r in fast] != [r[1] for r in plain], name
    variants += 3
# a hook inside it or a trace of it keeps the calls, other bytes are another function, and the option takes a bool
at = symbols['ftol2']
assert 'X86_FTOL2' not in generate('trace', 'inline_ftol=true\ntrace=[%d]' % at)[1]
r, _ = generate('bad', 'inline_ftol="yes"')
assert r.returncode and 'inline_ftol' in r.stderr
changed = fixture.read_bytes().replace(FTOL2, FTOL2[:5] + b'\x24' + FTOL2[6:])
fixture.write_bytes(changed)
r, body = generate('other', 'inline_ftol=true')
assert not r.returncode and 'X86_FTOL2' not in body
print(f'inline_ftol: {variants} variants, 512 runs each, agree')
