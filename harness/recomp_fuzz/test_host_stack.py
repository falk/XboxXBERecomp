#!/usr/bin/env python3
"""host_stack and elide_return_pc: which return addresses are left out, and the same results with and without them.

An assembled program calls functions that do and do not use their return address, move esp every way the generator
knows, and address memory with folded indexed and 128 bit operands. Each variant is generated, built and run over a
real 4 GB window; the registers and the memory must agree. Needs GNU as, objcopy and nm for i386.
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
p.add_argument('--sanitize', action='store_true')
a = p.parse_args()
out = a.out.resolve(); out.mkdir(parents=True, exist_ok=True)

TEXT, DATA, TABLE = 0x11000, 0x38000, 0x38800
# name: (body, may use its return address; None: not checked)
FUNCS = {
    'args': ('mov eax,[esp+4]; add eax,[esp+8]; ret', False),
    'std': ('push esi; mov esi,[esp+8]; lea eax,[esi+esi*2+5]; pop esi; ret 4', False),
    'frame': ('push ebp; mov ebp,esp; sub esp,0x20; mov eax,[ebp+8]; mov [ebp-4],eax; mov byte ptr [ebp-3],0x5a; '
              'push eax; push 7; push dword ptr [ebp-4]; pop ecx; pop edx; pop eax; mov eax,[ebp-4]; xor eax,edx; leave; ret', False),
    'tail': ('jmp args', False),
    'callsargs': ('push dword ptr [esp+8]; push dword ptr [esp+8]; call args; add esp,8; ret', False),
    'aligned': (f'push ebp; mov ebp,esp; and esp,-16; sub esp,0x40; movups xmm0,[{DATA}]; movaps [esp+0x10],xmm0; '
                f'mov ecx,3; movups xmm1,[esp+ecx*4+4]; movups [{DATA}+ecx*8+0x100],xmm1; movd eax,xmm1; push eax; call std; '
                'mov esp,ebp; pop ebp; ret', True),  # esp is not known there
    'dynamic': ('push ebp; mov ebp,esp; mov eax,[ebp+8]; and eax,0x1c; add eax,4; sub esp,eax; mov dword ptr [esp],0x1234; '
                'push 9; mov eax,[esp+4]; add eax,[esp]; leave; ret', True),  # nor there
    'indexed': (f'push ebx; push edi; mov ebx,{DATA}; mov edi,[esp+12]; and edi,15; mov eax,[ebx+edi*4+8]; add eax,[ebx+edi-0]; '
                'mov [ebx+edi*8+0x80],eax; movzx ecx,byte ptr [ebx+edi*2+3]; add word ptr [ebx+edi+0x40],cx; add eax,ecx; '
                'pop edi; pop ebx; ret', False),
    'pushes': (f'push esp; pop eax; sub eax,esp; push dword ptr [{DATA}]; pop dword ptr [{DATA}+0x20]; pushfd; pop ecx; '
               f'push 0x11; push dword ptr [esp]; pop dword ptr [esp]; pop edx; add eax,edx; ret', None),
    'reads': ('mov eax,[esp]; ret', True),
    'readsframe': ('push ebp; mov ebp,esp; mov eax,[ebp+4]; pop ebp; ret', True),
    'readslea': ('lea ecx,[esp+4]; mov eax,[ecx-4]; ret', True),
    'takes': ('mov eax,esp; mov eax,[eax]; ret', True),
    'pops': ('pop ecx; mov eax,ecx; push ecx; ret', True),
    'readsindexed': ('push ecx; mov edx,1; mov eax,[esp+edx*4]; pop ecx; ret', True),
    'readsframeindexed': ('push ebp; mov ebp,esp; sub esp,0x10; mov edx,5; mov eax,[ebp+edx*4-0x10]; leave; ret', True),
    # esp is not known after the call: the pop is the return address, whatever is pushed further on
    'popsunknown': (f'push 1; push 2; call dword ptr [{TABLE}]; add esp,8; pop ecx; mov [{DATA}+0x700],ecx; push ecx; push ecx; '
                    f'push 1; push 2; call dword ptr [{TABLE}]; add esp,8; pop ecx; ret', True),
    # the same from the middle of a function: esp worked out from the ret says the call pushed three words
    'middle': (f'push ebx; push esi; push edi; jmp inmiddle; .balign 16; .globl inmiddle; inmiddle: push 1; push 2; '
               f'call dword ptr [{TABLE}]; add esp,8; pop edi; pop esi; pop ebx; ret', None),
    'savesunknown': (f'push ebx; push 1; push 2; call dword ptr [{TABLE}]; add esp,8; mov ebx,eax; push 1; push ebx; '
                     f'call dword ptr [{TABLE}]; add esp,8; pop ebx; ret', False),
    'compares': ('cmpsb; ret', False),
    'scans': ('mov ecx,3; repne scasb; ret', False),
    'usesboth': (f'push esi; push edi; mov esi,{DATA}; mov edi,{DATA}+0x40; mov eax,esi; call compares; call scans; '
                 'lea eax,[esi+edi*2]; pop edi; pop esi; ret', False),
    'tailreads': ('jmp reads', True),
    'fewargs': ('push 1; call args; add esp,4; ret', True),  # args reads a second argument, which is our return address
}
source = ['.intel_syntax noprefix', '.text', '.globl entry', 'entry:', 'push ebx; push esi; push edi; push ebp']
for i, name in enumerate(FUNCS):
    cleanup = '' if name == 'std' else 'add esp,8'
    source += [f'mov edi,[{DATA}+{4*i}]', 'push 0x77' if name != 'std' else 'nop', 'push edi', f'call {name}', cleanup,
               f'mov [{DATA}+0x400+{4*i}],eax', f'mov [{DATA}+0x500+{4*i}],esp']
source += [f'push 3; push 4; mov ecx,{TABLE}; call dword ptr [ecx]; add esp,8; mov [{DATA}+0x600],eax',
           'pop ebp; pop edi; pop esi; pop ebx; ret']
for name, (body, _) in FUNCS.items():
    source += ['.balign 16', f'.globl {name}', f'{name}:', body]
(out/'program.s').write_text('\n'.join(source).replace('; ', '\n') + '\n')
subprocess.run(['as', '--32', '-o', str(out/'program.o'), str(out/'program.s')], check=True)
subprocess.run(['ld', '-m', 'elf_i386', '-Ttext', hex(TEXT), '-e', 'entry', '-o', str(out/'program.elf'), str(out/'program.o')], check=True)
subprocess.run(['objcopy', '-O', 'binary', '-j', '.text', str(out/'program.elf'), str(out/'program.bin')], check=True)
symbols = {n: int(v, 16) for v, _, n in (l.split() for l in subprocess.run(
    ['nm', str(out/'program.elf')], check=True, capture_output=True, text=True).stdout.splitlines()) if n in FUNCS or n in ('entry', 'inmiddle')}
code = (out/'program.bin').read_bytes().ljust(0x1000, b'\xCC')
header = bytearray(0x1000); header[:4] = b'XBEH'
for off, val in {0x104: 0x10000, 0x108: 0x1000, 0x10C: 0x40000, 0x118: 0x10200, 0x11C: 1, 0x120: 0x10300,
                 0x128: symbols['entry'] ^ 0xA8FC57AB, 0x158: 0x39000 ^ 0x5B6D40B6, 0x300: 4, 0x304: TEXT, 0x308: len(code),
                 0x30C: 0x1000, 0x310: len(code), 0x314: 0x10380}.items():
    struct.pack_into('<I', header, off, val)
header[0x380:0x386] = b'.text\0'
fixture = out/'fixture.xbe'; fixture.write_bytes(header + code)


def config(name, options, summaries='true'):
    cfg = out/f'{name}.toml'
    cfg.write_text(f'[xbe]\npath="{fixture}"\npartitions=1\ncall_summaries={summaries}\nflag_liveness=true\ngap_fill=false\n'
                   f'pointer_seeds=false\ncode_sections=[".text"]\n{options}\n[functions]\n'
                   + ''.join(f'"0x{v:X}"="{n}"\n' for n, v in symbols.items()))
    return cfg


for options, summaries in [('host_stack=true', 'true'), ('host_stack="on"\ndisp_fold=true', 'true'), ('elide_return_pc=true', 'false'),
                           ('elide_return_pc="yes"', 'true')]:
    result = subprocess.run([str(a.tool.resolve()), str(config('bad', options, summaries))], capture_output=True, text=True)
    assert result.returncode and options.split('=')[0] in result.stderr, (options, result.stderr)

main = """#include "cpu/x86_ops.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <sys/mman.h>
X86Func* const* x86_icall_table = nullptr;
uint32_t x86_icall_lo = 0, x86_icall_count = 0;
extern "C" void ENTRY(X86Context&, uint8_t*);
extern "C" void ARGS(X86Context&, uint8_t*);
void x86_icall(X86Context& c, uint8_t* b, uint32_t) { ARGS(c, b); }
void x86_kernel(X86Context&, uint8_t*, uint32_t) { assert(false); }
int main() {
    auto* base = static_cast<uint8_t*>(mmap(nullptr, 1ull << 32, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
    assert(base != MAP_FAILED);
    uint32_t seed = 0xA57;
    auto next = [&] { return seed = seed * 1664525 + 1013904223; };
    for (int trial = 0; trial < 64; trial++) {
        X86Context c{};
        for (uint32_t* r : {&c.eax, &c.ecx, &c.edx, &c.ebx, &c.ebp, &c.esi, &c.edi}) *r = next();
        c.fcw = 0x27F, c.mxcsr = 0x1F80;
        const uint32_t top = 0x60000 + 4 * (trial & 3);
        c.esp = top;
        for (uint32_t i = 0; i < 0x1000; i += 4) X86_ST32(base + 0x38000 + i, next());
        std::memset(base + 0x50000, 0, 0x20000);
        ENTRY(c, base);
        assert(c.esp == top + 4);
        c.cf = c.zf = c.sf = c.of = c.pf = 0;
        uint64_t h[2] = {1469598103934665603ull, 1469598103934665603ull};
        auto add = [](uint64_t& v, const void* p, size_t n) {
            for (auto* b = static_cast<const uint8_t*>(p); n--;) v = (v ^ *b++) * 1099511628211ull;
        };
        // the registers, the data and the live stack; then the dead stack, which holds the return addresses
        for (uint32_t r : {c.eax, c.ecx, c.edx, c.ebx, c.esp, c.ebp, c.esi, c.edi}) add(h[0], &r, 4);
        add(h[0], &c.xmm, sizeof c.xmm);
        add(h[0], base + 0x38000, 0x1000);
        add(h[0], base + c.esp, 0x70000 - c.esp);
        add(h[1], base + 0x50000, c.esp - 0x50000);
        std::printf("%016llx %016llx\\n", (unsigned long long)h[0], (unsigned long long)h[1]);
    }
}
""".replace('X86_ST32(base + 0x38000 + i, next())', 'next(), std::memcpy(base + 0x38000 + i, &seed, 4)')
(out/'test.cpp').write_text(main.replace('ENTRY', f'sub_{symbols["entry"]:08X}').replace('ARGS', f'sub_{symbols["args"]:08X}'))
flags = ['-std=gnu++20', '-O2', '-w', '-fno-strict-aliasing', '-ffp-contract=off', '-I' + str(Path(__file__).resolve().parents[2]/'runtime')]
if a.sanitize:
    flags += ['-fsanitize=undefined', '-fno-sanitize=alignment', '-fno-sanitize-recover=all']


def variant(name, options, *extra):
    gen = out/name
    subprocess.run([str(a.tool.resolve()), str(config(name, options)), str(fixture), str(gen)], check=True, capture_output=True)
    exe = out/f'{name}.exe'
    subprocess.run(shlex.split(a.cxx) + flags + [*extra, '-I' + str(gen), str(out/'test.cpp'), str(gen/'x86_recomp.0.cpp'), '-o', str(exe)],
                   check=True)
    rows = subprocess.run(shlex.split(a.runner) + [str(exe)], check=True, capture_output=True, text=True).stdout.split('\n')[:-1]
    assert len(rows) == 64
    return (gen/'x86_recomp.0.cpp').read_text(), [r.split() for r in rows]


BOTH = 'disp_fold=true\nhost_stack=true\nelide_return_pc=true'
_, plain = variant('plain', '')
body, fold = variant('fold', 'disp_fold=true')
assert fold == plain and 'X86_ELD128(' in body and 'X86_EST128(' in body
body, stack = variant('stack', 'disp_fold=true\nhost_stack=true')
assert stack == plain
assert 'x86_sp' in body and 'x86_esp' not in body and 'X86_SKIP_PC' not in body
_, kept = variant('kept', BOTH, '-DX86_KEEP_RETURN_PC')
assert kept == plain, 'X86_KEEP_RETURN_PC must reproduce the stack exactly'
for name, options in [('elided', BOTH), ('elided-only', 'elide_return_pc=true')]:
    body, rows = variant(name, options)
    assert [r[0] for r in rows] == [r[0] for r in plain], name
    assert [r[1] for r in rows] != [r[1] for r in plain], name  # the dead stack does differ
    for callee, (_, uses) in FUNCS.items():
        # the statements before the call to it, up to the previous call
        sites = re.findall(rf'(X86_\w+)\(0x[0-9A-F]+u?\);[^;]*;?[^\n]*(?:\n[^\n]*){{0,2}}?\bsub_{symbols[callee]:08X}\(ctx, base\)', body)
        pushes = {s for s in sites if s.startswith(('X86_PUSH', 'X86_SKIP'))}
        if uses is not None:
            assert pushes, (name, callee)
            assert all(s.startswith('X86_PUSH' if uses else 'X86_SKIP') for s in pushes), (name, callee, pushes)
summary = [l.split() for l in (out/'elided'/'x86_recomp_summaries.txt').read_text().splitlines()]
assert [r[-1] for r in summary if r[0] == f"{symbols['inmiddle']:08X}"] == ['1'], 'inmiddle'
writes = {r[0]: int(r[2], 16) for r in summary}
assert writes[f"{symbols['compares']:08X}"] & 0xC0 == 0xC0 and writes[f"{symbols['scans']:08X}"] & 0xC0 == 0x80, 'cmps and scas move esi, edi'
print('host_stack, elide_return_pc: 6 variants, 64 runs each, agree')
