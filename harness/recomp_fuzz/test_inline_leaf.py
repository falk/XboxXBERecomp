#!/usr/bin/env python3
"""Generate original short leaves and compare full state across direct/guarded calls."""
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
p.add_argument('--host-stack', action='store_true')
a = p.parse_args()
out = a.out.resolve(); out.mkdir(parents=True, exist_ok=True)
# Every GPR source, every non-ESP destination, and representative immediates.
leaves = [(bytes([0x89, 0xC0 | src << 3 | dst]), True)
          for dst in range(8) if dst != 4 for src in range(8)]
leaves += [(bytes([0xB8 + dst]) + struct.pack('<I', imm), True)
           for dst in range(8) if dst != 4 for imm in (0, 1, 0x80000000, 0xFFFFFFFF)]
leaves += [(b'', True), (b'\x66\x89\xC8', False),
           (b'\x8B\x04\x24', True), (b'\x8B\x44\x24\x04', True),
           (b'\x8B\x0D\x01\x10\x03\x00', True),
           (b'\x8B\x54\x24\x01', True), (b'\x8B\x49\x04', True),
           (b'\x8B\x14\x81', True), (b'\x64\x8B\x01', False), (b'\x83\xC0\x01', False)]
legacy_count = len(leaves)
# Dependent assignments, scaled and wrapping LEA, signed/unsigned unaligned
# loads, stack aliases, and a second operation that must reject the whole leaf.
leaves += [(bytes.fromhex(x), True) for x in (
    "8b410489c2", "8d4104", "0fb601", "0fbf01", "0fbe01", "0fb701",
    "8d51048b02", "8b44240489c1", "8d4481fc", "8d40fc", "89e28b02",
    "0fbe018d5001", "0fbf41010fb611", "89c189ca", "8b018b4104")]
leaves += [(bytes.fromhex(x), False) for x in (
    "89c283c201", "89c289d189c8", "89c2648b01", "0fb6c0", "668d4104")]
code = bytearray(0x23000)
addresses, hints, cases = [], [], []
for i, (mov, eligible) in enumerate(leaves):
    target, direct, guarded = 0x11000 + 32*i, 0x20000 + 32*i, 0x28000 + 32*i
    cleanup = (0, 4, 16)[i % 3]
    leaf = mov + (b'\xC3' if not cleanup else b'\xC2' + struct.pack('<H', cleanup))
    code[target-0x11000:target-0x11000+len(leaf)] = leaf
    call = b'\xE8' + struct.pack('<i', target-direct-5) + b'\xC3'
    code[direct-0x11000:direct-0x11000+len(call)] = call
    call = b'\xFF\x15' + struct.pack('<I', 0x38000) + b'\xC3'
    code[guarded-0x11000:guarded-0x11000+len(call)] = call
    addresses += [target, direct, guarded]
    hints.append(f'[[icall_target]]\nat={guarded}\ntarget={target}\n')
    cases.append((target, direct, guarded, eligible and i not in (0, 1)))
header = bytearray(0x1000); header[:4] = b'XBEH'
for off, val in {0x104:0x10000, 0x108:0x1000, 0x10C:0x40000,
                 0x118:0x10200, 0x11C:1, 0x120:0x10300,
                 0x128:0x20000 ^ 0xA8FC57AB, 0x158:0x39000 ^ 0x5B6D40B6,
                 0x300:4, 0x304:0x11000, 0x308:len(code), 0x30C:0x1000,
                 0x310:len(code), 0x314:0x10380}.items():
    struct.pack_into('<I', header, off, val)
header[0x380:0x386] = b'.text\0'
fixture = out/'fixture.xbe'; fixture.write_bytes(header+code)
common = f'''[xbe]
path="{fixture}"
partitions=1
call_summaries=true
flag_liveness=true
icall_cache=true
gap_fill=false
pointer_seeds=false
code_sections=[".text"]
summary_exceptions=[{cases[1][0]}]
[symbols]
HostReplaceable={cases[0][0]}
[functions]
''' + ''.join(f'"0x{address:X}"="f{address:X}"\n' for address in addresses) + '\n'.join(hints)
validation_config = common
if a.host_stack:
    common = common.replace('[xbe]', '[xbe]\ndisp_fold=true\nhost_stack=true\nelide_return_pc=true', 1)
legacy = out/'legacy.toml'
legacy.write_text(common.replace('[xbe]', '[xbe]\ninline_leaf=true\ninline_load_leaf=true', 1))
subprocess.run([str(a.tool.resolve()), str(legacy), str(fixture), str(out/'legacy')], check=True, capture_output=True)
stats = (out/'legacy'/'x86_recomp_stats.txt').read_text()
assert f'inlined exact leaf calls {2*sum(c[3] for c in cases[:legacy_count])}\n' in stats
no_load = out/'no-load.toml'
no_load.write_text(common.replace('[xbe]', '[xbe]\ninline_leaf=true\ninline_short_leaf=true', 1))
subprocess.run([str(a.tool.resolve()), str(no_load), str(fixture), str(out/'no-load')], check=True, capture_output=True)
stats = (out/'no-load'/'x86_recomp_stats.txt').read_text()
# 56 register moves + 28 constants + RET - two exclusions + three LEAs + one MOV pair.
assert 'inlined exact leaf calls 174\n' in stats, stats
wrappers = []
for mode in ('off', 'on'):
    gen = out/mode; cfg = out/f'{mode}.toml'
    cfg.write_text(common.replace('[xbe]', f'[xbe]\ninline_leaf={str(mode == "on").lower()}\ninline_short_leaf={str(mode == "on").lower()}\ninline_load_leaf={str(mode == "on").lower()}', 1))
    subprocess.run([str(a.tool.resolve()), str(cfg), str(fixture), str(gen)], check=True, capture_output=True)
    body = (gen/'x86_recomp.0.cpp').read_text()
    if mode == 'on':
        stats = (gen/'x86_recomp_stats.txt').read_text()
        assert f'inlined exact leaf calls {2*sum(c[3] for c in cases)}\n' in stats, stats
    prelude = '#include "cpu/x86_ops.h"\n#undef X86_WEAK_ALIAS\n#define X86_WEAK_ALIAS(name, impl)\n'
    for address in addresses:
        prelude += f'#define sub_{address:08X} {mode}_sub_{address:08X}\n#define __imp__sub_{address:08X} {mode}_imp_{address:08X}\n'
    prelude += f'#include "{gen}/x86_recomp.0.cpp"\n'
    for address in addresses:
        prelude += f'extern "C" void {mode}_sub_{address:08X}(X86Context& ctx,uint8_t* base) {{ {mode}_imp_{address:08X}(ctx,base);'
        if address in (cases[0][0], cases[1][0]):
            prelude += ' ctx.ebx ^= 0x12345; ctx.xmm[0].u[0] ^= 0xABCDEF;'
        prelude += ' }\n'
    wrapper = out/f'{mode}.cpp'; wrapper.write_text(prelude); wrappers.append(str(wrapper))
common = validation_config
for name, value, summaries in [('type', '"true"', True), ('dependency', 'true', False)]:
    cfg = out/f'bad-{name}.toml'
    cfg.write_text(common.replace('[xbe]', f'[xbe]\ninline_leaf={value}', 1).replace('call_summaries=true', f'call_summaries={str(summaries).lower()}'))
    result = subprocess.run([str(a.tool.resolve()), str(cfg)], capture_output=True, text=True)
    assert result.returncode and 'inline_leaf' in result.stderr
for name, value in [('type', '"true"'), ('dependency', 'true')]:
    cfg = out/f'bad-load-{name}.toml'
    cfg.write_text(common.replace('[xbe]', f'[xbe]\ninline_load_leaf={value}', 1))
    result = subprocess.run([str(a.tool.resolve()), str(cfg)], capture_output=True, text=True)
    assert result.returncode and 'inline_load_leaf' in result.stderr
for value in ('"true"', 'true'):
    cfg = out/'bad-short.toml'
    cfg.write_text(common.replace('[xbe]', f'[xbe]\ninline_short_leaf={value}', 1))
    result = subprocess.run([str(a.tool.resolve()), str(cfg)], capture_output=True, text=True)
    assert result.returncode and 'inline_short_leaf' in result.stderr
declarations = ''.join(f'extern "C" void {mode}_sub_{address:08X}(X86Context&,uint8_t*);\n' for mode in ('off','on') for address in addresses)
entries = ',\n'.join('{'+','.join([str(target), f'off_sub_{target:08X}',f'on_sub_{target:08X}',f'off_sub_{direct:08X}',f'on_sub_{direct:08X}',f'off_sub_{guarded:08X}',f'on_sub_{guarded:08X}'])+'}' for target,direct,guarded,_ in cases)
test = out/'test.cpp'
low_sp = '0x18000' if a.host_stack else '4'
test.write_text('''#include "cpu/x86_ops.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <random>
''' + declarations + '''
struct Entry { uint32_t target; X86Func *off_leaf,*on_leaf,*off_direct,*on_direct,*off_guard,*on_guard; };
static Entry entries[] = {''' + entries + '''};
static bool enabled;
X86Func* const* x86_icall_table=nullptr;
uint32_t x86_icall_lo=0,x86_icall_count=0;
void x86_icall(X86Context& c,uint8_t* b,uint32_t t) {
    c.last_icall=t;
    for (auto& e:entries) if(e.target==t) { (enabled?e.on_leaf:e.off_leaf)(c,b); return; }
    assert(t==0xFD000004); c.ebx^=0xDEADBEEF; c.esp+=8; b[0x38100]^=0x5A;
}
void x86_icall_miss(X86Context& c,uint8_t* b,uint32_t t,uint64_t*) { x86_icall(c,b,t); }
void x86_kernel(X86Context&,uint8_t*,uint32_t) { assert(false); }
int main() {
    std::mt19937 random(0xA57); unsigned comparisons=0;
    std::array<uint8_t,0x40000> ma{},mb{};
    for (auto& e:entries) for(unsigned trial=0;trial<32;++trial) for(unsigned mode=0;mode<5;++mode) {
        X86Context ca{},cb{};
        auto* words=reinterpret_cast<uint32_t*>(&ca);
        for(size_t i=0;i<sizeof(ca)/4;++i) words[i]=random();
        ca.ecx=0x30101; ca.eax=trial; ca.fs_base=0;
        ca.esp=trial%2?''' + low_sp + ''':0x20000; ca.top &= 7;
        cb=ca; ma.fill(uint8_t(trial * 17)); mb=ma;
        uint32_t target=mode<2?e.target:mode==2?entries[2].target:mode==3?0xFD000004:entries[0].target;
        std::memcpy(ma.data()+0x38000,&target,4); std::memcpy(mb.data()+0x38000,&target,4);
        enabled=false; (mode?e.off_guard:e.off_direct)(ca,ma.data());
        enabled=true; (mode?e.on_guard:e.on_direct)(cb,mb.data());
        if(std::memcmp(&ca,&cb,sizeof ca)||ma!=mb) {
            std::fprintf(stderr,"leaf mismatch target=%x trial=%u mode=%u\\n",e.target,trial,mode); return 1;
        }
        ++comparisons;
    }
    std::printf("Exact leaf: %u complete-context/memory comparisons passed\\n",comparisons);
}
''')
command = shlex.split(a.cxx)+['-std=gnu++20','-O2','-fno-strict-aliasing','-ffp-contract=off', '-I'+str(Path(__file__).resolve().parents[2]/'runtime')]
if a.sanitize:
    command += ['-fsanitize=address,undefined','-fno-omit-frame-pointer']
exe = out/'test'
subprocess.run(command+[str(test)]+wrappers+['-o',str(exe)], check=True)
subprocess.run(shlex.split(a.runner)+[str(exe)], check=True)
