#!/usr/bin/env python3
"""Compare x87 arithmetic across before/after static code and dynamic translation.

The original synthetic XBE contains all arithmetic memory/register/pop forms.
Two opaque host calls per function expose complete state at sync boundaries.
"""
import argparse
from pathlib import Path
import shlex
import struct
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--before-tool', type=Path, required=True)
p.add_argument('--after-tool', type=Path, required=True)
p.add_argument('--out', type=Path, required=True)
p.add_argument('--cxx', default='/usr/bin/clang++')
p.add_argument('--runner', default='')
p.add_argument('--sanitize', action='store_true')
a = p.parse_args()
a.out = a.out.resolve(); a.out.mkdir(parents=True, exist_ok=True)
here = Path(__file__).resolve().parent
observer, memory = 0x15000, 0x18000
code = bytearray(b'\xCC' * 0x4001)
cases = []
for prefix in (0xD8, 0xDC, 0xDA, 0xDE):
    for operation in (0, 1, 4, 5, 6, 7):
        for reg in (False, True):
            if reg and prefix == 0xDA: continue
            for i in range(8 if reg else 1):
                at = 0x11000 + len(cases) * 0x20
                call = lambda pc: b'\xE8' + struct.pack('<i', observer - pc - 5)
                instruction = bytes((prefix, operation * 8 + (0xC0 + i if reg else 5)))
                if not reg: instruction += struct.pack('<I', memory)
                body = call(at) + instruction + call(at + 5 + len(instruction)) + b'\xC3'
                code[at-0x11000:at-0x11000+len(body)] = body
                cases.append((at, i if reg else -1))
code[-1] = 0xC3
header = bytearray(0x1000); header[:4] = b'XBEH'
for off, value in {0x104:0x10000, 0x108:0x1000, 0x10c:0x10000,
                   0x118:0x10200, 0x11c:1, 0x120:0x10300,
                   0x128:0x11000 ^ 0xa8fc57ab, 0x158:0x16000 ^ 0x5b6d40b6,
                   0x300:4, 0x304:0x11000, 0x308:len(code), 0x30c:0x1000,
                   0x310:len(code), 0x314:0x10380}.items(): struct.pack_into('<I', header, off, value)
header[0x380:0x386] = b'.text\0'
(a.out/'fixture.xbe').write_bytes(header + code)
common = f'''[xbe]
path="{a.out}/fixture.xbe"
partitions=1
x87_static_ratio=0
call_summaries=true
flag_liveness=true
gap_fill=false
pointer_seeds=false
code_sections=[".text"]
[symbols]
Observer=0x15000
[functions]
'''+''.join(f'"0x{at:X}"="arithmetic"\n' for at, _ in cases)
wraps, declarations, table = [], [], []
for mode, tool, static in [('before',a.before_tool,True), ('after',a.after_tool,True), ('dynamic',a.after_tool,False)]:
    gen = a.out/mode
    text = common.replace('[xbe]', f'[xbe]\nout="{gen}"\nx87_static_stack={str(static).lower()}')
    config = a.out/f'{mode}.toml'; config.write_text(text)
    result = subprocess.run([str(tool.resolve()), str(config)], capture_output=True, text=True)
    (a.out/f'{mode}-generator.log').write_text(result.stdout+result.stderr)
    assert result.returncode == 0, result.stderr
    body = (gen/'x86_recomp.0.cpp').read_text()
    assert ('x87_T' in body) == static
    if mode == 'before': old = body
    if mode == 'after': assert body != old, 'fixture must exercise the changed write masks'
    pre = '#include "cpu/x86_ops.h"\n#undef X86_WEAK_ALIAS\n#define X86_WEAK_ALIAS(name, impl)\n'
    for at in [at for at,_ in cases]+[observer]:
        pre += f'#define sub_{at:08X} {mode}_sub_{at:08X}\n#define __imp__sub_{at:08X} {mode}_imp_{at:08X}\n'
        declarations.append(f'extern "C" void {mode}_imp_{at:08X}(X86Context&,uint8_t*);')
    pre += f'#include "{gen}/x86_recomp.0.cpp"\nextern void Observe(X86Context&,uint8_t*);\n'
    pre += f'extern "C" void {mode}_sub_{observer:08X}(X86Context& c,uint8_t* b) {{ Observe(c,b); }}\n'
    wrap = a.out/f'{mode}.cpp'; wrap.write_text(pre); wraps.append(str(wrap))
dynamic_before = a.out/'dynamic-before'
config = a.out/'dynamic-before.toml'
config.write_text(common.replace('[xbe]', f'[xbe]\nout="{dynamic_before}"\nx87_static_stack=false'))
result = subprocess.run([str(a.before_tool.resolve()), str(config)], capture_output=True, text=True)
assert result.returncode == 0, result.stderr
for path in (a.out/'dynamic').iterdir():
    assert path.read_bytes() == (dynamic_before/path.name).read_bytes(), f'dynamic output changed: {path.name}'
print('x87_static_stack=false: generated fixture tree byte-identical', flush=True)
rows = ',\n'.join('{'+','.join(f'{mode}_imp_{at:08X}' for mode in ['before','after','dynamic'])+f',{i}'+'}' for at,i in cases)
runner = a.out/'runner.cpp'
runner.write_text('''#include "cpu/x86_ops.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>
'''+ '\n'.join(declarations)+'''
namespace { int operand, visits; unsigned phase, input_case; std::array<X86Context,2> seen; }
void Observe(X86Context& c,uint8_t*) {
 assert(visits<2); seen[visits]=c;
 c.eax^=0xABCDEF01; c.ecx+=17; c.edx^=0x23456789;
 c.top=(c.top+1)&7;
 c.st[c.top]=visits?13.75:-7.25;
 if(operand>=0) c.st[(c.top+operand)&7]=visits?-3.125:2.75;
 if(phase) {
  const uint64_t values[]={0x0000000000000000ull,0x8000000000000000ull,
   0x7FF8000000000011ull,0x7FF8000000001234ull,0x7FF0000000000077ull,
   0x7FF0000000000000ull,0xFFF0000000000000ull,0x3FF0000000000000ull};
  auto left=values[input_case%8],right=values[(input_case/8)%8];
  std::memcpy(&c.st[c.top],&left,8);
  if(operand>=0) std::memcpy(&c.st[(c.top+operand)&7],&right,8);
 }
 c.xmm[3].u[2]^=0xBADF00D;
 c.esp+=4; ++visits;
}
void x86_trap(X86Context&,uint32_t,const char*) { std::abort(); }
int main() {
 struct Case { X86Func *before,*after,*dynamic; int operand; };
 const Case cases[]={'''+rows+'''};
 std::mt19937 rng(0x87A57); unsigned comparisons=0;
 for(phase=0;phase<2;++phase) for(const auto& test:cases) for(unsigned input=0;input<128;++input) {
  input_case=input;
  X86Context initial{}; initial.esp=0x1F000; initial.top=input&7;
  initial.fcw=uint16_t(0x7F|((input>>3)&3)<<8|((input>>5)&3)<<10);
  initial.fsw=uint16_t(rng()); initial.mxcsr=rng();
  initial.eax=rng(); initial.ecx=rng(); initial.edx=rng(); initial.ebx=rng();
  initial.esi=rng(); initial.edi=rng(); initial.ebp=rng();
  for(auto& x:initial.xmm) for(auto& v:x.u)v=rng();
  for(unsigned i=0;i<8;++i) { uint64_t bits=0x7FF0000000000001ull+uint64_t(i)*37+input; std::memcpy(&initial.st[i],&bits,8); }
  std::vector<uint8_t> seed(0x20000,0xA5);
  // Finite, nonzero sources for every float/integer interpretation used by the
  // fixture. Unused x87 slots retain distinct signaling-NaN payload bits.
  uint64_t mem=0x4008000040200001ull; std::memcpy(seed.data()+0x18000,&mem,8);
  std::array<X86Func*,3> versions={test.before,test.after,test.dynamic};
  X86Context expected{}; std::array<X86Context,2> expected_seen{}; std::vector<uint8_t> expected_memory;
  // Dynamic translation is a finite-input oracle. Active NaNs additionally
  // compare old/new static code bit-for-bit without normalizing payloads;
  // this does not claim to fix existing x87 NaN propagation semantics.
  for(unsigned mode=0;mode<(phase?2u:3u);++mode) {
   auto memory=seed; X86Context ctx=initial; operand=test.operand; visits=0;
   versions[mode](ctx,memory.data()); assert(visits==2);
   if(mode==0) { expected=ctx;expected_seen=seen;expected_memory=memory; }
   else {
    if(std::memcmp(&ctx,&expected,sizeof ctx)||std::memcmp(seen.data(),expected_seen.data(),sizeof seen)||memory!=expected_memory) {
     std::fprintf(stderr,"x87 mismatch phase %u case %td input %u mode %u\\n",phase,&test-cases,input,mode); return 1;
    }
    ++comparisons;
   }
  }
 }
 std::printf("x87 codegen: %u full context/memory/call-state comparisons passed; finite dynamic oracle, TOP/PC/RC, active and unused NaN payloads\\n",comparisons);
}
''')
cmd = shlex.split(a.cxx)+['-std=gnu++20','-O2','-fno-strict-aliasing','-ffp-contract=off','-I'+str(here.parent.parent/'runtime')]
if a.sanitize: cmd += ['-fsanitize=address,undefined','-fno-omit-frame-pointer']
exe = a.out/'test'
subprocess.run(cmd+[str(runner)]+wraps+['-o',str(exe)],check=True)
subprocess.run(shlex.split(a.runner)+[str(exe)],check=True)
