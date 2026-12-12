#!/usr/bin/env python3
"""End-to-end REP MOVS fixture; requires only xbe_recomp and a C++ compiler."""
import argparse
from pathlib import Path
import shlex
import struct
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--tool', type=Path, required=True)
p.add_argument('--out', type=Path, required=True)
p.add_argument('--cxx', default='/usr/bin/clang++')
p.add_argument('--runner', default='')
p.add_argument('--sanitize', action='store_true')
a = p.parse_args()
a.out = a.out.resolve()
a.out.mkdir(parents=True, exist_ok=True)
here = Path(__file__).resolve().parent
# Original x86 fixture: mov ecx,7; rep movsd; ret, followed by
# rep movsw; ret, and rep movsb; ret. No title binaries or assembler needed.
code = bytes.fromhex('B907000000 F3A5 C3 66F3A5 C3 F3A4 C3')
entries = [0x11000, 0x11008, 0x1100C]
header = bytearray(0x1000)
header[:4] = b'XBEH'
for off, value in {0x104:0x10000, 0x108:0x1000, 0x10c:0x10000,
                   0x118:0x10200, 0x11c:1, 0x120:0x10300,
                   0x128:0x11000 ^ 0xa8fc57ab, 0x158:0x15000 ^ 0x5b6d40b6,
                   0x300:4, 0x304:0x11000, 0x308:len(code), 0x30c:0x1000,
                   0x310:len(code), 0x314:0x10380}.items():
    struct.pack_into('<I', header, off, value)
header[0x380:0x386] = b'.text\0'
(a.out/'fixture.xbe').write_bytes(header + code)
common = f'''[xbe]
path="{a.out}/fixture.xbe"
partitions=1
rep_inline=true
gap_fill=false
pointer_seeds=false
code_sections=[".text"]
[functions]
"0x11008"="words"
"0x1100C"="bytes"
'''
def generate(name, text, ok=True):
    cfg = a.out/f'{name}.toml'
    cfg.write_text(text.replace('[xbe]', f'[xbe]\nout="{a.out/name}"'))
    result = subprocess.run([str(a.tool.resolve()), str(cfg)], capture_output=True, text=True)
    assert (result.returncode == 0) == ok, result.stderr
    if not ok: assert 'rep_small' in result.stderr
    return a.out/name

wraps = []
for mode in ['off', 'on']:
    gen = generate(mode, common.replace('[xbe]', f'[xbe]\nrep_small={str(mode=="on").lower()}'))
    body = (gen/'x86_recomp.0.cpp').read_text()
    assert body.count('x86_rep_movsl_small(') == (3 if mode=='on' else 0)
    if mode=='off': old = body
    else: assert body.replace('x86_rep_movsl_small(', 'x86_rep_movsl(') == old
    pre = '#include "cpu/x86_ops.h"\n#undef X86_WEAK_ALIAS\n#define X86_WEAK_ALIAS(name, impl)\n'
    for addr in entries:
        pre += f'#define sub_{addr:08X} {mode}_sub_{addr:08X}\n#define __imp__sub_{addr:08X} {mode}_imp_{addr:08X}\n'
    wrap = a.out/f'{mode}.cpp'
    wrap.write_text(pre + f'#include "{gen}/x86_recomp.0.cpp"\n')
    wraps.append(str(wrap))
generate('bad-type', common.replace('rep_inline=true', 'rep_inline=true\nrep_small="yes"'), False)
generate('bad-dependency', common.replace('rep_inline=true', 'rep_inline=false\nrep_small=true'), False)
generate('bad-array', common.replace('rep_inline=true', 'rep_inline=true\nrep_small=[-1]'), False)
selected = generate('selected', common.replace('rep_inline=true', 'rep_inline=true\nrep_small=[0x11000]'))
selected_body = (selected/'x86_recomp.0.cpp').read_text()
assert selected_body.count('x86_rep_movsl_small(') == 1
assert selected_body.replace('x86_rep_movsl_small(', 'x86_rep_movsl(') == old
fragment = a.out/'fragment.toml'
fragment.write_text('[xbe]\nrep_small=[0x11000]\n')
for enabled in [True, False]:
    text = f'includes=["{fragment}"]\n' + common
    if not enabled: text = text.replace('rep_inline=true', 'rep_inline=false\nrep_small=false')
    included = generate(f'included-{enabled}', text)
    assert (included/'x86_recomp.0.cpp').read_text().count('x86_rep_movsl_small(') == int(enabled)
runner = a.out/'runner.cpp'
declarations = ''.join(f'extern "C" void {mode}_imp_{addr:08X}(X86Context&,uint8_t*);\n'
                       for mode in ['off', 'on'] for addr in entries)
rows = ','.join('{'+f'off_imp_{addr:08X},on_imp_{addr:08X}'+'}' for addr in entries)
runner.write_text('''#include "cpu/x86_ops.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
''' + declarations + '''
int main() {
    X86Func* versions[][2] = {''' + rows + '''};
    unsigned cases=0;
    for (auto& v:versions) for(unsigned n=0;n<32;++n) for(uint32_t df:{0u,1u,0x80000000u})
      for(int delta=-31;delta<=31;++delta) for(unsigned align=0;align<4;++align) {
        std::array<uint8_t,2048> ma,mb;
        for(unsigned i=0;i<ma.size();++i) ma[i]=uint8_t(i*37+i/7);
        mb=ma;
        X86Context ca{}; ca.esp=1024;ca.esi=768+align;ca.edi=ca.esi+delta;ca.ecx=n;ca.df=df;
        ca.eax=0xFEEDBEEF;ca.cf=1;ca.pf=1;ca.of=1;
        X86Context cb=ca;
        v[0](ca,ma.data());v[1](cb,mb.data());
        assert(!std::memcmp(&ca,&cb,sizeof ca) && ma==mb);
        assert(cb.ecx==0 && cb.esp==1028 && cb.df==df);
        ++cases;
      }
    std::printf("rep_small codegen: %u full-context/memory comparisons and config validation passed\\n",cases);
}
''')
cmd = shlex.split(a.cxx) + ['-std=gnu++20', '-O2', '-fno-strict-aliasing', '-I'+str(here.parent.parent/'runtime')]
if a.sanitize: cmd += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
exe = a.out/'test'
subprocess.run(cmd+[str(runner)]+wraps+['-o', str(exe)], check=True)
subprocess.run(shlex.split(a.runner)+[str(exe)], check=True)
