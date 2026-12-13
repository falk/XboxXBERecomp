#!/usr/bin/env python3
"""End-to-end REP value fixture; requires only xbe_recomp and a C++ compiler."""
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
# MOVS and STOS in all widths; the first MOVS has a fixed count of seven.
# No title binaries or assembler needed.
code = bytes.fromhex('B907000000 F3A5 C3 66F3A5 C3 F3A4 C3 F3AB C3 66F3AB C3 F3AA C3')
entries = [0x11000, 0x11008, 0x1100C, 0x1100F, 0x11012, 0x11016]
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
"0x1100F"="fill_dwords"
"0x11012"="fill_words"
"0x11016"="fill_bytes"
'''
def generate(name, text, ok=True):
    cfg = a.out/f'{name}.toml'
    cfg.write_text(text.replace('[xbe]', f'[xbe]\nout="{a.out/name}"'))
    result = subprocess.run([str(a.tool.resolve()), str(cfg)], capture_output=True, text=True)
    assert (result.returncode == 0) == ok, result.stderr
    if not ok: assert 'rep_value' in result.stderr
    return a.out/name

wraps = []
for mode in ['off', 'on', 'on_small']:
    option = f'rep_value={str(mode!="off").lower()}' + ('\nrep_small=true' if mode=='on_small' else '')
    gen = generate(mode, common.replace('[xbe]', '[xbe]\n'+option))
    body = (gen/'x86_recomp.0.cpp').read_text()
    assert body.count('x86_rep_movsv(') == (3 if mode=='on' else 0)
    assert body.count('x86_rep_movsv_small(') == (3 if mode=='on_small' else 0)
    assert body.count('x86_rep_stosv(') == (3 if mode!='off' else 0)
    if mode=='off':
        old = body
        plain = generate('omitted', common)
        assert (plain/'x86_recomp.0.cpp').read_text() == old
    pre = '#include "cpu/x86_ops.h"\n#undef X86_WEAK_ALIAS\n#define X86_WEAK_ALIAS(name, impl)\n'
    for addr in entries:
        pre += f'#define sub_{addr:08X} {mode}_sub_{addr:08X}\n#define __imp__sub_{addr:08X} {mode}_imp_{addr:08X}\n'
    wrap = a.out/f'{mode}.cpp'
    wrap.write_text(pre + f'#include "{gen}/x86_recomp.0.cpp"\n')
    wraps.append(str(wrap))
generate('bad-type', common.replace('rep_inline=true', 'rep_inline=true\nrep_value="yes"'), False)
generate('bad-dependency', common.replace('rep_inline=true', 'rep_inline=false\nrep_value=true'), False)
generate('bad-array', common.replace('rep_inline=true', 'rep_inline=true\nrep_value=[-1]'), False)
for bad in ['[0x100000000]', '[true]', '[1.5]', '1', '{}']:
    generate('bad-'+str(len(bad)), common.replace('rep_inline=true', 'rep_inline=true\nrep_value='+bad), False)
selected = generate('selected', common.replace('rep_inline=true', 'rep_inline=true\nrep_value=[0x11000]'))
selected_body = (selected/'x86_recomp.0.cpp').read_text()
assert selected_body.count('x86_rep_movsv(') == 1
assert selected_body.count('x86_rep_stosv(') == 0
fill = generate('fill-selected', common.replace('rep_inline=true', 'rep_inline=true\nrep_value=[0x1100F]'))
assert (fill/'x86_recomp.0.cpp').read_text().count('x86_rep_stosv(') == 1
assert (fill/'x86_recomp.0.cpp').read_text().count('x86_rep_movsv(') == 0
fragment = a.out/'fragment.toml'
fragment.write_text('[xbe]\nrep_value=[0x11000]\n')
for enabled in [True, False]:
    text = f'includes=["{fragment}"]\n' + common
    if not enabled: text = text.replace('rep_inline=true', 'rep_inline=false\nrep_value=false')
    included = generate(f'included-{enabled}', text)
    assert (included/'x86_recomp.0.cpp').read_text().count('x86_rep_movsv(') == int(enabled)
runner = a.out/'runner.cpp'
declarations = ''.join(f'extern "C" void {mode}_imp_{addr:08X}(X86Context&,uint8_t*);\n'
                       for mode in ['off', 'on', 'on_small'] for addr in entries)
rows = ','.join('{'+f'off_imp_{addr:08X},{mode}_imp_{addr:08X}'+'}' for addr in entries for mode in ['on','on_small'])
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
        X86Context ca; for(unsigned i=0;i<sizeof ca;++i) reinterpret_cast<unsigned char*>(&ca)[i]=uint8_t(i*53+17); ca.esp=1024;ca.esi=768+align;ca.edi=ca.esi+delta;ca.ecx=n;ca.df=df;
        ca.eax=n%3==0 ? 0x12121212 : n%3==1 ? 0x00FF00FF : 0xFEEDBEEF;ca.cf=1;ca.pf=1;ca.of=1;
        X86Context cb=ca;
        v[0](ca,ma.data());v[1](cb,mb.data());
        assert(!std::memcmp(&ca,&cb,sizeof ca) && ma==mb);
        assert(cb.ecx==0 && cb.esp==1028 && cb.df==df);
        ++cases;
      }
    std::printf("rep_value codegen: %u full-context/memory comparisons and config validation passed\\n",cases);
}
''')
cmd = shlex.split(a.cxx) + ['-std=gnu++20', '-O2', '-fno-strict-aliasing', '-I'+str(here.parent.parent/'runtime')]
if a.sanitize: cmd += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer']
exe = a.out/'test'
subprocess.run(cmd+[str(runner)]+wraps+['-o', str(exe)], check=True)
subprocess.run(shlex.split(a.runner)+[str(exe)], check=True)
