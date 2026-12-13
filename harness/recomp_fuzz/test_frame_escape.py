#!/usr/bin/env python3
"""Real-callee regression for saved-slot aliases; no game assets or recorder."""
import argparse
from pathlib import Path
import shlex
import struct
import subprocess

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--tool',type=Path,required=True)
p.add_argument('--out',type=Path,required=True)
p.add_argument('--cxx',default='clang++')
p.add_argument('--runner',default='')
p.add_argument('--sanitize',action='store_true')
a=p.parse_args();a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=True)
here=Path(__file__).resolve().parent;runtime=here.parent.parent/'runtime'
obj=a.out/'fixture.o';elf=a.out/'fixture.elf';raw=a.out/'fixture.bin'
subprocess.run(['as','--32',str(here/'fixtures/frame_escape.S'),'-o',str(obj)],check=True)
subprocess.run(['ld','-m','elf_i386','-Ttext=0x11000','-e','outer_stack',str(obj),'-o',str(elf)],check=True)
subprocess.run(['objcopy','-O','binary','-j','.text',str(elf),str(raw)],check=True)
symbols={}
for line in subprocess.check_output(['nm','-g','--defined-only',str(elf)],text=True).splitlines():
    fields=line.split()
    if len(fields)==3 and fields[1]=='T' and not fields[2].startswith('_'):symbols[fields[2]]=int(fields[0],16)
code=raw.read_bytes();header=bytearray(0x1000);header[:4]=b'XBEH'
for off,value in {0x104:0x10000,0x108:0x1000,0x10c:0x10000,0x118:0x10200,0x11c:1,0x120:0x10300,0x128:symbols['outer_stack']^0xa8fc57ab,0x158:0x15000^0x5b6d40b6,0x300:4,0x304:0x11000,0x308:len(code),0x30c:0x1000,0x310:len(code),0x314:0x10380}.items():struct.pack_into('<I',header,off,value)
header[0x380:0x386]=b'.text\0';(a.out/'fixture.xbe').write_bytes(header+code)
common=f'[xbe]\npath="{a.out}/fixture.xbe"\npartitions=1\ncall_summaries=true\nflag_liveness=true\nrep_inline=true\ngap_fill=false\npointer_seeds=false\ncode_sections=[".text"]\n[functions]\n'+''.join(f'"0x{va:X}"="{name}"\n' for name,va in symbols.items())
wraps=[]
for mode in ('off','on'):
    gen=a.out/mode;cfg=a.out/(mode+'.toml');cfg.write_text(common.replace('[xbe]',f'[xbe]\nout="{gen}"\ncall_keep_gprs={str(mode=="on").lower()}'))
    subprocess.run([str(a.tool.resolve()),str(cfg)],capture_output=True,text=True,check=True)
    rows={int(row[0],16):int(row[2],16) for line in (gen/'x86_recomp_summaries.txt').read_text().splitlines() if (row:=line.split())}
    for name,bit in [('out_stack',1),('out_eax',1),('out_ecx',2),('out_edx',0),('out_indexed',1),('out_partial',1),('out_simd',1),('out_join',1),('out_retained',1),('out_unknown_store',1),('out_implicit',2),('out_branch',1)]:
        assert rows[symbols[name]]&(1<<bit),(name,rows[symbols[name]])
    assert not rows[symbols['preserve']]&(1<<1)
    assert not rows[symbols['leaf_frame']]&((1<<1)|(1<<5))
    source=(gen/'x86_recomp.0.cpp').read_text()
    for va in symbols.values():source=source.replace(f'__imp__sub_{va:08X}',f'{mode}_imp_{va:08X}').replace(f'sub_{va:08X}',f'{mode}_sub_{va:08X}')
    decl=''.join(f'X86_EXTERN_FUNC({mode}_sub_{va:08X});\n' for va in symbols.values())
    source=source.replace('#include "x86_recomp_shared.h"',f'#include "{gen}/x86_recomp_shared.h"\n'+decl)
    wrap=a.out/(mode+'.cpp');wrap.write_text(source);wraps.append(str(wrap))
outer=sorted(name for name in symbols if name.startswith('outer_'))
decls=''.join(f'extern "C" void {m}_imp_{symbols[n]:08X}(X86Context&,uint8_t*);\n' for n in outer for m in ('off','on'))
rows=','.join('{'+f'off_imp_{symbols[n]:08X},on_imp_{symbols[n]:08X},'+('2' if n=='outer_branch' else '1' if n in ('outer_preserve','outer_leaf_frame') else '0')+'}' for n in outer)
main=a.out/'main.cpp';main.write_text('''#include "cpu/x86_ops.h"
#include <vector>
#include <cassert>
#include <cstdio>
'''+decls+'''
int main(){
 struct Row {X86Func *off,*on;unsigned kind;};Row rows[]={'''+rows+'''};
 unsigned cases=0;
 for(auto row:rows)for(unsigned seed=0;seed<64;++seed){
  std::vector<uint8_t> memory(0x20000),other;
  for(unsigned i=0;i<memory.size();++i)memory[i]=uint8_t(i*37+seed*53+i/7);other=memory;
  X86Context x;for(unsigned i=0;i<sizeof x;++i)reinterpret_cast<uint8_t*>(&x)[i]=uint8_t(i*29+seed*17);
  x.eax=x.ecx=x.edx=99;x.ebx=seed;x.esp=0x1000+seed*16;x.df=0;auto y=x;
  row.off(x,memory.data());row.on(y,other.data());
  assert(!std::memcmp(&x,&y,sizeof x)&&memory==other);
  unsigned expected=row.kind==1||(row.kind==2&&!(seed&1))?99:4;
  assert(x.eax==expected&&x.esp==0x1004+seed*16);++cases;
 }
 std::printf("frame escape: %u real-callee complete-context/memory comparisons and summary checks passed\\n",cases);
}
''')
flags=shlex.split(a.cxx)+['-std=gnu++20','-O2','-fno-strict-aliasing','-I'+str(runtime)]
if a.sanitize:flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
exe=a.out/'test';subprocess.run(flags+[str(main)]+wraps+['-o',str(exe)],check=True)
subprocess.run(shlex.split(a.runner)+[str(exe)],check=True)
