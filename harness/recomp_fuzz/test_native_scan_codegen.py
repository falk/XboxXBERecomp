#!/usr/bin/env python3
"""Asset-free comment/splice scanning, full-state fixture and link-guard checks."""
import argparse
from pathlib import Path
import resource
import shlex
import struct
import subprocess

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--before-tool',type=Path,required=True)
p.add_argument('--tool',type=Path,required=True)
p.add_argument('--out',type=Path,required=True)
p.add_argument('--cxx',default='clang++')
p.add_argument('--runner',default='')
p.add_argument('--sanitize',action='store_true')
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
a=p.parse_args();a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=True)
here=Path(__file__).resolve().parent;runtime=here.parent.parent/'runtime'
leaf,caller=0x11000,0x11006
code=bytearray.fromhex('B82A000000 C3 53 BB44332211 F30F100500200100 E8')
code+=struct.pack('<i',leaf-(0x11000+len(code)+4));code+=bytes.fromhex('5B C3')
header=bytearray(0x1000);header[:4]=b'XBEH'
for off,value in {0x104:0x10000,0x108:0x1000,0x10c:0x10000,0x118:0x10200,0x11c:1,0x120:0x10300,0x128:caller^0xa8fc57ab,0x158:0x15000^0x5b6d40b6,0x300:4,0x304:0x11000,0x308:len(code),0x30c:0x1000,0x310:len(code),0x314:0x10380}.items():struct.pack_into('<I',header,off,value)
header[0x380:0x386]=b'.text\0';(a.out/'fixture.xbe').write_bytes(header+code)
comments=a.out/'comments';comments.mkdir(exist_ok=True)
(comments/'comments.cpp').write_text('// host documentation: sub_00011000\n/* sub_00011000 */\n')
actual=a.out/'actual';actual.mkdir(exist_ok=True)
(actual/'host.cpp').write_text('#include "cpu/x86_ops.h"\nextern "C" void sub_0001\\\n1000(X86Context& ctx,uint8_t*) {ctx.eax=1337;ctx.esp+=4;}\n')
common=f'''[xbe]
path="{a.out}/fixture.xbe"
partitions=1
call_summaries=true
native_source_comments=false
flag_liveness=true
gap_fill=false
pointer_seeds=false
code_sections=[".text"]
[functions]
"0x11000"="leaf"
'''
def generate(name,tool,sources):
    out=a.out/name;cfg=a.out/(name+'.toml');cfg.write_text(common.replace('[xbe]',f'[xbe]\nout="{out}"\nnative_sources=["{sources}"]'))
    subprocess.run([str(tool.resolve()),str(cfg)],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    return out
old=generate('before',a.before_tool,comments);new=generate('after',a.tool,comments)
row=lambda g:{int(x[0],16):x for line in (g/'x86_recomp_summaries.txt').read_text().splitlines() if (x:=line.split())}
assert leaf not in row(old);assert row(new)[leaf][1:4]==['0000000','0000001','0000001']
saved=common
for setting in ('', 'native_source_comments=true\n'):
    common=saved.replace('native_source_comments=false\n',setting)
    default=generate('default-'+str(bool(setting)),a.tool,comments)
    for filename in ('x86_recomp.0.cpp','x86_recomp_summaries.txt','x86_func_mapping.cpp'):
        assert (default/filename).read_bytes()==(old/filename).read_bytes()
common=saved
for i,bad in enumerate(('1','"false"','[]','{}')):
    cfg=a.out/f'bad-{i}.toml';cfg.write_text(common.replace('native_source_comments=false','native_source_comments='+bad))
    result=subprocess.run([str(a.tool.resolve()),str(cfg)],capture_output=True,text=True)
    assert result.returncode!=0 and 'native_source_comments' in result.stderr
real=generate('real',a.tool,actual);assert leaf not in row(real)
# Declarations, calls and asm-label literals stay conservative, even without definitions.
for kind,text in [('declaration','void sub_00011000();'),('call','sub_00011000(ctx,base);'),('literal','extern void host() asm("sub_00011000");')]:
    d=a.out/kind;d.mkdir(exist_ok=True);(d/'mention.cpp').write_text(text)
    assert leaf not in row(generate('check-'+kind,a.tool,d))
wraps=[]
for mode,g in [('before',old),('after',new)]:
    source=(g/'x86_recomp.0.cpp').read_text()
    for addr in (leaf,caller):source=source.replace(f'__imp__sub_{addr:08X}',f'{mode}_imp_{addr:08X}').replace(f'sub_{addr:08X}',f'{mode}_sub_{addr:08X}')
    decl=''.join(f'X86_EXTERN_FUNC({mode}_sub_{addr:08X});\n' for addr in (leaf,caller))
    source=source.replace('#include "x86_recomp_shared.h"',f'#include "{g}/x86_recomp_shared.h"\n'+decl)
    wrap=a.out/(mode+'.cpp');wrap.write_text(source);wraps.append(str(wrap))
runner=a.out/'runner.cpp';runner.write_text('''#include "cpu/x86_ops.h"
#include <cassert>
#include <cstdio>
#include <vector>
extern "C" void before_imp_00011006(X86Context&,uint8_t*);
extern "C" void after_imp_00011006(X86Context&,uint8_t*);
int main(){
 for(unsigned n=0;n<512;++n){
  std::vector<uint8_t> m(0x20000),other;
  for(unsigned i=0;i<m.size();++i)m[i]=uint8_t(i*37+n*53+i/11);
  other=m;X86Context x;for(unsigned i=0;i<sizeof x;++i)reinterpret_cast<uint8_t*>(&x)[i]=uint8_t(n*17+i*29);
  x.esp=0x1F000-(n%256)*16;X86Context y=x;
  before_imp_00011006(x,m.data());after_imp_00011006(y,other.data());
  assert(!std::memcmp(&x,&y,sizeof x)&&m==other);assert(x.eax==42);
 }
 std::puts("native scan fixture: 512 full-context/memory comparisons passed");
}
''')
flags=shlex.split(a.cxx)+['-std=gnu++20','-O2','-fno-strict-aliasing','-ffunction-sections','-fdata-sections','-I'+str(runtime)]
if a.sanitize:flags+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
exe=a.out/'compare';subprocess.run(flags+[str(runner)]+wraps+['-Wl,--gc-sections','-o',str(exe)],check=True)
subprocess.run(shlex.split(a.runner)+[str(exe)],check=True)
# The existing generated constructor rejects an unlisted real override.
main=a.out/'main.cpp';main.write_text('int main(){return 0;}\n')
for g,rejected in [(new,True),(real,False)]:
    exe=a.out/('guard-reject' if rejected else 'guard-native')
    cmd=flags+['-I'+str(g),str(g/'x86_recomp.0.cpp'),str(g/'x86_func_mapping.cpp'),str(actual/'host.cpp'),str(main),'-Wl,--gc-sections','-o',str(exe)]
    subprocess.run(cmd,check=True)
    result=subprocess.run(shlex.split(a.runner)+[str(exe)],capture_output=True,text=True)
    if rejected:assert result.returncode!=0 and 'sub_00011000 is replaced by a host function but was summarised' in result.stderr,result
    else:assert result.returncode==0,result.stderr
print('native scan: comment-only target analysed; real/spliced/declared/called/quoted targets excluded; link guard rejects missing override and accepts declared native')
