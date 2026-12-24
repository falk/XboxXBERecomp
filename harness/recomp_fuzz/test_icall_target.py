#!/usr/bin/env python3
"""Generate a tiny original XBE fixture and exercise guarded direct calls.

Requires GNU x86 binutils (as/ld/objcopy/nm), the built xbe_recomp, and a C++20
compiler. --cxx/--runner also support AArch64 Linux plus QEMU.
"""
import argparse
from pathlib import Path
import shlex
import struct
import subprocess

here = Path(__file__).resolve().parent
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--tool', type=Path, required=True)
p.add_argument('--out', type=Path, required=True)
p.add_argument('--cxx', default='/usr/bin/c++')
p.add_argument('--runner', default='')
p.add_argument('--sanitize', action='store_true')
p.add_argument('--automatic', action='store_true')
p.add_argument('--host-stack', action='store_true')
a = p.parse_args()
a.out = a.out.resolve()
a.out.mkdir(parents=True, exist_ok=True)
subprocess.run(['as', '--32', *(['--defsym', 'AUTO=1'] if a.automatic else []), str(here/'fixtures/icall_target.S'), '-o', str(a.out/'fixture.o')], check=True)
subprocess.run(['ld', '-m', 'elf_i386', '-Ttext=0x11000', '-e', 'caller', str(a.out/'fixture.o'), '-o', str(a.out/'fixture.elf')], check=True)
subprocess.run(['objcopy', '-O', 'binary', '--only-section=.text', str(a.out/'fixture.elf'), str(a.out/'fixture.bin')], check=True)
symbols = {}
for line in subprocess.check_output(['nm', '-n', str(a.out/'fixture.elf')], text=True).splitlines():
    fields = line.split()
    if len(fields) == 3:
        symbols[fields[2]] = int(fields[0], 16)
code = (a.out/'fixture.bin').read_bytes()
header = bytearray(0x1000)
header[:4] = b'XBEH'
def word(offset, value): struct.pack_into('<I', header, offset, value)
for offset, value in {0x104:0x10000, 0x108:0x1000, 0x10c:0x10000,
                      0x118:0x10200, 0x11c:1, 0x120:0x10300,
                      0x128:symbols['caller'] ^ 0xa8fc57ab, 0x158:0x15000 ^ 0x5b6d40b6}.items(): word(offset,value)
# One executable section, with its name inside the header.
for offset, value in {0x300:4, 0x304:0x11000, 0x308:len(code), 0x30c:0x1000,
                      0x310:len(code), 0x314:0x10380}.items(): word(offset,value)
header[0x380:0x386] = b'.text\0'
(a.out/'fixture.xbe').write_bytes(header + code)
common = f'''[xbe]
path = "{a.out}/fixture.xbe"
partitions = 1
call_summaries = true
flag_liveness = true
icall_cache = true
gap_fill = false
pointer_seeds = false
code_sections = [".text"]
[functions]
"0x11100" = "expected"
"0x11180" = "alternate"
"0x11200" = "kernel_caller"
'''
if a.host_stack:
    common = common.replace('[xbe]', '[xbe]\ndisp_fold=true\nhost_stack=true\nelide_return_pc=true', 1)
addresses = [0x11000,0x11100,0x11180,0x11200]
if a.automatic:
    common += '"0x11300" = "preserved"\n"0x11320" = "twice"\n'
    addresses += [0x11300,0x11320]
wraps=[]
for mode, guarded, fixed, profile in [('off',False,False,False), ('on',True,False,False),
                                      ('fixed_off',False,True,False), ('fixed_on',True,True,False),
                                      ('profile',True,False,True)]:
    gen=a.out/mode
    text=common.replace('partitions = 1', f'out = "{gen}"\npartitions = 1\nicall_profile = {str(profile).lower()}')
    if fixed: text+='\n[symbols]\nHostReplaceable = 0x11100\n'
    if guarded and a.automatic:
        text=text.replace('[xbe]', '[xbe]\nauto_keep_gprs=true\nauto_loops=true\nauto_icalls=true', 1)
    elif guarded: text+=f'\n[[icall_target]]\nat = 0x{symbols["callsite"]:X}\ntarget = 0x11100\n'
    config=a.out/f'{mode}.toml';config.write_text(text)
    subprocess.run([str(a.tool.resolve()),str(config)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    body=(gen/'x86_recomp.0.cpp').read_text()
    assert ('if (t == 0x11100u)' in body) == (guarded and not (fixed and a.automatic))
    if a.automatic:
        assert body.count('X86_BARRIER();') == (2 if guarded else 3)
        if guarded:
            assert 'register countdown loops 1' in (gen/'x86_recomp_stats.txt').read_text()
            assert body.count('x86_esi = ctx.esi;') < baseline_reloads
        else:
            baseline_reloads = body.count('x86_esi = ctx.esi;')
    prelude='#include "cpu/x86_ops.h"\n#undef X86_WEAK_ALIAS\n#define X86_WEAK_ALIAS(name, impl)\n'
    for addr in addresses:
        prelude+=f'#define sub_{addr:08X} {mode}_sub_{addr:08X}\n#define __imp__sub_{addr:08X} {mode}_imp_{addr:08X}\n'
    prelude+=f'#include "{gen}/x86_recomp.0.cpp"\n'
    prelude+='extern void FixtureOverride(X86Context&);\n'
    for addr in addresses:
        prelude+=f'extern "C" void {mode}_sub_{addr:08X}(X86Context& ctx,uint8_t* base) {{ {mode}_imp_{addr:08X}(ctx,base);'
        if addr==0x11100: prelude+=' FixtureOverride(ctx);'
        prelude+=' }\n'
    wrap=a.out/f'{mode}.cpp';wrap.write_text(prelude);wraps.append(str(wrap))
# Validation failures must be explicit, not silently ignored hints.
for name,at,target,extra in [('instruction',symbols['expected'],0x11100,''),('unknown',symbols['callsite'],0xDEAD0000,''),
                            ('kernel',symbols['kernel_callsite'],0x11100,''),
                            ('duplicate',symbols['callsite'],0x11100,f'\n[[icall_target]]\nat=0x{symbols["callsite"]:X}\ntarget=0x11180\n')]:
    config=a.out/f'bad-{name}.toml'
    config.write_text(common.replace('partitions = 1',f'out = "{a.out}/bad-{name}"\npartitions = 1')+
                      f'\n[[icall_target]]\nat=0x{at:X}\ntarget=0x{target:X}\n'+extra)
    result=subprocess.run([str(a.tool.resolve()),str(config)],capture_output=True,text=True)
    assert result.returncode and 'icall_target' in result.stderr,(name,result)
for name,text,key in [
    ('target-table', common+'\n[icall_target]\nat=0x11000\ntarget=0x11100\n', 'icall_target'),
    ('profile-type', common.replace('icall_cache = true','icall_cache = true\nicall_profile = "yes"'), 'icall_profile'),
    ('profile-no-cache', common.replace('icall_cache = true','icall_cache = false\nicall_profile = true'), 'icall_profile')]:
    config=a.out/f'bad-{name}.toml'
    config.write_text(text.replace('partitions = 1',f'out = "{a.out}/bad-{name}"\npartitions = 1'))
    result=subprocess.run([str(a.tool.resolve()),str(config)],capture_output=True,text=True)
    assert result.returncode and key in result.stderr,(name,result)
fragment=a.out/'options-fragment.toml'
fragment.write_text('[xbe]\nicall_profile=true\ncall_keep_gprs=true\n')
for enabled in [True, False]:
    gen=a.out/f'included-{enabled}'
    text=f'includes = ["{fragment}"]\n'+common.replace('partitions = 1',f'out = "{gen}"\npartitions = 1')
    if not enabled:
        text=text.replace('elide_return_pc=true','elide_return_pc=false')
        text=text.replace('call_summaries = true','call_summaries = false\ncall_keep_gprs=false\nicall_profile=false')
        text=text.replace('icall_cache = true','icall_cache = false')
    config=a.out/f'included-{enabled}.toml';config.write_text(text)
    result=subprocess.run([str(a.tool.resolve()),str(config)],capture_output=True,text=True)
    assert result.returncode == 0,result.stderr
    assert ('x86_icall_site_profile(' in (gen/'x86_recomp.0.cpp').read_text()) == enabled
cmd=shlex.split(a.cxx)+['-std=gnu++20','-O2','-g','-fno-strict-aliasing','-ffp-contract=off','-I'+str(here.parent.parent/'runtime')]
if a.sanitize:cmd+=['-fsanitize=address,undefined','-fno-omit-frame-pointer']
exe=a.out/'test'
subprocess.run(cmd+[str(here/'test_icall_target.cpp')]+wraps+['-o',str(exe)],check=True)
subprocess.run(shlex.split(a.runner)+[str(exe)],check=True)
