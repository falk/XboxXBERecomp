#!/usr/bin/env python3
# gen_stubs.py <gen dir> <out.cpp> [summaries]: a stub for every sub_X the generated code calls by name, stubs for the
# hook functions, and the table of __imp__ bodies (guest address, body) the fuzzer runs; with the recompiler's
# x86_recomp_summaries.txt (call_summaries) the table of summaries the recorder honours, the same for both builds
import os, re, sys, glob
gen, out = sys.argv[1], sys.argv[2]
shared = open(gen + '/x86_recomp_shared.h').read()
subs = re.findall(r'X86_EXTERN_FUNC\((sub_[0-9A-F]+)\);', shared)
hooks = re.findall(r'^(?:X86_HOST_API\s+)?(void|bool) (\w+)\(X86Context& ctx, uint8_t\* base\);', shared, re.M)
bodies = set()
for f in glob.glob(gen + '/x86_recomp.*.cpp'):
    for m in re.finditer(r'^X86_FUNC\(__imp__(sub_[0-9A-F]+)\)', open(f).read(), re.M):
        bodies.add(m.group(1))
o = ['#include "cpu/x86_ops.h"', '#include "fz.h"']
# REAL=<va>,...: these run their recompiled body, not the recorder (to compare a build that writes calls of one in place
# with a build that makes them)
real = {f"sub_{int(v, 16):08X}" for v in os.environ.get('REAL', '').split(',') if v}
for s in subs:
    if s in real:
        o.append(f'extern "C" void __imp__{s}(X86Context& ctx, uint8_t* base);')
        o.append(f'extern "C" void {s}(X86Context& ctx, uint8_t* base) {{ __imp__{s}(ctx, base); }}')
        continue
    o.append(f'extern "C" void {s}(X86Context& ctx, uint8_t* base) {{ fz_stub(0x{s[4:]}u, ctx, base); }}')
for i, (ret, h) in enumerate(hooks):
    if ret == 'void':
        o.append(f'void {h}(X86Context& ctx, uint8_t* base) {{ fz_hook({i}, ctx, base); }}')
    else:
        o.append(f'bool {h}(X86Context& ctx, uint8_t* base) {{ return fz_hook({i}, ctx, base) & 1; }}')
body = sorted(bodies, key=lambda s: int(s[4:], 16))
for b in body:
    o.append(f'extern "C" void __imp__{b}(X86Context& ctx, uint8_t* base);')
o.append('const FzEntry fz_table[] = {')
for b in body:
    o.append(f'\t{{0x{b[4:]}u, __imp__{b}}},')
o.append('\t{0, nullptr},\n};')
o.append('const FzEntry fz_stubs[] = {')
for su in subs:
    o.append(f'\t{{0x{su[4:]}u, {su}}},')
o.append('\t{0, nullptr},\n};')
sums = []
if len(sys.argv) > 3 and sys.argv[3]:
    for line in open(sys.argv[3]):
        p = line.split()
        ret = p[6] if len(p) > 6 else '-'
        sums.append((int(p[0], 16), int(p[1], 16), int(p[2], 16), int(p[3], 16), int(p[4], 16), p[5], ret,
                     int(p[7]) if len(p) > 7 else 1))
o.append('const FzSum fz_sums[] = {')
for va, r, w, m, f, e, rt, pc in sorted(sums):
    o.append(f'\t{{0x{va:X}u, 0x{r:X}u, 0x{w:X}u, 0x{m:X}u, 0x{f:X}u, {0 if e == "-" else 1}, {0 if e == "-" else int(e)}, '
             f'{-1 if rt == "-" else int(rt)}, {pc}}},')
o.append('\t{0, 0, 0, 0, 0, 0, 0, 0, 1},\n};')
o.append(f'const unsigned fz_nsums = {len(sums)};')
open(out, 'w').write('\n'.join(o) + '\n')
print(len(subs), 'stubs', len(hooks), 'hooks', len(body), 'bodies', len(sums), 'summaries')
