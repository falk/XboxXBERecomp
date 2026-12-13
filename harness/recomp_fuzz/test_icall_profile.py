#!/usr/bin/env python3
from icall_profile import snapshots, candidates, window, intervals, callable_sites
from pathlib import Path
import tempfile

log = '''prefix icall-profile: begin thread=A snapshot=100 pairs=2 dropped=0 rows=2
icall-profile: row thread=A snapshot=100 pc=10 target=20 count=90 site_total=100
icall-profile: row thread=A snapshot=100 pc=10 target=20 count=90 site_total=100
icall-profile: row thread=A snapshot=100 pc=10 target=21 count=10 site_total=100
icall-profile: end thread=A snapshot=100
icall-profile: begin thread=B snapshot=200 pairs=1 dropped=0 rows=1
icall-profile: row thread=B snapshot=200 pc=11 target=22 count=200 site_total=200
icall-profile: end thread=B snapshot=200
icall-profile: begin thread=A snapshot=300 pairs=2 dropped=0 rows=1
icall-profile: row thread=A snapshot=300 pc=10 target=21 count=250 site_total=300
icall-profile: end thread=A snapshot=300
icall-profile: begin thread=A snapshot=400 pairs=2 dropped=0 rows=2
icall-profile: row thread=A snapshot=400 pc=10 target=20 count=399 site_total=400
'''.splitlines()
s = snapshots(log)
assert s['A']['snapshot'] == 300 and s['B']['snapshot'] == 200
assert candidates(s['A'], 1, .9) == []
assert candidates(s['A'], 1, .8)[0]['count'] == 250
assert len(candidates(s['B'], 1, 1)) == 1
assert not candidates({**s['B'], 'dropped': 1}, 1, 0)
# Conflicting totals and truncated reports must not replace the previous snapshot.
bad = '''icall-profile: begin thread=B snapshot=500 pairs=2 dropped=0 rows=2
icall-profile: row thread=B snapshot=500 pc=11 target=22 count=200 site_total=300
icall-profile: row thread=B snapshot=500 pc=11 target=23 count=100 site_total=301
icall-profile: end thread=B snapshot=500'''.splitlines()
assert snapshots(log + bad)['B']['snapshot'] == 200
archive = snapshots(log, history=True)
assert len(archive['A']) == 2 and len(archive['B']) == 1
w = window(archive['A'][0], archive['A'][1])
assert w['snapshot'] == 200
# The old target had 10/100 calls, the new snapshot 250/300; its delta cannot
# exceed total calls in the window. Reject inconsistent data, don't invent a hint.
assert w['rows'] == []
after = {**archive['A'][1], 'rows': [dict(pc=0x10,target=0x21,count=150,site_total=300),
                                  dict(pc=0x11,target=0x22,count=50,site_total=50)]}
w = window(archive['A'][0], after)
assert w['rows'] == [dict(pc=0x10,target=0x21,count=140,site_total=200)]
with tempfile.TemporaryDirectory() as directory:
    gen = Path(directory)
    (gen/'x86_recomp.0.cpp').write_text('// 00000010 call [eax]\n// 00000011 jmp eax\n// 00000012 call 0x00200000\n')
    (gen/'x86_recomp_shared.h').write_text('X86_EXTERN_FUNC(sub_00000020);\nX86_EXTERN_FUNC(sub_00000021);\n')
    (gen/'x86_func_mapping.cpp').write_text('const uint32_t X86Continuations[] = {0x21u, 0};')
    assert callable_sites(gen) == ({0x10}, {0x20})
print('profile parser: cumulative snapshots, duplicates, interleaving, truncation, denominators, drops passed')

def period(start, end, rows):
    return [f'icall-profile: begin thread=C snapshot={end} pairs={len(rows)} dropped=0 rows={len(rows)} start={start}'] + [
        f'icall-profile: row thread=C snapshot={end} pc=10 target={target:X} count={count} site_total={total}'
        for target, count, total in rows] + [f'icall-profile: end thread=C snapshot={end}']

history = snapshots(period(0, 100, [(0x20,100,100)]) +
                    period(100,200,[(0x30,80,100),(0x31,20,100)]) +
                    period(200,300,[(0x30,90,100)]), history=True)['C']
w = intervals(history[-2:])
assert w['start'] == 100 and w['end'] == 300 and w['snapshot'] == 200
assert w['rows'] == [dict(pc=0x10,target=0x30,count=170,site_total=200)]
assert candidates(w,1,.8)[0]['target'] == 0x30 and not candidates(w,1,.9)
assert intervals(history[-1:])['snapshot'] == 100
assert snapshots(period(300,400,[(0x30,90,200)])) == {} # per-period denominator, not lifetime bound
assert snapshots(period(400,400,[])) == {}
assert snapshots(period(0,200,[(0x30,90,100),(0x31,90,100)])) == {}
for lines in (period(100,200,[(0x30,90,100)]) + period(0,100,[(0x30,90,100)]),
              period(0,100,[(0x30,90,100)]) + period(0,100,[(0x30,80,100)])):
    try:
        snapshots(lines)
    except ValueError:
        pass
    else:
        raise AssertionError('mixed/conflicting process snapshots accepted')
for operation in (lambda: intervals([history[0], history[2]]), lambda: window(history[0],history[1])):
    try:
        operation()
    except ValueError:
        pass
    else:
        raise AssertionError('missing interval or cumulative subtraction accepted')
print('profile intervals: phase changes, contiguous aggregation, missing pairs, gaps and per-period bounds passed')
