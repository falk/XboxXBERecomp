#!/usr/bin/env python3
"""Check explicit exceptions against host-replaceable behavior on the icall fixture.

Pass the fixture.xbe produced by test_icall_target.py.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--tool', type=Path, required=True)
p.add_argument('--fixture', type=Path, required=True)
a = p.parse_args()
tool, fixture = a.tool.resolve(), a.fixture.resolve()
common = f'''[xbe]
path = "{fixture}"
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
[[icall_target]]
at = 0x1101E
target = 0x11100
'''
with tempfile.TemporaryDirectory(prefix='summary-exceptions-') as directory:
    root = Path(directory)

    def run(name, value=None, host=False, valid=True):
        config = common
        if value is not None:
            config = config.replace('[xbe]', f'[xbe]\nsummary_exceptions = {value}', 1)
        if host:
            config += '\n[symbols]\nHostReplaceable = 0x11100\n'
        cfg, out = root / f'{name}.toml', root / name
        cfg.write_text(config)
        result = subprocess.run([str(tool), str(cfg), str(fixture), str(out)], capture_output=True, text=True)
        assert (result.returncode == 0) == valid, result.stderr
        if not valid:
            assert 'summary_exceptions' in result.stderr, result.stderr
            return None
        return {f.name: f.read_bytes() for f in out.iterdir() if f.is_file()}

    baseline = run('baseline')
    assert baseline == run('empty', '[]')
    forced = run('forced', '[0x11100]')
    host = run('host', host=True)
    assert forced['x86_recomp_summaries.txt'] == host['x86_recomp_summaries.txt']
    assert b'00011100 ' not in forced['x86_recomp_summaries.txt']
    assert b'00011100 ' in baseline['x86_recomp_summaries.txt']
    for name, data in host.items():
        if name.startswith('x86_recomp') and name.endswith('.cpp'):
            assert forced[name] == data, name
    assert forced['x86_recomp.0.cpp'] != baseline['x86_recomp.0.cpp']
    for i, value in enumerate(('true', '3', '"bad"', '[-1]', '[0x100000000]', '[true]', '["0x11100"]', '[0x11101]')):
        run(f'invalid{i}', value, valid=False)
print('Summary exceptions: default/empty identical, host-fixed synchronization equivalent, invalid options rejected')
