#!/usr/bin/env python3
"""Regressions for full-table coverage, worker failures and hook declarations."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    fake = root / 'fake'
    fake.write_text('''#!/bin/bash
[ "$1" = --count ] && { echo 17003; exit 0; }
for ((i=$3; i<$3+$4 && i<17003; i++)); do echo "$i"; done > "$1"
[ "${FAIL_FIRST:-0}" = 1 ] && [ "$3" = 0 ] && exit 42
exit 0
''')
    fake.chmod(0o755)
    subprocess.run([str(here / 'run.sh'), str(fake), str(root / 'full'), '1', '2'], check=True)
    assert (root / 'full').read_text().splitlines() == [str(i) for i in range(17003)]
    result = subprocess.run([str(here / 'run.sh'), str(fake), str(root / 'fail'), '1', '2'],
                            env={**os.environ, 'FAIL_FIRST': '1'}, capture_output=True, text=True)
    assert result.returncode == 42, result
    gen = root / 'gen'
    gen.mkdir()
    (gen / 'x86_recomp_shared.h').write_text(
        'void Legacy(X86Context& ctx, uint8_t* base);\n'
        'X86_HOST_API bool Exported(X86Context& ctx, uint8_t* base);\n')
    subprocess.run([sys.executable, str(here / 'gen_stubs.py'), str(gen), str(root / 'stubs.cpp')], check=True)
    stubs = (root / 'stubs.cpp').read_text()
    assert 'void Legacy(' in stubs and 'bool Exported(' in stubs
print('harness: >16000 functions, early-worker failure, legacy and exported hooks passed')
