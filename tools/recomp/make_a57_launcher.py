"""Install a host-local Switch launcher into a new directory, leaving the tool intact."""
import argparse
import hashlib
from pathlib import Path
import shutil

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('compiler', type=Path)
parser.add_argument('directory', type=Path)
args = parser.parse_args()
compiler = args.compiler.resolve(strict=True)
here = Path(__file__).resolve().parent
driver = here / 'a57_select.py'
helper = here / 'switch_config.py'
digest = hashlib.sha256()
for path in (compiler, driver, helper):
    digest.update(path.read_bytes())
args.directory.mkdir(parents=True, exist_ok=False)
shutil.copyfile(helper, args.directory/'switch_config.py')
launcher = args.directory/'xbe_recomp'
launcher.write_text(f'''#!/usr/bin/env python3
# Compiler, driver and helper fingerprint {digest.hexdigest()}
import os
from pathlib import Path
import sys
import tomllib

def fields(config, visited):
    config = config.resolve()
    if config in visited:
        raise ValueError('cyclic config includes')
    data = tomllib.loads(config.read_text())
    values = {{}}
    for path in data.get('includes', []):
        values.update(fields(config.parent / path, visited | {{config}}))
    values.update(data.get('xbe', {{}}))
    return values

argv = sys.argv[1:]
if '--xdk' not in argv or not argv or argv[0].startswith('-'):
    raise SystemExit('expected config.toml [image.xbe output] --xdk SDK/xdk')
idx = argv.index('--xdk')
config = Path(argv[0])
if idx == 1:
    cfg = fields(config, set())
    root = config.parent.parent
    argv[1:1] = [str(root / cfg['path']), str(root / cfg['out'])]
    idx = 3
if idx != 3:
    raise SystemExit('expected config.toml [image.xbe output] --xdk SDK/xdk')
runtime = Path(argv[idx + 1]).resolve().parent / 'runtime'
if '--runtime' not in argv and (runtime / 'cpu/x86_ops.h').is_file():
    argv.extend(['--runtime', str(runtime)])
os.execv(sys.executable, [sys.executable, '-B', {str(driver)!r}, {str(compiler)!r}, *argv])
''')
launcher.chmod(0o755)
