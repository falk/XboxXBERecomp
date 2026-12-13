"""Small profile fixtures, independent of title code and Switch hardware."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/recomp"))
import switch_samples as ss

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    old = root / "x86_recomp.0.cpp"
    old.write_text("X86_FUNC(__imp__sub_00011000) {\n  prologue\n\t// 00011000 inc eax\n  old\n}\n")
    log = root / "run.log"
    log.write_text("prof: +ABC sub_00011000\nprofdata: T 14 4\nprofdata: P ABC 4\n"
                   "profdata: T 1A 8\nprofdata: P DEF 8\nprofdata: T 14 11\nprofdata: P ABC 2\n")
    report = root / "regions.json"
    report.write_text(json.dumps({
        "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
        "source_sha256": {str(old): hashlib.sha256(old.read_bytes()).hexdigest()},
        "pcs": [{"category": "generated body", "location": f"{old}:4",
                 "samples": 4, "function": "sub_00011000"}],
    }))
    samples = ss.collect(ss.region_samples(report, log))
    with patch.object(ss.subprocess, "check_output",
                      side_effect=["ABC W sub_00011000\n", f"sub_00011000\n{old}:4\n"]):
        assert samples == ss.collect(ss.histogram_samples("test", log, "14", ""))
    with patch.object(ss.subprocess, "check_output", return_value="DEF W sub_00011000\n"):
        try:
            list(ss.histogram_samples("test", log, "14", ""))
        except ValueError as exc:
            assert "ELF" in str(exc)
        else:
            raise AssertionError("incorrect ELF accepted")
    new = root / "generated"
    new.mkdir()
    part = new / "x86_recomp.hot.0.cpp"
    part.write_text('extern "C" __attribute__((noinline)) Ret live_sub_00011000() {\n'
                    '  new prologue\n  extra\n\t// 00011000 inc eax\n  changed\n}\n'
                    'X86_FUNC(__imp__sub_00011000) {\n  wrapper\n}\n')
    assert ss.translate(samples, new) == {"live_sub_00011000": (0, {4: 4})}
    old.write_text("stale")
    try:
        list(ss.region_samples(report, log))
    except ValueError as exc:
        assert "hash mismatch" in str(exc)
    else:
        raise AssertionError("stale source accepted")
