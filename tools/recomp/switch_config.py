#!/usr/bin/env python3
"""Build a Switch-only XBE configuration without editing a game's input."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tomllib


def configure(source, output, native, rep=False, *, opt_in_leaves=False, host_stack=False):
    """Emit an include so paths inside the original TOML keep their meaning."""
    root = output.parent.parent
    if output.resolve() == source.resolve():
        raise ValueError("the output must be separate from the source")
    cfg = tomllib.loads(source.read_text(encoding="utf-8"))["xbe"]
    options = {"library": "", "native_sources": []}
    digest = hashlib.sha256(source.read_bytes())
    # Native replacements invalidate summary-based calls even when the XBE
    # and the generator haven't changed. Match ScanNative's extensions.
    for folder in native:
        if not folder.is_dir():
            raise ValueError(f"missing native source directory {folder}")
        options["native_sources"].append(os.path.relpath(folder, root))
        for path in sorted(folder.rglob("*")):
            if path.suffix in {".cpp", ".h", ".c", ".hpp", ".inc", ".cc"} and path.is_file():
                digest.update(os.fsencode(path.relative_to(folder)) + b"\0")
                digest.update(hashlib.sha256(path.read_bytes()).digest())
    if not native:
        raise ValueError("native source directories are required")
    if cfg.get("call_summaries", True):
        options["call_summaries"] = True
        if cfg.get("inline_leaf", not opt_in_leaves):
            options["inline_leaf"] = True
            options["inline_short_leaf"] = cfg.get("inline_short_leaf", True)
            options["inline_load_leaf"] = cfg.get("inline_load_leaf", True)
    options["flag_liveness"] = cfg.get("flag_liveness", True)
    if rep:
        options["rep_inline"] = cfg.get("rep_inline", True)
    options["inline_ftol"] = cfg.get("inline_ftol", True)
    if host_stack and cfg.get("disp_fold", True):
        options["disp_fold"] = True
        options["host_stack"] = cfg.get("host_stack", True)
        if "call_summaries" in options:
            options["elide_return_pc"] = cfg.get("elide_return_pc", True)
    lines = [f"# inputs {digest.hexdigest()}",
             f"includes = [{json.dumps(os.path.relpath(source, output.parent))}]", "[xbe]"]
    lines.extend(f"{key} = {json.dumps(value)}" for key, value in options.items())
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--native", action="append", type=Path, required=True)
    parser.add_argument("--rep-inline", action="store_true", help="requires the matching SDK runtime")
    parser.add_argument("--opt-in-leaves", action="store_true",
                        help="only inline when the input explicitly enables inline_leaf")
    parser.add_argument("--host-stack", action="store_true",
                        help="disp_fold, host_stack and elide_return_pc unless the input turns them off (HOST_STACK.md)")
    args = parser.parse_args()
    text = configure(args.source, args.output, args.native, args.rep_inline,
                     opt_in_leaves=args.opt_in_leaves, host_stack=args.host_stack)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
