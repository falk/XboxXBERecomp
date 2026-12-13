"""Write a baseline weak-alias manifest or verify a linked live_gprs image."""

import argparse
import re
import subprocess
from pathlib import Path


def symbols(nm_path, elf, localized=None):
    nm = subprocess.check_output([nm_path, elf], text=True)
    table = {s: (a, t) for a, t, s in re.findall(r"^(\w+) ([TWt]) (\w+)$", nm, re.M)}
    weak = {
        s[4:]
        for s, (a, t) in table.items()
        if (t == "W" or (t == "t" and localized is not None and s[4:] in localized))
        and re.fullmatch(r"sub_[A-F0-9]{8}", s)
        and table.get("__imp__" + s) == (a, "T")
    }
    live = {s[9:] for s in table if s.startswith("live_sub_")}
    return weak, live


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--nm", default="aarch64-none-elf-nm")
    parser.add_argument(
        "--thinlto-object", type=Path,
        help="baseline merged generated object before final link localizes weak aliases",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    # The final linker may localize a weak symbol (W -> t). Require both
    # pre-link weak provenance and final address equality with the body.
    localized = None
    if args.thinlto_object:
        localized, private = symbols(args.nm, args.thinlto_object)
        if not localized or private:
            parser.error("expected a conventional baseline generated object")
    weak, previous = symbols(args.nm, args.baseline, localized)
    if not weak or previous:
        parser.error(
            "expected a baseline ELF with weak guest aliases and no private entries"
        )
    if args.verify:
        aliases, actual = symbols(args.nm, args.verify, weak if localized is not None else None)
        invalid = actual - (weak & aliases)
        if not actual or invalid:
            parser.error(
                f"missing private entries or replaced guest targets {sorted(invalid)}"
            )
        print(len(actual), "private targets verified")
    else:
        with args.output.open("x") as output:
            output.writelines(addr + "\n" for addr in sorted(weak))


if __name__ == "__main__":
    main()
