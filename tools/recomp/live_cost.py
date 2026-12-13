"""Compare linked AArch64 instruction counts for matched live_gprs builds."""
import argparse
import collections
import json
from pathlib import Path
import re
import subprocess


def measure(elf, hot, prefix, compare_abi=False):
    text = subprocess.check_output([prefix + "nm", "-S", elf], text=True)
    symbols = {name: (int(addr, 16), int(size, 16))
               for addr, size, name in re.findall(
                   r"^(\w+) (\w+) [tTW] (\w+)$", text, re.M)}
    private = {name[5:] for name in symbols if name.startswith("live_sub_")}
    if (not private and not compare_abi) or not private <= hot:
        raise ValueError(f"{elf}: incomplete hot list or missing private entries")
    for name in private:
        if name not in symbols or symbols[name] != symbols.get("__imp__" + name):
            raise ValueError(f"{elf}: check binding of {name}")
    public = {name for name in hot if name in symbols and
              symbols[name] == symbols.get("__imp__" + name)}
    if not public:
        raise ValueError(f"{elf}: no matching translated bodies")
    bodies = {symbols["live_" + n if n in private else n] for n in public}
    wrappers = {symbols[n] for n in private}
    starts = {a: (a + size, group) for group, ranges in
              [("body", bodies), ("wrapper", wrappers)] for a, size in ranges}
    if len(starts) != len(bodies) + len(wrappers):
        raise ValueError("overlapping or folded functions")
    totals = {group: collections.Counter() for group in ("body", "wrapper")}
    args = [prefix + "objdump", "-d", "--start-address=" + str(min(starts)),
            "--stop-address=" + str(max(end for end, _ in starts.values())), elf]
    end = 0
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            fields = line.split("\t")
            if len(fields) < 3 or not fields[0].endswith(":"):
                continue
            pc = int(fields[0][:-1], 16)
            if pc in starts:
                end, group = starts.pop(pc)
            if pc >= end:
                continue
            op = fields[2].strip()
            counts = totals[group]
            counts["instructions"] += 1
            if op in ("bl", "blr"):
                counts["calls"] += 1
            if op.startswith(("ld", "st")):
                counts["sp_or_x29" if "[sp" in line or "[x29" in line else "other_memory"] += 1
        if proc.wait() or starts:
            raise ValueError("incomplete disassembly")
    return (public, private), totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hot", type=Path)
    parser.add_argument("baseline")
    parser.add_argument("candidate")
    parser.add_argument("--prefix", default="aarch64-none-elf-")
    parser.add_argument("--compare-abi", action="store_true",
                        help="include conventional builds and allow different private entry sets")
    args = parser.parse_args()
    hot = {"sub_" + n.upper() for n in re.findall(
        r"^([0-9a-fA-F]{8})\b", args.hot.read_text(), re.M)}
    before, base = measure(args.baseline, hot, args.prefix, args.compare_abi)
    after, opt = measure(args.candidate, hot, args.prefix, args.compare_abi)
    if before[0] != after[0] or (not args.compare_abi and before[1] != after[1]):
        parser.error("linked target sets differ")
    print(json.dumps(dict(bodies=len(before[0]), private=len(before[1]),
                          candidate_private=len(after[1]), baseline=base, candidate=opt), indent=2))
