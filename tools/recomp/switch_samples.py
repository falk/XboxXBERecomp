"""Translate Switch sampler records to a flat Clang sample profile.

For the same XBE, match by guest function and guest instruction address,
so partition changes and private live_gprs signatures do not shift samples
onto unrelated code. Never use profiles from a different game revision.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess


def checked(path, expected):
    content = Path(path).read_bytes()
    if hashlib.sha256(content).hexdigest() != expected:
        raise ValueError(f"hash mismatch for {path}")
    return content


def region_samples(path, log):
    report = json.loads(path.read_text())
    checked(log, report["log_sha256"])
    hashes = report["source_sha256"]
    for row in report["pcs"]:
        if row["category"].startswith("generated "):
            location = row["location"]
            if location.split(".cpp:")[0] + ".cpp" not in hashes:
                raise ValueError(f"unverified source for {location}")
            yield row["samples"], row["function"], location
    for name, digest in hashes.items():
        checked(name, digest)


def histogram_samples(elf, log, thread, prefix):
    text = log.read_text(errors="replace")
    names = subprocess.check_output([prefix + "nm", elf], text=True)
    symbols = {n: int(a, 16) for a, n in re.findall(r"^(\w+) [tTW] (\w+)$", names, re.M)}
    anchors = set(re.findall(r"\+([0-9A-F]+) ((?:__imp__)?sub_[0-9A-F]{8})\b", text))
    if not anchors or any(symbols.get(n) != int(a, 16) for a, n in anchors):
        raise ValueError("ELF does not match the logged guest symbol addresses")
    print(f"{len(anchors)} guest symbol addresses verified")
    # Tables are cumulative. Never add successive dumps together or use a
    # truncated final dump. A different thread starts a new table.
    tables = re.split(r"profdata: T ([0-9A-F]+) (\d+)", text)
    for i in range(len(tables) - 1, 0, -3):
        if tables[i - 2] != thread:
            continue
        pcs = {int(a, 16): int(c) for a, c in re.findall(r"\bP ([0-9A-F]+) (\d+)", tables[i])}
        if pcs and sum(pcs.values()) == int(tables[i - 1]):
            break
    else:
        raise ValueError("no complete PC histogram for the requested thread")
    locations = subprocess.check_output(
        [prefix + "addr2line", "-f", "-e", elf],
        input="".join(f"{pc:x}\n" for pc in pcs), text=True
    ).splitlines()
    if len(locations) != 2 * len(pcs):
        raise ValueError("incomplete addr2line result")
    for count, name, location in zip(pcs.values(), locations[::2], locations[1::2]):
        if re.fullmatch(r"(?:__imp__)?sub_[0-9A-F]{8}", name) and "x86_recomp." in location:
            yield count, name, location


def collect(rows):
    by_file = defaultdict(lambda: defaultdict(list))
    total = 0
    for count, name, location in rows:
        loc = re.match(r"(.+\.cpp):(\d+)", location)
        owner = re.search(r"sub_[A-F0-9]{8}", name)
        if loc and owner and count > 0:
            by_file[loc[1]][int(loc[2])].append((owner[0], count))
            total += count
    samples = defaultdict(Counter)
    for path, needed in by_file.items():
        current = None
        with open(path) as source:
            for i, line in enumerate(source, 1):
                if line.startswith("X86_FUNC(__imp__sub_"):
                    current, guest = line[16:28], None
                if line.startswith("\t// "):
                    guest = line[4:12]
                for owner, count in needed.get(i, []):
                    if owner == current:
                        samples[owner][guest, line.strip()] += count
                if line.startswith("}"):
                    current = None
    print(f"{sum(sum(v.values()) for v in samples.values())} of {total} source samples matched their function")
    return samples


def translate(samples, generated):
    result = {}
    for path in generated.glob("x86_recomp.*.cpp"):
        symbol = None
        with path.open() as source:
            for i, line in enumerate(source, 1):
                if line.startswith(("X86_FUNC(__imp__sub_", 'extern "C" __attribute__((noinline')):
                    match = re.search(r"(?:__imp__|live_)sub_[A-F0-9]{8}", line)
                    if match:
                        symbol, start, guest = match[0], i, None
                        offsets = defaultdict(dict)
                elif symbol and line.startswith("}"):
                    name = symbol[-12:]
                    profile = Counter()
                    heads = 0
                    for (address, old), count in samples.get(name, {}).items():
                        if address not in offsets:
                            continue
                        lines = offsets[address]
                        offset = lines.get(old)
                        if offset is None:
                            if address is None:
                                continue
                            # Changed lowering of this guest instruction. Attribute
                            # the sample to the first emitted line of the same VA.
                            offset = next(iter(lines.values()))
                        profile[offset] += count
                        if address is None:
                            heads += count
                    if profile:
                        result[symbol] = heads, profile
                    symbol = None
                elif symbol and line.startswith("\t// "):
                    guest = line[4:12]
                elif symbol and not line.startswith("loc_"):
                    offsets[guest][line.strip()] = i - start
    for symbol in list(result):
        if symbol.startswith("__imp__") and "live_" + symbol[-12:] in result:
            del result[symbol]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--regions", type=Path)
    source.add_argument("--elf", type=Path)
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--thread", default="14", help="hexadecimal game thread ID")
    parser.add_argument("--prefix", default="aarch64-none-elf-")
    parser.add_argument("--generated", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = (region_samples(args.regions, args.log) if args.regions else
            histogram_samples(args.elf, args.log, args.thread, args.prefix))
    profile = translate(collect(rows), args.generated)
    if not profile:
        parser.error("no matching generated functions")
    with args.output.open("w") as out:
        for name, (heads, counts) in sorted(profile.items()):
            print(f"{name}:{sum(counts.values())}:{heads}", file=out)
            for offset, count in sorted(counts.items()):
                print(f" {offset}: {count}", file=out)
    print(f"{len(profile)} functions, {sum(sum(c.values()) for _, c in profile.values())} samples")


if __name__ == "__main__":
    main()
