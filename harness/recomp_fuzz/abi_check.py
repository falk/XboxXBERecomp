#!/usr/bin/env python3
"""Extract complete ABI-check snapshots; join the matching generated summaries."""
import argparse
import json
import re


def snapshots(text):
    pending, complete = {}, []
    for line in text.splitlines():
        match = re.search(r"abi-check: (begin|row|end) (.*)", line)
        if not match:
            continue
        kind, tail = match.groups()
        fields = dict(re.findall(r"(\w+)=(\w+)", tail))
        data = {k: int(v, 16 if k in ("target", "nv") else 10) for k, v in fields.items()}
        key = data["snapshot"]
        if kind == "begin":
            pending[key] = (data, {})
        elif key in pending:
            header, rows = pending[key]
            if kind == "row":
                target = data["target"]
                if target in rows and rows[target] != data:
                    raise ValueError("conflicting duplicate row")
                if data["calls"] != data["returns"] + data["throws"]:
                    raise ValueError("row calls != returns + throws")
                rows[target] = data
            else:
                del pending[key]
                if len(rows) != header["rows"]:
                    continue
                if key != header["returns"] + header["throws"]:
                    raise ValueError("snapshot calls != returns + throws")
                complete.append((header, list(rows.values())))
    return complete


def annotate(rows, summaries):
    result = []
    for row in rows:
        row = dict(row)
        summary = summaries.get(row["target"])
        row["summary"] = "analyzed" if summary else "fixed-or-unknown"
        source = ("summary" if summary and summary[5] != "-" else
                  "decoded-returns" if summary and len(summary) > 6 and summary[6] != "-" else None)
        expected = int(summary[5 if source == "summary" else 6]) & 0xFFFFFFFF if source else None
        row["expected_delta"] = expected
        row["expected_delta_source"] = source
        row["stack_mismatch"] = bool(row["returns"] and expected is not None and
                                     (row["min"] != expected or row["max"] != expected))
        result.append(row)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log")
    parser.add_argument("summaries")
    args = parser.parse_args()
    with open(args.log) as stream:
        reports = snapshots(stream.read())
    if not reports:
        parser.error("no complete ABI-check snapshot")
    with open(args.summaries) as stream:
        summaries = {int(parts[0], 16): parts for line in stream if (parts := line.split())}
    header, rows = reports[-1]
    print(json.dumps({"header": header, "rows": annotate(rows, summaries),
                      "limitations": ["only dispatched indirect calls observed", "sampled targets are not an ABI proof",
                                      "constant cleanup checked only for printed rows with known summaries",
                                      "fixed-or-unknown does not identify the exception reason"]}, indent=2))


if __name__ == "__main__":
    main()
