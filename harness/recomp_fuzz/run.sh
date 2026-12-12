#!/bin/bash
# run.sh <fz exe> <out.txt> [trials] [parts] [runner]: the whole table in parallel parts, joined in order
FZ=$1; OUT=$2; T=${3:-4}; P=${4:-2}; RUN=${5:-}
read -r -a runner <<< "$RUN"
N=$("${runner[@]}" "$FZ" --count)
if ! [[ "$N" =~ ^[0-9]+$ && "$T" =~ ^[1-9][0-9]*$ && "$P" =~ ^[1-9][0-9]*$ ]]; then
    echo 'invalid function count, trials or parts' >&2
    exit 2
fi
per=$(( (N + P - 1) / P )); pids=()
for k in $(seq 0 $((P - 1))); do
    "${runner[@]}" "$FZ" "$OUT.part$k" "$T" $((k * per)) "$per" 2> "$OUT.err$k" & pids+=($!)
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=$?; done
if [ "$status" != 0 ]; then
    echo "fuzz worker failed (status $status); preserving part files and errors" >&2
    exit "$status"
fi
cat $(for k in $(seq 0 $((P - 1))); do echo "$OUT.part$k"; done) > "$OUT"; cat "$OUT".err*; rm -f "$OUT".part* "$OUT".err*
