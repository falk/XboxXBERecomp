#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
touch "$tmp/image_symbols.h"
g++ -std=c++20 -march=x86-64-v2 -O2 -ffunction-sections -fdata-sections \
    -Iruntime -I"$tmp" -Iharness -Iharness/compat -DXBE_RAW_VERTICES=0 -DXBE_RENDER_THREAD=0 \
    tests/disc_read.cpp -pthread -Wl,--gc-sections -o "$tmp/disc_read"
"$tmp/disc_read"
