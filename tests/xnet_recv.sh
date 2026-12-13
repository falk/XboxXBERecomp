#!/usr/bin/env bash
# Link libstdc++ statically so the pthread_create wrapper sees std::thread.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
touch "$tmp/image_symbols.h"
g++ -std=c++20 -march=x86-64-v2 -O1 -ffunction-sections -fdata-sections \
    -Iruntime -I"$tmp" -Iharness -Iharness/compat -DXBE_RAW_VERTICES=0 -DXBE_RENDER_THREAD=0 \
    tests/xnet_recv.cpp -static-libstdc++ -pthread -Wl,--gc-sections,--wrap=pthread_create -o "$tmp/recv"
timeout 8 "$tmp/recv"
