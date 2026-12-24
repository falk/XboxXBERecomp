#!/usr/bin/env bash
# Linux host test with no guest image. The shader selector uses the host
# program store, so none of the game's device globals are needed.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for name in Device pDevice IndexData DirtyFlags DeferredTextureState RenderState Streams SimpleRenderStateEncode; do
    printf '#define SYM_D3D_%s 0\n#define HAS_D3D_%s 0\n' "$name" "$name"
done > "$tmp/image_symbols.h"
g++ -std=c++20 -march=x86-64-v2 -O1 -ffunction-sections -fdata-sections \
    -Iruntime -I"$tmp" -Iharness -Iharness/compat -DXBE_RAW_VERTICES=1 -DXBE_RENDER_THREAD=1 \
    tests/gpu_state.cpp runtime/gpu/shaders.cpp runtime/gpu/texture.cpp -Wl,--gc-sections -o "$tmp/gpu_state"
"$tmp/gpu_state"
