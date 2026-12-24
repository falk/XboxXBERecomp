#!/usr/bin/env bash
# Differential test using SDK stack macros. Set AARCH64=1 for devkitA64 + qemu.
set -euo pipefail
cd "$(dirname "$0")/../.."
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
rustc --edition=2021 --test tools/recomp/stack_fold.rs -o "$d/tests"
"$d/tests"
rustc --edition=2021 -O tools/recomp/stack_fold.rs -o "$d/fold"
cat > "$d/run.inc" <<'CPP'
__attribute__((noinline)) void VERSION(uint8_t* base, uint32_t* regs) {
    uint32_t x86_esp = regs[0], x86_eax = regs[1], x86_ecx = regs[2], x86_edi = regs[3];
    { uint32_t v = (uint32_t)(x86_esp); X86_PUSHL(v); }
    { uint32_t v = (uint32_t)(x86_ecx); X86_PUSHL(v); }
    { uint32_t ea = (uint32_t)(x86_edi + 0x4u); uint8_t* ep = X86_EP(x86_edi, 0x4u); uint32_t v = (uint32_t)(X86_EMEM32(ep)); X86_PUSHL(v); }
    { uint32_t v = X86_MEM32(x86_esp); x86_esp += 4; x86_eax = (uint32_t)(v); }
    { uint32_t t = X86_EMEM32(X86_EP(x86_edi, 0x4u)); X86_PUSHL(0x801u); { x86_ecx ^= t; x86_esp += 4; } }
    { uint32_t v = X86_MEM32(x86_esp); x86_esp += 4; x86_edi = (uint32_t)(v); }
    { uint32_t v = X86_MEM32(x86_esp); x86_esp += 4; x86_ecx = (uint32_t)(v); }
    X86_PUSHL(0x802u); { x86_eax += X86_MEM32(x86_esp); }
    x86_edi = regs[3];
    x86_eax = regs[1];
    { uint32_t ea = (uint32_t)(x86_edi + x86_eax * 4u + 0xFFFFFFFCu); x86_eax = (uint32_t)(X86_MEM32(ea)); }
    { uint32_t v = (uint32_t)(x86_eax); X86_PUSHL(v); }
    { x86_ecx = (uint32_t)(x86_esp); }
    { uint32_t v = X86_MEM32(x86_esp); x86_esp += 4; x86_edi = (uint32_t)(v); }
    regs[0] = x86_esp; regs[1] = x86_eax; regs[2] = x86_ecx; regs[3] = x86_edi;
}
CPP
"$d/fold" --extended --disp-fold "$d/new" "$d/run.inc"
test "$(grep -c 'X86_EMEM32(stack_origin' "$d/new/run.inc")" = 10
grep -q indexed_ptr "$d/new/run.inc"
cat > "$d/check.cpp" <<'CPP'
#include "cpu/x86_ops.h"
#define VERSION original
#include "run.inc"
#undef VERSION
#define VERSION folded
#include "new/run.inc"

static uint32_t state = 123456;
static uint32_t random32() { return state = state * 1664525u + 1013904223u; }
static uint8_t a[131328], b[131328];
static int check() {
    for (unsigned n = 0; n < 100000; ++n) {
        for (unsigned j = 65536; j < 65792; ++j) a[j] = b[j] = random32() >> 24;
        uint32_t sp = 65664 + (n & 31);
        uint32_t x[] = {sp, (random32() & 0xC000000Fu) - 8, random32(), sp - 32 + ((n >> 5) & 63)};
        uint32_t y[] = {x[0], x[1], x[2], x[3]};
        original(a, x);
        folded(b, y);
        for (unsigned j = 0; j < 4; ++j) if (x[j] != y[j]) return 1;
        for (unsigned j = 65536; j < 65792; ++j) if (a[j] != b[j]) return 2;
    }
    return 0;
}
#ifdef FREESTANDING
extern "C" void _start() {
    int result = check();
    asm volatile("mov w0, %w0; mov x8, 93; svc 0" :: "r"(result) : "x0", "x8", "memory");
}
#else
int main() { return check(); }
#endif
CPP
flags=(-std=gnu++20 -O2 -fno-strict-aliasing -Iruntime "$d/check.cpp" -o "$d/test")
if [[ ${AARCH64:-0} == 1 ]]; then
    root=${DEVKITPRO:?}/devkitA64
    inc=$root/aarch64-none-elf/include
    cxx=$inc/c++/$("$root/bin/aarch64-none-elf-gcc" -dumpversion)
    clang++ --target=aarch64-none-elf -mcpu=cortex-a57 -nostdinc++ -fno-builtin -nostdlib -fuse-ld=lld \
        -DFREESTANDING -isystem "$cxx" -isystem "$cxx/aarch64-none-elf" -isystem "$inc" "${flags[@]}"
    qemu-aarch64 "$d/test"
else
    "${CXX:-c++}" "${flags[@]}"
    "$d/test"
fi
echo "100000 differential cases passed"
