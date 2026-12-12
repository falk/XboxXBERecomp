// Standalone regression for overlapping bytes within one MOVS element.
#include "cpu/x86_ops.h"
#include <array>
#include <cassert>
#include <cstdio>

// Keep the width dynamic so sanitizers see any invalid overlapping memcpy.
__attribute__((noinline)) static void Check(unsigned w, unsigned n, int delta, uint32_t df, bool local) {
    std::array<uint8_t, 1024> expected, actual;
    for (unsigned i = 0; i < expected.size(); ++i) expected[i] = uint8_t(i * 37 + i / 7);
    actual = expected;
    uint32_t si = 512, di = si + delta;
    for (unsigned i = 0; i < n; ++i) {
        uint8_t value[4];
        for (unsigned k = 0; k < w; ++k) value[k] = expected[si + k];
        for (unsigned k = 0; k < w; ++k) expected[di + k] = value[k];
        si += df ? -w : w; di += df ? -w : w;
    }
    X86Context ctx{};
    ctx.esi = 512; ctx.edi = 512 + delta; ctx.ecx = n; ctx.df = df;
    if (local) x86_rep_movsl(actual.data(), ctx.edi, ctx.esi, ctx.ecx, ctx.df, w);
    else x86_rep_movs(ctx, actual.data(), w);
    assert(actual == expected && ctx.esi == si && ctx.edi == di && ctx.ecx == 0 && ctx.df == df);
}
int main() {
    unsigned cases = 0;
    for (unsigned w : {1u, 2u, 4u}) for (unsigned n = 0; n <= 32; ++n)
        for (int delta = -3; delta <= 3; ++delta) for (uint32_t df : {0u, 1u})
            for (bool local : {false, true}) { Check(w, n, delta, df, local); ++cases; }
    std::printf("REP MOVS intra-element overlap: %u cases passed\n", cases);
}
