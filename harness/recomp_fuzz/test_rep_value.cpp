#include "cpu/x86_ops.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>

// Byte accesses through volatile pointers force the oracle to read an entire
// x86 element before writing it, including overlaps within one element.
static void Oracle(uint8_t* base, uint32_t& di, uint32_t& si, uint32_t& cx, uint32_t df, unsigned w) {
    volatile uint8_t* mem = base;
    while (cx) {
        uint8_t element[4];
        for (unsigned k = 0; k < w; ++k) element[k] = mem[uint64_t(si) + k];
        for (unsigned k = 0; k < w; ++k) mem[uint64_t(di) + k] = element[k];
        si += df ? -w : w;
        di += df ? -w : w;
        --cx;
    }
}

__attribute__((noinline)) static X86RepMovsResult OutOfLine(
    uint8_t* base, uint32_t di, uint32_t si, uint32_t cx, uint32_t df, uint32_t w, bool small) {
    return small ? x86_rep_movsv_small(base, di, si, cx, df, w) : x86_rep_movsv(base, di, si, cx, df, w);
}

template<unsigned N, unsigned W> static void Cases(size_t& cases) {
    for (uint32_t df : {0u, 1u, 0x80000000u})
        for (int shift = -68; shift <= 68; ++shift)
            for (unsigned align = 0; align < 4; ++align) {
                std::array<uint8_t, 2048> seed;
                for (size_t i = 0; i < seed.size(); ++i) seed[i] = uint8_t(i * 37 + i / 7);
                auto expected = seed;
                uint32_t es = 768 + align, ed = es + shift, ec = N;
                Oracle(expected.data(), ed, es, ec, df, W);
                for (unsigned mode = 0; mode < 8; ++mode) {
                    auto actual = seed;
                    uint32_t si = 768 + align, di = si + shift, cx = N;
                    // Prevent constant propagation to also exercise delegation.
                    if (mode == 1) { volatile uint32_t runtime_count = N; cx = runtime_count; }
                    if (mode < 2) x86_rep_movsl_small(actual.data(), di, si, cx, df, W);
                    else if (mode == 2) x86_rep_movsl(actual.data(), di, si, cx, df, W);
                    else if (mode == 3) {
                        X86Context ctx{}; ctx.esi = si; ctx.edi = di; ctx.ecx = cx; ctx.df = df;
                        x86_rep_movs(ctx, actual.data(), W);
                        si = ctx.esi; di = ctx.edi; cx = ctx.ecx;
                    } else {
                        auto result = mode & 1 ? OutOfLine(actual.data(), di, si, cx, df, W, mode >= 6)
                            : mode < 6 ? x86_rep_movsv(actual.data(), di, si, cx, df, W)
                                       : x86_rep_movsv_small(actual.data(), di, si, cx, df, W);
                        di = result.edi; si = result.esi; cx = 0;
                    }
                    assert(actual == expected && si == es && di == ed && cx == ec);
                    ++cases;
                }
            }
}
template<unsigned N> static void Widths(size_t& n) { Cases<N, 1>(n); Cases<N, 2>(n); Cases<N, 4>(n); }

// Sparse 4-GB guest space: touch only its first/last pages. No large physical
// allocation; verify actual pointer wrap between copied elements.
template<unsigned W> static void Wrap(uint8_t* base, uint32_t df, bool destination) {
    constexpr uint64_t end = 0x100000000ull;
    std::array<uint8_t, 256> lo, hi;
    for (unsigned i = 0; i < 256; ++i) { lo[i] = uint8_t(i * 37); hi[i] = uint8_t(i * 19); }
    auto init = [&] { std::memcpy(base, lo.data(), 256); std::memcpy(base + end - 256, hi.data(), 256); };
    uint32_t si = df ? W : uint32_t(end - W), di = 128, cx = 3;
    if (destination) std::swap(si, di);
    init();
    Oracle(base, di, si, cx, df, W);
    std::array<uint8_t, 256> elo, ehi;
    std::memcpy(elo.data(), base, 256); std::memcpy(ehi.data(), base + end - 256, 256);
    uint32_t es = si, ed = di;
    init(); si = df ? W : uint32_t(end - W); di = 128; cx = 3;
    if (destination) std::swap(si, di);
    auto result = x86_rep_movsv(base, di, si, cx, df, W);
    di = result.edi; si = result.esi; cx = 0;
    assert(si == es && di == ed && cx == 0);
    assert(!std::memcmp(base, elo.data(), 256) && !std::memcmp(base + end - 256, ehi.data(), 256));
}

template<unsigned W> static void FillWrap(uint8_t* base, uint32_t df) {
    constexpr uint64_t end = 0x100000000ull;
    std::array<uint8_t, 256> lo, hi;
    lo.fill(0x5A); hi.fill(0xA5);
    auto init = [&] { std::memcpy(base, lo.data(), lo.size()); std::memcpy(base + end - hi.size(), hi.data(), hi.size()); };
    init();
    uint32_t di = df ? W : uint32_t(end - W), expected = di;
    volatile uint8_t* bytes = base;
    constexpr uint32_t value = 0xFEEDBEEF;
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned k = 0; k < W; ++k) bytes[uint64_t(expected) + k] = uint8_t(value >> (8*k));
        expected += df ? -W : W;
    }
    std::array<uint8_t, 256> elo, ehi;
    std::memcpy(elo.data(), base, 256); std::memcpy(ehi.data(), base + end - 256, 256);
    init();
    assert(x86_rep_stosv(base, di, 3, value, df, W) == expected);
    assert(!std::memcmp(base, elo.data(), 256) && !std::memcmp(base + end - 256, ehi.data(), 256));
}

static void Fills() {
    size_t cases = 0;
    for (unsigned w : {1u, 2u, 4u}) for (uint32_t n = 0; n < 40; ++n)
      for (uint32_t df : {0u, 1u, 0x80000000u}) for (unsigned align = 0; align < 4; ++align)
      for (uint32_t value : {0u, 0xFFFFFFFFu, 0xFEEDBEEFu, 0x12121212u, 0x00FF00FFu}) {
        std::array<uint8_t, 2048> expected, actual;
        expected.fill(0x5A); actual = expected;
        uint32_t ed = 768 + align;
        volatile uint8_t* bytes = expected.data();
        for (uint32_t i = 0; i < n; ++i) {
            for (unsigned k = 0; k < w; ++k) bytes[uint64_t(ed) + k] = uint8_t(value >> (8*k));
            ed += df ? -w : w;
        }
        auto di = x86_rep_stosv(actual.data(), 768 + align, n, value, df, w);
        assert(di == ed && actual == expected); ++cases;
    }
    std::printf("rep_value STOS: %zu independent fill-oracle cases passed\n", cases);
}
int main() {
    Fills();
    size_t cases = 0;
    Widths<0>(cases); Widths<1>(cases); Widths<2>(cases); Widths<3>(cases);
    Widths<7>(cases); Widths<16>(cases); Widths<17>(cases); Widths<31>(cases); Widths<64>(cases);
    uint32_t si = 0xFFFFFFFFu, di = 0xFFFFFFFFu, cx = 0;
    auto empty = x86_rep_movsv(nullptr, di, si, cx, 1, 4);
    assert(empty.edi == di && empty.esi == si);
    empty = x86_rep_movsv_small(nullptr, di, si, cx, 0, 1);
    assert(empty.edi == di && empty.esi == si);
    assert(x86_rep_stosv(nullptr, di, cx, 0xDEADBEEF, 1, 4) == di);
    assert(si == 0xFFFFFFFFu && di == si && cx == 0);
    auto* base = static_cast<uint8_t*>(mmap(nullptr, 0x100000000ull, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
    assert(base != MAP_FAILED);
    for (uint32_t df : {0u, 1u}) for (bool destination : {false, true}) {
        Wrap<1>(base, df, destination); Wrap<2>(base, df, destination); Wrap<4>(base, df, destination);
    }
    for (uint32_t df : {0u, 1u, 0x80000000u}) {
        FillWrap<1>(base, df); FillWrap<2>(base, df); FillWrap<4>(base, df);
    }
    assert(!munmap(base, 0x100000000ull));
    std::printf("rep_value MOVS: %zu overlap/direction/count cases; null zero-count and 21 sparse MOVS/STOS 4-GB wraps passed\n", cases);
}
