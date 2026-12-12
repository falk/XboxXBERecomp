#include "cpu/x86_ops.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

#define DECL(mode) \
extern "C" void mode##_imp_00011000(X86Context&, uint8_t*); \
extern "C" void mode##_sub_00011100(X86Context&, uint8_t*); \
extern "C" void mode##_sub_00011180(X86Context&, uint8_t*);
DECL(off) DECL(on) DECL(fixed_off) DECL(fixed_on) DECL(profile)
#undef DECL

namespace {
std::array<X86Func*, 0x300> table;
bool override_enabled, throw_enabled;
unsigned records;
struct Thrown {};
struct Version { X86Func *caller, *expected, *alternate; };
#define VER(mode) Version{mode##_imp_00011000, mode##_sub_00011100, mode##_sub_00011180}
const Version baseline = VER(off), guarded = VER(on), fixed_baseline = VER(fixed_off), fixed_guarded = VER(fixed_on), profiled = VER(profile);
#undef VER
void Install(const Version& v) { table.fill(nullptr); table[0x100] = v.expected; table[0x180] = v.alternate; }
}
X86Func* const* x86_icall_table = table.data();
uint32_t x86_icall_lo = 0x11000, x86_icall_count = uint32_t(table.size());
void FixtureOverride(X86Context& ctx) {
    if (!override_enabled) return;
    ctx.ebx ^= 0x13579;
    ctx.xmm[0].u[0] ^= 0x76543210;
    ctx.esp += 4; // deliberately different cleanup from the decoded guest leaf
    if (throw_enabled) throw Thrown{};
}
void x86_icall_profile_record(uint32_t pc, uint32_t target) {
    assert(pc >= 0x11000 && pc < 0x11100);
    assert(target == 0x11100 || target == 0x11180 || target == 0xFD000004);
    ++records;
}
void x86_icall(X86Context& ctx, uint8_t* base, uint32_t target) {
    ctx.last_icall = target;
    const uint32_t i = target - x86_icall_lo;
    if (i < table.size() && table[i]) table[i](ctx, base);
    else {
        assert(target == 0xFD000004); // host-thunk fallback
        ctx.eax ^= 0xC0FFEE;
        ctx.ebx += 17;
        ctx.esp += 8;
        ctx.xmm[0].u[3] = 0xBADBEEF;
    }
}
void x86_icall_miss(X86Context& ctx, uint8_t* base, uint32_t target, uint64_t* site) {
    const uint32_t i = target - x86_icall_lo;
    if (i < table.size() && table[i]) {
        const intptr_t d = intptr_t(table[i]) - intptr_t(&x86_icall_miss);
        assert(d && d == int32_t(d));
        *site = uint64_t(target) << 32 | uint32_t(d);
        ctx.last_icall = target;
        table[i](ctx, base);
    } else x86_icall(ctx, base, target);
}
void x86_kernel(X86Context&, uint8_t*, uint32_t) { std::abort(); }

int main() {
    std::mt19937 rng(0xA57);
    unsigned comparisons = 0;
    for (int c = 0; c < 3000; ++c) {
        X86Context initial{};
        initial.eax = rng(); initial.ebx = rng(); initial.ecx = rng(); initial.edx = rng();
        initial.esi = rng(); initial.edi = rng(); initial.ebp = rng(); initial.esp = 0x18000;
        initial.last_icall = rng();
        for (auto& x : initial.xmm) for (auto& w : x.u) w = rng();
        std::vector<uint8_t> start(0x20000, 0xA5);
        uint8_t* base = start.data();
        const uint32_t target = std::array<uint32_t,3>{0x11100,0x11180,0xFD000004}[c % 3];
        X86_MEM32(0x13000) = target;
        for (uint32_t at = 0x14000; at < 0x14010; at += 4) X86_MEM32(at) = rng();
        for (int mode = 0; mode < 4; ++mode) {
            const bool fixed = mode >= 2;
            const Version& a = fixed ? fixed_baseline : baseline;
            const Version& b = mode == 1 ? profiled : (fixed ? fixed_guarded : guarded);
            override_enabled = fixed;
            throw_enabled = mode == 3;
            auto ma = start, mb = start;
            X86Context ca = initial, cb = initial;
            bool ta = false, tb = false;
            Install(a);
            try { a.caller(ca, ma.data()); } catch (const Thrown&) { ta = true; }
            Install(b);
            records = 0;
            try { b.caller(cb, mb.data()); } catch (const Thrown&) { tb = true; }
            assert(records == (mode == 1 ? 1u : 0u));
            if (ta != tb || std::memcmp(&ca, &cb, sizeof ca) || ma != mb) {
                std::fprintf(stderr,"guard mismatch case %d mode %d target %x exceptions %d/%d\n",c,mode,target,ta,tb);
                const auto* wa = reinterpret_cast<const uint32_t*>(&ca);
                const auto* wb = reinterpret_cast<const uint32_t*>(&cb);
                for (size_t i = 0; i < sizeof ca/4; ++i) if (wa[i] != wb[i])
                    std::fprintf(stderr,"ctx[%zu] %08x != %08x\n",i,wa[i],wb[i]);
                std::abort();
            }
            if (!tb) assert(cb.esp == initial.esp + 4);
            assert(cb.last_icall == target);
            ++comparisons;
        }
    }
    std::printf("guarded calls: %u generated-code comparisons passed (hit/miss, NV/XMM clobber, cleanup, host override, exception, profiling)\n", comparisons);
}
