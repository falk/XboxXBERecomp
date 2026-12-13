#include "cpu/icall_profile.h"
#include "cpu/x86_ops.h"
#include <cassert>
#include <cstdio>
#include <cstring>

static unsigned records;
void x86_icall_profile_record(uint32_t pc, uint32_t target) {
    assert(pc == 0x123456 && target == 0x654321);
    ++records;
}
static void Callee(X86Context& ctx, uint8_t* base) {
    ctx.eax += 9;
    ctx.esp += 8;
    ctx.last_icall = 0x654321;
    ++base[0];
}
void x86_icall_miss(X86Context& ctx, uint8_t* base, uint32_t target, uint64_t* site) {
    const intptr_t delta = intptr_t(&Callee) - intptr_t(&x86_icall_miss);
    assert(delta && delta == int32_t(delta));
    *site = uint64_t(target) << 32 | uint32_t(delta);
    Callee(ctx, base);
}
int main() {
    X86ICallProfile p(3);
    p.Record(1, 20); p.Record(1, 20); p.Record(1, 21); p.Record(2, 20);
    auto top = p.Top(1);
    assert(top.size() == 1 && top[0].pc == 1 && top[0].target == 20 && top[0].count == 2 && top[0].site_total == 3);
    p.Record(3, 22); // capped: new pairs stop allocating, existing pairs still count
    p.Record(1, 20);
    assert(p.Calls() == 6 && p.Pairs() == 3 && p.Dropped() == 1);
    assert(p.Top(0).empty());
    top = p.Top(100);
    assert(top.size() == 3 && top[0].count == 3 && top[0].site_total == 4);
    assert(top[1].pc == 1 && top[2].pc == 2); // deterministic tie order
    p.Clear();
    assert(p.Calls() == 0 && p.Pairs() == 0 && p.Dropped() == 0 && p.Top(100).empty());
    // A gameplay period is no longer buried by a loading-period heavy hitter.
    for (int i = 0; i < 1000; ++i) p.Record(1, 20);
    p.Clear();
    p.Record(4, 30); p.Record(4, 31); p.Record(4, 31);
    top = p.Top(1);
    assert(top[0].pc == 4 && top[0].target == 31 && top[0].count == 2 && top[0].site_total == 3);
    X86ICallProfile other;
    assert(other.Calls() == 0 && other.Top(100).empty());
    X86Context a{}, b{};
    a.esp = b.esp = 64;
    uint8_t ma[128]{}, mb[128]{};
    uint64_t ca = 0, cb = 0;
    for (int i = 0; i < 2; ++i) { // miss then hit
        x86_icall_site(a, ma, 0x654321, &ca);
        x86_icall_site_profile(b, mb, 0x654321, &cb, 0x123456);
        assert(!std::memcmp(&a, &b, sizeof a) && !std::memcmp(ma, mb, sizeof ma) && ca == cb);
    }
    assert(records == 2);
    std::puts("icall profile: counts, cap, denominators, deterministic top rows, miss/hit guest-state equivalence passed");
}
