#define XBE_CHECK_GUEST_ABI
#include "cpu/x86_ops.h"
#include "cpu/abi_check.h"
#include <cassert>
#include <cstdio>
#include <cstring>

struct Event { uint32_t target, mask, delta; bool threw; };
static Event event;
static unsigned records;
static bool fail;
struct GuestException { int value; };
void x86_abi_check_record(uint32_t target, uint32_t mask, uint32_t delta, bool threw) noexcept {
    event = {target, mask, delta, threw}; ++records;
}
static void callee(X86Context& c, uint8_t* base) {
    c.eax ^= 17; c.ecx ^= 23; c.edx ^= 31;
    c.ebx ^= 1; c.esi ^= 2; c.edi ^= 4; c.ebp ^= 8;
    c.esp += 20; base[0] ^= 0x5A;
    if (fail) throw GuestException{47};
}
static X86Func* table[] = {callee};
X86Func* const* x86_icall_table = table;
uint32_t x86_icall_lo = 0x1000, x86_icall_count = 1;
void x86_icall(X86Context& c, uint8_t* b, uint32_t target) {
    c.last_icall = target; callee(c, b);
}
void x86_icall_miss(X86Context& c, uint8_t* b, uint32_t target, uint64_t* site) {
    const intptr_t d = intptr_t(&callee) - intptr_t(&x86_icall_miss);
    assert(d && d == int32_t(d));
    *site = uint64_t(target) << 32 | uint32_t(d);
    x86_icall(c, b, target);
}
int main() {
    unsigned comparisons = 0;
    for (unsigned mode = 0; mode < 4; ++mode)
    for (unsigned throws = 0; throws < 2; ++throws)
    for (unsigned wrap = 0; wrap < 2; ++wrap) {
        X86Context a{}, b{};
        a.esp = wrap ? 0xFFFFFFFCu : 0x10000; b = a;
        uint8_t ma = 0x83, mb = ma;
        uint64_t site = 0;
        const uint32_t target = mode == 1 ? 0xFD000004 : 0x1000;
        if (mode == 3) { X86Context warm{}; uint8_t mem = 0; fail = false; x86_icall_miss(warm, &mem, target, &site); }
        fail = throws; records = 0;
        bool ta = false, tb = false;
        try {
            if (mode < 2) x86_icall_fast_unchecked(a, &ma, target);
            else x86_icall_site_unchecked(a, &ma, target, &site);
        } catch (const GuestException& e) { assert(e.value == 47); ta = true; }
        if (mode == 2) site = 0;
        try {
            if (mode < 2) x86_icall_fast(b, &mb, target);
            else x86_icall_site(b, &mb, target, &site);
        } catch (const GuestException& e) { assert(e.value == 47); tb = true; }
        assert(ta == tb && !std::memcmp(&a, &b, sizeof a) && ma == mb);
        assert(records == 1 && event.target == target && event.mask == 0xE8 && event.delta == 20 && event.threw == bool(throws));
        ++comparisons;
    }
    // Volatile changes are observed without being mistaken for an ABI violation.
    X86Context volatile_ctx{};
    records = 0;
    x86_abi_checked_call(volatile_ctx, 0x2000, [&] {
        volatile_ctx.eax = 1; volatile_ctx.ecx = 2; volatile_ctx.edx = 3;
        volatile_ctx.xmm[0].u[0] = 4; volatile_ctx.esp += 4;
    });
    assert(records == 1 && event.mask == 0 && event.delta == 4 && !event.threw);
    for (unsigned i = 0; i < 4; ++i) {
        X86Context c{};
        uint32_t* regs[] = {&c.ebx, &c.ebp, &c.esi, &c.edi};
        const uint32_t masks[] = {8, 32, 64, 128};
        x86_abi_checked_call(c, 0x2000, [&] { *regs[i] ^= 1; });
        assert(event.mask == masks[i]);
    }
    X86ABICheck<4> counts;
    X86ABICheck<4>::Row changed;
    assert(!counts.Record(0, 0xE8, 999, true, changed));
    assert(!counts.Record(0, 0, 4, false, changed));
    assert(counts.Record(0, 8, 4, false, changed));
    assert(!counts.Record(0, 8, 4, false, changed));
    assert(counts.Record(0, 0, 12, false, changed));
    assert(changed.calls == 5 && changed.returns == 4 && changed.throws == 1);
    assert(changed.nv_bad == 2 && changed.nv_mask == 8 && changed.other_delta == 1);
    assert(changed.delta == 4 && changed.min_delta == 4 && changed.max_delta == 12);
    for (uint32_t i = 1; i <= 4; ++i) counts.Record(i, 0, 4, false, changed);
    assert(counts.Calls() == 9 && counts.Returns() == 8 && counts.Throws() == 1);
    assert(counts.NVBad() == 2 && counts.Targets() == 4 && counts.Dropped() == 1);
    uint64_t stored = 0;
    for (const auto& row : counts.Rows()) stored += row.calls;
    assert(stored + counts.Dropped() == counts.Calls());
    std::printf("ABI checker: %u complete-state dispatch comparisons and bounded collector checks passed\n", comparisons);
}
