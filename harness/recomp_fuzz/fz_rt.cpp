// Differential fuzzer for recompiled functions. Runs each __imp__ body on a deterministic random context and lazily
// generated guest memory, with every callee (sub_X, x86_icall, x86_kernel, hooks) replaced by a recorder, and prints
// one digest per (function, trial): final context, guest pages that changed, and the hashed sequence of calls with the
// full register state at each. Two builds of the same driver over old and new generated code must print the same
// lines. Usage: fz <out> [trials] [first] [count]   env FZ_TIMEOUT_MS (default 300)
//
// With summaries (gen_stubs.py's third argument) a call to a summarised function records only what its caller must
// pass (the registers the callee may read or may leave as they were, esp, the flags it reads, the x87 state if it
// touches it) and changes only what it may change (always the registers it must write, esp by its known change); the
// final digest leaves out the flags, which nothing reads after a return. FZ_SUMCHECK=1 checks the summaries of the
// functions themselves instead: each trial runs twice, the second time with everything the summary says the function
// does not read changed (its return address too), and the outcome, calls, memory and the registers must agree as the summary says.
#include <csetjmp>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstddef>
#include <cstdint>
#include <string>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <unistd.h>

#include "cpu/x86_ops.h"
#include "fz.h"

// Profiling observes only host-side counters, not guest state or call semantics.
void x86_icall_profile_record(uint32_t, uint32_t) {}

namespace {
// Guest memory: 4 GB of one shared memory file at g_base, with its last kWrap bytes mapped again below g_base and its
// first kWrap bytes again above g_base + 4 GB, so an address computed in 64 bits (disp_fold's X86_EP) that passes 0 or
// 4 GB reaches the same byte as the 32 bit address the guest means. Pages are numbered by guest address.
// Beyond both lies kGuard of nothing, so a stack or index that runs away as a host address (host_stack) faults there
// and not in the fuzzer's own memory.
constexpr uint64_t kFour = 1ull << 32, kWrap = 1ull << 17, kGuard = 1ull << 32;
int g_memfd = -1;
constexpr size_t kMaxPages = 8192;
constexpr uint32_t kBudget = 4096;
enum Outcome { kReturn = 0, kTrap = 1, kBudgetOut = 2, kTimeout = 3, kMemLimit = 4, kFault = 5, kThrown = 6 };

uint8_t* g_base;
uint64_t g_seed;
uint64_t g_pages[kMaxPages];
size_t g_npages;
sigjmp_buf g_jmp;
uint64_t g_trace;
uint32_t g_calls;
uint64_t g_tsc;
uint32_t g_trap_va;
bool g_dump;
bool g_sumcheck;  // FZ_SUMCHECK
bool g_guessed;   // a recorder guessed how much its callee pops

void DumpCtx(const char* tag, const X86Context& c) {
    std::fprintf(stderr, "%s eax %08X ecx %08X edx %08X ebx %08X esp %08X ebp %08X esi %08X edi %08X flags %u%u%u%u%u top %u fsw %04X\n", tag, c.eax, c.ecx, c.edx, c.ebx, c.esp, c.ebp, c.esi, c.edi, c.cf, c.zf, c.sf, c.of, c.pf, c.top, c.fsw);
    std::fprintf(stderr, "  df %u xflags %08X fcw %04X mxcsr %08X fs %08X st", c.df, c.xflags, c.fcw, c.mxcsr, c.fs_base);
    for (int i = 0; i < 8; i++) {
        uint64_t u;
        std::memcpy(&u, &c.st[i], 8);
        std::fprintf(stderr, " %016llX", (unsigned long long)u);
    }
    std::fprintf(stderr, "\n");
    for (int i = 0; i < 8; i++) std::fprintf(stderr, "  xmm%d %08X %08X %08X %08X  mm%d %016llX st%d %a\n", i, c.xmm[i].u[0], c.xmm[i].u[1], c.xmm[i].u[2], c.xmm[i].u[3], i, (unsigned long long)c.mm[i], i, c.st[i]);
}

inline uint64_t Mix(uint64_t z) {
    z += 0x9E3779B97F4A7C15ull;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

uint32_t Word0(uint64_t h) {
    uint32_t r = uint32_t(h), sel = uint32_t(h >> 32) & 15;
    if (sel < 6) return r & 0x3F;
    if (sel < 8) return 0;
    if (sel < 11) {
        float f = float(int32_t(r % 2001) - 1000) / 10.0f;
        uint32_t u;
        std::memcpy(&u, &f, 4);
        return u;
    }
    if (sel < 13) {
        uint32_t a = 0x00100000u + (r & 0x00FFFFFCu);
        // the summary check: no pointer to the stack below the entry esp (the frame of the function and its callees,
        // which a valid program never stores through but by esp; the summaries assume it, summary.cpp)
        if (g_sumcheck && a >= 0x00DF0000u && a < 0x00E01000u) a += 0x00020000u;
        return a;
    }
    if (sel == 13) return r & 0xFFFF;
    return r;
}

// The host's default NaN: the only NaN the inputs hold. With two NaN operands the result is the first one's, and C++
// leaves the operand order of a commutative operation to the compiler, so payload differences between NaNs would make
// two correct builds disagree; NaNs the game computes are all the default one.
#if defined(__aarch64__)
constexpr uint32_t kNaN = 0x7FC00000u;
#else
constexpr uint32_t kNaN = 0xFFC00000u;
#endif
uint32_t Canon(uint32_t w) {
    if (((w >> 23) & 0xFF) == 0xFF && (w & 0x7FFFFF)) return kNaN;
    if (((w >> 20) & 0x7FF) == 0x7FF) w &= ~(1u << 20);  // nor the high half of a double NaN
    return w;
}

uint32_t Word(uint64_t h) { return Canon(Word0(h)); }

uint32_t InitWord(uint64_t addr) { return Word(Mix(g_seed ^ (addr * 0x9E3779B97F4A7C15ull))); }

void FillPage(uint64_t page, uint32_t* p) {
    for (unsigned i = 0; i < 1024; i++) p[i] = InitWord(page * 4096 + i * 4);
}

// every view of a guest page
void Protect(uint64_t page, int prot) {
    uint64_t off = page * 4096;
    mprotect(g_base + off, 4096, prot);
    if (off < kWrap) mprotect(g_base + kFour + off, 4096, prot);
    if (off >= kFour - kWrap) mprotect(g_base + off - kFour, 4096, prot);
}

void OnSegv(int, siginfo_t* si, void*) {
    uint8_t* a = static_cast<uint8_t*>(si->si_addr);
    if (g_base && a >= g_base - kWrap && a < g_base + kFour + kWrap) {
        uint64_t page = (uint64_t(a - g_base) & (kFour - 1)) >> 12;
        if (g_npages >= kMaxPages) siglongjmp(g_jmp, kMemLimit);
        uint8_t* p = g_base + page * 4096;
        g_pages[g_npages++] = page;  // recorded first, so a reset finds it whatever interrupts the fill
        Protect(page, PROT_READ | PROT_WRITE);
        FillPage(page, reinterpret_cast<uint32_t*>(p));
        return;
    }
    siglongjmp(g_jmp, kFault);
}

void OnAlarm(int) { siglongjmp(g_jmp, kTimeout); }

// the context up to the runtime owned fields
constexpr size_t kCtxBytes = offsetof(X86Context, thread_handle);

uint64_t HashBytes(uint64_t h, const void* p, size_t n) {
    const uint8_t* b = static_cast<const uint8_t*>(p);
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t w;
        std::memcpy(&w, b + i, 8);
        h = Mix(h ^ w);
    }
    for (; i < n; i++) h = Mix(h ^ b[i]);
    return h;
}

void Record(uint32_t what, X86Context& ctx, bool uses_ctx = true) {
    if (g_dump) { char t[32]; std::snprintf(t, sizeof t, "call %08X", what); DumpCtx(t, ctx); }
    g_trace = Mix(g_trace ^ what);
    // a trap (the runtime stops) and an ignored privileged instruction read no register; the summary check changes
    // what the function does not read, which is still in ctx there
    if (uses_ctx || !g_sumcheck) g_trace = HashBytes(g_trace, &ctx, kCtxBytes);
    if (++g_calls > kBudget) siglongjmp(g_jmp, kBudgetOut);
}

const FzSum* FindSum(uint32_t va) {
    size_t lo = 0, hi = fz_nsums;
    while (lo < hi) {
        size_t m = (lo + hi) / 2;
        if (fz_sums[m].va < va) lo = m + 1;
        else hi = m;
    }
    return lo < fz_nsums && fz_sums[lo].va == va ? &fz_sums[lo] : nullptr;
}

constexpr uint32_t kX87Bit = 1u << 24;

// what a call to a summarised function hands it
void RecordSum(uint32_t what, X86Context& ctx, const FzSum& s) {
    if (g_dump) { char t[40]; std::snprintf(t, sizeof t, "call %08X (summary)", what); DumpCtx(t, ctx); }
    // what it may use; a register it only keeps (may write, need not) is passed as well, but the summary check
    // (FZ_SUMCHECK) changes what the caller does not read, which may reach such a callee unused
    uint32_t pass = g_sumcheck ? s.reads : s.reads | (s.writes & ~s.must);
    g_trace = Mix(g_trace ^ what ^ 0x5000000000ull);
    const uint32_t* gpr = &ctx.eax;
    for (int g = 0; g < 8; g++)
        if (g == 4 || (pass & (1u << g))) g_trace = Mix(g_trace ^ (uint64_t(g) << 32) ^ gpr[g]);
    const uint32_t* fl = &ctx.cf;
    for (int f = 0; f < 5; f++)
        if (s.flags & (1u << f)) g_trace = Mix(g_trace ^ (uint64_t(f + 8) << 32) ^ fl[f]);
    for (int i = 0; i < 8; i++) {
        if (pass & (1u << (8 + i))) g_trace = HashBytes(g_trace ^ (16 + i), &ctx.xmm[i], 16);
        if (pass & (1u << (16 + i))) g_trace = HashBytes(g_trace ^ (32 + i), &ctx.mm[i], 8);
    }
    if (pass & kX87Bit) {
        g_trace = HashBytes(g_trace, ctx.st, sizeof ctx.st);
        g_trace = Mix(g_trace ^ ctx.top ^ (uint64_t(ctx.fcw) << 8) ^ (uint64_t(ctx.fsw) << 24));
    }
    g_trace = Mix(g_trace ^ ctx.df ^ (uint64_t(ctx.xflags) << 1) ^ (uint64_t(ctx.mxcsr) << 32));
    if (++g_calls > kBudget) siglongjmp(g_jmp, kBudgetOut);
}

// the x87 state a callee may leave: a result pushed, a pop, a slot changed, the control word changed
void CalleeX87(X86Context& ctx, uint64_t h) {
    switch ((h >> 7) % 8) {
        case 0: case 1: break;
        case 2: case 3: ctx.top = (ctx.top - 1) & 7; ctx.st[ctx.top] = double(int64_t(Mix(h + 3) % 20001) - 10000) / 64.0; break;
        case 4: ctx.top = (ctx.top + 1) & 7; break;
        case 5: ctx.st[(ctx.top + 3) & 7] = double(int64_t(Mix(h + 5) % 20001) - 10000) / 32.0; break;
        case 6: {
            static const uint16_t cws[] = {0x27F, 0x7F, 0x37F, 0xC7F, 0x67F, 0x47F};
            ctx.fcw = cws[(h >> 11) % 6];
            ctx.top = (ctx.top - 1) & 7;
            ctx.st[ctx.top] = double(int64_t(Mix(h + 13) % 20001) - 10000) / 16.0;
            break;
        }
        default: ctx.fsw ^= uint16_t(h >> 20) & 0x4700; break;
    }
}

void ThrowNowAndThen(X86Context& ctx, uint64_t h) {
    // now and then a C++ catch continuation is thrown through the caller, with an esp above or below its frame
    if ((Mix(h + 9) & 31) == 0) {
        uint32_t esp = ctx.esp + ((Mix(h + 10) & 1) ? 0x40u : uint32_t(-0x40));
        throw X86Resume{0x00ABC000u ^ uint32_t(Mix(h + 11) & 0xFFF), esp};
    }
}

// a summarised callee: changes only what it may, always what it must, esp by its known change
void CalleeSum(X86Context& ctx, const FzSum& s) {
    uint64_t h = Mix(g_trace);
    // (the summary check pops what the callee's rets pop, else only the return address: a ret reached with esp
    // elsewhere is not a run the summaries cover)
    g_guessed |= !s.esp_known && s.ret < 0;
    ctx.esp += s.esp_known  ? uint32_t(s.esp)
               : g_sumcheck ? uint32_t(s.ret >= 0 ? s.ret : 4)
                            : 4 + 4 * uint32_t(Mix(h + 7) & 3);
    auto may = [&](int bit, uint64_t k) { return (s.writes & (1u << bit)) && ((s.must & (1u << bit)) || (Mix(h + k) & 1)); };
    uint32_t* gpr = &ctx.eax;
    for (int g = 0; g < 8; g++)
        if (g != 4 && may(g, 100 + g)) gpr[g] = Word(Mix(h + 1 + g));
    for (int i = 0; i < 8; i++) {
        if (may(8 + i, 120 + i))
            for (int l = 0; l < 4; l++) ctx.xmm[i].u[l] = Word(Mix(h + 16 + uint64_t(i) * 4 + uint64_t(l)));
        if (may(16 + i, 140 + i)) ctx.mm[i] = Mix(h + 64 + uint64_t(i));
    }
    if (s.writes & kX87Bit) CalleeX87(ctx, Mix(h + 200));
    // a function can only raise through an indirect, kernel or unanalysed call, each of which reads everything: what it
    // does not read it has set itself before the throw, so the caller's value is gone there too (and need not be in ctx)
    if ((Mix(h + 9) & 31) == 0) {
        for (int g = 0; g < 8; g++)
            if (g != 4 && !(s.reads & (1u << g))) gpr[g] = Word(Mix(h + 300 + g));
        uint32_t* fl = &ctx.cf;
        for (int f = 0; f < 5; f++)
            if (!(s.flags & (1u << f))) fl[f] = uint32_t(Mix(h + 310 + f) & 1);
        for (int i = 0; i < 8; i++) {
            if (!(s.reads & (1u << (8 + i))))
                for (int l = 0; l < 4; l++) ctx.xmm[i].u[l] = Word(Mix(h + 320 + uint64_t(i) * 4 + uint64_t(l)));
            if (!(s.reads & (1u << (16 + i)))) ctx.mm[i] = Mix(h + 360 + uint64_t(i));
        }
        if (!(s.reads & kX87Bit)) {
            for (int i = 0; i < 8; i++) ctx.st[i] = double(int64_t(Mix(h + 370 + uint64_t(i)) % 20001) - 10000) / 4.0;
            ctx.top = uint32_t(Mix(h + 380)) & 7;
            ctx.fcw = 0x27F;
            ctx.fsw = 0;
        }
    }
    ThrowNowAndThen(ctx, h);
}

// a callee: pops its return address and leaves eax, ecx, edx and the SSE and MMX registers as functions of the trace
void Callee(X86Context& ctx) {
    uint64_t h = Mix(g_trace);
    // a callee may leave anything in every register; it pops its return address and 0 to 3 stdcall arguments
    g_guessed = true;
    ctx.esp += g_sumcheck ? 4 : 4 + 4 * uint32_t(Mix(h + 7) & 3);
    ctx.eax = Word(h);
    ctx.ecx = Word(Mix(h + 1));
    ctx.edx = Word(Mix(h + 2));
    ctx.ebx = Word(Mix(h + 3));
    ctx.ebp = Word(Mix(h + 4));
    ctx.esi = Word(Mix(h + 5));
    ctx.edi = Word(Mix(h + 6));
    for (int i = 0; i < 8; i++) {
        for (int l = 0; l < 4; l++) ctx.xmm[i].u[l] = Word(Mix(h + 16 + uint64_t(i) * 4 + uint64_t(l)));
        ctx.mm[i] = Mix(h + 64 + uint64_t(i));
    }
    if (fz_nsums) CalleeX87(ctx, Mix(h + 200));  // with summaries the x87 state is exercised too
    ThrowNowAndThen(ctx, h);
}

void Reset() {
    for (size_t i = 0; i < g_npages; i++) {
        fallocate(g_memfd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off_t(g_pages[i] * 4096), 4096);
        Protect(g_pages[i], PROT_NONE);
    }
    g_npages = 0;
}

uint64_t MemDigest() {
    // pages whose content differs from the generated content, in address order
    uint64_t sorted[kMaxPages];
    std::memcpy(sorted, g_pages, g_npages * 8);
    for (size_t i = 1; i < g_npages; i++)
        for (size_t j = i; j > 0 && sorted[j - 1] > sorted[j]; j--) std::swap(sorted[j - 1], sorted[j]);
    static uint32_t init[1024];
    uint64_t h = 0;
    for (size_t i = 0; i < g_npages; i++) {
        uint8_t* p = g_base + sorted[i] * 4096;
        FillPage(sorted[i], init);
        if (std::memcmp(p, init, 4096) == 0) continue;
        if (g_dump)
            for (int w = 0; w < 1024; w++)
                if (std::memcmp(p + w * 4, &init[w], 4)) {
                    uint32_t v;
                    std::memcpy(&v, p + w * 4, 4);
                    std::fprintf(stderr, "  mem %08llX = %08X (was %08X)\n", (unsigned long long)(sorted[i] * 4096 + w * 4), v, init[w]);
                }
        h = Mix(h ^ sorted[i]);
        h = HashBytes(h, p, 4096);
    }
    return h;
}

void InitCtx(X86Context& ctx, uint64_t s) {
    std::memset(&ctx, 0, sizeof(ctx));
    auto r = [&](int k) { return Mix(s * 31 + uint64_t(k)); };
    uint32_t* gpr = &ctx.eax;
    for (int i = 0; i < 8; i++) gpr[i] = Word(r(i));
    // The summary check changes the return address: its stack is where the pointers Word makes hardly ever reach, so only
    // one made from esp finds it.
    ctx.esp = (g_sumcheck ? 0x70E00000u : 0x00E00000u) + (uint32_t(r(20)) & 0xFFC);
    ctx.cf = r(21) & 1;
    ctx.zf = r(22) & 1;
    ctx.sf = r(23) & 1;
    ctx.of = r(24) & 1;
    ctx.pf = r(25) & 1;
    ctx.fs_base = 0x00D00000u;
    ctx.fcw = 0x027F;
    ctx.mxcsr = 0x1F80;
    for (int i = 0; i < 8; i++) ctx.st[i] = double(int64_t(r(30 + i) % 20001) - 10000) / 100.0;
    for (int i = 0; i < 8; i++) ctx.mm[i] = r(40 + i);
    for (int i = 0; i < 8; i++)
        for (int l = 0; l < 4; l++) {
            uint64_t h = r(50 + i * 4 + l);
            uint32_t sel = uint32_t(h >> 40) & 31;
            float f;
            if (sel == 0) { uint32_t nan = kNaN; std::memcpy(&f, &nan, 4); }
            else if (sel == 1) f = -0.0f;
            else if (sel == 2) f = __builtin_inff();
            else if (sel == 3) f = 1e-40f;
            else if (sel == 4) f = 0.0f;
            else f = float(int32_t(uint32_t(h) % 20001) - 10000) / 100.0f;
            std::memcpy(&ctx.xmm[i].u[l], &f, 4);
            if (sel == 5) ctx.xmm[i].u[l] = Word(h);
        }
}
struct Trial {
    int outcome = 0;
    X86Context init, end;
    uint64_t trace = 0, mem = 0, thrown = 0;
    bool guessed = false;  // see g_guessed
};

// what the summary says the function does not read, changed (FZ_SUMCHECK)
void Perturb(X86Context& ctx, const FzSum& s, uint64_t k) {
    uint32_t* gpr = &ctx.eax;
    for (int g = 0; g < 8; g++)
        if (g != 4 && !(s.reads & (1u << g))) gpr[g] = Word(Mix(k + g)) ^ 0x10000000u;
    // the flags stay: a call hands its callee ctx's flags as they are (normal calls never save them), so the entry flags
    // reach every callee whatever the function itself reads (flag liveness is checked against the base build instead)
    for (int i = 0; i < 8; i++) {
        if (!(s.reads & (1u << (8 + i))))
            for (int l = 0; l < 4; l++) ctx.xmm[i].u[l] = Word(Mix(k + 16 + uint64_t(i) * 4 + uint64_t(l))) ^ 0x1000u;
        if (!(s.reads & (1u << (16 + i)))) ctx.mm[i] = Mix(k + 64 + uint64_t(i));
    }
    if (!(s.reads & kX87Bit)) {
        for (int i = 0; i < 8; i++) ctx.st[i] = double(int64_t(Mix(k + 80 + uint64_t(i)) % 20001) - 10000) / 8.0;
        ctx.top = uint32_t(Mix(k + 90)) & 7;
        ctx.fcw = 0x7F;
        ctx.fsw = uint16_t(Mix(k + 91)) & 0x4700;
    }
}

}  // namespace

// no dispatch table: every indirect call takes x86_icall, the recorder
// the dispatch table of the fast path: each function's recorder at its guest address (the slow path records the same)
X86Func* const* x86_icall_table = nullptr;
uint32_t x86_icall_lo = 0, x86_icall_count = 0;
static void BuildIcallTable() {
    uint32_t lo = ~0u, hi = 0;
    for (const FzEntry* e = fz_stubs; e->fn; e++) {
        if (e->va >= 0xFFFF0000u) continue;
        lo = e->va < lo ? e->va : lo;
        hi = e->va > hi ? e->va : hi;
    }
    auto* t = static_cast<X86Func**>(std::calloc(hi - lo + 1, sizeof(X86Func*)));
    for (const FzEntry* e = fz_stubs; e->fn; e++)
        if (e->va >= lo && e->va <= hi) t[e->va - lo] = e->fn;
    x86_icall_table = t;
    x86_icall_lo = lo;
    x86_icall_count = hi - lo + 1;
}

// icall_cache misses: the dispatch table as in the runtime (cpu/dispatch.cpp)
void x86_icall_miss(X86Context& ctx, uint8_t* base, uint32_t target, uint64_t* site) {
#ifdef X86_ICALL_STATS
    X86_ICALL_COUNT(1);
    if (*site) X86_ICALL_COUNT(2);
    if (!(x86_icall_stats[1] & 0x3FFFF)) x86_icall_report();
#endif
    uint32_t i = target - x86_icall_lo;
    if (i < x86_icall_count) {
        uintptr_t f = reinterpret_cast<uintptr_t>(x86_icall_table[i]);
        if (f && !(f & 1)) {
            intptr_t d = intptr_t(f) - intptr_t(reinterpret_cast<uintptr_t>(&x86_icall_miss));
            if (d && d == intptr_t(int32_t(d)))
                __atomic_store_n(site, uint64_t(target) << 32 | uint32_t(int32_t(d)), __ATOMIC_RELAXED);
            ctx.last_icall = target;
            reinterpret_cast<X86Func*>(f)(ctx, base);
            return;
        }
    }
    x86_icall(ctx, base, target);
}

void fz_stub(uint32_t callee, X86Context& ctx, uint8_t*) {
    if (const FzSum* s = FindSum(callee)) {
        RecordSum(callee, ctx, *s);
        CalleeSum(ctx, *s);
        return;
    }
    Record(callee, ctx);
    Callee(ctx);
}

uint32_t fz_hook(int id, X86Context& ctx, uint8_t*) {
    Record(0xFC000000u + uint32_t(id), ctx);
    return uint32_t(Mix(g_trace));
}

void x86_icall(X86Context& ctx, uint8_t*, uint32_t target) {
    Record(target, ctx);  // as the recorder the fast path reaches through the table
    Callee(ctx);
}
void x86_kernel(X86Context& ctx, uint8_t*, uint32_t ordinal) {
    Record(0xFA000000u + ordinal, ctx);
    Callee(ctx);
}
void x86_resume(X86Context& ctx, uint8_t*, const X86Resume& r) {
    Record(0xF9000000u ^ r.target, ctx);
    siglongjmp(g_jmp, kTrap);
}
void x86_resume_in(X86Context& ctx, uint8_t* base, X86Resume r, uint32_t) { x86_resume(ctx, base, r); }
[[noreturn]] void x86_trap(X86Context& ctx, uint32_t va, const char*) {
    Record(0xF8000000u ^ va, ctx, false);
    g_trap_va = va;
    siglongjmp(g_jmp, kTrap);
}
void x86_priv(X86Context& ctx, uint32_t va, const char*) { Record(0xF7000000u ^ va, ctx, false); }
void x86_debug_service(X86Context& ctx) { Record(0xF4000000u, ctx); }
uint32_t x86_trace(X86Context& ctx, uint32_t va, uint32_t ret) {
    Record(0xF6000000u ^ va, ctx);
    return ret ? ret : 1;
}
uint64_t x86_rdtsc() { return g_tsc += 1000; }
void x86_cpuid(X86Context& ctx) {
    Record(0xF5000000u, ctx, false);  // cpuid reads eax and ecx
    if (g_sumcheck) g_trace = Mix(g_trace ^ ctx.eax ^ (uint64_t(ctx.ecx) << 32));
    switch (ctx.eax) {
        case 0: ctx.eax = 2; ctx.ebx = 0x756E6547; ctx.edx = 0x49656E69; ctx.ecx = 0x6C65746E; break;
        case 1: ctx.eax = 0x0000068A; ctx.ebx = 0; ctx.ecx = 0; ctx.edx = 0x0383F9FF; break;
        default: ctx.eax = ctx.ebx = ctx.ecx = ctx.edx = 0; break;
    }
}

// one run from the trial's context (changed as the summary allows with perturb)
static Trial RunTrial(X86Func* fn, uint64_t s, unsigned timeout_ms, const FzSum* perturb, bool change_pc = false) {
    static Trial r;
    r = Trial{};
    static X86Context ctx alignas(64);
    g_seed = Mix(s ^ 0x5EED);
    InitCtx(ctx, s);
    if (perturb) Perturb(ctx, *perturb, Mix(s ^ 0xBADC0DE));
    r.init = ctx;
    // the return address, changed; the comparison sees the word only if the function wrote it
    x86_u32u* pc = change_pc ? reinterpret_cast<x86_u32u*>(g_base + ctx.esp) : nullptr;
    uint32_t pc_was = 0, pc_now = 0;
    if (pc) {
        pc_was = *pc;
        *pc = pc_now = pc_was ^ 0x00105A5Cu;
    }
    g_trace = 0;
    g_calls = 0;
    g_guessed = false;
    g_tsc = 0;
    g_trap_va = 0;
    itimerval it{};
    it.it_value.tv_sec = timeout_ms / 1000;
    it.it_value.tv_usec = (timeout_ms % 1000) * 1000;
    volatile int outcome = sigsetjmp(g_jmp, 1);
    if (outcome == 0) {
        setitimer(ITIMER_REAL, &it, nullptr);
        try {
            fn(ctx, g_base);
        } catch (const X86Resume& e) {
            outcome = kThrown;
            r.thrown = (uint64_t(e.target) << 32) | e.esp;
        }
    }
    itimerval zero{};
    setitimer(ITIMER_REAL, &zero, nullptr);
    if (g_dump) DumpCtx("end", ctx);
    r.outcome = outcome;
    r.end = ctx;
    r.trace = g_trace;
    r.guessed = g_guessed;
    if (pc && *pc == pc_now) *pc = pc_was;
    if (outcome != kTimeout && outcome != kMemLimit && outcome != kFault) r.mem = MemDigest();
    Reset();
    return r;
}

// a run and its perturbed twin against the summary: same outcome, calls and memory; at a return each register as the
// summary says (kept: its entry value; read or always written: the same in both; else the same in both, or each its
// own entry value), esp by the known change
static std::string SumCheck(const FzSum& s, const Trial& a, const Trial& b) {
    char buf[160];
    std::string why;
    if (a.outcome != b.outcome) {
        std::snprintf(buf, sizeof buf, "outcome %d/%d", a.outcome, b.outcome);
        return buf;
    }
    if (a.trace != b.trace) why += " calls";
    if (a.mem != b.mem) why += " memory";
    if (a.thrown != b.thrown) why += " thrown";
    // the state at return only for a function that leaves by its own rets: after a tail call the recorder follows the
    // target's summary, which may know less than this function's (a small target is analysed inside its callers)
    if (a.outcome != kReturn || s.ret < 0) return why;
    const uint32_t *ia = &a.init.eax, *ib = &b.init.eax, *ea = &a.end.eax, *eb = &b.end.eax;
    static const char* const names[8] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
    for (int g = 0; g < 8; g++) {
        if (g == 4) continue;
        uint32_t bit = 1u << g;
        bool ok;
        if (!(s.writes & bit)) ok = ea[g] == ia[g] && eb[g] == ib[g];
        else if ((s.reads | s.must) & bit) ok = ea[g] == eb[g];
        else ok = eb[g] == ea[g] || (ea[g] == ia[g] && eb[g] == ib[g]);  // written alike, or kept in both
        if (!ok) {
            std::snprintf(buf, sizeof buf, " %s %08X>%08X/%08X>%08X", names[g], ia[g], ea[g], ib[g], eb[g]);
            why += buf;
        }
    }
    for (int i = 0; i < 8; i++) {
        uint32_t bx = 1u << (8 + i), bm = 1u << (16 + i);
        auto same = [](const void* x, const void* y, size_t n) { return std::memcmp(x, y, n) == 0; };
        bool okx, okm;
        if (!(s.writes & bx)) okx = same(&a.end.xmm[i], &a.init.xmm[i], 16) && same(&b.end.xmm[i], &b.init.xmm[i], 16);
        else if ((s.reads | s.must) & bx) okx = same(&a.end.xmm[i], &b.end.xmm[i], 16);
        else okx = same(&b.end.xmm[i], &a.end.xmm[i], 16) || (same(&a.end.xmm[i], &a.init.xmm[i], 16) && same(&b.end.xmm[i], &b.init.xmm[i], 16));
        if (!(s.writes & bm)) okm = a.end.mm[i] == a.init.mm[i] && b.end.mm[i] == b.init.mm[i];
        else if ((s.reads | s.must) & bm) okm = a.end.mm[i] == b.end.mm[i];
        else okm = b.end.mm[i] == a.end.mm[i] || (a.end.mm[i] == a.init.mm[i] && b.end.mm[i] == b.init.mm[i]);
        if (!okx) why += " xmm" + std::to_string(i);
        if (!okm) why += " mm" + std::to_string(i);
    }
    if (!(s.writes & kX87Bit)) {
        for (const Trial* t : {&a, &b})
            if (std::memcmp(t->end.st, t->init.st, sizeof t->end.st) || t->end.top != t->init.top || t->end.fcw != t->init.fcw ||
                t->end.fsw != t->init.fsw) {
                why += " x87";
                break;
            }
    }
    if (s.esp_known && (a.end.esp != a.init.esp + uint32_t(s.esp) || b.end.esp != b.init.esp + uint32_t(s.esp))) {
        std::snprintf(buf, sizeof buf, " esp %08X>%08X (%d)", a.init.esp, a.end.esp, s.esp);
        why += buf;
    }
    if (a.end.esp - a.init.esp != b.end.esp - b.init.esp) why += " espdelta";
    return why;
}

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--count") == 0) {
        size_t n = 0;
        while (fz_table[n].fn) ++n;
        std::printf("%zu\n", n);
        return 0;
    }
    if (argc < 2) {
        std::fprintf(stderr, "fz <out> [trials] [first] [count] [only_va]\n");
        return 2;
    }
    FILE* out = std::fopen(argv[1], "w");
    if (!out) {
        std::perror(argv[1]);
        return 3;
    }
    int trials = argc > 2 ? std::atoi(argv[2]) : 4;
    size_t first = argc > 3 ? std::strtoul(argv[3], nullptr, 0) : 0;
    size_t count = argc > 4 ? std::strtoul(argv[4], nullptr, 0) : ~size_t(0);
    uint32_t only = argc > 5 ? uint32_t(std::strtoul(argv[5], nullptr, 16)) : 0;
    g_dump = std::getenv("FZ_DUMP") != nullptr;
#if defined(__aarch64__)
    // default NaN mode: every NaN result is the default NaN, so the operand order the compiler picks for a
    // commutative operation (unspecified in the generated C++) cannot show; everything else is compared exactly
    if (!std::getenv("FZ_NO_DN")) {
        uint64_t fpcr;
        __asm__ volatile("mrs %0, fpcr" : "=r"(fpcr));
        fpcr |= 1ull << 25;
        __asm__ volatile("msr fpcr, %0" ::"r"(fpcr));
    }
#endif
    int only_trial = std::getenv("FZ_TRIAL") ? std::atoi(std::getenv("FZ_TRIAL")) : -1;
    unsigned timeout_ms = std::getenv("FZ_TIMEOUT_MS") ? unsigned(std::atoi(std::getenv("FZ_TIMEOUT_MS"))) : 300;
    g_memfd = memfd_create("fz_guest", 0);
    uint8_t* span = static_cast<uint8_t*>(mmap(nullptr, kFour + 2 * (kWrap + kGuard), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0));
    g_base = span == MAP_FAILED ? static_cast<uint8_t*>(MAP_FAILED) : span + kGuard + kWrap;
    if (g_memfd < 0 || ftruncate(g_memfd, off_t(kFour)) ||
        mmap(g_base, kFour, PROT_NONE, MAP_SHARED | MAP_FIXED | MAP_NORESERVE, g_memfd, 0) == MAP_FAILED ||
        mmap(g_base - kWrap, kWrap, PROT_NONE, MAP_SHARED | MAP_FIXED, g_memfd, off_t(kFour - kWrap)) == MAP_FAILED ||
        mmap(g_base + kFour, kWrap, PROT_NONE, MAP_SHARED | MAP_FIXED, g_memfd, 0) == MAP_FAILED)
        g_base = static_cast<uint8_t*>(MAP_FAILED);
    if (g_base == MAP_FAILED) {
        std::perror("mmap");
        return 1;
    }
    static uint8_t altstack[1 << 16];
    stack_t ss{};
    ss.ss_sp = altstack;
    ss.ss_size = sizeof(altstack);
    sigaltstack(&ss, nullptr);
    struct sigaction sa{};
    sa.sa_sigaction = OnSegv;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGALRM);  // a timeout never lands inside a page fill
    sigaction(SIGSEGV, &sa, nullptr);
    sigaction(SIGBUS, &sa, nullptr);
    signal(SIGALRM, OnAlarm);
    size_t n = 0;
    while (fz_table[n].fn) n++;
    size_t stats[7] = {};
    bool sumcheck = g_sumcheck = std::getenv("FZ_SUMCHECK") != nullptr;
    size_t checked = 0, bad = 0, misaligned = 0, pc_changed = 0;
    BuildIcallTable();
    for (size_t i = first; i < n && i - first < count; i++) {
        if (only && fz_table[i].va != only) continue;
        for (int t = 0; t < trials; t++) {
            if (only_trial >= 0 && t != only_trial) continue;
            uint64_t s = Mix((uint64_t(fz_table[i].va) << 8) ^ uint64_t(t));
            const FzSum* own = sumcheck ? FindSum(fz_table[i].va) : nullptr;
            if (sumcheck && !own) continue;
            Trial a = RunTrial(fz_table[i].fn, s, timeout_ms, nullptr);
            int outcome = a.outcome;
            uint64_t d = 0;
            if (outcome != kTimeout && outcome != kMemLimit && outcome != kFault) {
                X86Context c = a.end;
                if (fz_nsums) c.cf = c.zf = c.sf = c.of = c.pf = 0;  // dead after a return
                d = HashBytes(Mix(uint64_t(outcome)), &c, kCtxBytes);
                d = Mix(d ^ a.trace ^ a.thrown);
                d = Mix(d ^ a.mem);
                if (g_dump)
                    std::fprintf(stderr, "digest ctx %016llx trace %016llx thrown %016llx mem %016llx\n",
                                 (unsigned long long)HashBytes(0, &c, kCtxBytes), (unsigned long long)a.trace,
                                 (unsigned long long)a.thrown, (unsigned long long)a.mem);
            }
            stats[outcome]++;
            if (!sumcheck) {
                std::fprintf(out, "%08X %d %d %016llx\n", fz_table[i].va, t, int(outcome), (unsigned long long)d);
                continue;
            }
            if (outcome == kTimeout || outcome == kMemLimit || outcome == kFault) continue;
            // the return address is left alone after a guessed pop: an esp off by a word reads it as something else
            const bool change_pc = !own->reads_pc && !a.guessed;
            Trial b = RunTrial(fz_table[i].fn, s, timeout_ms, own, change_pc);
            std::string why = SumCheck(*own, a, b);
            if (b.outcome == kTimeout || b.outcome == kMemLimit || b.outcome == kFault) why = "";
            // a ret reached with esp off its entry value (a recorder popped more or less than the code expects): the
            // program would have returned elsewhere, and the summary assumes it does not (summary.cpp)
            if (own->ret >= 0 && a.outcome == kReturn &&
                (a.end.esp != a.init.esp + uint32_t(own->ret) || b.end.esp != b.init.esp + uint32_t(own->ret))) {
                misaligned++;
                std::fprintf(out, "%08X %d %d stack%s\n", fz_table[i].va, t, int(outcome), why.c_str());
                continue;
            }
            checked++;
            pc_changed += change_pc;
            if (!why.empty()) bad++;
            std::fprintf(out, "%08X %d %d %s\n", fz_table[i].va, t, int(outcome), why.empty() ? "ok" : why.c_str());
        }
    }
    // a full disk drops whole buffers of results without another sign
    bool lost = std::ferror(out) != 0;
    if (std::fclose(out) != 0 || lost) {
        std::fprintf(stderr, "fz: could not write %s\n", argv[1]);
        return 3;
    }
    if (sumcheck) std::fprintf(stderr, "fz: summary check %zu trials, %zu disagree, %zu left with esp off, %zu with the return address changed\n",
                              checked, bad, misaligned, pc_changed);
    std::fprintf(stderr, "fz: return %zu trap %zu budget %zu timeout %zu memlimit %zu fault %zu thrown %zu\n", stats[0], stats[1],
                 stats[2], stats[3], stats[4], stats[5], stats[6]);
    return 0;
}

// step tracing for one-function bisection builds (mkstep.py)
void fz_step(uint32_t va, const X86Context& c, const X86Xmm* x) {
    std::fprintf(stderr, "step %08X eax %08X ecx %08X edx %08X ebx %08X esp %08X ebp %08X esi %08X edi %08X", va, c.eax, c.ecx,
                 c.edx, c.ebx, c.esp, c.ebp, c.esi, c.edi);
    for (int i = 0; i < 8; i++) std::fprintf(stderr, " %08X%08X%08X%08X", x[i].u[0], x[i].u[1], x[i].u[2], x[i].u[3]);
    std::fprintf(stderr, "\n");
}
