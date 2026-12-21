#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "core/log.h"
#include "cpu/x86_ops.h"
#include "cpu/icall_profile.h"
#ifdef XBE_CHECK_GUEST_ABI
#include "cpu/abi_check.h"
#endif
#include "kernel/kernel.h"
#include "xdk/hle.h"

#ifdef _WIN32
#include <intrin.h>
#elif defined(__x86_64__) || defined(__i386__)
#include <x86intrin.h>
#endif

#ifdef _WIN32
// the C runtime functions the game code DLL calls, passed on to the DLLs that have them
#pragma comment(linker, "/EXPORT:memcpy=vcruntime140.memcpy")
#pragma comment(linker, "/EXPORT:memmove=vcruntime140.memmove")
#pragma comment(linker, "/EXPORT:memset=vcruntime140.memset")
#pragma comment(linker, "/EXPORT:__CxxFrameHandler3=vcruntime140.__CxxFrameHandler3")
#pragma comment(linker, "/EXPORT:_CxxThrowException=vcruntime140._CxxThrowException")
#pragma comment(linker, "/EXPORT:sin=ucrtbase.sin")
#pragma comment(linker, "/EXPORT:cos=ucrtbase.cos")
#pragma comment(linker, "/EXPORT:tan=ucrtbase.tan")
#pragma comment(linker, "/EXPORT:atan2=ucrtbase.atan2")
#pragma comment(linker, "/EXPORT:remainder=ucrtbase.remainder")
#pragma comment(linker, "/EXPORT:fmod=ucrtbase.fmod")
#pragma comment(linker, "/EXPORT:sqrt=ucrtbase.sqrt")
#pragma comment(linker, "/EXPORT:sqrtf=ucrtbase.sqrtf")
#pragma comment(linker, "/EXPORT:log2=ucrtbase.log2")
#pragma comment(linker, "/EXPORT:exp2=ucrtbase.exp2")
#pragma comment(linker, "/EXPORT:ldexp=ucrtbase.ldexp")
#pragma comment(linker, "/EXPORT:frexp=ucrtbase.frexp")
#endif

namespace {

std::vector<X86Func*> g_table;  // one slot per code byte, the low bit set on continuations (x86_icall_fast)
std::vector<bool> g_continuation;
uint32_t g_lo = 0, g_hi = 0;
#ifdef _WIN32
// the recompiled code's tables, exported by the game code DLL
const X86FuncMapping* g_mappings = nullptr;
const uint32_t* g_continuations = nullptr;
uint32_t g_entry = 0;
#else
// the headless harness links them in
const X86FuncMapping* g_mappings = X86FuncMappings;
const uint32_t* g_continuations = X86Continuations;
uint32_t g_entry = X86EntryPoint;
#endif

struct Export {
    const char* name = nullptr;
    kernel::KernelFn fn = nullptr;
    uint32_t data = 0;
};
Export g_exports[400];

}  // namespace

X86Func* const* x86_icall_table = nullptr;
uint32_t x86_icall_lo = 0, x86_icall_count = 0;

#ifdef XBE_CHECK_GUEST_ABI
void x86_abi_check_record(uint32_t target, uint32_t nv_mask, uint32_t delta, bool threw) noexcept {
    // No new static TLS. Failed reporting must not replace a guest exception.
    struct State { std::mutex lock; X86ABICheck<> counts; std::atomic<uint64_t> report_failures{0}; };
    static State state;
    try {
        X86ABICheck<>::Row changed;
        bool issue;
        uint64_t calls = 0, returns = 0, throws = 0, bad = 0, dropped = 0;
        std::vector<X86ABICheck<>::Row> rows;
        {
            std::lock_guard lock(state.lock);
            issue = state.counts.Record(target, nv_mask, delta, threw, changed);
            if (!(state.counts.Calls() & ((1u << 18) - 1))) {
                calls = state.counts.Calls(); returns = state.counts.Returns(); throws = state.counts.Throws();
                bad = state.counts.NVBad(); dropped = state.counts.Dropped(); rows = state.counts.Rows();
            }
        }
        if (issue)
            LOGR("abi-check: observed target=%08X nv=%02X delta=%u min=%u max=%u", changed.target,
                 changed.nv_mask, changed.delta, changed.min_delta, changed.max_delta);
        if (!calls) return;
        std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
            return a.calls != b.calls ? a.calls > b.calls : a.target < b.target;
        });
        const size_t issues = size_t(std::count_if(rows.begin(), rows.end(), [](const auto& r) { return r.nv_bad || r.other_delta; }));
        std::vector<X86ABICheck<>::Row> selected;
        for (const auto& row : rows)
            if ((row.nv_bad || row.other_delta) && selected.size() < 128) selected.push_back(row);
        const size_t issues_printed = selected.size();
        for (size_t i = 0; i < std::min(size_t(16), rows.size()); ++i)
            if (!rows[i].nv_bad && !rows[i].other_delta) selected.push_back(rows[i]);
        LOGR("abi-check: begin snapshot=%llu returns=%llu throws=%llu nv_bad=%llu targets=%zu dropped=%llu issues=%zu truncated=%zu rows=%zu report_failures=%llu",
             (unsigned long long)calls, (unsigned long long)returns, (unsigned long long)throws, (unsigned long long)bad,
             rows.size(), (unsigned long long)dropped, issues, issues - issues_printed, selected.size(),
             (unsigned long long)state.report_failures.load(std::memory_order_relaxed));
        for (const auto& row : selected)
            LOGR("abi-check: row snapshot=%llu target=%08X calls=%llu returns=%llu throws=%llu nv_bad=%llu nv=%02X delta=%u other_delta=%llu min=%u max=%u",
                 (unsigned long long)calls, row.target, (unsigned long long)row.calls, (unsigned long long)row.returns,
                 (unsigned long long)row.throws, (unsigned long long)row.nv_bad, row.nv_mask, row.delta,
                 (unsigned long long)row.other_delta, row.min_delta, row.max_delta);
        LOGR("abi-check: end snapshot=%llu", (unsigned long long)calls);
    } catch (...) {
        state.report_failures.fetch_add(1, std::memory_order_relaxed);
        // Counters are diagnostic only. The guest's control flow must survive
        // allocation or logger failures, including while unwinding.
    }
}
#endif

void x86_icall_profile_record(uint32_t pc, uint32_t target) {
    // Keep diagnostic state out of the title's static TLS layout. Only the
    // explicitly instrumented build pays for this lock; never hold it while logging.
    struct Thread { X86ICallProfile interval; uint64_t completed = 0; };
    struct State { std::mutex lock; std::unordered_map<std::thread::id, Thread> threads; };
    static State state;
    const auto id = std::this_thread::get_id();
    std::vector<X86ICallProfile::Row> rows;
    unsigned long long snapshot, start, dropped;
    size_t pairs;
    {
        std::lock_guard<std::mutex> lock(state.lock);
        auto& thread = state.threads[id];
        auto& profile = thread.interval;
        profile.Record(pc, target);
        if (profile.Calls() & ((1u << 18) - 1)) return;
        rows = profile.Top(64);
        start = (unsigned long long)thread.completed;
        thread.completed += profile.Calls();
        snapshot = (unsigned long long)thread.completed;
        dropped = (unsigned long long)profile.Dropped();
        pairs = profile.Pairs();
        profile.Clear();
    }
    const auto thread = (unsigned long long)std::hash<std::thread::id>{}(id);
    LOGR("icall-profile: begin thread=%llX snapshot=%llu pairs=%zu dropped=%llu rows=%zu start=%llu", thread, snapshot,
         pairs, dropped, rows.size(), start);
    for (const auto& row : rows)
        LOGR("icall-profile: row thread=%llX snapshot=%llu pc=%08X target=%08X count=%llu site_total=%llu",
             thread, snapshot, row.pc, row.target, (unsigned long long)row.count, (unsigned long long)row.site_total);
    LOGR("icall-profile: end thread=%llX snapshot=%llu", thread, snapshot);
}
#ifdef X86_ICALL_STATS
uint64_t x86_icall_stats[3];
void x86_icall_report() {
    uint64_t h = x86_icall_stats[0], m = x86_icall_stats[1];
    LOGI("icall cache: %llu hits, %llu misses (%llu refills of a filled site), %.2f%% hits", (unsigned long long)h,
         (unsigned long long)m, (unsigned long long)x86_icall_stats[2], h + m ? 100.0 * double(h) / double(h + m) : 0.0);
}
#endif

// synthetic guest addresses for kernel functions reached through a pointer
constexpr uint32_t kKernelThunkBase = 0xFE000000;

namespace dispatch {

#ifdef _WIN32
// the game code DLL and its tables; data comes by name, as the delay loaded imports carry only functions
bool Load(const std::filesystem::path& dll) {
    HMODULE m = LoadLibraryW(dll.c_str());
    if (!m) return false;
    g_mappings = reinterpret_cast<const X86FuncMapping*>(GetProcAddress(m, "X86FuncMappings"));
    g_continuations = reinterpret_cast<const uint32_t*>(GetProcAddress(m, "X86Continuations"));
    auto* lo = reinterpret_cast<const uint32_t*>(GetProcAddress(m, "X86CodeBase"));
    auto* hi = reinterpret_cast<const uint32_t*>(GetProcAddress(m, "X86CodeEnd"));
    auto* entry = reinterpret_cast<const uint32_t*>(GetProcAddress(m, "X86EntryPoint"));
    if (!g_mappings || !g_continuations || !lo || !hi || !entry) return false;
#ifdef IMAGE_NAMED
    auto* symbols = reinterpret_cast<const X86Symbol*>(GetProcAddress(m, "X86Symbols"));
    if (!symbols) return false;
    hle::ResolveSymbols(symbols);
#endif
    g_lo = *lo;
    g_hi = *hi;
    g_entry = *entry;
    return true;
}
#endif

uint32_t EntryPoint() { return g_entry; }
bool InCode(uint32_t va) { return va >= g_lo && va < g_hi; }

void Init() {
#ifndef _WIN32
    g_lo = X86CodeBase;
    g_hi = X86CodeEnd;
#endif
    g_table.assign(g_hi - g_lo, nullptr);
    size_t n = 0;
    for (const X86FuncMapping* m = g_mappings; m->host; m++, n++)
        if (m->guest >= g_lo && m->guest < g_hi) g_table[m->guest - g_lo] = m->host;
    g_continuation.assign(g_hi - g_lo, false);
    for (const uint32_t* c = g_continuations; *c; c++)
        if (*c >= g_lo && *c < g_hi) g_continuation[*c - g_lo] = true;
    // the inline fast path needs the low bit of every host function free to mark the continuations
    bool aligned = true;
    for (X86Func* f : g_table) aligned &= !(reinterpret_cast<uintptr_t>(f) & 1);
    if (aligned) {
        for (size_t i = 0; i < g_continuation.size(); i++)
            if (g_continuation[i]) g_table[i] = reinterpret_cast<X86Func*>(reinterpret_cast<uintptr_t>(g_table[i]) | 1);
        x86_icall_table = g_table.data();
        x86_icall_lo = g_lo;
        x86_icall_count = g_hi - g_lo;
    }
    LOGI("dispatch: %zu functions over %08X..%08X%s", n, g_lo, g_hi, aligned ? "" : ", indirect calls without the fast path");
}

X86Func* Find(uint32_t guest) {
    if (guest >= g_lo && guest < g_hi) return reinterpret_cast<X86Func*>(reinterpret_cast<uintptr_t>(g_table[guest - g_lo]) & ~uintptr_t(1));
    return nullptr;
}

// host code the guest may call through a pointer gets an address in this range
constexpr uint32_t kHostThunkBase = 0xFD000000;
static std::vector<X86Func*> g_host_thunks;
static std::mutex g_host_lock;

uint32_t HostThunk(X86Func* fn) {
    std::lock_guard<std::mutex> lock(g_host_lock);
    for (size_t i = 0; i < g_host_thunks.size(); i++)
        if (g_host_thunks[i] == fn) return kHostThunkBase + uint32_t(i) * 4;
    g_host_thunks.push_back(fn);
    return kHostThunkBase + uint32_t(g_host_thunks.size() - 1) * 4;
}

uint32_t KernelThunkAddress(uint32_t ordinal) { return kKernelThunkBase + ordinal * 4; }

}  // namespace dispatch

void x86_icall(X86Context& ctx, uint8_t* base, uint32_t target) {
    ctx.last_icall = target;
    if (target >= g_lo && target < g_hi && g_continuation[target - g_lo]) throw X86Resume{target, ctx.esp};
    if (X86Func* f = dispatch::Find(target)) {
        f(ctx, base);
        return;
    }
    if (target >= kKernelThunkBase && target < kKernelThunkBase + 400 * 4) {
        x86_kernel(ctx, base, (target - kKernelThunkBase) / 4);
        return;
    }
    if (target >= dispatch::kHostThunkBase) {
        size_t i = (target - dispatch::kHostThunkBase) / 4;
        X86Func* f = nullptr;
        {
            std::lock_guard<std::mutex> lock(dispatch::g_host_lock);
            if (i < dispatch::g_host_thunks.size()) f = dispatch::g_host_thunks[i];
        }
        if (f) {
            f(ctx, base);
            return;
        }
    }
    uint32_t ret = kernel::R32(ctx.esp);
    LOGE("indirect call to %08X has no recompiled function (return address %08X, esp %08X)", target, ret, ctx.esp);
    LOGE("add 0x%X to [functions] in the image's config/*.toml and rebuild", target);
    x86_trap(ctx, ret, "indirect call to unknown code");
}

// [xbe] icall_cache: a site that missed (x86_ops.h); its address is the anchor of the sites' offsets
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

void x86_resume(X86Context& ctx, uint8_t* base, const X86Resume& r) {
    ctx.esp = r.esp;
    dispatch::Find(r.target)(ctx, base);
}

// A resumed function can jump to the same frame repeatedly. Each jump
// needs a new catch scope. Pass jumps to enclosing frames up the stack.
void x86_resume_in(X86Context& ctx, uint8_t* base, X86Resume r, uint32_t frame) {
    for (;;) {
        try {
            x86_resume(ctx, base, r);
            return;
        } catch (const X86Resume& next) {
            if (next.esp >= frame) throw;
            r = next;
        }
    }
}

void x86_kernel(X86Context& ctx, uint8_t* base, uint32_t ordinal) {
    if (ordinal < 400 && g_exports[ordinal].fn) {
        g_exports[ordinal].fn(ctx, base);
        return;
    }
    LOGE("kernel export %u (%s) is not implemented, return address %08X", ordinal, kernel::ExportName(ordinal),
         kernel::R32(ctx.esp));
    x86_trap(ctx, kernel::R32(ctx.esp), "unimplemented kernel export");
}

namespace kernel {

void RegisterExport(uint32_t ordinal, const char* name, KernelFn fn) {
    g_exports[ordinal].name = name;
    g_exports[ordinal].fn = fn;
}

static uint32_t g_kdata_next = mem::kKernelDataBase + 0x1000;

uint32_t RegisterData(uint32_t ordinal, const char* name, uint32_t size) {
    static std::mutex m;
    std::lock_guard<std::mutex> lock(m);
    if (g_exports[ordinal].data) return g_exports[ordinal].data;
    uint32_t a = (g_kdata_next + 15) & ~15u;
    g_kdata_next = a + ((size + 15) & ~15u);
    g_exports[ordinal].name = name;
    g_exports[ordinal].data = a;
    return a;
}

uint32_t DataAddress(uint32_t ordinal) { return ordinal < 400 ? g_exports[ordinal].data : 0; }
const char* ExportName(uint32_t ordinal) { return ordinal < 400 && g_exports[ordinal].name ? g_exports[ordinal].name : OrdinalName(ordinal); }
bool HasExport(uint32_t ordinal) { return ordinal < 400 && (g_exports[ordinal].fn || g_exports[ordinal].data); }

uint32_t CallGuest(X86Context& ctx, uint32_t fn, const uint32_t* args, size_t count) {
    // the D3D and DirectSound hooks call this several times a draw: no heap, only the registers put back are kept
    struct {
        uint32_t eax, ecx, edx, ebx, esi, edi, ebp;
    } saved{ctx.eax, ctx.ecx, ctx.edx, ctx.ebx, ctx.esi, ctx.edi, ctx.ebp};
    uint32_t esp = ctx.esp;
    for (const uint32_t* p = args + count; p != args;) {
        ctx.esp -= 4;
        W32(ctx.esp, *--p);
    }
    ctx.esp -= 4;
    W32(ctx.esp, 0xFFFFFFF0u);  // never used as a target, calls return through the host stack
    x86_icall(ctx, g_base, fn);
    uint32_t result = ctx.eax;
    ctx.eax = saved.eax;
    ctx.ecx = saved.ecx;
    ctx.edx = saved.edx;
    ctx.ebx = saved.ebx;
    ctx.esi = saved.esi;
    ctx.edi = saved.edi;
    ctx.ebp = saved.ebp;
    ctx.esp = esp;
    return result;
}

}  // namespace kernel

namespace kernel {
// return addresses found on the guest stack, the cheapest way to place a guest event
void LogGuestStack(X86Context& ctx, int words) {
    LOGE("  eax %08X ecx %08X edx %08X ebx %08X esp %08X ebp %08X esi %08X edi %08X", ctx.eax, ctx.ecx, ctx.edx, ctx.ebx,
         ctx.esp, ctx.ebp, ctx.esi, ctx.edi);
    for (int i = 0; i < words; i++) {
        uint32_t a = ctx.esp + uint32_t(i) * 4;
        if (!mem::IsCommitted(a)) break;
        uint32_t v = R32(a);
        if (dispatch::InCode(v)) LOGE("  [esp+%03X] %08X", i * 4, v);
    }
}
}  // namespace kernel

void x86_trap(X86Context& ctx, uint32_t va, const char* what) {
    LOGE("guest trap at %08X: %s", va, what);
    kernel::LogGuestStack(ctx, 64);
    logx::Flush();
#ifdef _WIN32
    __debugbreak();
#endif
    std::abort();
}

uint32_t x86_trace(X86Context& ctx, uint32_t va, uint32_t ret) {
    using kernel::R32;
    if (!ret) {
        ret = R32(ctx.esp);
        LOGI("trace %08X from %08X (%08X, %08X, %08X, %08X) ecx %08X", va, ret, R32(ctx.esp + 4), R32(ctx.esp + 8),
             R32(ctx.esp + 12), R32(ctx.esp + 16), ctx.ecx);
    } else {
        LOGI("trace %08X returned %08X to %08X", va, ctx.eax, ret);
    }
    return ret;
}

void x86_priv(X86Context& ctx, uint32_t va, const char* what) {
    static std::mutex m;
    static std::unordered_set<uint32_t> seen;
    std::lock_guard<std::mutex> lock(m);
    if (seen.insert(va).second) LOGW("privileged instruction %s at %08X ignored", what, va);
    (void)ctx;
}

// debug titles print through OutputDebugString; the other services (prompt, symbol loads) have no debugger to answer
void x86_debug_service(X86Context& ctx) {
    constexpr uint32_t kPrint = 1;
    if (ctx.eax == kPrint) {
        std::string text = kernel::ReadAnsiString(ctx.ecx);
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
        LOGR("debug print: %s", text.c_str());
    }
    ctx.eax = 0;
}

// the guest measured time against a 733.33 MHz time stamp counter
uint64_t x86_rdtsc() {
    uint64_t ns = uint64_t(kernel::GuestNs());
    uint64_t sec = ns / 1000000000ull, rem = ns % 1000000000ull;
    return sec * 733333333ull + rem * 733333333ull / 1000000000ull;
}

void x86_cpuid(X86Context& ctx) {
    switch (ctx.eax) {
        case 0:
            ctx.eax = 2;
            ctx.ebx = 0x756E6547;  // GenuineIntel
            ctx.edx = 0x49656E69;
            ctx.ecx = 0x6C65746E;
            break;
        case 1:
            ctx.eax = 0x0000068A;  // family 6 model 8, Pentium III Coppermine
            ctx.ebx = 0;
            ctx.ecx = 0;
            ctx.edx = 0x0383F9FF;  // fpu tsc cx8 cmov mmx fxsr sse
            break;
        default:
            ctx.eax = ctx.ebx = ctx.ecx = ctx.edx = 0;
            break;
    }
}
