// Compile with the same includes as codegen_emit.cpp plus -ffunction-sections
// -fdata-sections, and link with -Wl,--gc-sections (unused CodeGen members drop).
#include <cassert>
#include <iostream>
#include "../../tools/recomp/codegen_emit.cpp"

int main() {
    Summary cs;
    cs.fixed = false;
    cs.reads = (1u << 3) | (1u << 8); // ebx and xmm0
    cs.writes = cs.must = 1u;        // eax
    const std::string prefix = "ctx.ebx += 1; ctx.eax += 2; ctx.esp += 4; x86_xmm0 = x86_vu(ctx.xmm[0]); ";
    auto sum = [&](uint32_t target) -> const Summary* { return target == 0x123456 ? &cs : nullptr; };
    auto emit = [&](const std::string& body, bool keep, bool summarized = true) {
        std::string prologue;
        size_t calls = 0;
        std::function<const Summary*(uint32_t)> s;
        if (summarized) s = sum;
        return PromoteRegs(body, {}, prologue, s, &calls, keep);
    };
    const std::string body = prefix + "sub_00123456(ctx, base); ctx.eax += ctx.ebx;";
    const auto off = emit(body, false), on = emit(body, true);
    assert(off.find("x86_ebx = ctx.ebx;") != std::string::npos);
    assert(on.find("x86_ebx = ctx.ebx;") == std::string::npos);
    for (const char* text : {"ctx.ebx = x86_ebx;", "x86_eax = ctx.eax;", "ctx.esp = x86_esp;",
                             "x86_esp = ctx.esp;", "x86_xmm0 = x86_vu(ctx.xmm[0]);"}) {
        assert(off.find(text) != std::string::npos);
        assert(on.find(text) != std::string::npos);
    }
    cs.writes |= 1u << 3;
    assert(emit(body, true).find("x86_ebx = ctx.ebx;") != std::string::npos);
    cs.writes &= ~(1u << 3);
    const std::string tail = prefix + "sub_00123456(ctx, base); return;";
    assert(emit(tail, false) == emit(tail, true));
    for (const char* call : {"x86_icall(ctx, base, target);", "x86_kernel(ctx, base, target);",
                             "sub_00999999(ctx, base);", "x86_cpuid(ctx);"})
        assert(emit(prefix + call, false) == emit(prefix + call, true));
    assert(emit(body, false, false) == emit(body, true, false));
    std::cout << "call_keep_gprs: preserved/written GPRs, SIMD, ESP, tails, unknown and fixed calls passed\n";
}
