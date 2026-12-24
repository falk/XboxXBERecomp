#pragma once
#include <cstdint>
#include "cpu/x86_context.h"
struct FzEntry {
    uint32_t va;
    X86Func* fn;
};
extern const FzEntry fz_table[];
extern const FzEntry fz_stubs[];  // the recorder of every sub_X, by guest address
void fz_stub(uint32_t callee, X86Context& ctx, uint8_t* base);
uint32_t fz_hook(int id, X86Context& ctx, uint8_t* base);
// a function's register summary (the recompiler's call_summaries): register bits 0-7 eax..edi, 8-15 xmm, 16-23 mm,
// 24 the x87 state; flags cf zf sf of pf
struct FzSum {
    uint32_t va, reads, writes, must, flags, esp_known;
    int32_t esp, ret;  // ret: what its rets add to esp, -1 not one value
    uint32_t reads_pc;  // 0: it does not use its return address (elide_return_pc)
};
extern const FzSum fz_sums[];  // by address, zero terminated
extern const unsigned fz_nsums;
