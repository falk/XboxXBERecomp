#pragma once
#include <map>
#include <set>
#include <string>
#include <vector>

#include "analysis.h"

// Interprocedural register summaries (summary.cpp): for each recompiled function, which guest registers its code may
// read from ctx at entry, which it may leave changed at return, and how it moves esp. A direct call to a summarised
// function then writes back to ctx only the registers the callee may read, and reloads only those it may change.
//
// Register bits: 0-7 the general registers in Zydis order (eax ecx edx ebx esp ebp esi edi; esp is never in a mask, it
// is always written back and its change is the delta), 8-15 xmm0-7, 16-23 mm0-7, 24 the x87 state (ctx.st, top, fcw,
// fsw as one). Flag bits: cf zf sf of pf.
struct Summary {
    static constexpr uint32_t kAll = 0x01FFFFEFu;  // every register bit but esp
    static constexpr uint32_t kX87 = 1u << 24;
    static constexpr uint8_t kFlags = 0x1F;
    uint32_t reads = kAll;   // registers whose value at entry the function may use
    uint32_t writes = kAll;  // registers whose value at return may differ from the one at entry
    uint32_t must = 0;       // registers every return sets without using the entry value (part of writes)
    uint8_t flags = kFlags;  // flags the function may read from ctx at entry (its own X86_LOAD_FLAGS or a tail call's)
    bool esp_known = false;  // ctx.esp at return is ctx.esp at entry plus esp
    int32_t esp = 0;
    int32_t ret = -1;        // what its rets add to esp (4 + imm) when all agree and it leaves by no other way (fuzzer)
    bool reads_pc = true;    // its code, or a tail call's, may use the word at entry esp (the return address)
    bool fixed = true;       // not analysed: anything may happen (host override, hook, SEH frame, trace, ...)
    std::string why;         // what made it fixed
};

class Summaries {
public:
    // native: functions a host function may replace (named in the host sources); fixed like the others
    void Run(const Analysis& an, const std::set<uint32_t>& native);
    const Summary* Find(uint32_t va) const {
        auto it = sums_.find(va);
        return it == sums_.end() ? nullptr : &it->second;
    }
    std::string Stats() const { return stats_; }
    const std::map<uint32_t, Summary>& All() const { return sums_; }

private:
    std::map<uint32_t, Summary> sums_;
    std::string stats_;
};

// Conservative sub_XXXXXXXX mentions below these folders. The optional program
// scan ignores comments but retains declarations, calls and literals.
std::set<uint32_t> ScanNative(const std::vector<std::string>& dirs, bool scan_comments = true);
