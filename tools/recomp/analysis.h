#pragma once
#include <Zydis/Zydis.h>

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "xbe/xbe.h"

struct Hook {
    struct Exit {
        bool set = false, ret = false;
        uint32_t to = 0;
    };
    uint32_t at = 0;
    std::string call;
    bool after = false;
    Exit on_true, on_false;
    bool Returns() const { return on_true.set || on_false.set; }
};

struct Config {
    std::string xbe_path;
    uint32_t title = 0, entry = 0;  // the image xbe_symbols wrote the config for, 0 = unchecked
    std::set<uint32_t> setjmp_entries;
    std::multimap<uint32_t, std::string> inlines;  // read-only prefetch statements
    std::set<uint32_t> trace;       // functions whose calls and results are logged
    std::string out_dir;
    std::string library;  // the game code DLL, named in the generated exports.def
    std::vector<std::string> code_sections;
    std::vector<std::string> code_prefixes;
    uint32_t partitions = 128;
    std::map<uint32_t, std::string> functions;  // extra entry points
    // names the host binds to: functions it replaces and data it reads; 0 = not in this image
    std::map<std::string, uint32_t> symbols, data;
    // [xbe] named: the [symbols] and [names] functions take those names, not their address, so one executable binds
    // to each release of a game; [names] are the game's own functions it replaces or calls
    bool named = false;
    std::map<std::string, uint32_t> names;
    std::map<std::string, uint32_t> layout;     // XDK data layout, emitted as XDK_<name>
    std::map<std::string, std::vector<std::string>> abi;  // where a symbol takes each argument, emitted as IMAGE_ABI
    std::vector<std::pair<uint32_t, uint32_t>> data_ranges;  // data inside code sections
    bool gap_fill = true;
    bool pointer_seeds = true;
    bool x87_static_stack = true;  // st(i) as locals where the stack depth is static (codegen_x87.cpp)
    double x87_static_ratio = 2;   // ...in functions with at least this many x87 instructions per call (0: all)
    bool disp_fold = false;        // [reg + small displacement] addressed in 64 bits (no wrap at 4 GB), see codegen_emit.cpp
    bool host_stack = false;       // esp kept as a host address (x86_sp) in a function's locals, see codegen_emit.cpp
    bool elide_return_pc = false;  // no store of the return address for a callee proven not to use it (summary.cpp)
    bool inline_ftol = false;      // direct calls to the CRT's _ftol2 converted in place, see Analysis::InlinesFtol
    bool icall_cache = false;      // indirect calls and jumps through a cache word of their own (x86_icall_site)
    bool icall_profile = false;    // diagnostic per-site/target counts; requires icall_cache
    std::map<uint32_t, uint32_t> icall_targets;  // guarded direct-call target, keyed by guest CALL instruction
    std::vector<uint32_t> hot_functions;  // emitted together, in this order, in x86_recomp.hot.cpp
    bool live_extended = false, live_stack = false;
    std::map<uint32_t, std::set<uint32_t>> live_inline_edges;
    std::set<uint32_t> live_gprs;  // verified weak aliases from the baseline link
    bool call_summaries = false;   // interprocedural register summaries sync only what a direct call needs (summary.cpp)
    bool inline_short_leaf = false;  // up to two simple GPR operations before RET
    bool inline_load_leaf = false;  // include single 32-bit memory getters in inline_leaf
    bool inline_leaf = false;     // inline exact ret / GPR mov+ret leaves at direct and guarded calls
    std::set<uint32_t> summary_exceptions;  // explicitly force full synchronization for these function entries
    bool restrict_auto = false;
    std::set<uint32_t> auto_callers;
    bool AutoAllowed(uint32_t entry) const { return !restrict_auto || auto_callers.count(entry); }
    bool auto_keep_gprs = false;
    bool auto_loops = false;
    bool auto_icalls = false;
    bool call_keep_gprs = false;   // keep proven-preserved GPR locals across direct calls (requires call_summaries)
    std::set<uint32_t> call_keep_gpr_functions;  // alternatively enable that policy only in these callers
    bool flag_liveness = false;    // flags loaded at entry and saved for a tail call only where read (summary.cpp)
    bool rep_inline = false;       // rep movs/stos on the function's register locals, no context sync
    bool rep_small = false;        // short element-copy lowering when the C++ compiler proves a count <= 16
    std::set<uint32_t> rep_small_functions;  // alternatively enable only in these caller functions
    bool rep_value = false;        // value-return REP helpers avoid address-taken caller register locals
    std::set<uint32_t> rep_value_functions;
    std::vector<std::string> native_sources;  // folders of host sources: every sub_XXXXXXXX named there may be replaced
    bool native_source_comments = true; // opt out to scan program text rather than names in comments
    std::set<uint32_t> native;     // ...the functions found there (main.cpp)
    std::multimap<uint32_t, Hook> hooks;
    std::map<uint32_t, uint32_t> function_ends;          // declared entries, exclusive decode limit or 0
    std::map<uint32_t, std::vector<uint32_t>> switches;  // indirect jmp to its targets
};

enum class Flow : uint8_t { Normal, Jcc, Jmp, JmpIndirect, Call, CallIndirect, Ret, Stop, Invalid };

struct Insn {
    uint8_t len = 0;
    Flow flow = Flow::Invalid;
    uint32_t target = 0;  // direct branch or call target
};

struct JumpTable {
    uint32_t insn = 0;   // the jmp
    uint32_t table = 0;  // dword table
    std::vector<uint32_t> targets;
    std::vector<uint32_t> slots;  // where each target was read
};

class Analysis {
public:
    Analysis(const xbe::Image& img, const Config& cfg);
    void Run();

    bool IsCode(uint32_t va) const { return va >= lo_ && va < hi_ && code_[va - lo_]; }
    // past a section's file data, in the zeros the loader adds up to its virtual size
    bool InTail(uint32_t va) const {
        const xbe::Section* s = img.SectionAt(va);
        return s && va >= s->va + s->rsize;
    }
    bool Decode(uint32_t va, ZydisDecodedInstruction& insn, ZydisDecodedOperand* ops) const;
    // the int3 after int 0x2D, which the kernel's debug service steps over
    bool AfterDebugService(uint32_t va) const;
    const Insn* InsnAt(uint32_t va) const {
        auto it = insns_.find(va);
        return it == insns_.end() ? nullptr : &it->second;
    }

    const xbe::Image& img;
    const Config& cfg;
    uint32_t lo_ = 0, hi_ = 0;
    std::set<uint32_t> functions;
    std::unordered_map<uint32_t, JumpTable> jump_tables;  // keyed by jmp address
    std::unordered_map<uint32_t, Insn> insns_;
    std::set<uint32_t> setjmp_calls;
    std::set<uint32_t> continuations;  // where C++ catch blocks resume, reached by the CRT's jmp eax

    // body of a function: instruction addresses reachable without entering other entries
    std::vector<uint32_t> Body(uint32_t entry) const;
    // [xbe] inline_ftol: a direct call to t is written as the conversion it does (X86_FTOL2 in x86_ops.h). True for the
    // function whose bytes are the CRT's _ftol2, unless a hook, an inline or a trace is in it.
    bool InlinesFtol(uint32_t t) const;

private:
    bool DecodeFlow(uint32_t va, Insn& out, JumpTable* jt);
    // overlap: an untrusted walk that keeps decodes overlapping earlier ones instead of failing on them
    bool Walk(uint32_t entry, bool trusted, std::vector<uint32_t>* calls, bool overlap = false);
    void SeedPointers(bool late = false);
    bool PlausibleEntry(uint32_t va) const;
    void Adopt(const std::vector<uint32_t>& calls, bool trusted);
    void GapFill();
    void SetjmpContinuations();
    void EhContinuations();
    void MakeFunction(uint32_t va);
    bool ReadTable(uint32_t jmp_va, const ZydisDecodedOperand& mem, JumpTable& jt);
    bool SledTable(uint32_t jmp_va, const uint32_t* ring, int nring, JumpTable& jt);

    ZydisDecoder dec_;
    std::vector<uint8_t> code_;   // 1 = byte belongs to a code section
    std::vector<uint8_t> cover_;  // 0 unknown, 1 insn start, 2 insn body, 3 data
    const uint8_t* Bytes(uint32_t va, uint32_t& avail) const;
};
