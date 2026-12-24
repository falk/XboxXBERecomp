#pragma once
#include <filesystem>
#include <map>
#include <set>
#include <string>

#include "analysis.h"
#include "summary.h"
#include "live_gprs.h"

class CodeGen {
public:
    CodeGen(const Analysis& an, std::filesystem::path out) : an_(an), out_(std::move(out)) {}
    bool Run();

private:
    struct Op {
        const ZydisDecodedOperand* o = nullptr;
        std::string ea;  // name of the address temp when memory
    };

    std::string EmitFunction(uint32_t entry);
    bool CheckHooks(const std::vector<uint32_t>& funcs) const;
    bool CheckIcallTargets() const;
    int RetBytes(const std::vector<uint32_t>& body) const;  // the one ret n of a body, or -1
    void EmitHooks(uint32_t va, bool after);
    void EmitInsn(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops, uint32_t next_body);

    // operand helpers
    std::string RegRead(ZydisRegister r) const;
    std::string RegWrite(ZydisRegister r, const std::string& v) const;
    std::string AddrExpr(const ZydisDecodedOperand& o, bool with_segment = true) const;
    std::string Read(const ZydisDecodedOperand& o, const std::string& ea) const;
    std::string Write(const ZydisDecodedOperand& o, const std::string& ea, const std::string& v) const;
    std::string Mem(unsigned bits, const std::string& ea) const;
    std::string CType(unsigned bits, bool is_signed = false) const;

    std::string Cond(ZydisMnemonic m);
    std::string Target(uint32_t t);  // goto or tail call
    std::string Hex(uint32_t v) const;
    std::string FuncName(uint32_t va) const;
    std::string IcallSite(const std::string& target, uint32_t pc);  // cached dispatch, optionally profiled by guest PC
    void Line(const std::string& s) { body_ += s; body_ += '\n'; }
    void Unimpl(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops);
    std::string Text(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops) const;

    // instruction groups
    bool EmitInteger(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops);
    bool EmitString(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops);
    bool EmitX87(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops);
    bool EmitSse(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops);
    bool EmitMmx(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops);

    const Analysis& an_;
    std::filesystem::path out_;
    LivePlan* live_ = nullptr;  // only during hot partition emission
    std::string body_;
    uint32_t entry_ = 0;
    std::set<uint32_t> body_set_;
    std::set<uint32_t> labels_;
    // cmp/test/comiss peephole: the operands of the last compare, in ca/cb (integer) or fa/fb (comiss/ucomiss)
    struct Pending {
        bool valid = false;
        bool is_test = false;
        unsigned bits = 32;
        bool is_float = false;
    } pending_;
    std::map<uint32_t, std::string> named_;  // [xbe] named: the functions named for their symbol
    std::map<std::string, size_t> unimpl_;
    size_t insn_count_ = 0;
    int ret_bytes_ = -1;
    size_t icache_n_ = 0;  // cache words of the partition being emitted (icall_cache)
    size_t guarded_calls_ = 0;
    size_t auto_guards_ = 0, counted_loops_ = 0;
    bool CountedLoop(uint32_t first, uint32_t branch) const;
    uint32_t SlotTarget(const ZydisDecodedOperand& op) const;

    // Static x87 stack (codegen_x87.cpp): in a function where the stack depth relative to entry is known at every
    // instruction, st(i) is a local double (x87_fN, N the ring slot relative to the base x87_T) and the control word
    // the local x87_cw; they go back to ctx before anything that may read it and are reloaded after.
    struct X87Point {
        int in = 0, out = 0;              // depth before and after the instruction
        uint16_t dirty_in = 0, dirty_out = 0;  // changed since the last sync: slots (bits 0-7), control word (8), TOP (9)
        bool sync = false;                // a call or an instruction that sets TOP: out is a new base
    };
    bool X87Plan(const std::vector<uint32_t>& body, std::string& why);
    std::string X87Out() const;  // locals to ctx at the current point (x87_depth_, x87_dirty_), "" without the plan
    std::string X87In(int depth) const;  // ctx to locals after a call, the depth after it given
    std::string X87Prologue() const;
    void X87Check(uint32_t va, const std::string& emitted) const;  // the instruction kept to the plan
    static std::string X87BeforeTraps(const std::string& emitted, const std::string& out);  // out before each x86_trap and x86_priv
    bool x87_static_ = false;
    std::map<uint32_t, X87Point> x87_;
    uint8_t x87_used_ = 0;  // slots the function may touch
    int x87_depth_ = 0;
    uint16_t x87_dirty_ = 0;
    size_t x87_funcs_ = 0, x87_static_funcs_ = 0;
    std::map<std::string, size_t> x87_fallback_;  // reason -> functions
    std::vector<uint32_t> x87_fallback_funcs_;

    // Register summaries (summary.cpp, [xbe] call_summaries and flag_liveness): a direct call writes back and reloads
    // only what its callee may read and change, a tail call saves only the flags its target may read
    Summaries sums_;
    bool sums_on_ = false;
    const Summary* CallSummary(uint32_t t) const;  // the summary a direct call to t may use, nullptr: sync everything
    const char* PushReturn(uint32_t t);           // the macro that pushes the return address of a direct call to t
    std::string InlineLeaf(uint32_t target);      // exact tiny leaf body, or empty when not eligible
    size_t inline_leaf_calls_ = 0;
    bool CallTouchesX87(uint32_t t) const;         // a call to t needs the static x87 stack in ctx
    std::string SaveFlags(uint32_t t) const;       // X86_SAVE_FLAGS() before a tail call to t (0: not a function)
    size_t sync_calls_ = 0, sync_full_ = 0, sync_x87_skipped_ = 0, return_pcs_elided_ = 0, inline_ftols_ = 0;
};
