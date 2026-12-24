#include "summary.h"
#include "native_scan.h"

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

// Interprocedural register summaries. Each function is analysed on the x86 code as the recompiler emits it, with the
// summaries of its callees, and the summaries are iterated over the call graph to a fixed point (reads, writes and
// flags only grow, must only shrinks, so the iteration ends):
//
//   reads: backward liveness from entry. A call uses its callee's reads and kills its must; an indirect, kernel or
//     fixed call, an indirect jump and a jump outside the decoded code use everything. A push of a register is a use
//     (its value goes to guest memory), so a callee that saves ebx reads ebx: its caller writes ebx back first.
//   writes: forward abstract interpretation of the registers and the stack slots of the frame, as "the value at entry
//     of register r", "entry esp plus k" or anything else. A register is in writes unless every return leaves it
//     holding its own entry value (a push and its pop, a move there and back). xmm, mm and the x87 state are in writes
//     when anything may write them.
//   must: registers every path to every return writes in full (or its callee's must), never pops of the entry value.
//   esp: the change of esp from entry to return, where every return and tail call agrees and it is proved: pushes,
//     pops, add/sub esp, imm, lea esp, [ebp+k] and mov esp, ebp with ebp a known stack address, and callees with a
//     known change.
//
// After a call whose callee's change of esp is not known (an indirect call), the stack slots are found again from the
// returns: a ret is reached with esp at its entry value, which the recompiler already relies on (ret does not read the
// return address). That fills in esp below such a call for the slot tracking only (never for the esp change of the
// function), and only in functions where it agrees with every esp offset known from the entry.
//
// Assumptions besides the recompiler's own: guest stores through pointers that are not known stack addresses do not hit
// a frame whose address has never been materialized. Once it has, unknown stores and calls invalidate frame facts;
// callees may retain an escaped pointer. Otherwise a callee writes the caller's stack only through its arguments (for a
// summarised callee its stores above its return address are known, for any other the bytes pushed since the previous
// call, less pushes of the entry ebx, esi, edi and ebp, count as its arguments).
//
// Fixed (anything may happen): functions a host function may replace (the [symbols] names and every sub_XXXXXXXX the
// host sources name), functions with a hook, functions that register an SEH frame (a C++ catch may resume in them),
// traced functions, C++ catch continuations and functions with nothing decoded.

namespace fs = std::filesystem;

namespace {

constexpr uint32_t kAll = Summary::kAll, kX87 = Summary::kX87, kGprs = 0xEFu;
constexpr int kEsp = 4;

int GprIndex(ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return -1;
    ZydisRegister e = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32, r);
    if (e >= ZYDIS_REGISTER_EAX && e <= ZYDIS_REGISTER_EDI) return int(e - ZYDIS_REGISTER_EAX);
    return -1;
}

// register bit and the width a write must have to replace the whole register (0: the x87 state)
int RegBit(ZydisRegister r, unsigned& full) {
    int g = GprIndex(r);
    if (g >= 0) {
        full = 32;
        return g;
    }
    if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM7) {
        full = 128;
        return 8 + int(r - ZYDIS_REGISTER_XMM0);
    }
    if (r >= ZYDIS_REGISTER_MM0 && r <= ZYDIS_REGISTER_MM7) {
        full = 64;
        return 16 + int(r - ZYDIS_REGISTER_MM0);
    }
    if ((r >= ZYDIS_REGISTER_ST0 && r <= ZYDIS_REGISTER_ST7) || r == ZYDIS_REGISTER_X87CONTROL ||
        r == ZYDIS_REGISTER_X87STATUS || r == ZYDIS_REGISTER_X87TAG) {
        full = 0;
        return 24;
    }
    return -1;
}

// the flags as the generated code keeps them, bits cf zf sf of pf
uint8_t FlagBits(ZydisAccessedFlagsMask f) {
    uint8_t b = 0;
    if (f & ZYDIS_CPUFLAG_CF) b |= 1;
    if (f & ZYDIS_CPUFLAG_ZF) b |= 2;
    if (f & ZYDIS_CPUFLAG_SF) b |= 4;
    if (f & ZYDIS_CPUFLAG_OF) b |= 8;
    if (f & ZYDIS_CPUFLAG_PF) b |= 16;
    return b;
}

enum class Op : uint8_t { Plain, MovRR, Load, Store, Lea, AddImm, Push, Pop, Leave, Xchg, EspImm, EspSet, EspLea };

// the facts of one instruction
struct Rec {
    uint32_t va = 0;
    Flow flow = Flow::Invalid;
    uint32_t target = 0;
    bool trap = false;          // undecodable: the generated code traps
    uint32_t use = 0, def = 0, kill = 0;
    uint8_t fuse = 0, fkill = 0;
    Op op = Op::Plain;
    int r0 = -1, r1 = -1;       // general registers of the value op
    int base = -1;              // memory operand: base register, no index or fs
    int32_t disp = 0;
    unsigned msize = 0;
    bool mem_write = false;     // an explicit memory store (Store or other)
    bool mem_index = false;     // the store's address has an index register
    int32_t imm = 0;
    bool esp_other = false;     // writes esp in a way not modelled
    bool frame_value = false;   // materializes esp as a value, including indexed/partial forms
    bool push_reg = false;      // Push of r0 (else of something else)
    struct MemRead {
        int base;      // general register, or -1
        bool index;
        int32_t disp;
        int32_t size;  // bytes
    };
    std::vector<MemRead> mem_reads;  // explicit memory operands the instruction reads, and lea operands (size 0)
    bool table = false;         // an indirect jump whose table is known
    int hidden = -1;            // an implicit store through this register (stos, movs): how far is not known
    // control flow
    std::vector<int> succ;      // instructions of the body
    std::vector<uint32_t> tails;  // tail calls to functions
    bool unknown_exit = false;  // a jump to code that is not a function, an indirect jump, a jump table's default
    int ret = -1;               // ret: the bytes it pops beyond the return address
    enum Call : uint8_t { None, Direct, Self, Unknown, Kernel } call = None;
};

struct FuncInfo {
    std::vector<Rec> recs;
    int entry = -1;
    bool fixed = false;
    std::string why;
    std::vector<uint32_t> callees;  // direct, for the order
};

// abstract value of a register or stack slot
struct Val {
    enum Kind : uint8_t { Bot, Entry, Stack, Other } kind = Bot;
    int32_t x = 0;  // register (Entry) or offset from entry esp (Stack)
    bool operator==(const Val& o) const { return kind == o.kind && (kind == Bot || kind == Other || x == o.x); }
    bool operator!=(const Val& o) const { return !(*this == o); }
    static Val Oth() { return {Other, 0}; }
};
Val Join(const Val& a, const Val& b) {
    if (a.kind == Val::Bot) return b;
    if (b.kind == Val::Bot) return a;
    return a == b ? a : Val::Oth();
}

struct Esp {
    enum Kind : uint8_t { Bot, Known, Unknown } kind = Bot;
    bool assumed = false;  // from the returns, not proved from the entry
    int32_t off = 0;
};

struct State {
    bool reached = false;
    Esp esp;
    Val reg[8];
    std::vector<std::pair<int32_t, Val>> slots;  // dword slots by offset; a missing slot is Other
    uint32_t defined = 0;                        // registers written on every path here
    int32_t args = 0;                            // bytes pushed since the last call (unknown callees' arguments)
    bool frame_address = false;                  // sticky: a frame address was materialized, even if its value was lost
    bool frame_escaped = false;                  // aliases may survive calls; do not recreate saved-slot proofs
};

Val Slot(const State& s, int32_t off) {
    for (auto& [o, v] : s.slots)
        if (o == off) return v;
    return Val::Oth();
}
void SetSlot(State& s, int32_t off, Val v) {
    // a store of 4 bytes at off replaces that slot and ends any slot it overlaps
    s.slots.erase(std::remove_if(s.slots.begin(), s.slots.end(), [&](auto& p) { return p.first > off - 4 && p.first < off + 4; }),
                  s.slots.end());
    if (!s.frame_escaped && v.kind != Val::Other && v.kind != Val::Bot) s.slots.push_back({off, v});
}
void Clobber(State& s, int32_t lo, int32_t hi) {  // bytes [lo, hi)
    s.slots.erase(std::remove_if(s.slots.begin(), s.slots.end(), [&](auto& p) { return p.first + 4 > lo && p.first < hi; }),
                  s.slots.end());
}

constexpr int32_t kArgsMax = 256;
void PushArg(State& s) {
    if (s.args != INT_MAX) s.args += 4;
}

bool Merge(State& a, const State& b) {
    if (!b.reached) return false;
    if (!a.reached) {
        a = b;
        return true;
    }
    bool ch = false;
    if (b.frame_address && !a.frame_address) {
        a.frame_address = true;
        ch = true;
    }
    if (b.frame_escaped && !a.frame_escaped) {
        a.frame_escaped = true;
        ch = true;
    }
    Esp e = a.esp;
    if (b.esp.kind == Esp::Bot) {
    } else if (e.kind == Esp::Bot) e = b.esp;
    else if (e.kind == Esp::Known && b.esp.kind == Esp::Known && e.off == b.esp.off) e.assumed |= b.esp.assumed;
    else e = {Esp::Unknown, false, 0};
    if (e.kind != a.esp.kind || e.off != a.esp.off || e.assumed != a.esp.assumed) {
        a.esp = e;
        ch = true;
    }
    for (int r = 0; r < 8; r++) {
        Val v = Join(a.reg[r], b.reg[r]);
        if (v != a.reg[r] || v.kind != a.reg[r].kind) {
            a.reg[r] = v;
            ch = true;
        }
    }
    std::vector<std::pair<int32_t, Val>> keep;
    for (auto& [o, v] : a.slots)
        if (Slot(b, o) == v) keep.push_back({o, v});
    if (keep.size() != a.slots.size()) {
        a.slots = keep;
        ch = true;
    }
    if ((a.defined & b.defined) != a.defined) {
        a.defined &= b.defined;
        ch = true;
    }
    if (b.args > a.args) {
        // pushes in a loop grow it on every pass: past any argument list it widens to unknown, so the loop converges
        a.args = b.args > kArgsMax ? INT_MAX : b.args;
        ch = true;
    }
    return ch;
}

bool IsFpu(const ZydisDecodedInstruction& in) {
    const char* n = ZydisMnemonicGetString(in.mnemonic);
    return n && n[0] == 'f' && in.mnemonic != ZYDIS_MNEMONIC_FNOP && in.mnemonic != ZYDIS_MNEMONIC_FWAIT;
}

bool KernelSlot(const Analysis& an, const ZydisDecodedOperand& o) {
    return o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.base == ZYDIS_REGISTER_NONE && o.mem.index == ZYDIS_REGISTER_NONE &&
           o.mem.segment != ZYDIS_REGISTER_FS && uint32_t(o.mem.disp.value) >= an.img.kernel_thunk &&
           uint32_t(o.mem.disp.value) < an.img.kernel_thunk + 0x400;
}

void Facts(const Analysis& an, Rec& r, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops) {
    auto m = in.mnemonic;
    for (int i = 0; i < in.operand_count; i++) {
        const ZydisDecodedOperand& o = ops[i];
        if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            unsigned full = 0;
            int b = RegBit(o.reg.value, full);
            if (b < 0) continue;
            uint32_t bit = 1u << b;
            if (o.actions & (ZYDIS_OPERAND_ACTION_READ | ZYDIS_OPERAND_ACTION_CONDREAD)) r.use |= bit;
            if (o.actions & (ZYDIS_OPERAND_ACTION_WRITE | ZYDIS_OPERAND_ACTION_CONDWRITE)) {
                r.def |= bit;
                bool whole = full && ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, o.reg.value) == full;
                if (whole && !(o.actions & ZYDIS_OPERAND_ACTION_CONDWRITE)) r.kill |= bit;
                else r.use |= bit;  // a partial or conditional write keeps the rest
                if (b == kEsp && i < in.operand_count_visible) r.esp_other = true;
            }
        } else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            int b = GprIndex(o.mem.base), x = GprIndex(o.mem.index);
            if (b >= 0) r.use |= 1u << b;
            if (x >= 0) r.use |= 1u << x;
            // a pop to memory has no read of its own; lea takes the address
            if (o.visibility != ZYDIS_OPERAND_VISIBILITY_HIDDEN && o.mem.segment != ZYDIS_REGISTER_FS &&
                (m == ZYDIS_MNEMONIC_LEA || (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)))
                r.mem_reads.push_back({b, x >= 0, int32_t(o.mem.disp.value), m == ZYDIS_MNEMONIC_LEA ? 0 : int32_t(o.size / 8)});
            if (o.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN && (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && b != kEsp)
                r.hidden = b;
            if (o.visibility != ZYDIS_OPERAND_VISIBILITY_HIDDEN && (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                r.mem_write = true;
                r.mem_index = x >= 0 || o.mem.segment == ZYDIS_REGISTER_FS;
                r.base = o.mem.segment == ZYDIS_REGISTER_FS ? -1 : b;
                r.disp = int32_t(o.mem.disp.value);
                r.msize = o.size / 8;
            }
        }
    }
    // a result that does not depend on the register's value: xor eax, eax and the like
    if (in.operand_count_visible >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        ops[0].reg.value == ops[1].reg.value) {
        switch (m) {
            case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_SBB: case ZYDIS_MNEMONIC_PXOR:
            case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PSUBB: case ZYDIS_MNEMONIC_PSUBW:
            case ZYDIS_MNEMONIC_PSUBD: case ZYDIS_MNEMONIC_PSUBQ: {
                unsigned full = 0;
                int b = RegBit(ops[0].reg.value, full);
                if (b >= 0 && full && ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, ops[0].reg.value) == full) {
                    r.use &= ~(1u << b);
                    r.kill |= 1u << b;
                }
                break;
            }
            default: break;
        }
    }
    // scalar and half-register SSE writes keep the rest of the xmm register (movss and movsd only from a register),
    // pinsrw the rest of an mm register too
    unsigned dw = 0;
    int db = in.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? RegBit(ops[0].reg.value, dw) : -1;
    if (db >= 8 && db < 24) {
        bool merge = false;
        switch (m) {
            case ZYDIS_MNEMONIC_MOVSS: case ZYDIS_MNEMONIC_MOVSD:
                merge = in.operand_count_visible >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER;
                break;
            case ZYDIS_MNEMONIC_ADDSS: case ZYDIS_MNEMONIC_SUBSS: case ZYDIS_MNEMONIC_MULSS: case ZYDIS_MNEMONIC_DIVSS:
            case ZYDIS_MNEMONIC_MINSS: case ZYDIS_MNEMONIC_MAXSS: case ZYDIS_MNEMONIC_SQRTSS: case ZYDIS_MNEMONIC_RSQRTSS:
            case ZYDIS_MNEMONIC_RCPSS: case ZYDIS_MNEMONIC_CMPSS: case ZYDIS_MNEMONIC_ROUNDSS:
            case ZYDIS_MNEMONIC_ADDSD: case ZYDIS_MNEMONIC_SUBSD: case ZYDIS_MNEMONIC_MULSD: case ZYDIS_MNEMONIC_DIVSD:
            case ZYDIS_MNEMONIC_MINSD: case ZYDIS_MNEMONIC_MAXSD: case ZYDIS_MNEMONIC_SQRTSD: case ZYDIS_MNEMONIC_CMPSD:
            case ZYDIS_MNEMONIC_ROUNDSD:
            case ZYDIS_MNEMONIC_CVTSI2SS: case ZYDIS_MNEMONIC_CVTSI2SD: case ZYDIS_MNEMONIC_CVTSS2SD: case ZYDIS_MNEMONIC_CVTSD2SS:
            case ZYDIS_MNEMONIC_CVTPI2PS:
            case ZYDIS_MNEMONIC_MOVLPS: case ZYDIS_MNEMONIC_MOVHPS: case ZYDIS_MNEMONIC_MOVLPD: case ZYDIS_MNEMONIC_MOVHPD:
            case ZYDIS_MNEMONIC_MOVLHPS: case ZYDIS_MNEMONIC_MOVHLPS: case ZYDIS_MNEMONIC_PINSRW: case ZYDIS_MNEMONIC_INSERTPS:
                merge = true;
                break;
            default: break;
        }
        if (db >= 16 && m != ZYDIS_MNEMONIC_PINSRW) merge = false;  // mm: the SSE forms do not apply
        if (merge) {
            r.use |= 1u << db;
            r.kill &= ~(1u << db);
        }
    }
    // the destination of bsf/bsr is kept when the source is zero, cmpxchg's are conditional
    if (m == ZYDIS_MNEMONIC_BSF || m == ZYDIS_MNEMONIC_BSR || m == ZYDIS_MNEMONIC_CMPXCHG || m == ZYDIS_MNEMONIC_CMPXCHG8B) {
        r.use |= r.def;
        r.kill = 0;
    }
    // Zydis does not report that cmps and scas move esi and edi (it does for movs, stos and lods)
    if (in.operand_count_visible == 0) {
        switch (m) {
            case ZYDIS_MNEMONIC_CMPSB: case ZYDIS_MNEMONIC_CMPSW: case ZYDIS_MNEMONIC_CMPSD:
                r.use |= 1u << 6, r.def |= 1u << 6;
                [[fallthrough]];
            case ZYDIS_MNEMONIC_SCASB: case ZYDIS_MNEMONIC_SCASW: case ZYDIS_MNEMONIC_SCASD:
                r.use |= 1u << 7, r.def |= 1u << 7;
                break;
            default: break;
        }
    }
    if (in.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE)) {
        r.use |= r.def;  // nothing happens with ecx 0
        r.kill = 0;
    }
    if (IsFpu(in)) r.use |= kX87, r.def |= kX87;
    r.use &= ~(1u << kEsp);
    r.def &= ~(1u << kEsp);
    r.kill &= ~(1u << kEsp);
    if (r.def & kX87) r.use |= kX87;
    r.kill &= ~kX87;

    // flags
    if (in.cpu_flags) {
        r.fuse = FlagBits(in.cpu_flags->tested);
        uint8_t w = FlagBits(in.cpu_flags->modified | in.cpu_flags->set_0 | in.cpu_flags->set_1);
        bool cond = false;  // the generated code writes them only for a nonzero count, or a nonzero ecx
        switch (m) {
            case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR: case ZYDIS_MNEMONIC_ROL:
            case ZYDIS_MNEMONIC_ROR: case ZYDIS_MNEMONIC_RCL: case ZYDIS_MNEMONIC_RCR: case ZYDIS_MNEMONIC_SHLD:
            case ZYDIS_MNEMONIC_SHRD: {
                const ZydisDecodedOperand& c = ops[in.operand_count_visible - 1];
                cond = !(in.operand_count_visible >= 2 && c.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && (c.imm.value.u & 31));
                if (in.operand_count_visible < 2) cond = false;  // the one-operand forms shift by 1
                break;
            }
            default: break;
        }
        if (in.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE)) cond = true;
        r.fkill = cond ? 0 : w;
    }
    if (m == ZYDIS_MNEMONIC_PUSHFD || m == ZYDIS_MNEMONIC_PUSHF || m == ZYDIS_MNEMONIC_LAHF) r.fuse = Summary::kFlags;

    // value ops
    int g0 = in.operand_count_visible > 0 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? GprIndex(ops[0].reg.value) : -1;
    int g1 = in.operand_count_visible > 1 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER ? GprIndex(ops[1].reg.value) : -1;
    bool w32_0 = g0 >= 0 && ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, ops[0].reg.value) == 32;
    bool w32_1 = g1 >= 0 && ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, ops[1].reg.value) == 32;
    auto simple_mem = [&](const ZydisDecodedOperand& o) {
        return o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.index == ZYDIS_REGISTER_NONE && o.mem.segment != ZYDIS_REGISTER_FS &&
               GprIndex(o.mem.base) >= 0;
    };
    switch (m) {
        case ZYDIS_MNEMONIC_MOV:
            if (w32_0 && w32_1) r.op = Op::MovRR, r.r0 = g0, r.r1 = g1;
            else if (w32_0 && simple_mem(ops[1]) && ops[1].size == 32)
                r.op = Op::Load, r.r0 = g0, r.base = GprIndex(ops[1].mem.base), r.disp = int32_t(ops[1].mem.disp.value);
            else if (w32_1 && simple_mem(ops[0]) && ops[0].size == 32) r.op = Op::Store, r.r1 = g1;
            if (r.op == Op::MovRR && g0 == kEsp) r.op = Op::EspSet;
            else if (r.op != Op::Plain && r.op != Op::Store && g0 == kEsp) r.op = Op::Plain;
            break;
        case ZYDIS_MNEMONIC_LEA:
            if (w32_0 && simple_mem(ops[1]))
                r.op = g0 == kEsp ? Op::EspLea : Op::Lea, r.r0 = g0, r.r1 = GprIndex(ops[1].mem.base),
                r.imm = int32_t(ops[1].mem.disp.value);
            break;
        case ZYDIS_MNEMONIC_ADD:
        case ZYDIS_MNEMONIC_SUB:
            if (w32_0 && in.operand_count_visible >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                int32_t v = int32_t(ops[1].imm.value.s);
                r.op = g0 == kEsp ? Op::EspImm : Op::AddImm;
                r.r0 = g0;
                r.imm = m == ZYDIS_MNEMONIC_ADD ? v : -v;
            }
            break;
        case ZYDIS_MNEMONIC_PUSH:
            r.op = Op::Push;
            if (w32_0) r.r0 = g0, r.push_reg = true;
            if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && !w32_0) r.esp_other = true;  // push of a segment register
            r.mem_write = false;
            break;
        case ZYDIS_MNEMONIC_POP:
            r.op = Op::Pop;
            if (w32_0) r.r0 = g0;
            else if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) r.esp_other = true;
            if (g0 == kEsp) r.esp_other = true;
            break;
        case ZYDIS_MNEMONIC_PUSHFD: r.op = Op::Push; break;
        case ZYDIS_MNEMONIC_POPFD: r.op = Op::Pop; break;
        case ZYDIS_MNEMONIC_LEAVE: r.op = Op::Leave; break;
        case ZYDIS_MNEMONIC_XCHG:
            if (w32_0 && w32_1) r.op = Op::Xchg, r.r0 = g0, r.r1 = g1;
            if (g0 == kEsp || g1 == kEsp) r.op = Op::Plain, r.esp_other = true;
            break;
        case ZYDIS_MNEMONIC_CALL: case ZYDIS_MNEMONIC_RET: case ZYDIS_MNEMONIC_JMP:
            r.mem_write = false;
            break;
        default:
            // anything else that changes esp (pushad, popad, enter, and esp, ...) is not modelled
            for (int i = 0; i < in.operand_count; i++)
                if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER && GprIndex(ops[i].reg.value) == kEsp &&
                    (ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
                    r.esp_other = true;
            break;
    }
    if (r.op == Op::Push || r.op == Op::Pop || r.op == Op::Leave || r.op == Op::EspImm || r.op == Op::EspSet || r.op == Op::EspLea)
        r.esp_other = false;
    if (m == ZYDIS_MNEMONIC_POP && g0 == kEsp) r.esp_other = true;
    if (r.op == Op::Store) {
        r.base = GprIndex(ops[0].mem.base);
        r.disp = int32_t(ops[0].mem.disp.value);
        r.msize = 4;
    }
    if ((r.def & ~(1u << kEsp)) || r.mem_write || r.op == Op::Push) {
        for (int i = 0; i < in.operand_count_visible; ++i) {
            const auto& o = ops[i];
            if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && GprIndex(o.reg.value) == kEsp &&
                (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) r.frame_value = true;
            if (m == ZYDIS_MNEMONIC_LEA && o.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                (GprIndex(o.mem.base) == kEsp || GprIndex(o.mem.index) == kEsp)) r.frame_value = true;
        }
    }
    (void)an;
}

// What one function does with the word at its entry esp, the return address (Summaries::ReturnAddresses).
struct PcUse {
    bool reads = false;      // it reads the word, takes its address, or may do either
    int32_t args = 0;        // the bytes above the word it names: its arguments, as far as fixed offsets show
    struct Site {
        uint32_t target;
        bool known;          // esp before the call (or at the tail jump) is known
        int32_t off;         // ... relative to esp at entry
    };
    std::vector<Site> calls, tails;
};

class Engine {
public:
    Engine(const Analysis& an, std::map<uint32_t, Summary>& sums) : an_(an), sums_(sums) {}

    struct Result {
        Summary s;
        bool returns = false;  // some path returns
        int32_t argw = 0;
        bool diverged = false;  // the forward pass did not converge
    };
    bool Build(uint32_t entry, FuncInfo& fi, const std::set<uint32_t>& native);
    Result Analyze(const FuncInfo& fi, struct PcUse* pc = nullptr);
    void ReturnAddressUse(const FuncInfo& fi, const std::vector<State>& in, PcUse& u);
    const std::map<uint32_t, FuncInfo>* info = nullptr;

    // A: the bytes above its return address a function may store to (its arguments), INT_MAX for any
    std::map<uint32_t, int32_t> argw;
    std::map<uint32_t, bool> esp_bot;  // no return seen (yet)

private:
    const Analysis& an_;
    std::map<uint32_t, Summary>& sums_;

    struct Pass {
        std::vector<State> in;
        std::vector<int32_t> fill;  // a call's esp after it, from the returns (INT_MIN: none)
    };
    bool Forward(const FuncInfo& fi, Pass& p);
    bool Step(const FuncInfo& fi, const Pass& p, int i, State& s, Summary* sum, int32_t* aw);
    const Summary* Callee(uint32_t t) const {
        auto it = sums_.find(t);
        return it == sums_.end() ? nullptr : &it->second;
    }
    // the change of esp a call makes (push and callee), false if not known; bot: the callee never returns
    bool CallDelta(const Rec& r, int32_t& d, bool& bot) const;
};

bool Engine::Build(uint32_t entry, FuncInfo& fi, const std::set<uint32_t>& native) {
    std::vector<uint32_t> body = an_.Body(entry);
    auto fix = [&](const char* why) {
        fi.fixed = true;
        fi.why = why;
        return true;
    };
    if (an_.cfg.summary_exceptions.count(entry)) return fix("explicit summary exception");
    if (native.count(entry)) return fix("host function may replace it");
    if (an_.cfg.trace.count(entry)) return fix("traced");
    if (an_.continuations.count(entry)) return fix("catch continuation");
    if (body.empty()) return fix("not decoded");
    std::map<uint32_t, int> index;
    for (uint32_t va : body) index[va] = 0;
    int n = 0;
    for (auto& [va, i] : index) i = n++;
    fi.recs.resize(index.size());
    fi.entry = index.count(entry) ? index[entry] : -1;
    if (fi.entry < 0) return fix("not decoded");
    for (auto& [va, i] : index) {
        Rec& r = fi.recs[i];
        r.va = va;
        if (an_.setjmp_calls.count(va) || an_.cfg.inlines.count(va)) return fix("continuation or inline statement");
        if (an_.cfg.hooks.count(va)) return fix("hook");
        const Insn* info = an_.InsnAt(va);
        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!info || info->flow == Flow::Invalid || !an_.Decode(va, in, ops)) {
            r.trap = true;
            continue;
        }
        r.flow = info->flow;
        r.target = info->target;
        if (in.mnemonic == ZYDIS_MNEMONIC_MOV && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            ops[0].mem.segment == ZYDIS_REGISTER_FS && ops[0].mem.base == ZYDIS_REGISTER_NONE &&
            ops[0].mem.index == ZYDIS_REGISTER_NONE && ops[0].mem.disp.value == 0)
            return fix("SEH frame");
        Facts(an_, r, in, ops);
        uint32_t next = va + info->len;
        if (info->flow == Flow::Call && an_.InlinesFtol(info->target)) {  // written in place: an instruction, not a call
            r = Rec{};
            r.va = va;
            r.flow = Flow::Normal;
            r.use = Summary::kX87;
            r.kill = 1u << 0 | 1u << 2;  // eax, edx
            r.def = r.kill | Summary::kX87;
        }
        // where the generated code goes for a target (CodeGen::Target)
        auto edge = [&](uint32_t t) {
            if (index.count(t)) r.succ.push_back(index[t]);
            else if (an_.functions.count(t)) r.tails.push_back(t);
            else r.unknown_exit = true;
        };
        bool falls = false;
        switch (r.flow) {
            case Flow::Normal: falls = true; break;
            case Flow::Call:
                falls = true;
                if (info->target == next) r.call = Rec::Self;
                else if (an_.functions.count(info->target)) {
                    r.call = Rec::Direct;
                    fi.callees.push_back(info->target);
                } else r.call = Rec::Unknown;
                break;
            case Flow::CallIndirect:
                falls = true;
                r.call = KernelSlot(an_, ops[0]) ? Rec::Kernel : Rec::Unknown;
                break;
            case Flow::Jcc:
                falls = true;
                edge(info->target);
                break;
            case Flow::Jmp: edge(info->target); break;
            case Flow::JmpIndirect: {
                auto jt = an_.jump_tables.find(va);
                if (jt != an_.jump_tables.end())
                    for (uint32_t t : jt->second.targets) edge(t), r.table = true;
                r.unknown_exit = true;  // the table's default, an indirect jump, a kernel thunk jump
                break;
            }
            case Flow::Ret:
                r.ret = in.operand_count_visible && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? int(ops[0].imm.value.u) : 0;
                break;
            default: r.trap = true; break;  // Stop: int3, hlt, ud2 trap
        }
        if (falls) {
            if (index.count(next)) r.succ.push_back(index[next]);
            else if (an_.InsnAt(next) || an_.functions.count(next)) edge(next);
            // else: the code traps ("fell off decoded code")
        }
    }
    return true;
}

bool Engine::CallDelta(const Rec& r, int32_t& d, bool& bot) const {
    bot = false;
    if (r.call == Rec::Self) {
        d = -4;
        return true;
    }
    if (r.call != Rec::Direct) return false;
    const Summary* s = Callee(r.target);
    if (!s || s->fixed) return false;
    auto b = esp_bot.find(r.target);
    if (b != esp_bot.end() && b->second) {
        bot = true;
        return false;
    }
    if (!s->esp_known) return false;
    d = s->esp - 4;
    return true;
}

// one instruction from state s (its in) to its out, in place; sum and aw collect writes and argument stores
bool Engine::Step(const FuncInfo& fi, const Pass& p, int i, State& s, Summary* sum, int32_t* aw) {
    const Rec& r = fi.recs[i];
    s.frame_address |= r.frame_value;
    Esp& e = s.esp;
    auto known = [&]() { return e.kind == Esp::Known; };
    auto unknown_esp = [&]() { e = {Esp::Unknown, false, 0}; };
    auto addr_of = [&](int base, int32_t disp, int32_t& off) {
        if (base == kEsp) {
            if (!known()) return false;
            off = e.off + disp;
            return true;
        }
        if (base >= 0 && s.reg[base].kind == Val::Stack) {
            off = s.reg[base].x + disp;
            return true;
        }
        return false;
    };
    auto note_store = [&](int32_t off, int32_t size) {
        if (aw && off + size > 4) *aw = std::max(*aw, off + size - 4);
    };
    // a store: the slots it overlaps end; through esp with esp not known, or through a stack address with an index,
    // every slot (and the function may store to its arguments)
    auto store = [&](int base, int32_t disp, int32_t size, bool index, Val v) {
        int32_t off;
        bool stackish = base == kEsp || (base >= 0 && s.reg[base].kind == Val::Stack);
        if (!stackish) {
            if (s.frame_address) {
                s.frame_escaped = true;
                s.slots.clear();
                if (aw) *aw = INT_MAX;
            }
            return;
        }
        if (index || !addr_of(base, disp, off)) {
            s.frame_escaped |= s.frame_address;
            s.slots.clear();
            if (aw) *aw = INT_MAX;
            return;
        }
        if (v.kind == Val::Stack && off >= 0) {
            // Publishing a frame address into the incoming argument area can
            // expose it outside this activation as well.
            s.frame_escaped = true;
            s.slots.clear();
            if (aw) *aw = INT_MAX;
            return;
        }
        note_store(off, size);
        if (size == 4) SetSlot(s, off, v);
        else Clobber(s, off, off + size);
    };
    // generic register writes
    auto write_regs = [&](uint32_t mask) {
        for (int g = 0; g < 8; g++)
            if (g != kEsp && (mask & (1u << g))) s.reg[g] = Val::Oth();
    };
    if (sum) sum->writes |= r.def & ~kGprs;
    s.defined |= r.kill;

    // explicit stores other than the value ops (pop to memory stores after esp moved: every slot)
    if (r.mem_write && r.op == Op::Pop) {
        s.frame_escaped |= s.frame_address;
        s.slots.clear();
        if (aw) *aw = INT_MAX;
    } else if (r.mem_write && r.op != Op::Store) store(r.base, r.disp, int32_t(r.msize), r.mem_index, Val::Oth());
    // implicit stores (stos, movs) through a stack address
    if (r.hidden >= 0 && (s.reg[r.hidden].kind == Val::Stack || s.frame_address)) {
        s.frame_escaped = true;
        s.slots.clear();
        if (aw) *aw = INT_MAX;
    }

    switch (r.op) {
        case Op::MovRR: {
            Val v = s.reg[r.r1];
            if (r.r1 == kEsp) v = known() && !e.assumed ? Val{Val::Stack, e.off} : Val::Oth();
            s.reg[r.r0] = v;
            break;
        }
        case Op::Load: {
            int32_t off;
            Val v = Val::Oth();
            if (addr_of(r.base, r.disp, off)) v = Slot(s, off);
            s.reg[r.r0] = v;
            break;
        }
        case Op::Store: {
            Val v = r.r1 == kEsp ? (known() && !e.assumed ? Val{Val::Stack, e.off} : Val::Oth()) : s.reg[r.r1];
            store(r.base, r.disp, 4, false, v);
            break;
        }
        case Op::Lea: {
            Val v = Val::Oth();
            if (r.r1 == kEsp && known() && !e.assumed) v = {Val::Stack, e.off + r.imm};
            else if (r.r1 >= 0 && r.r1 != kEsp && s.reg[r.r1].kind == Val::Stack) v = {Val::Stack, s.reg[r.r1].x + r.imm};
            s.reg[r.r0] = v;
            break;
        }
        case Op::AddImm:
            s.reg[r.r0] = s.reg[r.r0].kind == Val::Stack ? Val{Val::Stack, s.reg[r.r0].x + r.imm} : Val::Oth();
            break;
        case Op::EspImm:
            if (known()) e.off += r.imm;
            break;
        case Op::EspSet:
            if (s.reg[r.r1].kind == Val::Stack) e = {Esp::Known, false, s.reg[r.r1].x};
            else unknown_esp();
            break;
        case Op::EspLea:
            if (r.r1 == kEsp) {
                if (known()) e.off += r.imm;
            } else if (r.r1 >= 0 && s.reg[r.r1].kind == Val::Stack) e = {Esp::Known, false, s.reg[r.r1].x + r.imm};
            else unknown_esp();
            break;
        case Op::Push: {
            Val v = Val::Oth();
            if (r.push_reg) v = r.r0 == kEsp ? (known() && !e.assumed ? Val{Val::Stack, e.off} : Val::Oth()) : s.reg[r.r0];
            if (known()) {
                e.off -= 4;
                note_store(e.off, 4);
                SetSlot(s, e.off, v);
            } else {
                s.slots.clear();
                if (aw) *aw = INT_MAX;
            }
            bool save = r.push_reg && v.kind == Val::Entry && (v.x == 3 || v.x == 5 || v.x == 6 || v.x == 7);
            if (!save) PushArg(s);
            break;
        }
        case Op::Pop: {
            Val v = known() ? Slot(s, e.off) : Val::Oth();
            if (known()) e.off += 4;
            if (r.r0 >= 0 && r.r0 != kEsp) s.reg[r.r0] = v;
            break;
        }
        case Op::Leave: {
            Val bp = s.reg[5];
            if (bp.kind == Val::Stack) {
                e = {Esp::Known, false, bp.x};
                s.reg[5] = Slot(s, e.off);
                e.off += 4;
            } else {
                unknown_esp();
                s.reg[5] = Val::Oth();
            }
            break;
        }
        case Op::Xchg: std::swap(s.reg[r.r0], s.reg[r.r1]); break;
        default: break;
    }
    // registers written other than by the value ops
    uint32_t vdef = r.def & kGprs;
    if (r.op == Op::MovRR || r.op == Op::Load || r.op == Op::Lea || r.op == Op::AddImm || r.op == Op::Xchg) {
        vdef &= ~(1u << r.r0);
        if (r.op == Op::Xchg) vdef &= ~(1u << r.r1);
    }
    if (r.op == Op::Pop && r.r0 >= 0) vdef &= ~(1u << r.r0);
    if (r.op == Op::Leave) vdef &= ~(1u << 5);
    write_regs(vdef);
    if (r.op == Op::Pop && r.r0 >= 0) s.defined |= 1u << r.r0;
    if (r.esp_other) unknown_esp();

    // Retain the fact even when arithmetic, a join or a spill/reload loses the
    // exact offset. A callee can also retain the pointer for a later call.
    for (const auto& value : s.reg) s.frame_address |= value.kind == Val::Stack;
    for (const auto& slot : s.slots) s.frame_address |= slot.second.kind == Val::Stack;

    // calls
    if (r.call != Rec::None) {
        int32_t at = e.off;  // esp before the call pushes
        bool was_known = known();
        int32_t d = 0;
        bool bot = false;
        bool delta = CallDelta(r, d, bot);
        if (bot) return false;  // the callee does not return (yet)
        const Summary* cs = r.call == Rec::Direct ? Callee(r.target) : nullptr;
        bool summarised = cs && !cs->fixed;
        if (r.call == Rec::Self) {
            if (known()) {
                e.off -= 4;
                SetSlot(s, e.off, Val::Oth());
            }
            PushArg(s);
            return true;
        }
        if (s.frame_address) {
            s.frame_escaped = true;
            s.slots.clear();
            if (aw) *aw = INT_MAX;
        }
        // the slots the callee may store to: its frame below the call, its return address and its arguments
        if (was_known) {
            s.slots.erase(std::remove_if(s.slots.begin(), s.slots.end(), [&](auto& q) { return q.first < at; }), s.slots.end());
            int32_t a = summarised ? argw[r.target] : s.args;
            if (a == INT_MAX) Clobber(s, at, INT_MAX);
            else Clobber(s, at, at + a);
            if (aw) {
                if (a == INT_MAX) *aw = INT_MAX;
                else if (at + a > 4) *aw = std::max(*aw, at + a - 4);
            }
        } else {
            s.slots.clear();
            if (aw) *aw = INT_MAX;
        }
        s.args = 0;
        if (summarised) {
            write_regs(cs->writes);
            s.defined |= cs->must;
            if (sum) sum->writes |= cs->writes & ~kGprs;
        } else {
            write_regs(kAll);
            if (sum) sum->writes |= kAll & ~kGprs;
        }
        if (delta && was_known) e.off = at + d;
        else if (p.fill.size() && p.fill[i] != INT_MIN) e = {Esp::Known, true, p.fill[i]};
        else unknown_esp();
    }
    return true;
}

bool Engine::Forward(const FuncInfo& fi, Pass& p) {
    size_t n = fi.recs.size();
    p.in.assign(n, State{});
    State& s0 = p.in[fi.entry];
    s0.reached = true;
    s0.esp = {Esp::Known, false, 0};
    for (int r = 0; r < 8; r++) s0.reg[r] = {Val::Entry, r};
    std::vector<int> work{fi.entry};
    std::vector<char> queued(n, 0);
    queued[fi.entry] = 1;
    size_t steps = 0;
    while (!work.empty()) {
        int i = work.back();
        work.pop_back();
        queued[i] = 0;
        if (++steps > n * 64) return false;  // a safety net: the caller fixes the function
        const Rec& r = fi.recs[i];
        if (r.trap) continue;
        State s = p.in[i];
        if (!Step(fi, p, i, s, nullptr, nullptr)) continue;
        for (int t : r.succ)
            if (Merge(p.in[t], s) && !queued[t]) {
                queued[t] = 1;
                work.push_back(t);
            }
    }
    return true;
}

// A tail call runs its target's code on this function's state, and the target's returns are this function's: a small
// target (often a shared epilogue such as pop ebx; ret 4) is analysed in place, as code of this function, which keeps
// what is known about the frame (the slots it pops) instead of the target's summary from its own entry.
static const FuncInfo& Extend(const FuncInfo& fi, const std::map<uint32_t, FuncInfo>& info, FuncInfo& tmp) {
    constexpr size_t kSmall = 48, kExtra = 256;
    auto inlinable = [&](uint32_t t) {
        auto it = info.find(t);
        return it != info.end() && !it->second.fixed && it->second.entry >= 0 && it->second.recs.size() <= kSmall;
    };
    bool any = false;
    for (const Rec& r : fi.recs)
        for (uint32_t t : r.tails) any |= inlinable(t);
    if (!any) return fi;
    tmp = fi;
    std::map<uint32_t, int> placed;
    for (size_t k = 0; k < tmp.recs.size(); k++) {
        std::vector<uint32_t> keep;
        std::vector<uint32_t> tails = tmp.recs[k].tails;
        for (uint32_t t : tails) {
            auto p = placed.find(t);
            if (p == placed.end() && inlinable(t) && tmp.recs.size() + info.at(t).recs.size() <= fi.recs.size() + kExtra) {
                const FuncInfo& g = info.at(t);
                int off = int(tmp.recs.size());
                for (const Rec& r : g.recs) {
                    tmp.recs.push_back(r);
                    for (int& x : tmp.recs.back().succ) x += off;
                }
                p = placed.emplace(t, off + g.entry).first;
            }
            if (p != placed.end()) tmp.recs[k].succ.push_back(p->second);
            else keep.push_back(t);
        }
        tmp.recs[k].tails = keep;
    }
    return tmp;
}

// Reads of the return address, and addresses taken of it, through esp or a register that holds a stack address. An
// operand whose offset is not known counts as one, and so does an index into the frame: how far it goes is not known
// (Burnout 3's 00222EB0 sums 32 words from a local of one). What is left to trust is a pointer to an object of the
// frame once its offset is lost, here or in a callee: it is taken to stay within the object.
void Engine::ReturnAddressUse(const FuncInfo& fi, const std::vector<State>& in, PcUse& u) {
    auto touch = [&](int32_t off, int32_t size) {
        if (off < 4 && off + size > 0) u.reads = true;
        if (off + size > 4) u.args = std::max(u.args, off + size - 4);
    };
    // the frame pointer offsets of this function: a call that may change ebp loses the value, not the frame
    std::set<int32_t> frames;
    for (const State& s : in)
        if (s.reached && s.reg[5].kind == Val::Stack) frames.insert(s.reg[5].x);
    // the registers pushed on every path to a point and not popped since: code entered in the middle of a function pops
    // what its own entry never saved (Crimson Skies' 0018063D), whatever is pushed further on
    std::vector<uint8_t> pushed(fi.recs.size(), 0xFF);
    pushed[fi.entry] = 0;
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t k = 0; k < fi.recs.size(); k++) {
            const Rec& r = fi.recs[k];
            if (!in[k].reached || r.trap) continue;
            uint8_t o = pushed[k];
            if (r.r0 >= 0 && r.op == Op::Push && r.push_reg) o |= uint8_t(1u << r.r0);
            if (r.r0 >= 0 && r.op == Op::Pop) o &= uint8_t(~(1u << r.r0));
            for (int t : r.succ)
                if (pushed[t] & ~o) pushed[t] &= o, changed = true;
        }
    }
    // How low esp can be at a point: by what the function pushed on every path there, as a call only raises it. An esp
    // worked out from the return below that is lower still cannot be: the function was entered in its middle and pops
    // words its caller pushed, the return address first.
    std::vector<int32_t> low(fi.recs.size(), INT_MIN);  // INT_MIN: not reached yet, or not known
    low[fi.entry] = 0;
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t k = 0; k < fi.recs.size(); k++) {
            const Rec& r = fi.recs[k];
            if (!in[k].reached || r.trap || low[k] == INT_MIN) continue;
            int32_t o = low[k], d = 0;
            bool bot = false;
            if (r.op == Op::Push) d = -4;
            else if (r.op == Op::Pop) d = 4;
            else if (r.op == Op::EspImm) d = r.imm;
            else if (r.call != Rec::None && !CallDelta(r, d, bot)) d = 0;
            const bool lost = r.esp_other || r.op == Op::EspSet || r.op == Op::EspLea || r.op == Op::Leave;
            for (int t : r.succ) {
                int32_t v = std::min(o + d, 0);
                if (lost) {
                    if (!in[t].reached || in[t].esp.kind != Esp::Known || in[t].esp.assumed) continue;
                    v = std::min(in[t].esp.off, 0);
                }
                if (v > low[t]) low[t] = v, changed = true;
            }
        }
    }
    for (size_t k = 0; k < fi.recs.size(); k++) {
        const Rec& r = fi.recs[k];
        const State& s = in[k];
        if (!s.reached || r.trap) continue;
        const bool known = s.esp.kind == Esp::Known;
        if (r.esp_other) u.reads = true;  // popad, pop esp and the like
        for (const Rec::MemRead& m : r.mem_reads) {
            const int32_t size = m.size ? m.size : 1;
            if (m.index && (m.base == kEsp || (m.base >= 0 && (s.reg[m.base].kind == Val::Stack || (m.base == 5 && !frames.empty()))))) {
                u.reads = true;
                continue;
            }
            if (m.base == kEsp) {
                if (known) touch(s.esp.off + m.disp, size);
                else u.reads = true;
            } else if (m.base >= 0 && s.reg[m.base].kind == Val::Stack) touch(s.reg[m.base].x + m.disp, size);
            else if (m.base == 5)
                for (int32_t f : frames) touch(f + m.disp, size);
        }
        // esp itself as a value (mov reg, esp; push esp; arithmetic)
        if (r.frame_value && r.mem_reads.empty()) {
            if (known) touch(s.esp.off, 1);
            else u.reads = true;
        }
        if (r.op == Op::AddImm && s.reg[r.r0].kind == Val::Stack) touch(s.reg[r.r0].x + r.imm, 1);
        if (r.op == Op::Pop) {
            if (known) touch(s.esp.off, 4);
            else if (r.r0 < 0 || !(pushed[k] & (1u << r.r0))) u.reads = true;
            // else: a register saved above and restored after a call whose pops are not known
        }
        if (r.op == Op::Leave && s.reg[5].kind == Val::Stack) touch(s.reg[5].x, 4);
        if (known && s.esp.assumed && s.esp.off < low[k]) u.reads = true;
        if (r.call == Rec::Direct) u.calls.push_back({r.target, known, s.esp.off});
        for (uint32_t t : r.tails) u.tails.push_back({t, known, s.esp.off});
        if (r.unknown_exit && !r.table) u.reads = true;
    }
    if (u.args > 1024) u.args = INT_MAX;
}

Engine::Result Engine::Analyze(const FuncInfo& fi0, PcUse* pc) {
    FuncInfo ext;
    const FuncInfo& fi = info ? Extend(fi0, *info, ext) : fi0;
    Result res;
    Summary& out = res.s;
    out.fixed = false;
    out.reads = out.writes = out.must = 0;
    out.flags = 0;
    out.esp_known = false;
    size_t n = fi.recs.size();

    // reads and flags: backward liveness
    std::vector<uint32_t> live(n, 0);
    std::vector<uint8_t> flive(n, 0);
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t k = n; k-- > 0;) {
            const Rec& r = fi.recs[k];
            uint32_t lo = 0;
            uint8_t fo = 0;
            if (!r.trap) {
                for (int t : r.succ) lo |= live[t], fo |= flive[t];
                for (uint32_t t : r.tails) {
                    const Summary* s = Callee(t);
                    lo |= s ? s->reads : kAll;
                    fo |= s ? s->flags : Summary::kFlags;
                }
                if (r.unknown_exit) lo |= kAll, fo |= Summary::kFlags;
            }
            uint32_t li;
            uint8_t fi_;
            if (r.trap) li = 0, fi_ = 0;
            else {
                uint32_t kill = r.kill, use = r.use;
                if (r.call == Rec::Direct) {
                    const Summary* s = Callee(r.target);
                    if (s) {
                        kill |= s->must;
                        use |= s->reads;
                    } else use |= kAll;
                } else if (r.call == Rec::Unknown || r.call == Rec::Kernel) use |= kAll;
                // flags: a call keeps the caller's locals, and a callee loads ctx flags no call wrote (they are only
                // written for a tail call): they are not passed at a call
                li = (lo & ~kill) | use;
                fi_ = uint8_t((fo & ~r.fkill) | r.fuse);
            }
            if (li != live[k] || fi_ != flive[k]) {
                live[k] = li;
                flive[k] = fi_;
                changed = true;
            }
        }
    }
    out.reads = live[fi.entry] & kAll;
    out.flags = flive[fi.entry];

    // the esp offsets: from the entry (pass 1), from the returns (backward), then the values with the fill (pass 2)
    Pass p1;
    if (!Forward(fi, p1)) {
        res.diverged = true;
        return res;
    }
    std::vector<int32_t> bwd(n, INT_MIN);  // INT_MIN: no return below, INT_MAX: not known
    bool conflict = false;
    auto fixed_delta = [&](const Rec& r, int32_t& d) {
        if (r.trap || r.esp_other) return false;
        switch (r.op) {
            case Op::Push: d = -4; return true;
            case Op::Pop: d = 4; return true;
            case Op::EspImm: d = r.imm; return true;
            case Op::EspSet: case Op::EspLea: case Op::Leave: return false;
            default: break;
        }
        if (r.call != Rec::None) {
            bool bot;
            return CallDelta(r, d, bot);
        }
        d = 0;
        return true;
    };
    // widening (Black): a loop that pushes without popping lowers the offsets on every round and never settles; past
    // n + 2 rounds a point whose offset still changes is "not known" (INT_MAX), which is stable
    size_t rounds = 0;
    for (bool changed = true; changed;) {
        changed = false;
        const bool widen = ++rounds > n + 2;
        for (size_t k = n; k-- > 0;) {
            const Rec& r = fi.recs[k];
            // esp at a point is one value whatever path follows: one return below that pins it is enough
            int32_t o = INT_MIN;
            for (int t : r.succ) {
                int32_t b = bwd[t];
                if (b == INT_MIN) continue;
                if (o == INT_MIN || o == INT_MAX) o = b;
                else if (b != INT_MAX && b != o) conflict = true;
            }
            int32_t v;
            int32_t d;
            if (r.ret >= 0 && !r.trap) v = 0;
            else if (o == INT_MIN) v = INT_MIN;
            else if (o == INT_MAX || !fixed_delta(r, d)) v = INT_MAX;
            else v = o - d;
            if (v != bwd[k]) {
                if (widen && bwd[k] != INT_MIN && v != INT_MAX) v = INT_MAX;
                if (v != bwd[k]) {
                    bwd[k] = v;
                    changed = true;
                }
            }
        }
    }
    for (size_t k = 0; k < n; k++) {
        const State& s = p1.in[k];
        if (s.reached && s.esp.kind == Esp::Known && bwd[k] != INT_MIN && bwd[k] != INT_MAX && bwd[k] != s.esp.off) conflict = true;
    }
    Pass p2;
    bool fill = false;
    if (!conflict) {
        p2.fill.assign(n, INT_MIN);
        for (size_t k = 0; k < n; k++) {
            const Rec& r = fi.recs[k];
            int32_t d;
            if (r.call == Rec::None || r.trap || fixed_delta(r, d) || r.succ.size() != 1) continue;
            int32_t o = bwd[r.succ[0]];
            if (o != INT_MIN && o != INT_MAX) {
                p2.fill[k] = o;
                fill = true;
            }
        }
    }
    Pass* p = &p1;
    if (fill) {
        if (!Forward(fi, p2)) {
            res.diverged = true;
            return res;
        }
        p = &p2;
    }

    if (pc) {
        ReturnAddressUse(fi, p->in, *pc);
        return res;
    }

    // exits
    bool any_exit = false, esp_ok = true;
    int32_t esp = 0;
    out.must = kAll;
    int32_t aw = 0;
    int32_t ret = -2;  // -2 none yet, -1 differing or a tail exit
    auto exit_esp = [&](bool ok, int32_t d) {
        if (!ok) esp_ok = false;
        else if (!any_exit) esp = d;
        else if (esp != d) esp_ok = false;
        any_exit = true;
    };
    for (size_t k = 0; k < n; k++) {
        const Rec& r = fi.recs[k];
        if (r.trap || !p->in[k].reached) continue;
        State s = p->in[k];
        Summary acc;
        acc.writes = 0;
        if (!Step(fi, *p, int(k), s, &acc, &aw)) {
            out.writes |= acc.writes;
            continue;
        }
        out.writes |= acc.writes;
        if (r.call == Rec::Direct) {
            const Summary* cs = Callee(r.target);
            if (cs && (cs->reads | cs->writes) & kX87) out.writes |= kX87;
        }
        auto leave = [&](const State& x, bool esp_ok_here, int32_t d) {
            for (int g = 0; g < 8; g++)
                if (g != kEsp && !(x.reg[g].kind == Val::Entry && x.reg[g].x == g)) out.writes |= 1u << g;
            out.must &= x.defined;
            exit_esp(esp_ok_here, d);
        };
        if (r.ret >= 0) {
            ret = ret == -2 || ret == 4 + r.ret ? 4 + r.ret : -1;
            // the state before the ret: Step changed nothing for ret but the facts
            const State& b = p->in[k];
            leave(b, b.esp.kind == Esp::Known && !b.esp.assumed, b.esp.off + 4 + r.ret);
        }
        if (!r.tails.empty() || r.unknown_exit) ret = -1;
        for (uint32_t t : r.tails) {
            const State& b = p->in[k];
            const Summary* cs = Callee(t);
            State x = b;
            if (!cs || cs->fixed) {  // the target may change anything
                for (int g = 0; g < 8; g++)
                    if (g != kEsp) x.reg[g] = Val::Oth();
                out.writes |= kAll & ~kGprs;
                leave(x, false, 0);
                aw = INT_MAX;
                continue;
            }
            auto bt = esp_bot.find(t);
            if (bt != esp_bot.end() && bt->second) continue;  // does not return (yet)
            for (int g = 0; g < 8; g++)
                if (g != kEsp && (cs->writes & (1u << g))) x.reg[g] = Val::Oth();
            x.defined |= cs->must;
            out.writes |= cs->writes & ~kGprs;
            if (b.esp.kind == Esp::Known && !b.esp.assumed) {
                int32_t a = argw[t];
                // the callee's arguments are this function's slots from esp + 4 up
                if (a == INT_MAX) aw = INT_MAX;
                else if (b.esp.off + 4 + a > 4) aw = std::max(aw, b.esp.off + a);
            } else aw = INT_MAX;
            leave(x, b.esp.kind == Esp::Known && !b.esp.assumed && cs->esp_known, b.esp.off + cs->esp);
        }
        if (r.unknown_exit) {  // an indirect jump or one out of the decoded code: anything may change
            State x = p->in[k];
            for (int g = 0; g < 8; g++)
                if (g != kEsp) x.reg[g] = Val::Oth();
            out.writes |= kAll & ~kGprs;
            leave(x, false, 0);
            aw = INT_MAX;
        }
    }
    // the x87 state: any x87 instruction reads and writes it
    for (const Rec& r : fi.recs)
        if ((r.use | r.def) & kX87) out.reads |= kX87, out.writes |= kX87;
    if (out.writes & kX87) out.reads |= kX87;
    if (!any_exit) out.must = kAll;  // never returns: nothing to say at a return
    out.must &= out.writes;
    out.esp_known = any_exit && esp_ok;
    out.esp = out.esp_known ? esp : 0;
    // a tail call in the function's own code leaves through the target's code even where it was analysed in place
    for (const Rec& r : fi0.recs)
        if (!r.tails.empty()) ret = -1;
    out.ret = ret < 0 ? -1 : ret;
    res.returns = any_exit;
    res.argw = aw > 1024 ? INT_MAX : aw;  // more than any argument list: a recursion that keeps growing it
    return res;
}

}  // namespace

std::set<uint32_t> ScanNative(const std::vector<std::string>& dirs, bool scan_comments) {
    std::set<uint32_t> out;
    for (const std::string& d : dirs) {
        std::error_code ec;
        if (!fs::exists(d, ec)) {
            std::fprintf(stderr, "native_sources: %s does not exist\n", d.c_str());
            continue;
        }
        for (auto it = fs::recursive_directory_iterator(d, ec); it != fs::recursive_directory_iterator(); it.increment(ec)) {
            if (ec) break;
            if (!it->is_regular_file()) continue;
            std::string ext = it->path().extension().string();
            if (ext != ".cpp" && ext != ".h" && ext != ".c" && ext != ".hpp" && ext != ".inc" && ext != ".cc") continue;
            std::ifstream f(it->path(), std::ios::binary);
            std::string t((std::istreambuf_iterator<char>(f)), {});
            auto symbols = NativeSourceSymbols(t, scan_comments);
            out.insert(symbols.begin(), symbols.end());
        }
    }
    return out;
}

void Summaries::Run(const Analysis& an, const std::set<uint32_t>& native_in) {
    std::set<uint32_t> native = native_in;
    for (auto& [name, va] : an.cfg.symbols)
        if (va) native.insert(va);
    Engine eng(an, sums_);
    std::map<uint32_t, FuncInfo> info;
    eng.info = &info;
    for (uint32_t f : an.functions) {
        FuncInfo& fi = info[f];
        eng.Build(f, fi, native);
        Summary s;
        if (fi.fixed) s.why = fi.why;
        else {
            s.fixed = false;
            s.reads = s.writes = 0;
            s.must = kAll;
            s.flags = 0;
            s.esp_known = false;
            eng.esp_bot[f] = true;
            eng.argw[f] = 0;
        }
        sums_[f] = s;
    }
    // callees first
    std::vector<uint32_t> order;
    {
        std::set<uint32_t> seen;
        for (uint32_t root : an.functions) {
            if (seen.count(root)) continue;
            std::vector<std::pair<uint32_t, size_t>> st{{root, 0}};
            seen.insert(root);
            while (!st.empty()) {
                auto& [f, i] = st.back();
                const FuncInfo& fi = info[f];
                if (i < fi.callees.size()) {
                    uint32_t c = fi.callees[i++];
                    if (info.count(c) && seen.insert(c).second) st.push_back({c, 0});
                    continue;
                }
                order.push_back(f);
                st.pop_back();
            }
        }
    }
    int rounds = 0;
    std::map<uint32_t, int> grow;
    for (bool changed = true; changed; rounds++) {
        changed = false;
        for (uint32_t f : order) {
            FuncInfo& fi = info[f];
            if (fi.fixed) continue;
            Engine::Result res = eng.Analyze(fi);
            if (res.diverged) {
                fi.fixed = true;
                fi.why = "no convergence";
                sums_[f] = Summary{};
                sums_[f].why = fi.why;
                eng.esp_bot[f] = false;
                changed = true;
                continue;
            }
            const Summary& a = res.s;
            bool bot = !res.returns;
            int32_t aw = res.argw;
            Summary& s = sums_[f];
            Summary n = s;
            n.reads |= a.reads;
            n.writes |= a.writes;
            n.must &= a.must;
            n.must &= n.writes;
            n.flags |= a.flags;
            n.ret = a.ret;  // for the fuzzer only, not part of the fixed point
            bool was_bot = eng.esp_bot[f];
            bool now_bot = was_bot && bot;  // a function with a return stays with one
            if (!bot) {
                if (was_bot) n.esp_known = a.esp_known, n.esp = a.esp;
                else if (!a.esp_known || !n.esp_known || a.esp != n.esp) n.esp_known = false, n.esp = 0;
            }
            int32_t naw = std::max(eng.argw[f], aw);
            // widening: an argument area that keeps growing (a recursion through a tail call) is any
            if (naw > eng.argw[f] && ++grow[f] > 3) naw = INT_MAX;
            if (naw > 1024) naw = INT_MAX;
            if (n.reads != s.reads || n.writes != s.writes || n.must != s.must || n.flags != s.flags ||
                n.esp_known != s.esp_known || n.esp != s.esp || now_bot != was_bot || naw != eng.argw[f]) {
                changed = true;
                s = n;
                eng.esp_bot[f] = now_bot;
                eng.argw[f] = naw;
            }
        }
        if (rounds > 200) {
            std::fprintf(stderr, "summaries: no fixed point after %d rounds, every function fixed\n", rounds);
            for (auto& [f, s] : sums_) s = Summary{};
            break;
        }
    }
    // The return address. A tail call's target finds this function's own at its entry when esp is back there, and a
    // callee that names more argument bytes than were pushed reaches it from below. Fixed functions may do anything
    // with their own; as elsewhere in this file they are taken to use no more arguments than their caller pushed.
    std::map<uint32_t, PcUse> uses;
    for (uint32_t f : an.functions) {
        const FuncInfo& fi = info[f];
        if (fi.fixed || sums_[f].fixed) continue;
        if (eng.Analyze(fi, &uses[f]).diverged) uses[f].reads = true;
    }
    for (bool changed = true; changed;) {
        changed = false;
        for (auto& [f, u] : uses) {
            bool reads = u.reads;
            int32_t args = u.args;
            auto over = [&](int32_t off, int32_t a) {  // the target names [off + 4, off + 4 + a) of this frame
                if (a == INT_MAX || off + 4 + a > 1024) args = INT_MAX;
                else if (a) args = std::max(args, off + a);
                if (a && off < 0 && (a == INT_MAX || off + 4 + a > 0)) reads = true;
            };
            for (const PcUse::Site& c : u.calls) {
                auto t = uses.find(c.target);
                if (t == uses.end() || !t->second.args) continue;
                if (c.known) over(c.off - 4, t->second.args);  // below the pushed return address
                else reads = true;
            }
            for (const PcUse::Site& c : u.tails) {
                auto t = uses.find(c.target);
                if (t == uses.end() || !c.known || t->second.reads) reads = true;
                else over(c.off, t->second.args);
            }
            if (reads != u.reads || args > u.args) {
                u.reads = reads;
                u.args = std::max(u.args, args);
                changed = true;
            }
        }
    }
    size_t blind = 0;
    for (auto& [f, u] : uses) {
        sums_[f].reads_pc = u.reads;
        blind += !u.reads;
    }
    // a function that never returns keeps the empty sets (no caller continues after it); its esp is not known
    size_t fixed = 0, known = 0, pres = 0;
    std::map<std::string, size_t> why;
    for (auto& [f, s] : sums_) {
        if (s.fixed) {
            fixed++;
            why[s.why]++;
            continue;
        }
        known += s.esp_known;
        pres += (~s.writes & 0xE8u) == 0xE8u;  // ebx, ebp, esi, edi all kept
    }
    char buf[256];
    std::snprintf(buf, sizeof buf, "summaries %zu functions, %d rounds, fixed %zu, esp known %zu, ebx/ebp/esi/edi kept %zu, "
                  "return address unused %zu\n",
                  sums_.size(), rounds, fixed, known, pres, blind);
    stats_ = buf;
    for (auto& [w, c] : why) {
        std::snprintf(buf, sizeof buf, "summaries fixed (%s) %zu\n", w.c_str(), c);
        stats_ += buf;
    }
}
