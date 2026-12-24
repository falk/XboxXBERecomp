#include "codegen.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <cstdarg>

namespace fs = std::filesystem;

static std::string Fmt(const char* f, ...) __attribute__((format(printf, 1, 2)));
static std::string Fmt(const char* f, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, f);
    std::vsnprintf(buf, sizeof(buf), f, ap);
    va_end(ap);
    return buf;
}

std::string CodeGen::Hex(uint32_t v) const { return Fmt("0x%Xu", v); }
std::string CodeGen::FuncName(uint32_t va) const {
    auto it = named_.find(va);
    return it != named_.end() ? "sub_" + it->second : Fmt("sub_%08X", va);
}

// an indirect call or jump of a target only known at run time; with icall_cache through the site's own word of the
// partition's x86_icache array
std::string CodeGen::IcallSite(const std::string& target, uint32_t pc) {
    if (!an_.cfg.icall_cache) return "x86_icall_fast(ctx, base, " + target + ")";
    if (an_.cfg.icall_profile)
        return Fmt("x86_icall_site_profile(ctx, base, %s, &x86_icache[%zu], 0x%Xu)", target.c_str(), icache_n_++, pc);
    return Fmt("x86_icall_site(ctx, base, %s, &x86_icache[%zu])", target.c_str(), icache_n_++);
}

std::string CodeGen::CType(unsigned bits, bool s) const {
    switch (bits) {
        case 8: return s ? "int8_t" : "uint8_t";
        case 16: return s ? "int16_t" : "uint16_t";
        case 64: return s ? "int64_t" : "uint64_t";
        default: return s ? "int32_t" : "uint32_t";
    }
}

static const char* Reg32Name(ZydisRegister r) {
    switch (r) {
        case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_AX: case ZYDIS_REGISTER_AL: case ZYDIS_REGISTER_AH: return "ctx.eax";
        case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_CH: return "ctx.ecx";
        case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_DH: return "ctx.edx";
        case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_BX: case ZYDIS_REGISTER_BL: case ZYDIS_REGISTER_BH: return "ctx.ebx";
        case ZYDIS_REGISTER_ESP: case ZYDIS_REGISTER_SP: return "ctx.esp";
        case ZYDIS_REGISTER_EBP: case ZYDIS_REGISTER_BP: return "ctx.ebp";
        case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_SI: return "ctx.esi";
        case ZYDIS_REGISTER_EDI: case ZYDIS_REGISTER_DI: return "ctx.edi";
        default: return nullptr;
    }
}

static bool IsHigh8(ZydisRegister r) {
    return r == ZYDIS_REGISTER_AH || r == ZYDIS_REGISTER_CH || r == ZYDIS_REGISTER_DH || r == ZYDIS_REGISTER_BH;
}

static int RegClassIndex(ZydisRegister r, ZydisRegister first) { return int(r - first); }

std::string CodeGen::RegRead(ZydisRegister r) const {
    if (const char* n = Reg32Name(r)) {
        unsigned w = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, r);
        if (w == 32) return n;
        if (w == 16) return Fmt("((uint16_t)%s)", n);
        if (IsHigh8(r)) return Fmt("((uint8_t)(%s >> 8))", n);
        return Fmt("((uint8_t)%s)", n);
    }
    if (r >= ZYDIS_REGISTER_ST0 && r <= ZYDIS_REGISTER_ST7) return Fmt("X87_ST(%d)", RegClassIndex(r, ZYDIS_REGISTER_ST0));
    if (r >= ZYDIS_REGISTER_MM0 && r <= ZYDIS_REGISTER_MM7) return Fmt("ctx.mm[%d]", RegClassIndex(r, ZYDIS_REGISTER_MM0));
    if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM7) return Fmt("ctx.xmm[%d]", RegClassIndex(r, ZYDIS_REGISTER_XMM0));
    return "0u";
}

std::string CodeGen::RegWrite(ZydisRegister r, const std::string& v) const {
    if (const char* n = Reg32Name(r)) {
        unsigned w = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, r);
        if (w == 32) return Fmt("%s = (uint32_t)(%s);", n, v.c_str());
        if (w == 16) return Fmt("%s = (%s & 0xFFFF0000u) | (uint16_t)(%s);", n, n, v.c_str());
        if (IsHigh8(r)) return Fmt("%s = (%s & 0xFFFF00FFu) | ((uint32_t)(uint8_t)(%s) << 8);", n, n, v.c_str());
        return Fmt("%s = (%s & 0xFFFFFF00u) | (uint8_t)(%s);", n, n, v.c_str());
    }
    if (r >= ZYDIS_REGISTER_ST0 && r <= ZYDIS_REGISTER_ST7)
        return Fmt("X87_ST(%d) = %s;", RegClassIndex(r, ZYDIS_REGISTER_ST0), v.c_str());
    if (r >= ZYDIS_REGISTER_MM0 && r <= ZYDIS_REGISTER_MM7)
        return Fmt("ctx.mm[%d] = %s;", RegClassIndex(r, ZYDIS_REGISTER_MM0), v.c_str());
    return Fmt("/* write to segment or unknown register */ (void)(%s);", v.c_str());
}

std::string CodeGen::AddrExpr(const ZydisDecodedOperand& o, bool seg) const {
    std::string e;
    if (o.mem.base != ZYDIS_REGISTER_NONE) {
        const char* n = Reg32Name(o.mem.base);
        e = n ? n : "0u";
    }
    if (o.mem.index != ZYDIS_REGISTER_NONE) {
        const char* n = Reg32Name(o.mem.index);
        if (!e.empty()) e += " + ";
        e += n ? n : "0u";
        if (o.mem.scale > 1) e += Fmt(" * %uu", o.mem.scale);
    }
    uint32_t disp = uint32_t(o.mem.disp.value);
    if (o.mem.disp.has_displacement && disp) {
        if (!e.empty()) e += " + ";
        e += Hex(disp);
    }
    if (e.empty()) e = "0u";
    if (seg && o.mem.segment == ZYDIS_REGISTER_FS) e = "ctx.fs_base + " + e;
    return "(uint32_t)(" + e + ")";
}

std::string CodeGen::Mem(unsigned bits, const std::string& ea) const {
    switch (bits) {
        case 8: return "X86_MEM8(" + ea + ")";
        case 16: return "X86_MEM16(" + ea + ")";
        case 64: return "X86_MEM64(" + ea + ")";
        default: return "X86_MEM32(" + ea + ")";
    }
}

std::string CodeGen::Read(const ZydisDecodedOperand& o, const std::string& ea) const {
    switch (o.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: return RegRead(o.reg.value);
        case ZYDIS_OPERAND_TYPE_MEMORY: return Mem(o.size, ea);
        case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
            uint64_t v = o.imm.value.u;
            return Hex(uint32_t(v));
        }
        default: return "0u";
    }
}

std::string CodeGen::Write(const ZydisDecodedOperand& o, const std::string& ea, const std::string& v) const {
    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) return RegWrite(o.reg.value, v);
    if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) return Mem(o.size, ea) + " = (" + CType(o.size) + ")(" + v + ");";
    return "/* bad write */";
}

std::string CodeGen::Text(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops) const {
    static ZydisFormatter fmt = [] {
        ZydisFormatter f;
        ZydisFormatterInit(&f, ZYDIS_FORMATTER_STYLE_INTEL);
        return f;
    }();
    char buf[256];
    ZydisFormatterFormatInstruction(&fmt, &in, ops, in.operand_count_visible, buf, sizeof(buf), va, nullptr);
    for (char* p = buf; *p; p++)
        if (*p == '*' && p[1] == '/') *p = 'x';
    return buf;
}

void CodeGen::Unimpl(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops) {
    std::string t = Text(va, in, ops);
    unimpl_[ZydisMnemonicGetString(in.mnemonic)]++;
    std::string esc;
    for (char c : t) esc += c == '"' ? '\'' : c;
    Line(Fmt("\tx86_trap(ctx, 0x%X, \"unimplemented: %s\");", va, esc.c_str()));
}

// Only a candidate. The runtime load and miss path must survive even for
// read-only image sections (relocation, patches and imported pointers).
uint32_t CodeGen::SlotTarget(const ZydisDecodedOperand& op) const {
    if (!an_.cfg.auto_icalls || !an_.cfg.AutoAllowed(entry_) || op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.size != 32 ||
        op.mem.type != ZYDIS_MEMOP_TYPE_MEM || op.mem.segment != ZYDIS_REGISTER_DS ||
        op.mem.base != ZYDIS_REGISTER_NONE || op.mem.index != ZYDIS_REGISTER_NONE) return 0;
    const uint32_t slot = uint32_t(op.mem.disp.value);
    const auto* section = an_.img.SectionAt(slot);
    uint32_t target;
    if (!section || section->rsize < 4 || slot - section->va > section->rsize - 4 ||
        !an_.img.Read32(slot, target) || !target || !an_.functions.count(target) ||
        an_.continuations.count(target) || !CallSummary(target)) return 0;
    return target;
}

// DEC r32 / JNZ terminates even for an initial zero (unsigned wrap).
// Only admit straight-line register arithmetic that never writes the counter.
// Keep barriers for all guest memory, hooks, nested branches and spin loops.
bool CodeGen::CountedLoop(uint32_t first, uint32_t branch) const {
    if (first >= branch || branch - first > 64 || !body_set_.count(first)) return false;
    std::set<ZydisRegister> written;
    for (uint32_t pc = first; pc < branch;) {
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!body_set_.count(pc) || an_.cfg.hooks.count(pc) || an_.cfg.inlines.count(pc) ||
            !an_.Decode(pc, ins, ops) || !ins.length || ins.length > branch - pc ||
            !ins.operand_count_visible || ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
            ops[0].size != 32 || !Reg32Name(ops[0].reg.value) || ops[0].reg.value == ZYDIS_REGISTER_ESP)
            return false;
        pc += ins.length;
        if (pc == branch)
            return ins.mnemonic == ZYDIS_MNEMONIC_DEC && !written.count(ops[0].reg.value);
        switch (ins.mnemonic) {
            case ZYDIS_MNEMONIC_MOV: case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB:
            case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR:
            case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC: break;
            default: return false;
        }
        for (unsigned j = 1; j < ins.operand_count_visible; ++j)
            if (ops[j].type != ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                (ops[j].type != ZYDIS_OPERAND_TYPE_REGISTER || !Reg32Name(ops[j].reg.value))) return false;
        written.insert(ops[0].reg.value);
    }
    return false;
}

std::string CodeGen::Target(uint32_t t) {
    if (body_set_.count(t) && t != entry_) {
        labels_.insert(t);
        return Fmt("goto loc_%08X;", t);
    }
    if (t == entry_) {
        labels_.insert(t);
        return Fmt("goto loc_%08X;", t);
    }
    // a tail call: the static x87 stack goes back to ctx first
    if (an_.functions.count(t))
        return Fmt("{ %s%s%s(ctx, base); return; }", SaveFlags(t).c_str(), X87Out().c_str(), FuncName(t).c_str());
    return Fmt("{ X86_SAVE_FLAGS(); %sx86_icall_fast(ctx, base, 0x%Xu); return; }", X87Out().c_str(), t);
}

const Summary* CodeGen::CallSummary(uint32_t t) const {
    if (!sums_on_ || !an_.cfg.call_summaries) return nullptr;
    const Summary* s = sums_.Find(t);
    return s && !s->fixed ? s : nullptr;
}

const char* CodeGen::PushReturn(uint32_t t) {
    const Summary* s = an_.cfg.elide_return_pc ? CallSummary(t) : nullptr;
    if (!s || s->reads_pc) return "X86_PUSH32";
    ++return_pcs_elided_;
    return "X86_SKIP_PC";
}

bool CodeGen::CallTouchesX87(uint32_t t) const {
    const Summary* s = CallSummary(t);
    return !s || ((s->reads | s->writes) & Summary::kX87);
}

std::string CodeGen::InlineLeaf(uint32_t target) {
    // Reuse the summary exclusion boundary: host replacements, hooks, traces,
    // SEH, continuations and explicit exceptions must keep their actual call.
    if (!an_.cfg.inline_leaf || !CallSummary(target)) return "";
    auto body = an_.Body(target);
    if (body.empty() || body.size() > (an_.cfg.inline_short_leaf ? 3u : 2u) || body.front() != target) return "";
    ZydisDecodedInstruction ret;
    ZydisDecodedOperand rops[ZYDIS_MAX_OPERAND_COUNT];
    if (!an_.Decode(body.back(), ret, rops) || ret.mnemonic != ZYDIS_MNEMONIC_RET) return "";
    uint32_t cleanup = 4;
    if (ret.operand_count_visible) {
        if (ret.operand_count_visible != 1 || rops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return "";
        cleanup += uint32_t(rops[0].imm.value.u);
    }
    std::string code;
    // Build the whole substitution before emitting anything. A second operation
    // may use the first result, so keep each assignment in guest order.
    for (size_t i = 0; i + 1 < body.size(); ++i) {
        ZydisDecodedInstruction ins;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!an_.Decode(body[i], ins, ops) || body[i] + ins.length != body[i + 1] ||
            ins.operand_count_visible != 2 || ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
            ops[0].size != 32 || !Reg32Name(ops[0].reg.value) || ops[0].reg.value == ZYDIS_REGISTER_ESP)
            return "";
        const auto& src = ops[1];
        const bool lea = ins.mnemonic == ZYDIS_MNEMONIC_LEA;
        const bool extend = ins.mnemonic == ZYDIS_MNEMONIC_MOVZX || ins.mnemonic == ZYDIS_MNEMONIC_MOVSX;
        if (ins.mnemonic != ZYDIS_MNEMONIC_MOV &&
            (!an_.cfg.inline_short_leaf || (!lea && !extend) || src.type != ZYDIS_OPERAND_TYPE_MEMORY))
            return "";
        std::string value;
        if (src.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if ((!lea && !an_.cfg.inline_load_leaf) || ins.address_width != 32 ||
                (extend ? (src.size != 8 && src.size != 16) : src.size != 32) ||
                src.mem.type != (lea ? ZYDIS_MEMOP_TYPE_AGEN : ZYDIS_MEMOP_TYPE_MEM) ||
                (src.mem.segment != ZYDIS_REGISTER_DS && src.mem.segment != ZYDIS_REGISTER_SS) ||
                (src.mem.base != ZYDIS_REGISTER_NONE && !Reg32Name(src.mem.base)) ||
                (src.mem.index != ZYDIS_REGISTER_NONE && !Reg32Name(src.mem.index))) return "";
            // LEA wraps at guest width without dereferencing. Real loads must
            // use the ordinary accessor, including for the pushed PC at [esp].
            value = lea ? AddrExpr(src, false) : Read(src, AddrExpr(src));
            if (extend)
                value = "(uint32_t)(" + CType(src.size, ins.mnemonic == ZYDIS_MNEMONIC_MOVSX) + ")(" + value + ")";
        } else {
            if (src.size != 32 || (src.type != ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                (src.type != ZYDIS_OPERAND_TYPE_REGISTER || !Reg32Name(src.reg.value)))) return "";
            value = Read(src, "");
        }
        code += Write(ops[0], "", value) + " ";
    }
    ++inline_leaf_calls_;
    return code + Fmt("ctx.esp += %uu;", cleanup);
}

// flags go to ctx only for a tail call (a call keeps them in the caller's locals); with flag liveness only those the
// target may read before writing
std::string CodeGen::SaveFlags(uint32_t t) const {
    const Summary* s = sums_on_ && an_.cfg.flag_liveness ? sums_.Find(t) : nullptr;
    if (!s || s->fixed || s->flags == Summary::kFlags) return "X86_SAVE_FLAGS(); ";
    static const char* const names[5] = {"cf", "zf", "sf", "of", "pf"};
    std::string r;
    for (int i = 0; i < 5; i++)
        if (s->flags & (1u << i)) r += Fmt("ctx.%s = %s; ", names[i], names[i]);
    return r;
}

std::string CodeGen::Cond(ZydisMnemonic m) {
    if (pending_.valid && pending_.is_float) {
        // comiss/ucomiss set ZF,PF,CF = 1,1,1 unordered, 0,0,1 less, 1,0,0 equal, 0,0,0 greater; an ordered C++
        // comparison is false on NaN, so each condition is written to be true or false on unordered as the flags are
        switch (m) {
            case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_CMOVB: return "!(fa >= fb)";
            case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_SETNB: case ZYDIS_MNEMONIC_CMOVNB: return "fa >= fb";
            case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_CMOVBE: return "!(fa > fb)";
            case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_SETNBE: case ZYDIS_MNEMONIC_CMOVNBE: return "fa > fb";
            case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_CMOVZ: return "!(fa < fb || fa > fb)";
            case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_SETNZ: case ZYDIS_MNEMONIC_CMOVNZ: return "(fa < fb || fa > fb)";
            case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_SETP: case ZYDIS_MNEMONIC_CMOVP: return "__builtin_isunordered(fa, fb)";
            case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_SETNP: case ZYDIS_MNEMONIC_CMOVNP: return "!__builtin_isunordered(fa, fb)";
            default: break;
        }
    } else if (pending_.valid) {
        unsigned w = pending_.bits;
        std::string U = "(" + CType(w) + ")", S = "(" + CType(w, true) + ")";
        std::string a = U + "ca", b = U + "cb", sa = S + "ca", sb = S + "cb";
        if (pending_.is_test) {
            std::string r = "(" + U + "(ca & cb))", sr = "(" + S + "(ca & cb))";
            switch (m) {
                case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_CMOVZ: return r + " == 0";
                case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_SETNZ: case ZYDIS_MNEMONIC_CMOVNZ: return r + " != 0";
                case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_CMOVS:
                case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_CMOVL: return sr + " < 0";
                case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_SETNS: case ZYDIS_MNEMONIC_CMOVNS:
                case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_SETNL: case ZYDIS_MNEMONIC_CMOVNL: return sr + " >= 0";
                case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_CMOVLE: return sr + " <= 0";
                case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_SETNLE: case ZYDIS_MNEMONIC_CMOVNLE: return sr + " > 0";
                case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_CMOVBE: return r + " == 0";
                case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_SETNBE: case ZYDIS_MNEMONIC_CMOVNBE: return r + " != 0";
                default: break;
            }
        } else {
            switch (m) {
                case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_CMOVZ: return a + " == " + b;
                case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_SETNZ: case ZYDIS_MNEMONIC_CMOVNZ: return a + " != " + b;
                case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_CMOVB: return a + " < " + b;
                case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_SETNB: case ZYDIS_MNEMONIC_CMOVNB: return a + " >= " + b;
                case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_CMOVBE: return a + " <= " + b;
                case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_SETNBE: case ZYDIS_MNEMONIC_CMOVNBE: return a + " > " + b;
                case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_CMOVL: return sa + " < " + sb;
                case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_SETNL: case ZYDIS_MNEMONIC_CMOVNL: return sa + " >= " + sb;
                case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_CMOVLE: return sa + " <= " + sb;
                case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_SETNLE: case ZYDIS_MNEMONIC_CMOVNLE: return sa + " > " + sb;
                case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_CMOVS: return "(" + S + "(" + a + " - " + b + ")) < 0";
                case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_SETNS: case ZYDIS_MNEMONIC_CMOVNS: return "(" + S + "(" + a + " - " + b + ")) >= 0";
                default: break;
            }
        }
    }
    switch (m) {
        case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_SETO: case ZYDIS_MNEMONIC_CMOVO: return "of";
        case ZYDIS_MNEMONIC_JNO: case ZYDIS_MNEMONIC_SETNO: case ZYDIS_MNEMONIC_CMOVNO: return "!of";
        case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_CMOVB: case ZYDIS_MNEMONIC_FCMOVB: return "cf";
        case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_SETNB: case ZYDIS_MNEMONIC_CMOVNB: case ZYDIS_MNEMONIC_FCMOVNB: return "!cf";
        case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_CMOVZ: case ZYDIS_MNEMONIC_FCMOVE: return "zf";
        case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_SETNZ: case ZYDIS_MNEMONIC_CMOVNZ: case ZYDIS_MNEMONIC_FCMOVNE: return "!zf";
        case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_CMOVBE: case ZYDIS_MNEMONIC_FCMOVBE: return "(cf | zf)";
        case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_SETNBE: case ZYDIS_MNEMONIC_CMOVNBE: case ZYDIS_MNEMONIC_FCMOVNBE: return "!(cf | zf)";
        case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_CMOVS: return "sf";
        case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_SETNS: case ZYDIS_MNEMONIC_CMOVNS: return "!sf";
        case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_SETP: case ZYDIS_MNEMONIC_CMOVP: case ZYDIS_MNEMONIC_FCMOVU: return "pf";
        case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_SETNP: case ZYDIS_MNEMONIC_CMOVNP: case ZYDIS_MNEMONIC_FCMOVNU: return "!pf";
        case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_CMOVL: return "(sf != of)";
        case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_SETNL: case ZYDIS_MNEMONIC_CMOVNL: return "(sf == of)";
        case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_CMOVLE: return "(zf | (sf != of))";
        case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_SETNLE: case ZYDIS_MNEMONIC_CMOVNLE: return "(!zf && sf == of)";
        case ZYDIS_MNEMONIC_JCXZ: return "(uint16_t)ctx.ecx == 0";
        case ZYDIS_MNEMONIC_JECXZ: return "ctx.ecx == 0";
        default: return "false /* unknown condition */";
    }
}

void CodeGen::EmitInsn(uint32_t va, const ZydisDecodedInstruction& in, const ZydisDecodedOperand* ops, uint32_t next_body) {
    insn_count_++;
    bool keep_pending = false;
    auto m = in.mnemonic;
    uint32_t next = va + in.length;

    // control flow first; calls, tail calls and returns write the static x87 stack back to ctx (X87Out), and a call
    // reloads it after (X87In)
    std::string xout = X87Out();
    switch (m) {
        case ZYDIS_MNEMONIC_CALL: {
            bool x87_sync = true;
            if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                uint32_t t = uint32_t(next + ops[0].imm.value.s);
                if (t == next) {  // call $+5 only pushes eip
                    Line(Fmt("\tX86_PUSH32(0x%Xu);", next));
                    pending_.valid = false;
                    return;
                } else if (an_.InlinesFtol(t)) {
                    // st0 to edx:eax and a pop; no other register the code after it may use changes, and no flag local.
                    // The registers and slots only the original's leftovers need are named so that they do not become
                    // locals (X86_ANY) or dirty slots.
                    ++inline_ftols_;
                    const std::string regs = Fmt("ctx.eax, X86_ANY(ecx), ctx.edx, ctx.esp, X86_ANY(ebp), 0x%Xu", next);
                    if (x87_static_) {
                        const int st0 = ((0 - x87_depth_) % 8 + 8) % 8, free = (st0 + 7) % 8;
                        Line(Fmt("\tX86_FTOL2_STATIC(%s, %d, %d);", regs.c_str(), st0, free));
                        --x87_depth_;
                    } else
                        Line(Fmt("\tX86_FTOL2(%s);", regs.c_str()));
                    pending_.valid = false;
                    return;
                } else if (an_.functions.count(t)) {
                    // a callee that never touches the x87 state needs no static stack in ctx
                    x87_sync = CallTouchesX87(t);
                    if (!x87_sync && x87_static_) sync_x87_skipped_++;
                    std::string leaf = InlineLeaf(t);
                    const char* push = PushReturn(t);
                    if (!leaf.empty()) Line(Fmt("\t%s(0x%Xu); %s", push, next, leaf.c_str()));
                    else Line(Fmt("\t%s%s(0x%Xu); %s(ctx, base);", x87_sync ? xout.c_str() : "", push, next, FuncName(t).c_str()));
                } else {
                    Line(Fmt("\t%sX86_PUSH32(0x%Xu); x86_icall_fast(ctx, base, 0x%Xu);", xout.c_str(), next, t));
                }
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_NONE &&
                       ops[0].mem.index == ZYDIS_REGISTER_NONE && ops[0].mem.segment != ZYDIS_REGISTER_FS &&
                       uint32_t(ops[0].mem.disp.value) >= an_.img.kernel_thunk &&
                       uint32_t(ops[0].mem.disp.value) < an_.img.kernel_thunk + 0x400) {
                uint32_t slot = uint32_t(ops[0].mem.disp.value), ord = 0;
                an_.img.Read32(slot, ord);
                Line(Fmt("\t%sX86_PUSH32(0x%Xu); x86_kernel(ctx, base, %u);", xout.c_str(), next, ord & 0x7FFFFFFF));
            } else {
                std::string ea = ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? AddrExpr(ops[0]) : "";
                auto hint = an_.cfg.icall_targets.find(va);
                const bool inferred = hint == an_.cfg.icall_targets.end();
                const uint32_t expected = inferred ? SlotTarget(ops[0]) : hint->second;
                if (expected) {
                    if (inferred) ++auto_guards_;
                    std::string record = an_.cfg.icall_profile ? Fmt("x86_icall_profile_record(0x%Xu, t); ", va) : "";
                    std::string leaf = InlineLeaf(expected);
                    std::string invoke = leaf.empty() ? FuncName(expected) + "(ctx, base);" : leaf;
                    Line(Fmt("\t{ uint32_t t = %s; %sX86_PUSH32(0x%Xu); if (t == 0x%Xu) [[likely]] { %sctx.last_icall = t; %s } else { %s; } }",
                             Read(ops[0], ea).c_str(), xout.c_str(), next, expected, record.c_str(),
                             invoke.c_str(), IcallSite("t", va).c_str()));
                    ++guarded_calls_;
                } else {
                    Line(Fmt("\t{ uint32_t t = %s; %sX86_PUSH32(0x%Xu); %s; }", Read(ops[0], ea).c_str(), xout.c_str(), next,
                             IcallSite("t", va).c_str()));
                }
            }
            if (x87_static_ && x87_sync) Line("\t" + X87In(x87_.at(va).out));
            pending_.valid = false;
            return;
        }
        case ZYDIS_MNEMONIC_JMP: {
            if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                uint32_t t = uint32_t(next + ops[0].imm.value.s);
                // backward jumps get a compiler barrier so spin loops reread memory other threads write
                if (t <= va) Line("\tX86_BARRIER();");
                Line("\t" + Target(t));
            } else {
                auto jt = an_.jump_tables.find(va);
                std::string ea = ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? AddrExpr(ops[0]) : "";
                if (jt != an_.jump_tables.end()) {
                    Line(Fmt("\tswitch (%s) {", Read(ops[0], ea).c_str()));
                    std::set<uint32_t> done;
                    for (uint32_t t : jt->second.targets) {
                        if (!done.insert(t).second) continue;
                        Line(Fmt("\tcase 0x%Xu: %s", t, Target(t).c_str()));
                    }
                    Line(Fmt("\tdefault: { X86_SAVE_FLAGS(); %sx86_icall_fast(ctx, base, %s); return; }", xout.c_str(),
                             Read(ops[0], ea).c_str()));
                    Line("\t}");
                } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_NONE &&
                           ops[0].mem.index == ZYDIS_REGISTER_NONE &&
                           uint32_t(ops[0].mem.disp.value) >= an_.img.kernel_thunk &&
                           uint32_t(ops[0].mem.disp.value) < an_.img.kernel_thunk + 0x400) {
                    uint32_t ord = 0;
                    an_.img.Read32(uint32_t(ops[0].mem.disp.value), ord);
                    Line(Fmt("\t%sx86_kernel(ctx, base, %u); return;", xout.c_str(), ord & 0x7FFFFFFF));
                } else {
                    Line(Fmt("\t{ uint32_t t = %s; X86_SAVE_FLAGS(); %s%s; return; }", Read(ops[0], ea).c_str(), xout.c_str(),
                             IcallSite("t", va).c_str()));
                }
            }
            pending_.valid = false;
            return;
        }
        case ZYDIS_MNEMONIC_RET: {
            uint32_t n = in.operand_count_visible && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? uint32_t(ops[0].imm.value.u) : 0;
            Line(Fmt("\t%sctx.esp += %u; return;", xout.c_str(), 4 + n));
            pending_.valid = false;
            return;
        }
        case ZYDIS_MNEMONIC_LOOP:
        case ZYDIS_MNEMONIC_LOOPE:
        case ZYDIS_MNEMONIC_LOOPNE: {
            uint32_t t = uint32_t(next + ops[0].imm.value.s);
            const char* extra = m == ZYDIS_MNEMONIC_LOOPE ? " && zf" : m == ZYDIS_MNEMONIC_LOOPNE ? " && !zf" : "";
            Line(Fmt("\tif (--ctx.ecx != 0%s) { X86_BARRIER(); %s }", extra, Target(t).c_str()));
            pending_.valid = false;
            return;
        }
        default:
            break;
    }
    if (in.meta.category == ZYDIS_CATEGORY_COND_BR) {
        uint32_t t = uint32_t(next + ops[0].imm.value.s);
        std::string c = Cond(m);
        bool barrier = t <= va;
        if (barrier && an_.cfg.auto_loops && an_.cfg.AutoAllowed(entry_) && m == ZYDIS_MNEMONIC_JNZ &&
            !an_.cfg.hooks.count(va) && !an_.cfg.inlines.count(va) && CountedLoop(t, va)) {
            ++counted_loops_;
            barrier = false;
        }
        Line(Fmt("\tif (%s) { %s%s }", c.c_str(), barrier ? "X86_BARRIER(); " : "", Target(t).c_str()));
        pending_.valid = false;
        return;
    }

    size_t mark = body_.size();
    bool ok = EmitInteger(va, in, ops) || EmitString(va, in, ops) || EmitX87(va, in, ops) || EmitSse(va, in, ops) ||
              EmitMmx(va, in, ops);
    if (!ok) Unimpl(va, in, ops);
    if (x87_static_) {
        X87Check(va, body_.substr(mark));
        // a trap ends the game, but its report shows ctx: the static stack goes there first
        std::string t = X87BeforeTraps(body_.substr(mark), xout);
        body_.replace(mark, std::string::npos, t);
    }
    if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_TEST || m == ZYDIS_MNEMONIC_COMISS || m == ZYDIS_MNEMONIC_UCOMISS)
        keep_pending = true;
    else if (in.cpu_flags && !(in.cpu_flags->modified | in.cpu_flags->set_0 | in.cpu_flags->set_1 | in.cpu_flags->undefined))
        keep_pending = pending_.valid;
    if (!keep_pending) pending_.valid = false;
}
