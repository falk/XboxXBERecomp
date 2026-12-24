#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <fstream>
#include <optional>
#include <sstream>
#include <string_view>
#include <cstring>
#include <functional>

#include "codegen.h"

namespace fs = std::filesystem;

static std::string F(const char* f, ...) __attribute__((format(printf, 1, 2)));
static std::string F(const char* f, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, f);
    std::vsnprintf(buf, sizeof(buf), f, ap);
    va_end(ap);
    return buf;
}

// rewriting identical files would force a full rebuild of the generated code
static void WriteIfChanged(const fs::path& p, const std::string& text) {
    std::ifstream in(p, std::ios::binary);
    if (in) {
        std::string old((std::istreambuf_iterator<char>(in)), {});
        if (old == text) return;
    }
    std::ofstream out(p, std::ios::binary);
    out << text;
}


// Guest registers live in locals of the function: the eight integer registers (x86_eax ...), the SSE registers
// (x86_xmmN, named so by the SSE emitter) and the MMX registers. The compiler keeps them in host registers instead of
// reloading and storing ctx fields, also across the compiler barrier of a backward jump (which only has to make guest
// memory reread). The locals go back to ctx before anything that may read the context (a call, an indirect or kernel
// call, a hook, a trap, cpuid, a string helper, a return) and are reloaded after it.
static bool IdentChar(char c) { return std::isalnum((unsigned char)c) || c == '_'; }

// end of the statement starting at p (the index after its ';'), skipping parentheses and string literals
static size_t StatementEnd(const std::string& s, size_t p) {
    int depth = 0;
    for (size_t i = p; i < s.size(); i++) {
        char c = s[i];
        if (c == '"') {
            for (i++; i < s.size() && s[i] != '"'; i++)
                if (s[i] == '\\') i++;
            continue;
        }
        if (c == '(') depth++;
        else if (c == ')') depth--;
        else if (c == ';' && depth == 0) return i + 1;
    }
    return std::string::npos;
}

static const char* const kGprs[8] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};

static bool SmallDisp(uint32_t d) { return d < 0x10000u || d >= 0xFFFF0000u; }

// An address "(uint32_t)(TERM + ... + 0xDu)" at p, as CodeGen::AddrExpr writes it, where every term is a general
// register, one of them possibly scaled: the terms without the displacement, the displacement (0 when there is none) and
// the index past the closing parenthesis. False for anything else (fs, absolute).
static bool ParseAddr(const std::string& s, size_t p, std::string& regs, uint32_t& disp, size_t& end) {
    static const char kOpen[] = "(uint32_t)(";
    if (s.compare(p, sizeof kOpen - 1, kOpen) != 0) return false;
    p += sizeof kOpen - 1;
    const size_t first = p;
    disp = 0;
    for (int terms = 0;; terms++) {
        if (s.compare(p, 4, "ctx.") == 0) {
            bool reg = false;
            for (const char* g : kGprs) reg |= s.compare(p + 4, 3, g) == 0;
            if (!reg) return false;
            p += 7;
            if (s.compare(p, 3, " * ") == 0) {
                p += 3;
                while (p < s.size() && std::isdigit((unsigned char)s[p])) p++;
                if (p >= s.size() || s[p++] != 'u') return false;
            }
            regs = s.substr(first, p - first);
        } else if (terms && s.compare(p, 2, "0x") == 0) {
            char* e = nullptr;
            disp = uint32_t(std::strtoul(s.c_str() + p, &e, 16));
            p = size_t(e - s.c_str());
            if (p >= s.size() || s[p++] != 'u' || p >= s.size() || s[p] != ')') return false;
        } else
            return false;
        if (p < s.size() && s[p] == ')') {
            end = p + 1;
            return true;
        }
        if (s.compare(p, 3, " + ") != 0) return false;
        p += 3;
    }
}

// disp_fold: in each instruction statement "{ uint32_t ea = (uint32_t)(REGS + 0xDu); ...", with D within 64 KB either
// way, the accesses X86_MEMn(ea), X86_LD128(ea), X86_ST128(ea, v) and X86_PTR(T, ea) go through ep = base + REGS + D
// computed in 64 bits (X86_EP), where the compiler can share base + REGS among the accesses of one register and fold D
// into the load or store. The registers themselves, an index with its scale included, are summed in 32 bits as before.
// That address differs from base + (uint32_t)(REGS + D) only when REGS + D wraps at 4 GB, which no valid pointer does
// (none is within 64 KB of 0 or 4 GB: the image starts at 0x10000). Other uses of ea stay. With host_stack the plain
// [esp] is folded too, for its host address is at hand.
static std::string FoldDisp(const std::string& body, bool host_stack) {
    static const std::pair<const char*, const char*> kMem[] = {
        {"X86_MEM8(", "X86_EMEM8("},     {"X86_MEM16(", "X86_EMEM16("},   {"X86_MEM32(", "X86_EMEM32("},
        {"X86_MEM64(", "X86_EMEM64("},   {"X86_MEMF32(", "X86_EMEMF32("}, {"X86_MEMF64(", "X86_EMEMF64("},
        {"X86_LD128(", "X86_ELD128("},   {"X86_ST128(", "X86_EST128("}};
    const std::string head = "\t{ uint32_t ea = ";
    auto parse = [&](const std::string& s, size_t p, std::string& regs, uint32_t& d, size_t& end) {
        return ParseAddr(s, p, regs, d, end) && SmallDisp(d) && (d || (host_stack && regs == "ctx.esp"));
    };
    std::string out;
    out.reserve(body.size() + body.size() / 8);
    size_t pos = 0;
    while (pos < body.size()) {
        size_t eol = body.find('\n', pos);
        if (eol == std::string::npos) eol = body.size();
        std::string line = body.substr(pos, eol - pos);
        pos = eol + 1;
        std::string regs;
        uint32_t d = 0;
        size_t rest = 0;
        if (line.compare(0, head.size(), head) == 0 && parse(line, head.size(), regs, d, rest) && line.compare(rest, 2, "; ") == 0) {
            rest += 2;
            std::string tail = line.substr(rest);
            bool any = false;
            for (auto& [from, to] : kMem) {
                const size_t n = std::strlen(from);
                for (size_t p = tail.find(from); p != std::string::npos; p = tail.find(from, p + 1)) {
                    if (tail.compare(p + n, 2, "ea") != 0 || (tail[p + n + 2] != ')' && tail[p + n + 2] != ',')) continue;
                    tail.replace(p, n + 2, std::string(to) + "ep");
                    any = true;
                }
            }
            for (size_t p = tail.find("X86_PTR("); p != std::string::npos; p = tail.find("X86_PTR(", p + 1)) {
                size_t c = tail.find(", ea)", p);
                size_t close = tail.find(')', p);
                if (c == std::string::npos || close != c + 4) continue;
                std::string type = tail.substr(p + 8, c - (p + 8));
                tail.replace(p, c + 5 - p, "((" + type + "*)ep)");
                any = true;
            }
            if (any) line = line.substr(0, rest) + F("uint8_t* ep = X86_EP(%s, 0x%Xu); ", regs.c_str(), d) + tail;
        }
        // the same for an address used in place: X86_MEMn((uint32_t)(REGS + 0xDu)) (indirect calls, push [mem])
        for (auto& [from, to] : kMem) {
            const size_t n = std::strlen(from);
            for (size_t p = line.find(from); p != std::string::npos; p = line.find(from, p + 1)) {
                size_t end = 0;
                if (!parse(line, p + n, regs, d, end)) continue;
                line.replace(p, end - p, to + F("X86_EP(%s, 0x%Xu)", regs.c_str(), d));
            }
        }
        out += line;
        if (eol < body.size()) out += '\n';
    }
    return out;
}

// Prove a single ESP result on the decoded graph. Reject calls, external
// transfers, implicit stack mutations, partial SP writes and conflicting RETs.
// No assumption about guest memory aliasing or callee-saved registers.
static uint32_t LeafCleanup(const Analysis& an, const std::vector<uint32_t>& body) {
    std::set<uint32_t> local(body.begin(), body.end());
    uint32_t cleanup = 0;
    for (auto va : body) {
        const auto* insn = an.InsnAt(va);
        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!insn || !an.Decode(va, in, ops)) return 0;
        if (insn->flow == Flow::Ret && in.mnemonic == ZYDIS_MNEMONIC_RET) {
            uint32_t delta = 4;
            if (in.operand_count_visible) {
                if (in.operand_count_visible != 1 || ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return 0;
                delta += uint32_t(ops[0].imm.value.u);
            }
            if (cleanup && delta != cleanup) return 0;
            cleanup = delta;
            continue;
        }
        if (insn->flow != Flow::Normal && insn->flow != Flow::Jmp && insn->flow != Flow::Jcc) return 0;
        if (insn->flow != Flow::Normal && !local.count(insn->target)) return 0;
        if (insn->flow != Flow::Jmp && !local.count(va + in.length)) return 0;
        for (unsigned i = 0; i < in.operand_count; ++i) {
            const auto& op = ops[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
                (op.reg.value == ZYDIS_REGISTER_ESP || op.reg.value == ZYDIS_REGISTER_SP)) return 0;
        }
    }
    return cleanup;
}

// host_stack: esp lives in a promoted function as the host address x86_sp = base + esp instead of the 32-bit x86_esp.
// Pushes, pops and [esp + D] then address memory straight through it, and since a pointer does not wrap the compiler
// folds the moves of a run of pushes into the offsets of its stores (and pairs those); with x86_esp each of them needs
// a 32-bit subtraction and an extended index of its own. Everything else sees esp as (uint32_t)(x86_sp - base). The
// address differs from the 32-bit one only for a stack that wraps at 4 GB, as with disp_fold.
static std::string HostStack(const std::string& s) {
    static const std::string kEsp = "x86_esp";
    static const std::string kValue = "(uint32_t)(x86_sp - base)";
    auto number = [](const std::string& e, int32_t& v) {  // an unsigned literal
        if (e.empty() || !std::isdigit((unsigned char)e[0])) return false;
        char* end = nullptr;
        v = int32_t(uint32_t(std::strtoul(e.c_str(), &end, 0)));
        return *end == 0 || (*end == 'u' && end[1] == 0);
    };
    auto small = [](int32_t v) { return v > -0x10000 && v < 0x10000; };
    std::string o;
    o.reserve(s.size() + s.size() / 8);
    for (size_t i = 0; i < s.size();) {
        if (s.compare(i, 4, "X86_") == 0 && (i == 0 || !IdentChar(s[i - 1]))) {
            static const std::pair<const char*, const char*> kMacros[] = {{"X86_PUSHL(", "X86_PUSHP("}, {"X86_SKIP_PCL(", "X86_SKIP_PCP("}};
            bool done = false;
            for (auto& [from, to] : kMacros)
                if (s.compare(i, std::strlen(from), from) == 0) {
                    o += to;
                    i += std::strlen(from);
                    done = true;
                }
            if (done) continue;
            // X86_EP(x86_esp, 0xDu), X86_MEMn(x86_esp) and X86_MEMn((uint32_t)(x86_esp))
            static const std::string kEp = "X86_EP(x86_esp, 0x";
            if (s.compare(i, kEp.size(), kEp) == 0) {
                char* end = nullptr;
                int32_t d = int32_t(uint32_t(std::strtoul(s.c_str() + i + kEp.size(), &end, 16)));
                o += d ? F("(x86_sp + %d)", d) : "x86_sp";
                i = size_t(end - s.c_str()) + 2;  // "u)"
                continue;
            }
            size_t p = s.find('(', i);
            if (s.compare(i, 7, "X86_MEM") == 0 && p != std::string::npos) {
                size_t n = s.compare(p + 1, 8, "x86_esp)") == 0 ? 8 : s.compare(p + 1, 20, "(uint32_t)(x86_esp))") == 0 ? 20 : 0;
                if (n) {
                    o += "X86_E" + s.substr(i + 4, p - i - 4) + "(x86_sp)";
                    i = p + 1 + n;
                    continue;
                }
            }
        }
        if (s.compare(i, kEsp.size(), kEsp) != 0 || (i > 0 && IdentChar(s[i - 1])) ||
            (i + kEsp.size() < s.size() && IdentChar(s[i + kEsp.size()]))) {
            o += s[i++];
            continue;
        }
        size_t p = i + kEsp.size();
        const bool set = s.compare(p, 3, " = ") == 0;
        const bool add = s.compare(p, 4, " += ") == 0, dec = s.compare(p, 4, " -= ") == 0;
        size_t e = set || add || dec ? StatementEnd(s, p) : std::string::npos;
        if (e == std::string::npos) {
            o += kValue;
            i = p;
            continue;
        }
        const std::string expr = s.substr(p + (set ? 3 : 4), e - 1 - (p + (set ? 3 : 4)));
        int32_t v = 0;
        bool delta = false;
        if (!set) {
            delta = number(expr, v) && small(v);
            if (dec) v = -v;
        } else {
            unsigned d = 0;
            int n = 0;
            // lea esp, [esp + D]
            if (expr == "(uint32_t)((uint32_t)(x86_esp))") delta = true;
            else if (std::sscanf(expr.c_str(), "(uint32_t)((uint32_t)(x86_esp + 0x%Xu))%n", &d, &n) == 1 && size_t(n) == expr.size())
                delta = small(v = int32_t(d));
            else if (expr == "(uint32_t)(r)") {
                // add and sub esp, imm: the statement computed r from a = esp and b = the immediate just before
                size_t line = s.rfind('\n', i) + 1;
                std::string before = s.substr(line, i - line);
                char op = 0;
                n = 0;
                if (std::sscanf(before.c_str(),
                                "\t{ uint32_t a = (uint32_t)(x86_esp); uint32_t b = (uint32_t)(0x%Xu); uint32_t r = (uint32_t)(a %c b); %n",
                                &d, &op, &n) == 2 && size_t(n) == before.size() && (op == '+' || op == '-'))
                    delta = small(v = op == '+' ? int32_t(d) : -int32_t(d));
            }
        }
        if (delta) {
            if (v) o += F("x86_sp += %d;", v);
            else o += ";";
        } else if (set)
            o += "x86_sp = base + (uint32_t)(" + HostStack(expr) + ");";
        else
            o += "x86_sp = base + (uint32_t)(" + kValue + (add ? " + (" : " - (") + HostStack(expr) + "));";
        i = e;
    }
    return o;
}

// With call summaries (sum given), a direct call writes back only the registers its callee may read (or may leave as
// they were on some path) and reloads those and the ones it may change; a tail call leaves out the registers its
// target always sets without reading.
static std::string PromoteRegs(const std::string& body, const std::set<std::string>& hooks, std::string& prologue,
                               const std::function<const Summary*(uint32_t)>& sum, size_t* calls, bool keep_gprs, bool keep_esp,
                               LivePlan* plan = nullptr, uint32_t entry = 0) {
    bool xmm[8] = {}, mm[8] = {}, gpr[8] = {};
    bool any = false;
    for (size_t p = body.find("x86_xmm"); p != std::string::npos; p = body.find("x86_xmm", p + 1))
        if (std::isdigit((unsigned char)body[p + 7])) xmm[body[p + 7] - '0'] = any = true;
    for (size_t p = body.find("ctx.mm["); p != std::string::npos; p = body.find("ctx.mm[", p + 1))
        if (std::isdigit((unsigned char)body[p + 7])) mm[body[p + 7] - '0'] = any = true;
    for (int r = 0; r < 8; r++)
        for (size_t p = body.find(std::string("ctx.") + kGprs[r]); p != std::string::npos && !gpr[r];
             p = body.find(std::string("ctx.") + kGprs[r], p + 1))
            if (!IdentChar(body[p + 7])) gpr[r] = any = true;
    if (body.find("X86_PUSH32(") != std::string::npos || body.find("X86_SKIP_PC(") != std::string::npos) gpr[4] = any = true;  // the push macro moves esp
    // the MXCSR.FZ mask of SSE arithmetic: read at entry, after anything that may run ldmxcsr, and at ldmxcsr itself
    bool fz = body.find("x86_fz)") != std::string::npos;
    std::string body_fz = body;
    for (size_t p = body_fz.find("X86_FZ_RELOAD;"); p != std::string::npos; p = body_fz.find("X86_FZ_RELOAD;", p))
        body_fz.replace(p, 14, fz ? "x86_fz = x86_fzmask(ctx.mxcsr);" : "");
    if (!any) return body_fz;
    std::string save, load, fz_load;
    struct Piece {
        uint32_t bit;
        std::string save, load;
    };
    std::vector<Piece> pieces;  // in the order of save and load
    if (fz) {
        prologue += "\tuint32_t x86_fz = x86_fzmask(ctx.mxcsr);\n";
        fz_load = "x86_fz = x86_fzmask(ctx.mxcsr); ";
        load += fz_load;
    }
    for (int r = 0; r < 8; r++)
        if (gpr[r]) {
            prologue += F("\tuint32_t x86_%s = ctx.%s;\n", kGprs[r], kGprs[r]);
            pieces.push_back({1u << r, F("ctx.%s = x86_%s; ", kGprs[r], kGprs[r]), F("x86_%s = ctx.%s; ", kGprs[r], kGprs[r])});
        }
    for (int i = 0; i < 8; i++) {
        if (xmm[i]) {
            prologue += F("\tx86_v4u x86_xmm%d = x86_vu(ctx.xmm[%d]);\n", i, i);
            pieces.push_back({1u << (8 + i), F("ctx.xmm[%d] = x86_xm(x86_xmm%d); ", i, i), F("x86_xmm%d = x86_vu(ctx.xmm[%d]); ", i, i)});
        }
        if (mm[i]) {
            prologue += F("\tuint64_t x86_mm%d = ctx.mm[%d];\n", i, i);
            pieces.push_back({1u << (16 + i), F("ctx.mm[%d] = x86_mm%d; ", i, i), F("x86_mm%d = ctx.mm[%d]; ", i, i)});
        }
    }
    for (auto& p : pieces) {
        save += p.save;
        load += p.load;
    }
    // the sync of a direct call to a summarised function: the registers it may read or keep go to ctx, and come back
    // with those it may change. A register that went to ctx comes back even when the callee keeps it: on A64 the
    // reload is cheaper than holding the value across the call (callee-saved registers run out, and the compiler
    // spills it to the host stack instead). call_keep_gprs instead retains proven-preserved GPR locals; its caller
    // list allows that tradeoff to be chosen per function. One the callee neither reads nor changes stays in its
    // local. esp always goes (it is the callee's stack) and comes back, except with keep_esp (host_stack), where a
    // callee whose change of esp is proved only moves the local: its host address stays shared across the call.
    auto call_sync = [&](const Summary& cs, bool tail, bool move_esp, std::string& sv, std::string& ld) {
        uint32_t sm = tail ? Summary::kAll & ~(cs.must & ~cs.reads) : cs.reads | (cs.writes & ~cs.must);
        // SIMD locals can require full-width host stack spills across a call.
        // GPRs may instead stay in native callee-saved registers when the
        // summary proves that their guest value cannot change.
        uint32_t lm = (sm & (keep_gprs ? ~0xFFu : ~0u)) | cs.writes;
        sv.clear();
        ld = tail ? "" : fz_load;
        for (auto& p : pieces) {
            bool esp = p.bit == 1u << 4;
            if (esp || (sm & p.bit)) sv += p.save;
            if (!tail && esp && move_esp && cs.esp_known) ld += F("x86_esp += %uu; ", uint32_t(cs.esp));
            else if (!tail && (esp || (lm & p.bit))) ld += p.load;
        }
    };
    const LiveSignature* abi = nullptr;
    std::string finish = save + "return;";
    if (plan && plan->entries.count(entry)) {
        abi = &plan->entries.at(entry);
        std::string stores;
        for (auto& p : pieces)
            if (!(p.bit & abi->mask)) stores += p.save;
        finish = stores + "return {" + abi->List("x86_", true) + "};";
    }
    // registers to locals
    std::string s;
    s.reserve(body_fz.size() + body_fz.size() / 4);
    for (size_t i = 0; i < body_fz.size();) {
        if (body_fz.compare(i, 7, "ctx.mm[") == 0 && i + 8 < body_fz.size() && body_fz[i + 8] == ']') {
            s += "x86_mm";
            s += body_fz[i + 7];
            i += 9;
            continue;
        }
        if (body_fz.compare(i, 4, "ctx.") == 0 && (i == 0 || !IdentChar(body_fz[i - 1]))) {
            bool done = false;
            for (int r = 0; r < 8 && !done; r++)
                if (body_fz.compare(i + 4, 3, kGprs[r]) == 0 && i + 7 < body_fz.size() && !IdentChar(body_fz[i + 7])) {
                    s += "x86_";
                    s += kGprs[r];
                    i += 7;
                    done = true;
                }
            if (done) continue;
        }
        if (body_fz.compare(i, 8, "X86_ANY(") == 0) {  // a register's local if it has one, without asking for one
            const std::string reg = body_fz.substr(i + 8, 3);
            int r = 0;
            while (r < 8 && reg != kGprs[r]) r++;
            s += (r < 8 && gpr[r] ? "x86_" : "ctx.") + reg;
            i += 12;
            continue;
        }
        if (body_fz.compare(i, 11, "X86_PUSH32(") == 0 && (i == 0 || !IdentChar(body_fz[i - 1]))) {
            s += "X86_PUSHL(";
            i += 11;
            continue;
        }
        if (body_fz.compare(i, 12, "X86_SKIP_PC(") == 0 && (i == 0 || !IdentChar(body_fz[i - 1]))) {
            s += "X86_SKIP_PCL(";
            i += 12;
            continue;
        }
        s += body_fz[i++];
    }
    // synchronise around every statement that hands ctx to other code
    auto starts_call = [&](size_t i, bool& is_hook) -> bool {
        is_hook = false;
        if (i > 0 && IdentChar(s[i - 1])) return false;
        static const char* names[] = {"x86_icall(ctx, base", "x86_icall_fast(ctx, base", "x86_icall_site(ctx, base", "x86_icall_site_profile(ctx, base", "x86_kernel(ctx, base", "x86_trap(ctx,",
                                      "x86_priv(ctx,", "x86_cpuid(ctx)", "x86_rep_movs(ctx,", "x86_rep_stos(ctx,"};
        for (const char* n : names)
            if (s.compare(i, std::strlen(n), n) == 0) return true;
        if (s.compare(i, 4, "sub_") == 0 && i + 12 < s.size() && s.compare(i + 12, 11, "(ctx, base)") == 0) return true;
        for (const std::string& h : hooks)
            if (s.compare(i, h.size(), h) == 0 && s.compare(i + h.size(), 11, "(ctx, base)") == 0) {
                is_hook = true;
                return true;
            }
        return false;
    };
    std::string o;
    o.reserve(s.size() + s.size() / 2);
    for (size_t i = 0; i < s.size();) {
        bool is_hook = false;
        // a return: the esp adjustment first, then the registers go back
        for (const char* esp : {"x86_esp += ", "ctx.esp += "}) {
            if (s.compare(i, 11, esp) != 0 || (i > 0 && IdentChar(s[i - 1]))) continue;
            size_t e = StatementEnd(s, i);
            if (e != std::string::npos && s.compare(e, 8, " return;") == 0) {
                o += "{ " + s.substr(i, e - i) + " " + finish + " }";
                i = e + 8;
                is_hook = true;  // consumed
                break;
            }
        }
        if (is_hook) continue;
        if (starts_call(i, is_hook)) {
            size_t e = StatementEnd(s, i);
            if (e != std::string::npos) {
                if (is_hook) {
                    // "bool hook = name(ctx, base);" keeps its scope: no braces, the save goes before the declaration
                    size_t decl = o.rfind("bool hook = ");
                    if (decl != std::string::npos && decl + 12 == o.size()) o.insert(decl, save);
                    else o += save;
                    o += s.substr(i, e - i) + " " + load;
                } else {
                    const Summary* cs = nullptr;
                    if (sum && s.compare(i, 4, "sub_") == 0) cs = sum(uint32_t(std::stoul(s.substr(i + 4, 8), nullptr, 16)));
                    std::string sv, ld;
                    bool tail = s.compare(e, 8, " return;") == 0;
                    const LiveSignature* target = nullptr;
                    uint32_t target_va = 0;
                    if (plan && !tail && s.compare(i, 4, "sub_") == 0 && gpr[4]) {
                        // Only direct CALLs with a pushed guest return address.
                        size_t line = s.rfind('\n', i) + 1;
                        std::string_view before = std::string_view(s).substr(line, i - line);
                        if (before.find("X86_PUSHL(0x") != std::string_view::npos || before.find("X86_SKIP_PCL(0x") != std::string_view::npos) {
                            uint32_t va = uint32_t(std::stoul(s.substr(i + 4, 8), nullptr, 16));
                            if (plan->collecting) plan->called.insert(va);
                            else if (plan->entries.count(va)) {
                                target = &plan->entries.at(va);
                                target_va = va;
                            }
                        }
                    }
                    if (cs) {
                        call_sync(*cs, tail, keep_esp && !target, sv, ld);
                        if (calls) ++*calls;
                    }
                    if (target) {
                        bool local = !plan->emitting_local && plan->edges && plan->edges->count(entry) &&
                                     plan->edges->at(entry).count(target_va);
                        if (local) {
                            plan->local_targets.insert(target_va);
                            ++plan->inline_sites;
                        }
                        o += target->Call(cs ? sv : save, cs ? ld : load, local);
                        if (!plan->emitting_local) ++plan->sites;
                    } else
                        o += "{ " + (cs ? sv : save) + s.substr(i, e - i) + " " + (cs ? ld : load) + "}";
                }
                i = e;
                continue;
            }
        }
        o += s[i++];
    }
    return o;
}

std::string CodeGen::EmitFunction(uint32_t entry) {
    entry_ = entry;
    pending_.valid = false;
    std::vector<uint32_t> body = an_.Body(entry);
    body_set_.clear();
    body_set_.insert(body.begin(), body.end());
    labels_.clear();
    // branch targets need labels, collect them before emitting so the peephole never spans one
    std::set<uint32_t> targets;
    for (uint32_t va : body) {
        const Insn* in = an_.InsnAt(va);
        if (!in) continue;
        if (in->flow == Flow::Jcc || in->flow == Flow::Jmp) targets.insert(in->target);
        if (in->flow == Flow::JmpIndirect) {
            auto jt = an_.jump_tables.find(va);
            if (jt != an_.jump_tables.end()) targets.insert(jt->second.targets.begin(), jt->second.targets.end());
        }
    }
    for (size_t i = 0; i < body.size(); i++) {
        const Insn* in = an_.InsnAt(body[i]);
        if (!in) continue;
        uint32_t next = body[i] + in->len;
        bool falls = in->flow == Flow::Normal || in->flow == Flow::Call || in->flow == Flow::CallIndirect || in->flow == Flow::Jcc;
        if (falls && (i + 1 >= body.size() || body[i + 1] != next)) targets.insert(next);
    }
    if (!an_.cfg.hooks.empty()) {
        ret_bytes_ = RetBytes(body);
        for (uint32_t va : body)
            for (auto [it, e] = an_.cfg.hooks.equal_range(va); it != e; ++it)
                for (auto* x : {&it->second.on_true, &it->second.on_false})
                    if (x->set && !x->ret) targets.insert(x->to);
    }
    x87_static_ = false;
    if (an_.cfg.x87_static_stack) {
        std::string why;
        x87_static_ = X87Plan(body, why);
        if (x87_static_ || !why.empty()) x87_funcs_++;
        if (x87_static_) x87_static_funcs_++;
        else if (!why.empty()) {
            x87_fallback_[why]++;
            if (why != "few x87 instructions per call") x87_fallback_funcs_.push_back(entry);  // the ones it could not do
        }
    }
    body_.clear();
    if (body.empty()) Line(F("\tx86_trap(ctx, 0x%X, \"function was not decoded\");", entry));
    for (size_t i = 0; i < body.size(); i++) {
        uint32_t va = body[i];
        if ((targets.count(va) && va != entry) || (va == entry && body.front() != entry)) {
            Line(F("loc_%08X:", va));
            pending_.valid = false;
        }
        if (!an_.cfg.hooks.empty()) EmitHooks(va, false);
        for (auto [it, end] = an_.cfg.inlines.equal_range(va); it != end; ++it) Line("\t" + it->second);
        const Insn* info = an_.InsnAt(va);
        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!info || info->flow == Flow::Invalid || !an_.Decode(va, in, ops)) {
            if (x87_static_) {
                x87_depth_ = x87_.at(va).in;
                x87_dirty_ = x87_.at(va).dirty_in;
            }
            Line(F("\t%sx86_trap(ctx, 0x%X, \"undecodable instruction\");", X87Out().c_str(), va));
            pending_.valid = false;
            continue;
        }
        Line("\t// " + F("%08X ", va) + Text(va, in, ops));
        uint32_t next_body = i + 1 < body.size() ? body[i + 1] : 0;
        if (x87_static_) {
            x87_depth_ = x87_.at(va).in;
            x87_dirty_ = x87_.at(va).dirty_in;
        }
        EmitInsn(va, in, ops, next_body);
        if (!an_.cfg.hooks.empty()) EmitHooks(va, true);
        bool falls = info->flow == Flow::Normal || info->flow == Flow::Call || info->flow == Flow::CallIndirect ||
                     info->flow == Flow::Jcc;
        uint32_t next = va + info->len;
        if (falls && next_body != next) {
            if (x87_static_) {
                x87_depth_ = x87_.at(va).out;
                x87_dirty_ = x87_.at(va).dirty_out;
            }
            if (an_.InsnAt(next) || an_.functions.count(next))
                Line("\t" + Target(next));
            else
                Line(F("\t%sx86_trap(ctx, 0x%X, \"fell off decoded code\");", X87Out().c_str(), next));
        }
    }
    // a function that registers an SEH frame (mov fs:[0], ...) may be where a C++ catch resumes: the CRT's jump to
    // the continuation throws X86Resume, caught by the innermost such frame whose stack holds the resume esp
    bool seh = false;
    bool resumable = false;
    for (uint32_t va : body) {
        if (an_.setjmp_calls.count(va)) seh = resumable = true;
        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (an_.Decode(va, in, ops) && in.mnemonic == ZYDIS_MNEMONIC_MOV && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            ops[0].mem.segment == ZYDIS_REGISTER_FS && ops[0].mem.base == ZYDIS_REGISTER_NONE &&
            ops[0].mem.index == ZYDIS_REGISTER_NONE && ops[0].mem.disp.value == 0)
            seh = true;
    }
    bool uses_fcmp = body_.find(" fa = a; fb = b;") != std::string::npos;
    std::string out;
    const LiveSignature* abi = live_ && live_->entries.count(entry) ? &live_->entries.at(entry) : nullptr;
    out += abi ? abi->Declaration(live_->emitting_local) + " {\n" : F("X86_FUNC(__imp__%s) {\n", FuncName(entry).c_str());
    if (seh) out += "\tconst uint32_t x86_frame = ctx.esp;\n\ttry {\n";
    // with flag liveness only the flags the function may read before writing come from ctx (summary.cpp)
    const Summary* fs_ = sums_on_ && an_.cfg.flag_liveness ? sums_.Find(entry) : nullptr;
    if (fs_ && !fs_->fixed && fs_->flags != Summary::kFlags) {
        static const char* const names[5] = {"cf", "zf", "sf", "of", "pf"};
        std::string l;
        for (int k = 0; k < 5; k++) l += F("%s%s = %s", k ? ", " : "", names[k], fs_->flags & (1u << k) ? F("ctx.%s", names[k]).c_str() : "0");
        out += "\tuint32_t " + l + ";\n";
    } else
        out += "\tX86_LOAD_FLAGS();\n";
    out += "\tuint32_t ca = 0, cb = 0;\n\t(void)ca; (void)cb;\n";
    if (uses_fcmp) out += "\tfloat fa = 0, fb = 0;\n\t(void)fa; (void)fb;\n";
    std::set<std::string> hook_names;
    for (auto& [hva, h] : an_.cfg.hooks) hook_names.insert(h.call);
    std::string prologue;
    if (an_.cfg.disp_fold) body_ = FoldDisp(body_, an_.cfg.host_stack);
    std::function<const Summary*(uint32_t)> sum;
    if (sums_on_ && an_.cfg.call_summaries) sum = [this](uint32_t t) { return CallSummary(t); };
    size_t calls = 0;
    // Bound live ranges. Prefer repeated calls or a short loop with a
    // direct call. No ABI assumptions: call_sync still reloads every write.
    bool keep_gprs = an_.cfg.call_keep_gprs || an_.cfg.call_keep_gpr_functions.count(entry);
    if (!keep_gprs && sum && !seh && !live_ && body.size() <= 96 && an_.cfg.AutoAllowed(entry) &&
        (an_.cfg.auto_keep_gprs || an_.cfg.auto_loops)) {
        unsigned useful = 0;
        bool loop = false;
        uint32_t last_useful = 0;
        for (uint32_t pc : body) {
            const auto* ins = an_.InsnAt(pc);
            if (!ins) continue;
            if (ins->flow == Flow::Call) {
                const auto* cs = CallSummary(ins->target);
                if (cs && (cs->reads & ~cs->writes & 0xEFu)) {
                    ++useful;
                    last_useful = pc;
                }
            }
            if (ins->flow == Flow::Jcc && ins->target < pc && body_set_.count(ins->target) &&
                useful && last_useful >= ins->target) loop = true;
        }
        keep_gprs = loop ? an_.cfg.auto_loops : (an_.cfg.auto_keep_gprs && useful >= 2);
    }
    body_ = PromoteRegs(body_, hook_names, prologue, sum, &calls, keep_gprs, an_.cfg.host_stack, live_, entry);
    if (live_ && live_->collecting && !seh && !an_.continuations.count(entry) && an_.cfg.live_gprs.count(entry) &&
        !an_.cfg.trace.count(entry) && !an_.cfg.summary_exceptions.count(entry) && body_.find("hook") == std::string::npos) {
        // Every exit must be a normal guest RET. Exclude tail transfers,
        // resumable frames and functions with injected hooks.
        bool ordinary = false;
        for (size_t pos = body_.find("return;"); pos != std::string::npos; pos = body_.find("return;", pos + 7)) {
            size_t start = body_.rfind('\n', pos) + 1;
            start = body_.find_first_not_of(" \t", start);
            ordinary = body_.compare(start, sizeof("{ x86_esp += ") - 1, "{ x86_esp += ") == 0;
            if (!ordinary) break;
        }
        for (auto& [va, hook] : an_.cfg.hooks)
            if (body_set_.count(va)) ordinary = false;
        if (ordinary) {
            LiveSignature sig{FuncName(entry), {}};
            // A helper that can reload ESP from the context invalidates the
            // proof even if the original guest instruction did not write ESP.
            if (an_.cfg.live_stack && body_.find("x86_esp = ctx.") == std::string::npos)
                sig.cleanup = LeafCleanup(an_, body);
            for (unsigned i : {4u, 0u, 1u, 2u, 6u, 7u, 3u, 5u}) {
                if (i > 2 && i != 4 && !an_.cfg.live_extended) continue;
                if (sig.regs.size() == (sig.cleanup ? 5u : 4u)) break;
                auto r = kGprs[i];
                if (prologue.find(F("uint32_t x86_%s = ctx.%s;", r, r)) == std::string::npos) continue;
                sig.mask |= 1u << i;
                sig.regs.emplace_back(r);
            }
            if (sig.regs.size() == 1) sig.cleanup = 0;
            if (!sig.regs.empty() && sig.regs.front() == "esp") live_->entries.emplace(entry, std::move(sig));
        }
    }
    if (abi) {
        for (auto& r : abi->regs) {
            std::string init = "uint32_t x86_" + r + " = ctx." + r + ";";
            prologue.replace(prologue.find(init), init.size(), "uint32_t x86_" + r + " = in_" + r + ";");
        }
    }
    sync_calls_ += calls;
    if (size_t p = prologue.find("uint32_t x86_esp = "); an_.cfg.host_stack && p != std::string::npos) {
        prologue.replace(p, 19, "uint8_t* x86_sp = base + ");
        body_ = HostStack(body_);
    }
    out += prologue;
    if (x87_static_) out += X87Prologue();
    // code below the entry (a shared tail reached by a jump) is emitted first, so enter by label
    bool entry_first = !body.empty() && body.front() == entry;
    if (!entry_first) out += F("\tgoto loc_%08X;\n", entry);
    if (labels_.count(entry) && entry_first) out += F("loc_%08X:;\n", entry);
    out += body_;
    if (resumable)
        out += "\t} catch (const X86Resume& r) {\n\t\tif (r.esp >= x86_frame) throw;\n\t\tx86_resume_in(ctx, base, r, x86_frame);\n\t}\n";
    else if (seh) out += "\t} catch (const X86Resume& r) {\n\t\tif (r.esp >= x86_frame) throw;\n\t\tx86_resume(ctx, base, r);\n\t}\n";
    if (abi) out += " return {" + abi->List("ctx.", true) + "};\n";
    out += "}\n";
    if (abi && live_->emitting_local) return out;
    if (abi) out += abi->Wrapper();
    if (an_.cfg.trace.count(entry))
        out += F("X86_TRACED_FUNC(%s, __imp__%s, 0x%XU)\n\n", FuncName(entry).c_str(), FuncName(entry).c_str(), entry);
    else  // weak, so a host function of the same name replaces it
        out += F("X86_WEAK_ALIAS(%s, __imp__%s)\n\n", FuncName(entry).c_str(), FuncName(entry).c_str());
    return out;
}

int CodeGen::RetBytes(const std::vector<uint32_t>& body) const {
    int n = -1;
    for (uint32_t va : body) {
        const Insn* i = an_.InsnAt(va);
        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!i || i->flow != Flow::Ret) continue;
        if (!an_.Decode(va, in, ops)) return -1;
        int k = in.operand_count_visible && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? int(ops[0].imm.value.u) : 0;
        if (n >= 0 && n != k) return -1;
        n = k;
    }
    return n;
}

bool CodeGen::CheckHooks(const std::vector<uint32_t>& funcs) const {
    bool ok = true;
    auto fail = [&](const Hook& h, uint32_t f, const char* why) {
        std::fprintf(stderr, "[[hook]] %s at %08X%s: %s\n", h.call.c_str(), h.at, f ? F(" in %s", FuncName(f).c_str()).c_str() : "",
                     why);
        ok = false;
    };
    std::set<uint32_t> placed;
    for (uint32_t f : funcs) {
        std::vector<uint32_t> body = an_.Body(f);
        std::set<uint32_t> in(body.begin(), body.end());
        for (uint32_t va : body)
            for (auto [it, e] = an_.cfg.hooks.equal_range(va); it != e; ++it) {
                const Hook& h = it->second;
                Flow flow = an_.InsnAt(va)->flow;
                placed.insert(va);
                if (h.after && flow != Flow::Normal && flow != Flow::Call && flow != Flow::CallIndirect)
                    fail(h, f, "after = true on a control transfer");
                for (auto* x : {&h.on_true, &h.on_false}) {
                    if (x->ret && RetBytes(body) < 0)
                        fail(h, f, "\"ret\" needs a function with one ret form, name an address instead");
                    if (x->set && !x->ret && !in.count(x->to)) fail(h, f, "jump target is not an instruction of the function");
                }
            }
    }
    std::map<std::string, bool> kind;
    for (auto& [va, h] : an_.cfg.hooks) {
        if (!placed.count(va)) fail(h, 0, "not an instruction in a recompiled function");
        bool ident = !h.call.empty() && !std::isdigit((unsigned char)h.call[0]);
        for (char c : h.call) ident &= std::isalnum((unsigned char)c) || c == '_';
        if (!ident) fail(h, 0, "call is not an identifier");
        if (auto [k, fresh] = kind.emplace(h.call, h.Returns()); !fresh && k->second != h.Returns())
            fail(h, 0, "call used both with and without on_true/on_false");
    }
    return ok;
}

// the hook sees guest flags in ctx and may change them, so they are stored before and reloaded after
void CodeGen::EmitHooks(uint32_t va, bool after) {
    for (auto [it, e] = an_.cfg.hooks.equal_range(va); it != e; ++it) {
        const Hook& h = it->second;
        if (h.after != after) continue;
        auto leave = [&](const Hook::Exit& x) {
            if (x.ret) return F("ctx.esp += %d; return;", 4 + ret_bytes_);  // return address plus the ret n bytes
            return (x.to <= va ? std::string("X86_BARRIER(); ") : std::string()) + Target(x.to);
        };
        Line("\tX86_SAVE_FLAGS();");
        std::string reload = "cf = ctx.cf; zf = ctx.zf; sf = ctx.sf; of = ctx.of; pf = ctx.pf;";
        if (!h.Returns()) {
            Line(F("\t%s(ctx, base); %s", h.call.c_str(), reload.c_str()));
        } else {
            std::string s = F("\t{ bool hook = %s(ctx, base); %s", h.call.c_str(), reload.c_str());
            if (h.on_true.set) s += " if (hook) { " + leave(h.on_true) + " }";
            if (h.on_false.set) s += (h.on_true.set ? " else { " : " if (!hook) { ") + leave(h.on_false) + " }";
            Line(s + " }");
        }
        pending_.valid = false;
    }
}

bool CodeGen::CheckIcallTargets() const {
    for (auto [at, target] : an_.cfg.icall_targets) {
        const Insn* info = an_.InsnAt(at);
        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        bool valid = info && info->flow == Flow::CallIndirect && an_.Decode(at, in, ops) &&
                     (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER || ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) &&
                     an_.functions.count(target) && !an_.continuations.count(target);
        if (valid && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_NONE &&
            ops[0].mem.index == ZYDIS_REGISTER_NONE && ops[0].mem.segment != ZYDIS_REGISTER_FS &&
            uint32_t(ops[0].mem.disp.value) >= an_.img.kernel_thunk &&
            uint32_t(ops[0].mem.disp.value) < an_.img.kernel_thunk + 0x400) valid = false;
        if (!valid) {
            std::fprintf(stderr, "[[icall_target]] %08X -> %08X: expected an indirect CALL and a decoded non-continuation target (not a kernel slot)\n", at, target);
            return false;
        }
    }
    return true;
}

bool CodeGen::Run() {
    std::vector<uint32_t> funcs(an_.functions.begin(), an_.functions.end());
    std::sort(funcs.begin(), funcs.end());
    for (auto& [va, code] : an_.cfg.inlines)
        if (!an_.InsnAt(va)) {
            std::fprintf(stderr, "[[inline]] at %08X: not an instruction\n", va);
            return false;
        }

    if (!CheckIcallTargets()) return false;
    if (!an_.cfg.hooks.empty() && !CheckHooks(funcs)) return false;
    if (an_.cfg.call_summaries || an_.cfg.flag_liveness) {
        sums_.Run(an_, an_.cfg.native);
        sums_on_ = true;
    }

    // symbols the host binds to by name; one missing from this image gets a placeholder address whose
    // recompiled body traps, so the host override still links
    std::string syms = "#pragma once\n";
    syms += F("#define IMAGE_XBE \"%s\"\n", fs::path(an_.cfg.xbe_path).filename().string().c_str());
    std::string assets = fs::path(an_.cfg.xbe_path).parent_path().filename().string();
    if (assets.empty()) assets = "assets";
    syms += F("#define IMAGE_ASSETS \"%s\"  // the folder the game goes in\n", assets.c_str());
    std::vector<uint32_t> absent;
    std::map<std::string, uint32_t> functions = an_.cfg.symbols;
    functions.insert(an_.cfg.names.begin(), an_.cfg.names.end());
    std::string ids;   // [xbe] named: every name, for xdk/hle.h
    std::string rows;  // and its address in this image, exported as X86Symbols
    for (auto& [name, va] : functions) {
        uint32_t a = va ? va : 0xFFFF0000u + uint32_t(absent.size());
        if (!va) absent.push_back(a);
        syms += F("#define SYM_%s %08X\n#define HAS_%s %d\n", name.c_str(), a, name.c_str(), va ? 1 : 0);
        if (!an_.cfg.named) continue;
        auto [at, fresh] = named_.emplace(a, name);
        if (!fresh) {
            std::fprintf(stderr, "[xbe] named: %s and %s are one function, %08X\n", at->second.c_str(), name.c_str(), a);
            return false;
        }
        ids += " \\\n\tX(" + name + ")";
        rows += F("\t{\"%s\", 0x%Xu},\n", name.c_str(), a);
    }
    for (auto& [name, va] : an_.cfg.data) {
        syms += F("#define SYM_%s %08X\n#define HAS_%s %d\n", name.c_str(), va, name.c_str(), va ? 1 : 0);
        ids += " \\\n\tX(" + name + ")";
        rows += F("\t{\"%s\", 0x%Xu},\n", name.c_str(), va);
    }
    if (an_.cfg.named) syms += "#define IMAGE_NAMED 1\n#define IMAGE_SYMBOLS(X)" + ids + "\n";
    for (auto& [name, v] : an_.cfg.layout) syms += F("#define XDK_%s 0x%X\n", name.c_str(), v);
    // argument maps, one X(name, location...) row each; xdk/hle.h makes the table
    if (!an_.cfg.abi.empty()) {
        syms += "#define IMAGE_ABI(X)";
        for (auto& [name, locs] : an_.cfg.abi) {
            syms += " \\\n\tX(" + name;
            for (auto& l : locs) syms += ", " + l;
            syms += ")";
        }
        syms += "\n";
    }
    WriteIfChanged(out_ / "image_symbols.h", syms);

    // shared declarations
    std::string shared = "#pragma once\n#include \"cpu/x86_ops.h\"\n\n";
    for (uint32_t f : funcs) shared += F("X86_EXTERN_FUNC(%s);\n", FuncName(f).c_str());
    for (uint32_t f : absent) shared += F("X86_EXTERN_FUNC(%s);\n", FuncName(f).c_str());
    std::map<std::string, bool> hooks;
    for (auto& [va, h] : an_.cfg.hooks) hooks.emplace(h.call, h.Returns());
    for (auto& [name, returns] : hooks)
        shared += F("X86_HOST_API %s %s(X86Context& ctx, uint8_t* base);\n", returns ? "bool" : "void", name.c_str());
    WriteIfChanged(out_ / "x86_recomp_shared.h", shared);

    // the executable exports the hooks under their C++ names (app/game_code.cpp includes this)
    std::string hook_exports = "#pragma once\n";
    for (auto& [name, returns] : hooks) {
        const char* result = returns ? "_N" : "X";
        hook_exports += F("#pragma comment(linker, \"/EXPORT:?%s@@YA%sAEAUX86Context@@PEAE@Z\")\n", name.c_str(), result);
    }
    WriteIfChanged(out_ / "hook_exports.h", hook_exports);

    // partition by instruction count so the files compile in similar time
    size_t total = 0;
    std::vector<size_t> weight(funcs.size());
    for (size_t i = 0; i < funcs.size(); i++) {
        weight[i] = an_.Body(funcs[i]).size() + 8;
        total += weight[i];
    }
    // hot_functions: listed functions leave the partitions for x86_recomp.hot.cpp, in the listed order
    std::vector<uint32_t> hot;
    std::set<uint32_t> hot_set;
    for (uint32_t f : an_.cfg.hot_functions)
        if (an_.functions.count(f) && hot_set.insert(f).second) hot.push_back(f);
    // the partition's text, with its icall_cache words declared after the include
    auto partition = [&](const std::string& funcs_text) {
        std::string text = "#include \"x86_recomp_shared.h\"\n\n";
        if (icache_n_) text += F("static uint64_t x86_icache[%zu];\n\n", icache_n_);
        return text + funcs_text;
    };
    if (!hot.empty()) {
        total = 0;
        for (size_t i = 0; i < funcs.size(); i++)
            if (!hot_set.count(funcs[i])) total += weight[i];
    }
    uint32_t parts = std::max<uint32_t>(1, an_.cfg.partitions);
    size_t per = total / parts + 1;
    size_t fi = 0;
    for (uint32_t p = 0; p < parts; p++) {
        std::string text;
        size_t acc = 0;
        icache_n_ = 0;
        while (fi < funcs.size() && (acc < per || p == parts - 1)) {
            if (!hot_set.count(funcs[fi])) {
                text += EmitFunction(funcs[fi]);
                acc += weight[fi];
            }
            fi++;
        }
        WriteIfChanged(out_ / F("x86_recomp.%u.cpp", p), partition(text));
    }
    // the hot functions in partitions of the same size, x86_recomp.hot.N.cpp (their objects link next to each other)
    LivePlan plan;
    std::string declarations;
    if (!an_.cfg.live_gprs.empty()) {
        // A separate emitter keeps instruction counts and cache slots stable.
        CodeGen probe(*this);
        LivePlan candidates;
        candidates.collecting = true;
        probe.live_ = &candidates;
        for (auto va : hot) probe.EmitFunction(va);
        for (auto& [va, sig] : candidates.entries)
            if (candidates.called.count(va)) {
                declarations += sig.Header();
                plan.entries.emplace(va, std::move(sig));
            }
        if (plan.entries.empty()) {
            std::fprintf(stderr, "live_gprs found no eligible hot calls\n");
            return false;
        }
        if (!an_.cfg.live_inline_edges.empty()) plan.edges = &an_.cfg.live_inline_edges;
        live_ = &plan;
    }
    // Exclude cloned bodies from guest instruction and summary statistics.
    std::optional<CodeGen> copies;
    if (plan.edges) copies.emplace(*this);
    std::set<std::string> hot_files;
    for (size_t hi = 0; hi < hot.size();) {
        std::string text;
        size_t acc = 0;
        icache_n_ = 0;
        for (; hi < hot.size() && acc < per; hi++) {
            text += EmitFunction(hot[hi]);
            acc += an_.Body(hot[hi]).size() + 8;
        }
        std::string name = F("x86_recomp.hot.%zu.cpp", hot_files.size());
        hot_files.insert(name);
        // One private copy per target in this partition. Nested calls use
        // regular entries even for cycles. Allocate fresh indirect cache
        // slots before sizing the partition's cache array.
        if (!plan.local_targets.empty()) {
            plan.emitting_local = true;
            std::string locals;
            copies->icache_n_ = icache_n_;
            for (auto va : plan.local_targets) locals += copies->EmitFunction(va);
            icache_n_ = copies->icache_n_;
            plan.emitting_local = false;
            plan.local_targets.clear();
            text.insert(0, locals);
        }
        auto source = partition(text);
        if (live_) source.insert(source.find('\n') + 1, declarations);
        WriteIfChanged(out_ / name, source);
    }
    if (plan.edges) std::fprintf(stderr, "live_inline_edges: %zu direct sites\n", plan.inline_sites);
    if (live_) std::fprintf(stderr, "live_gprs: %zu entries, %zu direct calls\n", plan.entries.size(), plan.sites);
    live_ = nullptr;
    for (auto& e : fs::directory_iterator(out_)) {  // left from an earlier run with more hot functions
        std::string n = e.path().filename().string();
        if (n.rfind("x86_recomp.hot.", 0) == 0 && !hot_files.count(n)) fs::remove(e.path());
    }

    std::string map = "#include \"x86_recomp_shared.h\"\n\n";
    uint32_t lo = 0xFFFFFFFF, hi = 0;
    for (auto& s : an_.img.sections) {
        bool code = false;
        for (auto& n : an_.cfg.code_sections) code |= s.name == n;
        for (auto& pfx : an_.cfg.code_prefixes) code |= s.name.rfind(pfx, 0) == 0;
        if (!code) continue;
        lo = std::min(lo, s.va);
        hi = std::max(hi, s.va + s.rsize);
    }
    map += F("const uint32_t X86CodeBase = 0x%Xu;\nconst uint32_t X86CodeEnd = 0x%Xu;\n", lo, hi);
    map += F("const uint32_t X86ImageBase = 0x%Xu;\nconst uint32_t X86ImageEnd = 0x%Xu;\n", an_.img.base,
             an_.img.base + an_.img.image_size);
    map += F("const uint32_t X86EntryPoint = 0x%Xu;\nconst uint32_t X86KernelThunk = 0x%Xu;\n\n", an_.img.entry,
             an_.img.kernel_thunk);
    map += "const X86FuncMapping X86FuncMappings[] = {\n";
    for (uint32_t f : funcs) map += F("\t{0x%Xu, %s},\n", f, FuncName(f).c_str());
    map += "\t{0, nullptr},\n};\n";
    map += "\nconst uint32_t X86Continuations[] = {\n";
    for (uint32_t c : an_.continuations) map += F("\t0x%Xu,\n", c);
    map += "\t0,\n};\n";
    if (an_.cfg.named) map += "\nconst X86Symbol X86Symbols[] = {\n" + rows + "\t{nullptr, 0},\n};\n";
    for (uint32_t f : absent) {
        map += F("\nX86_FUNC(__imp__%s) { x86_trap(ctx, 0x%Xu, \"not in this image\"); }\n", FuncName(f).c_str(), f);
        map += F("X86_WEAK_ALIAS(%s, __imp__%s)\n", FuncName(f).c_str(), FuncName(f).c_str());
    }
    if ((sums_on_ && an_.cfg.call_summaries) || !plan.entries.empty()) {
        // a host function of the name of a summarised function would break the callers that trust its summary: the
        // recompiler only knows those named in native_sources, so the image checks at startup that each summarised
        // name is still bound to its body
        map += "\n// summarised functions: their name must be their recompiled body (no host override, see native_sources)\n";
        std::string decl, table;
        std::set<uint32_t> guarded;
        if (an_.cfg.call_summaries)
            for (auto& [va, s] : sums_.All())
                if (!s.fixed) guarded.insert(va);
        for (auto& [va, sig] : plan.entries) guarded.insert(va);
        for (auto va : guarded) {
            decl += F("X86_EXTERN_FUNC(__imp__%s);\n", FuncName(va).c_str());
            table += F("\t{%s, __imp__%s, 0x%Xu},\n", FuncName(va).c_str(), FuncName(va).c_str(), va);
        }
        map += decl;
        map += "static const struct {\n\tX86Func* name;\n\tX86Func* body;\n\tuint32_t va;\n} x86_summarised[] = {\n" + table + "};\n";
        // the name goes through an empty asm: clang takes two declared functions for distinct and folds the compare
        map += "__attribute__((constructor)) static void x86_check_summarised() {\n"
               "\tfor (auto& f : x86_summarised) {\n"
               "\t\tX86Func* name = f.name;\n"
               "\t\t__asm__(\"\" : \"+r\"(name));\n"
               "\t\tif (name != f.body) {\n"
               "\t\t\tstd::fprintf(stderr, \"sub_%08X is replaced by a host function but was summarised: add its source folder to native_sources and recompile\\n\", f.va);\n"
               "\t\t\tstd::abort();\n"
               "\t\t}\n\t}\n}\n";
        map = "#include <cstdio>\n#include <cstdlib>\n" + map;
    }
    WriteIfChanged(out_ / "x86_func_mapping.cpp", map);

    // the game code DLL exports its tables and each recompiled body (one name a function: PE allows 65535); the
    // executable's import library also takes a function's own name, for the calls it makes where it has no override.
    // Without [xbe] library (ports that link the game code into the executable) there is no DLL and no .def
    if (!an_.cfg.library.empty()) {
        std::string library = F("LIBRARY %s\nEXPORTS\n", an_.cfg.library.c_str());
        std::string exports;
        std::string aliases;
        for (const char* table : {"X86FuncMappings", "X86Continuations", "X86CodeBase", "X86CodeEnd", "X86EntryPoint"})
            exports += F("    %s DATA\n", table);
        if (an_.cfg.named) exports += "    X86Symbols DATA\n";
        for (const std::vector<uint32_t>* list : {&funcs, &absent}) {
            for (uint32_t f : *list) {
                std::string name = FuncName(f);
                exports += F("    __imp__%s\n", name.c_str());
                aliases += F("    %s == __imp__%s\n", name.c_str(), name.c_str());
            }
        }
        WriteIfChanged(out_ / "exports.def", library + exports);
        WriteIfChanged(out_ / "imports.def", library + exports + aliases);
    }

    std::string stats = F("functions %zu\ninstructions %zu\n", funcs.size(), insn_count_);
    if (an_.cfg.auto_loops) stats += F("register countdown loops %zu\n", counted_loops_);
    if (an_.cfg.auto_icalls) stats += F("automatic slot guards %zu\n", auto_guards_);
    if (!an_.cfg.icall_targets.empty() || auto_guards_) stats += F("guarded indirect call sites %zu\n", guarded_calls_);
    if (an_.cfg.inline_leaf) stats += F("inlined exact leaf calls %zu\n", inline_leaf_calls_);
    if (an_.cfg.x87_static_stack) {
        stats += F("x87 functions %zu, static stack %zu\n", x87_funcs_, x87_static_funcs_);
        for (auto& [why, n] : x87_fallback_) stats += F("x87 dynamic (%s) %zu\n", why.c_str(), n);
        for (uint32_t f : x87_fallback_funcs_) stats += F("x87 dynamic %s\n", FuncName(f).c_str());
    }
    if (sums_on_) {
        stats += sums_.Stats();
        if (an_.cfg.call_summaries)
            stats += F("summarised call sites %zu, x87 syncs left out %zu\n", sync_calls_, sync_x87_skipped_);
        if (an_.cfg.inline_ftol) stats += F("inlined _ftol2 calls %zu\n", inline_ftols_);
        if (an_.cfg.elide_return_pc) stats += F("return address stores left out %zu\n", return_pcs_elided_);
    }
    for (auto& [k, v] : unimpl_) stats += F("unimplemented %s %zu\n", k.c_str(), v);
    WriteIfChanged(out_ / "x86_recomp_stats.txt", stats);
    if (sums_on_) {
        // one line a function: va reads writes must flags esp (or -), fixed functions left out
        std::string t;
        for (auto& [va, s] : sums_.All())
            if (!s.fixed)
                t += F("%08X %07X %07X %07X %X %s %s %d\n", va, s.reads, s.writes, s.must, s.flags,
                       s.esp_known ? std::to_string(s.esp).c_str() : "-", s.ret >= 0 ? std::to_string(s.ret).c_str() : "-", s.reads_pc ? 1 : 0);
        WriteIfChanged(out_ / "x86_recomp_summaries.txt", t);
    }
    std::fprintf(stderr, "%s", stats.c_str());
    return true;
}
