#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

// Up to four 32-bit results fit the AArch64 pair of integer return registers.
// Only the private entry takes this ABI. Indirect calls use the public wrapper.
struct LiveSignature {
    std::string name;
    std::vector<std::string> regs;

    uint32_t cleanup = 0;  // Nonzero when every return has a proven ESP delta.
    uint32_t mask = 0;

    std::string List(const std::string& prefix, bool results = false) const {
        std::string s;
        for (auto& r : regs)
            if (!results || !cleanup || r != "esp") s += (s.empty() ? "" : ", ") + prefix + r;
        return s;
    }

    std::string Declaration(bool local = false) const {
        if (local)
            return "static inline __attribute__((always_inline)) Ret_" + name +
                   " local_" + name + "(X86Context& __restrict ctx, uint8_t* base, " + List("uint32_t in_") + ")";
        return "extern \"C\" __attribute__((noinline,visibility(\"hidden\"))) Ret_" + name +
               " live_" + name + "(X86Context& __restrict ctx, uint8_t* base, " + List("uint32_t in_") + ")";
    }

    std::string Header() const {
        return "struct Ret_" + name + " { uint32_t " + List("", true) + "; }; " + Declaration() + ";\n";
    }

    std::string Wrapper() const {
        std::string s = "X86_FUNC(__imp__" + name + ") {\n auto result = live_" + name +
                        "(ctx, base, " + List("ctx.") + "); ";
        for (auto& r : regs) {
            if (cleanup && r == "esp") s += "ctx.esp += " + std::to_string(cleanup) + "u; ";
            else s += "ctx." + r + " = result." + r + "; ";
        }
        return s + "\n}\n";
    }

    // Consume each side of the original synchronization independently. A caller
    // without a local for a register still gets its update in the context.
    std::string Call(std::string save, std::string load, bool local) const {
        std::string args, commit;
        for (auto& r : regs) {
            std::string store = "ctx." + r + " = x86_" + r + "; ";
            std::string reload = "x86_" + r + " = ctx." + r + "; ";
            auto p = save.find(store);
            args += ", " + std::string(p == std::string::npos ? "ctx." : "x86_") + r;
            if (p != std::string::npos) save.erase(p, store.size());
            p = load.find(reload);
            // Direct private calls always have a promoted ESP and synchronize
            // it in both directions. Keep the actual guest CALL store.
            if (cleanup && r == "esp")
                load.replace(p, reload.size(), "x86_esp += " + std::to_string(cleanup) + "u; ");
            else if (p != std::string::npos)
                load.replace(p, reload.size(), "x86_" + r + " = result." + r + "; ");
            else
                commit += "ctx." + r + " = result." + r + "; ";
        }
        return "{ " + save + "auto result = " + (local ? "local_" : "live_") + name + "(ctx, base" + args + "); " + commit + " " + load + "}";
    }
};

struct LivePlan {
    std::map<uint32_t, LiveSignature> entries;
    std::set<uint32_t> called;
    bool collecting = false;
    const std::map<uint32_t, std::set<uint32_t>>* edges = nullptr;
    std::set<uint32_t> local_targets;
    bool emitting_local = false;
    size_t inline_sites = 0;
    size_t sites = 0;
};
