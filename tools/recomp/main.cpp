#include <toml++/toml.hpp>

#include <algorithm>
#include <cstdio>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>

#include "analysis.h"
#include "codegen.h"
#include "summary.h"

namespace fs = std::filesystem;

static uint32_t ParseAddr(std::string_view s) { return uint32_t(std::stoul(std::string(s), nullptr, 0)); }

static std::optional<int64_t> Num(const toml::table* t, const char* key) {
    return t ? (*t)[key].value<int64_t>() : std::nullopt;
}

// "ret" or an address, as a number or a string
static bool ParseExit(const toml::node* n, Hook::Exit& e) {
    if (!n) return true;
    e.set = true;
    if (auto i = n->value<int64_t>()) {
        e.to = uint32_t(*i);
        return true;
    }
    auto s = n->value<std::string>();
    if (!s) return false;
    if (*s == "ret") {
        e.ret = true;
        return true;
    }
    try {
        e.to = ParseAddr(*s);
    } catch (...) {
        return false;
    }
    return true;
}

// Keys beyond [xbe], [functions], [symbols], [data] and [layout]:
//   [xbe] data_ranges = [[lo, hi], ...]  bytes in code sections that are never code, hi exclusive
//   [xbe] trace = [address, ...]  log each call of these functions (caller, arguments) and its eax
//   [[hook]] at, call, after, on_true, on_false  call a host function before or after a guest instruction;
//     on_true/on_false make it return bool and name "ret" or an instruction of the same function to jump to
//   [[function]] at, end  an entry decoded no further than end (exclusive); it also stops other walks
//   [[switch]] at, targets  the targets of an indirect jmp, replacing table detection
//   [xbe] xdk = build  includes <--xdk folder>/<build>/layout.toml
//   [xbe] x87_static_stack = false  keep every x87 stack in ctx (the dynamic X87_ST code); --x87-dynamic does the same
//   [xbe] x87_static_ratio = 2  the static stack only where x87 instructions are at least this many per call (each call
//     costs a sync of the locals), 0 for every function whose stack depth is static
//   [xbe] named = true  functions in [symbols] and [names] are called sub_<name>, not sub_<address>, and the DLL
//     exports X86Symbols, every name's address in this image
//   [names] name = address  the game's own functions the host replaces or calls, with [xbe] named
//   [xbe] disp_fold = true  a memory operand of one register and a displacement within 64 KB is addressed as
//     base + register + displacement in 64 bits, not wrapped at 4 GB (X86_EP), so accesses through one register share
//     its address and take the displacement as the load's offset; no valid guest pointer is within 64 KB of 0 or 4 GB
//   [xbe] host_stack = true  esp is kept as a host address in the functions' locals, so pushes and pops use plain
//     offsets that the compiler can combine and pair, and a call to a function with a proven stack change does not
//     reload it (requires disp_fold, whose condition it extends to the stack)
//   [xbe] elide_return_pc = true  a direct call does not store its return address when the summaries prove that the
//     callee cannot use it (requires call_summaries); esp moves as before. The guest stack then no longer names its
//     callers: -DX86_KEEP_RETURN_PC stores them again without another run of the recompiler, for guest backtraces
//   [xbe] inline_ftol = true  a direct call to the CRT's _ftol2 (found by its bytes) becomes the conversion itself,
//     even when a host function replaces it for the other callers
//   [xbe] icall_cache = true  each indirect call or jump keeps its last target and host function in a word of its own
//     (x86_icall_site), the dispatch table read only on a miss
//   [xbe] icall_profile = true  diagnostic per-callsite/target counts (requires icall_cache), logged periodically
//   [[icall_target]] at, target  guarded direct path for an observed indirect CALL target; all other targets use
//     normal indirect dispatch. Both addresses must be decoded; catch continuations and kernel slots are rejected.
//   [xbe] hot_functions = "file" or [address, ...]  these functions go together, in this order, into
//     x86_recomp.hot.cpp (one object, so one run of code: fewer i-cache and TLB misses); a file (from the config's
//     folder) holds one hex address per line, '#' starts a comment
//   [xbe] call_summaries = true  a direct call writes back to ctx only the registers its callee may read and reloads
//     only those it may change (interprocedural summaries, summary.cpp)
//   [xbe] summary_exceptions = [function, ...]  force full incoming call synchronization for these entries;
//     entries must be discovered functions. Included lists are combined. Existing native/SEH exclusions remain.
//   [xbe] inline_short_leaf = true  allow two operations, LEA and extending loads (requires inline_leaf)
//   [xbe] inline_load_leaf = true  allow a single 32-bit MOV from memory (requires inline_leaf)
//   [xbe] inline_leaf = true  inline exact ret / 32-bit GPR mov+ret leaves (requires call_summaries)
//   [xbe] call_keep_gprs = true or [caller, ...]  keep GPR locals that a direct callee is proven to preserve;
//     SIMD registers keep the normal reload policy. Requires call_summaries. Default false. Use a caller list
//     to avoid functions where longer live ranges increase host stack spills. No new ABI assumptions.
//   [xbe] native_sources = ["src", ...]  host source folders (from the game folder): a function any of them names as
//     sub_XXXXXXXX may be replaced by a host function and is never summarised
//   [xbe] native_source_comments = false  opt-in C/C++ program scan; keep declarations/calls/literals, ignore comments
//   [xbe] flag_liveness = true  a function loads at entry only the flags it may read before writing, a tail call saves
//     only the flags its target may read
//   [xbe] rep_inline = true  rep movs and rep stos work on the function's register locals (no context sync around
//     them)
//   [xbe] rep_value = true or [caller, ...]  value-return MOVS/STOS helpers instead of address-taken caller locals;
//   [xbe] rep_small = true or [caller, ...]  short element copies for compile-time-known REP MOVS counts <= 16;
//     requires rep_inline. A list avoids callers where host register pressure increases spills.
//   [abi] name = ["esi", "stack", ...]  where a [symbols] function takes each API argument when the image does not
//     use the convention the host declares: a register, or "stack" for the next stack slot, which the callee pops;
//     "skip" is a stack slot the callee pops that holds no API argument
static bool LoadConfig(const fs::path& path, Config& cfg, const fs::path& xdk_dir) {
    toml::table t;
    try {
        t = toml::parse_file(path.string());
    } catch (const toml::parse_error& e) {
        std::fprintf(stderr, "%s: %s\n", path.string().c_str(), std::string(e.description()).c_str());
        return false;
    }
    fs::path dir = path.parent_path();
    if (auto v = t["xbe"]["xdk"].value<int64_t>()) {
        if (xdk_dir.empty()) {
            std::fprintf(stderr, "%s: [xbe] xdk = %lld needs --xdk <the SDK's xdk folder>\n", path.string().c_str(), (long long)*v);
            return false;
        }
        fs::path layout = xdk_dir / std::to_string(*v) / "layout.toml";
        // Some titles from the same XDK build have different CDevice layouts.
        if (auto title = t["xbe"]["title"].value<int64_t>()) {
            char name[16];
            std::snprintf(name, sizeof(name), "%08X.toml", uint32_t(*title));
            auto specific = layout.parent_path() / name;
            if (fs::exists(specific)) layout = specific;
        }
        if (!fs::exists(layout)) {
            std::fprintf(stderr, "%s: [xbe] xdk = %lld: %s does not exist\n", path.string().c_str(), (long long)*v,
                         layout.string().c_str());
            return false;
        }
        if (!LoadConfig(layout, cfg, xdk_dir)) return false;
    }
    auto includes = t["includes"].as_array();
    if (includes)
        for (auto& i : *includes)
            if (auto s = i.value<std::string>())
                if (!LoadConfig(dir / *s, cfg, xdk_dir)) return false;
    if (auto v = t["xbe"]["path"].value<std::string>()) cfg.xbe_path = *v;
    if (auto v = t["xbe"]["title"].value<int64_t>()) cfg.title = uint32_t(*v);
    if (auto v = t["xbe"]["entry"].value<int64_t>()) cfg.entry = uint32_t(*v);
    if (auto a = t["xbe"]["trace"].as_array())
        for (auto& i : *a) cfg.trace.insert(uint32_t(i.value_or(int64_t(0))));
    if (auto v = t["xbe"]["out"].value<std::string>()) cfg.out_dir = *v;
    if (auto v = t["xbe"]["library"].value<std::string>()) cfg.library = *v;
    if (auto v = t["xbe"]["partitions"].value<int64_t>()) cfg.partitions = uint32_t(*v);
    if (auto v = t["xbe"]["gap_fill"].value<bool>()) cfg.gap_fill = *v;
    if (auto v = t["xbe"]["pointer_seeds"].value<bool>()) cfg.pointer_seeds = *v;
    if (auto v = t["xbe"]["x87_static_stack"].value<bool>()) cfg.x87_static_stack = *v;
    if (auto v = t["xbe"]["x87_static_ratio"].value<double>()) cfg.x87_static_ratio = *v;
    if (auto v = t["xbe"]["named"].value<bool>()) cfg.named = *v;
    if (auto v = t["xbe"]["disp_fold"].value<bool>()) cfg.disp_fold = *v;
    for (auto [name, option] : {std::pair{"host_stack", &cfg.host_stack}, {"elide_return_pc", &cfg.elide_return_pc},
                                {"auto_keep_gprs", &cfg.auto_keep_gprs}, {"auto_loops", &cfg.auto_loops},
                                {"auto_icalls", &cfg.auto_icalls}, {"inline_ftol", &cfg.inline_ftol}})
        if (auto node = t["xbe"][name]) {
            auto v = node.value<bool>();
            if (!v) {
                std::fprintf(stderr, "%s: [xbe] %s: expected a bool\n", path.string().c_str(), name);
                return false;
            }
            *option = *v;
        }
    if (auto v = t["xbe"]["icall_cache"].value<bool>()) cfg.icall_cache = *v;
    if (auto profile = t["xbe"]["icall_profile"]) {
        auto v = profile.value<bool>();
        if (!v) {
            std::fprintf(stderr, "%s: [xbe] icall_profile: expected a bool\n", path.string().c_str());
            return false;
        }
        cfg.icall_profile = *v;
    }
    if (auto a = t["xbe"]["hot_functions"].as_array())
        for (auto& i : *a) cfg.hot_functions.push_back(uint32_t(i.value_or(int64_t(0))));
    if (auto v = t["xbe"]["hot_functions"].value<std::string>()) {
        std::ifstream hf(dir / *v);
        if (!hf) {
            std::fprintf(stderr, "%s: [xbe] hot_functions: cannot open %s\n", path.string().c_str(), (dir / *v).string().c_str());
            return false;
        }
        for (std::string l; std::getline(hf, l);) {
            l = l.substr(0, l.find('#'));
            size_t b = l.find_first_not_of(" \t\r");
            if (b == std::string::npos) continue;
            cfg.hot_functions.push_back(uint32_t(std::stoul(l.substr(b), nullptr, 16)));
        }
    }
    if (auto v = t["xbe"]["call_summaries"].value<bool>()) cfg.call_summaries = *v;
    if (auto v = t["xbe"]["live_extended"].value<bool>()) cfg.live_extended = *v;
    if (auto v = t["xbe"]["live_stack"].value<bool>()) cfg.live_stack = *v;
    if (auto node = t["xbe"]["live_gprs"]) {
        auto file = node.value<std::string>();
        std::ifstream input;
        if (file) input.open(dir / *file);
        std::set<uint32_t> aliases;
        for (std::string line; std::getline(input, line);) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            uint32_t va = 0;
            auto end = line.data() + line.size();
            auto parsed = std::from_chars(line.data(), end, va, 16);
            if (line.size() != 8 || parsed.ec != std::errc{} || parsed.ptr != end || !aliases.insert(va).second) {
                std::fprintf(stderr, "live_gprs expects one unique eight-digit hex address per line\n");
                return false;
            }
        }
        if (!input.eof() || aliases.empty()) {
            std::fprintf(stderr, "live_gprs requires a readable nonempty weak-alias manifest\n");
            return false;
        }
        cfg.live_gprs = std::move(aliases);
    }
    if (auto node = t["xbe"]["live_inline_edges"]) {
        auto file = node.value<std::string>();
        if (!file || cfg.live_gprs.empty()) {
            std::fprintf(stderr, "live_inline_edges requires a filename and live_gprs\n");
            return false;
        }
        std::ifstream input(dir / *file);
        for (std::string line; std::getline(input, line);) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            auto address = [&](size_t offset, uint32_t& va) {
                auto p = line.data() + offset;
                auto result = std::from_chars(p, p + 8, va, 16);
                return result.ec == std::errc{} && result.ptr == p + 8;
            };
            uint32_t caller, target;
            if (line.size() != 17 || line[8] != ' ' || !address(0, caller) || !address(9, target) ||
                caller == target || !cfg.live_inline_edges[caller].insert(target).second) {
                std::fprintf(stderr, "live_inline_edges expects unique CALLER TARGET hex pairs (8 digits each)\n");
                return false;
            }
        }
        if (!input.eof() || cfg.live_inline_edges.empty()) {
            std::fprintf(stderr, "live_inline_edges requires a readable nonempty file\n");
            return false;
        }
    }
    if (auto node = t["xbe"]["inline_leaf"]) {
        auto value = node.value<bool>();
        if (!value) {
            std::fprintf(stderr, "%s: [xbe] inline_leaf: expected a bool\n", path.string().c_str());
            return false;
        }
        cfg.inline_leaf = *value;
    }
    if (auto node = t["xbe"]["inline_short_leaf"]) {
        auto value = node.value<bool>();
        if (!value) {
            std::fprintf(stderr, "%s: [xbe] inline_short_leaf: expected a bool\n", path.string().c_str());
            return false;
        }
        cfg.inline_short_leaf = *value;
    }
    if (auto node = t["xbe"]["inline_load_leaf"]) {
        auto value = node.value<bool>();
        if (!value) {
            std::fprintf(stderr, "%s: [xbe] inline_load_leaf: expected a bool\n", path.string().c_str());
            return false;
        }
        cfg.inline_load_leaf = *value;
    }
    if (auto exceptions = t["xbe"]["summary_exceptions"]) {
        auto array = exceptions.as_array();
        if (!array) {
            std::fprintf(stderr, "%s: [xbe] summary_exceptions: expected a function address array\n", path.string().c_str());
            return false;
        }
        for (auto& item : *array) {
            auto value = item.value<int64_t>();
            if (!value || *value < 0 || uint64_t(*value) > UINT32_MAX) {
                std::fprintf(stderr, "%s: [xbe] summary_exceptions: expected 32-bit function addresses\n", path.string().c_str());
                return false;
            }
            cfg.summary_exceptions.insert(uint32_t(*value));
        }
    }
    if ((cfg.live_extended || cfg.live_stack) && cfg.live_gprs.empty()) {
        std::fprintf(stderr, "live_extended and live_stack require live_gprs\n");
        return false;
    }
    if (auto selected = t["xbe"]["auto_callers"]) {
        auto list = selected.as_array();
        if (!list) {
            std::fprintf(stderr, "%s: auto_callers requires an address array\n", path.string().c_str());
            return false;
        }
        cfg.restrict_auto = true;
        cfg.auto_callers.clear();
        for (const auto& item : *list) {
            auto address = item.value<int64_t>();
            if (!address || *address < 0 || uint64_t(*address) > UINT32_MAX) {
                std::fprintf(stderr, "%s: invalid auto_callers address\n", path.string().c_str());
                return false;
            }
            cfg.auto_callers.insert(uint32_t(*address));
        }
    }
    if (auto keep = t["xbe"]["call_keep_gprs"]) {
        if (auto v = keep.value<bool>()) cfg.call_keep_gprs = *v;
        else if (auto a = keep.as_array()) {
            for (auto& item : *a) {
                auto v = item.value<int64_t>();
                if (!v || *v < 0 || uint64_t(*v) > UINT32_MAX) {
                    std::fprintf(stderr, "%s: [xbe] call_keep_gprs: expected 32-bit caller addresses\n", path.string().c_str());
                    return false;
                }
                cfg.call_keep_gpr_functions.insert(uint32_t(*v));
            }
        } else {
            std::fprintf(stderr, "%s: [xbe] call_keep_gprs: expected a bool or caller address array\n", path.string().c_str());
            return false;
        }
    }
    if (auto v = t["xbe"]["flag_liveness"].value<bool>()) cfg.flag_liveness = *v;
    if (auto v = t["xbe"]["rep_inline"].value<bool>()) cfg.rep_inline = *v;
    if (auto node = t["xbe"]["rep_small"]) {
        cfg.rep_small = false;
        cfg.rep_small_functions.clear();
        if (auto v = node.value<bool>()) cfg.rep_small = *v;
        else if (auto a = node.as_array()) {
            for (const auto& item : *a) {
                auto v = item.value<int64_t>();
                if (!v || *v < 0 || uint64_t(*v) > UINT32_MAX) {
                    std::fprintf(stderr, "%s: [xbe] rep_small: expected 32-bit caller addresses\n", path.string().c_str());
                    return false;
                }
                cfg.rep_small_functions.insert(uint32_t(*v));
            }
        } else {
            std::fprintf(stderr, "%s: [xbe] rep_small: expected a bool or caller address array\n", path.string().c_str());
            return false;
        }
    }
    if (auto node = t["xbe"]["rep_value"]) {
        cfg.rep_value = false;
        cfg.rep_value_functions.clear();
        if (node.is_boolean()) cfg.rep_value = *node.value<bool>();
        else if (auto a = node.as_array()) {
            for (const auto& item : *a) {
                auto v = item.value<int64_t>();
                if (!item.is_integer() || !v || *v < 0 || uint64_t(*v) > UINT32_MAX) {
                    std::fprintf(stderr, "%s: [xbe] rep_value: expected 32-bit caller addresses\n", path.string().c_str());
                    return false;
                }
                cfg.rep_value_functions.insert(uint32_t(*v));
            }
        } else {
            std::fprintf(stderr, "%s: [xbe] rep_value: expected a bool or caller address array\n", path.string().c_str());
            return false;
        }
    }
    if (auto a = t["xbe"]["native_sources"].as_array())
        for (auto& i : *a)
            if (auto s = i.value<std::string>()) cfg.native_sources.push_back(*s);
    if (auto node = t["xbe"]["native_source_comments"]) {
        if (!node.is_boolean()) {
            std::fprintf(stderr, "%s: [xbe] native_source_comments: expected a bool\n", path.string().c_str());
            return false;
        }
        cfg.native_source_comments = *node.value<bool>();
    }
    if (auto a = t["xbe"]["code_sections"].as_array())
        for (auto& i : *a)
            if (auto s = i.value<std::string>()) cfg.code_sections.push_back(*s);
    if (auto a = t["xbe"]["code_prefixes"].as_array())
        for (auto& i : *a)
            if (auto s = i.value<std::string>()) cfg.code_prefixes.push_back(*s);
    if (auto a = t["xbe"]["data_ranges"].as_array())
        for (auto& i : *a)
            if (auto r = i.as_array(); r && r->size() == 2)
                cfg.data_ranges.push_back({uint32_t(r->get(0)->value<int64_t>().value_or(0)),
                                           uint32_t(r->get(1)->value<int64_t>().value_or(0))});
    if (auto f = t["functions"].as_table())
        for (auto& [k, v] : *f) cfg.functions[ParseAddr(k.str())] = v.value<std::string>().value_or("");
    for (auto [key, out] : {std::pair{"symbols", &cfg.symbols}, std::pair{"data", &cfg.data}, std::pair{"names", &cfg.names}})
        if (auto f = t[key].as_table())
            for (auto& [k, v] : *f) (*out)[std::string(k.str())] = uint32_t(v.value<int64_t>().value_or(0));
    if (auto f = t["layout"].as_table())
        for (auto& [k, v] : *f)
            if (auto i = v.value<int64_t>()) cfg.layout[std::string(k.str())] = uint32_t(*i);
    if (auto f = t["abi"].as_table())
        for (auto& [k, v] : *f) {
            std::string name(k.str());
            auto fail = [&](const std::string& why) {
                std::fprintf(stderr, "%s: [abi] %s: %s\n", path.string().c_str(), name.c_str(), why.c_str());
                return false;
            };
            auto a = v.as_array();
            if (!a) return fail("not an array of argument locations");
            if (a->size() > 16) return fail("more than 16 arguments");
            std::vector<std::string> locs;
            for (auto& x : *a) {
                std::string s = x.value<std::string>().value_or("");
                static const std::set<std::string> known{"stack", "skip", "eax", "ebx", "ecx", "edx", "esi", "edi",
                                                         "ebp"};
                if (!known.count(s)) return fail("\"" + s + "\" is not a register, stack or skip");
                bool slot = s == "stack" || s == "skip";
                if (!slot && std::count(locs.begin(), locs.end(), s)) return fail(s + " holds two arguments");
                locs.push_back(s);
            }
            cfg.abi[name] = locs;
        }
    auto bad = [&](const char* key) {
        std::fprintf(stderr, "%s: bad [[%s]] entry\n", path.string().c_str(), key);
        return false;
    };
    if (t["icall_target"] && !t["icall_target"].is_array()) return bad("icall_target (expected array)");
    if (auto a = t["icall_target"].as_array())
        for (auto& e : *a) {
            auto h = e.as_table();
            auto at = Num(h, "at"), target = Num(h, "target");
            if (!at || !target || *at < 0 || *target < 0 || uint64_t(*at) > UINT32_MAX || uint64_t(*target) > UINT32_MAX)
                return bad("icall_target");
            if (!cfg.icall_targets.emplace(uint32_t(*at), uint32_t(*target)).second)
                return bad("icall_target (duplicate callsite)");
        }
    if (auto node = t["xbe"]["setjmp"]) {
        auto add = [&](auto& value) {
            auto va = value.template value<int64_t>();
            return va && *va > 0 && *va <= UINT32_MAX && cfg.setjmp_entries.insert(uint32_t(*va)).second;
        };
        if (auto entries = node.as_array()) {
            for (auto& item : *entries)
                if (!add(item)) return bad("setjmp");
        } else if (!add(node)) return bad("setjmp");
    }
    if (t["inline"] && !t["inline"].is_array()) return bad("inline");
    if (auto a = t["inline"].as_array())
        for (auto& e : *a) {
            auto h = e.as_table();
            auto at = Num(h, "at");
            auto code = h ? (*h)["code"].value<std::string>() : std::nullopt;
            if (!at || !code) return bad("inline");
            cfg.inlines.emplace(uint32_t(*at), *code);
        }
    if (auto a = t["hook"].as_array())
        for (auto& e : *a) {
            auto h = e.as_table();
            auto at = Num(h, "at");
            auto call = h ? (*h)["call"].value<std::string>() : std::nullopt;
            Hook k;
            if (!at || !call || !ParseExit(h->get("on_true"), k.on_true) || !ParseExit(h->get("on_false"), k.on_false))
                return bad("hook");
            k.at = uint32_t(*at);
            k.call = *call;
            k.after = (*h)["after"].value_or(false);
            cfg.hooks.emplace(k.at, k);
        }
    if (auto a = t["function"].as_array())
        for (auto& e : *a) {
            auto at = Num(e.as_table(), "at");
            if (!at) return bad("function");
            cfg.functions.emplace(uint32_t(*at), "");
            cfg.function_ends[uint32_t(*at)] = uint32_t(Num(e.as_table(), "end").value_or(0));
        }
    if (auto a = t["switch"].as_array())
        for (auto& e : *a) {
            auto h = e.as_table();
            auto at = Num(h, "at");
            auto ts = h ? (*h)["targets"].as_array() : nullptr;
            if (!at || !ts || ts->empty()) return bad("switch");
            auto& v = cfg.switches[uint32_t(*at)];
            v.clear();
            for (auto& x : *ts) {
                auto i = x.value<int64_t>();
                if (!i) return bad("switch");
                v.push_back(uint32_t(*i));
            }
        }
    for (auto& [name, va] : cfg.symbols)
        if (va) cfg.functions.emplace(va, name);
    for (auto& [name, va] : cfg.names)
        if (va) cfg.functions.emplace(va, name);
    return true;
}

// overrides that analysis could not apply are config mistakes
static bool CheckOverrides(const Analysis& an) {
    bool ok = true;
    for (auto& [at, end] : an.cfg.function_ends)
        if (!an.functions.count(at) || (end && end <= at)) {
            std::fprintf(stderr, "[[function]] %08X: not decodable code or end not above it\n", at);
            ok = false;
        }
    for (auto& [at, targets] : an.cfg.switches) {
        const Insn* i = an.InsnAt(at);
        if (!i || i->flow != Flow::JmpIndirect) {
            std::fprintf(stderr, "[[switch]] %08X: not a decoded indirect jmp\n", at);
            ok = false;
        }
        for (uint32_t t : targets)
            if (!an.InsnAt(t)) {
                std::fprintf(stderr, "[[switch]] %08X: target %08X is not a decoded instruction\n", at, t);
                ok = false;
            }
    }
    return ok;
}

int main(int argc, char** argv) {
    std::vector<std::string> args;
    fs::path xdk_dir, overlay;
    bool usage = false, x87_dynamic = false;
    for (int i = 1; i < argc; i++) {
        if (!std::strcmp(argv[i], "--x87-dynamic")) x87_dynamic = true;
        else if (!std::strcmp(argv[i], "--overlay")) {
            if (++i < argc) overlay = argv[i];
            else usage = true;
        }
        else if (std::strcmp(argv[i], "--xdk")) args.push_back(argv[i]);
        else if (++i < argc) xdk_dir = argv[i];
        else usage = true;
    }
    if (args.empty() || usage) {
        std::fprintf(stderr, "usage: xbe_recomp <config.toml> [xbe override] [out override] [--xdk <SDK xdk folder>] [--x87-dynamic] [--overlay file.toml]\n");
        return 1;
    }
    Config cfg;
    fs::path cfg_path = args[0];
    if (!LoadConfig(cfg_path, cfg, xdk_dir)) return 1;
    if (!overlay.empty() && !LoadConfig(overlay, cfg, xdk_dir)) return 1;
    // Dependencies apply to the final merged configuration, not each include
    // before its parent has supplied or overridden related options.
    if (cfg.icall_profile && !cfg.icall_cache) {
        std::fprintf(stderr, "%s: [xbe] icall_profile requires icall_cache\n", cfg_path.string().c_str());
        return 1;
    }
    if ((cfg.call_keep_gprs || !cfg.call_keep_gpr_functions.empty()) && !cfg.call_summaries) {
        std::fprintf(stderr, "%s: [xbe] call_keep_gprs requires call_summaries\n", cfg_path.string().c_str());
        return 1;
    }
    if (cfg.host_stack && !cfg.disp_fold) {
        std::fprintf(stderr, "%s: [xbe] host_stack requires disp_fold\n", cfg_path.string().c_str());
        return 1;
    }
    if (cfg.elide_return_pc && !cfg.call_summaries) {
        std::fprintf(stderr, "%s: [xbe] elide_return_pc requires call_summaries\n", cfg_path.string().c_str());
        return 1;
    }
    if (x87_dynamic) cfg.x87_static_stack = false;
    if (!cfg.names.empty() && !cfg.named) {
        std::fprintf(stderr, "%s: [names] needs [xbe] named = true\n", args[0].c_str());
        return 1;
    }
    for (auto& [name, va] : cfg.names)
        if (cfg.symbols.count(name)) {
            std::fprintf(stderr, "%s: %s is in both [symbols] and [names]\n", args[0].c_str(), name.c_str());
            return 1;
        }
    if (cfg.inline_short_leaf && !cfg.inline_leaf) {
        std::fprintf(stderr, "%s: [xbe] inline_short_leaf requires inline_leaf\n", cfg_path.string().c_str());
        return 1;
    }
    if (cfg.inline_load_leaf && !cfg.inline_leaf) {
        std::fprintf(stderr, "%s: [xbe] inline_load_leaf requires inline_leaf\n", cfg_path.string().c_str());
        return 1;
    }
    if (cfg.inline_leaf && !cfg.call_summaries) {
        std::fprintf(stderr, "%s: [xbe] inline_leaf requires call_summaries\n", cfg_path.string().c_str());
        return 1;
    }
    if ((cfg.rep_small || !cfg.rep_small_functions.empty()) && !cfg.rep_inline) {
        std::fprintf(stderr, "%s: [xbe] rep_small requires rep_inline\n", cfg_path.string().c_str());
        return 1;
    }
    if ((cfg.rep_value || !cfg.rep_value_functions.empty()) && !cfg.rep_inline) {
        std::fprintf(stderr, "%s: [xbe] rep_value requires rep_inline\n", cfg_path.string().c_str());
        return 1;
    }
    for (auto& [name, locs] : cfg.abi)
        if (!cfg.symbols.count(name)) {
            std::fprintf(stderr, "%s: [abi] %s is not a [symbols] name\n", args[0].c_str(), name.c_str());
            return 1;
        }
    fs::path root = cfg_path.parent_path().parent_path();  // the config sits in <game>/config
    fs::path xbe_path = args.size() > 1 ? fs::path(args[1]) : root / cfg.xbe_path;
    fs::path out_dir = args.size() > 2 ? fs::path(args[2]) : root / cfg.out_dir;
    if (cfg.call_summaries || cfg.flag_liveness) {
        std::vector<std::string> dirs;
        for (auto& d : cfg.native_sources) dirs.push_back((root / d).string());
        cfg.native = ScanNative(dirs, cfg.native_source_comments);
    }

    std::ifstream f(xbe_path, std::ios::binary);
    if (!f) {
        std::fprintf(stderr, "cannot open %s\n", xbe_path.string().c_str());
        return 1;
    }
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(f)), {});
    xbe::Image img;
    std::string err;
    if (!img.Parse(std::move(data), err)) {
        std::fprintf(stderr, "%s: %s\n", xbe_path.string().c_str(), err.c_str());
        return 1;
    }
    std::fprintf(stderr, "%s: title %08X entry %08X kernel thunk %08X\n", xbe_path.filename().string().c_str(),
                 img.title_id, img.entry, img.kernel_thunk);
    if ((cfg.title && cfg.title != img.title_id) || (cfg.entry && cfg.entry != img.entry)) {
        std::fprintf(stderr, "%s was written for title %08X entry %08X, not this image: delete it so build.bat writes a new one\n",
                     args[0].c_str(), cfg.title, cfg.entry);
        return 1;
    }

    Analysis an(img, cfg);
    an.Run();
    for (uint32_t address : cfg.summary_exceptions) {
        if (!an.functions.count(address)) {
            std::fprintf(stderr, "[xbe] summary_exceptions: %08X is not a discovered function entry\n", address);
            return 1;
        }
    }
    if (!CheckOverrides(an)) return 1;
    fs::create_directories(out_dir);
    CodeGen gen(an, out_dir);
    return gen.Run() ? 0 : 1;
}
