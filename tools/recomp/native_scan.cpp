#include "native_scan.h"
#include <algorithm>
#include <cctype>
#include <vector>

namespace {
std::string ProgramText(const std::string& source) {
    // Physical line normalization and phase-two splicing precede comments.
    std::string lines, text;
    std::vector<size_t> physical;
    lines.reserve(source.size());
    for (size_t i = 0; i < source.size(); ++i) {
        if (source[i] == '\r') {
            if (i + 1 < source.size() && source[i + 1] == '\n') ++i;
            lines += '\n';
        } else lines += source[i];
    }
    text.reserve(lines.size());
    for (size_t i = 0; i < lines.size(); ++i) {
        if (lines[i] == '\\' && i + 1 < lines.size() && lines[i + 1] == '\n') ++i;
        else { physical.push_back(i); text += lines[i]; }
    }
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size();) {
        if (text.compare(i, 2, "//") == 0) {
            size_t end = text.find('\n', i + 2);
            out += ' ';
            i = end == std::string::npos ? text.size() : end;
        } else if (text.compare(i, 2, "/*") == 0) {
            size_t end = text.find("*/", i + 2);
            out += ' '; // comments separate tokens; never join identifier halves
            i = end == std::string::npos ? text.size() : end + 2;
        } else if (text.compare(i, 2, "R\"") == 0) {
            size_t open = text.find('(', i + 2);
            // Keep unfamiliar/malformed raw literals conservatively, rather
            // than risk removing a symbol inside one as a supposed comment.
            if (open == std::string::npos || open - (i + 2) > 16 ||
                text.substr(i + 2, open - i - 2).find_first_of(" )\\\t\v\f\n") != std::string::npos) {
                out += text.substr(i);
                break;
            }
            std::string close = ")" + text.substr(i + 2, open - i - 2) + "\"";
            // Raw contents undo phase-two splicing. A physical )tag\\\n"
            // must not become a false closing delimiter and expose literal
            // comment markers. Keep the whole literal conservative, including
            // its flattened spelling for possible assembly-label mentions.
            size_t end = lines.find(close, physical[open] + 1);
            size_t stop = end == std::string::npos ? text.size() :
                size_t(std::lower_bound(physical.begin(), physical.end(), end + close.size()) - physical.begin());
            out += text.substr(i, stop - i);
            i = stop;
        } else if (std::isdigit((unsigned char)text[i]) ||
                   (text[i] == '.' && i + 1 < text.size() && std::isdigit((unsigned char)text[i + 1]))) {
            // A preprocessing number can contain apostrophe separators. They
            // must not start a character literal and expose later quoted //.
            size_t end = i + 1;
            while (end < text.size()) {
                char c = text[end], prev = text[end - 1];
                if (std::isalnum((unsigned char)c) || c == '_' || c == '.' || c == '\'' ||
                    ((c == '+' || c == '-') && (prev == 'e' || prev == 'E' || prev == 'p' || prev == 'P'))) ++end;
                else break;
            }
            out += text.substr(i, end - i);
            i = end;
        } else if (text[i] == '\"' || text[i] == '\'') {
            char quote = text[i];
            size_t end = i + 1;
            while (end < text.size()) {
                char c = text[end++];
                if (c == '\\' && end < text.size()) ++end;
                else if (c == quote) break;
            }
            out += text.substr(i, end - i);
            i = end;
        } else out += text[i++];
    }
    return out;
}
} // namespace

std::set<uint32_t> NativeSourceSymbols(const std::string& source, bool scan_comments) {
    std::set<uint32_t> out;
    const std::string text = scan_comments ? source : ProgramText(source);
    for (size_t p = text.find("sub_"); p != std::string::npos; p = text.find("sub_", p + 1)) {
        if (p > 0 && (std::isalnum((unsigned char)text[p - 1]) || text[p - 1] == '_')) {
            if (!(p >= 2 && text.compare(p - 2, 2, "__") == 0)) continue;
        }
        if (p + 12 > text.size()) break;
        bool hex = true;
        for (int i = 0; i < 8; ++i) hex &= std::isxdigit((unsigned char)text[p + 4 + i]) != 0;
        if (!hex || (p + 12 < text.size() && (std::isalnum((unsigned char)text[p + 12]) || text[p + 12] == '_'))) continue;
        out.insert(uint32_t(std::stoul(text.substr(p + 4, 8), nullptr, 16)));
    }
    return out;
}
