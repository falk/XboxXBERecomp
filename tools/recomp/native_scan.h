#pragma once
#include <cstdint>
#include <set>
#include <string>

// By default every textual mention counts, matching the legacy scanner. With
// scan_comments=false use C/C++ program text: declarations, calls and literals
// still count; comments do not. No macro expansion is attempted.
std::set<uint32_t> NativeSourceSymbols(const std::string& source, bool scan_comments = true);
