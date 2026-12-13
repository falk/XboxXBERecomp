#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

// A collector for one host thread; synchronization belongs to the caller.
// Counts cover the current collection period. Clear starts a fresh period.
// A finite pair limit bounds malformed/dynamic workloads.
class X86ICallProfile {
public:
    struct Row { uint32_t pc, target; uint64_t count, site_total; };
    explicit X86ICallProfile(size_t limit = 65536) : limit_(limit) {}
    void Record(uint32_t pc, uint32_t target) {
        ++calls_;
        const uint64_t key = uint64_t(pc) << 32 | target;
        auto it = counts_.find(key);
        if (it != counts_.end()) ++it->second;
        else if (counts_.size() < limit_) counts_.emplace(key, 1);
        else ++dropped_;
    }
    std::vector<Row> Top(size_t n) const {
        std::unordered_map<uint32_t, uint64_t> totals;
        for (const auto& [key, count] : counts_) totals[uint32_t(key >> 32)] += count;
        std::vector<Row> rows;
        rows.reserve(counts_.size());
        for (const auto& [key, count] : counts_)
            rows.push_back({uint32_t(key >> 32), uint32_t(key), count, totals.at(uint32_t(key >> 32))});
        auto before = [](const Row& a, const Row& b) {
            if (a.count != b.count) return a.count > b.count;
            return a.pc != b.pc ? a.pc < b.pc : a.target < b.target;
        };
        const size_t keep = std::min(n, rows.size());
        std::partial_sort(rows.begin(), rows.begin() + keep, rows.end(), before);
        rows.resize(keep);
        return rows;
    }
    uint64_t Calls() const { return calls_; }
    uint64_t Dropped() const { return dropped_; }
    size_t Pairs() const { return counts_.size(); }
    void Clear() { counts_.clear(); calls_ = dropped_ = 0; }
private:
    size_t limit_;
    uint64_t calls_ = 0, dropped_ = 0;
    std::unordered_map<uint64_t, uint64_t> counts_;
};
