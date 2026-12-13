#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

// Bounded diagnostic storage. The caller provides synchronization. No allocation
// occurs on Record; snapshots allocate only when a report is requested.
template<size_t Capacity = 32768>
class X86ABICheck {
    static_assert(Capacity && !(Capacity & (Capacity - 1)));
public:
    struct Row {
        uint32_t target = 0, nv_mask = 0, delta = 0, min_delta = 0, max_delta = 0;
        uint64_t calls = 0, returns = 0, throws = 0, nv_bad = 0, other_delta = 0;
    };
    // Returns a copy so the first issue can be logged after releasing the lock.
    bool Record(uint32_t target, uint32_t nv_mask, uint32_t delta, bool threw, Row& changed) {
        ++calls_; returns_ += !threw; throws_ += threw;
        nv_bad_ += !threw && nv_mask != 0;
        uint32_t h = target;
        h ^= h >> 16; h *= 0x7FEB352Du; h ^= h >> 15; h *= 0x846CA68Bu; h ^= h >> 16;
        for (size_t probe = 0; probe < std::min(size_t(64), Capacity); ++probe) {
            Row& row = rows_[(size_t(h) + probe) & (Capacity - 1)];
            if (row.calls && row.target != target) continue;
            if (!row.calls) { row.target = target; ++targets_; }
            ++row.calls;
            if (threw) { ++row.throws; return false; }
            const bool first_issue = (!row.nv_bad && nv_mask) || (!row.other_delta && row.returns && delta != row.delta);
            if (!row.returns) row.delta = row.min_delta = row.max_delta = delta;
            else {
                row.other_delta += delta != row.delta;
                row.min_delta = std::min(row.min_delta, delta);
                row.max_delta = std::max(row.max_delta, delta);
            }
            ++row.returns;
            row.nv_bad += nv_mask != 0;
            row.nv_mask |= nv_mask;
            if (first_issue) changed = row;
            return first_issue;
        }
        ++dropped_;
        return false;
    }
    std::vector<Row> Rows() const {
        std::vector<Row> rows;
        rows.reserve(targets_);
        for (const Row& row : rows_) if (row.calls) rows.push_back(row);
        return rows;
    }
    uint64_t Calls() const { return calls_; }
    uint64_t Returns() const { return returns_; }
    uint64_t Throws() const { return throws_; }
    uint64_t NVBad() const { return nv_bad_; }
    uint64_t Dropped() const { return dropped_; }
    size_t Targets() const { return targets_; }
private:
    std::array<Row, Capacity> rows_{};
    uint64_t calls_ = 0, returns_ = 0, throws_ = 0, nv_bad_ = 0, dropped_ = 0;
    size_t targets_ = 0;
};
