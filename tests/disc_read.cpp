// Exercise the Switch disc window on Linux using real stdio and a host destination.
#include <cassert>
#include <random>
#include "kernel/files.cpp"

void kernel::RegisterExport(uint32_t, const char*, KernelFn) {}
size_t mem::FileRead(void* dst, size_t len, FILE* f) { return std::fread(dst, 1, len, f); }

int main() {
    using namespace kernel;
    constexpr size_t block = 128 * 1024;
    std::mt19937 rng(109);
    std::vector<uint8_t> data(8 * block + 57), buf(5 * block + 1);
    for (auto& byte : data) byte = uint8_t(rng());
    auto make = [&] {
        auto s = std::make_unique<Stream>();
        s->fp = std::tmpfile();
        assert(s->fp && std::fwrite(data.data(), 1, data.size(), s->fp) == data.size());
        return s;
    };
    auto read = [&](Stream& s, size_t pos, size_t len) {
        size_t want = std::min(len, data.size() - std::min(pos, data.size()));
        std::fill_n(buf.data(), len + 1, 19);
        std::lock_guard lock(s.io);
        assert(DiscRead(s, pos, buf.data(), len) == want);
        if (want) assert(!std::memcmp(buf.data(), data.data() + pos, want));
        assert(buf[want] == 19);
    };
    auto file = make();
    read(*file, 0, block);
    assert(!file->window);
    for (size_t i = 1; i <= 8; ++i) read(*file, i * block, block);
    assert(g_fs_requests == 3);  // first block, two windows including the short tail
    read(*file, data.size(), block);
    read(*file, data.size() + 1, 4096);
    read(*file, 0, 5 * block);
    size_t pos = 0;
    for (int i = 0; i < 2000; ++i) {
        if (rng() % 3 == 0) pos = rng() % data.size();
        size_t len = 1 + rng() % block;
        read(*file, pos, len);
        pos += len;
    }
    std::vector<std::unique_ptr<Stream>> banks;
    for (unsigned i = 0; i < kMaxWindows; ++i) {
        auto& bank = banks.emplace_back(make());
        read(*bank, 0, block);
        read(*bank, block, block);
    }
    assert(g_windows == kMaxWindows && !banks.back()->window);
    file.reset();
    read(*banks.back(), 2 * block, block);
    assert(banks.back()->window);
    banks.clear();
    assert(g_windows == 0);
}
