// c++ -std=c++20 -pthread -Iruntime tests/log_batch.cpp runtime/core/log.cpp -o log_test
#include "core/log.h"
#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <thread>
#include <vector>

static std::string Read() {
    std::ifstream log(logx::Path());
    return {std::istreambuf_iterator<char>(log), {}};
}

int main() {
    namespace fs = std::filesystem;
    auto dir = fs::temp_directory_path() / ("xbe-log-" + std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count()));
    logx::Init(dir.string(), "batch");
    {
        logx::InfoBatch outer;
        LOGI("start");
        { logx::InfoBatch inner; LOGI("nested"); }
        std::thread(logx::Flush).join();
        assert(Read().empty());
        LOGE("sync");
        auto text = Read();
        assert(text.find("start") < text.find("nested"));
        assert(text.find("nested") < text.find("sync"));
        assert(text.find("sync") != std::string::npos);
        LOGI("tail");
    }
    std::vector<std::thread> writers;
    for (int i = 0; i < 8; ++i) writers.emplace_back([i] {
        logx::InfoBatch report;
        LOGI("begin %d", i);
        LOGI("end %d", i);
    });
    for (auto& writer : writers) writer.join();
    logx::Flush();
    auto text = Read();
    assert(text.find("tail") != std::string::npos);
    for (int i = 0; i < 8; ++i) {
        auto pos = text.find("begin " + std::to_string(i));
        assert(pos != std::string::npos);
        auto next = text.find('\n', pos) + 1;
        assert(text.find("end " + std::to_string(i), next) < text.find('\n', next));
    }
    fs::remove_all(dir);
}
