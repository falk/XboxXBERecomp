// Run with bash tests/xnet_recv.sh on Linux.
#include <cassert>
#include "xdk/xnet.cpp"
namespace kernel {
uint8_t memory[4096];
uint8_t* g_base = memory;
unsigned lookups;
ObjectRef FromHandle(uint32_t) { ++lookups; return {}; }
int32_t ResetEvent(Object&) { return 0; }
int32_t SetEvent(Object&) { return 0; }
}
namespace logx { void Write(Level, const char*, ...) {} }
namespace app { int Instance() { return 1; } }

// Linux harness. Fail the first worker creation without changing production code.
static int starts;
extern "C" int __real_pthread_create(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*);
extern "C" int __wrap_pthread_create(pthread_t* t, const pthread_attr_t* a, void* (*fn)(void*), void* arg) {
    if (++starts == 1) return EAGAIN;
    return __real_pthread_create(t, a, fn, arg);
}

int main() {
    Init();
    assert(starts == 0);
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    assert(s >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    g_sockets.emplace(1, Socket{s, true, true});
    W32(32, 16);
    W32(36, 256);
    auto recv = [](uint32_t ovl) { return RecvOverlapped(1, 32, 1, 0, 0, 0, 0, ovl); };
    auto send = [&](char ch) {
        assert(sendto(s, &ch, 1, 0, reinterpret_cast<sockaddr*>(&addr), len) == 1);
    };
    assert(recv(0) == kSocketError && t_error == WSAEWOULDBLOCK);
    send('A');
    assert(recv(64) == 0 && kernel::memory[256] == 'A' && starts == 0);
    W32(64, 42);
    W32(64 + kOvlEvent, 123);
    auto before = kernel::lookups;
    assert(recv(64) == kSocketError && t_error == 10055 && starts == 1);
    assert(g_pending.empty() && R32(64) == 42 && kernel::lookups == before);
    for (char ch : {'B', 'C'}) {
        assert(recv(64) == kSocketError && t_error == WSA_IO_PENDING && starts == 2);
        assert(R32(64) == kOvlPending);
        send(ch);
        for (int i = 0; i < 1000; ++i) {
            {
                std::lock_guard lock(g_lock);
                if (g_pending.empty()) break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        std::lock_guard lock(g_lock);
        assert(g_pending.empty() && R32(64) == 0 && R32(68) == 1 && kernel::memory[256] == ch);
    }
    xnet::CloseSockets();
}
