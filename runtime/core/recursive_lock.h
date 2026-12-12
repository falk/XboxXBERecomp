#pragma once
// xbe::RecursiveLock: a recursive mutex for a lock one thread takes over and over and others rarely (the D3D state
// lock: thousands of times a frame on the title's D3D thread). A re-entry by the owner is a load and an add; the first
// entry and the last exit take a plain mutex, on Horizon libnx's Mutex directly (one exclusive load/store pair,
// svcArbitrateLock only when another thread holds it) instead of std::recursive_mutex's chain of pthread_mutex_lock,
// newlib's recursive lock, rmutexLock and mutexLock. Meets Lockable (std::lock_guard, std::unique_lock,
// std::condition_variable_any).
//
// The owner word is only ever equal to a thread's own tag when that thread stored it and has not cleared it, so a
// relaxed read of it decides re-entry; the count is touched by the holder of the inner mutex only.
#include <atomic>
#include <cstdint>

#ifdef __SWITCH__
#include <sys/lock.h>
extern "C" {
void mutexLock(_LOCK_T* m);    // libnx (switch/kernel/mutex.h), Mutex is newlib's _LOCK_T
bool mutexTryLock(_LOCK_T* m);
void mutexUnlock(_LOCK_T* m);
}
#else
#include <mutex>
#endif

namespace xbe {

class RecursiveLock {
public:
    RecursiveLock() = default;
    RecursiveLock(const RecursiveLock&) = delete;
    RecursiveLock& operator=(const RecursiveLock&) = delete;

    void lock() {
        uintptr_t me = Self();
        if (owner_.load(std::memory_order_relaxed) == me) {
            ++count_;
            return;
        }
        Acquire();
        owner_.store(me, std::memory_order_relaxed);
        count_ = 1;
    }

    bool try_lock() {
        uintptr_t me = Self();
        if (owner_.load(std::memory_order_relaxed) == me) {
            ++count_;
            return true;
        }
        if (!TryAcquire()) return false;
        owner_.store(me, std::memory_order_relaxed);
        count_ = 1;
        return true;
    }

    void unlock() {
        if (--count_) return;
        owner_.store(0, std::memory_order_relaxed);
        Release();
    }

    // whether the calling thread holds it (diagnostics, asserts)
    bool owned() const { return owner_.load(std::memory_order_relaxed) == Self(); }

private:
#ifdef __SWITCH__
    // each Horizon thread has its own TLS block: its address names the thread without a call
    static uintptr_t Self() {
        uintptr_t tls;
        __asm__("mrs %x0, tpidrro_el0" : "=r"(tls));
        return tls;
    }
    void Acquire() { mutexLock(&m_); }
    bool TryAcquire() { return mutexTryLock(&m_); }
    void Release() { mutexUnlock(&m_); }
    _LOCK_T m_ = 0;
#else
    static uintptr_t Self() {
        static thread_local char tag;
        return reinterpret_cast<uintptr_t>(&tag);
    }
    void Acquire() { m_.lock(); }
    bool TryAcquire() { return m_.try_lock(); }
    void Release() { m_.unlock(); }
    std::mutex m_;
#endif
    std::atomic<uintptr_t> owner_{0};
    uint32_t count_ = 0;
};

}  // namespace xbe
