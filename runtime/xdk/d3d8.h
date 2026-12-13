#pragma once
#include <mutex>

#include "core/recursive_lock.h"
#include "gpu/state.h"

// The D3D state lock. Built with XBE_D3D_FAST_LOCK=1 (for the whole build: Lock() names one type in every unit) it
// is xbe::RecursiveLock (core/recursive_lock.h): re-entry without atomics, the outermost lock and unlock one libnx
// mutex call each, against std::recursive_mutex's pthread/newlib/rmutex chain (about 0.3-0.45 ms a frame on the
// title's D3D thread). Without it, std::recursive_mutex as before. Code that names d3d::LockType (or takes the lock
// as std::lock_guard lock(d3d::Lock())) builds either way.
#ifndef XBE_D3D_FAST_LOCK
#define XBE_D3D_FAST_LOCK 0
#endif

namespace d3d {

#if XBE_D3D_FAST_LOCK
using LockType = xbe::RecursiveLock;
#else
using LockType = std::recursive_mutex;
#endif

gpu::State& State();
LockType& Lock();

}  // namespace d3d
