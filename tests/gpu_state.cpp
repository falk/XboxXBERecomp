// Run with bash tests/gpu_state.sh on Linux.
#include <cassert>
#include <cstdint>

// The Linux harness has no Windows error dialogs.
constexpr unsigned MB_ICONERROR = 0x10, MB_TOPMOST = 0x40000;
int MessageBoxW(void*, const wchar_t*, const wchar_t*, unsigned);
#include "xdk/d3d8.cpp"

namespace kernel {
uint8_t memory[4096];
uint8_t* g_base = memory;
}
namespace mem {
uint32_t VirtualFromPhysical(uint32_t pa) { return pa; }
}

int main() {
    // All locks invalidate the fast path, only the locked resource changes epoch.
    auto start = gpu::DirtyMarks();
    gpu::MarkDirty(0);
    assert(gpu::DirtyMarks() == start);
    kernel::W32(36, 256);
    gpu::MarkDirty(32);
    auto first = gpu::DirtyMarks();
    assert(first > start && gpu::DirtyEpoch(256) == first);
    kernel::W32(36, 512);
    gpu::MarkDirty(32);
    assert(gpu::DirtyMarks() > first && gpu::DirtyEpoch(256) == first);
    assert(gpu::DirtyEpoch(512) == gpu::DirtyMarks());

    using namespace d3d;
    assert(!ApplyProgramStart(0, 3));
    assert(ApplyProgramStart(kProgramStart, 3));
    assert(!g_state.vs);

    // A pushed slot change keeps the selected input layout. Replacing a
    // slot must leave the previous draw's shader intact on the render thread.
    auto inputs = std::make_shared<gpu::VertexShader>();
    inputs->stream_stride[0] = 24;
    g_state.vs_handle = 1;
    g_state.vs = inputs;
    StoreProgram(3, {12, 13, 14, kLastInstruction});
    assert(ApplyProgramStart(kProgramStart, 3));
    assert(g_state.vs->stream_stride[0] == 24);
    assert(g_state.vs->program.size() == 4 && g_state.vs->program[0] == 12);
    auto previous = g_state.vs;
    StoreProgram(3, {18, 19, 20, kLastInstruction});
    assert(ApplyProgramStart(kProgramStart, 3));
    assert(g_state.vs->program[0] == 18 && previous->program[0] == 12);

    g_state.vs_handle = 0;
    previous = g_state.vs;
    assert(ApplyProgramStart(kProgramStart, 4));
    assert(g_state.vs == previous);
}
