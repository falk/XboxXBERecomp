# Exact x87 arithmetic write masks

The static x87 stack planner previously fell back to `Touched` for arithmetic
with a memory operand. That includes ST0 and ST1, although `EmitX87` changes only
ST0 for these forms. Marking the unchanged slot dirty forces unnecessary context
writebacks, and can keep its reload alive. An example is the post-call ST1 load
and later writeback in SC3 `sub_000407AF`.

`Written` now follows the emitter's destination selection: memory arithmetic
writes ST0, an explicit register form writes its first operand, and a bare form
writes ST1 before a possible pop. The existing depth-to-ring mapping identifies
the exact physical slot. This refines the dirty mask of `x87_static_stack`; it
adds no ABI assumption, changes no arithmetic/rounding helper, and adds no new
optimization switch. Dynamic x87 translation is unaffected.

Tests use no game assets:

```sh
python3 harness/recomp_fuzz/test_x87_codegen.py \
  --before-tool /path/to/before/xbe_recomp --after-tool /path/to/after/xbe_recomp \
  --out /tmp/x87-write-test --sanitize
python3 harness/recomp_fuzz/test_x87_codegen.py \
  --before-tool /path/to/before/xbe_recomp --after-tool /path/to/after/xbe_recomp \
  --out /tmp/x87-write-test-a64 \
  --cxx 'clang++ --target=aarch64-linux-gnu -mcpu=cortex-a57' \
  --runner 'qemu-aarch64 -L /usr/aarch64-linux-gnu'
```

The generated fixture covers 168 encoded memory/register/pop arithmetic forms,
all eight TOP positions and four precision/rounding-control settings. Two opaque
host calls per function expose state at synchronization boundaries. It compares
complete contexts, guest memory and call states. Finite-input checks use both the
previous static translation and dynamic translation as references. Additional
active-NaN cases compare before/after static output without normalizing payloads;
unused signaling-NaN payloads are also preserved. This does not establish or fix
the SDK's general x87 NaN-propagation semantics. There are 64,512 comparisons per
platform.

`test_x87_writes.cpp` directly decodes arithmetic encodings and checks exact write
masks over 33 relative depths (5,544 cases). Compile with the recompiler's Zydis
include/library paths and function/data sections plus `--gc-sections`; the file
includes the actual planner implementation rather than a duplicate model.

SC3 regeneration changes 927 functions; BLACK changes 447. Compare every affected
function with the differential harness and retain excluded trials explicitly.
These checks demonstrate preservation and eliminated state traffic, not Switch
frame-time gains. Hardware A/B timing remains separate.
