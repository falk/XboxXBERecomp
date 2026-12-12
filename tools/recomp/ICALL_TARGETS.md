# Observed indirect targets and guarded direct calls

This workflow counts actual indirect calls, then specializes selected CALL sites
with a checked direct path. It does not assume an MSVC ABI for unknown targets.

## Collect

In a diagnostic config, use:

```toml
[xbe]
icall_cache = true
icall_profile = true
```

Regenerate and build against this SDK's runtime. Every 262,144 cached indirect
calls/jumps on a host thread, the runtime logs a complete interval snapshot of
its 64 most frequent `(guest instruction PC, target)` pairs, then resets the
ranking counters. Loading-time counts therefore cannot permanently hide hot
gameplay targets. `snapshot` remains a cumulative call ID; `start` identifies
the preceding boundary, and row counts cover only `start..snapshot`. `site_total` counts
all targets at that site, including targets outside the top 64. Counters hold at
most 65,536 distinct pairs per host thread and interval; overflow is reported as `dropped`.
Diagnostic counters use a locked host-side table, without adding static TLS.
Logging happens after releasing that lock.

This adds significant instrumentation overhead. Use the counts to identify call
patterns, not to measure title frame time. Collect representative gameplay as
well as loading and menus.

## Inspect a phase and generate hints

```sh
python3 harness/recomp_fuzz/icall_profile.py mission.log \
  --last-snapshots 8 --min-share .75 --min-count 1000 \
  --generated /path/to/profiled-generated \
  --json candidates.json --hints targets.toml
```

By default the tool chooses the host thread with the most recorded calls, or use
`--thread TOKEN` from a report. It uses only complete snapshots and does not add
repeated reports together. With interval logs, `--last-snapshots 8` combines
eight contiguous periods and retains only pairs reported in every period.
Missing periods are rejected; an absent top-list row is not treated as zero.
Use a smaller window to inspect newly hot pairs. Old cumulative logs remain
supported: there the option subtracts endpoints eight reports apart and keeps
only pairs present at both endpoints. Dropped data disables hint generation.
The displayed interval pair total is a sum of per-period distinct-pair counts,
not a count of distinct pairs across the whole window. Keep separate process
runs in separate logs: conflicting or decreasing snapshot IDs are rejected.
`--generated` filters tail jumps, direct CALLs and
catch-continuation targets before writing hints.

## Specialize

Include the resulting fragment in the title config, or add selected entries:

```toml
[[icall_target]]
at = 0x00011686
target = 0x00188D91
```

Set `icall_profile = false`, regenerate and rebuild for timing. An indirect CALL
with a hint still reads its actual guest target and pushes the same return
address. If the target matches, it sets `ctx.last_icall` and calls the normal
`sub_XXXXXXXX` symbol. Existing direct-call summaries then control synchronization;
fixed/host-replaceable functions retain full synchronization. Any other target
uses normal indirect dispatch. ESP is always reloaded; no indirect cleanup amount
is guessed. x87 synchronization remains conservative.

Hints can coexist with profiling: each branch records the call once. Duplicate
sites, invalid addresses, non-indirect CALLs, kernel thunk slots, unknown functions
and catch continuations are rejected. Dependencies between options are checked
after all config includes/parent overrides are merged.

Both options are disabled by default. With no hints and no profiling, generated
files remain byte-identical to the previous generator. On ELF builds with section
garbage collection, unreferenced profiling code is also removed from the binary.

## Tests

```sh
c++ -std=gnu++20 -O2 -I runtime harness/recomp_fuzz/test_icall_profile.cpp -o /tmp/profile-test
/tmp/profile-test
python3 harness/recomp_fuzz/test_icall_profile.py
python3 harness/recomp_fuzz/test_icall_target.py --tool /path/to/xbe_recomp --out /tmp/guard-test --sanitize
python3 harness/recomp_fuzz/test_icall_target.py --tool /path/to/xbe_recomp \
  --out /tmp/guard-test-a64 --cxx aarch64-linux-gnu-g++ \
  --runner 'qemu-aarch64 -L /usr/aarch64-linux-gnu'
```

The guarded-call test assembles its own tiny original x86 program into a synthetic
XBE (GNU x86 binutils required); no game assets are needed. It compares baseline
and hinted generated C++ over 12,000 cases, including matched/mismatched targets,
NV/XMM clobbers, differing cleanup, fixed host overrides, exception contexts and
profiling. It also tests invalid hints and config include/override dependencies.
On a ptraced sandbox, `ASAN_OPTIONS=detect_leaks=0` may be needed for the host
sanitizer run; address/undefined-behavior checks remain active.

The collector/parser tests cover denominators, limits, deterministic top rows,
duplicate/interleaved/truncated snapshots, cumulative/window counts and CALL
filtering. These checks do not prove universal game correctness or speed; retain
real-game logs, matching build/config provenance, and later hardware measurements.
