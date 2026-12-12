# Keeping guest registers live across direct calls

This optional AArch64 experiment changes the calling convention between
hot translated functions. Up to four 32-bit values (ESP, EAX, ECX, EDX)
travel as arguments and as an aggregate returned in X0 and X1. Indirect
dispatch and callers outside the hot list still see the public entry.
Guest stack pushes remain visible. The compiler excludes traced, hooked,
resumable and tail-exiting callees.

Start with an unstripped baseline ELF for the exact image, hot list and
native overrides you intend to use. Keep the generation and link outputs
separate. Generate a local list of verified weak bindings with the SDK tool.

```sh
python3 tools/recomp/live_gprs.py baseline.elf --output "$CONFIG_DIR/weak.txt"
```

Add the following to the game's existing configuration. The paths are
relative to the TOML file. The hot list should come from that game's profile.

```toml
[xbe]
hot_functions = "hot.txt"
live_gprs = "weak.txt"
```

Regenerate and rebuild all changed partitions and the mapping file.
The generated startup check rejects a linked override of any private
target. Check the unstripped output as well.

```sh
python3 tools/recomp/live_gprs.py baseline.elf --verify candidate.elf
python3 harness/recomp_fuzz/test_live_gprs.py --tool /path/to/xbe_recomp
```

Use --nm to select the target toolchain's nm. Omit live_gprs for a
conventional build. Regenerate the manifest whenever bindings change.
Keep per-title lists, generated C++ and images outside the SDK.
