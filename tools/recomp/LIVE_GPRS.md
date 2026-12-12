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

## Cortex-A57 experiments

Two optional switches require a verified `live_gprs` manifest. Both default
to false. Enable them separately before testing the combination.

```toml
[xbe]
hot_functions = "hot.txt"
live_gprs = "weak.txt"
live_extended = true
live_stack = true
```

* `live_extended` fills unused argument and result slots with promoted ESI,
  EDI, EBX or EBP values. It retains the four-word limit on return values.
* `live_stack` reconstructs the outgoing ESP in the caller for eligible
  leaf functions. All decoded exits must agree on the adjustment and the
  body must leave ESP alone before RET. Calls, implicit and partial stack
  pointer writes, external jumps and context reloads disable the proof.
  The store of the guest return address stays visible. With both options
  enabled the freed result slot can carry another guest register.

For a ThinLTO build that localizes weak symbols, pass
`--thinlto-object path/to/baseline/gen_lto.o` to **both** invocations of
`live_gprs.py`. Use the generated object from the conventional baseline.
The checker requires weak provenance and matching final alias and body
addresses. Keep the startup binding guard enabled.

## Comparing builds

Generate four builds with the same input image, native overrides, hot list,
weak manifest, compiler and link settings. Use both options off as the
control, then test each separately and together. Run the binding check on
each ELF before comparing it. Use one eight-digit hexadecimal address per
line in the hot list.

```sh
python3 tools/recomp/live_cost.py hot.txt control.elf candidate.elf
```

The report separates translated bodies and public wrappers. It counts
instructions in linked code. SP and X29 are a heuristic for host stack
accesses. Other loads and stores include guest memory, context fields
and unrelated accesses. Execution frequency, cache behavior and elapsed
time require separate measurement. Use matched scenes and alternate the
order of hardware runs before changing any port defaults.
