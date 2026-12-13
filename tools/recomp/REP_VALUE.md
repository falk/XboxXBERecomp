# Value-return REP helpers

```toml
[xbe]
rep_inline = true
rep_value = [0x001B4077, 0x001F45E5, 0x001851D5] # SC3 example: caller functions
```

`rep_value = true` selects every caller; omission, false or an empty list keeps
previous code generation. The option requires `rep_inline`. Only booleans or
arrays of unsigned 32-bit integer addresses are accepted. A parent setting
replaces an included setting, including an address list.

Selected REP MOVS calls pass EDI, ESI and ECX by value and return EDI/ESI in a
two-word aggregate. Selected REP STOS returns EDI. Generated code sets ECX to
zero on normal return. These helpers delegate to the existing implementations:
width, direction (including non-boolean DF), element ordering, destructive
partial overlap and unsigned address wrap stay the same. Zero count touches no
memory. The generated registers are distinct locals or distinct context fields.
This changes runtime helper interfaces, without an assumption about the guest
calling convention or a change to generated game-function signatures.

When Clang leaves a reference-based helper out of line, its caller register
locals need addressable storage. The value interface lets them remain scalar
values across that call. It can reduce stack traffic throughout a large caller,
not just at the REP instruction. It is not guaranteed to improve every caller.
`rep_small` can be combined with this option; MOVS then uses the short-copy
helper through the value interface. Measure that combination independently.

## Checks without game assets

```sh
clang++ -std=gnu++20 -O2 -fno-strict-aliasing -fsanitize=address,undefined \
  -I runtime harness/recomp_fuzz/test_rep_value.cpp -o /tmp/rep-value
ASAN_OPTIONS=detect_leaks=0 /tmp/rep-value
python3 harness/recomp_fuzz/test_rep_value_codegen.py \
  --tool /path/to/xbe_recomp --out /tmp/rep-value-codegen --sanitize
python3 harness/recomp_fuzz/test_rep_value_codegen.py \
  --tool /path/to/xbe_recomp --out /tmp/rep-value-codegen-a64 \
  --cxx 'clang++ --target=aarch64-linux-gnu' \
  --runner 'qemu-aarch64 -L /usr/aarch64-linux-gnu'
```

The helper test checks 355,104 MOVS overlap/direction/count cases (including
old helpers and direct/out-of-line value returns), 7,200 independent STOS
byte-oracle cases, null zero-count calls and 21 sparse 4-GB wrap cases. The
fixture compares 290,304 complete contexts and memory images for MOVS/STOS in
all three widths, fixed/runtime counts, and both ordinary/short-copy value
interfaces. It also checks selection, include overrides and malformed settings.

Both game defaults regenerate byte-identically (148 SC3 and 72 BLACK files).
Enabling all callers changes only REP helper statements: 1,786 MOVS and 888
STOS sites in SC3; 721 MOVS and 369 STOS sites in BLACK. Summaries are unchanged.
These are static sites, not execution counts.

## Static Cortex-A57/O2 probe

Clang 21 compilation of 1,344 SC3 hot functions changes instruction totals
453,640 to 452,712 and explicit SP/FP memory instructions 20,175 to 19,311.
16 functions shrink and 15 grow. Two BLACK partitions (601 functions, chosen
for REP sites rather than measured hotness) change 67,985 to 67,975 instructions
and 2,622 to 2,627 SP/FP accesses. Four functions shrink and eight grow.

Selected examples, instructions / explicit SP/FP memory instructions:

| Caller | Before | After |
| --- | ---: | ---: |
| SC3 001B4077 | 9,904 / 670 | 9,411 / 313 |
| SC3 001F45E5 | 2,820 / 397 | 2,594 / 202 |
| SC3 001851D5 | 1,011 / 92 | 945 / 32 |
| BLACK 001FE450 | 1,185 / 42 | 1,163 / 35 |

Use caller lists. These are unweighted static counts, including saves/restores,
not executed spill counts or hardware timings. Validate the port's linked
output and gameplay before hardware A/B timing. The option stays off by default.

AArch64/QEMU differential checks also cover all 163 changed generated bodies
in the SC3 hot partitions and all 35 changed bodies in the two BLACK partitions.
SC3 produced 1,172 usable comparisons with zero differences and 132 excluded
trials; BLACK produced 518 with zero differences and 42 excluded. Faults,
timeouts and memory-limit trials are excluded; normalized inputs/NaNs and
stubbed callees limit this check. It is not whole-game equivalence or timing.
