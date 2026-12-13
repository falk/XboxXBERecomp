# Short REP MOVS copies

```toml
[xbe]
rep_inline = true
rep_small = [0x00235433, 0x001B4077] # caller functions, not guest call sites
```

`rep_small = true` selects every function. Omission, `false`, or an empty list
keeps the previous lowering. Invalid types and out-of-range addresses are errors;
the option requires `rep_inline`. A setting in a parent config replaces an
included setting, including an address list.

Selected REP MOVSB/MOVSW/MOVSD instructions use `x86_rep_movsl_small`. The host
compiler's `__builtin_constant_p` chooses a short element loop only when it proves
ECX is constant and at most 16. Otherwise the helper delegates to the existing
generic path without a new runtime count check. No guest constant propagation or
ABI assumption is needed. Counts propagated through guest push/pop sequences
can also qualify after C++ optimization.

The loop reads one entire element into a temporary before writing it. It keeps
the actual direction flag, unsigned 32-bit address updates, guest register results
and element-by-element overlap semantics. It does not substitute whole-range
memmove for a destructive overlap. Zero count touches no memory. Widths are the
x86 string widths 1, 2, and 4; generated callers pass distinct register references.
STOS, LODS, CMPS and SCAS retain their previous lowering.

The prerequisite runtime fix also uses an element temporary in the generic MOVS
fallbacks: overlapping memcpy within an element was undefined behavior. The
standalone `test_rep_overlap.cpp` fails under ASan before that fix and passes
after it.

## Validation and selection

Tests run without game assets:

```sh
clang++ -std=gnu++20 -O2 -fno-strict-aliasing -fsanitize=address,undefined \
  -I runtime harness/recomp_fuzz/test_rep_small.cpp -o /tmp/rep-small
ASAN_OPTIONS=detect_leaks=0 /tmp/rep-small
python3 harness/recomp_fuzz/test_rep_small_codegen.py \
  --tool /path/to/xbe_recomp --out /tmp/rep-small-codegen --sanitize
python3 harness/recomp_fuzz/test_rep_small_codegen.py \
  --tool /path/to/xbe_recomp --out /tmp/rep-small-codegen-a64 \
  --cxx aarch64-linux-gnu-g++ --runner 'qemu-aarch64 -L /usr/aarch64-linux-gnu'
```

The helper test compares 177,552 cases against an independent byte-access oracle,
including partial-element overlap, both directions, zero/short/long counts,
dynamic-count fallback, both generic helpers and unaligned accesses. Sparse mmap
tests exercise source and destination wrapping between elements at 4 GB. The
generated fixture compares 72,576 complete contexts and memory images for fixed
and runtime counts and all three widths. Parser checks cover selection, invalid
types, missing dependencies and include overrides.

SC3 and BLACK default generated trees stayed byte-identical. Enabling the option
only replaces MOVS helper names (1,786 instructions in SC3, 721 in BLACK). These
are sites, not execution counts.

Cortex-A57/O2 compilation of all 1,344 SC3 hot functions changed static totals
from 454,603 to 449,569 instructions, and host stack memory instructions from
20,221 to 20,297. 108 functions shrank and five grew. Two BLACK partitions (601
functions, selected for many MOVS sites, not a measured hot set) changed from
68,018 to 67,626 instructions, but stack accesses rose from 2,621 to 2,759.

Use a caller list: smaller code does not guarantee less register pressure or
faster execution. SC3 `00235433` changed from 2,772 to 2,633 instructions and
234 to 233 host stack accesses; `001B4077` changed from 9,904 to 9,554 and
670 to 655. In BLACK, `001FACA0` changed from 1,599 to 1,499 and 39 to 37;
`001F9370` shrank by 13 instructions but grew from two to 104 stack accesses.
The latter is a reason not to enable every caller blindly.

All counts are unweighted static code counts, not timing measurements. Inspect
the port's linked ARM64 output and validate gameplay before console timing.
