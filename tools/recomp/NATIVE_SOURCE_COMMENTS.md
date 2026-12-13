# Optional program-text native scanning

```toml
[xbe]
native_source_comments = false
```

The default is `true`: the legacy scanner treats every textual `sub_XXXXXXXX`
mention in `native_sources` as potentially host-replaceable, including comments.
Omitting the option or setting it to true preserves existing generated output.
The option accepts only a boolean and follows ordinary include/parent overrides.

False scans C/C++ program text. It removes comments after physical-newline
normalization and line splicing. Declarations, calls, `__imp__` references and
string/character/raw literals still count conservatively. Raw delimiters are
located against physical text so splices inside raw contents cannot expose
literal comment markers. Numeric digit separators remain part of their number.
It does not evaluate preprocessor conditionals, expand token-pasting macros or
try to infer actual definitions. Names in literals remain conservative even
when they are only diagnostic text. Unfamiliar raw literals keep the remaining
text rather than risk dropping a real symbol.

Named XDK symbols, hooks, SEH frames, catch continuations and explicit
`summary_exceptions` keep their existing exclusions. The generated startup
constructor still rejects any summarized function whose public symbol binds to
a real host override rather than its generated body. This guard is unchanged.

This recovers analysis opportunities; it is not an ABI assumption or a guarantee
of faster code. Newly exposed summaries need validation. More precise summaries
can also change register allocation and move traffic from context to host stack.

## Checks and caller limits

The initial SC3 scan exposed nine comment-only targets. A stronger summary check
found one preservation disagreement in `001A1D36`, which passes a pointer to its
saved stack area to the decompressor. `00040E2F` had no usable stack-check trials.
The tested SC3 configuration therefore keeps both conservative:

```toml
[xbe]
native_source_comments = false
summary_exceptions = [0x001A1D36, 0x00040E2F]
```

Merge those entries with existing exceptions; parent arrays replace included
arrays. The disagreement is retained as evidence, not dismissed by normal
before/after comparisons. It does not establish a real-game ABI violation.
Seven remaining SC3 targets and six BLACK targets have valid summary-check
trials. BLACK's sample needs no additional exceptions from these checks.

Final game-code AArch64/QEMU comparisons cover 39 SC3 functions (620 usable,
4 excluded) and 56 BLACK functions (848 usable, 32 excluded), with zero
differences. Stronger tests perturb inputs outside the claimed read set and
check preservation/must-write claims: 365 valid SC3 and 384 BLACK trials report
zero disagreements. SC3 additionally excludes 65 trials with unmatched stack
cleanup and 18 ordinary harness exclusions in that summary check. Normalized
inputs/NaNs, stubbed callees and exclusions limit this evidence.

The Cortex-A57/O2 changed-function probe removes 44 static SC3 instructions and
three explicit SP/FP memory instructions. BLACK removes 216 instructions but
adds 219 SP/FP accesses. The first 77 SC3 hot functions and two BLACK partitions
initially inspected show no instruction reduction. These are static diagnostic
counts, not executed work or a demonstrated frame-time gain. Defaults reproduce
all 148 SC3 and 72 BLACK files byte-identically.

## Asset-free tests (Linux)

```sh
clang++ -std=c++20 -O2 -fsanitize=address,undefined \
  tools/recomp/native_scan.cpp harness/recomp_fuzz/test_native_scan.cpp -o /tmp/native-scan
ASAN_OPTIONS=detect_leaks=0 /tmp/native-scan
python3 harness/recomp_fuzz/test_native_scan_codegen.py \
  --before-tool /path/to/legacy/xbe_recomp --tool /path/to/new/xbe_recomp \
  --out /tmp/native-scan-codegen --sanitize
```

Use `--cxx 'clang++ --target=aarch64-linux-gnu'` and
`--runner 'qemu-aarch64 -L /usr/aarch64-linux-gnu'` for the ARM fixture.
It compares 512 complete contexts/memory images and checks default identity,
malformed options, declarations/calls/literals, real spliced definitions, and
both rejection and acceptance by the generated link guard. The lexer unit checks
comments, literals, identifier boundaries, physical line variants, splicing,
digit separators and raw-literal edge cases.
