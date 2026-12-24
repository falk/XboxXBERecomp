# Folding translated addresses on ARM64

This optional Rust postprocessor runs on the build host after translation.
It needs Rust 1.74 or newer and the standard library. The normal recompiler
build has no Rust dependency. There are no game addresses or symbol lists
in this tool.

```sh
rustc --edition=2021 -O tools/recomp/stack_fold.rs -o /tmp/stack_fold
/tmp/stack_fold --disp-fold out/folded generated/x86_recomp.hot.*.cpp
/tmp/stack_fold --extended --disp-fold out/extended generated/x86_recomp.hot.*.cpp
```

Pass a separate output directory and source files with unique basenames.
Compile the chosen outputs with the original headers, include paths and
flags, replacing only the corresponding objects. Keep the originals for
diagnostics and comparison. When another pass recognizes exact source
hashes, run it first. Recheck any native alias assumptions after linking.

## Preconditions

Use only with SDK translations built with `disp_fold = true`. The explicit
`--disp-fold` switch asserts that the title has no valid guest accesses in
the low or high 64 KiB, including its stacks. The tool cannot infer this
property from source text. Use ordinary generated code for wrapping stacks,
instrumented builds or different guest memory macros.

## Transformations

The basic pass shares a host address across groups of two to 32 stack
operations. Pushes evaluate their source before decrementing ESP. Pops read
before advancing it. The pass preserves individual memory operations, so
unaligned and overlapping guest memory still works. A direct or indirect
call can end a group. Its return PC store stays visible, and the next
operation starts with the ESP returned by the call. Labels, unknown
instructions and writes to ESP by POP end the group.

Extended mode also spans simple register moves that leave ESP unchanged.
For indexed memory operands it computes the register sum and scaled index
in 32 bits and folds only the final small signed displacement into the
host address. It leaves unsupported operand forms untouched. Neither mode
assumes a particular calling convention or removes guest context saves.

## Checks

```sh
bash harness/recomp_fuzz/test_stack_fold.sh
DEVKITPRO=/opt/devkitpro AARCH64=1 bash harness/recomp_fuzz/test_stack_fold.sh
```

The second command uses Clang, LLD, devkitA64 headers and qemu-aarch64.
These comparisons use synthetic instructions with the SDK memory macros
and stand-in call bodies. Compare the linked code and repeat hardware
benchmarks before selecting a mode for a game. Instruction counts alone
do not establish a frame-time improvement.
