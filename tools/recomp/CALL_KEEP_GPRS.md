# Keeping preserved GPR locals across calls

This optional codegen policy uses existing interprocedural summaries. It changes
neither the summaries nor the assumed guest calling convention.

```toml
[xbe]
call_summaries = true
call_keep_gprs = [0x00235433] # caller functions, not callees
```

`true` enables it for every caller; `false` or omission keeps the old policy.
An empty address list has no effect. Invalid types/addresses and enabling it
without `call_summaries` are errors.

The normal emitter reloads a register after synchronizing it to ctx, even when
the callee is proven not to change it. This shortens host live ranges and can
avoid host stack spills. With `call_keep_gprs`, proven-preserved GPR locals stay
live instead. The compiler may keep them in native callee-saved registers.

Inputs are still synchronized; guest prologues can observe their saved-register
stack slots. Written GPRs and ESP are still reloaded. SIMD/MMX, tail calls,
indirect calls and fixed/unknown callees keep the existing policy. Host overrides
and SEH functions are still excluded by the ordinary summary eligibility rules.

## Choosing callers

Inspect the compiled target assembly, then measure a representative workload.
Fewer source-level ctx loads can increase host spills. Do not enable this
globally on the strength of a few functions or unweighted instruction counts.

In an extracted Cortex-A57/O2 SC3 sample, sub_00235433 changed from 2,772 to
2,741 instructions and 234 to 207 host stack memory instructions. Conversely,
sub_001B4077 grew from 9,904 to 10,017 instructions and 670 to 760 stack memory
instructions. These are static counts with frame pointers, not performance gains.
The caller list supports selecting the former while leaving the latter alone.

## Verification

`harness/recomp_fuzz/test_call_keep_gprs.cpp` exercises synchronization selection:
preserved/written GPRs, SIMD, ESP, tail calls and unknown/fixed callees. It includes
the real emitter. Compile it as a host C++20 program with the emitter's Zydis and
Zycore include directories, `-ffunction-sections -fdata-sections`, and link with
`-Wl,--gc-sections` to discard unrelated CodeGen members.

Also regenerate with the option disabled and compare every output file against
the baseline. Run the differential harness over both generated trees, using the
same summary table and target compiler flags. The harness normalizes some NaN
behavior and skips fault/timeout/memory-limit trials; a pass does not prove
universal equivalence or hardware speed. Recheck a real game after selecting
callers, and retain the compiler, config, workload and timing results.
