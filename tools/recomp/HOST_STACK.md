# Shorter pushes and calls

```toml
[xbe]
disp_fold = true        # required by host_stack
host_stack = true
call_summaries = true   # required by elide_return_pc
elide_return_pc = true
```

All are off by default. `switch_config.py --host-stack` turns on `disp_fold`,
`host_stack` and `elide_return_pc` unless the game's own `[xbe]` table disables them.

## host_stack

A function that keeps its registers in locals holds esp as a host pointer,
`x86_sp = base + esp`. A push was a 32-bit subtraction and a store with an
extended index; a 32-bit value may wrap, so the compiler could not merge a run of
them. Through a pointer, the moves of a run become offsets of its stores, which
can then be paired. After a direct call to a function whose change of esp the
summaries prove, the pointer moves by that amount and is not reloaded from ctx.

The condition is the one of `disp_fold`: no valid guest address lies within
64 KB of 0 or 4 GB, and here the stack must not wrap either.

`disp_fold` itself also covers operands with an index
(`[ebx + ecx*4 + 8]`; registers and scale are still summed in 32 bits) and the
128-bit loads and stores.

## elide_return_pc

Translated code returns through the host's stack, so the guest return address
is written for nobody unless the callee looks at it. The summaries now prove for
each function whether it can: it reads the word, takes its address, pops it,
reads through esp or a frame pointer with an index, pops more than it pushed (code
entered in the middle of a function), leaves through an unknown indirect jump, runs with an esp that is not known, or calls or jumps to a function
that would reach it. A direct call to
a function that cannot only moves esp. Indirect calls, and calls to functions
with a native replacement or otherwise fixed summary, store it as before, so
hooks can still read their caller at `[esp]`.

As everywhere in the summaries, native replacements must be listed in
`native_sources`. One thing is trusted: a pointer to a local object, once
passed on or computed with, stays within that object. A function that overruns a
local array on purpose to find its caller would be missed.

Two things do change:

- A walk over the guest stack (a crash dump, `RtlCaptureStackBackTrace`) misses
  the callers whose address was left out.
- The word holds what was there before. A function that reads its own
  uninitialised locals can see different garbage than before.

Build with `-DX86_KEEP_RETURN_PC` to store every address again, without
generating the code anew. Memory is then the same as without the option; try it first
when a game misbehaves.

## Verification

`harness/recomp_fuzz/test_host_stack.py` assembles functions that do and do not
use their return address, checks which stores were left out, and compares registers
and memory of six variants.

In the differential fuzzer, compare `host_stack` with the baseline directly, and
`elide_return_pc` in a build with `-DX86_KEEP_RETURN_PC`. Without that define, only the
dead word differs. `FZ_SUMCHECK=1` changes the return address of
every function said not to use it and reports any that notices.

## Results

These figures include [`inline_ftol`](INLINE_FTOL.md). SDK revision 824bd8e plus these options.

Static, linked for the Cortex-A57, against the options `switch_config.py` already turned on plus
`disp_fold` as it was. Loads and stores count a pair as one.

| Title | Instructions | Loads and stores | Return addresses left out | `_ftol2` calls replaced |
| --- | ---: | ---: | ---: | ---: |
| BLACK | −7.6% | −6.6% | 20,817 of 28,762 | 257 |
| Burnout 3 | −7.3% | −5.4% | 23,696 of 36,408 | 236 |
| Chaos Theory | −8.0% | −6.7% | 54,632 of 85,050 | 829 |
| Crimson Skies | −8.7% | −7.3% | 36,032 of 47,053 | 158 |

The return addresses are those of the final rules. The other columns were made before the rules for indexed
reads and for code entered in its middle, which store 0.4% to 3.3% more of the return addresses again.

Measured on a Switch Lite in handheld mode, CPU time of the title per frame at a steady 60 fps, runs in
mirrored order. The control is each game's own configuration at that revision, so the gains include older options
those leave off: `disp_fold` in Crimson Skies, all of them in BLACK. In an earlier BLACK batch, two runs each, the control
took 9.15 and 9.17 ms, the older options alone 8.85 and 9.11 ms, and `host_stack` with `elide_return_pc` on top
8.77 and 8.93 ms.

| Title | Control | New code | Change |
| --- | ---: | ---: | ---: |
| BLACK, 80 s in one room | 9.32 ms (9.24 to 9.46, 3 runs) | 8.90 ms (8.81 to 8.96, 3 runs) | −4.5% |
| Crimson Skies, scripted tutorial | 5.56 ms (5.46 to 5.64, 4 runs) | 5.44 ms (5.25 to 5.60, 4 runs) | −2.1% |

An earlier session without the last two rules gave 9.16 to 8.75 ms in BLACK (3 runs each) and 5.64 to 5.47 ms in
Crimson Skies (5 runs each). Single runs of Crimson Skies overlap.

`XBE_MEM_BLOCKS=1` in the runtime adds to it. In Crimson Skies (with the runtime's mapping code copied into the
port) it took the new code from 5.41 to 5.25 ms, 4 runs each.

Burnout 3's race is not the same in every run, so its times are per draw, 3 runs of each build: control 10.40 us, new
code 10.38 us, with 2 MB blocks 10.23 us. The new code alone makes no measurable difference there.

Elapsed time falls less than the instruction count. In a profile of BLACK about 55% of the samples in translated
code are on loads. Burnout 3 and Chaos Theory have not been timed.

The x86 build of the fuzzer agrees with the control in every counted trial: BLACK 58,129,
Burnout 3 98,442, Crimson Skies 55,943, Chaos Theory 119,350. That run came before
the rule for code entered in its middle, after which the generated code differs only in which return addresses are stored.
The A64 build of the fuzzer has not been run with these options.

The summary check, 24 trials per function with the final rules, changed the return address in 1,146,244 of 1,608,320 trials.
Five functions noticed, in 11 trials: Burnout 3 `00231870`, Crimson Skies `001E0B00`, Chaos Theory `000542AF`,
`00361D4C` and `00386C30`. All come from random arguments. Four copy or shift with a length far beyond
their own table (the only caller of `00231870` passes at most 7), and `000542AF` calls a random function
pointer that takes another number of arguments. The other disagreements also occur when the return address is
left alone, and with the generator before these options. Those examined were data decoded as code, callees that never return in the
game but do in the fuzzer, and a debug interrupt.

One of them, `cmpsb` in data, exposed an older error: the summaries did not know that `cmps` and `scas` move
`esi` and `edi`. That is corrected. In these four titles it only concerned data decoded as code.
