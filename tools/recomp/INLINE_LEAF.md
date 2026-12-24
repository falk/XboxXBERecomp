# Exact leaf call elimination

```toml
[xbe]
call_summaries = true
inline_leaf = true
```

Default off. At direct calls, and the matching branch of `icall_target` hints,
the emitter substitutes a decoded leaf body when it consists of only a near
`ret`, or a single 32-bit GPR `mov` followed immediately by a near `ret`.
The source can be a 32-bit GPR (including ESP) or a 32-bit immediate; the
destination can be any GPR except ESP. With these settings, memory operands, partial registers,
arithmetic, other instructions and tail calls are not substituted.

Adding `inline_load_leaf = true` also permits one MOV from a 32-bit memory
operand using a 32-bit DS or SS address. It requires both options above.
The load uses the ordinary guest memory accessor, including for indexed and
stack-relative addresses. Segment-specific FS and GS loads stay out of line.

With `inline_short_leaf = true` and `inline_leaf = true`, the emitter accepts
up to two contiguous operations before RET. It additionally allows 32-bit LEA
and, when `inline_load_leaf` is enabled, MOVZX/MOVSX from 8- or 16-bit memory.
Each operation must write a 32-bit GPR other than ESP. The second may read
the first result. Rejection of either operation retains the whole call.
No stores, flag-changing operations or new indirect targets are inferred.

For a Switch build, generate a separate overlay with Python 3.11 or newer.
Place it one directory below the project root and list every native source tree.

```sh
python3 tools/recomp/switch_config.py config/game.toml out/game.toml --native src --native switch
```

The overlay includes the original TOML, clears the desktop library, and enables
summaries, all three leaf options and flag liveness unless disabled in the source
[xbe] table. Pass `--rep-inline` with a runtime that supports inline REP.
For games where inlining costs frame time, pass `--opt-in-leaves`. This keeps
leaf inlining off unless the source config sets `inline_leaf = true`.
Set `inline_short_leaf = false` to restore the previous leaf selection.
Regenerate before checking the build cache. Its input hash covers the source
TOML and native sources. Track other included TOMLs and the compiler separately.

The substitution follows the caller’s existing push or proven return-PC
elision. Reads of ESP see the callee-entry value. Return advances ESP by
exactly `4 + ret immediate`. Guarded calls still set `last_icall`,
retain diagnostic target counting if enabled, and use normal dispatch when
the target differs. No calling convention or profile-derived preservation
assumption is used. The original callee remains emitted and callable.

A target must have a non-fixed summary. Existing host/native, hook, SEH,
continuation, trace and explicit `summary_exceptions` exclusions therefore
retain their real calls. Projects using host replacements must maintain the
same complete `native_sources` / symbols configuration required by summaries.

`harness/recomp_fuzz/test_inline_leaf.py` generates an original XBE covering
every permitted register source/destination, representative constants, three
cleanup sizes, a bare return, and rejected instruction forms. It compares full
context and memory for direct calls and guarded matching/mismatching/fallback
targets, including deliberately modified host/excluded callees. It also checks
malformed options and the summary dependency. The extended fixture includes indexed and stack-relative loads and runs
18,240 comparisons per configuration. Add `--host-stack` to exercise
disp_fold, host_stack and elide_return_pc together.

Static Cortex-A57/O2 probes of all changed callers (not frame-time measurements):

| Game | Changed callers | Instructions before / after | Explicit SP/FP memory instructions before / after |
| --- | ---: | ---: | ---: |
| SC3 | 573 | 160,471 / 151,698 | 7,928 / 5,900 |
| BLACK | 115 | 12,436 / 11,206 | 890 / 559 |

SC3 includes the previously profiled `0x11686 -> 0x188D91` guard; the baseline
has the same guard with leaf substitution disabled. The emitter substitutes
865 SC3 and 123 BLACK call sites. Two SC3 callers grow slightly in instruction
count, and seven gain SP/FP memory instructions; aggregate improvements do not
prove every caller faster. No hardware speedup is established.
