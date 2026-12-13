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
destination can be any GPR except ESP. Memory operands, partial registers,
arithmetic, other instructions and tail calls are not substituted.

The guest CALL still stores its actual return address at the decremented guest
ESP. MOV executes after that store, so reading ESP sees the callee-entry value.
The emitted return advances ESP by exactly `4 + ret immediate`. The guest stack
write remains observable after the call. Guarded calls still set `last_icall`,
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
malformed options and the summary dependency. Host ASan/UBSan, Cortex-A57 GCC
and Cortex-A57 Clang under QEMU each pass 14,080 comparisons.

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
