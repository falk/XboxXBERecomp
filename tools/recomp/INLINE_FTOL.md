# Float to integer without the call

```toml
[xbe]
inline_ftol = true
```

Off by default; `switch_config.py` turns it on unless the game's own `[xbe]` table
says `inline_ftol = false`.

Games built with Visual C++ convert a float to an integer by calling the CRT's
`_ftol2`. It is the same 118 bytes in every title seen so far, and the recompiler finds
it by them. The function rounds as the control word says and then corrects the result
to a truncation, so whatever the rounding mode it returns the truncated value, or
0x8000000000000000 for NaN and for anything outside 64 bits. On A64 that is a compare,
an `fcvtzs` and a select.

A direct call to it is written as that conversion (`X86_FTOL2`, `X86_FTOL2_STATIC` in
`x86_ops.h`). In a function whose x87 stack is in locals, the call no longer writes
them back and reloads them; more functions can now keep their stack in locals, and the
summaries of the callers know that only eax, edx and the x87 stack change.

This takes precedence over a native replacement of `_ftol2`, which still serves
indirect calls and jumps to it. A hook, an inline statement or a trace on the
function keeps the calls.

The original also leaves a remainder in ecx, its frame below esp, and values in the two
x87 slots it popped. No compiled code reads those. A build with
`-DX86_KEEP_FTOL_FRAME` reproduces them, to compare memory and registers with a build that makes the
calls.

## Verification

- `test_ftol2.cpp` compares the conversion with the original's steps for every rounding
  and precision control: 80 million trials over edges and random values.
- `test_inline_ftol.py` runs an assembled program that holds the original bytes, with
  the x87 stack in locals and in the context, with and without the other options.
- In the differential fuzzer, give both builds `-DX86_KEEP_RETURN_PC
  -DX86_KEEP_FTOL_FRAME` and set `REAL=<address of _ftol2>`, so that the calling build runs the
  function's body, not the recorder.

Timings together with `host_stack` are in [HOST_STACK.md](HOST_STACK.md#results).
