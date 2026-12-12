# Runtime ABI observations

Build the runtime and generated C++ with `-DXBE_CHECK_GUEST_ABI` to check
indirect dispatch through `x86_icall_fast` and `x86_icall_site`. This is a
diagnostic build, unsuitable for performance comparisons. The default-off
dispatch header preprocesses identically to the original.

The checker compares EBX, EBP, ESI and EDI before and after each dispatch and
records ESP's unsigned difference. Entry is after the caller pushes the return
address, so a conventional callee returning with `ret N` should have delta
`4 + N`. It observes rather than repairs context. Exception exits are counted
separately and rethrow the original exception; their register changes do not
count as normal-return violations. No guest memory is read by the checker.

Coverage excludes ordinary direct calls, callers invoking cached function
pointers themselves, and guarded direct-call branches emitted by
`icall_target`. Use a configuration without such hints when collecting initial
evidence. This check does not establish that XMM registers are never inputs,
or that a target observed to preserve a register always does so.

Every 262144 dispatches the runtime emits cumulative `abi-check` snapshots.
Each includes global calls, returns, throws, changed-register returns, distinct
targets, dropped records and report failures. Rows include up to 128 targets
with changed nonvolatile registers or multiple observed stack deltas, plus
common targets for context. `truncated` explicitly reports omitted issue rows.
The fixed table holds at most 32768 targets with bounded probing and no
allocation on the record path. Reporting failures are counted; neither a
truncated report nor one with drops/failures is a complete exception inventory.
Logs identify targets, not individual caller PCs. Known SEH/host overrides must
be classified using the matching generated summaries before interpreting them
as compiler ABI violations. Constant but unexpected stack cleanup requires
comparison with decoded `ret N`; it is not classified by the collector.

`test_abi_check.cpp` checks normal/throwing calls, dispatch-table and fallback
paths, cache misses/hits, stack wraparound, complete context/memory equality,
individual register masks, permitted volatile changes and bounded storage.
Compile with the runtime include directory, C++20 and assertions enabled.
