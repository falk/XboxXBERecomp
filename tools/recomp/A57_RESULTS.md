# Cortex-A57 register and stack experiments

The control is the existing `live_gprs` convention from SDK revision
`f0efb0a`. All four builds per title use the same hot list and native
bindings. Chaos Theory uses the Lighthouse list, BLACK uses addresses
sampled in four gameplay logs, and Crimson Skies uses its bundled sample
profile and specialized runtime at port revision `b93b1da`. The two options
remain disabled by default.

## Static ARM64 benchmark

The tables show changes in instruction counts in matched linked functions
relative to the control. Negative numbers mean fewer instructions in the
binary. Columns count loads and stores together, including pair operations
as one instruction each. The stack column uses SP or X29 as a proxy.
All columns exclude public wrappers except the final one.

| Title | Matched bodies | Private callees | Direct sites | Fixed ESP results |
| --- | ---: | ---: | ---: | ---: |
| Chaos Theory | 1,334 | 607 | 2,415 | 87 |
| BLACK | 181 | 69 | 187 | 6 |
| Crimson Skies | 1,042 | 500 | 1,688 | 70 |

| Title | Option | All instructions | Stack | Other memory | Wrapper memory |
| --- | --- | ---: | ---: | ---: | ---: |
| Chaos Theory | Extended registers | +929 | −25 | −164 | +435 |
| Chaos Theory | Fixed ESP | +1,232 | +666 | +36 | +6 |
| Chaos Theory | Both | +2,038 | +679 | −133 | +443 |
| BLACK | Extended registers | +13 | 0 | −6 | +10 |
| BLACK | Fixed ESP | +41 | +8 | 0 | 0 |
| BLACK | Both | +54 | +8 | −6 | +10 |
| Crimson Skies | Extended registers | +484 | −8 | −45 | +189 |
| Crimson Skies | Fixed ESP | +79 | +237 | −24 | +5 |
| Crimson Skies | Both | +558 | +228 | −70 | +194 |

The fixed ESP rule removes a return value but keeps the incoming stack
pointer live in the caller across a call. This raises register pressure.
The extended convention trades fewer memory operations inside hot bodies
for larger wrappers. The useful follow-up is to measure the frequency of
private versus public calls per edge and select signatures by caller
register pressure. Do not extrapolate static counts to elapsed time.

## Checks and limitations

All twelve linked images passed binding verification. Crimson Skies required
the pre-link ThinLTO object to establish weak provenance. Its exception
stack size warning was present in the control and each variant. Each final
ELF reserves 65,536 bytes for that stack.

The synthetic test compared 2,048 final context and memory states. A local
host check also exercised 48 Chaos Theory, 5 BLACK and 43 Crimson Skies
straight-line leaf functions using generated call sites and 256 synthetic
inputs each. Context and a 64-byte guest stack window matched the control.
This sample excludes branching bodies and does not check all guest memory.
No Switch frame timings were collected. See [the build and comparison
procedure](LIVE_GPRS.md) for running the experiment on another image.
