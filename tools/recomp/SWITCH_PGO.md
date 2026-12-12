# Switch sample profiles and ThinLTO

Use the same retail image revision for sampling and translation. Keep each
game's original generated source tree and unstripped ELF with the capture.
Use a separate output directory for each new translation. The exporter
reads the original sources at the paths recorded by the profile or DWARF.

## Generate a flat profile

For BLACK, record the game thread with PC tables enabled. Pass the original
ELF and the log from that run. Use the thread ID printed in the log in hex.

```sh
python3 tools/recomp/switch_samples.py --elf original/black.elf \
    --log first.log --thread 14 --generated current/game --output black.prof
```

The exporter checks the guest symbol addresses printed by the sampler,
takes the last complete cumulative PC histogram for that thread, and
resolves it with GNU addr2line. Use `--prefix` to specify the binutils
prefix. A layout match alone cannot authenticate the original build.

For Chaos Theory use the existing PC region report with the hardware log.
This verifies hashes of the log and generated source files. Retain the
original ELF so the region report can be re-created independently.

```sh
python3 tools/recomp/switch_samples.py --regions regions.json \
    --log mission.log --generated current/sc3 --output sc3.prof
```

Both inputs map source locations to guest functions and instruction
addresses. Repartitioning moves C++ line numbers. Regenerate the profile
for the new sources, including when switching to private live_gprs bodies.
The converter prefers the same emitted statement. If lowering changed, it
uses the first emitted line for that guest instruction. Unmatched prologue
lines and unrecognized functions are dropped. Profile counts are samples,
including stalls. They do not measure invocation counts. This format has
no inline context or taken-branch history.

## Compare generated ARM64 code

Keep the native runtime and renderer fixed. Build the baseline at O2,
then change only the Clang flags for generated code. Both ports expose
these options in the local build scripts.

| Build | Extra Clang flags |
| --- | --- |
| Sample PGO | `-fdebug-info-for-profiling -fprofile-sample-use=game.prof` |
| ThinLTO group | `-O3 -flto=thin -fvisibility=hidden -fdebug-info-for-profiling` |
| Combined | ThinLTO group with `-fprofile-sample-use=game.prof` |

For ThinLTO merge all current generated bitcode objects, including the
function mapping, with `ld.lld -r --lto-O3 --thinlto-jobs=8`. Link only the
merged generated object with the native runtime. Keep guest weak binding
checks enabled and compare the public binding sets after linking.
For the private calling convention, follow [LIVE_GPRS.md](LIVE_GPRS.md).
Use the conventional merged object with `--thinlto-object` for localized
aliases. The following comparison permits the two binaries to use
different private signatures while checking for matching public entries.

```sh
python3 tools/recomp/live_cost.py --compare-abi hot.txt control.elf candidate.elf
```

Measure actual execution with interleaved runs at the same clocks, scene,
resolution and settings. Static counts alone cannot determine a winner.

## Two-game comparison

These are static counts in linked ARM64 code for 1,334 Chaos Theory
functions and 181 BLACK functions. O2 uses the ordinary guest calling
convention. ThinLTO includes O3 and hidden visibility. The last two
configurations add the private calling convention and then
`live_extended`. Fixed ESP reconstruction stays off. Each title keeps
its native runtime at O2, with a fixed set of host objects, hot list,
input image and renderer settings.

Chaos Theory uses a Lighthouse capture. The archived region report
matches the log and 77 source hashes. Its original ELF was unavailable
for a fresh address check. Of 9,374 generated samples, 8,700 transferred
to the conventional build and 8,490 to the private build. BLACK uses
the last complete thread 14 table from a Lite combat capture. All 340
logged guest symbol addresses matched the ELF. Of 405,268 total PC
samples, 83,594 transferred to generated code in the conventional build
and 83,225 to the private build. The extended and ordinary register
variants share the same private profile in each title to hold sample
weights fixed. Nine Chaos Theory prologue samples refer to lines where
the initializer changed to read an argument. Clang optimization remarks
confirmed sample use for both games.

The code size column covers the entire linked text section. Instruction,
call and memory counts cover the matched bodies. The last column reports
additional public wrapper loads and stores separately. The stack count
uses SP and X29 addressing. Other memory includes guest stack accesses,
register context fields and guest data.

| Game | Generated code | Text bytes | Instructions | Calls | Host stack | Other memory | Wrapper memory |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Chaos Theory | O2 | 29,455,024 | 448,499 | 9,712 | 16,003 | 184,002 | 0 |
| Chaos Theory | ThinLTO | 29,802,352 | 458,031 | 9,742 | 15,933 | 188,663 | 0 |
| Chaos Theory | O2 + PGO | 29,483,312 | 446,925 | 9,371 | 22,393 | 181,680 | 0 |
| Chaos Theory | ThinLTO + PGO | 29,818,544 | 452,438 | 9,434 | 22,185 | 184,263 | 0 |
| Chaos Theory | Both + live GPRs | 29,861,104 | 453,647 | 9,442 | 22,063 | 179,106 | 5,063 |
| Chaos Theory | Both + extended GPRs | 29,865,264 | 454,551 | 9,444 | 22,128 | 178,951 | 5,498 |
| BLACK | O2 | 11,381,320 | 74,786 | 1,484 | 1,730 | 30,626 | 0 |
| BLACK | ThinLTO | 11,718,216 | 78,105 | 1,486 | 1,788 | 31,463 | 0 |
| BLACK | O2 + PGO | 11,392,008 | 74,373 | 1,471 | 1,735 | 30,378 | 0 |
| BLACK | ThinLTO + PGO | 11,707,016 | 77,877 | 1,499 | 1,778 | 31,570 | 0 |
| BLACK | Both + live GPRs | 11,711,432 | 77,855 | 1,499 | 1,809 | 31,126 | 617 |
| BLACK | Both + extended GPRs | 11,711,496 | 77,865 | 1,499 | 1,809 | 31,120 | 627 |

All variants retained the same guest alias bindings within each title.
BLACK's O2 + PGO build has the fewest instructions and memory operations
in the selected bodies. In Chaos Theory, O2 + PGO reduces static call
count but increases host stack accesses. The scene function at
`00236EEB` alone grows from 76 to 715 such instructions. It received
only 20 direct samples. This illustrates why an instruction count cannot
establish the effect on frame time. No on-device frame timing was obtained
for these variants.
