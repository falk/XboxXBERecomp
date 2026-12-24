# Xbox XBE Recomp

A tool for creating unofficial native PC ports of original Xbox games. Games are statically recompiled from their x86 XBE into native 64 bit Windows executables. The game's x86 code is translated to C++ ahead of time. The Xbox kernel and the XDK libraries (Direct3D 8, DirectSound, XAPI, XNet) are implemented at the API level on Windows. Everything is drawn with a native Direct3D 12, Direct3D 11 or Vulkan renderer and played through XAudio2.

For Xbox 360 games, see [Xbox 360 XEX Recomp](https://github.com/TGP482/Xbox360XEX-Recomp).

This tool was originally created for porting [Tom Clancy's Splinter Cell: Double Agent](https://github.com/TGP482/SCDoubleAgent-XBERecomp) and was later used to port:
- [BLACK](https://github.com/TGP482/BLACK-XBERecomp)
- [007: From Russia With Love](https://github.com/TGP482/007FRWL-XBERecomp)
- [007: Nightfire](https://github.com/TGP482/007Nightfire-XBERecomp)
- [Red Dead Revolver](https://github.com/TGP482/RDR-XBERecomp)

> [!NOTE]
> This project does not include any game assets. You must provide the files from your own legally acquired copy of the game to install or build.

## Switch SDK

Use `main` for Switch development. It contains the Cortex-A57 work and the
shared runtime. The four CMake ports pin the generator in `switch/tools/recompiler.cmake`.
The optional SSX 3 backend tracks its revision in `tools/xbe/sdk.rev`.
Merge [upstream](https://github.com/TGP482/XboxXBERecomp) into `main` with
a merge commit to preserve both histories. Run the generator tests and
rebuild all four Switch ports before updating their pins. Check gameplay
on hardware before releasing a build.

## Building the Switch recompiler

The SDK builds the host generator independently of the desktop runtime.
On Linux, use CMake 3.25 or newer, a C++20 compiler, Python 3 and GNU binutils.

```sh
cmake -S tools/recomp -B build/recomp -DCMAKE_BUILD_TYPE=Release
cmake --build build/recomp --parallel
ctest --test-dir build/recomp --output-on-failure
build/recomp/xbe_recomp path/to/config/game.toml --xdk "$PWD/xdk"
```

Keep optimization choices and profile data in each port. In the game's
`[xbe]` table, `disp_fold` folds displacement addressing, `icall_cache`
caches indirect targets, `call_summaries` limits register synchronization,
`flag_liveness` avoids unnecessary flag loads and `rep_inline` uses local
registers for string operations. For summaries, list all native replacement
source directories in `native_sources` relative to the game root.
`host_stack` and `elide_return_pc` shorten pushes and calls
([conditions](tools/recomp/HOST_STACK.md)).
`inline_ftol` converts floats to integers in place of calling the CRT's `_ftol2`
([details](tools/recomp/INLINE_FTOL.md)).
Supply `hot_functions` to group profiled code into separate partitions.
[Register passing](tools/recomp/LIVE_GPRS.md) is a separate experiment
that requires a baseline link and a verified list of weak aliases.

The Switch configuration helper enables [short leaf calls](tools/recomp/INLINE_LEAF.md)
when leaf inlining is enabled. The [stack postprocessor](tools/recomp/STACK_FOLD.md)
and automatic caller selection are separate experiments. To evaluate the latter,
run the following from the SDK with devkitA64 and Clang installed.

```sh
python3 tools/recomp/a57_select.py build/recomp/xbe_recomp path/to/config/game.toml \
    path/to/default.xbe build/selected --xdk "$PWD/xdk"
```

The selector compares generated A57 assembly for register retention, counted
loops and indirect calls. It requires a configuration with call summaries for
summary-based changes. Time a normal build and the candidate on hardware before
adopting it. In two Crimson Skies tutorial runs per build, the combined short
leaf and selection experiment increased mean title time from 5.40 to 5.50 ms.

BLACK, Chaos Theory and Burnout 3 use the shared Switch runtime.
Sequential disc-folder reads from 32 to 256 KiB can use 512 KiB of read-ahead
per open stream, capped at eight windows. Writable files and saves use their
existing paths. Run `bash tests/disc_read.sh` for the host regression test.
Crimson Skies uses this generator with its port-specific runtime. Its
configuration uses `setjmp` for repeated continuations and trusted
`[[inline]]` statements for read-only prefetch hints. These statements
become C++ source, so only build configurations from trusted sources.
When available, `xdk/<build>/<eight-digit uppercase title ID>.toml`
selects the layout for that title. Other images use `layout.toml`.

## Installation

- Put this repository in your game repository as `sdk/`. This can be a copy or a submodule.
- In the game's `CMakeLists.txt`:
   ```cmake
   include(sdk/cmake/XbeRecomp.cmake)
   file(GLOB XBE_HOST_SOURCES CONFIGURE_DEPENDS src/*/*.cpp)
   list(FILTER XBE_HOST_SOURCES EXCLUDE REGEX "/src/game/")
   add_xbe_image(MyGame default.xbe game.toml 128 game)
   ```
- Build with Clang and Ninja (`clang++`, `-fuse-ld=lld`). Zydis, toml++, Dear ImGui and SDL3 are fetched by CMake.

## Game Setup

1. Copy `templates/game` to a new repository and put this SDK in it as `sdk/`. Set `GAME_TITLE`, `GAME_XBE` and `GAME_EXE` at the top of `build.bat` (`GAME_EXE` in `release.bat` too), and the target and xbe in `add_xbe_image` in `CMakeLists.txt`.
2. Put the game's XBE and its data folders in the `assets` folder. No game files, keys or generated code belong in any repository.
3. Run `xbe_symbols`, which `build.bat` does on the first build:
   ```
   xbe_symbols assets\default.xbe sdk\xdk --library MyGame.dll --out config\game.toml
   ```
   This prints the XBE's library versions, picks `xdk/<build>/signatures.toml` and finds the XDK functions and data the host replaces, then writes the config: `[xbe]` with a partition count and the code sections, the `layout.toml` include, `[symbols]` and `[data]`. Misses and ambiguous names are listed and left at 0, which become trapping stubs. It stops when no `signatures.toml` exists for the XBE's build.
4. Fill in `app::kGame` in `src/common/game_info.cpp`: title, window name, log and settings file names, splash, the xbe to exe table, game options, and the hooks for loading, the window, drawing and the pads.
5. Game hooks go in `src/game`. Define `X86_FUNC(sub_XXXXXXXX)` to replace a recompiled function, and call `__imp__sub_XXXXXXXX` to reach the original. `python sdk/tools/symbols/xbe2pe.py config/game.toml game.exe` writes a flat PE with the recompiled functions as exports for Ghidra.
6. Run `build.bat`. One game repo can build several images, one config and `add_xbe_image` each; `--name` sets the config's `generated/<name>`, which is the folder argument of `add_xbe_image`.

A new XDK build needs `xdk/<build>/layout.toml` and signatures made from titles whose configs are complete: `xbe_symbols --sign config/a.toml [config/b.toml] --out sdk/xdk/<build>/signatures.toml`. Signatures are lengths and hashes of the functions with addresses masked, never library code.

## Features

### Recompiler
- **Function Discovery** - Finds every function in the XBE by following direct calls, code pointers and the gaps between known functions.
- **Jump Tables** - Resolves switch tables of every form the Xbox compiler writes, including byte indexed and backwards tables, memcpy tables and copy sleds.
- **C++ Exceptions** - Supports C++ exceptions, with try and catch blocks working as on the Xbox.
- **x87, SSE and MMX** - Translates x87, SSE and MMX instructions, with the x87 register stack tracked at run time.
- **Overridable Functions** - Makes every recompiled function replaceable, allowing a game to override any of them without editing generated code.
- **Instruction Hooks** - Adds `[[hook]]`, which calls a game function before or after any instruction, and can return from or jump within the function.
- **Analysis Overrides** - Adds `[[function]]`, `[[switch]]` and `[xbe] data_ranges` to add functions, set switch targets and mark data the analysis gets wrong.
- **Incremental Builds** - Only rewrites generated files when their content changes, keeping rebuilds fast.
- **Game Code on the Player's PC** - Builds the recompiled code into `<exe>.dll` on the first start of a release, from the player's own XBE, with the bundled recompiler, Clang and LLD behind a progress window. A release ships no game code.
- **XDK Signatures** - Finds the XDK functions and data in a new game automatically and writes its config.
- **LTCG Libraries** - Supports games built with link time code generation, where library functions take their arguments in registers.

### CPU and Kernel
- **Guest Calls** - Adds indirect calls and host calls into game code, with the Xbox's 733 MHz timer and Pentium III CPUID.
- **x87 Precision** - Follows the game's x87 precision setting, giving the same results as on the Xbox.
- **CRT Math** - Computes the game's math functions on the host, fixing math that returned invalid results at random.
- **Kernel** - Implements threads, waits, files, memory, crypto and EEPROM settings, with game files read from host folders or a disc image.
- **Image Switching** - Relaunches into the matching executable when the game loads another XBE, keeping the window on screen without a gap.

### Graphics
- **Direct3D 8** - Implements Direct3D 8 as the XDK does it, including immediate mode draws, palettes, gamma ramps and Direct3D code built into the game.
- **Native Direct3D 12, Direct3D 11 and Vulkan Renderers** - Translates the Xbox's vertex programs, pixel combiners and fixed function pipeline to HLSL, with rendering on its own thread. The `renderer` setting picks one and switches it while the game runs. By default it is the best one for the PC, and one that fails falls back to the others.
- **Renderer Extensions** - Allows a game to change render targets, add passes and add to the generated shaders through `gpu::Extension`, set with `gpu::SetExtension` from `GameInfo::init`.

### Audio
- **DirectSound** - Mixes sound in software through XAudio2, with Xbox ADPCM, streams, mix bins and the effects image.
- **Audio Output** - Plays in 5.1 surround, stereo or mono.

### Input
- **Controller** - Supports Xbox, PlayStation and Switch controllers through SDL3, with hot plugging and rumble.

### General
- **Disc Images** - Runs the game from an ISO in the `assets` folder, either a whole disc dump or the game partition, or from the extracted data files.
- **System Link** - System Link can be played over LAN, or by directly connecting to a friend's IP address.
- **Bink Movies** - Fixes Bink movies playing too fast above 30 FPS and crashing on fast reads, for games that use Bink.
- **Crash Dumps** - Writes crash dumps to a `CrashDumps` folder beside the exe.

### Miscellaneous
- **Boot Splash** - Place a `splash.png` (or `.bmp`) beside the exe to display a splash screen at launch.
- **Diagnostics** - Logs frame timing with `XBE_PERF`, captures a frame with F3 when `XBE_CAPTURE_DIR` is set and enables the Direct3D 12 debug layer with `XBE_D3D12_DEBUG`.

## Credits

- [XenonRecomp](https://github.com/hedge-dev/XenonRecomp) for the overridable function layout and instruction hooks this follows.
- [Zydis](https://github.com/zyantific/zydis) for decoding x86 instructions, [toml++](https://github.com/marzer/tomlplusplus) for the configs, [Dear ImGui](https://github.com/ocornut/imgui) for the settings overlay and [SDL](https://github.com/libsdl-org/SDL) for the window, input and controllers.
- [xemu](https://github.com/xemu-project/xemu) and [Cxbx-Reloaded](https://github.com/Cxbx-Reloaded/Cxbx-Reloaded) as references for the Xbox's hardware and API behaviour. This project does not use emulation or any emulator code.
