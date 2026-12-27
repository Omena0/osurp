# osu! Runtime Patcher (OSURP)

A Linux x86_64 runtime patch loader for osu!lazer. OSURP launches the official
AppImage, loads declarative `.patch` files, pre-JITs selected methods through a
.NET startup hook, and patches the resulting native code in the running process.
A small native CoreCLR profiler enables startup hooks in memory when the
published runtime config has explicitly disabled them. OSURP never modifies the
AppImage, runtimeconfig, or managed assemblies on disk.

## Quick start

Requirements:

- Linux x86_64
- Python 3.11+
- .NET 10 SDK (used once to build the managed startup hook)
- Clang or GCC with C++17 support (used to build the native CoreCLR profiler)
- Internet access for the first native-profiler build (to fetch pinned Microsoft profiling headers)
- GNU binutils (`as` and `objcopy`) for patch files containing assembly
- `sudo` and permission to ptrace the osu! process

```bash
git clone https://github.com/Omena0/osurp
cd osurp
py osurp.py
```

The default AppImage path is `~/osu/osu.AppImage`. OSURP asks for the sudo
password before launching the game, then keeps the sudo ticket alive and uses
non-interactive privileged workers for patches.

## Configuration

Edit `osurp.toml`. Each patch has its own section under `[patches]`:

```toml
[general]
game = "~/osu/osu.AppImage"
patch_dir = "patches"
timeout = 1800
poll_interval = 0.02
startup_gate_timeout = 15

[patches.argon-opacity]
enabled = true
circle_combo_alpha = 0.15
slider_head_combo_alpha = 0.15
slider_body_alpha = 0.15
```

CLI overrides take precedence over the config:

```bash
py osurp.py --set argon-opacity.slider_head_combo_alpha=0.05
py osurp.py --set argon-opacity.circle_combo_alpha=0.15
py osurp.py --set argon-opacity.slider_body_alpha=0.65
py osurp.py --validate
```

## Process behaviour

- If no osu! instance is running, OSURP builds its managed startup hook and
  native CoreCLR profiler, then starts the configured AppImage with perf-map,
  deterministic-JIT, profiler, and startup-hook environment variables.
- If an already-running instance was launched with OSURP's environment and
  startup hook, OSURP attaches to it rather than starting another copy.
- If osu! is already running without those settings, OSURP exits and asks you
  to close it. Perf-map/JIT patching cannot be retrofitted into an uninstrumented
  process.
- osu!lazer's published runtime configuration disables
  `System.StartupHookProvider.IsSupported`. OSURP's native profiler uses the
  CoreCLR profiling API to replace that getter's IL with `return true` in
  memory, before it is JIT-compiled. This makes the normal
  `DOTNET_STARTUP_HOOKS` mechanism available without changing osu!'s files.
- The managed startup hook pre-JITs `ArgonMainCirclePiece(bool)`,
  `OsuArgonSkinTransformer.GetDrawableComponent`, and the
  `ArgonMainCirclePiece.<LoadComplete>b__23_1` accent-colour callback.
- Normal hit circles and slider heads share the same Argon drawable and
  accent-colour callback. The hook obtains the actual CLR instance-field offset
  of `ArgonMainCirclePiece.drawableObject` and the runtime MethodTable for
  `DrawableSliderHead`; OSURP compares the associated hit object's MethodTable
  at callback time. This is stable across hit animations and repeated colour
  changes, unlike testing the animated alpha of a visual child.
- Circle and slider-head combo alpha are separate settings:
  `circle_combo_alpha` and `slider_head_combo_alpha`. White border and number
  are not assigned by the shared accent-colour callback and remain opaque.

The native profiler's diagnostics are written to
`/tmp/osurp-profiler-PID.log`; managed startup-hook diagnostics are written to
`/tmp/osurp-prejit-PID.log`. The first build fetches pinned CoreCLR profiling
headers from Microsoft's `dotnet/samples` repository and verifies their Git
blob hashes before compiling.

## Patch files

Drop any number of TOML-formatted `*.patch` files into `patches/`. Each file
contains:

- `[patch]`: ID, name, version, format, enabled state.
- `[parameters.NAME]`: typed configurable values.
- `[[targets]]`: independently discovered JIT methods and optional dependencies.
- `[[operations]]`: native-code or data patch operations.

| Operation | Purpose |
|---|---|
| `replace` | Replace matching machine code |
| `nop` | NOP out instructions |
| `write` | Write arbitrary bytes at a method-relative offset |
| `float` | Write an IEEE-754 float |
| `fill` | Fill memory with a chosen byte |
| `dump` | Save a method's native code to a read-only diagnostic file |
| `rip-float` | Patch a RIP-relative float constant |
| `rip-int` | Patch a RIP-relative integer constant |
| `detour` | Redirect execution to an assembled trampoline |
| `relative-detour` | Redirect execution through a nearby 5-byte `jmp rel32` trampoline |

Signatures support exact bytes and nibble wildcards (`??`, `A?`, `?F`).
Assembly blocks support typed parameter substitution. Absolute detours use
RIP-relative indirect jumps; relative detours use 5-byte `jmp rel32` branches
to a trampoline allocated inside the signed 32-bit reach. Neither jump
clobbers a general-purpose register. Injected assembly must still preserve
registers and stack state it modifies and respect the ABI.

See `patches/argon-opacity.patch` for a complete example.

## Safety and compatibility

- Linux x86_64 only.
- The patch worker stops all target threads, validates signatures and expected
  constants, temporarily changes page permissions, performs writes, verifies
  them, restores original permissions, and resumes the process.
- Each target is applied independently as soon as its JIT entry appears.
- The startup gate holds initial game loading for up to `startup_gate_timeout`
  seconds (15 by default). If a target is still missing, osu! is released and
  OSURP continues watching for late JIT entries; the managed hook has a
  separate fail-open timeout as a fallback.
- Detour operations can specify `already_pattern` to make repeated OSURP runs
  idempotent.
- Patches only affect the current process. Restart osu! to restore original code.
- Patch files can contain native assembly. Only load patch files you trust.
