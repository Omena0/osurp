# OSURP — Runtime JIT Patcher

[![CI](https://github.com/Omena0/osurp/actions/workflows/ci.yml/badge.svg)](https://github.com/Omena0/osurp/actions/workflows/ci.yml)
[![Docs](https://github.com/Omena0/osurp/actions/workflows/pages.yml/badge.svg)](https://github.com/Omena0/osurp/actions/workflows/pages.yml)

---

### **TLDR;**
Modify osu! while its running. Built-in patch makes argon hitcircles transparent.

---

OSURP is a declarative, Linux x86-64 runtime patch engine for applications running on **.NET 10 CoreCLR**. It discovers JIT-compiled methods from CoreCLR perf maps and applies target-specific patch files to the running process.

The patch engine is application-agnostic: method selectors, pre-JIT declarations, parameters, byte signatures, memory writes, and detours live in TOML patch files. Adding a patch should not require application-specific code in the engine or startup hook.

OSURP does not modify the target executable, runtime configuration, or managed assemblies on disk. Patches affect only the current process.

## Documentation

The complete guide is under [docs/src](docs/src/):

- [Overview](docs/src/index.md)
- [Quick start](docs/src/quickstart.md)
- [Configuration](docs/src/configuration.md)
- [Patch format](docs/src/patch-format.md)
- [Operations](docs/src/operations.md)
- [Architecture](docs/src/architecture.md)
- [Development](docs/src/development.md)

The documentation site is built and deployed automatically from these sources by the fr-docs GitHub Action.

## Requirements

- Linux x86-64.
- Python 3.11 or newer.
- .NET 10 SDK for the managed startup hook.
- GCC or Clang with C++17 support for the native CoreCLR profiler.
- GNU binutils: `as`, `objcopy`, and `objdump`.
- `sudo` and permission to trace the target process with `ptrace`.

The first native-profiler build downloads a pinned set of Microsoft CoreCLR profiling headers and verifies their Git blob hashes.

## Quick start

Clone the repository:

```bash
git clone https://github.com/Omena0/osurp
cd osurp
```

Set the target command in `osurp.toml`:

```toml
[general]
command = ["~/osu/osu.AppImage"]
working_directory = "~/osu"
patch_dir = "patches"
timeout = 1800
poll_interval = 0.02
startup_gate_timeout = 15
```

The example config targets osu!, but the engine accepts any launch command that hosts a supported CoreCLR runtime. For example:

```toml
[general]
command = ["dotnet", "MyApplication.dll", "--mode", "production"]
working_directory = "~/apps/my-application"
patch_dir = "patches"
```

Validate enabled patches, then launch:

```bash
py -m osurp --validate
py -m osurp
```

OSURP authenticates sudo before launch, enables CoreCLR profiling and perf maps, prepares methods declared by patch files, and applies operations when their JIT targets are discovered.

To launch a different command for one run:

```bash
py -m osurp --cwd ~/apps/my-application --launch 'dotnet MyApplication.dll --mode production'
```

To override a patch parameter:

```bash
py -m osurp --set argon-opacity.slider_ball_alpha=0.05
```

To change values while the target runs, keep OSURP open and edit `osurp.toml`:

```bash
py -m osurp --live
```

To restore the original code:

```bash
py -m osurp --revert
```

See the [quick start](docs/src/quickstart.md) and [configuration reference](docs/src/configuration.md) for all options.

## Patch engine

Patch files are TOML documents in `patches/`. Each patch defines its own:

- Parameters and bounds.
- JIT method selectors and match policy.
- Optional startup pre-JIT reflection entries.
- Target dependencies and discovery-only methods.
- Signature-matched operations.
- Supported assembly versions, with per-version targets and operations.
- IL changes applied before a method is compiled.

Supported operations include raw and typed writes, fills, byte replacement, NOPs, RIP-relative float/integer updates, read-only dumps, read/write watchpoints, and absolute or relative native detours. The optional `--watch-patches` flag automatically installs read, write, and execute watchpoints for modified ranges. Hardware coverage is limited to four debug-register slots per target thread; OSURP reports the exact per-access coverage instead of claiming to monitor ranges that do not fit. Signature-based operations verify their expected match counts. Multiple matches are handled explicitly; ambiguous target methods fail by default.

See [patch format](docs/src/patch-format.md) and [operations](docs/src/operations.md) for the complete schema and examples.

## Runtime model

OSURP uses three layers:

1. **Native CoreCLR profiler.** It enables the managed startup-hook provider in memory where the runtime configuration disables it. It also applies IL changes declared by patch files, in memory only.
2. **Managed startup hook.** It reads a pre-JIT plan generated from enabled patch files and prepares the declared methods through reflection. It contains no target-application class or method names.
3. **Python patch engine.** It discovers JIT entries, stops target threads, verifies signatures, performs W^X memory updates, verifies writes, and restores protections.

Detours use register-neutral jump stubs. The trampoline assembly is responsible for preserving the target method's required semantics and ABI; OSURP copies overwritten instructions when a patch asks for it, but refuses control flow and does not save every register.

## Safety and compatibility

- Linux x86-64 and .NET 10 CoreCLR only.
- An uninstrumented process must be launched through OSURP; perf-map and startup-profiler setup cannot be retrofitted after startup.
- Detour assembly must match the exact JIT code and runtime version being patched.
- OSURP stops all target threads while writing. It temporarily makes affected code pages writable and non-executable, verifies writes, and restores their prior permissions.
- Patch files contain executable native assembly and are applied by a privileged worker. Only load patch files you trust.
- Patches are process-local. Use `--revert` or restart the target to restore original code and data. IL changes need a restart.

The [architecture guide](docs/src/architecture.md) describes the profiler, startup gate, ptrace backend, trampolines, and transaction model.

## Generic library and CLI

The reusable implementation lives in the `runtime_patcher` package. Install it
from a checkout with:

```bash
python -m pip install -e .
```

The generic CLI takes an existing process PID and explicit patch files and/or
directories. Directories are searched recursively; no config file or default
patch directory is read:

```bash
runtime-patcher 1234 ./fix.patch ./patch-collection/
runtime-patcher 1234 --validate ./fix.patch
```

The `osurp` command (or `python -m osurp`) is the OSURP-specific entry point.
It retains OSURP's config-driven launch/attach workflow and default `patches/` directory.

Library imports are available from `runtime_patcher`, with lower-level
operations in `runtime_patcher.engine` and memory monitoring in
`runtime_patcher.watcher`.
