# Quick start

## Prerequisites

- Linux x86-64 with a .NET 10 CoreCLR target.
- Python 3.11 or newer.
- .NET 10 SDK for the managed startup hook.
- GCC or Clang with C++17 support for the native profiler.
- GNU binutils: as, objcopy, and objdump.
- sudo and permission to trace the target process with ptrace.

Clone the repository:

    git clone https://github.com/Omena0/osurp
    cd osurp

The first native-profiler build downloads a pinned set of Microsoft CoreCLR profiling headers and verifies their Git blob hashes.

## Configure a command

Edit osurp.toml. The command is an argument array, not a shell command:

    [general]
    command = ["~/osu/osu.AppImage"]
    working_directory = "~/osu"
    patch_dir = "patches"
    timeout = 1800
    poll_interval = 0.02
    startup_gate_timeout = 15

A normal .NET application can be configured the same way:

    [general]
    command = ["dotnet", "MyApplication.dll", "--mode", "production"]
    working_directory = "~/apps/my-application"
    patch_dir = "patches"

A command array keeps arguments separate and avoids shell interpretation. A command string is also accepted and tokenized with shell-like quoting, but shell expansion, pipelines, redirects, and command substitution are not performed.

The included configuration uses osu! as its example target. Those values belong to the example patch and are not built into the engine.

## Validate and launch

Validate enabled patches without launching or attaching:

    py osurp.py --validate

Launch the configured command:

    py osurp.py

OSURP asks for your sudo password, starts the target with CoreCLR profiler, perf-map, deterministic-JIT, and startup-hook settings, then discovers and patches declared targets as their JIT methods become available.

Override the command for one run:

    py osurp.py --cwd ~/apps/my-application --launch 'dotnet MyApplication.dll --mode production'

Override parameters:

    py osurp.py --set argon-opacity.circle_alpha=0.25
    py osurp.py --set argon-opacity.slider_ball_alpha=0.05

Multiple --set options can be supplied. CLI values override osurp.toml, which overrides defaults in the patch file.

## Attach and restart

If an OSURP-instrumented CoreCLR process is already running, OSURP attaches to it rather than launching a second copy. An uninstrumented process cannot be retrofitted with the required startup profiler and perf-map environment; close it and relaunch it through OSURP.

Runtime changes are process-local. Restarting the target restores its original code and data.
