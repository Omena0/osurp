# OSURP

**OSURP** is a declarative runtime patch loader for Linux x86-64 applications running on .NET 10 CoreCLR.

It discovers JIT-compiled methods from CoreCLR perf maps and applies patch files to the running process. Patch files define the target methods, startup pre-JIT requirements, parameters, byte signatures, memory writes, and assembled detours. The patch engine itself contains no target-application method names or rendering-specific behavior.

OSURP does not modify the target executable, runtime configuration, or managed assemblies on disk. Its changes exist only in the running process and disappear when that process exits.

## Capabilities

- Launch a configured command or attach to a process previously launched by OSURP.
- Select JIT methods by exact symbol text, substring fragments, or regular expressions.
- Pre-JIT selected methods through a patch-declared reflection plan.
- Apply signature-checked byte replacements, NOPs, raw writes, typed values, RIP-relative data updates, and native x86-64 detours.
- Validate a patch collection without launching a target process.
- Patch multiple independent methods and operations without adding application-specific branches to the engine.

## Documentation

| Page | Contents |
|---|---|
| [Quick start](quickstart.md) | Install, configure a command, and launch |
| [Configuration](configuration.md) | Global settings, patch parameters, and CLI overrides |
| [Patch format](patch-format.md) | Target selection, pre-JIT declarations, parameters, dependencies |
| [Operations](operations.md) | Supported memory and native-code operations |
| [Architecture](architecture.md) | CoreCLR startup, process discovery, ptrace, and transactions |
| [Development](development.md) | Repository structure, validation, tests, and design constraints |

## Requirements and scope

OSURP currently supports **Linux x86-64 and .NET CoreCLR**. It uses CoreCLR perf maps for JIT method discovery, a native CoreCLR profiler to enable the managed startup hook where necessary, and ptrace to stop process threads and modify memory.

Install Python 3.11+, the .NET 10 SDK, a C++17 compiler, and GNU binutils (as, objcopy, and objdump). Runtime patching requires permission to trace the target process; OSURP uses sudo for its patch worker.

OSURP patch files contain executable native assembly. Only load patch files whose contents you trust.
