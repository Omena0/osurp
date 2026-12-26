# osu! Runtime Patcher (OSURP)

A small Linux x86_64 runtime patch loader for osu!lazer. It launches the official
AppImage, loads every `*.patch` file in a directory, watches .NET JIT perf maps,
and applies matching patches to the live process. It never edits the AppImage or
managed assemblies on disk.

## Quick start

```bash
git clone https://github.com/Omena0/osurp
py osurp.py
```

Requires `osu.AppImage` under `~/osu`

To add a mod, drop another TOML-formatted file ending in `.patch` into `patches/`.
The loader validates and loads every enabled patch at launch.

## Important lifecycle limitation

This version uses .NET perf maps. It patches a method immediately after the JIT
publishes its native code address. It does **not** yet intercept the JIT itself
or rewrite IL before compilation. A method that is only JIT-compiled when a
beatmap is opened will still require that first use to occur. The watcher then
patches it automatically; no manual process restart or beatmap re-open should be
needed for subsequent objects. The first invocation can race the external
watcher. A CLR profiler/JIT callback backend is the route to deterministic
pre-first-invocation patching and is not included in this initial version.

## `.patch` format

Files use TOML syntax despite the `.patch` extension. This keeps them readable,
versionable, and parseable using Python's standard library. Patch files are data,
not Python scripts.

### Metadata and parameters

```toml
[patch]
id = "example-mod"
name = "Example mod"
version = "1.0"
format = 1
enabled = true

[parameters.opacity]
type = "float"
default = 0.8
min = 0.0
max = 1.0
```

Parameter types: `float`, `int`, `bool`, `string`. Parameters are referenced as
`${name:format}` in assembly/hex templates. Supported formats:

- `f32bits`: IEEE-754 single-precision bits as a numeric immediate.
- `f32`: decimal floating-point literal.
- `u32`, `i32`, `u64`: integer immediates.
- `hex`: text substitution.

### Targets

Targets identify code ranges from `/tmp/perf-PID.map`:

```toml
[[targets]]
id = "my-method"
source = "perf-map"
method_contains = ["Namespace.Type", "MethodName"]
min_size = 32
```

Use `method` for a single substring, `method_contains` for multiple required
substrings, or `method_regex` for a regular expression. `min_size` prevents
matching tiny stubs by accident. A target's `id` is referenced by operations.

### Operations

All pattern strings support exact bytes and wildcards (`??`, `A?`, `?F`).
Matches default to exactly one; set `matches` when intentionally patching more.

#### Replace bytes

```toml
[[operations]]
id = "replace-branch"
target = "my-method"
kind = "replace"
pattern = "74 05"
bytes = "90 90"
```

`replace` requires the replacement to have exactly the same length as the
signature.

#### NOP a signature

```toml
[[operations]]
id = "remove-check"
target = "my-method"
kind = "nop"
pattern = "75 0A"
length = 2
```

#### Write raw bytes at a method-relative offset

```toml
[[operations]]
id = "write-immediate"
target = "my-method"
kind = "write"
offset = 0x120
bytes = "90 90 90"
expect_bytes = "75 01 90" # optional guard
```

#### Write a float at a method-relative offset

```toml
[[operations]]
id = "tune-float"
target = "my-method"
kind = "float"
offset = 0x80
value = "opacity"
```

#### Patch a RIP-relative data reference

This finds an instruction, resolves its signed 32-bit RIP displacement, then
writes the selected value to the referenced data slot:

```toml
[[operations]]
id = "patch-literal"
target = "my-method"
kind = "rip-float"
pattern = "C5 FA 10 05 ?? ?? ?? ??"
displacement_offset = 4
instruction_size = 8
value = "opacity"
expect = [0.92, 0.98]
```

Use `rip-int` for integer data, with optional `width` (default 4) and `signed`.

#### Detour to an assembled trampoline

```toml
[[operations]]
id = "hook-method"
target = "my-method"
kind = "detour"
pattern = "48 89 5C 24 08 57 48 83 EC 20 8B FA"
overwrite = 13
asm = """
    .intel_syntax noprefix
    ; Your x86-64 instructions go here.
    mov eax, ${opacity:f32bits}
"""
```

The loader assembles `asm` using GNU `as`, allocates a remote executable
trampoline, appends an absolute jump back to the first instruction after the
overwritten region, and writes an absolute detour. `overwrite` must be at least
12 bytes and must end on an instruction boundary. The patch author is
responsible for preserving registers, flags, stack state, and ABI requirements.

#### Fill bytes

```toml
[[operations]]
id = "clear-padding"
target = "my-method"
kind = "fill"
offset = 0x200
length = 8
byte = 0x90
```

## Safety and compatibility

- Linux x86_64 only in this version.
- Requires Python 3.11+, GNU binutils (`as`, `objcopy`), `sudo`, and permission to
  ptrace the osu! process.
- The patch worker stops all target threads, verifies signatures, uses a
  temporary W^X permission change for writes, verifies patched bytes, restores
  page permissions, then resumes the process.
- Patches are applied once per JIT target in a process. Restart osu! to restore
  original code. The running process is the only thing modified.
- `.patch` files can contain native assembly. Only load patch files you trust.
- If a patch fails signature or expected-value validation, the worker aborts
  that target rather than guessing at new offsets.

## Extending the loader

The format is intentionally split into metadata, parameters, target discovery,
and operations. Additional backends (CLR profiler callbacks, module signatures,
IL-level rewriting, event-triggered reapplication) can be added without changing
existing patch files. The current backend is `perf-map`/post-JIT only.
