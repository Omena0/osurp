# Patch format

Each file in patches/ with the .patch extension is a TOML document containing patch metadata, optional parameters, target methods, pre-JIT declarations, and operations. Invalid enabled patches fail validation; they are not silently skipped.

## Metadata and parameters

    [patch]
    id = "example"
    name = "Example runtime patch"
    version = "1.0.0"
    format = 1
    enabled = true
    author = "Author"
    description = "What the patch changes."

    [parameters.scale]
    type = "float"
    default = 0.75
    min = 0.0
    max = 2.0

    [parameters.counter]
    type = "int"
    default = 4
    min = 0
    max = 16

    [parameters.enabled]
    type = "bool"
    default = true

    [parameters.signature]
    type = "string"
    default = "90 90 90"

The patch ID is unique and is used in configuration and CLI overrides. Format version 1 is currently supported. Parameter types are float, int, bool, and string. Numeric bounds are optional; floating-point parameters must be finite.

## Targets

Targets identify methods in CoreCLR perf maps. Every target must define exactly one selector:

    [[targets]]
    id = "target-method"
    source = "perf-map"
    method = "Namespace.Type::Method"

    [[targets]]
    id = "target-fragment"
    method_contains = ["Namespace.Type", "GeneratedMethod"]

    [[targets]]
    id = "target-regex"
    method_regex = "Namespace\\.Type::Method.*"

Fields:

| Field | Description |
|---|---|
| id | Unique target ID within the patch. |
| source | perf-map (default), or il for [IL patches](#il-targets). |
| method | Substring matched against a perf-map method name. |
| method_contains | Every listed fragment must occur in the name. |
| method_regex | Regular expression matched against the complete method-name string. |
| min_size | Minimum native method size in bytes. |
| selection | unique (default), first, or last candidate when multiple matches exist. |
| requires | Target IDs in the same patch that must be discovered first. |
| discovery_only | Discover the method but do not apply operations. |
| variant | Variant ID, or array of IDs, for which the target is used. See [Variants](#variants). |
| prejit | Reflection targets the startup hook must prepare before releasing startup. |

The default selection is unique and fails on ambiguity rather than silently patching an arbitrary overload. first and last should only be used when the perf-map ordering is intentional.

## Variants

Variants state which versions of an assembly a patch supports:

    [[variants]]
    id = "december"
    assembly = "Example.Assembly"
    versions = ["2026.12*"]

    [[variants]]
    id = "november"
    assembly = "Example.Assembly"
    versions = ["2026.11*"]
    mvids = ["1477d200-1095-4067-80d4-6b919d0ee22a"]

versions matches the four-part assembly version, with * as a wildcard. mvids matches the module version ID, which identifies one exact build. If both are present, both must match.

If a patch declares variants and the running assembly matches none of them, the whole patch is refused. Targets and operations with `variant = "december"` are used only for that variant; those without it are used for every supported version. OSURP writes the versions and MVIDs of all loaded assemblies to /tmp/osurp-profiler-PID.assemblies.

Variants need the OSURP profiler, so `runtime-patcher` refuses such patches for processes that were not launched by OSURP.

## IL targets

An IL target changes a method's intermediate language before it is compiled. Prefer this when possible: it does not depend on registers, instruction encodings, or inlining.

    [[targets]]
    id = "feature-switch"
    source = "il"
    assembly = "Example.Assembly"
    type = "Namespace.Outer+Nested"
    method = "IsEnabled"
    parameter_count = 0

assembly, type, and method are required and exact. parameter_count selects an overload. IL targets accept only the il-* operations described in [Operations](operations.md), and apply only to processes launched by OSURP with the patch enabled.

## Pre-JIT declarations

A target can declare methods that must be JIT-compiled before normal initialization:

    [[targets]]
    id = "example-callback"
    method_contains = ["Namespace.Type", "Callback"]

    prejit = [
      {
        assembly = "Example.Assembly",
        type = "Namespace.Type",
        method = "Callback",
        kind = "method"
      }
    ]

Each prejit entry has an assembly simple name, fully qualified type name, exact method name, and optional kind and parameter_types. Constructors use method = ".ctor" and kind = "constructor". Supply parameter_types when overloads exist.

The startup hook reads a JSON plan generated from all enabled patches. It contains no application-specific type or method names. Each declared assembly is prepared as it loads, and the startup gate is released after all planned assemblies have been handled.

## Operations

Operations are attached to a target by ID:

    [[operations]]
    id = "change-byte"
    target = "target-method"
    kind = "replace"
    pattern = "48 89 ?? 24"
    bytes = "90 90 90 90"

See [Operations](operations.md) for all operation kinds and fields.

## Signature patterns

Patterns are space-separated bytes. Nibble wildcards are supported: ?? matches any byte, A? fixes the high nibble, and ?F fixes the low nibble.

Signature-based operations default to exactly one match. Set matches = N to require and process exactly N matches. The patch worker re-checks signatures in the live target method before writing.

## Assembly templates

Detour assembly uses GNU assembler Intel syntax. Typed placeholders are substituted from patch parameters:

| Placeholder | Meaning |
|---|---|
| ${NAME:f32bits} | IEEE-754 float32 bit pattern. |
| ${NAME:f32} | Float literal. |
| ${NAME:u32} | Unsigned 32-bit integer literal. |
| ${NAME:i32} | Signed 32-bit integer. |
| ${NAME:u64} | Unsigned 64-bit integer literal. |
| ${NAME:hex} | Raw textual substitution. |

OSURP assembles the supplied code into a trampoline and appends the branch back to the original method. Set replay = "before" or "after" to have the overwritten instructions copied into the trampoline; otherwise the assembly must provide their behavior.

Do not save every register as a generic precaution. Determine register and flag liveness at the patch site and preserve only state that the injected sequence actually changes.
