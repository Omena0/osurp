# Architecture

OSURP is a CoreCLR JIT patch engine with a small bootstrap layer. Patch-specific information remains in TOML patch files; the engine and startup hook do not know about the target application's classes or features.

## Launch environment

When launching a target, OSURP adds CoreCLR perf-map output, deterministic JIT settings, the native profiler, the managed startup hook, a per-launch session identifier, and a path to a generated pre-JIT plan.

The session identifier lets OSURP find the correct CoreCLR process and perf map without matching executable names, AppImage mount paths, or application-specific command lines.

## Native profiler bootstrap

Some published CoreCLR runtimes disable the startup-hook provider. OSURP's native profiler uses the CoreCLR profiling API to locate and validate the metadata signature of System.StartupHookProvider.get_IsSupported() in System.Private.CoreLib.dll. Before that getter is JIT-compiled, it replaces its IL body with a tiny method that returns true.

The profiler also records the name, version, and MVID of each loaded assembly, and applies [IL patches](patch-format.md#il-targets) from a plan generated from the patch files. It does this when a module finishes loading, before any of its methods can be compiled. Results are reported in /tmp/osurp-profiler-PID.il.

The startup-hook switch is CoreCLR bootstrap code, not target-application patch logic. It does not modify the runtime assembly or runtime configuration on disk.

## Patch-declared pre-JIT plan

The patch loader collects every target's prejit entries and writes a temporary JSON plan. The generic managed startup hook reads that plan, resolves each assembly/type/method through reflection, and calls RuntimeHelpers.PrepareMethod.

The hook contains no application-specific type names. It waits until the assemblies named by the plan have loaded, writes a per-process readiness marker, and holds a startup gate while OSURP installs the requested patches. The gate has a timeout and fails open so an application is not held indefinitely.

## JIT method discovery

CoreCLR writes perf-map entries containing native method addresses, sizes, and runtime method names. OSURP reads newly appended lines of maps belonging to its launch session and matches each patch target against its declared selector.

Target selection defaults to unique: ambiguity is an error. A patch can explicitly request the first or last candidate when method-map ordering is meaningful.

A target can declare dependencies on other target IDs in the same patch. A discovery-only target can supply a method address for other operations without being patched itself.

## Process memory backend

The privileged worker attaches to every thread in the target process and stops them before reading or writing target memory. It performs remote mmap and mprotect calls by single-stepping a syscall instruction in the target's vDSO, while saving and restoring that thread's execution context around the temporary syscall.

That register snapshot is strictly for the temporary remote syscall. Generated detours do not push/pop or save every register. Detour instructions are authored to avoid unnecessary clobbers, and the jump stubs themselves are register-neutral.

## Trampolines and W^X

Absolute detours use a RIP-relative indirect jump that does not consume a general-purpose register. Relative detours use a five-byte near jump to a nearby relay page. The allocator searches free address-space gaps within signed 32-bit reach and reserves the selected mapping with MAP_FIXED_NOREPLACE.

Trampoline pages are writable while being populated, then changed to read/execute. Target code pages are changed to writable and non-executable while patch writes are applied, then restored to their original permissions. Unpublished trampolines are released on failure; potentially live trampolines are retained if rollback cannot be proven complete.

## Patch record

The worker stores each applied target in /run/osurp/PID-STARTTIME.json: original bytes, patched bytes, and trampoline addresses. Updates and reverts start from this record and stop if the code was changed by anything else.

Replaced trampolines are unmapped once no thread is executing or returning into them, based on all program counters and a conservative stack scan. Those still in use are retried during the next transaction. Records of processes that have exited are deleted.

## Scope

The current backend is Linux x86-64 and CoreCLR perf-map based. It does not provide ARM64, Windows, Mono, native-symbol discovery, relocation of control-flow instructions, or a general-purpose disassembler/assembler framework. Detour authors must know the target method's machine code and implement the required replacement behavior in the assembly block.
