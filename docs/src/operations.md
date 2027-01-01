# Operations

An operation is a table in [[operations]]. Each operation belongs to one target and is validated against that target's native method body.

| Kind | Required fields | Effect |
|---|---|---|
| replace | pattern, bytes | Replace each matched signature with same-length bytes. |
| nop | pattern | Replace complete instruction spans with NOPs. Optional length changes the covered size. |
| write | offset, bytes | Write bytes at a method-relative offset. |
| float | offset, value | Write a little-endian float32 at a method-relative offset. |
| fill | offset, length | Fill a method-relative range with one byte. Optional byte defaults to 0x90. |
| rip-float | pattern, value | Follow a RIP-relative displacement and write a float32 at its destination. |
| rip-int | pattern, value | Follow a RIP-relative displacement and write an integer at its destination. |
| detour | pattern, overwrite, asm | Install a 14-byte register-neutral absolute indirect jump to an assembled trampoline. |
| relative-detour | pattern, overwrite, asm | Install a 5-byte near jump to a trampoline allocated within rel32 reach. |
| dump | — | Write a snapshot of a method's native code to a temporary file. |
| il-return | — | Replace an IL method with one that returns value, or nothing for void methods. |
| il-constant | type, expect, value | Change a constant loaded by an IL method. |
| il-replace | pattern, bytes | Replace complete IL instructions with the same number of bytes. |

## Matching

Signature-based operations accept:

- matches: exact number of matches required (default 1).
- pattern: exact bytes and nibble wildcards.
- already_pattern: alternative signature used by detours to detect an already-installed patch.
- already_pattern_offset: optional method-relative offset for the already-installed check.

All matched offsets are processed. A mismatch between expected and actual match counts aborts the target patch.

## RIP-relative data

For rip-float and rip-int, the destination is:

    instruction_address + instruction_size + sign_extended_disp32

Fields:

- displacement_offset: byte offset of the signed 32-bit displacement inside the signature (default 4).
- instruction_size: full instruction length (default 8).
- width: rip-int width in bytes (1, 2, 4, or 8; default 4).
- signed: signed integer encoding for rip-int.
- expect: optional list of permitted existing values. A mismatch aborts unless the data already equals the requested value.
- select: set to "expect" to ignore signature matches whose data is not in expect. matches then counts the remaining ones.

Displacements change whenever the method does, so write them as wildcards and use select to tell matches apart.

Example:

    [[operations]]
    id = "change-constant"
    target = "target-method"
    kind = "rip-float"
    pattern = "C5 FA 10 05 ?? ?? ?? ??"
    displacement_offset = 4
    instruction_size = 8
    value = "scale"
    expect = [1.0]
    select = "expect"

## Raw writes and replacements

write, float, and fill use method-relative offsets and are range-checked against the discovered method size. Optional expect_bytes checks the bytes already present.

replace requires the replacement byte string to have exactly the same length as the pattern.

nop and detours require both ends of the overwritten span to be valid x86-64 instruction boundaries. write and replace are byte-oriented; the author is responsible for preserving instruction validity.

## Detours

The overwrite field is the number of bytes replaced in the target method. It must cover complete instructions, be at least 14 bytes for detour or 5 bytes for relative-detour, be fully covered by the signature, and fit within the method.

The trampoline executes the supplied asm and then branches to the first byte after the overwritten span. The replay field controls what happens to the overwritten instructions:

| replay | Trampoline contents |
|---|---|
| "none" (default) | Only asm. It must reproduce the effects of the overwritten instructions or deliberately replace them. |
| "before" | The overwritten instructions, then asm. |
| "after" | asm, then the overwritten instructions. |

Replay adjusts RIP-relative operands for the new address. Jumps, calls, and returns are refused; handle those in asm. RIP-relative data must be within 2 GB of the trampoline, which relative-detour normally guarantees and detour does not.

    [[operations]]
    id = "scale-alpha"
    target = "target-method"
    kind = "relative-detour"
    pattern = "C5 FA 10 5D 2C"
    overwrite = 5
    replay = "before"
    asm = """
    vmulss xmm3, xmm3, DWORD PTR [rip + .Lscale]
    jmp .Ldone
    .align 4
    .Lscale:
    .long ${scale:f32bits}
    .Ldone:
    """

The detour entry sequences do not clobber general-purpose registers:

- detour uses jmp qword ptr [rip+0] followed by an inline 64-bit address.
- relative-detour uses jmp rel32 to a nearby relay page.

The injected assembly is responsible for register, flag, stack, and ABI correctness. Avoid broad register-save/restore sequences; preserve only the specific state that the patch needs to preserve.

## IL operations

il-return supports void, bool, char, integer, and floating-point methods. Omit value for void methods.

il-constant finds the instruction a compiler emits for expect and loads value instead. type is f32, f64, or i32. Small integers have short encodings: the new instruction may be shorter than the original but not longer, so 1000 can become 5 but 5 cannot become 1000.

il-replace matches whole instructions in the method's IL. Branch targets and exception handlers stay valid because the size never changes.

    [[operations]]
    id = "double-speed"
    target = "feature-switch"
    kind = "il-constant"
    type = "f32"
    expect = 1.5
    value = "speed"

value is a literal or a parameter name. All operations of an IL target are applied together or not at all.

## Transaction model

Before committing a target's writes, OSURP stops all target threads, checks signatures and expected data, builds operation writes and trampoline pages, and rejects overlapping writes. It single-steps threads out of the code being replaced, and if one would still return into the middle of it, resumes the process and tries again later. It then makes affected pages writable and non-executable, applies and verifies writes, restores original page protections, and resumes the process.

OSURP records the original bytes, so a later run can update or revert the target. Signatures are always matched against the original code.

If an operation fails before code is published, OSURP rolls back written bytes and releases unused trampoline pages. If rollback cannot be completed, it retains potentially referenced trampolines rather than freeing memory that live code might still jump into.


## Read/write/execute watchpoints

A `watch` operation monitors reads, writes, and selected instruction-execution addresses in a method-relative memory range without modifying it:

```toml
[[operations]]
id = "watch-state"
target = "target-method"
kind = "watch"
offset = 0x120
length = 4
value_type = "u32"
value_min = 10
value_max = 100
output = "state-writes.jsonl"
fields = ["timestamp_ns", "tid", "ip", "address", "value", "value_after", "value_type", "access", "watch_id"]
max_events = 1000

# Optional: only log accesses performed by instructions inside this method range.
ip_offset = 0x80
ip_length = 0x40
```

Fields:

| Field | Description |
|---|---|
| offset, length | Method-relative byte range to watch. |
| value_type | Snapshot decoding: bytes, u8/u16/u32/u64, i8/i16/i32/i64, f32, or f64. |
| value_equals | Optional exact decoded-value filter. For bytes, supply a hex prefix (1–8 bytes). |
| value_min, value_max | Optional inclusive numeric filters; only valid for numeric value types. |
| output | JSON Lines output path; relative paths resolve from the patch file. Use an absolute or patch-relative path (no `~` expansion). Defaults to `osurp-debug.jsonl` beside `osurp.py`. |
| fields | Event fields to include: timestamp_ns, perf_time_ns, pid, tid, ip, address, watch_address, watch_size, value_hex, value, value_after_hex, value_after, value_snapshot_hex, value_snapshot, value_type, access, watch_id. |
| max_events | Per-operation event limit; 0 means unlimited. |
| ip_offset, ip_length | Optional method-relative instruction-pointer filter; specify both. |

The watcher installs separate hardware events for `read`, `write`, and `execute`; it never labels a combined read/write event as one or the other. Data read/write events watch aligned 8-byte windows. Execute breakpoints are one byte because x86 hardware execute breakpoints cannot cover a multi-byte range. The event's `access` field identifies the trigger type.

For `write`, `value_after` and `value_after_hex` are snapshots read after the hardware trap, so they show the post-instruction memory contents when the read succeeds. They are not a guaranteed copy of the exact operand if another thread races with the logger. For `read`, `value` and `value_hex` are memory snapshots taken by the logger, not necessarily the exact value consumed by the instruction. Execute events have no data value; their address is the sampled instruction pointer. Numeric/value predicates apply to read and write events only. `ip` is the sampled RIP and may point just after a data-accessing instruction; `watch_size` is the configured hardware breakpoint size, not the actual access width. `perf_time_ns` is the kernel event timestamp; `timestamp_ns` is when OSURP formats the log record.

The four x86-64 debug-register slots are **per target thread**. Additional watcher processes do not create more slots. OSURP reserves three slots at the aligned 8-byte window that covers the most requested bytes (one each for read and write across the window, plus execute at the first requested byte intersecting that window). It uses the fourth slot for the largest additional coverage it can fit: another aligned data window when that adds more bytes, otherwise another execute byte. Startup records include the exact plan and per-access coverage. This is necessarily partial coverage for larger ranges: one execute slot watches one instruction address, while one read/write slot can watch up to eight aligned bytes. The watcher does not claim to monitor bytes or access types that did not fit. Adjacent/overlapping ranges are coalesced, and hardware windows may include neighboring bytes, but emitted events are filtered against the exact requested ranges.

Events include user- and kernel-mode accesses made in the watched thread's execution context, but cannot observe another process accessing the target's memory because that access runs in the other process's context. The kernel's perf subsystem must permit hardware breakpoint events.

`--watch-patches` enables automatic watchpoints for modified data ranges and data literals referenced by generated detours, writing JSONL events to the fixed `osurp-debug.jsonl` file beside `osurp.py`. Detour entry bytes are executable instructions, so they are not watched as data; for relative RIP-addressed literals inside the trampoline, OSURP disassembles the assembled trampoline and watches the referenced memory width. This is necessary because executing a detour does not constitute a data read of its jump bytes. The log starts with a flushed `watcher_starting` record, followed by `watcher_started` once perf events are installed. Missing threads, per-thread setup failures, lost/failed perf descriptors, and watcher exceptions are reported as `watcher_no_threads`, `watcher_thread_error`, `watcher_event_error`, `watcher_no_active_events`, or `watcher_error` records respectively. It can be combined with explicit `watch` operations.
