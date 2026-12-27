"""Linux x86-64 read/write-watchpoint monitor used by OSURP.

The kernel implements these as per-thread hardware debug-register breakpoints.
A process can use at most four simultaneously; ranges are coalesced before
allocating slots so adjacent patched bytes do not waste watchpoints.
"""

from __future__ import annotations

import ctypes
import fcntl
import json
import math
import mmap
import os
import select
import struct
import time
from pathlib import Path
from typing import Any, Literal, TextIO

PERF_TYPE_BREAKPOINT = 5
HW_BREAKPOINT_R = 1
HW_BREAKPOINT_W = 2
HW_BREAKPOINT_X = 4
ACCESS_TYPES = (("read", HW_BREAKPOINT_R), ("write", HW_BREAKPOINT_W), ("execute", HW_BREAKPOINT_X))
PERF_EVENT_IOC_ENABLE = 0x2400
PERF_EVENT_IOC_DISABLE = 0x2401
PERF_EVENT_IOC_RESET = 0x2403
PERF_RECORD_LOST = 2
PERF_RECORD_SAMPLE = 9
PERF_SAMPLE_IP = 1 << 0
PERF_SAMPLE_TID = 1 << 1
PERF_SAMPLE_TIME = 1 << 2
PERF_SAMPLE_ADDR = 1 << 3
PERF_SAMPLE_ID = 1 << 6
PERF_SAMPLE_CPU = 1 << 7
SAMPLE_TYPE = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_ADDR | PERF_SAMPLE_ID | PERF_SAMPLE_CPU
PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
META_DATA_HEAD = 1024
META_DATA_TAIL = 1032
META_DATA_OFFSET = 1040
META_DATA_SIZE = 1048
EVENT_FIELDS = {
    "timestamp_ns", "perf_time_ns", "pid", "tid", "ip", "address",
    "watch_address", "watch_size", "value_hex", "value", "value_after_hex", "value_after", "value_snapshot_hex", "value_snapshot", "value_type", "access", "watch_id",
}


class PerfEventAttr(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32), ("size", ctypes.c_uint32),
        ("config", ctypes.c_uint64), ("sample_period", ctypes.c_uint64),
        ("sample_type", ctypes.c_uint64), ("read_format", ctypes.c_uint64),
        ("flags", ctypes.c_uint64), ("wakeup_events", ctypes.c_uint32),
        ("bp_type", ctypes.c_uint32), ("config1", ctypes.c_uint64),
        ("config2", ctypes.c_uint64), ("branch_sample_type", ctypes.c_uint64),
        ("sample_regs_user", ctypes.c_uint64), ("sample_stack_user", ctypes.c_uint32),
        ("clockid", ctypes.c_int32), ("sample_regs_intr", ctypes.c_uint64),
        ("aux_watermark", ctypes.c_uint32), ("sample_max_stack", ctypes.c_uint16),
        ("reserved2", ctypes.c_uint16), ("aux_sample_size", ctypes.c_uint32),
        ("reserved3", ctypes.c_uint32), ("sig_data", ctypes.c_uint64),
    ]


def _start_time(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except OSError:
        return None
    return int(raw[raw.rfind(")") + 2:].split()[19])


def _session(pid: int) -> str:
    raw = Path(f"/proc/{pid}/environ").read_bytes()
    prefix = b"OSURP_SESSION_ID="
    for item in raw.split(bytes([0])):
        if item.startswith(prefix):
            return item[len(prefix):].decode(errors="replace")
    return ""


def _tids(pid: int) -> set[int]:
    try:
        return {int(p.name) for p in Path(f"/proc/{pid}/task").iterdir() if p.name.isdigit()}
    except OSError:
        return set()


def _chunks(start: int, length: int) -> list[tuple[int, int]]:
    """Split a range into the fewest naturally aligned x86 data-breakpoint chunks."""
    chunks: list[tuple[int, int]] = []
    cursor, remaining = start, length
    while remaining:
        size = next(n for n in (8, 4, 2, 1) if n <= remaining and cursor % n == 0)
        chunks.append((cursor, size))
        cursor += size
        remaining -= size
    return chunks


def _open_event(tid: int, address: int, length: int, access: Literal["read", "write", "execute"]) -> tuple[int, mmap.mmap]:
    attr = PerfEventAttr()
    attr.type = PERF_TYPE_BREAKPOINT
    attr.size = ctypes.sizeof(PerfEventAttr)
    attr.sample_period = 1
    attr.sample_type = SAMPLE_TYPE
    attr.flags = (1 << 0) | (1 << 6)  # disabled, exclude hypervisor; include user- and kernel-mode accesses
    attr.wakeup_events = 1
    attr.bp_type = dict(ACCESS_TYPES)[access]
    attr.config1 = address
    attr.config2 = 1 if access == "execute" else length
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    fd = int(libc.syscall(298, ctypes.byref(attr), tid, -1, -1, 0))
    if fd < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), f"perf_event_open(TID={tid}, address=0x{address:x}, length={length})")
    try:
        ring = mmap.mmap(fd, PAGE_SIZE * 9, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        fcntl.ioctl(fd, PERF_EVENT_IOC_RESET, 0)
        fcntl.ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)
        return fd, ring
    except Exception:
        os.close(fd)
        raise


def _copy_ring(ring: mmap.mmap, offset: int, size: int, position: int, count: int) -> bytes:
    start = position % size
    first = min(count, size - start)
    return ring[offset + start:offset + start + first] + (ring[offset:offset + count - first] if first < count else b"")


def _drain(fd: int, ring: mmap.mmap) -> list[dict[str, int]]:
    head = struct.unpack_from("<Q", ring, META_DATA_HEAD)[0]
    tail = struct.unpack_from("<Q", ring, META_DATA_TAIL)[0]
    offset = struct.unpack_from("<Q", ring, META_DATA_OFFSET)[0] or PAGE_SIZE
    size = struct.unpack_from("<Q", ring, META_DATA_SIZE)[0] or len(ring) - offset
    result: list[dict[str, int]] = []
    while tail < head:
        header = _copy_ring(ring, offset, size, tail, 8)
        record_type, _misc, record_size = struct.unpack("<IHH", header)
        if record_size < 8 or record_size > size:
            raise RuntimeError(f"invalid perf ring record size {record_size}")
        record = _copy_ring(ring, offset, size, tail, record_size)
        if record_type == PERF_RECORD_SAMPLE:
            ip, pid, tid, perf_time, address, _event_id, _cpu, _reserved = struct.unpack_from("<QIIQQQII", record, 8)
            result.append({"ip": ip, "pid": pid, "tid": tid, "perf_time_ns": perf_time, "address": address})
        elif record_type == PERF_RECORD_LOST and record_size >= 24:
            _event_id, lost = struct.unpack_from("<QQ", record, 8)
            result.append({"lost": lost})
        tail += record_size
    struct.pack_into("<Q", ring, META_DATA_TAIL, tail)
    return result


def _decode(raw: bytes, kind: str) -> Any:
    if kind == "bytes":
        return raw.hex()
    formats = {
        "u8": ("<B", 1), "u16": ("<H", 2), "u32": ("<I", 4), "u64": ("<Q", 8),
        "i8": ("<b", 1), "i16": ("<h", 2), "i32": ("<i", 4), "i64": ("<q", 8),
        "f32": ("<f", 4), "f64": ("<d", 8),
    }
    fmt, size = formats[kind]
    if len(raw) < size:
        return None
    return struct.unpack(fmt, raw[:size])[0]


def run_watchers(
    pid: int,
    expected_start: int,
    expected_session: str,
    manifest: Path,
    default_output: Path,
) -> None:
    if ctypes.sizeof(PerfEventAttr) != 128:
        raise RuntimeError(f"unexpected perf_event_attr size: {ctypes.sizeof(PerfEventAttr)}")
    if _start_time(pid) != expected_start or (expected_session and _session(pid) != expected_session):
        raise PermissionError("target process identity changed before watchpoint setup")

    entries: list[dict[str, Any]] = [
        json.loads(line)
        for line in manifest.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    manifest.unlink(missing_ok=True)
    entries = [entry for entry in entries if entry["pid"] == pid]
    if not entries:
        return

    # Merge overlapping/adjacent ranges. Hardware debug-register slots are
    # per target thread (four total), not per watcher process.
    spans = sorted((entry["address"], entry["address"] + entry["length"]) for entry in entries)
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])

    def overlap_bytes(address: int, length: int) -> int:
        return sum(max(0, min(end, address + length) - max(start, address)) for start, end in merged)

    def covered_bytes(access: str) -> int:
        intervals: list[tuple[int, int]] = []
        for selected_access, address, length in plan:
            if selected_access != access:
                continue
            intervals.extend(
                (max(start, address), min(end, address + length))
                for start, end in merged
                if max(start, address) < min(end, address + length)
            )
        intervals.sort()
        total = 0
        left = right = None
        for start, end in intervals:
            if left is None:
                left, right = start, end
            elif start <= right:
                right = max(right, end)
            else:
                total += right - left
                left, right = start, end
        return total + (right - left if left is not None else 0)

    # Data breakpoints can cover aligned 8-byte windows. Execute breakpoints
    # are necessarily one byte, so they cannot cover an entire code range.
    data_windows = sorted({
        (cursor, 8)
        for start, end in merged
        for cursor in range(start & ~7, end, 8)
    })
    if not data_windows:
        raise RuntimeError("no valid memory ranges were supplied to the watcher")

    anchor = max(data_windows, key=lambda item: (overlap_bytes(*item), -item[0]))
    anchor_start = min(start for start, end in merged if start < anchor[0] + anchor[1] and end > anchor[0])
    plan: list[tuple[str, int, int]] = [
        ("read", anchor[0], anchor[1]),
        ("write", anchor[0], anchor[1]),
        ("execute", anchor_start, 1),
    ]

    # Spend the fourth slot on the largest additional coverage. Never combine
    # read and write: Linux cannot distinguish which side triggered an R/W bp.
    candidates: list[tuple[int, str, int, int]] = []
    for access in ("read", "write"):
        for address, length in data_windows:
            if any(a == access and x == address for a, x, _n in plan):
                continue
            gain = overlap_bytes(address, length)
            if gain:
                candidates.append((gain, access, address, length))
    for start, end in merged:
        address = start if start != anchor_start else (start + 1 if start + 1 < end else None)
        if address is not None:
            candidates.append((1, "execute", address, 1))
            break
    if candidates:
        _gain, access, address, length = max(
            candidates, key=lambda item: (item[0], item[1] != "execute", -item[2])
        )
        plan.append((access, address, length))

    total_bytes = sum(end - start for start, end in merged)
    coverage_summary = {
        access: (
            {"watched_addresses": covered_bytes(access), "total_addresses": total_bytes}
            if access == "execute"
            else {"covered_bytes": covered_bytes(access), "total_bytes": total_bytes}
        )
        for access in ("read", "write", "execute")
    }

    outputs: dict[str, TextIO] = {}
    counts = {entry["id"]: 0 for entry in entries}
    for entry in entries:
        output = Path(entry.get("output") or default_output).expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.touch(exist_ok=True)
        key = str(output.resolve())
        if key not in outputs:
            outputs[key] = output.open("a", encoding="utf-8", buffering=1)

    events: dict[int, tuple[int, int, int, str, mmap.mmap]] = {}
    poller = select.poll()
    active_tids: set[int] = set()
    startup_logged = False

    def status(access: str, **details: Any) -> None:
        payload = {"timestamp_ns": time.time_ns(), "access": access, "pid": pid, **details}
        line = json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n"
        for stream in outputs.values():
            stream.write(line)
            stream.flush()

    def emit(entry: dict[str, Any], payload: dict[str, Any]) -> None:
        selected = {field: payload[field] for field in entry["fields"] if field in payload}
        output = Path(entry.get("output") or default_output).expanduser()
        outputs[str(output.resolve())].write(json.dumps(selected, separators=(",", ":"), allow_nan=False) + "\n")

    try:
        status(
            "watcher_starting", watch_ranges=len(entries), hardware_slots=len(plan),
            watch_plan=[{"access": a, "address": f"0x{x:x}", "size": n} for a, x, n in plan],
            coverage=coverage_summary,
        )
        print(
            f"[debug-watch] PID {pid}: {len(entries)} range(s), {len(plan)}/4 slots; coverage " +
            ", ".join(
                f"{a}={v['watched_addresses']}/{v['total_addresses']} addresses"
                if a == "execute" else f"{a}={v['covered_bytes']}/{v['total_bytes']} bytes"
                for a, v in coverage_summary.items()
            )
        )
        next_scan = 0.0
        while True:
            if _start_time(pid) != expected_start:
                break
            now = time.monotonic()
            if now >= next_scan:
                current = _tids(pid)
                for tid in sorted(current - active_tids):
                    opened = []
                    try:
                        for access, address, length in plan:
                            fd, ring = _open_event(tid, address, length, access)
                            opened.append((fd, ring))
                            events[fd] = (tid, address, length, access, ring)
                            poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
                        active_tids.add(tid)
                    except Exception as exc:
                        status(
                            "watcher_thread_error",
                            tid=tid,
                            installed_events=len(opened),
                            error=f"{type(exc).__name__}: {exc}",
                        )
                        for fd, ring in opened:
                            try:
                                poller.unregister(fd)
                            except Exception:
                                pass
                            events.pop(fd, None)
                            ring.close()
                            os.close(fd)
                        raise
                for tid in active_tids - current:
                    for fd, (event_tid, _address, _length, _access, ring) in list(events.items()):
                        if event_tid == tid:
                            try:
                                poller.unregister(fd)
                            except Exception:
                                pass
                            events.pop(fd, None)
                            ring.close()
                            os.close(fd)
                    active_tids.discard(tid)
                next_scan = now + 0.01
            if not active_tids:
                status("watcher_no_threads", watch_ranges=len(entries))
                break
            if not startup_logged:
                status(
                    "watcher_started",
                    threads=len(active_tids),
                    watch_ranges=len(entries),
                    hardware_slots_per_thread=len(plan),
                    perf_events=len(events),
                    watch_plan=[{"access": a, "address": f"0x{x:x}", "size": n} for a, x, n in plan],
                    coverage=coverage_summary,
                )
                startup_logged = True
            for fd, flags in poller.poll(10):
                metadata = events.get(fd)
                if metadata is None:
                    continue
                tid, watch_address, watch_size, access, ring = metadata
                if flags & select.POLLHUP:
                    # A per-thread perf event commonly hangs up when its TID
                    # exits. The periodic TID scan will remove it from
                    # active_tids; this is expected, not a watcher failure.
                    try:
                        poller.unregister(fd)
                    except Exception:
                        pass
                    events.pop(fd, None)
                    ring.close()
                    os.close(fd)
                    continue
                if flags & select.POLLERR:
                    status(
                        "watcher_event_error",
                        tid=tid,
                        watch_address=f"0x{watch_address:x}",
                        watch_size=watch_size,
                        poll_flags=flags,
                        error="perf event descriptor reported POLLERR",
                    )
                    try:
                        poller.unregister(fd)
                    except Exception:
                        pass
                    events.pop(fd, None)
                    ring.close()
                    os.close(fd)
                    continue
                for sample in _drain(fd, ring):
                    if "lost" in sample:
                        for entry in entries:
                            emit(entry, {
                                "timestamp_ns": time.time_ns(), "pid": pid, "tid": tid,
                                "ip": "0x0", "address": "0x0", "watch_address": f"0x{watch_address:x}",
                                "watch_size": watch_size, "value_hex": "", "value": None,
                                "value_type": entry["value_type"],
                                "access": "lost", "watch_id": entry["id"],
                                "perf_time_ns": 0,
                            })
                        continue
                    address = sample["ip"] if access == "execute" else (sample["address"] or watch_address)
                    for entry in entries:
                        start = entry["address"]
                        end = start + entry["length"]
                        if not start <= address < end or counts[entry["id"]] >= entry["max_events"] > 0:
                            continue
                        if "ip_offset" in entry:
                            low = entry["target_address"] + entry["ip_offset"]
                            if not low <= sample["ip"] < low + entry["ip_length"]:
                                continue
                        value_sizes = {
                            "u8": 1, "i8": 1, "u16": 2, "i16": 2,
                            "u32": 4, "i32": 4, "f32": 4,
                            "u64": 8, "i64": 8, "f64": 8,
                        }
                        read_size = min(8, end - address) if entry["value_type"] == "bytes" else value_sizes[entry["value_type"]]
                        if address + read_size > end and access != "execute":
                            continue
                        if access == "execute":
                            raw = b""
                            value = None
                        else:
                            try:
                                memfd = os.open(f"/proc/{pid}/mem", os.O_RDONLY | os.O_CLOEXEC)
                                try:
                                    raw = os.pread(memfd, read_size, address)
                                finally:
                                    os.close(memfd)
                            except OSError:
                                raw = b""
                            value = _decode(raw, entry["value_type"])
                        if isinstance(value, float) and not math.isfinite(value):
                            value = str(value)
                        # Value predicates apply to data reads/writes, not instruction fetches.
                        if access != "execute":
                            expected = entry.get("value_equals")
                            if expected is not None:
                                if entry["value_type"] == "bytes":
                                    expected = bytes.fromhex(expected).hex()
                                if entry["value_type"] == "bytes":
                                    if not value.startswith(expected):
                                        continue
                                elif value != expected:
                                    continue
                            if entry.get("value_min") is not None and (
                                not isinstance(value, (int, float)) or value < entry["value_min"]
                            ):
                                continue
                            if entry.get("value_max") is not None and (
                                not isinstance(value, (int, float)) or value > entry["value_max"]
                            ):
                                continue
                        payload = {
                            "timestamp_ns": time.time_ns(),
                            "perf_time_ns": sample["perf_time_ns"],
                            "pid": sample["pid"],
                            "tid": sample["tid"],
                            "ip": f"0x{sample['ip']:x}",
                            "address": f"0x{address:x}",
                            "watch_address": f"0x{watch_address:x}",
                            "watch_size": watch_size,
                            "value_hex": raw.hex(),
                            "value": value,
                            "value_type": entry["value_type"],
                            "access": access,
                            "watch_id": entry["id"],
                        }
                        if access == "write":
                            payload["value_after_hex"] = raw.hex()
                            payload["value_after"] = value
                        elif access == "read":
                            payload["value_snapshot_hex"] = raw.hex()
                            payload["value_snapshot"] = value
                        emit(entry, payload)
                        counts[entry["id"]] += 1
            if not events:
                status("watcher_no_active_events", threads=len(active_tids))
                break
            if all(entry["max_events"] > 0 and counts[entry["id"]] >= entry["max_events"] for entry in entries):
                status("watcher_event_limit_reached", counts=counts)
                break
    finally:
        for fd, (_tid, _address, _length, _access, ring) in list(events.items()):
            ring.close()
            os.close(fd)
        for stream in outputs.values():
            stream.close()
