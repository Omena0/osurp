"""Low-overhead Linux hardware write-watchpoint backend for OSURP.

Uses perf_event_open hardware breakpoints rather than ptrace single-stepping.
Events are per-thread, and newly-created threads are discovered while monitoring.
"""

from __future__ import annotations

import ctypes
import errno
import json
import mmap
import os
import select
import struct
import time
from pathlib import Path
from typing import Any

PERF_TYPE_BREAKPOINT = 5
HW_BREAKPOINT_W = 2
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
SAMPLE_TYPE = (
    PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME
    | PERF_SAMPLE_ADDR | PERF_SAMPLE_ID | PERF_SAMPLE_CPU
)
PERF_ATTR_SIZE = 128
PERF_EVENT_OPEN_SYSCALL = 298  # Linux x86-64
META_DATA_HEAD = 1024
META_DATA_TAIL = 1032
META_DATA_OFFSET = 1040
META_DATA_SIZE = 1048
EVENT_FIELDS = {
    "timestamp_ns", "perf_time_ns", "pid", "tid", "ip", "address",
    "watch_address", "watch_size", "value_hex", "access", "watch_id",
}


class PerfEventAttr(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("config", ctypes.c_uint64),
        ("sample_period", ctypes.c_uint64),
        ("sample_type", ctypes.c_uint64),
        ("read_format", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
        ("wakeup_events", ctypes.c_uint32),
        ("bp_type", ctypes.c_uint32),
        ("config1", ctypes.c_uint64),
        ("config2", ctypes.c_uint64),
        ("branch_sample_type", ctypes.c_uint64),
        ("sample_regs_user", ctypes.c_uint64),
        ("sample_stack_user", ctypes.c_uint32),
        ("clockid", ctypes.c_int32),
        ("sample_regs_intr", ctypes.c_uint64),
        ("aux_watermark", ctypes.c_uint32),
        ("sample_max_stack", ctypes.c_uint16),
        ("reserved2", ctypes.c_uint16),
        ("aux_sample_size", ctypes.c_uint32),
        ("reserved3", ctypes.c_uint32),
        ("sig_data", ctypes.c_uint64),
    ]


def plan_chunks(address: int, length: int) -> list[tuple[int, int]]:
    """Cover a byte range with aligned x86 hardware breakpoint lengths."""
    if type(address) is not int or address < 0:
        raise ValueError("watch address must be a non-negative integer")
    if type(length) is not int or length < 1:
        raise ValueError("watch length must be a positive integer")
    chunks: list[tuple[int, int]] = []
    cursor = address
    remaining = length
    while remaining:
        size = next(
            candidate for candidate in (8, 4, 2, 1)
            if candidate <= remaining and cursor % candidate == 0
        )
        chunks.append((cursor, size))
        cursor += size
        remaining -= size
        if len(chunks) > 4:
            raise ValueError(
                f"watch range 0x{address:x}+0x{length:x} needs more than four "
                "hardware breakpoint slots per thread"
            )
    return chunks


def _process_start_time(pid: int) -> int:
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    closing = stat.rfind(")")
    fields = stat[closing + 2:].split()
    return int(fields[19])


def _process_session(pid: int) -> str:
    raw = Path(f"/proc/{pid}/environ").read_bytes()
    for item in raw.split(bytes([0])):
        if item.startswith(b"OSURP_SESSION_ID="):
            return item.partition(b"=")[2].decode(errors="replace")
    return ""


def _list_tids(pid: int) -> set[int]:
    try:
        return {
            int(entry.name)
            for entry in Path(f"/proc/{pid}/task").iterdir()
            if entry.name.isdigit()
        }
    except OSError:
        return set()


def _open_event(tid: int, address: int, length: int) -> int:
    attr = PerfEventAttr()
    attr.type = PERF_TYPE_BREAKPOINT
    attr.size = ctypes.sizeof(PerfEventAttr)
    attr.sample_period = 1
    attr.sample_type = SAMPLE_TYPE
    attr.flags = (1 << 0) | (1 << 5) | (1 << 6)  # disabled, exclude kernel, exclude hypervisor
    attr.wakeup_events = 1
    attr.bp_type = HW_BREAKPOINT_W
    attr.config1 = address
    attr.config2 = length
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    fd = int(libc.syscall(
        PERF_EVENT_OPEN_SYSCALL, ctypes.byref(attr), tid, -1, -1, 0
    ))
    if fd < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), f"perf_event_open(TID={tid}, address=0x{address:x}, length={length})")
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        ring = mmap.mmap(
            fd, page_size * 9, flags=mmap.MAP_SHARED,
            prot=mmap.PROT_READ | mmap.PROT_WRITE,
        )
        import fcntl
        fcntl.ioctl(fd, PERF_EVENT_IOC_RESET, 0)
        fcntl.ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)
        # Keep the mmap alive with the descriptor in the caller.
        _RINGS[fd] = ring
        return fd
    except Exception:
        os.close(fd)
        raise


_RINGS: dict[int, mmap.mmap] = {}


def _ring_copy(ring: mmap.mmap, data_offset: int, data_size: int, position: int, size: int) -> bytes:
    start = position % data_size
    first = min(size, data_size - start)
    return ring[data_offset + start:data_offset + start + first] + (
        ring[data_offset:data_offset + size - first] if first < size else b""
    )


def _drain_ring(fd: int) -> list[dict[str, int]]:
    ring = _RINGS[fd]
    head = struct.unpack_from("<Q", ring, META_DATA_HEAD)[0]
    tail = struct.unpack_from("<Q", ring, META_DATA_TAIL)[0]
    data_offset = struct.unpack_from("<Q", ring, META_DATA_OFFSET)[0]
    data_size = struct.unpack_from("<Q", ring, META_DATA_SIZE)[0]
    if not data_offset:
        data_offset = os.sysconf("SC_PAGE_SIZE")
    if not data_size:
        data_size = len(ring) - data_offset
    records: list[dict[str, int]] = []
    while tail < head:
        header = _ring_copy(ring, data_offset, data_size, tail, 8)
        record_type, _misc, record_size = struct.unpack("<IHH", header)
        if record_size < 8 or record_size > data_size:
            raise RuntimeError(f"invalid perf ring record size {record_size}")
        record = _ring_copy(ring, data_offset, data_size, tail, record_size)
        if record_type == PERF_RECORD_SAMPLE:
            # SAMPLE fields are emitted in sample_type bit order.
            ip, sample_pid, tid, perf_time, address, _event_id, _cpu, _reserved = struct.unpack_from(
                "<QIIQQQII", record, 8
            )
            records.append({
                "ip": ip, "pid": sample_pid, "tid": tid,
                "perf_time_ns": perf_time, "address": address,
            })
        elif record_type == PERF_RECORD_LOST and record_size >= 24:
            _event_id, lost = struct.unpack_from("<QQ", record, 8)
            records.append({"lost": lost})
        tail += record_size
    struct.pack_into("<Q", ring, META_DATA_TAIL, tail)
    return records


def _close_event(fd: int) -> None:
    ring = _RINGS.pop(fd, None)
    if ring is not None:
        ring.close()
    try:
        os.close(fd)
    except OSError:
        pass


def _read_value(pid: int, address: int, length: int) -> str:
    try:
        fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY | os.O_CLOEXEC)
        try:
            return os.pread(fd, length, address).hex()
        finally:
            os.close(fd)
    except OSError:
        return ""


def run_watchers(
    pid: int,
    target_address: int,
    target_size: int,
    operations: list[dict[str, Any]],
    expected_start_time: int,
    expected_session: str,
) -> None:
    """Monitor configured write ranges until the target process exits."""
    if ctypes.sizeof(PerfEventAttr) != PERF_ATTR_SIZE:
        raise RuntimeError(
            f"unexpected perf_event_attr size {ctypes.sizeof(PerfEventAttr)}"
        )
    if _process_start_time(pid) != expected_start_time or _process_session(pid) != expected_session:
        raise PermissionError("target process identity changed before watchpoint setup")

    watch_specs: list[dict[str, Any]] = []
    total_slots = 0
    for operation in operations:
        if operation["offset"] + operation["length"] > target_size:
            raise ValueError(
                f"watch operation {operation['id']!r} exceeds its target method"
            )
        if "ip_offset" in operation and operation["ip_offset"] + operation["ip_length"] > target_size:
            raise ValueError(
                f"watch operation {operation['id']!r} instruction filter exceeds its target method"
            )
        absolute = target_address + operation["offset"]
        chunks = plan_chunks(absolute, operation["length"])
        total_slots += len(chunks)
        watch_specs.append({**operation, "chunks": chunks})
    if total_slots > 4:
        raise ValueError(
            f"this target needs {total_slots} hardware watchpoint slots per thread; x86-64 provides four"
        )

    poller = select.poll()
    events: dict[int, tuple[int, dict[str, Any], int, int]] = {}
    outputs: dict[str, Any] = {}
    counts = {op["id"]: 0 for op in watch_specs}
    active_tids: set[int] = set()
    page_size = os.sysconf("SC_PAGE_SIZE")

    try:
        for operation in watch_specs:
            path = Path(operation["output"]).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            outputs[operation["id"]] = path.open("a", encoding="utf-8", buffering=1)

        def add_thread(tid: int) -> None:
            if tid in active_tids:
                return
            opened: list[int] = []
            try:
                for operation in watch_specs:
                    for address, length in operation["chunks"]:
                        fd = _open_event(tid, address, length)
                        opened.append(fd)
                        events[fd] = (tid, operation, address, length)
                        poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
                active_tids.add(tid)
            except Exception:
                for fd in opened:
                    events.pop(fd, None)
                    try:
                        poller.unregister(fd)
                    except Exception:
                        pass
                    _close_event(fd)
                raise

        print(
            f"[watch] PID {pid}: {total_slots} write watchpoint slot(s), "
            f"{len(watch_specs)} range(s)"
        )
        next_scan = 0.0
        while True:
            if _process_start_time(pid) != expected_start_time:
                break
            now = time.monotonic()
            if now >= next_scan:
                tids = _list_tids(pid)
                for tid in sorted(tids - active_tids):
                    add_thread(tid)
                active_tids.intersection_update(tids)
                next_scan = now + 0.1
            if not active_tids:
                break

            for fd, flags in poller.poll(100):
                metadata = events.get(fd)
                if metadata is None:
                    continue
                tid, operation, watch_address, watch_size = metadata
                if flags & (select.POLLHUP | select.POLLERR):
                    try:
                        poller.unregister(fd)
                    except Exception:
                        pass
                    events.pop(fd, None)
                    _close_event(fd)
                    continue
                for sample in _drain_ring(fd):
                    if "lost" in sample:
                        event = {
                            "timestamp_ns": time.time_ns(),
                            "pid": pid,
                            "tid": tid,
                            "access": "lost",
                            "lost": sample["lost"],
                            "watch_id": operation["id"],
                        }
                        outputs[operation["id"]].write(json.dumps(event, separators=(",", ":")) + "\n")
                        continue
                    ip = sample["ip"]
                    if "ip_offset" in operation:
                        low = target_address + operation["ip_offset"]
                        high = low + operation["ip_length"]
                        if not low <= ip < high:
                            continue
                    address = sample["address"] or watch_address
                    fields = {
                        "timestamp_ns": time.time_ns(),
                        "perf_time_ns": sample["perf_time_ns"],
                        "pid": sample["pid"],
                        "tid": sample["tid"],
                        "ip": f"0x{ip:x}",
                        "address": f"0x{address:x}",
                        "watch_address": f"0x{watch_address:x}",
                        "watch_size": watch_size,
                        "value_hex": _read_value(pid, watch_address, watch_size),
                        "access": "write",
                        "watch_id": operation["id"],
                    }
                    selected = {name: fields[name] for name in operation["fields"]}
                    outputs[operation["id"]].write(
                        json.dumps(selected, separators=(",", ":")) + "\n"
                    )
                    counts[operation["id"]] += 1
                    limit = operation["max_events"]
                    if limit and counts[operation["id"]] >= limit:
                        # Disable this operation's descriptors; other watches continue.
                        for event_fd, (_event_tid, event_op, _addr, _length) in list(events.items()):
                            if event_op["id"] == operation["id"]:
                                try:
                                    import fcntl
                                    fcntl.ioctl(event_fd, PERF_EVENT_IOC_DISABLE, 0)
                                except OSError:
                                    pass
            if all(op["max_events"] and counts[op["id"]] >= op["max_events"] for op in watch_specs):
                break
    finally:
        for fd in list(events):
            _close_event(fd)
        for stream in outputs.values():
            stream.close()
