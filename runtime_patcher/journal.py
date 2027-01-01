"""Per-process record of applied patches, used to update and revert them.

The privileged worker is the only writer. Entries are bound to the PID and its
kernel start time, so a reused PID can never pick up another process's record.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

STATE_DIR = Path("/run/osurp")
JOURNAL_FORMAT = 1


@dataclass(frozen=True)
class AppliedWrite:
    address: int
    original: bytes
    patched: bytes
    label: str


@dataclass
class AppliedTarget:
    address: int
    size: int
    fingerprint: str
    writes: list[AppliedWrite]
    trampolines: list[tuple[int, int]]


@dataclass
class Journal:
    pid: int
    start_time: int
    targets: dict[str, AppliedTarget] = field(default_factory=dict)
    # Unreachable trampolines which a thread was still using when last checked.
    retired: list[tuple[int, int]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "format": JOURNAL_FORMAT, "pid": self.pid, "start_time": self.start_time,
            "retired": self.retired,
            "targets": {
                key: {
                    "address": target.address, "size": target.size,
                    "fingerprint": target.fingerprint, "trampolines": target.trampolines,
                    "writes": [
                        {"address": write.address, "original": write.original.hex(),
                         "patched": write.patched.hex(), "label": write.label}
                        for write in target.writes
                    ],
                }
                for key, target in self.targets.items()
            },
        }


def journal_path(pid: int, start_time: int) -> Path:
    return STATE_DIR / f"{pid}-{start_time}.json"


def load_journal(pid: int, start_time: int) -> Journal:
    path = journal_path(pid, start_time)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return Journal(pid, start_time)
    if data.get("format") != JOURNAL_FORMAT:
        raise RuntimeError(f"{path} was written by an incompatible version; restart the target process")
    return Journal(
        pid, start_time,
        {
            key: AppliedTarget(
                item["address"], item["size"], item["fingerprint"],
                [
                    AppliedWrite(
                        write["address"], bytes.fromhex(write["original"]),
                        bytes.fromhex(write["patched"]), write["label"],
                    )
                    for write in item["writes"]
                ],
                [(address, size) for address, size in item["trampolines"]],
            )
            for key, item in data["targets"].items()
        },
        [(address, size) for address, size in data["retired"]],
    )


def save_journal(journal: Journal) -> None:
    """Replace the record atomically; remove it when nothing is left to track."""
    path = journal_path(journal.pid, journal.start_time)
    if not journal.targets and not journal.retired:
        path.unlink(missing_ok=True)
        return
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(journal.to_json(), separators=(",", ":")), encoding="utf-8")
    temporary.replace(path)


@contextlib.contextmanager
def journal_lock() -> Iterator[None]:
    """Serialize workers, and drop records of processes that no longer exist."""
    STATE_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    if STATE_DIR.is_symlink() or STATE_DIR.stat().st_uid != os.geteuid():
        raise PermissionError(f"{STATE_DIR} is not owned by the patch worker")
    with (STATE_DIR / "lock").open("w") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        for path in STATE_DIR.glob("*-*.json"):
            if not Path(f"/proc/{path.stem.split('-', 1)[0]}").exists():
                path.unlink(missing_ok=True)
        yield
