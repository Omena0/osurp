"""Incremental CoreCLR perf-map reader."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

PerfEntry = tuple[int, int, str]


def parse_perf_lines(text: str) -> list[PerfEntry]:
    result: list[PerfEntry] = []
    for line in text.splitlines():
        fields = line.split(maxsplit=2)
        if len(fields) != 3:
            continue
        try:
            result.append((int(fields[0], 16), int(fields[1], 16), fields[2]))
        except ValueError:
            continue
    return result


class PerfMapCache:
    """Match each perf-map line against each target once, however often it is polled."""

    def __init__(self) -> None:
        self._files: dict[Path, tuple[tuple[int, int, frozenset[str]], int, bytes]] = {}
        self._matches: dict[tuple[Path, str], list[PerfEntry]] = {}

    def update(
        self, path: Path, process_identity: int,
        matchers: dict[str, Callable[[str], bool]],
    ) -> dict[str, list[PerfEntry]]:
        """Read appended lines and return all matches so far for every matcher key."""
        with path.open("rb") as stream:
            stat = path.stat()
            identity = (stat.st_ino, process_identity, frozenset(matchers))
            previous, offset, tail = self._files.get(path, (None, 0, b""))
            if previous != identity or stat.st_size < offset:
                # New process, truncated file, or a different set of targets.
                offset, tail = 0, b""
                for key in matchers:
                    self._matches[path, key] = []
            stream.seek(offset)
            chunk = stream.read()
        complete, newline, rest = (tail + chunk).rpartition(b"\n")
        self._files[path] = (identity, offset + len(chunk), rest)
        if newline:
            for entry in parse_perf_lines(complete.decode(errors="replace")):
                for key, matches in matchers.items():
                    if matches(entry[2]):
                        self._matches[path, key].append(entry)
        return {key: self._matches[path, key] for key in matchers}
