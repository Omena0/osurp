#!/usr/bin/env python3
"""Privileged worker entry point for runtime_patcher."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from runtime_patcher.engine import fail, helper_main
from runtime_patcher.watcher import run_watchers


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--_debug-watch":
        try:
            if len(sys.argv) != 7:
                fail("invalid internal debug-watch arguments")
            run_watchers(
                int(sys.argv[2]), int(sys.argv[3]), sys.argv[4],
                Path(sys.argv[5]), Path(sys.argv[6]),
            )
        except Exception as exc:
            try:
                error_path = Path(sys.argv[6]) if len(sys.argv) > 6 else Path(__file__).with_name("runtime-patcher-debug.jsonl")
                with error_path.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps({
                        "timestamp_ns": time.time_ns(),
                        "access": "watcher_error",
                        "error": str(exc),
                    }, separators=(",", ":")) + "\n")
            except OSError:
                pass
            print(f"[debug watcher error] {exc}", file=sys.stderr)
            return 1
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "--_worker":
        try:
            return helper_main(json.loads(sys.argv[2]))
        except Exception as exc:
            print(f"[worker error] {exc}", file=sys.stderr)
            return 1
    print("worker.py is an internal entry point", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
