"""Generic process-attaching CLI for runtime_patcher."""
from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence

from .engine import *  # noqa: F403
from .tools import (
    PatchSession, _snapshot, add_tool_arguments, check_tool_arguments, has_process_tool, run_live,
    run_process_tool,
)


def _positive_pid(value: str) -> int:
    try:
        pid = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("PID must be a positive integer") from exc
    if pid <= 0:
        raise argparse.ArgumentTypeError("PID must be a positive integer")
    return pid


def _parse_overrides(values: list[str]) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for item in values:
        if "=" not in item:
            fail(f"invalid --set {item!r}; expected PATCH.PARAM=VALUE")
        name, value = item.split("=", 1)
        if not name or not value:
            fail(f"invalid --set {item!r}; expected PATCH.PARAM=VALUE")
        overrides[name] = value
    return overrides


def main(argv: Sequence[str] | None = None) -> int:
    """Attach to one process and apply the explicitly supplied patch inputs."""
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64") or WORD_SIZE != 8:
        fail("runtime patching currently supports Linux x86_64 only")

    parser = argparse.ArgumentParser(
        prog="runtime-patcher",
        description="Apply runtime patches to an existing process.",
        epilog="Example: runtime-patcher 1234 ./fix.patch ./patch-collection/",
    )
    parser.add_argument("--version", action="version", version=f"runtime-patcher {VERSION}")
    parser.add_argument("pid", type=_positive_pid, help="PID of the process to patch")
    parser.add_argument("patches", nargs="*", type=Path, metavar="PATCH_PATH",
                        help=".patch file or directory (directories are searched recursively)")
    parser.add_argument("--set", action="append", default=[], metavar="PATCH.PARAM=VALUE",
                        help="override a patch parameter")
    parser.add_argument("--validate", action="store_true", help="validate supplied patches without attaching")
    parser.add_argument("--watch-patches", action="store_true",
                        help="watch modified memory ranges and log reads/writes to runtime-patcher-debug.jsonl")
    parser.add_argument("--timeout", type=int, default=WAIT_TIMEOUT,
                        help=f"seconds to wait for JIT targets (default: {WAIT_TIMEOUT})")
    parser.add_argument("--poll-interval", type=float, default=POLL_INTERVAL,
                        help=f"target discovery interval in seconds (default: {POLL_INTERVAL})")
    add_tool_arguments(parser)
    args = parser.parse_args(argv)
    check_tool_arguments(parser, args)
    if not args.patches and not has_process_tool(args):
        parser.error("the following arguments are required: PATCH_PATH")

    if args.timeout <= 0 or not math.isfinite(args.poll_interval) or args.poll_interval <= 0:
        fail("timeout and poll interval must be finite and positive")
    def patch_files() -> list[Path]:
        return [
            path for source in args.patches
            for path in (source.rglob("*.patch") if source.is_dir() else [source])
        ]

    initial_files = _snapshot(patch_files())
    try:
        patches = load_patches(args.patches, _parse_overrides(args.set))
    except (OSError, ValueError) as exc:
        fail(str(exc))
    if not patches and not has_process_tool(args):
        fail("no enabled .patch files were found in the supplied paths")
    all_targets: list[tuple[LoadedPatch, dict[str, Any]]] = [
        (patch, target) for patch in patches for target in patch.document["targets"]
    ]
    if args.validate:
        print(f"Validated {len(patches)} patch file(s), {len(all_targets)} target(s).")
        return 0

    pid = args.pid
    try:
        started_time = process_start_time(pid)
    except (OSError, ValueError, RuntimeError) as exc:
        fail(f"cannot inspect target PID {pid}: {exc}")
    if has_process_tool(args):
        return run_process_tool(args, pid, patches)
    session_id = read_process_environment(pid).get("OSURP_SESSION_ID", "")
    perf_map = Path(f"/tmp/perf-{pid}.map")
    if not perf_map.is_file():
        fail(f"{perf_map} is missing; the target must expose a CoreCLR perf map (DOTNET_PerfMapEnabled=3)")
    print(f"[attach] PID {pid}; perf map {perf_map}")

    monitor_enabled = not args.dry_run and (args.watch_patches or any(
        operation.get("kind") == "watch"
        for patch in patches for operation in patch.document["operations"]
    ))
    if os.geteuid() != 0:
        authenticate_sudo()
    debug_manifest: Path | None = None
    if monitor_enabled:
        descriptor, name = tempfile.mkstemp(prefix="runtime-patcher-watch-", suffix=".jsonl", dir="/tmp")
        os.close(descriptor)
        debug_manifest = Path(name)

    session = PatchSession(
        patches, session_id, process_id=pid, debug_manifest=debug_manifest,
        watch_patches=args.watch_patches, dry_run=args.dry_run,
    )
    deadline = time.monotonic() + args.timeout
    last_notice = 0.0

    print(f"[patches] {len(patches)} file(s), {len(all_targets)} target(s)")
    while session.pending and time.monotonic() < deadline:
        try:
            if process_start_time(pid) != started_time:
                raise ProcessLookupError(f"target PID {pid} exited or was reused")
            session.poll([pid])
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[error] {exc}", file=sys.stderr)
            session.failed = True
            break
        now = time.monotonic()
        if session.pending and now - last_notice >= 10:
            print("[watch] Waiting for: " + ", ".join("/".join(key) for key in session.pending))
            last_notice = now
        if session.pending and args.live:
            # Live mode keeps looking for methods that are compiled later.
            break
        if session.pending:
            time.sleep(args.poll_interval)

    if session.pending and not args.live:
        print("[timeout] JIT targets not discovered:", file=sys.stderr)
        for key in session.pending:
            print(f"  {'/'.join(key)}", file=sys.stderr)
        session.failed = True

    if monitor_enabled and debug_manifest is not None:
        records = [json.loads(line) for line in debug_manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        if records:
            output = Path.cwd() / "runtime-patcher-debug.jsonl"
            if args.watch_patches:
                output.write_text("", encoding="utf-8")
            else:
                output.touch(exist_ok=True)
            pid_manifest = debug_manifest.with_name(debug_manifest.stem + f"-{pid}.jsonl")
            pid_records = [record for record in records if record.get("pid") == pid]
            pid_manifest.write_text("".join(json.dumps(record, separators=(",", ":")) + "\n" for record in pid_records), encoding="utf-8")
            watcher_log = output.with_name("runtime-patcher-debug-watcher.log")
            command = ([] if os.geteuid() == 0 else ["sudo", "-n"]) + [
                sys.executable, str(Path(__file__).resolve().parent / "worker.py"), "--_debug-watch",
                str(pid), str(started_time), session_id, str(pid_manifest), str(output),
            ]
            try:
                with watcher_log.open("a", encoding="utf-8") as stream:
                    watcher = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream)
            except OSError as exc:
                print(f"[watch] could not start watcher: {exc}", file=sys.stderr)
                session.failed = True
            else:
                print(f"[watch] monitor PID {watcher.pid}; log: {output}; diagnostics: {watcher_log}")
        else:
            print("[debug] no memory ranges were modified or explicitly watched")
        debug_manifest.unlink(missing_ok=True)

    if session.done:
        print(f"[done] Completed {len(session.done)} target(s).")
    if args.live:
        return run_live(
            session, pid, started_time,
            lambda: load_patches(args.patches, _parse_overrides(args.set)), patch_files, initial_files,
        )
    return 1 if session.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
