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
    parser.add_argument("patches", nargs="+", type=Path, metavar="PATCH_PATH",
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
    args = parser.parse_args(argv)

    if args.timeout <= 0 or not math.isfinite(args.poll_interval) or args.poll_interval <= 0:
        fail("timeout and poll interval must be finite and positive")
    try:
        patches = load_patches(args.patches, _parse_overrides(args.set))
    except (OSError, ValueError) as exc:
        fail(str(exc))
    if not patches:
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
    session_id = read_process_environment(pid).get("OSURP_SESSION_ID", "")
    perf_map = Path(f"/tmp/perf-{pid}.map")
    if not perf_map.is_file():
        fail(f"{perf_map} is missing; the target must expose a CoreCLR perf map (DOTNET_PerfMapEnabled=3)")
    print(f"[attach] PID {pid}; perf map {perf_map}")

    monitor_enabled = args.watch_patches or any(
        operation.get("kind") == "watch"
        for patch in patches for operation in patch.document["operations"]
    )
    if os.geteuid() != 0:
        authenticate_sudo()
    debug_manifest: Path | None = None
    if monitor_enabled:
        descriptor, name = tempfile.mkstemp(prefix="runtime-patcher-watch-", suffix=".jsonl", dir="/tmp")
        os.close(descriptor)
        debug_manifest = Path(name)

    pending: dict[tuple[str, str], tuple[LoadedPatch, dict[str, Any]]] = {
        (patch.patch_id, target["id"]): (patch, target)
        for patch, target in all_targets
    }
    targets_for_lookup = [(patch.patch_id, target) for patch, target in all_targets]
    resolved_entries: dict[str, tuple[int, int, int, int, Path, str]] = {}
    done: set[tuple[str, str]] = set()
    failed = False
    deadline = time.monotonic() + args.timeout
    last_notice = 0.0
    last_sudo_refresh = time.monotonic()

    print(f"[patches] {len(patches)} file(s), {len(all_targets)} target(s)")
    while pending and time.monotonic() < deadline:
        try:
            if process_start_time(pid) != started_time:
                raise ProcessLookupError(f"target PID {pid} exited or was reused")
            entries = find_target_entries(session_id, 0, targets_for_lookup, process_id=pid)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[error] {exc}", file=sys.stderr)
            failed = True
            break
        resolved_entries.update(entries)
        now = time.monotonic()
        for key, (patch, target) in list(pending.items()):
            target_key = f"{patch.patch_id}/{target['id']}"
            entry = resolved_entries.get(target_key)
            if entry is None:
                continue
            target_pid, discovered_start, address, size, _map_path, method_name = entry
            if target_pid != pid:
                continue
            dependencies = target.get("requires", [])
            if any(f"{patch.patch_id}/{dependency}" not in resolved_entries for dependency in dependencies):
                continue
            if target.get("discovery_only"):
                print(f"[dependency] {target_key}: {method_name} at 0x{address:x}")
                done.add(key)
                del pending[key]
                continue
            extra_parameters: dict[str, Any] = {}
            for dependency in dependencies:
                extra_parameters["_target_" + dependency.replace("-", "_")] = resolved_entries[
                    f"{patch.patch_id}/{dependency}"
                ][2]
            print(f"[target] {target_key}: PID {pid}, 0x{address:x}+0x{size:x}")
            print(f"         {method_name}")
            result = run_privileged_patch(
                pid, address, size, patch, target["id"], session_id,
                discovered_start, extra_parameters, debug_manifest, args.watch_patches,
            )
            if result == 0:
                done.add(key)
                del pending[key]
            else:
                print(f"[failed] {target_key} (worker exit {result}); not retrying", file=sys.stderr)
                failed = True
                del pending[key]

        if os.geteuid() != 0 and time.monotonic() - last_sudo_refresh >= 25:
            refresh_sudo_ticket()
            last_sudo_refresh = time.monotonic()
        if pending and now - last_notice >= 10:
            print("[watch] Waiting for: " + ", ".join(f"{a}/{b}" for a, b in pending))
            last_notice = now
        if pending:
            time.sleep(args.poll_interval)

    if pending:
        print("[timeout] JIT targets not discovered:", file=sys.stderr)
        for patch_id, target_id in pending:
            print(f"  {patch_id}/{target_id}", file=sys.stderr)
        failed = True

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
                failed = True
            else:
                print(f"[watch] monitor PID {watcher.pid}; log: {output}; diagnostics: {watcher_log}")
            pid_manifest.unlink(missing_ok=True)
        else:
            print("[debug] no memory ranges were modified or explicitly watched")
        debug_manifest.unlink(missing_ok=True)

    if done:
        print(f"[done] Completed {len(done)} target(s).")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
