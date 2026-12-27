"""Generic command-line interface for runtime_patcher."""
from __future__ import annotations

import argparse
import math
import os
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from .engine import *  # noqa: F403

def print_patch_help() -> None:
    print("""Runtime patcher .patch format (TOML)

Each .patch file contains [patch] metadata, optional [parameters.*], [[targets]],
and [[operations]]. Targets select JIT methods from perf-map symbols. A target
may declare a prejit array to have the managed startup hook compile a method
before normal initialization. Operations describe memory writes, signature
replacements, RIP-relative data updates, dumps, or assembled detours.
See the documentation and patches/ for complete examples.
""")


def main(
    *,
    app_name: str = "runtime-patcher",
    default_config: Path | None = None,
    debug_output_name: str = "runtime-patcher-debug.jsonl",
    debug_output_path: Path | None = None,
) -> int:
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64") or WORD_SIZE != 8:
        fail("runtime patching currently supports Linux x86_64 only")

    parser = argparse.ArgumentParser(prog=app_name, description="Discover JIT methods and apply declarative runtime patches")
    parser.add_argument("--version", action="version", version=f"{app_name} {VERSION}")
    parser.add_argument("--config", type=Path, default=default_config or (Path.cwd() / "runtime-patcher.toml"), help=f"{app_name} TOML config file")
    parser.add_argument("--launch", metavar="COMMAND", help="shell-quoted command line to launch instead of general.command")
    parser.add_argument("--cwd", type=Path, help="working directory for the launched command")
    parser.add_argument("--patch-dir", type=Path, help="directory containing *.patch files")
    parser.add_argument("--set", action="append", default=[], metavar="PATCH.PARAM=VALUE", help="override a patch parameter")
    parser.add_argument("--validate", action="store_true", help="validate patch files without launching or attaching")
    parser.add_argument("--watch-patches", action="store_true", help=f"watch every memory range modified by patches and log reads/writes to {debug_output_name}")
    parser.add_argument("--timeout", type=int, help="seconds to wait for JIT targets")
    parser.add_argument("--poll-interval", type=float, help="target discovery interval in seconds")
    parser.add_argument(
        "--startup-gate-timeout", type=int,
        help="seconds to hold target initialization for startup patches (default: 15)",
    )
    args = parser.parse_args()

    config_path = args.config.expanduser().resolve()
    config = load_config(config_path)
    general = config.get("general", {})
    try:
        reject_unknown_fields(config, {"general", "patches"}, "config")
    except ValueError as exc:
        fail(str(exc))
    if not isinstance(general, dict):
        fail("[general] in the config file must be a table")
    try:
        reject_unknown_fields(general, {"command", "working_directory", "patch_dir", "timeout", "poll_interval", "startup_gate_timeout"}, "[general]")
        for field in ("timeout", "startup_gate_timeout"):
            if field in general:
                require_int(general[field], f"[general].{field}", minimum=1)
        if "poll_interval" in general and (
            type(general["poll_interval"]) not in (int, float)
            or not math.isfinite(general["poll_interval"])
            or general["poll_interval"] <= 0
        ):
            raise ValueError("[general].poll_interval must be finite and positive")
    except ValueError as exc:
        fail(str(exc))

    overrides: dict[str, str] = {}
    for item in args.set:
        if "=" not in item:
            fail(f"invalid --set {item!r}; expected PATCH.PARAM=VALUE")
        name, value = item.split("=", 1)
        if not name or not value:
            fail(f"invalid --set {item!r}; expected PATCH.PARAM=VALUE")
        overrides[name] = value

    patch_dir = args.patch_dir.expanduser() if args.patch_dir else Path(general.get("patch_dir", "patches")).expanduser()
    if not patch_dir.is_absolute():
        patch_dir = (config_path.parent / patch_dir).resolve()
    patches = load_patches(patch_dir, overrides, config)
    if not patches:
        fail(f"no valid enabled .patch files found in {patch_dir}")
    if args.validate:
        print(f"Validated {len(patches)} patch file(s). No process launched or attached.")
        return 0

    monitor_enabled = args.watch_patches or any(
        operation.get("kind") == "watch"
        for patch in patches for operation in patch.document["operations"]
    )
    if monitor_enabled and os.geteuid() != 0:
        # Workers and the detached watcher both use sudo -n. Authenticate once
        # while stdin is still interactive so neither can fail after patching.
        try:
            auth = subprocess.run(["sudo", "-v"], check=False)
        except OSError as exc:
            fail(f"could not authenticate sudo for memory monitoring: {exc}")
        if auth.returncode != 0:
            fail("sudo authentication failed; memory monitoring requires elevated privileges")
    debug_manifest = None
    if monitor_enabled:
        manifest_fd, manifest_name = tempfile.mkstemp(prefix="osurp-watch-", suffix=".jsonl", dir="/tmp")
        os.close(manifest_fd)
        debug_manifest = Path(manifest_name)

    all_targets: list[tuple[LoadedPatch, dict[str, Any]]] = [
        (patch, target)
        for patch in patches
        for target in patch.document["targets"]
    ]
    pending: dict[tuple[str, str], tuple[LoadedPatch, dict[str, Any]]] = {
        (patch.patch_id, target["id"]): (patch, target)
        for patch, target in all_targets
    }

    timeout = args.timeout if args.timeout is not None else int(general.get("timeout", WAIT_TIMEOUT))
    poll_interval = args.poll_interval if args.poll_interval is not None else float(general.get("poll_interval", POLL_INTERVAL))
    startup_gate_timeout = (
        args.startup_gate_timeout
        if args.startup_gate_timeout is not None
        else int(general.get("startup_gate_timeout", STARTUP_GATE_TIMEOUT))
    )
    if timeout <= 0 or not math.isfinite(poll_interval) or poll_interval <= 0:
        fail("timeout and poll interval must be finite and positive")
    if not 1 <= startup_gate_timeout <= 585:
        fail("startup_gate_timeout must be between 1 and 585 seconds")

    startup_hook = ensure_startup_hook()
    native_profiler = ensure_native_profiler()
    running = find_instrumented_runtime_processes(startup_hook, native_profiler)
    if len(running) > 1:
        fail("multiple OSURP-instrumented CoreCLR processes are running; close extras or use a separate checkout")

    app: subprocess.Popen | None = None
    plan_file: Path | None = None
    if running:
        session_pid = running[0]
        instrumented, reason = process_has_osurp_environment(session_pid, startup_hook, native_profiler)
        if not instrumented:
            fail(f"existing CoreCLR process (PID {session_pid}) is not ready for OSURP: {reason}")
        session_id = read_process_environment(session_pid)["OSURP_SESSION_ID"]
        started_ns = 0
        print(f"[attach] Found OSURP-instrumented CoreCLR process: PID {session_pid}")
    else:
        command = args.launch if args.launch is not None else general.get("command")
        if command is None:
            fail("no launch command configured; set [general].command or pass --launch")
        configured_cwd = args.cwd or (
            Path(general["working_directory"]).expanduser()
            if general.get("working_directory") is not None else None
        )
        try:
            argv, working_directory = resolve_launch_command(command, configured_cwd)
            plan_file = create_prejit_plan_file(patches)
        except (OSError, ValueError, TypeError) as exc:
            fail(str(exc))

        session_id = uuid.uuid4().hex
        authenticate_sudo()
        env = os.environ.copy()
        env.update({
            "DOTNET_PerfMapEnabled": "3",
            "DOTNET_TieredCompilation": "0",
            "DOTNET_ReadyToRun": "0",
            "OSURP_STARTUP_GATE": "1",
            "OSURP_STARTUP_GATE_TIMEOUT_SECONDS": str(startup_gate_timeout + 15),
            "OSURP_PREJIT_PLAN": str(plan_file),
            "OSURP_SESSION_ID": session_id,
            "CORECLR_ENABLE_PROFILING": "1",
            "CORECLR_PROFILER": PROFILER_CLSID,
            "CORECLR_PROFILER_PATH": str(native_profiler),
            "CORECLR_PROFILER_PATH_64": str(native_profiler),
        })
        hook_paths = [path for path in env.get("DOTNET_STARTUP_HOOKS", "").split(os.pathsep) if path]
        if str(startup_hook) not in hook_paths:
            hook_paths.append(str(startup_hook))
        env["DOTNET_STARTUP_HOOKS"] = os.pathsep.join(hook_paths)

        started_ns = time.time_ns()
        print(f"[launch] {' '.join(shlex.quote(part) for part in argv)}")
        print(f"[working directory] {working_directory}")
        print(f"[pre-jit] {startup_hook}")
        print(f"[profiler] {native_profiler} ({PROFILER_CLSID})")
        print(f"[patches] {len(patches)} patch file(s), {len(all_targets)} targets")
        try:
            app = subprocess.Popen(argv, cwd=str(working_directory), env=env)
        except OSError as exc:
            if plan_file is not None:
                plan_file.unlink(missing_ok=True)
            fail(f"could not launch target command: {exc}")
        print(f"[process] launcher PID {app.pid}")

    print("[watch] Each JIT target is discovered and patched independently.")
    print("[watch] CoreCLR profiling enables perf maps; patch-declared pre-JIT targets are prepared before initialization.\n")

    failed = False
    done: set[tuple[str, str]] = set()
    resolved_entries: dict[str, tuple[int, int, int, int, Path, str]] = {}
    targets_for_lookup = [(patch.patch_id, target) for patch, target in all_targets]
    deadline = time.monotonic() + timeout
    last_notice = 0.0
    last_sudo_refresh = time.monotonic()
    launcher_exit_reported = False
    bootstrap_started = time.monotonic()
    profiler_ready_pids: set[int] = set()
    gate_wait_started: dict[int, float] = {}
    startup_gate_ready_pids: set[int] = set()
    startup_gate_ready_at: dict[int, float] = {}
    startup_gate_released: set[int] = set()
    gate_diagnostics_printed = False

    while pending and time.monotonic() < deadline:
        now = time.monotonic()
        for pid in find_session_runtime_processes(session_id):
            marker = Path(f"/tmp/osurp-profiler-{pid}.ready")
            if marker.is_file():
                profiler_ready_pids.add(pid)
            elif now - bootstrap_started >= 20:
                log_path = Path(f"/tmp/osurp-profiler-{pid}.log")
                log_text = log_path.read_text(errors="replace") if log_path.is_file() else "<no profiler log>"
                print(
                    f"[error] native CoreCLR profiler did not initialize for PID {pid}; "
                    f"see {log_path}",
                    file=sys.stderr,
                )
                if log_text:
                    print(log_text, file=sys.stderr)
                failed = True
                pending.clear()
                break

            startup_ready_marker = Path(f"/tmp/osurp-prejit-{pid}.ready")
            if startup_ready_marker.is_file():
                startup_gate_ready_pids.add(pid)
                startup_gate_ready_at.setdefault(pid, now)
                readiness = startup_ready_marker.read_text(errors="replace").strip()
                if readiness.startswith("partial:"):
                    print(
                        f"[error] startup pre-JIT preparation was incomplete for PID {pid}; "
                        f"see /tmp/osurp-prejit-{pid}.log",
                        file=sys.stderr,
                    )
                    failed = True
        if not pending:
            break

        try:
            entries = find_target_entries(session_id, started_ns, targets_for_lookup)
        except RuntimeError as exc:
            print(f"[error] {exc}", file=sys.stderr)
            failed = True
            pending.clear()
            break
        resolved_entries.update(entries)

        for key, (patch, target) in list(pending.items()):
            target_key = f"{patch.patch_id}/{target['id']}"
            entry = resolved_entries.get(target_key)
            if entry is None:
                continue

            pid, discovered_start_time, address, size, map_path, method_name = entry
            if pid not in profiler_ready_pids:
                continue

            startup_ready = Path(f"/tmp/osurp-prejit-{pid}.ready")
            if not startup_ready.is_file():
                gate_wait_started.setdefault(pid, now)
                if now - gate_wait_started[pid] >= 75:
                    log_path = Path(f"/tmp/osurp-prejit-{pid}.log")
                    log_text = log_path.read_text(errors="replace") if log_path.is_file() else "<no startup-hook log>"
                    print(
                        f"[error] managed startup hook did not complete its preparation gate for PID {pid}; "
                        f"see {log_path}",
                        file=sys.stderr,
                    )
                    if log_text:
                        print(log_text, file=sys.stderr)
                    failed = True
                    pending.clear()
                    break
                continue

            dependencies = target.get("requires", [])
            unresolved = [
                dependency for dependency in dependencies
                if f"{patch.patch_id}/{dependency}" not in resolved_entries
            ]
            if unresolved:
                continue

            if target.get("discovery_only"):
                print(f"[dependency] {target_key}: {method_name} at 0x{address:x}")
                done.add(key)
                del pending[key]
                continue

            extra_parameters: dict[str, Any] = {}
            for dependency in dependencies:
                dependency_entry = resolved_entries[f"{patch.patch_id}/{dependency}"]
                extra_name = "_target_" + dependency.replace("-", "_")
                extra_parameters[extra_name] = dependency_entry[2]

            print(f"[target] {target_key}: PID {pid}, 0x{address:x}+0x{size:x}")
            print(f"         {method_name}")
            rc = run_privileged_patch(
                pid, address, size, patch, target["id"], session_id,
                discovered_start_time, extra_parameters, debug_manifest, args.watch_patches,
            )
            if rc == 0:
                done.add(key)
                del pending[key]
            else:
                print(f"[failed] {target_key} (worker exit {rc}); not retrying this target", file=sys.stderr)
                failed = True
                del pending[key]

        now = time.monotonic()
        if pending:
            for pid, ready_at in list(startup_gate_ready_at.items()):
                if pid in startup_gate_released or now - ready_at < startup_gate_timeout:
                    continue

                if not gate_diagnostics_printed:
                    print(
                        f"[pre-jit] {startup_gate_timeout}s grace period expired; "
                        "releasing target initialization while continuing target discovery."
                    )
                    diagnose_unresolved_targets(
                        session_id, started_ns, targets_for_lookup, set(resolved_entries)
                    )
                    gate_diagnostics_printed = True

                release_path = Path(f"/tmp/osurp-prejit-{pid}.release")
                release_path.write_text(
                    "partial: OSURP startup gate grace period expired\n", encoding="utf-8"
                )
                startup_gate_released.add(pid)
                print(
                    f"[pre-jit] released startup gate for PID {pid}; "
                    "late targets will still be patched if discovered."
                )

        if os.geteuid() != 0 and now - last_sudo_refresh >= 25:
            refresh_sudo_ticket()
            last_sudo_refresh = now

        if pending and now - last_notice >= 10:
            names = ", ".join(f"{patch_id}/{target_id}" for (patch_id, target_id) in pending)
            print(f"[watch] Waiting for: {names}")
            last_notice = now

        if app is not None and app.poll() is not None and not launcher_exit_reported:
            print(f"[warning] launch process exited ({app.returncode}); continuing to monitor its runtime process")
            launcher_exit_reported = True
        time.sleep(poll_interval)

    if pending:
        print("[timeout] JIT targets not discovered:")
        for (patch_id, target_id), (patch, target) in pending.items():
            print(f"  {patch_id}/{target_id}")
        failed = True

    hook_pids = sorted(
        startup_gate_ready_pids | {entry[0] for entry in resolved_entries.values()}
    )
    for pid in hook_pids:
        ready_path = Path(f"/tmp/osurp-prejit-{pid}.ready")
        if ready_path.is_file():
            if pid in startup_gate_released:
                continue
            release_path = Path(f"/tmp/osurp-prejit-{pid}.release")
            status = "complete" if not failed and not pending else "partial"
            release_path.write_text(status + "\n", encoding="utf-8")
            startup_gate_released.add(pid)
            print(f"[pre-jit] startup gate confirmed and released for PID {pid} ({status})")

    if monitor_enabled and debug_manifest is not None and debug_manifest.is_file():
        entries = [
            json.loads(line) for line in debug_manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        pids = sorted({entry["pid"] for entry in entries})
        if pids:
            debug_output = (debug_output_path or (Path.cwd() / debug_output_name)).expanduser().resolve()
            if args.watch_patches:
                debug_output.write_text("", encoding="utf-8")
            else:
                debug_output.touch(exist_ok=True)
            for entry in entries:
                output_path = Path(entry.get("output") or debug_output).expanduser()
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.touch(exist_ok=True)
            for watched_pid in pids:
                identity = next(
                    (entry for entry in resolved_entries.values() if entry[0] == watched_pid),
                    None,
                )
                if identity is None:
                    record = {
                        "timestamp_ns": time.time_ns(),
                        "access": "watcher_parent_error",
                        "pid": watched_pid,
                        "error": "could not resolve target process identity",
                    }
                    with debug_output.open("a", encoding="utf-8") as stream:
                        stream.write(json.dumps(record, separators=(",", ":")) + "\n")
                    print(f"[debug] cannot resolve process identity for PID {watched_pid}", file=sys.stderr)
                    continue
                _, watched_start, _, _, _, _ = identity
                prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
                command = prefix + [
                    sys.executable, str(Path(__file__).resolve().parent / "worker.py"), "--_debug-watch",
                    str(watched_pid), str(watched_start), session_id,
                    str(debug_manifest), str(debug_output),
                ]
                manifest_fd, manifest_name = tempfile.mkstemp(
                    prefix=f"osurp-watch-{os.getpid()}-{watched_pid}-",
                    suffix=".jsonl", dir="/tmp",
                )
                pid_manifest = Path(manifest_name)
                pid_entries = [entry for entry in entries if entry["pid"] == watched_pid]
                with os.fdopen(manifest_fd, "w", encoding="utf-8") as stream:
                    stream.write("\n".join(
                        json.dumps(entry, separators=(",", ":")) for entry in pid_entries
                    ) + "\n")
                command[-2] = str(pid_manifest)
                watcher_log = debug_output.with_name("osurp-debug-watcher.log")
                parent_record = {
                    "timestamp_ns": time.time_ns(),
                    "access": "watcher_spawned",
                    "pid": watched_pid,
                    "watcher_pid": None,
                    "manifest_entries": len(pid_entries),
                    "manifest": str(pid_manifest),
                    "command": command,
                    "stderr_log": str(watcher_log),
                }
                with debug_output.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(parent_record, separators=(",", ":")) + "\n")
                    stream.flush()
                try:
                    # Patch workers may take long enough for sudo's timestamp to
                    # expire. Refresh credentials here, in the foreground parent
                    # (which still owns the terminal), never in the detached watcher.
                    if os.geteuid() != 0:
                        if not sys.stdin.isatty():
                            raise RuntimeError(
                                "memory watcher needs root; rerun OSURP from an interactive terminal "
                                "or authenticate with 'sudo -v' before launching it"
                            )
                        auth = subprocess.run(["sudo", "-v"], check=False)
                        if auth.returncode != 0:
                            raise RuntimeError("sudo authentication failed; memory watcher was not started")
                    with watcher_log.open("a", encoding="utf-8") as error_stream:
                        # Keep the caller's session/controlling TTY until sudo
                        # has authenticated. The watcher detaches itself after exec.
                        watcher = subprocess.Popen(
                            command, stdin=subprocess.DEVNULL, stdout=error_stream,
                            stderr=error_stream,
                        )
                except (OSError, RuntimeError) as exc:
                    with debug_output.open("a", encoding="utf-8") as stream:
                        stream.write(json.dumps({
                            "timestamp_ns": time.time_ns(),
                            "access": "watcher_spawn_error",
                            "pid": watched_pid,
                            "error": f"{type(exc).__name__}: {exc}",
                        }, separators=(",", ":")) + "\n")
                    raise
                parent_record["watcher_pid"] = watcher.pid
                with debug_output.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps({
                        "timestamp_ns": time.time_ns(),
                        "access": "watcher_process_started",
                        "pid": watched_pid,
                        "watcher_pid": watcher.pid,
                        "manifest_entries": len(pid_entries),
                    }, separators=(",", ":")) + "\n")
                log_paths = sorted({
                    str(Path(entry.get("output") or debug_output))
                    for entry in pid_entries
                })
                print(f"[watch] monitor PID {watcher.pid}; log(s): {', '.join(log_paths)}; diagnostics: {watcher_log}")
        else:
            print("[debug] no memory ranges were modified or explicitly watched")
        debug_manifest.unlink(missing_ok=True)
    if plan_file is not None:
        plan_file.unlink(missing_ok=True)
    if done:
        print(f"[done] Completed {len(done)} target(s).")
    return 1 if failed else 0
