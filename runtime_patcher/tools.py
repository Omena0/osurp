"""Patch session and command-line tools shared by runtime-patcher and OSURP."""
from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from .engine import (
    PROFILER_CLSID, LoadedPatch, authenticate_sudo, fail, find_target_entries, os, parse_hex_template,
    parse_pattern, parse_perf_map,
    process_start_time, read_process_environment, refresh_sudo_ticket, run_privileged,
    run_privileged_patch,
)
from .managed import (
    UnsupportedVersion, active_variants, item_is_active, read_assemblies, read_il_status,
    render_il_plan,
)
from .perfmap import PerfMapCache
from .replay import disassemble

SUDO_REFRESH_SECONDS = 25
Key = tuple[str, str]
PatchTarget = tuple[LoadedPatch, dict[str, Any]]


def add_tool_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("tools")
    group.add_argument("--live", action="store_true",
                       help="keep running and apply changes to patch and config files as they are saved")
    group.add_argument("--dry-run", action="store_true",
                       help="match every patch against the process without modifying it")
    group.add_argument("--revert", nargs="?", const="", metavar="PATCH[/TARGET]",
                       help="restore original code for one patch or target, or for all patches")
    group.add_argument("--list-methods", metavar="REGEX",
                       help="list compiled methods whose perf-map name matches")
    group.add_argument("--disasm", metavar="TARGET",
                       help="disassemble a PATCH/TARGET, or the only method matching a regex")


def has_process_tool(args: argparse.Namespace) -> bool:
    return args.revert is not None or args.list_methods is not None or args.disasm is not None


def check_tool_arguments(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    tools = sum(value is not None for value in (args.revert, args.list_methods, args.disasm))
    if tools + args.live + args.dry_run > 1:
        parser.error("--live, --dry-run, --revert, --list-methods, and --disasm are mutually exclusive")
    if args.watch_patches and (args.live or args.dry_run):
        parser.error("--watch-patches cannot be combined with --live or --dry-run")


def _compile_regex(text: str) -> re.Pattern[str]:
    try:
        return re.compile(text)
    except re.error as exc:
        fail(f"invalid method regex {text!r}: {exc}")


def run_process_tool(args: argparse.Namespace, pid: int, patches: list[LoadedPatch]) -> int:
    session_id = read_process_environment(pid).get("OSURP_SESSION_ID", "")
    start_time = process_start_time(pid)
    if args.revert is not None:
        authenticate_sudo()
        selectors = [args.revert] if args.revert else []
        return run_privileged("revert", pid, start_time, session_id, selectors=selectors).returncode

    entries = parse_perf_map(Path(f"/tmp/perf-{pid}.map"))
    if not entries:
        fail(f"no perf map for PID {pid}; the target needs DOTNET_PerfMapEnabled=3")
    if args.list_methods is not None:
        regex = _compile_regex(args.list_methods)
        matches = [entry for entry in entries if regex.search(entry[2])]
        for address, size, name in matches:
            print(f"0x{address:x} 0x{size:<6x} {name}")
        print(f"{len(matches)} of {len(entries)} methods", file=sys.stderr)
        return 0 if matches else 1

    address, size, name = _find_method(args.disasm, pid, session_id, entries, patches)
    authenticate_sudo()
    result = run_privileged(
        "read", pid, start_time, session_id, capture=True, address=address, size=size)
    if result.returncode != 0 or len(result.stdout) != size:
        fail("could not read the method from the target process")
    print(f"{name}\n0x{address:x}, 0x{size:x} bytes. Offsets are relative to the method.")
    for item in disassemble(result.stdout, address):
        print(f"  +0x{item.offset:<5x} {item.raw.hex(' ').upper():<32} {item.text}")
    return 0


def _find_method(
    wanted: str, pid: int, session_id: str, entries: list[tuple[int, int, str]], patches: list[LoadedPatch],
) -> tuple[int, int, str]:
    for patch in patches:
        for target in patch.document["targets"]:
            if wanted == f"{patch.patch_id}/{target['id']}":
                if target.get("source") == "il":
                    fail(f"{wanted} is an IL target; select its compiled method with a regex")
                try:
                    found = find_target_entries(session_id, 0, [(patch.patch_id, target)], process_id=pid)
                except RuntimeError as exc:
                    fail(str(exc))
                if wanted not in found:
                    fail(f"{wanted} is not compiled yet")
                _, _, address, size, _, name = found[wanted]
                return address, size, name
    regex = _compile_regex(wanted)
    matches = list(dict.fromkeys(entry for entry in entries if regex.search(entry[2])))
    if len(matches) != 1:
        for _, _, name in matches[:20]:
            print(f"  {name}", file=sys.stderr)
        fail(f"{wanted!r} matches {len(matches)} methods; expected exactly one")
    return matches[0]


def target_requires_process(pid: int) -> str | None:
    """Explain why version and IL information is unavailable, if it is."""
    if read_process_environment(pid).get("CORECLR_PROFILER") != PROFILER_CLSID:
        return "the process was not launched through OSURP, so its assembly versions and IL are unknown"
    return None


class PatchSession:
    """Discover the targets of a set of patches and apply each one once."""

    def __init__(
        self, patches: list[LoadedPatch], session_id: str, started_ns: int = 0,
        process_id: int | None = None, *, debug_manifest: Path | None = None,
        watch_patches: bool = False, dry_run: bool = False,
        can_patch: Callable[[int], bool] = lambda pid: True,
    ) -> None:
        self.session_id = session_id
        self.started_ns = started_ns
        self.process_id = process_id
        self.debug_manifest = debug_manifest
        self.watch_patches = watch_patches
        self.dry_run = dry_run
        self.can_patch = can_patch
        self.live = False
        self.failed = False
        self.done: set[Key] = set()
        self._last_sudo_refresh = time.monotonic()
        self.set_patches(patches)

    def set_patches(self, patches: list[LoadedPatch], skip: Iterable[Key] = ()) -> None:
        """Replace the patch set; targets in `skip` are known to be up to date."""
        self.patches = patches
        skipped = set(skip)
        targets = [(patch, target) for patch in patches for target in patch.document["targets"]]
        self.lookup = [
            (patch.patch_id, target) for patch, target in targets if target.get("source") != "il"
        ]
        self.pending: dict[Key, PatchTarget] = {
            (patch.patch_id, target["id"]): (patch, target) for patch, target in targets
            if (patch.patch_id, target["id"]) not in skipped
        }
        self.resolved: dict[str, tuple[int, int, int, int, Path, str]] = {}
        self._cache = PerfMapCache()
        self._variants: dict[str, set[str]] = {}

    @property
    def waits_for_native_targets(self) -> bool:
        return any(target.get("source") != "il" for _, target in self.pending.values())

    def refresh_sudo(self) -> None:
        if os.geteuid() != 0 and time.monotonic() - self._last_sudo_refresh >= SUDO_REFRESH_SECONDS:
            refresh_sudo_ticket()
            self._last_sudo_refresh = time.monotonic()

    def _error(self, message: str, keys: Iterable[Key]) -> None:
        print(f"[failed] {message}", file=sys.stderr)
        self.failed = True
        for key in list(keys):
            self.pending.pop(key, None)

    def _resolve_variants(self, pid: int) -> None:
        for patch in self.patches:
            keys = [key for key in self.pending if key[0] == patch.patch_id]
            if not keys or patch.patch_id in self._variants:
                continue
            active: set[str] | None = set()
            if patch.document.get("variants"):
                try:
                    reason = target_requires_process(pid)
                    if reason:
                        raise UnsupportedVersion(reason)
                    active = active_variants(patch.document, read_assemblies(pid))
                except UnsupportedVersion as exc:
                    self._error(f"{patch.patch_id}: {exc}", keys)
                    continue
            if active is None:
                continue
            self._variants[patch.patch_id] = active
            if active:
                print(f"[version] {patch.patch_id}: {', '.join(sorted(active))}")
            operations = patch.document["operations"]
            for key in keys:
                target = self.pending[key][1]
                relevant = [op for op in operations if op["target"] == target["id"]]
                if not item_is_active(target, active) or (
                    relevant and not any(item_is_active(op, active) for op in relevant)
                ):
                    print(f"[skip] {'/'.join(key)}: not used for this version")
                    if self.live and target.get("source") != "il":
                        sys.stdout.flush()
                        run_privileged(
                            "revert", pid, process_start_time(pid), self.session_id,
                            selectors=["/".join(key)])
                    del self.pending[key]

    def _poll_il(self, pid: int) -> None:
        keys = [key for key, (_, target) in self.pending.items() if target.get("source") == "il"]
        if not keys:
            return
        reason = target_requires_process(pid)
        status = {} if reason else read_il_status(pid)
        for key in keys:
            name = "/".join(key)
            state, message = status.get(name, ("missing", ""))
            if state in {"ok", "skip"}:
                print(f"[il] {name}: {message}")
                self.done.add(key)
                del self.pending[key]
            elif state == "error":
                self._error(f"{name}: {message}", [key])
            elif state == "missing" and (reason or Path(f"/tmp/osurp-profiler-{pid}.il").is_file()):
                self._error(
                    f"{name}: {reason or 'IL patches must be enabled when the target is launched'}", [key])

    def poll(self, pids: Iterable[int]) -> None:
        """Run one discovery pass. Raises RuntimeError if discovery cannot continue."""
        for pid in pids:
            self._resolve_variants(pid)
            self._poll_il(pid)
        if self.waits_for_native_targets:
            lookup = [
                (patch_id, target) for patch_id, target in self.lookup
                if item_is_active(target, self._variants.get(patch_id, set()))
            ]
            self.resolved.update(find_target_entries(
                self.session_id, self.started_ns, lookup, self.process_id, self._cache))
        for key, (patch, target) in list(self.pending.items()):
            self._try_apply(key, patch, target)
        self.refresh_sudo()

    def _try_apply(self, key: Key, patch: LoadedPatch, target: dict[str, Any]) -> None:
        name = "/".join(key)
        entry = self.resolved.get(name)
        if target.get("source") == "il" or entry is None or patch.patch_id not in self._variants:
            return
        pid, start_time, address, size, _, method_name = entry
        dependencies = target.get("requires", [])
        if not self.can_patch(pid) or any(
            f"{patch.patch_id}/{dependency}" not in self.resolved for dependency in dependencies
        ):
            return
        if target.get("discovery_only"):
            print(f"[dependency] {name}: {method_name} at 0x{address:x}")
            self.done.add(key)
            del self.pending[key]
            return
        extra_parameters = {
            "_target_" + dependency.replace("-", "_"): self.resolved[f"{patch.patch_id}/{dependency}"][2]
            for dependency in dependencies
        }
        print(f"[target] {name}: PID {pid}, 0x{address:x}+0x{size:x}")
        print(f"         {method_name}")
        code = run_privileged_patch(
            pid, address, size, patch, target["id"], self.session_id, start_time, extra_parameters,
            self.debug_manifest, self.watch_patches,
            variants=self._variants[patch.patch_id], dry_run=self.dry_run,
        )
        if code == 0:
            self.done.add(key)
            del self.pending[key]
        else:
            self._error(f"{name} (worker exit {code}); not retrying this target", [key])


def _snapshot(paths: Iterable[Path]) -> dict[Path, tuple[int, int] | None]:
    result: dict[Path, tuple[int, int] | None] = {}
    for path in paths:
        try:
            stat = path.stat()
            result[path] = (stat.st_mtime_ns, stat.st_size)
        except OSError:
            result[path] = None
    return result


def run_live(
    session: PatchSession, pid: int, start_time: int,
    load: Callable[[], list[LoadedPatch]], watched_files: Callable[[], Iterable[Path]],
    initial_files: dict[Path, tuple[int, int] | None], interval: float = 0.25,
) -> int:
    """Reload patches whenever their files change, until the process or user exits."""
    session.live = True
    session.debug_manifest = None
    session.can_patch = lambda _pid: True
    session.process_id, session.started_ns = pid, 0
    print("[live] Watching patch and config files. Press Ctrl-C to stop; patches stay applied.")
    applied_files = initial_files
    previous = applied_files
    try:
        while True:
            try:
                if process_start_time(pid) != start_time:
                    raise ProcessLookupError
            except (OSError, RuntimeError, ValueError):
                print("[live] target process exited")
                return 0
            current = _snapshot(watched_files())
            # Wait for one quiet interval so half-saved files are not loaded.
            if current != applied_files and current == previous:
                applied_files = current
                _reload(session, pid, start_time, load)
            previous = current
            if session.pending:
                try:
                    session.poll([pid])
                except RuntimeError as exc:
                    print(f"[error] {exc}", file=sys.stderr)
                    session.pending.clear()
            session.refresh_sudo()
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[live] stopped; use --revert to restore original code")
        return 0


def _reload(
    session: PatchSession, pid: int, start_time: int, load: Callable[[], list[LoadedPatch]],
) -> None:
    try:
        patches = load()
    except (SystemExit, OSError, ValueError):
        # load_patches() has already reported the problem.
        print("[live] keeping the previous patches", file=sys.stderr)
        return
    old = {patch.patch_id: patch for patch in session.patches}
    new = {patch.patch_id: patch for patch in patches}

    def targets(patch: LoadedPatch, source_is_il: bool) -> list[str]:
        return [
            target["id"] for target in patch.document["targets"]
            if (target.get("source") == "il") == source_is_il
        ]

    unchanged: list[Key] = []
    stale: list[str] = []
    for patch_id, patch in old.items():
        replacement = new.get(patch_id)
        if replacement is None:
            stale.append(patch_id)
        else:
            stale += [
                f"{patch_id}/{target_id}"
                for target_id in set(targets(patch, False)) - set(targets(replacement, False))
            ]
    for patch_id, patch in new.items():
        before = old.get(patch_id)
        if before is not None and (before.content_sha256, before.parameters) == (
            patch.content_sha256, patch.parameters,
        ):
            unchanged += [key for key in session.done if key[0] == patch_id]
    for patch_id in old.keys() | new.keys():
        before, after = old.get(patch_id), new.get(patch_id)
        if before == after:
            continue
        il_targets = (targets(before, True) if before else []) + (targets(after, True) if after else [])
        plans = [
            render_il_plan([patch] if patch else [], False, parse_pattern, parse_hex_template)
            for patch in (before, after)
        ]
        if plans[0] != plans[1]:
            print(f"[live] {patch_id}: IL changes take effect after the target is restarted")
        unchanged += [(patch_id, target_id) for target_id in il_targets]
    if stale:
        sys.stdout.flush()
        if run_privileged("revert", pid, start_time, session.session_id, selectors=stale).returncode:
            print("[live] could not revert removed patches", file=sys.stderr)
    session.done = set(unchanged)
    session.set_patches(patches, unchanged)
