#!/usr/bin/env python3
"""Exercise the profiler against a runtime config that disables startup hooks."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PROFILER = ROOT / "prejit/native/out/libOSURP.Profiler.so"
HOOK = ROOT / "prejit/out/OSURP.PreJit.dll"
PROBE = ROOT / "prejit/native/tests/bin/Release/net10.0/ProfilerProbe.dll"
CLSID = "{A8D4A26E-4F03-4A98-B1A7-6B63D298EC41}"


def main() -> int:
    missing = [str(path) for path in (PROFILER, HOOK, PROBE) if not path.is_file()]
    if missing:
        print("error: build inputs are missing:", *missing, sep="\n  ", file=sys.stderr)
        return 2

    runtime_config = json.loads(PROBE.with_name("ProfilerProbe.runtimeconfig.json").read_text())
    configured_switch = runtime_config.get("runtimeOptions", {}).get("configProperties", {}).get(
        "System.StartupHookProvider.IsSupported"
    )
    if configured_switch is not False:
        print(
            "error: profiler probe must explicitly disable System.StartupHookProvider.IsSupported",
            file=sys.stderr,
        )
        return 2

    env = os.environ.copy()
    env.update({
        "CORECLR_ENABLE_PROFILING": "1",
        "CORECLR_PROFILER": CLSID,
        "CORECLR_PROFILER_PATH": str(PROFILER.resolve()),
        "CORECLR_PROFILER_PATH_64": str(PROFILER.resolve()),
        "DOTNET_STARTUP_HOOKS": str(HOOK.resolve()),
        "DOTNET_ReadyToRun": "0",
    })

    process = subprocess.Popen(
        ["dotnet", str(PROBE)],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    profiler_log = Path(f"/tmp/osurp-profiler-{process.pid}.log")
    profiler_ready = Path(f"/tmp/osurp-profiler-{process.pid}.ready")
    hook_log = Path(f"/tmp/osurp-prejit-{process.pid}.log")

    try:
        stdout, stderr = process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        print(stdout, end="")
        print(stderr, end="", file=sys.stderr)
        print("error: profiler probe timed out", file=sys.stderr)
        return 1

    print(stdout, end="")
    if stderr:
        print(stderr, end="", file=sys.stderr)
    if process.returncode != 0:
        print(f"error: probe exited with status {process.returncode}", file=sys.stderr)
        return process.returncode

    profiler_text = profiler_log.read_text() if profiler_log.is_file() else ""
    hook_text = hook_log.read_text() if hook_log.is_file() else ""
    if not profiler_ready.is_file() or "patched System.StartupHookProvider.get_IsSupported" not in profiler_text:
        print("error: native profiler did not patch the startup-hook provider", file=sys.stderr)
        print(profiler_text, file=sys.stderr)
        return 1
    if "startup hook installed" not in hook_text:
        print("error: managed startup hook did not execute despite the disabled runtime switch", file=sys.stderr)
        print(hook_text, file=sys.stderr)
        return 1

    print("[test] Native profiler enabled and loaded the managed startup hook.")
    for path in (profiler_log, profiler_ready, hook_log):
        path.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
