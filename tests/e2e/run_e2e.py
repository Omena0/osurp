#!/usr/bin/env python3
"""Drive the OSURP CLI against a live CoreCLR process.

Needs root for ptrace. Uses passwordless sudo when available (CI) and otherwise
re-executes itself as root of an unprivileged user namespace.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FIXTURE = HERE / "bin/Release/net10.0/OsurpFixture.dll"
ORIGINAL = {"detour": "1", "first": "0.92", "second": "0.98", "nop": "287454017"}
PATCHED = {"detour": "11", "first": "0.5", "second": "0.98", "nop": "5"}
IL_ORIGINAL = {"ret": "1", "flag": "False", "il": "3"}
IL_PATCHED = {"ret": "42", "flag": "True", "il": "6"}


class Scenario:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.output = directory / "state.txt"
        self.patches = directory / "patches"
        shutil.copytree(HERE / "patches", self.patches)
        self.config = directory / "osurp.toml"
        self.write_config()

    def write_config(self, extra: str = "") -> None:
        self.config.write_text(
            f'[general]\ncommand = ["dotnet", "{FIXTURE}", "{self.output}"]\n'
            'patch_dir = "patches"\ntimeout = 20\nstartup_gate_timeout = 5\n' + extra,
            encoding="utf-8",
        )

    def command(self, *args: str) -> list[str]:
        return [sys.executable, "-u", "-m", "osurp", "--config", str(self.config), *args]

    def run(self, *args: str, status: int = 0) -> str:
        # The launched target inherits stdout, so a pipe would stay open after the CLI exits.
        log = self.directory / "cli.log"
        with log.open("w") as stream:
            code = subprocess.run(
                self.command(*args), cwd=ROOT, timeout=25, stdout=stream, stderr=subprocess.STDOUT,
            ).returncode
        output = log.read_text()
        if code != status:
            raise AssertionError(f"osurp {args} exited {code}, expected {status}\n{output}")
        return output

    def expect(self, *expected: dict[str, str], seconds: float = 10) -> None:
        wanted = {key: value for part in expected for key, value in part.items()}
        deadline = time.monotonic() + seconds
        state: dict[str, str] = {}
        while time.monotonic() < deadline:
            # Ignore output written before the last action.
            if self.output.is_file() and time.time() - self.output.stat().st_mtime < 1:
                state = dict(item.split("=") for item in self.output.read_text().split())
                if all(state.get(key) == value for key, value in wanted.items()):
                    return
            time.sleep(0.02)
        raise AssertionError(f"expected {wanted}, last state was {state}")

    def stop(self) -> None:
        subprocess.run(["pkill", "-KILL", "-f", f"OsurpFixture.dll {self.output}"], check=False)


def test_apply_update_revert(s: Scenario) -> None:
    s.run()
    s.expect(PATCHED, IL_PATCHED)
    output = s.run("--set", "fixture.bias=20")
    assert output.count("[unchanged]") == 2, output
    s.expect({**PATCHED, "detour": "21"})
    assert "jmp" in s.run("--disasm", "fixture/detoured")
    assert "Methods::Padded" in s.run("--list-methods", r"Methods::Pad")
    s.run("--revert", "fixture/detoured")
    s.expect({**PATCHED, "detour": "1"})
    s.run("--revert")
    s.expect(ORIGINAL)
    assert "none performed" in s.run("--dry-run")
    s.expect(ORIGINAL)
    s.run()
    s.expect(PATCHED)


def test_generic_cli(s: Scenario) -> None:
    s.run()
    s.expect(PATCHED)
    pid = subprocess.run(
        ["pgrep", "-f", f"OsurpFixture.dll {s.output}"], check=True, capture_output=True, text=True,
    ).stdout.split()[0]
    cli = [sys.executable, "-m", "runtime_patcher", pid]
    subprocess.run([*cli, str(s.patches), "--set", "fixture.bias=7"], cwd=ROOT, check=True, timeout=20)
    s.expect({**PATCHED, "detour": "8"})
    subprocess.run([*cli, "--revert"], cwd=ROOT, check=True, timeout=20)
    s.expect(ORIGINAL)


def test_dry_run_launch(s: Scenario) -> None:
    assert "dry run, not applied" in s.run("--dry-run")
    s.expect(ORIGINAL, IL_ORIGINAL)


def test_unsupported_version(s: Scenario) -> None:
    patch = s.patches / "fixture.patch"
    patch.write_text(patch.read_text().replace('versions = ["2.*"]', 'versions = ["3.*"]'))
    assert "matches no variant" in s.run(status=1)
    s.expect(ORIGINAL, IL_ORIGINAL)


def test_live(s: Scenario) -> None:
    log = (s.directory / "live.log").open("w+")
    cli = subprocess.Popen(s.command("--live"), cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    try:
        s.expect(PATCHED, IL_PATCHED, seconds=20)
        for bias in (30, 40, 50):
            s.write_config(f"[patches.fixture]\nbias = {bias}\n")
            s.expect({**PATCHED, "detour": str(bias + 1)})
        s.write_config("[patches.fixture]\nbias = oops\n")
        time.sleep(1)
        s.expect({"detour": "51"})
        s.write_config("[patches.fixture]\nenabled = false\n")
        s.expect(ORIGINAL)
        s.write_config()
        s.expect(PATCHED)
        cli.send_signal(signal.SIGINT)
        assert cli.wait(timeout=10) == 0
        s.expect(PATCHED)
    except (AssertionError, subprocess.TimeoutExpired):
        log.seek(0)
        print(log.read())
        raise
    finally:
        if cli.poll() is None:
            cli.kill()
            cli.wait()
        log.close()


def main() -> int:
    if not FIXTURE.is_file():
        print(f"error: build {HERE / 'Fixture.csproj'} first", file=sys.stderr)
        return 2
    if os.geteuid() != 0 and subprocess.run(
        ["sudo", "-n", "true"], stderr=subprocess.DEVNULL, check=False
    ).returncode != 0:
        script = 'mount -t tmpfs osurp /run && exec "$@"'
        os.execvp("unshare", ["unshare", "-Urm", "sh", "-c", script, "sh", sys.executable, __file__])
    # OSURP manages one instrumented process at a time, so scenarios run in order.
    for test in (
        test_apply_update_revert, test_generic_cli, test_dry_run_launch, test_unsupported_version, test_live,
    ):
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="osurp-e2e-") as directory:
            scenario = Scenario(Path(directory))
            try:
                test(scenario)
            finally:
                scenario.stop()
        print(f"[test] {test.__name__}: ok ({time.monotonic() - started:.1f}s)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
