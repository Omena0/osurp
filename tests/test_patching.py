"""Transactions, replay, perf-map caching, variants, and IL plans."""
from __future__ import annotations

import contextlib
import io
import re
import signal
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import runtime_patcher.engine as engine
import runtime_patcher.journal as journal
import runtime_patcher.managed as managed
from runtime_patcher.perfmap import PerfMapCache
from runtime_patcher.replay import plan_replay, relocate

# `site` is the code to patch. The process loops in it, writing nothing.
NATIVE_LOOP = """
.intel_syntax noprefix
.globl _start, site, site_end
_start:
site:
{body}
site_end:
    jmp _start
spin:
    jmp spin
"""


class NativeTarget:
    """A minimal native process whose threads can be patched without a runtime."""

    def __init__(self, body: str) -> None:
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        (root / "a.s").write_text(NATIVE_LOOP.format(body=body))
        subprocess.run(["as", "--64", "-o", root / "a.o", root / "a.s"], check=True)
        subprocess.run(["ld", "-o", root / "a", root / "a.o"], check=True)
        symbols = subprocess.run(["nm", root / "a"], check=True, capture_output=True, text=True).stdout
        found = {name: int(address, 16) for address, _, name in map(str.split, symbols.splitlines())}
        self.address, self.size = found["site"], found["site_end"] - found["site"]
        self.process = subprocess.Popen([root / "a"])
        time.sleep(0.05)

    def read(self) -> bytes:
        with open(f"/proc/{self.process.pid}/mem", "rb", buffering=0) as memory:
            memory.seek(self.address)
            return memory.read(self.size)

    def close(self) -> None:
        self.process.kill()
        self.process.wait()
        self.directory.cleanup()


class TransactionTests(unittest.TestCase):
    def setUp(self) -> None:
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        for context in (
            patch.object(journal, "STATE_DIR", Path(state.name)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            context.__enter__()
            self.addCleanup(context.__exit__, None, None, None)
        self.state = Path(state.name)

    def target(self, body: str) -> NativeTarget:
        target = NativeTarget(body)
        self.addCleanup(target.close)
        return target

    def root(self):
        # Child processes may be traced without privileges; only the worker's own
        # root check has to be bypassed, and the state directory is ours.
        uid = journal.os.stat(self.state).st_uid
        stack = contextlib.ExitStack()
        stack.enter_context(patch.object(engine, "os", SimpleNamespace(
            **{name: getattr(journal.os, name) for name in dir(journal.os) if not name.startswith("__")}
            | {"geteuid": lambda: 0})))
        stack.enter_context(patch.object(journal.os, "geteuid", return_value=uid))
        return stack

    def apply(self, target: NativeTarget, operations, parameters=None) -> None:
        with self.root():
            engine.apply_target_patch(
                target.process.pid, target.address, target.size, operations, parameters or {},
                engine.process_start_time(target.process.pid), "", key="test/site",
            )

    def revert(self, target: NativeTarget) -> None:
        with self.root():
            engine.revert_patches(
                target.process.pid, [], engine.process_start_time(target.process.pid), "")

    def test_nop_writes_single_bytes_and_reverts(self) -> None:
        target = self.target("mov eax, 0x11223344\ninc ebx")
        original = target.read()
        self.apply(target, [{"id": "nop", "kind": "nop", "pattern": "B8 44 33 22 11"}])
        self.assertEqual(target.read(), b"\x90" * 5 + original[5:])
        self.revert(target)
        self.assertEqual(target.read(), original)
        self.assertEqual(list(self.state.glob("*.json")), [])

    def test_detour_padding_and_value_update(self) -> None:
        target = self.target("mov eax, 0x11223344\nmov ecx, 0x55667788\nmov edx, 1")
        original = target.read()
        operation = {
            "id": "detour", "kind": "relative-detour", "overwrite": 10, "replay": "after",
            "pattern": "B8 44 33 22 11 B9 88 77 66 55", "asm": "mov esi, ${value:u32}",
        }
        self.apply(target, [operation], {"value": 1})
        first = target.read()
        self.assertEqual((first[0], first[5:]), (0xE9, b"\x90" * 5 + original[10:]))
        self.apply(target, [operation], {"value": 1})
        self.assertEqual(target.read(), first)
        self.apply(target, [operation], {"value": 2})
        second = target.read()
        self.assertNotEqual(second, first)
        destination = target.address + 5 + struct.unpack("<i", second[1:5])[0]
        with open(f"/proc/{target.process.pid}/mem", "rb", buffering=0) as memory:
            memory.seek(destination)
            self.assertEqual(memory.read(15), bytes.fromhex("BE02000000") + original[:10])
        self.revert(target)
        self.assertEqual(target.read(), original)

    def assert_busy(self, body: str, pattern: str) -> None:
        target = self.target(body)
        original = target.read()
        with patch.object(engine, "BUSY_RETRIES", 3), self.assertRaisesRegex(RuntimeError, "nothing was changed"):
            self.apply(target, [{"id": "nop", "kind": "nop", "pattern": pattern}])
        self.assertEqual(target.read(), original)
        self.assertIsNone(target.process.poll())
        self.assertEqual(list(self.state.glob("*.json")), [])

    def test_thread_inside_overwritten_span_blocks_the_patch(self) -> None:
        self.assert_busy("inc eax\n1: jmp 1b", "FF C0 EB FE")

    def test_return_address_inside_overwritten_span_blocks_the_patch(self) -> None:
        self.assert_busy("call spin\ninc eax", "E8 ?? ?? ?? ?? FF C0")

    def test_foreign_modification_is_not_overwritten(self) -> None:
        target = self.target("mov eax, 0x11223344")
        self.apply(target, [{"id": "nop", "kind": "nop", "pattern": "B8 44 33 22 11"}])
        path = next(self.state.glob("*.json"))
        path.write_text(path.read_text().replace("9090909090", "cccccccccc"))
        with self.assertRaisesRegex(RuntimeError, "changed by something else"):
            self.revert(target)


class InterruptTests(unittest.TestCase):
    def test_interrupt_is_delivered_after_the_worker_finishes(self) -> None:
        finished = False
        with self.assertRaises(KeyboardInterrupt):
            with engine.defer_interrupt():
                signal.raise_signal(signal.SIGINT)
                finished = True
        self.assertTrue(finished)


class ReplayTests(unittest.TestCase):
    def test_rip_relative_operand_is_relocated(self) -> None:
        code = bytes.fromhex("C5FA590508000000")
        fixups = plan_replay(code, 0x10000)
        moved = relocate(b"\x90" * 4 + code, 0x20000, 4, fixups)
        self.assertEqual(0x20000 + 12 + struct.unpack("<i", moved[8:12])[0], 0x10000 + 8 + 8)

    def test_immediate_after_displacement_is_handled(self) -> None:
        code = bytes.fromhex("C7050400000078563412")  # mov dword ptr [rip+4], 0x12345678
        self.assertEqual(plan_replay(code, 0x1000)[0].target, 0x100E)
        self.assertEqual(plan_replay(code, 0x1000)[0].displacement_offset, 2)

    def test_control_flow_is_refused(self) -> None:
        for code in ("E800000000", "EB00", "7400", "C3", "FFD0", "0F05", "CC", "E2FE"):
            with self.subTest(code), self.assertRaisesRegex(ValueError, "control flow"):
                plan_replay(bytes.fromhex(code), 0)

    def test_out_of_reach_data_is_refused(self) -> None:
        code = bytes.fromhex("C5FA590508000000")
        with self.assertRaisesRegex(ValueError, "out of reach"):
            relocate(code, 1 << 40, 0, plan_replay(code, 0x10000))


class PerfMapCacheTests(unittest.TestCase):
    def test_only_complete_new_lines_are_matched(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "perf-1.map"
            seen: list[str] = []

            def matcher(name: str) -> bool:
                seen.append(name)
                return "Wanted" in name

            cache = PerfMapCache()
            path.write_text("10 5 A::Wanted\n20 5 B::Oth")
            self.assertEqual(cache.update(path, 1, {"k": matcher})["k"], [(16, 5, "A::Wanted")])
            with path.open("a") as stream:
                stream.write("er\n30 5 C::Wanted\n")
            self.assertEqual(len(cache.update(path, 1, {"k": matcher})["k"]), 2)
            self.assertEqual(seen, ["A::Wanted", "B::Other", "C::Wanted"])
            # A new process reusing the PID starts over.
            self.assertEqual(len(cache.update(path, 2, {"k": matcher})["k"]), 2)
            self.assertEqual(len(cache.update(path, 2, {"k": matcher, "all": lambda _: True})["all"]), 3)


PATCH = """
[patch]
id = "p"
[parameters.value]
type = "int"
default = 7
[[variants]]
id = "new"
assembly = "Game"
versions = ["2.*"]
[[variants]]
id = "old"
assembly = "Game"
mvids = ["00000000-0000-0000-0000-000000000001"]
[[targets]]
id = "t"
source = "il"
assembly = "Game"
type = "Game.Type"
method = "Run"
{target}
[[operations]]
id = "o"
target = "t"
{operation}
"""


class ManagedTests(unittest.TestCase):
    def load(self, operation: str, target: str = ""):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            path = Path(directory) / "p.patch"
            path.write_text(PATCH.format(operation=operation, target=target))
            return engine.load_patches(path)

    def assert_invalid(self, message: str, *args: str) -> None:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
            self.load(*args)
        self.assertRegex(errors.getvalue(), message)

    def test_il_plan_contains_values_and_implicit_version_guard(self) -> None:
        patches = self.load('kind = "il-return"\nvalue = "value"')
        plan = managed.render_il_plan(patches, False, engine.parse_pattern, engine.parse_hex_template)
        self.assertEqual(plan.splitlines(), [
            "M\tp/t\tGame\tGame.Type\tRun\t-1\t0",
            "V\t2.*\t",
            "V\t\t00000000-0000-0000-0000-000000000001",
            f"O\to\treturn\tint\t7\t{struct.pack('>d', 7.0).hex()}",
        ])

    def test_il_constant_is_padded_but_never_grows(self) -> None:
        operation = 'kind = "il-constant"\ntype = "i32"\nexpect = 1000\nvalue = 5'
        plan = managed.render_il_plan(
            self.load(operation), False, engine.parse_pattern, engine.parse_hex_template)
        self.assertTrue(plan.rstrip().endswith("20e8030000\tffffffffff\t000000001b"))
        self.assert_invalid("needs a 5-byte", 'kind = "il-constant"\ntype = "i32"\nexpect = 5\nvalue = 1000')

    def test_invalid_managed_patches_are_rejected(self) -> None:
        self.assert_invalid("IL operations require", 'kind = "nop"\npattern = "90"')
        self.assert_invalid("unknown variant", 'kind = "il-return"', 'variant = "missing"')
        self.assert_invalid("unknown field", 'kind = "il-return"', 'min_size = 3')

    def test_variant_selection(self) -> None:
        document = self.load('kind = "il-return"')[0].document
        other = "00000000-0000-0000-0000-00000000000f"
        self.assertIsNone(managed.active_variants(document, {}))
        self.assertEqual(managed.active_variants(document, {"Game": [("2.5.0.0", other)]}), {"new"})
        self.assertEqual(
            managed.active_variants(document, {"Game": [("1.0.0.0", other[:-1] + "1")]}), {"old"})
        with self.assertRaisesRegex(managed.UnsupportedVersion, re.escape("3.0.0.0")):
            managed.active_variants(document, {"Game": [("3.0.0.0", other)]})


if __name__ == "__main__":
    unittest.main()
