from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import runtime_patcher.engine as osurp
import runtime_patcher.watcher as osurp_watch


class GenericEngineTests(unittest.TestCase):
    def write_patch(
        self, directory: Path, extra: str = "", target_extra: str = "",
        kind: str = "write", offset: int = 0,
    ) -> Path:
        path = directory / "fixture.patch"
        operation_defaults = f'offset = {offset}\nbytes = "90"\n' if kind == "write" else ""
        path.write_text(
            '[patch]\nid = "fixture"\nformat = 1\n'
            '[[targets]]\nid = "entry"\nmethod = "Fixture.Method"\n'
            + target_extra
            + '[[operations]]\nid = "write-one"\ntarget = "entry"\n'
            + f'kind = "{kind}"\n'
            + operation_defaults + extra,
            encoding="utf-8",
        )
        return path

    def load(self, directory: Path):
        with contextlib.redirect_stdout(io.StringIO()):
            return osurp.load_patches(directory, {}, {"patches": {}})


    def test_generic_cli_has_its_own_program_name(self):
        result = subprocess.run(
            [sys.executable, "-m", "runtime_patcher", "--version"],
            check=True, capture_output=True, text=True,
        )
        self.assertIn("runtime-patcher", result.stdout)

    def test_generic_cli_requires_process_and_explicit_patch_paths(self):
        result = subprocess.run(
            [sys.executable, "-m", "runtime_patcher", "--help"],
            check=True, capture_output=True, text=True,
        )
        self.assertIn("PID", result.stdout)
        self.assertIn("PATCH_PATH", result.stdout)
        self.assertNotIn("--config", result.stdout)
        self.assertNotIn("--launch", result.stdout)

    def test_osurp_cli_keeps_its_specific_program_name(self):
        result = subprocess.run(
            [sys.executable, "osurp.py", "--version"],
            check=True, capture_output=True, text=True,
        )
        self.assertIn("OSURP", result.stdout)

    def test_package_exports_generic_engine_and_watcher(self):
        import runtime_patcher
        self.assertIs(runtime_patcher.engine, osurp)
        self.assertTrue(hasattr(runtime_patcher.watcher, "run_watchers"))


    def test_load_patches_accepts_explicit_files_and_recursive_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            direct_dir = root / "direct"
            direct_dir.mkdir()
            direct = self.write_patch(direct_dir)
            collection = root / "collection"
            nested = collection / "nested"
            nested.mkdir(parents=True)
            second = nested / "second.patch"
            second.write_text(
                '[patch]\\nid = "second"\\nformat = 1\\n'
                '[[targets]]\\nid = "entry"\\nmethod = "Fixture.Method"\\n'
                '[[operations]]\\nid = "write-one"\\ntarget = "entry"\\nkind = "write"\\noffset = 0\\nbytes = "90"\\n',
                encoding="utf-8",
            )
            patches = osurp.load_patches([direct, collection], {}, None)
            self.assertEqual({patch.patch_id for patch in patches}, {"fixture", "second"})

    def test_load_patches_does_not_create_missing_explicit_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            missing = Path(temp) / "not-created"
            with self.assertRaises(FileNotFoundError):
                osurp.load_patches([missing], {}, None)
            self.assertFalse(missing.exists())

    def test_valid_minimal_patch_and_prejit_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_patch(
                directory,
                target_extra=(
                    'prejit = [{ assembly = "Fixture", type = "Example.Type", '
                    'method = "Run", kind = "method", parameter_types = [] }]\n'
                ),
            )
            patches = self.load(directory)
            self.assertEqual(patches[0].patch_id, "fixture")
            plan = osurp.create_prejit_plan_file(patches)
            try:
                self.assertEqual(json.loads(plan.read_text()), [{
                    "assembly": "Fixture",
                    "type": "Example.Type",
                    "method": "Run",
                    "kind": "method",
                    "parameter_types": [],
                }])
            finally:
                plan.unlink(missing_ok=True)

    def test_unknown_operation_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_patch(directory, "lenght = 4\n")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(directory)

    def test_non_integer_match_count_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_patch(directory, "matches = 1.5\n")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(directory)

    def test_integer_parameter_does_not_truncate_float(self):
        document = {
            "patch": {"id": "fixture"},
            "parameters": {"count": {"type": "int", "default": 1.5}},
        }
        with self.assertRaisesRegex(ValueError, "expected an integer"):
            osurp.resolve_parameters(document, {})

    def test_boolean_is_not_accepted_as_float(self):
        with self.assertRaisesRegex(ValueError, "not a boolean"):
            osurp.parse_float(True, "test value")

    def test_documented_expect_bytes_field_is_accepted(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_patch(directory, 'expect_bytes = "00"' + chr(10))
            self.assertEqual(self.load(directory)[0].patch_id, "fixture")

    def test_executable_mapping_required_for_method_discovery(self):
        with patch.object(osurp, "process_mappings", return_value=[
            (0x1000, 0x2000, "r--p", "[heap]"),
            (0x3000, 0x4000, "r-xp", "[jit]"),
        ]):
            self.assertFalse(osurp.address_is_mapped(1, 0x1100, 8))
            self.assertTrue(osurp.address_is_mapped(1, 0x3100, 8))

    def test_detach_errors_are_reported(self):
        original = {tid: list(pending) for tid, pending in osurp.PENDING_SIGNALS.items()}
        osurp.PENDING_SIGNALS.clear()
        try:
            with patch.object(osurp, "ptrace_call", side_effect=[OSError(5, "I/O error"), 0]):
                errors = osurp.detach_all(object(), [10, 11], pid=1)
        finally:
            osurp.PENDING_SIGNALS.clear()
            osurp.PENDING_SIGNALS.update(original)
        self.assertEqual(len(errors), 1)
        self.assertIn("TID 11", errors[0])


    def test_negative_method_offset_is_rejected_during_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_patch(directory, offset=-1)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(directory)

    def test_rip_int_fractional_expectation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_patch(
                directory,
                'pattern = "48 8B 05 00 00 00 00 90"\nvalue = 1\nexpect = [1.5]\n',
                kind="rip-int",
            )
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(directory)

    def test_rip_int_out_of_range_expectation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_patch(
                directory,
                'pattern = "48 8B 05 00 00 00 00 90"\nvalue = 1\nwidth = 1\nexpect = [256]\n',
                kind="rip-int",
            )
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(directory)

    def test_detach_clears_pending_signals_for_exited_tid(self):
        osurp.PENDING_SIGNALS[12345] = [signal.SIGUSR1, signal.SIGUSR2]
        try:
            with patch.object(osurp, "ptrace_call", side_effect=OSError(errno.ESRCH, "gone")):
                errors = osurp.detach_all(object(), [12345], pid=1)
            self.assertEqual(errors, [])
            self.assertNotIn(12345, osurp.PENDING_SIGNALS)
        finally:
            osurp.PENDING_SIGNALS.pop(12345, None)

    def test_detach_redelivers_all_queued_signals(self):
        class FakeLibC:
            def __init__(self):
                self.calls = []

            def syscall(self, *args):
                self.calls.append(args)
                return 0

        libc = FakeLibC()
        osurp.PENDING_SIGNALS[12345] = [signal.SIGUSR1, signal.SIGUSR2]
        try:
            with (
                patch.object(osurp, "process_start_time", return_value=123),
                patch.object(osurp, "ptrace_call") as ptrace,
            ):
                errors = osurp.detach_all(libc, [12345], pid=99)
            self.assertEqual(errors, [])
            self.assertEqual(ptrace.call_args.kwargs["data"], signal.SIGUSR1)
            self.assertEqual(libc.calls, [(234, 99, 12345, signal.SIGUSR2)])
            self.assertNotIn(12345, osurp.PENDING_SIGNALS)
        finally:
            osurp.PENDING_SIGNALS.pop(12345, None)

    def test_fail_closed_detach_does_not_redeliver_pending_sigcont(self):
        osurp.PENDING_SIGNALS[12345] = [signal.SIGCONT, signal.SIGUSR1]
        try:
            with patch.object(osurp, "ptrace_call") as ptrace:
                errors = osurp.detach_all(
                    object(), [12345], signal_to_deliver=signal.SIGSTOP, pid=99
                )
            self.assertEqual(errors, [])
            self.assertEqual(ptrace.call_args.kwargs["data"], signal.SIGSTOP)
            self.assertNotIn(12345, osurp.PENDING_SIGNALS)
        finally:
            osurp.PENDING_SIGNALS.pop(12345, None)

    def test_attach_tracks_tid_before_wait_completes(self):
        with (
            patch.object(osurp, "list_tids", return_value={12345}),
            patch.object(osurp, "wait_for_stop", side_effect=RuntimeError("wait failed")),
            patch.object(osurp, "ptrace_call") as ptrace,
        ):
            with self.assertRaisesRegex(RuntimeError, "wait failed"):
                osurp.attach_all_threads(object(), 12345)
        self.assertEqual(
            [call.args[1] for call in ptrace.call_args_list],
            [osurp.PTRACE_ATTACH, osurp.PTRACE_DETACH],
        )



    def test_partial_attach_retries_transient_detach_without_stopping_target(self):
        with (
            patch.object(osurp, "list_tids", return_value={12345}),
            patch.object(osurp, "wait_for_stop", side_effect=RuntimeError("wait failed")),
            patch.object(
                osurp, "ptrace_call",
                side_effect=[0, OSError(errno.EIO, "transient detach"), 0],
            ) as ptrace,
            patch.object(osurp, "request_process_stop") as stop,
        ):
            with self.assertRaisesRegex(RuntimeError, "wait failed"):
                osurp.attach_all_threads(object(), 12345)
        self.assertEqual(
            [call.args[1] for call in ptrace.call_args_list],
            [osurp.PTRACE_ATTACH, osurp.PTRACE_DETACH, osurp.PTRACE_DETACH],
        )
        stop.assert_not_called()

    def test_launch_command_resolution_preserves_argv_without_shell(self):
        argv, cwd = osurp.resolve_launch_command(
            [sys.executable, "-c", "print('hello world')"], Path.cwd()
        )
        self.assertEqual(argv[0], str(Path(sys.executable).resolve()))
        self.assertEqual(argv[1:], ["-c", "print('hello world')"])
        self.assertTrue(cwd.is_dir())

    def test_instruction_span_requires_complete_instructions(self):
        code = bytes.fromhex("48 89 c0 90")
        osurp.require_instruction_span(code, 0, 3, "valid")
        with self.assertRaisesRegex(ValueError, "complete x86-64 instructions"):
            osurp.require_instruction_span(code, 0, 2, "invalid")

    def test_local_assembly_labels_need_no_relocations(self):
        code = osurp.assemble_x64("jmp .Ldone\n.Ldone:\nnop", {})
        self.assertTrue(code)

    def test_external_assembly_relocations_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unresolved relocations"):
            osurp.assemble_x64("call external_symbol", {})

    def test_ptrace_remote_syscall_memory_protection_and_signal_delivery(self):
        session = "osurp-integration-test"
        env = os.environ.copy()
        env["OSURP_SESSION_ID"] = session
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import signal, time; signal.signal(signal.SIGUSR1, signal.SIG_IGN); print('ready', flush=True); time.sleep(60)",
            ],
            env=env,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(child.stdout.readline().strip(), "ready")
        tids: list[int] = []
        osurp.PENDING_SIGNALS.clear()
        try:
            libc = osurp.get_libc()
            tids = osurp.attach_all_threads(libc, child.pid)
            osurp.verify_process_identity(child.pid, osurp.process_start_time(child.pid), session)
            tid = child.pid if child.pid in tids else tids[0]
            syscall_address = osurp.find_vdso_syscall(libc, tid, child.pid)
            self.assertEqual(
                osurp.remote_syscall(libc, tid, syscall_address, 39, ()),
                child.pid,
            )

            page_size = os.sysconf("SC_PAGE_SIZE")
            page = osurp.remote_syscall(
                libc, tid, syscall_address, osurp.SYS_MMAP,
                (0, page_size, osurp.PROT_READ | osurp.PROT_WRITE,
                 osurp.MAP_PRIVATE | osurp.MAP_ANONYMOUS, osurp.WORD_MASK, 0),
            )
            original = b"OSURP"
            osurp.write_remote(libc, tid, page, original)
            self.assertEqual(osurp.read_remote(libc, tid, page, len(original)), original)

            osurp.remote_syscall(
                libc, tid, syscall_address, osurp.SYS_MPROTECT,
                (page, page_size, osurp.PROT_READ | osurp.PROT_EXEC),
            )
            changed: list[tuple[int, int]] = []
            replacement = b"PATCH"
            osurp.mprotect_pages(
                libc, tid, syscall_address, child.pid,
                [(page, replacement)], changed,
            )
            mapping = next(
                item for item in osurp.process_mappings(child.pid)
                if item[0] <= page < item[1]
            )
            self.assertIn("w", mapping[2])
            self.assertNotIn("x", mapping[2])
            osurp.write_remote(libc, tid, page, replacement)
            self.assertEqual(osurp.read_remote(libc, tid, page, len(replacement)), replacement)
            osurp.restore_protections(libc, tid, syscall_address, changed)
            mapping = next(
                item for item in osurp.process_mappings(child.pid)
                if item[0] <= page < item[1]
            )
            self.assertIn("x", mapping[2])
            self.assertNotIn("w", mapping[2])
            osurp.remote_syscall(
                libc, tid, syscall_address, osurp.SYS_MUNMAP, (page, page_size),
            )

            os.kill(child.pid, signal.SIGUSR1)
            with self.assertRaisesRegex(RuntimeError, "SIGUSR1"):
                osurp.remote_syscall(libc, tid, syscall_address, 39, ())
            self.assertEqual(osurp.PENDING_SIGNALS.get(tid), [signal.SIGUSR1])
            errors = osurp.detach_all(libc, tids)
            tids = []
            self.assertEqual(errors, [])
            time.sleep(0.05)
            self.assertIsNone(child.poll())
            self.assertFalse(osurp.PENDING_SIGNALS)
        finally:
            if tids:
                errors = osurp.detach_all(osurp.get_libc(), tids)
                if errors:
                    try:
                        os.kill(child.pid, signal.SIGSTOP)
                    except ProcessLookupError:
                        pass
            osurp.PENDING_SIGNALS.clear()
            child.terminate()
            if child.stdout is not None:
                child.stdout.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


    def test_write_watch_operation_validates_and_loads(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            fixture = chr(10).join([
                'offset = 8', 'length = 4', 'value_type = "u32"',
                'fields = ["timestamp_ns", "tid", "ip", "value"]',
                'max_events = 25', 'ip_offset = 0', 'ip_length = 16',
            ]) + chr(10)
            self.write_patch(directory, fixture, kind="watch")
            self.assertEqual(self.load(directory)[0].patch_id, "fixture")

    def test_write_watch_rejects_unknown_value_type(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            fixture = chr(10).join(['offset = 0', 'length = 4', 'value_type = "string"']) + chr(10)
            self.write_patch(directory, fixture, kind="watch")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(directory)

    def test_write_watch_requires_both_ip_filter_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            fixture = chr(10).join(['offset = 0', 'length = 4', 'ip_offset = 0']) + chr(10)
            self.write_patch(directory, fixture, kind="watch")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(directory)

    def test_hardware_watchpoint_chunks_are_aligned_and_cover_range(self):
        chunks = osurp_watch._chunks(0x1000, 13)
        self.assertEqual(chunks, [(0x1000, 8), (0x1008, 4), (0x100C, 1)])
        self.assertEqual(sum(length for _, length in chunks), 13)
        self.assertTrue(all(address % length == 0 for address, length in chunks))

    def test_watch_manifest_records_pid_and_range(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "watch.jsonl"
            osurp.append_watch_manifest(path, 123, [{
                "id": "watch-one", "address": 0x1000, "length": 4,
                "fields": ["tid"], "value_type": "u32", "max_events": 0,
            }])
            record = json.loads(path.read_text().strip())
            self.assertEqual(record["pid"], 123)
            self.assertEqual(record["address"], 0x1000)

    def test_write_watch_accepts_numeric_value_filters(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            fixture = chr(10).join([
                'offset = 0', 'length = 4', 'value_type = "u32"',
                'value_min = 10', 'value_max = 100', 'value_equals = 42',
            ]) + chr(10)
            self.write_patch(directory, fixture, kind="watch")
            self.assertEqual(self.load(directory)[0].patch_id, "fixture")

    def test_write_watch_rejects_reversed_numeric_filter_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            fixture = chr(10).join([
                'offset = 0', 'length = 4', 'value_type = "u32"',
                'value_min = 100', 'value_max = 10',
            ]) + chr(10)
            self.write_patch(directory, fixture, kind="watch")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(directory)

if __name__ == "__main__":
    unittest.main()
