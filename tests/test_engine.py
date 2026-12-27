from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import osurp


class GenericEngineTests(unittest.TestCase):
    def write_patch(self, directory: Path, extra: str = "") -> Path:
        path = directory / "fixture.patch"
        path.write_text(
            '[patch]\nid = "fixture"\nformat = 1\n'
            '[[targets]]\nid = "entry"\nmethod = "Fixture.Method"\n'
            '[[operations]]\nid = "write-one"\ntarget = "entry"\n'
            'kind = "write"\noffset = 0\nbytes = "90"\n' + extra,
            encoding="utf-8",
        )
        return path

    def load(self, directory: Path):
        with contextlib.redirect_stdout(io.StringIO()):
            return osurp.load_patches(directory, {}, {"patches": {}})

    def test_valid_minimal_patch_and_prejit_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_patch(directory)
            patches = self.load(directory)
            self.assertEqual(patches[0].patch_id, "fixture")
            plan = osurp.create_prejit_plan_file(patches)
            try:
                self.assertEqual(plan.read_text(), "[]")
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
        original = osurp.PENDING_SIGNALS.copy()
        osurp.PENDING_SIGNALS.clear()
        try:
            with patch.object(osurp, "ptrace_call", side_effect=[OSError(5, "I/O error"), 0]):
                errors = osurp.detach_all(object(), [10, 11])
        finally:
            osurp.PENDING_SIGNALS.clear()
            osurp.PENDING_SIGNALS.update(original)
        self.assertEqual(len(errors), 1)
        self.assertIn("TID 11", errors[0])

    def test_local_assembly_labels_need_no_relocations(self):
        code = osurp.assemble_x64("jmp .Ldone\n.Ldone:\nnop", {})
        self.assertTrue(code)

    def test_external_assembly_relocations_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unresolved relocations"):
            osurp.assemble_x64("call external_symbol", {})


if __name__ == "__main__":
    unittest.main()
