"""Assembly version variants and IL patch plans, shared with the CoreCLR profiler."""
from __future__ import annotations

import fnmatch
import os
import re
import struct
import tempfile
from pathlib import Path
from typing import Any, Callable

IL_KINDS = {"il-return", "il-constant", "il-replace"}
_VERSION_RE = re.compile(r"[0-9*]+(?:\.[0-9*]+)*")
_MVID_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")

# Simple name -> [(version, MVID)] for every assembly the process has loaded.
Assemblies = dict[str, list[tuple[str, str]]]


class UnsupportedVersion(ValueError):
    """The running target matches none of a patch's declared variants."""


def require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or any(ord(char) < 32 for char in value):
        raise ValueError(f"{label} must be a non-empty single-line string")
    return value


# ------------------------------ variants ----------------------------------
def validate_variants(document: dict[str, Any]) -> None:
    variants = document.get("variants", [])
    if not isinstance(variants, list) or not all(isinstance(item, dict) for item in variants):
        raise ValueError("variants must be an array of tables")
    ids: set[str] = set()
    for variant in variants:
        name = require_text(variant.get("id"), "variant id")
        label = f"variant {name!r}"
        if name in ids:
            raise ValueError(f"duplicate {label}")
        ids.add(name)
        unknown = set(variant) - {"id", "assembly", "versions", "mvids"}
        if unknown:
            raise ValueError(f"{label}: unknown field(s): {', '.join(sorted(unknown))}")
        require_text(variant.get("assembly"), f"{label} assembly")
        if not variant.get("versions") and not variant.get("mvids"):
            raise ValueError(f"{label} needs versions or mvids")
        for key, pattern in (("versions", _VERSION_RE), ("mvids", _MVID_RE)):
            values = variant.get(key, [])
            if not isinstance(values, list) or not all(
                isinstance(value, str) and pattern.fullmatch(value) for value in values
            ):
                raise ValueError(f"{label}: {key} contains an invalid value")
    for kind in ("targets", "operations"):
        for item in document.get(kind, []):
            if "variant" not in item:
                continue
            references = variant_references(item)
            if not references or not all(isinstance(value, str) for value in references):
                raise ValueError(f"{kind[:-1]} {item.get('id')!r}: variant must be an ID or an array of IDs")
            missing = set(references) - ids
            if missing:
                raise ValueError(f"{kind[:-1]} {item.get('id')!r}: unknown variant(s): {sorted(missing)}")


def variant_references(item: dict[str, Any]) -> list[str]:
    value = item.get("variant", [])
    return value if isinstance(value, list) else [value]


def variant_matches(variant: dict[str, Any], version: str, mvid: str) -> bool:
    versions, mvids = variant.get("versions"), variant.get("mvids")
    return (
        (not versions or any(fnmatch.fnmatchcase(version, pattern) for pattern in versions))
        and (not mvids or mvid in mvids)
    )


def active_variants(document: dict[str, Any], assemblies: Assemblies) -> set[str] | None:
    """Return active variant IDs, or None while a referenced assembly is not loaded.

    Every assembly named by the variants must match at least one of them.
    """
    variants = document.get("variants", [])
    active: set[str] = set()
    for assembly in dict.fromkeys(variant["assembly"] for variant in variants):
        loaded = assemblies.get(assembly)
        if not loaded:
            return None
        matching = {
            variant["id"] for variant in variants
            if variant["assembly"] == assembly
            and all(variant_matches(variant, version, mvid) for version, mvid in loaded)
        }
        if not matching:
            found = ", ".join(f"{version} (MVID {mvid})" for version, mvid in loaded)
            raise UnsupportedVersion(f"{assembly} {found} matches no variant of this patch")
        active |= matching
    return active


def item_is_active(item: dict[str, Any], active: set[str]) -> bool:
    return "variant" not in item or bool(active.intersection(variant_references(item)))


def read_assemblies(pid: int) -> Assemblies:
    """Read the assembly list written by the OSURP profiler."""
    result: Assemblies = {}
    try:
        text = Path(f"/tmp/osurp-profiler-{pid}.assemblies").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) == 3 and (fields[1], fields[2]) not in result.setdefault(fields[0], []):
            result[fields[0]].append((fields[1], fields[2]))
    return result


# ------------------------------ IL patches --------------------------------
def _il_number(value: Any, parameters: dict[str, Any], label: str) -> Any:
    if isinstance(value, str):
        if value not in parameters:
            raise ValueError(f"{label}: unknown parameter {value!r}")
        value = parameters[value]
    if not isinstance(value, (bool, int, float)):
        raise ValueError(f"{label} must be a number, boolean, or numeric parameter")
    return value


def encode_il_constant(kind: str, value: Any, label: str) -> bytes:
    """Encode the instruction a C# compiler emits to load this constant."""
    if kind == "i32":
        if isinstance(value, float):
            raise ValueError(f"{label} must be an integer")
        value = int(value)
        if -1 <= value <= 8:
            return bytes([0x16 + value])
        if -128 <= value <= 127:
            return b"\x1f" + struct.pack("<b", value)
        try:
            return b"\x20" + struct.pack("<i", value)
        except struct.error as exc:
            raise ValueError(f"{label} is outside the int32 range") from exc
    try:
        return b"\x22" + struct.pack("<f", value) if kind == "f32" else b"\x23" + struct.pack("<d", value)
    except (OverflowError, struct.error) as exc:
        raise ValueError(f"{label} is outside the {kind} range") from exc


def compile_il_operation(
    operation: dict[str, Any], parameters: dict[str, Any],
    parse_pattern: Callable[[str], tuple[bytes, bytes]],
    parse_bytes: Callable[[str, dict[str, Any]], bytes],
) -> list[str]:
    """Translate one operation into the profiler's tab-separated plan fields."""
    label = f"operation {operation['id']!r}"
    kind = operation["kind"]
    if kind == "il-return":
        if "value" not in operation:
            return ["return", "void", "0", "0"]
        value = _il_number(operation["value"], parameters, f"{label} value")
        if isinstance(value, float):
            return ["return", "float", "0", struct.pack(">d", value).hex()]
        if not -(1 << 63) <= value < (1 << 63):
            raise ValueError(f"{label}: value is outside the int64 range")
        return ["return", "int", str(int(value)), struct.pack(">d", value).hex()]
    if kind == "il-constant":
        constant_type = operation["type"]
        if constant_type not in {"f32", "f64", "i32"}:
            raise ValueError(f"{label}: type must be 'f32', 'f64', or 'i32'")
        pattern = encode_il_constant(
            constant_type, _il_number(operation["expect"], {}, f"{label} expect"), f"{label} expect")
        mask = b"\xff" * len(pattern)
        data = encode_il_constant(
            constant_type, _il_number(operation["value"], parameters, f"{label} value"), f"{label} value")
        if len(data) > len(pattern):
            raise ValueError(
                f"{label}: value needs a {len(data)}-byte IL instruction but the original has {len(pattern)}"
            )
        data = b"\x00" * (len(pattern) - len(data)) + data
    else:
        pattern, mask = parse_pattern(operation["pattern"])
        data = parse_bytes(operation["bytes"], parameters)
        if len(data) != len(pattern):
            raise ValueError(f"{label}: replacement must match the pattern length")
    return ["replace", str(operation.get("matches", 1)), pattern.hex(), mask.hex(), data.hex()]


def render_il_plan(patches: list[Any], dry_run: bool, parse_pattern: Any, parse_bytes: Any) -> str:
    """Build the profiler plan. Fields are tab-separated; see LoadPlan() in profiler.cpp."""
    lines: list[str] = ["D"] if dry_run else []

    def add_variants(ids: list[str], variants: dict[str, dict[str, Any]]) -> None:
        for variant_id in ids:
            variant = variants[variant_id]
            lines.append("\t".join([
                "V", ",".join(variant.get("versions", [])), ",".join(variant.get("mvids", [])),
            ]))

    for patch in patches:
        document = patch.document
        variants = {variant["id"]: variant for variant in document.get("variants", [])}
        for target in document["targets"]:
            if target.get("source") != "il":
                continue
            lines.append("\t".join([
                "M", f"{patch.patch_id}/{target['id']}", target["assembly"], target["type"],
                target["method"], str(target.get("parameter_count", -1)),
                "1" if "variant" in target else "0",
            ]))
            # Without an explicit variant, the assembly must still match one of the
            # patch's variants, so an unsupported version is never modified.
            add_variants(
                variant_references(target) or [
                    name for name, variant in variants.items() if variant["assembly"] == target["assembly"]
                ],
                variants,
            )
            for operation in document["operations"]:
                if operation["target"] == target["id"]:
                    lines.append("\t".join([
                        "O", operation["id"],
                        *compile_il_operation(operation, patch.parameters, parse_pattern, parse_bytes),
                    ]))
                    add_variants(variant_references(operation), variants)
    return "".join(line + "\n" for line in lines)


def write_il_plan(text: str) -> Path:
    descriptor, filename = tempfile.mkstemp(prefix="osurp-il-plan-", suffix=".tsv")
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(text)
    return Path(filename)


def read_il_status(pid: int) -> dict[str, tuple[str, str]]:
    """Return patch/target -> (ok | skip | error, message) as reported by the profiler."""
    try:
        text = Path(f"/tmp/osurp-profiler-{pid}.il").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    result: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        fields = line.split("\t", 2)
        if len(fields) == 3 and result.get(fields[1], ("",))[0] != "error":
            result[fields[1]] = (fields[0], fields[2])
    return result
