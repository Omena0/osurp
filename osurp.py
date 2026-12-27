#!/usr/bin/env python3
"""Runtime JIT patcher for Linux x86-64.

Loads declarative patch files, launches or attaches to an instrumented CoreCLR
process, discovers methods from perf maps, and applies validated memory changes.
No target application files are modified.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import functools
import hashlib
import json
import math
import os
import platform
import re
import shutil
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

VERSION = "0.4.0"
BASE_DIR = Path(__file__).resolve().parent
DEFAULT_PATCH_DIR = BASE_DIR / "patches"
DEFAULT_CONFIG = BASE_DIR / "osurp.toml"
POLL_INTERVAL = 0.02
WAIT_TIMEOUT = 30 * 60
STARTUP_GATE_TIMEOUT = 15
PROFILER_CLSID = "{A8D4A26E-4F03-4A98-B1A7-6B63D298EC41}"

# Linux x86_64 ptrace and syscall definitions.
PTRACE_WALL = 0x40000000
PTRACE_PEEKDATA = 2
PTRACE_POKEDATA = 5
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
PTRACE_SINGLESTEP = 9
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
SYS_MPROTECT = 10
SYS_MMAP = 9
SYS_MUNMAP = 11
PROT_READ = 1
PROT_WRITE = 2
PROT_EXEC = 4
MAP_PRIVATE = 0x02
MAP_ANONYMOUS = 0x20
MAP_FIXED_NOREPLACE = 0x100000
WORD_SIZE = ctypes.sizeof(ctypes.c_long)
WORD_MASK = (1 << (WORD_SIZE * 8)) - 1
PENDING_SIGNALS: dict[int, list[int]] = {}

PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):(f32bits|f32|u32|i32|u64|hex)\}")


def fail(message: str, code: int = 1) -> NoReturn:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(code)


def f32_bits(value: float) -> int:
    return struct.unpack("<I", struct.pack("<f", value))[0]


def require_int(value: Any, label: str, *, minimum: int | None = None) -> int:
    if type(value) is not int:
        raise ValueError(f"{label}: expected an integer")
    if minimum is not None and value < minimum:
        raise ValueError(f"{label}: must be at least {minimum}")
    return value


def reject_unknown_fields(table: dict[str, Any], allowed: set[str], label: str) -> None:
    unknown = set(table) - allowed
    if unknown:
        raise ValueError(f"{label}: unknown field(s): {', '.join(sorted(unknown))}")


def parse_float(value: Any, label: str) -> float:
    """Parse a finite numeric value without treating booleans as integers."""
    if isinstance(value, bool):
        raise ValueError(f"{label}: expected a floating-point number, not a boolean")
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label}: expected a floating-point number") from exc
    if not math.isfinite(result):
        raise ValueError(f"{label}: value must be finite")
    return result


def parse_pattern(text: str) -> tuple[bytes, bytes]:
    """Parse byte signatures, supporting ?? wildcards and nibble wildcards."""
    values = bytearray()
    masks = bytearray()
    for token in text.replace(",", " ").split():
        if len(token) != 2:
            raise ValueError(f"invalid pattern token {token!r}; expected two hex/wildcard chars")
        value = mask = 0
        for shift, char in ((4, token[0]), (0, token[1])):
            if char == "?":
                continue
            try:
                nibble = int(char, 16)
            except ValueError:
                raise ValueError(f"invalid pattern token {token!r}")
            value |= nibble << shift
            mask |= 0xF << shift
        values.append(value)
        masks.append(mask)
    if not values:
        raise ValueError("empty byte pattern")
    return bytes(values), bytes(masks)


def find_pattern(data: bytes, pattern: bytes, mask: bytes) -> list[int]:
    hits: list[int] = []
    plen = len(pattern)
    for offset in range(0, len(data) - plen + 1):
        if all((data[offset + i] & mask[i]) == (pattern[i] & mask[i]) for i in range(plen)):
            hits.append(offset)
    return hits


def parse_hex_template(text: str, variables: dict[str, Any]) -> bytes:
    """Parse raw hex bytes with typed value placeholders."""
    rendered = render_template(text, variables)
    try:
        return bytes.fromhex(rendered)
    except ValueError as exc:
        raise ValueError(f"invalid hex byte template: {exc}") from exc


def render_template(text: str, variables: dict[str, Any]) -> str:
    def replace(match: re.Match[str]) -> str:
        name, fmt = match.groups()
        if name not in variables:
            raise ValueError(f"unknown patch parameter {name!r}")
        value = variables[name]
        if fmt == "f32bits":
            return f"0x{f32_bits(float(value)):08x}"
        if fmt == "f32":
            return repr(float(value))
        if fmt == "u32":
            return f"0x{int(value) & 0xffffffff:x}"
        if fmt == "i32":
            return str(int(value))
        if fmt == "u64":
            return f"0x{int(value) & 0xffffffffffffffff:x}"
        if fmt == "hex":
            return str(value)
        raise AssertionError(fmt)
    return PLACEHOLDER_RE.sub(replace, text)


def resolve_parameters(patch: dict[str, Any], overrides: dict[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, spec in patch.get("parameters", {}).items():
        kind = spec.get("type", "float")
        raw: Any = spec.get("default")
        override = overrides.get(f"{patch['patch']['id']}.{name}")
        if override is not None:
            raw = override
        if raw is None:
            raise ValueError(f"parameter {name!r} has no default")
        if kind == "float":
            value = parse_float(raw, f"{patch['patch']['id']}.{name}")
            low = float(spec.get("min", -sys.float_info.max))
            high = float(spec.get("max", sys.float_info.max))
            if not math.isfinite(low) or not math.isfinite(high) or low > high:
                raise ValueError(f"parameter {name!r}: invalid bounds [{low}, {high}]")
            if not low <= value <= high:
                raise ValueError(f"parameter {name!r} must be between {low} and {high}")
            result[name] = value
        elif kind == "int":
            value = int(raw, 0) if isinstance(raw, str) else require_int(raw, f"parameter {name!r}")
            low = require_int(spec.get("min", -(1 << 31)), f"parameter {name!r} min")
            high = require_int(spec.get("max", (1 << 31) - 1), f"parameter {name!r} max")
            if low > high:
                raise ValueError(f"parameter {name!r} has invalid bounds [{low}, {high}]")
            if not low <= value <= high:
                raise ValueError(f"parameter {name!r} must be between {low} and {high}")
            result[name] = value
        elif kind == "bool":
            if isinstance(raw, bool):
                result[name] = raw
            elif str(raw).lower() in ("true", "1", "yes", "on"):
                result[name] = True
            elif str(raw).lower() in ("false", "0", "no", "off"):
                result[name] = False
            else:
                raise ValueError(f"parameter {name!r} must be boolean")
        elif kind == "string":
            result[name] = str(raw)
        else:
            raise ValueError(f"unsupported parameter type {kind!r} for {name!r}")
    return result


@dataclass(frozen=True)
class LoadedPatch:
    path: Path
    document: dict[str, Any]
    parameters: dict[str, Any]
    content_sha256: str

    @property
    def patch_id(self) -> str:
        return self.document["patch"]["id"]


def load_config(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        config = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        fail(f"cannot read config {path}: {exc}")
    if not isinstance(config, dict):
        fail(f"config root must be a TOML table: {path}")
    return config


def load_patches(directory: Path, overrides: dict[str, str], config: dict[str, Any]) -> list[LoadedPatch]:
    directory.mkdir(parents=True, exist_ok=True)
    loaded: list[LoadedPatch] = []
    seen: set[str] = set()
    for path in sorted(directory.glob("*.patch")):
        try:
            raw_document = path.read_bytes()
            document = tomllib.loads(raw_document.decode("utf-8"))
            content_sha256 = hashlib.sha256(raw_document).hexdigest()
            reject_unknown_fields(document, {"patch", "parameters", "targets", "operations"}, "patch document")
            meta = document.get("patch")
            if not isinstance(meta, dict) or not isinstance(meta.get("id"), str) or not meta["id"]:
                raise ValueError("[patch].id must be a non-empty string")
            reject_unknown_fields(meta, {"id", "name", "version", "format", "enabled", "author", "description"}, "[patch]")
            require_int(meta.get("format", 1), "[patch].format", minimum=1)
            if not isinstance(meta.get("enabled", True), bool):
                raise ValueError("[patch].enabled must be a boolean")
            if meta["id"] in seen:
                raise ValueError(f"duplicate patch id {meta['id']!r}")
            seen.add(meta["id"])
            configured_patch_tables = config.get("patches", {})
            if not isinstance(configured_patch_tables, dict):
                raise ValueError("[patches] in the OSURP config must be a table")
            patch_config = configured_patch_tables.get(meta["id"], {})
            if not isinstance(patch_config, dict):
                raise ValueError(f"config section [patches.{meta['id']}] must be a table")
            if "enabled" in patch_config and not isinstance(patch_config["enabled"], bool):
                raise ValueError(f"[patches.{meta['id']}].enabled must be a boolean")
            if not patch_config.get("enabled", meta.get("enabled", True)):
                print(f"[skip] {meta['id']}: disabled in config or patch metadata")
                continue
            if int(meta.get("format", 1)) != 1:
                raise ValueError(f"unsupported patch format version {meta.get('format')!r}")
            targets = document.get("targets", [])
            operations = document.get("operations", [])
            if not isinstance(targets, list) or not isinstance(operations, list):
                raise ValueError("targets and operations must be arrays of tables")
            if not targets or not operations:
                raise ValueError("patch needs at least one [[targets]] and [[operations]] entry")
            if not all(isinstance(target, dict) for target in targets):
                raise ValueError("each [[targets]] entry must be a table")
            target_id_list = [target.get("id") for target in targets]
            if any(not isinstance(target_id, str) or not target_id for target_id in target_id_list):
                raise ValueError("target IDs must be non-empty strings")
            target_ids = set(target_id_list)
            if len(target_ids) != len(target_id_list):
                raise ValueError("target IDs must be unique")
            if not all(isinstance(operation, dict) for operation in operations):
                raise ValueError("each [[operations]] entry must be a table")
            operation_targets = {operation.get("target") for operation in operations}
            for target in targets:
                if target.get("source", "perf-map") != "perf-map":
                    raise ValueError(f"target {target['id']!r}: this build supports source='perf-map' only")
                selectors = [
                    key for key in ("method", "method_contains", "method_regex")
                    if key in target
                ]
                if len(selectors) != 1:
                    raise ValueError(f"target {target['id']!r} must define exactly one method selector")
                selector = selectors[0]
                if selector == "method":
                    if not isinstance(target["method"], str) or not target["method"]:
                        raise ValueError(f"target {target['id']!r}: method must be a non-empty string")
                elif selector == "method_contains":
                    fragments = target["method_contains"]
                    if (
                        not isinstance(fragments, list)
                        or not fragments
                        or not all(isinstance(part, str) and part for part in fragments)
                    ):
                        raise ValueError(f"target {target['id']!r}: method_contains must be a non-empty string array")
                else:
                    if not isinstance(target["method_regex"], str) or not target["method_regex"]:
                        raise ValueError(f"target {target['id']!r}: method_regex must be a non-empty string")
                    re.compile(target["method_regex"])
                selection = target.get("selection", "unique")
                if selection not in {"unique", "first", "last"}:
                    raise ValueError(
                        f"target {target['id']!r}: selection must be 'unique', 'first', or 'last'"
                    )
                dependencies = target.get("requires", [])
                if not isinstance(dependencies, list) or not all(
                    isinstance(item, str) and item for item in dependencies
                ):
                    raise ValueError(f"target {target['id']!r}: requires must be a string array")
                if len(set(dependencies)) != len(dependencies):
                    raise ValueError(f"target {target['id']!r}: requires contains duplicate IDs")
                if target["id"] in dependencies:
                    raise ValueError(f"target {target['id']!r} cannot require itself")
                reject_unknown_fields(
                    target,
                    {"id", "source", "method", "method_contains", "method_regex", "selection",
                     "requires", "min_size", "discovery_only", "prejit"},
                    f"target {target['id']!r}",
                )
                minimum_size = require_int(target.get("min_size", 1), f"target {target['id']!r} min_size", minimum=1)
                if "discovery_only" in target and not isinstance(target["discovery_only"], bool):
                    raise ValueError(f"target {target['id']!r}: discovery_only must be boolean")
                missing_dependencies = set(dependencies) - target_ids
                if missing_dependencies:
                    raise ValueError(f"target {target['id']!r} has unknown dependencies: {sorted(missing_dependencies)}")
                if target.get("discovery_only") and target["id"] in operation_targets:
                    raise ValueError(f"discovery-only target {target['id']!r} must not have operations")
                if not target.get("discovery_only") and target["id"] not in operation_targets:
                    raise ValueError(f"target {target['id']!r} has no operations; mark it discovery_only if it is a dependency")
                pre_jit = target.get("prejit", [])
                if not isinstance(pre_jit, list):
                    raise ValueError(f"target {target['id']!r}: prejit must be an array of tables")
                for spec in pre_jit:
                    if not isinstance(spec, dict) or not all(
                        isinstance(spec.get(key), str) and spec[key]
                        for key in ("assembly", "type", "method")
                    ):
                        raise ValueError(
                            f"target {target['id']!r}: each prejit entry needs assembly, type, and method strings"
                        )
                    reject_unknown_fields(spec, {"assembly", "type", "method", "kind", "parameter_types"}, f"target {target['id']!r} prejit entry")
                    if spec.get("kind", "method") not in {"method", "constructor"}:
                        raise ValueError(f"target {target['id']!r}: prejit kind must be 'method' or 'constructor'")
                    parameter_types = spec.get("parameter_types")
                    if parameter_types is not None and (
                        not isinstance(parameter_types, list)
                        or not all(isinstance(item, str) and item for item in parameter_types)
                    ):
                        raise ValueError(f"target {target['id']!r}: parameter_types must be a string array")
            # Reject dependency cycles before target discovery begins.
            dependency_graph = {target["id"]: target.get("requires", []) for target in targets}
            visited_dependencies: set[str] = set()
            visiting_dependencies: set[str] = set()

            def visit_dependency(target_id: str) -> None:
                if target_id in visited_dependencies:
                    return
                if target_id in visiting_dependencies:
                    raise ValueError(f"target dependency cycle includes {target_id!r}")
                visiting_dependencies.add(target_id)
                for dependency_id in dependency_graph[target_id]:
                    visit_dependency(dependency_id)
                visiting_dependencies.remove(target_id)
                visited_dependencies.add(target_id)

            for target_id in dependency_graph:
                visit_dependency(target_id)

            parameters = document.get("parameters", {})
            if not isinstance(parameters, dict):
                raise ValueError("[parameters] must contain named tables")
            for parameter_name, spec in parameters.items():
                if not isinstance(parameter_name, str) or not parameter_name or not isinstance(spec, dict):
                    raise ValueError("each [parameters.NAME] entry must be a named table")
                reject_unknown_fields(spec, {"type", "default", "min", "max", "description"}, f"parameter {parameter_name!r}")
            default_parameters = resolve_parameters(document, {})

            supported_operations = {
                "detour", "relative-detour", "rip-float", "rip-int",
                "replace", "nop", "write", "float", "fill", "dump", "watch",
            }
            required_fields = {
                "detour": ("pattern", "overwrite", "asm"),
                "relative-detour": ("pattern", "overwrite", "asm"),
                "rip-float": ("pattern", "value"),
                "rip-int": ("pattern", "value"),
                "replace": ("pattern", "bytes"),
                "nop": ("pattern",),
                "write": ("offset", "bytes"),
                "float": ("offset", "value"),
                "fill": ("offset", "length"),
                "dump": (),
                "watch": ("offset", "length"),
            }
            operation_ids = [operation.get("id") for operation in operations]
            if any(not isinstance(operation_id, str) or not operation_id for operation_id in operation_ids):
                raise ValueError("operation IDs must be non-empty strings")
            if len(set(operation_ids)) != len(operation_ids):
                raise ValueError("operation IDs must be unique within a patch")

            for operation in operations:
                if operation.get("target") not in target_ids:
                    raise ValueError(f"operation {operation.get('id')!r} references unknown target {operation.get('target')!r}")
                kind = operation.get("kind")
                if kind not in supported_operations:
                    raise ValueError(f"operation {operation.get('id')!r}: unsupported kind {kind!r}")
                missing = [field for field in required_fields[kind] if field not in operation]
                if missing:
                    raise ValueError(
                        f"operation {operation.get('id')!r}: missing required field(s): {', '.join(missing)}"
                    )
                operation_fields = {
                    "detour": {"pattern", "overwrite", "asm"},
                    "relative-detour": {"pattern", "overwrite", "asm"},
                    "rip-float": {"pattern", "value", "displacement_offset", "instruction_size", "expect"},
                    "rip-int": {"pattern", "value", "displacement_offset", "instruction_size", "width", "signed", "expect"},
                    "replace": {"pattern", "bytes"}, "nop": {"pattern", "length"},
                    "write": {"offset", "bytes", "expect_bytes"},
                    "float": {"offset", "value", "expect_bytes"},
                    "fill": {"offset", "length", "byte", "expect_bytes"},
                    "dump": {"offset", "length"},
                    "watch": {"offset", "length", "output", "fields", "value_type", "max_events", "ip_offset", "ip_length", "value_equals", "value_min", "value_max"},
                }
                reject_unknown_fields(
                    operation,
                    {"id", "target", "kind", "matches", "already_pattern", "already_pattern_offset"} | operation_fields[kind],
                    f"operation {operation.get('id')!r}",
                )
                matches = require_int(operation.get("matches", 1), f"operation {operation['id']!r} matches", minimum=1)
                if matches < 1:
                    raise ValueError(f"operation {operation.get('id')!r}: matches must be positive")
                pattern_bytes = None
                if "pattern" in operation:
                    if not isinstance(operation["pattern"], str):
                        raise ValueError(f"operation {operation.get('id')!r}: pattern must be a string")
                    pattern_bytes, _ = parse_pattern(operation["pattern"])
                if "already_pattern" in operation:
                    parse_pattern(operation["already_pattern"])

                if kind == "watch":
                    offset = require_int(operation["offset"], f"operation {operation['id']!r} offset", minimum=0)
                    length = require_int(operation["length"], f"operation {operation['id']!r} length", minimum=1)
                    value_type = operation.get("value_type", "bytes")
                    value_sizes = {
                        "bytes": 1, "u8": 1, "i8": 1, "u16": 2, "i16": 2,
                        "u32": 4, "i32": 4, "f32": 4, "u64": 8, "i64": 8, "f64": 8,
                    }
                    if value_type not in value_sizes:
                        raise ValueError(f"operation {operation['id']!r}: unsupported value_type {value_type!r}")
                    if value_type != "bytes" and length < value_sizes[value_type]:
                        raise ValueError(f"operation {operation['id']!r}: length is too short for value_type {value_type!r}")
                    if value_type == "bytes":
                        if any(key in operation for key in ("value_min", "value_max")):
                            raise ValueError(f"operation {operation['id']!r}: numeric filters require a numeric value_type")
                        if "value_equals" in operation:
                            if not isinstance(operation["value_equals"], str):
                                raise ValueError(f"operation {operation['id']!r}: bytes value_equals must be a hex string")
                            try:
                                expected_bytes = bytes.fromhex(operation["value_equals"])
                            except ValueError as exc:
                                raise ValueError(f"operation {operation['id']!r}: value_equals is not valid hex") from exc
                            if not 1 <= len(expected_bytes) <= min(length, 8):
                                raise ValueError(
                                    f"operation {operation['id']!r}: bytes value_equals must contain "
                                    f"1 to {min(length, 8)} bytes"
                                )
                    else:
                        is_float = value_type in {"f32", "f64"}
                        for key in ("value_equals", "value_min", "value_max"):
                            if key not in operation:
                                continue
                            if is_float:
                                operation[key] = parse_float(operation[key], f"operation {operation['id']!r} {key}")
                            else:
                                operation[key] = require_int(operation[key], f"operation {operation['id']!r} {key}")
                        if "value_min" in operation and "value_max" in operation and operation["value_min"] > operation["value_max"]:
                            raise ValueError(f"operation {operation['id']!r}: value_min exceeds value_max")
                    fields = operation.get("fields", [
                        "timestamp_ns", "perf_time_ns", "pid", "tid", "ip",
                        "address", "watch_address", "watch_size", "value_hex",
                        "value", "value_after_hex", "value_after", "value_snapshot_hex",
                        "value_snapshot", "value_type", "access", "watch_id",
                    ])
                    if not isinstance(fields, list) or not fields or not all(field in {
                        "timestamp_ns", "perf_time_ns", "pid", "tid", "ip", "address",
                        "watch_address", "watch_size", "value_hex", "value", "value_after_hex", "value_after",
                        "value_snapshot_hex", "value_snapshot", "value_type", "access", "watch_id",
                    } for field in fields):
                        raise ValueError(f"operation {operation['id']!r}: fields contains an unsupported field")
                    if len(set(fields)) != len(fields):
                        raise ValueError(f"operation {operation['id']!r}: fields must not contain duplicates")
                    if "output" in operation and (
                        not isinstance(operation["output"], str)
                        or not operation["output"]
                        or operation["output"].startswith("~")
                    ):
                        raise ValueError(
                            f"operation {operation['id']!r}: output must be an absolute or patch-relative path "
                            "without shell-style ~ expansion"
                        )
                    require_int(operation.get("max_events", 0), f"operation {operation['id']!r} max_events", minimum=0)
                    if ("ip_offset" in operation) != ("ip_length" in operation):
                        raise ValueError(f"operation {operation['id']!r}: ip_offset and ip_length must be specified together")
                    if "ip_offset" in operation:
                        require_int(operation["ip_offset"], f"operation {operation['id']!r} ip_offset", minimum=0)
                        require_int(operation["ip_length"], f"operation {operation['id']!r} ip_length", minimum=1)

                elif kind in {"detour", "relative-detour"}:
                    overwrite = require_int(operation["overwrite"], f"operation {operation['id']!r} overwrite", minimum=1)
                    minimum_overwrite = len(absolute_jump(0)) if kind == "detour" else 5
                    if overwrite < minimum_overwrite:
                        raise ValueError(
                            f"operation {operation['id']!r}: overwrite must be at least {minimum_overwrite}"
                        )
                    if pattern_bytes is None or len(pattern_bytes) < overwrite:
                        raise ValueError(
                            f"operation {operation['id']!r}: signature must cover the entire overwritten span"
                        )
                    assemble_x64(operation["asm"], default_parameters)

                elif kind == "replace":
                    replacement = parse_hex_template(operation["bytes"], default_parameters)
                    if pattern_bytes is None or len(replacement) != len(pattern_bytes):
                        raise ValueError(
                            f"operation {operation['id']!r}: replacement must match the signature length"
                        )

                elif kind == "write":
                    parse_hex_template(operation["bytes"], default_parameters)

                elif kind == "float":
                    value_ref = operation["value"]
                    value = default_parameters[value_ref] if isinstance(value_ref, str) and value_ref in default_parameters else value_ref
                    value = parse_float(value, f"operation {operation['id']!r} value")
                    f32_bits(value)

                elif kind == "fill":
                    require_int(operation["length"], f"operation {operation['id']!r} length", minimum=1)
                    fill_byte = require_int(operation.get("byte", 0x90), f"operation {operation['id']!r} byte")
                    if not 0 <= fill_byte <= 0xFF:
                        raise ValueError(f"operation {operation['id']!r}: byte must be between 0 and 255")

                elif kind == "nop":
                    length = require_int(operation.get("length", len(pattern_bytes or b"")), f"operation {operation['id']!r} length", minimum=1)
                    if length <= 0 or pattern_bytes is None or length > len(pattern_bytes):
                        raise ValueError(
                            f"operation {operation['id']!r}: NOP length must be positive and covered by its signature"
                        )

                elif kind in {"rip-float", "rip-int"}:
                    displacement_offset = require_int(operation.get("displacement_offset", 4), f"operation {operation['id']!r} displacement_offset", minimum=0)
                    instruction_size = require_int(operation.get("instruction_size", 8), f"operation {operation['id']!r} instruction_size", minimum=1)
                    if (
                        displacement_offset < 0
                        or instruction_size < displacement_offset + 4
                        or pattern_bytes is None
                        or instruction_size > len(pattern_bytes)
                    ):
                        raise ValueError(
                            f"operation {operation['id']!r}: signature must cover the complete RIP-relative instruction"
                        )
                    value_ref = operation["value"]
                    value = default_parameters[value_ref] if isinstance(value_ref, str) and value_ref in default_parameters else value_ref
                    if kind == "rip-float":
                        f32_bits(parse_float(value, f"operation {operation['id']!r} value"))
                    else:
                        width = require_int(operation.get("width", 4), f"operation {operation['id']!r} width")
                        if width not in {1, 2, 4, 8}:
                            raise ValueError(f"operation {operation['id']!r}: width must be 1, 2, 4, or 8")
                        parsed_integer = int(value, 0) if isinstance(value, str) else require_int(value, f"operation {operation['id']!r} value")
                        signed = operation.get("signed", False)
                        if not isinstance(signed, bool):
                            raise ValueError(f"operation {operation['id']!r}: signed must be a boolean")
                        parsed_integer.to_bytes(width, "little", signed=signed)

                if "expect" in operation:
                    expectations = operation["expect"]
                    if not isinstance(expectations, list):
                        raise ValueError(f"operation {operation['id']!r}: expect must be an array")
                    if kind == "rip-float":
                        for expected in expectations:
                            parsed = parse_float(expected, f"operation {operation['id']!r} expectation")
                            try:
                                struct.pack("<f", parsed)
                            except (OverflowError, struct.error) as exc:
                                raise ValueError(f"operation {operation['id']!r}: expectation is outside float32 range") from exc
                    elif kind == "rip-int":
                        for expected in expectations:
                            parsed = int(expected, 0) if isinstance(expected, str) else require_int(
                                expected, f"operation {operation['id']!r} expectation"
                            )
                            try:
                                parsed.to_bytes(width, "little", signed=signed)
                            except OverflowError as exc:
                                raise ValueError(
                                    f"operation {operation['id']!r}: expectation {expected!r} is outside "
                                    f"the {width * 8}-bit {'signed' if signed else 'unsigned'} range"
                                ) from exc
                if "already_pattern_offset" in operation:
                    require_int(operation["already_pattern_offset"], f"operation {operation['id']!r} already_pattern_offset", minimum=0)
                if "expect_bytes" in operation:
                    if not isinstance(operation["expect_bytes"], str):
                        raise ValueError(f"operation {operation['id']!r}: expect_bytes must be a hex string")
                    try:
                        expected_bytes = bytes.fromhex(operation["expect_bytes"])
                    except ValueError as exc:
                        raise ValueError(f"operation {operation['id']!r}: invalid expect_bytes: {exc}") from exc
                    if kind == "write":
                        expected_length = len(parse_hex_template(operation["bytes"], default_parameters))
                    elif kind == "float":
                        expected_length = 4
                    elif kind == "fill":
                        expected_length = operation["length"]
                    else:
                        raise ValueError(f"operation {operation['id']!r}: expect_bytes is only valid for write, float, and fill")
                    if len(expected_bytes) != expected_length:
                        raise ValueError(
                            f"operation {operation['id']!r}: expect_bytes has {len(expected_bytes)} bytes; "
                            f"expected {expected_length}"
                        )
                if kind in {"write", "float", "fill"} or (kind == "dump" and "offset" in operation):
                    require_int(operation["offset"], f"operation {operation['id']!r} offset", minimum=0)
                if kind == "dump" and "length" in operation:
                    require_int(operation["length"], f"operation {operation['id']!r} length", minimum=1)
            unknown_config = set(patch_config) - {"enabled"} - set(parameters)
            if unknown_config:
                raise ValueError(f"unknown config parameter(s): {', '.join(sorted(unknown_config))}")
            merged_overrides = {f"{meta['id']}.{key}": str(value) for key, value in patch_config.items() if key != "enabled"}
            merged_overrides.update(overrides)
            params = resolve_parameters(document, merged_overrides)
            loaded.append(LoadedPatch(path, document, params, content_sha256))
            print(f"[load] {meta['id']} v{meta.get('version', '0')}: {path.name} ({len(targets)} targets, {len(operations)} operations)")
            if params:
                rendered = ", ".join(
                    f"{name}={value:.3f}" if isinstance(value, float) else f"{name}={value}"
                    for name, value in params.items()
                )
                print(f"[parameters] {meta['id']}: {rendered}")
        except Exception as exc:
            fail(f"invalid patch {path.name}: {exc}")
    configured_patches = config.get("patches", {})
    if not isinstance(configured_patches, dict):
        fail("[patches] in the OSURP config must be a table")
    unknown_patches = set(configured_patches) - seen
    if unknown_patches:
        fail("configuration references unknown patch IDs: " + ", ".join(sorted(unknown_patches)))

    known_parameters = {
        f"{patch_id}.{name}"
        for patch_path in directory.glob("*.patch")
        for patch_document in [tomllib.loads(patch_path.read_text(encoding="utf-8"))]
        for patch_id in [patch_document.get("patch", {}).get("id")]
        if isinstance(patch_id, str)
        for name in patch_document.get("parameters", {})
    }
    unknown_overrides = set(overrides) - known_parameters
    if unknown_overrides:
        fail("unknown patch parameter override(s): " + ", ".join(sorted(unknown_overrides)))
    return loaded


def resolve_launch_command(command: str | list[str], working_directory: Path | None = None) -> tuple[list[str], Path]:
    """Resolve a configured argv without invoking a shell."""
    if isinstance(command, str):
        argv = shlex.split(command)
    elif isinstance(command, list) and all(isinstance(item, str) for item in command):
        argv = list(command)
    else:
        raise ValueError("general.command must be a command string or an array of strings")
    if not argv:
        raise ValueError("general.command cannot be empty")

    cwd = (working_directory or Path.cwd()).expanduser().resolve()
    if not cwd.is_dir():
        raise ValueError(f"working directory does not exist: {cwd}")

    executable = Path(argv[0]).expanduser()
    if executable.is_absolute():
        resolved = executable.resolve()
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise ValueError(f"command is not an executable file: {resolved}")
        argv[0] = str(resolved)
    elif "/" in argv[0]:
        resolved = (cwd / executable).resolve()
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise ValueError(f"command is not an executable file relative to {cwd}: {resolved}")
        argv[0] = str(resolved)
    else:
        located = shutil.which(argv[0])
        if located is None:
            raise ValueError(f"executable was not found on PATH: {argv[0]}")
        argv[0] = located
    return argv, cwd


def create_prejit_plan_file(patches: list[LoadedPatch]) -> Path:
    """Materialize patch-declared reflection pre-JIT targets for the startup hook."""
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for patch in patches:
        for target in patch.document.get("targets", []):
            for spec in target.get("prejit", []):
                entry = {
                    "assembly": spec["assembly"],
                    "type": spec["type"],
                    "method": spec["method"],
                    "kind": spec.get("kind", "method"),
                    "parameter_types": spec.get("parameter_types"),
                }
                identity = json.dumps(entry, sort_keys=True, separators=(",", ":"))
                if identity not in seen:
                    seen.add(identity)
                    entries.append(entry)

    descriptor, filename = tempfile.mkstemp(prefix="osurp-prejit-plan-", suffix=".json")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(entries, stream, separators=(",", ":"))
    except Exception:
        Path(filename).unlink(missing_ok=True)
        raise
    return Path(filename)


def ensure_startup_hook() -> Path:
    """Build the CLR startup hook which pre-JITs patch targets before gameplay."""
    project = BASE_DIR / "prejit" / "OSURP.PreJit.csproj"
    output = BASE_DIR / "prejit" / "out"
    assembly = output / "OSURP.PreJit.dll"
    sources = [project, *project.parent.glob("*.cs")]
    newest_source = max((p.stat().st_mtime_ns for p in sources if p.exists()), default=0)
    if assembly.is_file() and assembly.stat().st_mtime_ns >= newest_source:
        return assembly.resolve()

    dotnet = shutil.which("dotnet")
    if dotnet is None:
        fail("OSURP's pre-JIT hook needs the .NET SDK compatible with the target CoreCLR runtime.")
    print("[build] Compiling OSURP pre-JIT startup hook...")
    result = subprocess.run(
        [dotnet, "build", str(project), "--configuration", "Release", "--output", str(output), "--nologo"],
        text=True, capture_output=True,
    )
    if result.stdout:
        print(result.stdout.rstrip())
    if result.returncode != 0:
        if result.stderr:
            print(result.stderr.rstrip(), file=sys.stderr)
        fail(f"failed to build startup hook (dotnet exit {result.returncode})")
    if not assembly.is_file():
        fail(f"startup hook build succeeded but did not produce {assembly}")
    return assembly.resolve()

 

def ensure_native_profiler() -> Path:
    """Build the native CoreCLR profiler that re-enables managed startup hooks."""
    project_dir = BASE_DIR / "prejit" / "native"
    build_script = project_dir / "build.sh"
    library = project_dir / "out" / "libOSURP.Profiler.so"
    sources = [
        build_script,
        project_dir / "profiler.cpp",
        project_dir / "fetch_profiler_sdk.py",
    ]
    newest_source = max((p.stat().st_mtime_ns for p in sources if p.exists()), default=0)
    if library.is_file() and library.stat().st_mtime_ns >= newest_source:
        return library.resolve()

    if not build_script.is_file():
        fail(f"native profiler build script is missing: {build_script}")
    if shutil.which("bash") is None:
        fail("OSURP's native profiler requires bash.")
    print("[build] Compiling OSURP native CoreCLR profiler...")
    result = subprocess.run(
        ["bash", str(build_script)],
        text=True,
        capture_output=True,
    )
    if result.stdout:
        print(result.stdout.rstrip())
    if result.returncode != 0:
        if result.stderr:
            print(result.stderr.rstrip(), file=sys.stderr)
        fail(f"failed to build native profiler (exit {result.returncode})")
    if not library.is_file():
        fail(f"native profiler build succeeded but did not produce {library}")
    return library.resolve()


def read_process_environment(pid: int) -> dict[str, str]:
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return {}
    result: dict[str, str] = {}
    for item in raw.split(bytes([0])):
        if b"=" not in item:
            continue
        key, value = item.split(b"=", 1)
        result[key.decode(errors="replace")] = value.decode(errors="replace")
    return result


def find_instrumented_runtime_processes(startup_hook: Path, native_profiler: Path) -> list[int]:
    """Find CoreCLR processes configured with this OSURP profiler and startup hook."""
    expected_profiler = str(native_profiler.resolve())
    expected_hook = str(startup_hook.resolve())
    found: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            maps = Path(f"/proc/{pid}/maps").read_text(errors="replace")
        except OSError:
            continue
        if "libcoreclr.so" not in maps:
            continue
        env = read_process_environment(pid)
        hook_paths = env.get("DOTNET_STARTUP_HOOKS", "").split(os.pathsep)
        if (
            env.get("CORECLR_PROFILER") == PROFILER_CLSID
            and env.get("CORECLR_PROFILER_PATH_64") == expected_profiler
            and expected_hook in hook_paths
        ):
            found.append(pid)
    return sorted(found)


def find_session_runtime_processes(session_id: str) -> list[int]:
    """Find live CoreCLR processes carrying a specific OSURP launch session."""
    found: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if read_process_environment(pid).get("OSURP_SESSION_ID") != session_id:
            continue
        try:
            maps = Path(f"/proc/{pid}/maps").read_text(errors="replace")
        except OSError:
            continue
        if "libcoreclr.so" in maps:
            found.append(pid)
    return sorted(found)


def process_has_osurp_environment(
    pid: int, startup_hook: Path, native_profiler: Path,
) -> tuple[bool, str]:
    env = read_process_environment(pid)
    required = {
        "DOTNET_PerfMapEnabled": "3",
        "DOTNET_TieredCompilation": "0",
        "DOTNET_ReadyToRun": "0",
        "CORECLR_ENABLE_PROFILING": "1",
        "CORECLR_PROFILER": PROFILER_CLSID,
    }
    for key, expected in required.items():
        if env.get(key) != expected:
            return False, f"{key} is not set to {expected}"

    if not env.get("OSURP_SESSION_ID"):
        return False, "OSURP session identifier is missing"

    profiler_path = str(native_profiler.resolve())
    if env.get("CORECLR_PROFILER_PATH_64") != profiler_path:
        return False, "OSURP native CoreCLR profiler is not configured"
    hook_paths = env.get("DOTNET_STARTUP_HOOKS", "").split(os.pathsep)
    if str(startup_hook.resolve()) not in hook_paths:
        return False, "OSURP managed pre-JIT startup hook is not configured"
    profiler_ready = Path(f"/tmp/osurp-profiler-{pid}.ready")
    if not profiler_ready.is_file():
        return False, f"native profiler has not enabled startup hooks ({profiler_ready} is missing)"

    perf_map = Path(f"/tmp/perf-{pid}.map")
    if not perf_map.is_file():
        return False, f"{perf_map} does not exist (JIT perf maps are not enabled for this process)"
    return True, "instrumented"


def authenticate_sudo() -> None:
    """Request credentials before launch/attach, then use sudo -n for every patch."""
    if os.geteuid() == 0:
        return
    if shutil.which("sudo") is None:
        fail("sudo is required for ptrace and remote memory patching")
    print("[sudo] Authenticate now; OSURP will keep the sudo ticket alive while patching.")
    result = subprocess.run(["sudo", "-v"])
    if result.returncode != 0:
        fail("sudo authentication failed")


def refresh_sudo_ticket() -> None:
    if os.geteuid() != 0:
        result = subprocess.run(["sudo", "-n", "-v"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode != 0:
            fail("sudo authentication expired; close the target process and restart OSURP")


def parse_perf_map(path: Path) -> list[tuple[int, int, str]]:
    result: list[tuple[int, int, str]] = []
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return result
    for line in lines:
        fields = line.split(maxsplit=2)
        if len(fields) != 3:
            continue
        try:
            address, size = int(fields[0], 16), int(fields[1], 16)
        except ValueError:
            continue
        result.append((address, size, fields[2]))
    return result


def process_stat_fields(pid: int) -> list[str]:
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    closing = stat.rfind(")")
    if closing < 0:
        raise RuntimeError(f"malformed /proc/{pid}/stat")
    return stat[closing + 2:].split()


def process_start_time(pid: int) -> int:
    """Return Linux /proc starttime, robust to spaces and parentheses in comm."""
    fields = process_stat_fields(pid)
    if len(fields) <= 19:
        raise RuntimeError(f"incomplete /proc/{pid}/stat")
    return int(fields[19])


def verify_process_identity(pid: int, expected_start_time: int, expected_session: str) -> None:
    if process_start_time(pid) != expected_start_time:
        raise ProcessLookupError(f"PID {pid} was reused after target discovery")
    actual_session = read_process_environment(pid).get("OSURP_SESSION_ID")
    if not expected_session or actual_session != expected_session:
        raise PermissionError(f"PID {pid} does not belong to the expected OSURP session")


def process_mappings(pid: int) -> list[tuple[int, int, str, str]]:
    mappings: list[tuple[int, int, str, str]] = []
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) < 2:
            continue
        try:
            start, end = (int(value, 16) for value in fields[0].split("-", 1))
        except ValueError:
            continue
        mappings.append((start, end, fields[1], fields[5] if len(fields) > 5 else ""))
    return mappings


def address_is_mapped(pid: int, address: int, size: int = 1) -> bool:
    try:
        for start, end, perms, _ in process_mappings(pid):
            if "r" in perms and "x" in perms and start <= address and address + size <= end:
                return True
    except OSError:
        return False
    return False


def target_matches(target: dict[str, Any], name: str) -> bool:
    if target.get("method_contains"):
        return all(fragment in name for fragment in target["method_contains"])
    if target.get("method_regex"):
        return re.search(target["method_regex"], name) is not None
    if target.get("method"):
        return target["method"] in name
    raise ValueError(f"target {target.get('id')!r} needs method, method_contains, or method_regex")


def find_target_entries(
    session_id: str, started_ns: int, targets: list[tuple[str, dict[str, Any]]]
) -> dict[str, tuple[int, int, int, int, Path, str]]:
    """Find targets and bind each address to the process identity observed at discovery."""
    found: dict[str, tuple[int, int, int, int, Path, str]] = {}
    for path in Path("/tmp").glob("perf-*.map"):
        try:
            stat = path.stat()
            if stat.st_mtime_ns < started_ns:
                continue
        except OSError:
            continue
        match = re.fullmatch(r"perf-(\d+)\.map", path.name)
        if not match:
            continue
        pid = int(match.group(1))
        try:
            if read_process_environment(pid).get("OSURP_SESSION_ID") != session_id:
                continue
            discovered_start_time = process_start_time(pid)
        except (OSError, ValueError, RuntimeError):
            continue
        entries = parse_perf_map(path)
        for patch_id, target in targets:
            target_id = target["id"]
            key = f"{patch_id}/{target_id}"
            matches = [entry for entry in entries if target_matches(target, entry[2])]
            matches = [
                entry for entry in matches
                if entry[1] >= int(target.get("min_size", 1))
                and address_is_mapped(pid, entry[0], entry[1])
            ]
            matches = list({(address, size, name): (address, size, name) for address, size, name in matches}.values())
            if matches:
                if key in found:
                    previous_pid = found[key][0]
                    raise RuntimeError(
                        f"target {key!r} was found in multiple CoreCLR processes "
                        f"(PIDs {previous_pid} and {pid}); OSURP requires one target runtime per launch session"
                    )
                selection = target.get("selection", "unique")
                if selection == "unique" and len(matches) != 1:
                    candidates = ", ".join(
                        f"0x{address:x}+0x{size:x} {name[:100]}"
                        for address, size, name in matches[:5]
                    )
                    raise RuntimeError(
                        f"target {key!r} is ambiguous ({len(matches)} matches); "
                        "set selection='first' or 'last' in the target definition. "
                        f"Candidates: {candidates}"
                    )
                selected = matches[0] if selection == "first" else matches[-1]
                address, size, name = selected
                found[key] = (pid, discovered_start_time, address, size, path, name)
    return found


def diagnose_unresolved_targets(
    session_id: str,
    started_ns: int,
    targets: list[tuple[str, dict[str, Any]]],
    resolved_keys: set[str],
) -> None:
    """Explain why unresolved methods did not pass perf-map discovery."""
    entries: list[tuple[int, int, int, str]] = []
    for path in Path("/tmp").glob("perf-*.map"):
        match = re.fullmatch(r"perf-(\d+)\.map", path.name)
        if not match:
            continue
        try:
            if path.stat().st_mtime_ns < started_ns:
                continue
        except OSError:
            continue
        pid = int(match.group(1))
        if not Path(f"/proc/{pid}").exists() or read_process_environment(pid).get("OSURP_SESSION_ID") != session_id:
            continue
        entries.extend((pid, address, size, name) for address, size, name in parse_perf_map(path))

    for patch_id, target in targets:
        key = f"{patch_id}/{target['id']}"
        if key in resolved_keys:
            continue
        minimum = int(target.get("min_size", 1))
        matching = [entry for entry in entries if target_matches(target, entry[3])]
        print(
            f"[diagnostic] {key}: {len(matching)} name match(es), "
            f"minimum size 0x{minimum:x}, selection={target.get('selection', 'unique')}"
        )
        if matching:
            for pid, address, size, name in matching[:4]:
                mapped = address_is_mapped(pid, address, size)
                reason = "eligible" if size >= minimum and mapped else (
                    f"too-small (0x{size:x})" if size < minimum else "address-not-mapped"
                )
                print(f"  [{reason}] PID {pid} 0x{address:x}+0x{size:x}: {name[:220]}")
        else:
            for fragment in target.get("method_contains", []):
                partial = [entry for entry in entries if fragment in entry[3]]
                print(f"  fragment {fragment!r}: {len(partial)} occurrence(s)")
                for pid, address, size, name in partial[:2]:
                    print(f"    PID {pid} 0x{address:x}+0x{size:x}: {name[:220]}")


# --------------------------- ptrace backend -------------------------------
class UserRegsStruct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong), ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong), ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong), ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong), ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong), ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong), ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong), ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong), ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong), ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong), ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong), ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong), ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong), ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]


def get_libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    return libc


def ptrace_call(libc, request: int, tid: int, address: int = 0, data: int = 0) -> int:
    ctypes.set_errno(0)
    result = libc.ptrace(request, tid, ctypes.c_void_p(address), ctypes.c_void_p(data & WORD_MASK))
    error = ctypes.get_errno()
    if result == -1 and error:
        raise OSError(error, os.strerror(error), f"ptrace(request={request}, tid={tid}, addr=0x{address:x})")
    return int(result) & WORD_MASK


def ptrace_pointer(libc, request: int, tid: int, address: int, pointer) -> int:
    ctypes.set_errno(0)
    result = libc.ptrace(request, tid, ctypes.c_void_p(address), pointer)
    error = ctypes.get_errno()
    if result == -1 and error:
        raise OSError(error, os.strerror(error), f"ptrace(request={request}, tid={tid}, addr=0x{address:x})")
    return int(result) & WORD_MASK


def wait_for_stop(tid: int) -> int:
    while True:
        waited, status = os.waitpid(tid, PTRACE_WALL)
        if waited != tid:
            raise RuntimeError(f"waitpid returned {waited}, expected {tid}")
        if os.WIFSTOPPED(status):
            return os.WSTOPSIG(status)
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            raise ProcessLookupError(f"thread {tid} exited while being traced")


def list_tids(pid: int) -> set[int]:
    try:
        return {int(p.name) for p in Path(f"/proc/{pid}/task").iterdir() if p.name.isdigit()}
    except OSError:
        return set()


def request_process_stop(libc, pid: int, tids: list[int]) -> list[str]:
    """Stop the process, falling back to thread-directed SIGSTOP delivery."""
    try:
        os.kill(pid, signal.SIGSTOP)
        return []
    except ProcessLookupError:
        return []
    except OSError as process_error:
        errors = [f"process-wide SIGSTOP: {process_error}"]
    for tid in tids:
        try:
            queue_thread_signal(libc, pid, tid, signal.SIGSTOP)
        except OSError as exc:
            if exc.errno not in (errno.ESRCH, errno.ECHILD):
                errors.append(f"TID {tid} SIGSTOP: {exc}")
    return errors


def queue_thread_signal(libc, pid: int, tid: int, sig: int) -> None:
    """Queue a signal for one Linux thread after it has been detached."""
    # SYS_tgkill is stable on the only supported architecture (Linux x86-64).
    ctypes.set_errno(0)
    result = libc.syscall(234, pid, tid, sig)
    error = ctypes.get_errno()
    if result == -1:
        raise OSError(error, os.strerror(error), f"tgkill(pid={pid}, tid={tid}, signal={sig})")


def detach_all(
    libc, tids: list[int], signal_to_deliver: int | None = None, *, pid: int | None = None
) -> list[str]:
    """Detach traced threads, redeliver interrupted signals, and report every failure.

    PTRACE_DETACH can inject one signal. Additional interrupted signals are
    queued thread-directed immediately after a successful detach.
    """
    errors: list[str] = []
    for tid in reversed(tids):
        pending = PENDING_SIGNALS.get(tid, [])
        deliver = pending[0] if signal_to_deliver is None and pending else (
            0 if signal_to_deliver is None else signal_to_deliver
        )
        detached_task_start = None
        if signal_to_deliver is None and len(pending) > 1:
            try:
                detached_task_start = process_start_time(tid)
            except (OSError, ValueError, RuntimeError) as exc:
                if isinstance(exc, ProcessLookupError) or (
                    isinstance(exc, OSError) and exc.errno == errno.ENOENT
                ):
                    PENDING_SIGNALS.pop(tid, None)
                else:
                    errors.append(f"TID {tid}: cannot verify identity before queued signal redelivery: {exc}")
                continue
        try:
            ptrace_call(libc, PTRACE_DETACH, tid, data=deliver)
        except OSError as exc:
            if exc.errno in (errno.ESRCH, errno.ECHILD):
                # The traced task no longer exists. Never let its signals leak
                # into a future task if Linux later reuses this TID.
                PENDING_SIGNALS.pop(tid, None)
            else:
                errors.append(f"TID {tid}: {exc}")
            continue

        PENDING_SIGNALS.pop(tid, None)
        if signal_to_deliver is not None or len(pending) <= 1:
            continue
        if pid is None:
            errors.append(f"TID {tid}: cannot redeliver queued signals without the process ID")
            continue
        if detached_task_start is not None:
            try:
                if process_start_time(tid) != detached_task_start:
                    errors.append(f"TID {tid}: task identity changed after detach; queued signals were not sent")
                    continue
            except (OSError, ValueError, RuntimeError):
                # The original task exited after detach; do not risk signaling
                # a newly-created task that reused its numeric TID.
                continue
        for queued_signal in pending[1:]:
            try:
                queue_thread_signal(libc, pid, tid, queued_signal)
            except OSError as exc:
                if exc.errno not in (errno.ESRCH, errno.ECHILD):
                    errors.append(f"TID {tid} signal {queued_signal}: {exc}")
    return errors


def attach_all_threads(libc, pid: int) -> list[int]:
    attached: list[int] = []
    attached_set: set[int] = set()
    stable = 0
    deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline:
            pending = sorted(list_tids(pid) - attached_set)
            if not pending and not attached_set:
                raise ProcessLookupError(f"process {pid} has no threads")
            for tid in pending:
                try:
                    ptrace_call(libc, PTRACE_ATTACH, tid)
                    # Track immediately: wait_for_stop can fail after ATTACH
                    # has succeeded, and cleanup must still detach this TID.
                    attached.append(tid)
                    attached_set.add(tid)
                    wait_for_stop(tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        continue
                    raise
                except ChildProcessError:
                    continue
            current = list_tids(pid)
            if current and current.issubset(attached_set):
                stable += 1
                if stable >= 2:
                    return attached
            else:
                stable = 0
            time.sleep(0.02)
        raise TimeoutError("could not stop all target threads within 15 seconds")
    except Exception as original_error:
        detach_errors = detach_all(libc, attached, pid=pid)
        if detach_errors:
            # No memory transaction has started. Retry transient detach errors
            # before stopping the process; a successful retry must leave a
            # previously running target running.
            retry_errors = detach_all(libc, attached, pid=pid)
            if retry_errors:
                stop_errors = request_process_stop(libc, pid, attached)
                final_errors = detach_all(
                    libc, attached, signal_to_deliver=signal.SIGSTOP, pid=pid
                )
                if final_errors:
                    details = "; ".join(detach_errors + retry_errors + stop_errors + final_errors)
                    raise RuntimeError(
                        f"failed to detach partially attached target threads; target left stopped: {details}"
                    ) from original_error
                details = "; ".join(detach_errors + retry_errors + stop_errors)
                raise RuntimeError(
                    f"attach cleanup required a process stop; target left stopped: {details}"
                ) from original_error
        raise


def peek_word(libc, tid: int, address: int) -> int:
    return ptrace_call(libc, PTRACE_PEEKDATA, tid, address)


def read_remote(libc, tid: int, address: int, length: int) -> bytes:
    if length <= 0:
        return b""
    first = address & ~(WORD_SIZE - 1)
    last = (address + length + WORD_SIZE - 1) & ~(WORD_SIZE - 1)
    data = bytearray()
    for cursor in range(first, last, WORD_SIZE):
        data.extend(peek_word(libc, tid, cursor).to_bytes(WORD_SIZE, "little"))
    offset = address - first
    return bytes(data[offset:offset + length])


def write_remote(libc, tid: int, address: int, payload: bytes) -> None:
    first = address & ~(WORD_SIZE - 1)
    last = (address + len(payload) + WORD_SIZE - 1) & ~(WORD_SIZE - 1)
    for cursor in range(first, last, WORD_SIZE):
        word = bytearray(peek_word(libc, tid, cursor).to_bytes(WORD_SIZE, "little"))
        lo, hi = max(address, cursor), min(address + len(payload), cursor + WORD_SIZE)
        word[lo - cursor:hi - cursor] = payload[lo - address:hi - address]
        ptrace_call(libc, PTRACE_POKEDATA, tid, cursor, int.from_bytes(word, "little"))


def find_vdso_syscall(libc, tid: int, pid: int) -> int:
    for start, end, perms, name in process_mappings(pid):
        if name == "[vdso]" and "x" in perms:
            blob = read_remote(libc, tid, start, end - start)
            offset = blob.find(b"\x0f\x05")
            if offset >= 0:
                return start + offset
    raise RuntimeError("could not locate syscall instruction in target [vdso]")


def remote_syscall(libc, tid: int, syscall_address: int, number: int, args: tuple[int, ...]) -> int:
    original = UserRegsStruct()
    ptrace_pointer(libc, PTRACE_GETREGS, tid, 0, ctypes.byref(original))
    modified = UserRegsStruct.from_buffer_copy(original)
    padded = (*args, 0, 0, 0, 0, 0, 0)[:6]
    modified.rax = number
    modified.orig_rax = ctypes.c_ulonglong(-1).value
    modified.rdi, modified.rsi, modified.rdx, modified.r10, modified.r8, modified.r9 = padded
    modified.rip = syscall_address
    try:
        ptrace_pointer(libc, PTRACE_SETREGS, tid, 0, ctypes.byref(modified))
        ptrace_call(libc, PTRACE_SINGLESTEP, tid)
        stop_signal = wait_for_stop(tid)
        if stop_signal != signal.SIGTRAP:
            PENDING_SIGNALS.setdefault(tid, []).append(stop_signal)
            raise RuntimeError(
                f"remote syscall single-step was interrupted by "
                f"{signal.Signals(stop_signal).name}; signal will be redelivered"
            )
        after = UserRegsStruct()
        ptrace_pointer(libc, PTRACE_GETREGS, tid, 0, ctypes.byref(after))
        result = ctypes.c_longlong(after.rax).value
    finally:
        ptrace_pointer(libc, PTRACE_SETREGS, tid, 0, ctypes.byref(original))
    if -4095 <= result < 0:
        raise OSError(-result, os.strerror(-result), f"remote syscall {number}")
    return result


def mprotect_pages(
    libc, tid: int, syscall_address: int, pid: int,
    writes: list[tuple[int, bytes]], changed: list[tuple[int, int]],
) -> None:
    page_size = os.sysconf("SC_PAGE_SIZE")
    maps = process_mappings(pid)
    pages: dict[int, int] = {}
    for address, payload in writes:
        if not payload:
            continue
        first = address & ~(page_size - 1)
        last = (address + len(payload) - 1) & ~(page_size - 1)
        for page in range(first, last + 1, page_size):
            mapping = next((m for m in maps if m[0] <= page and page + page_size <= m[1]), None)
            if mapping is None:
                raise RuntimeError(f"address 0x{page:x} is not in a complete mapped page")
            perms = mapping[2]
            prot = (
                (PROT_READ if "r" in perms else 0)
                | (PROT_WRITE if "w" in perms else 0)
                | (PROT_EXEC if "x" in perms else 0)
            )
            pages[page] = prot

    for page, old_prot in sorted(pages.items()):
        # Always remove execute permission while a page is writable, even
        # when the target mapping was already RW or RWX.
        new_prot = (old_prot | PROT_READ | PROT_WRITE) & ~PROT_EXEC
        if new_prot == old_prot:
            continue
        remote_syscall(libc, tid, syscall_address, SYS_MPROTECT, (page, page_size, new_prot))
        # Keep the caller's list updated immediately after each successful
        # change so a later failure cannot hide already-modified page states.
        changed.append((page, old_prot))


def restore_protections(libc, tid: int, syscall_address: int, changed: list[tuple[int, int]]) -> None:
    page_size = os.sysconf("SC_PAGE_SIZE")
    errors = []
    for page, old_prot in reversed(changed):
        try:
            remote_syscall(libc, tid, syscall_address, SYS_MPROTECT, (page, page_size, old_prot))
        except Exception as exc:
            errors.append(f"0x{page:x}: {exc}")
    if errors:
        raise RuntimeError("failed to restore memory permissions: " + "; ".join(errors))


def absolute_jump(address: int) -> bytes:
    # jmp qword ptr [rip+0]: an absolute indirect jump with no GPR clobber.
    return b"\xff\x25\x00\x00\x00\x00" + struct.pack("<Q", address)


def relative_jump(source: int, destination: int) -> bytes:
    """Encode a 5-byte near jump without borrowing a general-purpose register."""
    displacement = destination - (source + 5)
    if not -(1 << 31) <= displacement < (1 << 31):
        raise ValueError(
            f"relative jump from 0x{source:x} to 0x{destination:x} exceeds rel32 range"
        )
    return b"\xe9" + struct.pack("<i", displacement)


def assemble_x64(source: str, parameters: dict[str, Any]) -> bytes:
    if any(shutil.which(tool) is None for tool in ("as", "objcopy", "objdump")):
        raise RuntimeError("GNU binutils (as, objcopy, and objdump) are required for .patch asm blocks")
    rendered = render_template(source, parameters)
    wrapper = ".intel_syntax noprefix\n.text\n.global osurp_patch_entry\nosurp_patch_entry:\n" + rendered + "\n"
    with tempfile.TemporaryDirectory(prefix="osurp-asm-") as temp_dir:
        source_path = Path(temp_dir) / "patch.s"
        object_path = Path(temp_dir) / "patch.o"
        binary_path = Path(temp_dir) / "patch.bin"
        source_path.write_text(wrapper, encoding="utf-8")
        subprocess.run(["as", "--64", "-o", str(object_path), str(source_path)], check=True, capture_output=True, text=True)
        relocations = subprocess.run(
            ["objdump", "-r", str(object_path)], check=True, capture_output=True, text=True
        ).stdout
        unresolved = [
            line.strip() for line in relocations.splitlines()
            if len(line.split()) >= 2
            and re.fullmatch(r"[0-9a-fA-F]+", line.split()[0])
            and line.split()[1].startswith("R_X86_64_")
        ]
        if unresolved:
            raise ValueError("assembly contains unresolved relocations: " + "; ".join(unresolved))
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(object_path), str(binary_path)], check=True, capture_output=True, text=True)
        return binary_path.read_bytes()

def rip_relative_data_references(code: bytes) -> list[tuple[int, int]]:
    """Return (offset, width) for RIP-relative memory operands in assembled code."""
    if not code:
        return []
    with tempfile.TemporaryDirectory(prefix="osurp-riprefs-") as directory:
        binary = Path(directory) / "trampoline.bin"
        binary.write_bytes(code)
        result = subprocess.run(
            ["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-Mintel", str(binary)],
            check=True, capture_output=True, text=True,
        )
    references: set[tuple[int, int]] = set()
    width_pattern = re.compile(r"\b(BYTE|WORD|DWORD|QWORD|XMMWORD) PTR \[rip(?:[+-][^]]*)?\]", re.IGNORECASE)
    target_pattern = re.compile(r"#\s*(?:0x)?([0-9a-fA-F]+)\s*$")
    for line in result.stdout.splitlines():
        if "[rip" not in line.lower():
            continue
        width_match = width_pattern.search(line)
        target_match = target_pattern.search(line)
        if width_match is None or target_match is None:
            continue
        width = {
            "BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8, "XMMWORD": 16,
        }[width_match.group(1).upper()]
        offset = int(target_match.group(1), 16)
        if 0 <= offset and offset + width <= len(code):
            references.add((offset, width))
    return sorted(references)


def allocate_trampoline(libc, tid: int, syscall_address: int, pid: int, code: bytes) -> tuple[int, int]:
    page_size = os.sysconf("SC_PAGE_SIZE")
    if not code or len(code) > page_size:
        raise ValueError(f"trampoline size {len(code)} is outside a single page")
    address = remote_syscall(libc, tid, syscall_address, SYS_MMAP,
                             (0, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, WORD_MASK, 0))
    try:
        write_remote(libc, tid, address, code)
        remote_syscall(libc, tid, syscall_address, SYS_MPROTECT, (address, page_size, PROT_READ | PROT_EXEC))
        if read_remote(libc, tid, address, len(code)) != code:
            raise RuntimeError("trampoline byte verification failed")
        return address, page_size
    except Exception:
        try:
            remote_syscall(libc, tid, syscall_address, SYS_MUNMAP, (address, page_size))
        except Exception:
            pass
        raise


def allocate_relative_trampoline(
    libc, tid: int, syscall_address: int, pid: int, code_prefix: bytes,
    patch_site: int, resume_address: int,
) -> tuple[int, int]:
    """Allocate a relay within rel32 range and append its branch back to the JIT body.

    The target's threads are stopped by the caller, so /proc/PID/maps is a
    stable view while selecting a free page. MAP_FIXED_NOREPLACE makes the
    selected gap an exact reservation rather than a best-effort mmap hint.
    """
    page_size = os.sysconf("SC_PAGE_SIZE")
    source_after_jump = patch_site + 5
    rel32_min = source_after_jump - (1 << 31)
    rel32_max = source_after_jump + (1 << 31) - 1
    max_user_address = (1 << 47) - page_size

    candidates: list[int] = []
    cursor = page_size
    near_page = patch_site & ~(page_size - 1)
    mappings = sorted(process_mappings(pid), key=lambda mapping: mapping[0])

    for start, end, _perms, _name in mappings:
        gap_low = max(cursor, rel32_min)
        gap_high = min(start - page_size, rel32_max)
        gap_low = (gap_low + page_size - 1) & ~(page_size - 1)
        gap_high &= ~(page_size - 1)
        if gap_low <= gap_high:
            candidate = min(max(near_page, gap_low), gap_high)
            candidates.append(candidate)
        cursor = max(cursor, end)

    # Include the final user-space gap in case the closest available range is
    # above the last mapping (normally the adjacent gap is selected first).
    gap_low = max(cursor, rel32_min)
    gap_high = min(max_user_address, rel32_max)
    gap_low = (gap_low + page_size - 1) & ~(page_size - 1)
    gap_high &= ~(page_size - 1)
    if gap_low <= gap_high:
        candidates.append(min(max(near_page, gap_low), gap_high))

    candidates = sorted(set(candidates), key=lambda address: abs(address - near_page))
    if not candidates:
        raise RuntimeError("no free page within rel32 range of the target method")

    mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE
    for hint in candidates:
        try:
            address = remote_syscall(
                libc, tid, syscall_address, SYS_MMAP,
                (hint, page_size, PROT_READ | PROT_WRITE, mmap_flags, WORD_MASK, 0),
            )
        except OSError as exc:
            if exc.errno in (errno.EEXIST, errno.ENOMEM):
                continue
            if exc.errno == errno.EINVAL:
                raise RuntimeError(
                    "target kernel does not support MAP_FIXED_NOREPLACE for near trampolines"
                ) from exc
            raise

        if address != hint:
            # Older kernels may ignore MAP_FIXED_NOREPLACE and treat the address
            # as a hint. Never accept a mapping outside the verified gap.
            try:
                remote_syscall(libc, tid, syscall_address, SYS_MUNMAP, (address, page_size))
            except Exception:
                pass
            continue

        try:
            code = code_prefix + relative_jump(address + len(code_prefix), resume_address)
            if len(code) > page_size:
                raise RuntimeError("relative trampoline exceeds its allocated page")
            write_remote(libc, tid, address, code)
            remote_syscall(libc, tid, syscall_address, SYS_MPROTECT, (address, page_size, PROT_READ | PROT_EXEC))
            if read_remote(libc, tid, address, len(code)) != code:
                raise RuntimeError("relative trampoline byte verification failed")
            # Verify both branches before publishing the entry detour.
            relative_jump(patch_site, address)
            return address, page_size
        except Exception:
            try:
                remote_syscall(libc, tid, syscall_address, SYS_MUNMAP, (address, page_size))
            except Exception:
                pass
            raise

    raise RuntimeError("could not reserve a free page within rel32 range of the target method")


@dataclass
class PlannedWrite:
    address: int
    data: bytes
    original: bytes
    label: str



@functools.lru_cache(maxsize=32)
def x64_instruction_boundaries(code: bytes) -> frozenset[int]:
    """Decode a method with GNU objdump and return every instruction boundary."""
    objdump = shutil.which("objdump")
    if objdump is None:
        raise RuntimeError("GNU objdump is required to validate detour instruction boundaries")

    with tempfile.TemporaryDirectory(prefix="osurp-disasm-") as directory:
        binary = Path(directory) / "method.bin"
        binary.write_bytes(code)
        result = subprocess.run(
            [
                objdump, "-D", "-b", "binary", "-m", "i386:x86-64",
                "-Mintel", "--insn-width=16", str(binary),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

    boundaries = {0}
    address_pattern = re.compile(r"^\s*([0-9a-fA-F]+):\s+(.+)$")
    for line in result.stdout.splitlines():
        match = address_pattern.match(line)
        if match is None:
            continue
        address = int(match.group(1), 16)
        byte_count = 0
        for token in match.group(2).split():
            if len(token) != 2 or not re.fullmatch(r"[0-9a-fA-F]{2}", token):
                break
            byte_count += 1
        if byte_count:
            boundaries.add(address)
            boundaries.add(address + byte_count)

    if len(boundaries) <= 1:
        raise RuntimeError("objdump could not decode the target method")
    return frozenset(boundaries)


def require_method_range(offset: int, length: int, method_size: int, label: str) -> None:
    if offset < 0 or length <= 0 or offset + length > method_size:
        raise ValueError(
            f"{label}: range 0x{offset:x}+0x{length:x} is outside method size 0x{method_size:x}"
        )


def require_instruction_span(code: bytes, offset: int, length: int, label: str) -> None:
    boundaries = x64_instruction_boundaries(code)
    end = offset + length
    if offset not in boundaries or end not in boundaries:
        raise ValueError(
            f"{label}: overwrite 0x{offset:x}+0x{length:x} does not cover complete x86-64 instructions"
        )


def build_writes_for_target(
    pid: int, tid: int, syscall_address: int, target_address: int, target_size: int,
    target_ops: list[dict[str, Any]], parameters: dict[str, Any],
    allocations: list[tuple[int, int]], watch_ranges: list[dict[str, Any]],
    debug_enabled: bool = False,
) -> list[PlannedWrite]:
    libc = get_libc()
    code = read_remote(libc, tid, target_address, target_size)
    writes: list[PlannedWrite] = []

    for op in target_ops:
        op_id = op.get("id", "<unnamed>")
        kind = op.get("kind")
        pattern = mask = b""
        matches: list[int] = []

        if "pattern" in op:
            pattern, mask = parse_pattern(op["pattern"])
            matches = find_pattern(code, pattern, mask)
            expected_count = int(op.get("matches", 1))
            if len(matches) != expected_count:
                if kind in {"detour", "relative-detour"} and op.get("already_pattern"):
                    already_pattern, already_mask = parse_pattern(op["already_pattern"])
                    already_hits = find_pattern(code, already_pattern, already_mask)
                    if "already_pattern_offset" in op:
                        expected_offset = int(op["already_pattern_offset"])
                        already_hits = [hit for hit in already_hits if hit == expected_offset]
                    if len(already_hits) == expected_count:
                        print(f"[already] operation {op_id}: detour is already installed")
                        continue
                raise RuntimeError(
                    f"operation {op_id}: expected {expected_count} signature match(es), found {len(matches)}"
                )

        if kind == "watch":
            offset = int(op["offset"])
            length = int(op["length"])
            require_method_range(offset, length, target_size, f"operation {op_id}")
            if "ip_offset" in op:
                require_method_range(
                    int(op["ip_offset"]), int(op["ip_length"]), target_size,
                    f"operation {op_id} instruction filter",
                )
            watch_ranges.append({
                "id": op.get("_watch_id", op_id),
                "address": target_address + offset,
                "length": length,
                "target_address": target_address,
                "output": op.get("_output"),
                "fields": op.get("fields", [
                    "timestamp_ns", "perf_time_ns", "pid", "tid", "ip",
                    "address", "watch_address", "watch_size", "value_hex",
                    "value", "value_after_hex", "value_after", "value_snapshot_hex",
                    "value_snapshot", "value_type", "access", "watch_id",
                ]),
                "value_type": op.get("value_type", "bytes"),
                "max_events": int(op.get("max_events", 0)),
                **{key: op[key] for key in ("value_equals", "value_min", "value_max") if key in op},
                **({"ip_offset": int(op["ip_offset"]), "ip_length": int(op["ip_length"])}
                   if "ip_offset" in op else {}),
            })
            continue

        if kind == "dump":
            offset = int(op.get("offset", 0))
            length = int(op.get("length", target_size - offset))
            require_method_range(offset, length, target_size, f"operation {op_id}")
            safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", op_id)
            descriptor, filename = tempfile.mkstemp(
                prefix=f"osurp-dump-{pid}-{safe_id}-", suffix=".bin"
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(code[offset:offset + length])
            os.chmod(filename, 0o644)
            print(
                f"[dump] PID {pid}: {target_address + offset:#x}+0x{length:x} "
                f"-> {filename}"
            )
            continue

        if kind in {"detour", "relative-detour"}:
            overwrite = int(op["overwrite"])
            if len(pattern) < overwrite:
                raise ValueError(
                    f"operation {op_id}: signature must cover all {overwrite} overwritten bytes"
                )
            jump_size = len(absolute_jump(0)) if kind == "detour" else 5
            if overwrite < jump_size:
                raise ValueError(
                    f"operation {op_id}: overwrite must be at least {jump_size} bytes"
                )
            asm_code = assemble_x64(op["asm"], parameters)
            if not asm_code:
                raise ValueError(f"operation {op_id}: detour assembly cannot be empty")

            for offset in matches:
                require_method_range(offset, overwrite, target_size, f"operation {op_id}")
                require_instruction_span(code, offset, overwrite, f"operation {op_id}")
                address = target_address + offset
                resume = address + overwrite

                if kind == "detour":
                    trampoline_code = asm_code + absolute_jump(resume)
                    trampoline, size = allocate_trampoline(
                        libc, tid, syscall_address, pid, trampoline_code
                    )
                    jump = absolute_jump(trampoline)
                else:
                    trampoline, size = allocate_relative_trampoline(
                        libc, tid, syscall_address, pid, asm_code, address, resume
                    )
                    jump = relative_jump(address, trampoline)

                allocations.append((trampoline, size))
                if debug_enabled:
                    for reference_offset, reference_size in rip_relative_data_references(asm_code):
                        watch_ranges.append({
                            "id": f"debug:{op_id}:trampoline:{trampoline + reference_offset:x}",
                            "address": trampoline + reference_offset,
                            "length": reference_size,
                            "target_address": target_address,
                            "output": None,
                            "fields": [
                                "timestamp_ns", "perf_time_ns", "pid", "tid", "ip",
                                "address", "watch_address", "watch_size", "value_hex",
                                "value", "value_after_hex", "value_after", "value_snapshot_hex",
                                "value_snapshot", "value_type", "access", "watch_id",
                            ],
                            "value_type": "bytes",
                            "max_events": 0,
                        })
                patch = jump + b"\\x90" * (overwrite - len(jump))
                original = code[offset:offset + overwrite]
                writes.append(PlannedWrite(address, patch, original, op_id))
            continue

        if kind in {"rip-float", "rip-int"}:
            displacement_offset = int(op.get("displacement_offset", 4))
            instruction_size = int(op.get("instruction_size", 8))
            if displacement_offset < 0 or displacement_offset + 4 > len(pattern):
                raise ValueError(f"operation {op_id}: displacement is outside its signature")
            if instruction_size < displacement_offset + 4:
                raise ValueError(f"operation {op_id}: instruction_size does not include the displacement")

            value_ref = op["value"]
            is_parameter = isinstance(value_ref, str) and value_ref in parameters
            if kind == "rip-float":
                value = float(parameters[value_ref] if is_parameter else value_ref)
                try:
                    data = struct.pack("<f", value)
                except (OverflowError, struct.error) as exc:
                    raise ValueError(f"operation {op_id}: value is outside float32 range") from exc
            else:
                value = parameters[value_ref] if is_parameter else (
                    int(value_ref, 0) if isinstance(value_ref, str) else int(value_ref)
                )
                width = int(op.get("width", 4))
                if width not in {1, 2, 4, 8}:
                    raise ValueError(f"operation {op_id}: rip-int width must be 1, 2, 4, or 8")
                data = int(value).to_bytes(width, "little", signed=bool(op.get("signed", False)))

            expected_values = op.get("expect")
            allowed: list[bytes] | None = None
            if expected_values is not None:
                if kind == "rip-float":
                    allowed = [struct.pack("<f", float(item)) for item in expected_values]
                else:
                    allowed = [
                        int(item).to_bytes(len(data), "little", signed=bool(op.get("signed", False)))
                        for item in expected_values
                    ]

            for offset in matches:
                displacement = int.from_bytes(
                    code[offset + displacement_offset:offset + displacement_offset + 4],
                    "little",
                    signed=True,
                )
                destination = target_address + offset + instruction_size + displacement
                old = read_remote(libc, tid, destination, len(data))
                if allowed is not None and old not in allowed and old != data:
                    raise RuntimeError(
                        f"operation {op_id}: referenced data was unexpected: {old.hex(' ')}"
                    )
                writes.append(PlannedWrite(destination, data, old, op_id))
            continue

        if kind == "replace":
            data = parse_hex_template(op["bytes"], parameters)
            if len(data) != len(pattern):
                raise ValueError(f"operation {op_id}: replacement must be the same length as its signature")
            for offset in matches:
                require_method_range(offset, len(data), target_size, f"operation {op_id}")
                writes.append(
                    PlannedWrite(
                        target_address + offset, data,
                        code[offset:offset + len(data)], op_id,
                    )
                )
            continue

        if kind == "nop":
            length = int(op.get("length", len(pattern)))
            for offset in matches:
                require_method_range(offset, length, target_size, f"operation {op_id}")
                require_instruction_span(code, offset, length, f"operation {op_id}")
                writes.append(
                    PlannedWrite(
                        target_address + offset, b"\\x90" * length,
                        code[offset:offset + length], op_id,
                    )
                )
            continue

        if kind in {"write", "float", "fill"}:
            offset = int(op["offset"])
            if kind == "write":
                data = parse_hex_template(op["bytes"], parameters)
            elif kind == "float":
                value_ref = op["value"]
                value = parameters[value_ref] if isinstance(value_ref, str) and value_ref in parameters else value_ref
                try:
                    data = struct.pack("<f", float(value))
                except (OverflowError, struct.error) as exc:
                    raise ValueError(f"operation {op_id}: value is outside float32 range") from exc
            else:
                length = int(op["length"])
                byte = int(op.get("byte", 0x90))
                if not 0 <= byte <= 0xFF:
                    raise ValueError(f"operation {op_id}: fill byte must be between 0 and 255")
                if length <= 0:
                    raise ValueError(f"operation {op_id}: fill length must be positive")
                data = bytes([byte]) * length

            require_method_range(offset, len(data), target_size, f"operation {op_id}")
            address = target_address + offset
            old = read_remote(libc, tid, address, len(data))
            if "expect_bytes" in op and old != bytes.fromhex(op["expect_bytes"]):
                raise RuntimeError(f"operation {op_id}: offset bytes did not match expect_bytes")
            writes.append(PlannedWrite(address, data, old, op_id))
            continue

        raise ValueError(f"operation {op_id}: unsupported operation kind {kind!r}")

    return writes


def append_watch_manifest(path: Path, pid: int, ranges: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    records = []
    for item in ranges:
        record = dict(item)
        record["pid"] = pid
        records.append(json.dumps(record, separators=(",", ":"), allow_nan=False))
    if records:
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(descriptor, ("\n".join(records) + "\n").encode())
        finally:
            os.close(descriptor)


def apply_target_patch(
    pid: int, target_address: int, target_size: int,
    operations: list[dict[str, Any]], parameters: dict[str, Any],
    expected_start_time: int, expected_session: str,
    debug_manifest: Path | None = None, debug_enabled: bool = False,
) -> None:
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64") or WORD_SIZE != 8:
        raise RuntimeError("OSURP currently supports Linux x86_64 only")
    if os.geteuid() != 0:
        raise RuntimeError("internal patch worker must run as root")

    libc = get_libc()
    tids = attach_all_threads(libc, pid)
    allocations: list[tuple[int, int]] = []
    watch_ranges: list[dict[str, Any]] = []
    changed_pages: list[tuple[int, int]] = []
    applied: list[PlannedWrite] = []
    syscall_address: int | None = None
    patch_published = False
    rollback_incomplete = False
    safe_to_resume = True
    try:
        # Recheck after ptrace attachment to close the PID-reuse window between
        # the worker's initial identity check and the actual memory transaction.
        verify_process_identity(pid, expected_start_time, expected_session)
        tid = pid if pid in tids else tids[0]
        syscall_address = find_vdso_syscall(libc, tid, pid)
        writes = build_writes_for_target(
            pid, tid, syscall_address, target_address, target_size,
            operations, parameters, allocations, watch_ranges, debug_enabled,
        )
        if debug_enabled:
            detour_ids = {
                operation["id"] for operation in operations
                if operation.get("kind") in {"detour", "relative-detour"}
            }
            for write in writes:
                # A detour's overwritten bytes are instructions, not data.
                # Its RIP-relative literal references are registered above.
                if write.label in detour_ids:
                    continue
                watch_ranges.append({
                    "id": f"debug:{target_address:x}:{write.address:x}:{write.label}:{len(watch_ranges)}",
                    "address": write.address,
                    "length": len(write.data),
                    "target_address": target_address,
                    "output": None,
                    "fields": [
                        "timestamp_ns", "perf_time_ns", "pid", "tid", "ip",
                        "address", "watch_address", "watch_size", "value_hex",
                        "value", "value_after_hex", "value_after", "value_snapshot_hex",
                        "value_snapshot", "value_type", "access", "watch_id",
                    ],
                    "value_type": "bytes",
                    "max_events": 0,
                })
        if not writes:
            if any(operation.get("kind") == "dump" for operation in operations):
                print(f"[inspect] PID {pid}: read-only inspection completed; no memory writes")
            elif not watch_ranges:
                print(f"[already] PID {pid}: all operations for this target are already applied")
            if watch_ranges and debug_manifest is not None:
                append_watch_manifest(debug_manifest, pid, watch_ranges)
            return

        # A patch target is one transaction: no two operations may alias bytes.
        ordered_writes = sorted(writes, key=lambda write: write.address)
        for previous, current in zip(ordered_writes, ordered_writes[1:]):
            if current.address < previous.address + len(previous.data):
                raise RuntimeError(
                    f"overlapping patch operations: {previous.label!r} and {current.label!r}"
                )

        mprotect_pages(
            libc, tid, syscall_address, pid,
            [(write.address, write.data) for write in writes], changed_pages,
        )
        try:
            for write in writes:
                # Mark the write as attempted before touching remote memory:
                # write_remote may fail after modifying only some machine words.
                applied.append(write)
                write_remote(libc, tid, write.address, write.data)

            for write in writes:
                actual = read_remote(libc, tid, write.address, len(write.data))
                if actual != write.data:
                    raise RuntimeError(f"verification failed for operation {write.label!r}")
            patch_published = True
        except Exception:
            # Restore every byte already written before any unused relay is freed.
            for write in reversed(applied):
                try:
                    write_remote(libc, tid, write.address, write.original)
                    if read_remote(libc, tid, write.address, len(write.original)) != write.original:
                        raise RuntimeError("restored bytes did not verify")
                except Exception as rollback_error:
                    rollback_incomplete = True
                    print(
                        f"[critical] rollback failed for {write.label}: {rollback_error}",
                        file=sys.stderr,
                    )
            if rollback_incomplete:
                print(
                    "[critical] retaining trampoline allocations because patched code may still reference them",
                    file=sys.stderr,
                )
            raise

        # From this point onward the trampoline is reachable from live JIT code.
        restore_protections(libc, tid, syscall_address, changed_pages)
        changed_pages.clear()

        if watch_ranges and debug_manifest is not None:
            append_watch_manifest(debug_manifest, pid, watch_ranges)

        print(f"[applied] PID {pid}: {len(writes)} memory write(s)")
        for write in writes:
            print(f"  {write.label}: 0x{write.address:x} <- {write.data.hex(' ')}")
        for address, size in allocations:
            print(f"  trampoline: 0x{address:x} ({size} bytes allocated)")
    finally:
        if changed_pages and syscall_address is not None:
            try:
                tid = pid if pid in tids else tids[0]
                restore_protections(libc, tid, syscall_address, changed_pages)
            except Exception as exc:
                safe_to_resume = False
                print(f"[critical] could not restore page permissions: {exc}", file=sys.stderr)

        if rollback_incomplete:
            safe_to_resume = False

        if not patch_published and not rollback_incomplete and syscall_address is not None:
            tid = pid if pid in tids else tids[0]
            for address, size in reversed(allocations):
                try:
                    remote_syscall(libc, tid, syscall_address, SYS_MUNMAP, (address, size))
                except Exception as exc:
                    print(
                        f"[warning] could not release unused trampoline 0x{address:x}: {exc}",
                        file=sys.stderr,
                    )
        detach_errors: list[str] = []
        if safe_to_resume:
            detach_errors = detach_all(libc, tids, pid=pid)
            if detach_errors:
                safe_to_resume = False
                print("[critical] one or more threads could not be detached: " + "; ".join(detach_errors), file=sys.stderr)

        if not safe_to_resume:
            # Never redeliver saved SIGCONT while trying to leave unsafe code
            # stopped. The process-wide stop covers threads already detached;
            # PTRACE_DETACH injects SIGSTOP into any thread still traced.
            detach_errors.extend(request_process_stop(libc, pid, tids))
            print(
                "[critical] target left stopped because rollback, page protections, "
                "or ptrace detachment could not be verified",
                file=sys.stderr,
            )
            final_detach_errors = detach_all(
                libc, tids, signal_to_deliver=signal.SIGSTOP, pid=pid
            )
            if final_detach_errors:
                details = "; ".join(detach_errors + final_detach_errors)
                raise RuntimeError(f"target left stopped; ptrace cleanup failed: {details}")
            raise RuntimeError("target left stopped because patch cleanup could not be verified")


def helper_main(args: list[str]) -> int:
    if len(args) != 12:
        fail("invalid internal worker arguments")
    pid = int(args[1], 0)
    address = int(args[2], 0)
    size = int(args[3], 0)
    patch_path = Path(args[4])
    target_id = args[5]
    params = tomllib.loads(args[6])
    expected_digest = args[7]
    expected_start_time = int(args[8], 0)
    expected_session = args[9]
    debug_manifest = Path(args[10]) if len(args) > 10 and args[10] != "-" else None
    debug_enabled = len(args) > 11 and args[11] == "1"
    verify_process_identity(pid, expected_start_time, expected_session)
    raw_document = patch_path.read_bytes()
    actual_digest = hashlib.sha256(raw_document).hexdigest()
    if actual_digest != expected_digest:
        fail("patch file changed after validation; refusing to execute an unvalidated patch")
    doc = tomllib.loads(raw_document.decode("utf-8"))
    ops = [dict(op) for op in doc.get("operations", []) if op.get("target") == target_id]
    patch_id = doc.get("patch", {}).get("id", "patch")
    for operation in ops:
        if operation.get("kind") == "watch":
            operation["_watch_id"] = f"{patch_id}/{operation['id']}"
        if operation.get("kind") == "watch" and operation.get("output"):
            output = Path(operation["output"])
            if not output.is_absolute():
                output = patch_path.parent / output
            operation["_output"] = str(output.resolve())
    apply_target_patch(
        pid, address, size, ops, params, expected_start_time, expected_session,
        debug_manifest, debug_enabled,
    )
    return 0


def run_privileged_patch(
    pid: int, address: int, size: int, patch: LoadedPatch, target_id: str,
    session_id: str, expected_start_time: int,
    extra_parameters: dict[str, Any] | None = None,
    debug_manifest: Path | None = None, debug_enabled: bool = False,
) -> int:
    # TOML inline table is used as a safe, stdlib-only transport to the root helper.
    all_parameters = dict(patch.parameters)
    all_parameters.update(extra_parameters or {})
    pairs = []
    for key, value in all_parameters.items():
        if isinstance(value, bool):
            rendered = "true" if value else "false"
        elif isinstance(value, (int, float)):
            rendered = str(value)
        else:
            rendered = json.dumps(str(value))
        pairs.append(f"{key} = {rendered}")
    params_toml = "\n".join(pairs)
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    command = prefix + [sys.executable, str(Path(__file__).resolve()), "--_worker",
                        str(pid), hex(address), hex(size), str(patch.path.resolve()), target_id,
                        params_toml, patch.content_sha256, str(expected_start_time), session_id,
                        str(debug_manifest) if debug_manifest else "-", "1" if debug_enabled else "0"]
    return subprocess.run(command, text=True).returncode


def print_patch_help() -> None:
    print("""OSURP .patch format (TOML)

Each .patch file contains [patch] metadata, optional [parameters.*], [[targets]],
and [[operations]]. Targets select JIT methods from perf-map symbols. A target
may declare a prejit array to have the managed startup hook compile a method
before normal initialization. Operations describe memory writes, signature
replacements, RIP-relative data updates, dumps, or assembled detours.
See the documentation and patches/ for complete examples.
""")


def main() -> int:
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64") or WORD_SIZE != 8:
        fail("OSURP currently supports Linux x86_64 only")

    parser = argparse.ArgumentParser(description="Discover JIT methods and apply declarative runtime patches")
    parser.add_argument("--version", action="version", version=f"OSURP {VERSION}")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="OSURP TOML config file")
    parser.add_argument("--launch", metavar="COMMAND", help="shell-quoted command line to launch instead of general.command")
    parser.add_argument("--cwd", type=Path, help="working directory for the launched command")
    parser.add_argument("--patch-dir", type=Path, help="directory containing *.patch files")
    parser.add_argument("--set", action="append", default=[], metavar="PATCH.PARAM=VALUE", help="override a patch parameter")
    parser.add_argument("--validate", action="store_true", help="validate patch files without launching or attaching")
    parser.add_argument("--watch-patches", action="store_true", help="watch every memory range modified by patches and log reads/writes to osurp-debug.jsonl")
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
        fail("[general] in osurp.toml must be a table")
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
            debug_output = Path(__file__).resolve().with_name("osurp-debug.jsonl")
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
                    sys.executable, str(Path(__file__).resolve()), "--_debug-watch",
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

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--_debug-watch":
        try:
            if len(sys.argv) != 7:
                fail("invalid internal debug-watch arguments")
            # Keep the sudo-launched watcher in the caller's session.
            # It has no terminal input and writes diagnostics to its log file;
            # it does not need a separate session to outlive the parent.
            from osurp_watch import run_watchers
            run_watchers(
                int(sys.argv[2]), int(sys.argv[3]), sys.argv[4],
                Path(sys.argv[5]), Path(sys.argv[6]),
            )
        except Exception as exc:
            try:
                error_path = Path(sys.argv[6]) if len(sys.argv) > 6 else Path(__file__).with_name("osurp-debug.jsonl")
                with error_path.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps({
                        "timestamp_ns": time.time_ns(),
                        "access": "watcher_error",
                        "error": str(exc),
                    }, separators=(",", ":")) + "\n")
            except OSError:
                pass
            print(f"[debug watcher error] {exc}", file=sys.stderr)
            raise SystemExit(1)
        raise SystemExit(0)
    if len(sys.argv) > 1 and sys.argv[1] == "--_worker":
        try:
            raise SystemExit(helper_main(sys.argv[1:]))
        except Exception as exc:
            print(f"[worker error] {exc}", file=sys.stderr)
            raise SystemExit(1)
    raise SystemExit(main())
