"""Copy overwritten x86-64 instructions into a trampoline.

Only instructions whose meaning does not depend on their own address are copied.
RIP-relative data operands are the exception: their displacement is recomputed
for the trampoline. Control flow is refused instead of being guessed at.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\t([0-9a-fA-F ]+?)\s*(?:\t(.*))?$")
_TARGET_RE = re.compile(r"#\s*(?:0x)?([0-9a-fA-F]+)\s*$")
_CONTROL_FLOW_RE = re.compile(
    r"^(?:(?:rep\w*|lock|bnd|notrack|data16|cs|ds|es|fs|gs|ss|rex\S*)\s+)*"
    r"(?:j\w+|l?call\w*|l?ret\w*|iret\w*|loop\w*|int\d?|into|syscall|sysenter|sysret\w*|sysexit\w*"
    r"|hlt|ud[012]\w*|xbegin|xabort|\(bad\))(?:\s|$)"
)


@dataclass(frozen=True)
class Instruction:
    offset: int
    raw: bytes
    text: str

    @property
    def end(self) -> int:
        return self.offset + len(self.raw)


@dataclass(frozen=True)
class RipFixup:
    """A disp32 that must be recomputed once the trampoline address is known."""
    displacement_offset: int
    instruction_end: int
    target: int


def disassemble(code: bytes, address: int = 0) -> list[Instruction]:
    objdump = shutil.which("objdump")
    if objdump is None:
        raise RuntimeError("GNU objdump is required to decode x86-64 instructions")
    with tempfile.TemporaryDirectory(prefix="osurp-disasm-") as directory:
        binary = Path(directory) / "code.bin"
        binary.write_bytes(code)
        result = subprocess.run(
            [objdump, "-D", "-b", "binary", "-m", "i386:x86-64", "-Mintel",
             "--insn-width=16", f"--adjust-vma=0x{address:x}", str(binary)],
            check=True, capture_output=True, text=True,
        )
    instructions = []
    for line in result.stdout.splitlines():
        match = _LINE_RE.match(line)
        if match:
            instructions.append(Instruction(
                int(match.group(1), 16) - address, bytes.fromhex(match.group(2)),
                (match.group(3) or "").strip(),
            ))
    return instructions


def plan_replay(code: bytes, address: int) -> list[RipFixup]:
    """Check that `code` can move and return its RIP fixups, relative to its start."""
    instructions = disassemble(code, address)
    if b"".join(item.raw for item in instructions) != code:
        raise ValueError("overwritten span could not be decoded completely")
    fixups = []
    for item in instructions:
        if not item.text or _CONTROL_FLOW_RE.match(item.text):
            raise ValueError(
                f"cannot replay {item.text or item.raw.hex(' ')!r}: control flow must be rewritten in asm"
            )
        if "[rip" not in item.text and "[eip" not in item.text:
            continue
        match = _TARGET_RE.search(item.text)
        if match is None:
            raise ValueError(f"cannot replay {item.text!r}: its RIP-relative target is unknown")
        target = int(match.group(1), 16)
        encoded = (target - (address + item.end)).to_bytes(4, "little", signed=True)
        places = [i for i in range(1, len(item.raw) - 3) if item.raw[i:i + 4] == encoded]
        if len(places) != 1:
            raise ValueError(f"cannot replay {item.text!r}: its displacement field is ambiguous")
        fixups.append(RipFixup(item.offset + places[0], item.end, target))
    return fixups


def relocate(code: bytes, base: int, start: int, fixups: list[RipFixup]) -> bytes:
    """Apply fixups to replayed bytes located at code[start:], with code loaded at base."""
    result = bytearray(code)
    for fixup in fixups:
        displacement = fixup.target - (base + start + fixup.instruction_end)
        if not -(1 << 31) <= displacement < (1 << 31):
            raise ValueError(
                "replayed RIP-relative data is out of reach of the trampoline; use kind = 'relative-detour'"
            )
        field = start + fixup.displacement_offset
        result[field:field + 4] = displacement.to_bytes(4, "little", signed=True)
    return bytes(result)
