"""Safe wrappers around pyelftools for opening and querying ELF files."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile

from binsolve.core.errors import ELFParseError, UnsupportedBinaryError

ELF_MAGIC = b"\x7fELF"

_ARCHITECTURE_NAMES = {
    "EM_386": "x86",
    "EM_X86_64": "x86_64",
    "EM_ARM": "arm",
    "EM_AARCH64": "aarch64",
    "EM_RISCV": "riscv",
    "EM_MIPS": "mips",
    "EM_PPC": "ppc",
    "EM_PPC64": "ppc64",
    "EM_S390": "s390x",
    "EM_SPARC": "sparc",
    "EM_SPARCV9": "sparc64",
    "EM_LOONGARCH": "loongarch",
}

_SECTION_FLAG_BITS = (
    (0x1, "W"),
    (0x2, "A"),
    (0x4, "X"),
    (0x10, "M"),
    (0x20, "S"),
    (0x40, "I"),
    (0x80, "L"),
    (0x100, "O"),
    (0x200, "G"),
    (0x400, "T"),
    (0x800, "C"),
    (0x80000000, "E"),
)

_SEGMENT_FLAG_BITS = (
    (0x4, "R"),
    (0x2, "W"),
    (0x1, "E"),
)


@contextmanager
def open_elf(path: Path) -> Iterator[Any]:
    """Open and parse an ELF file, translating parser failures into BinSolve errors."""
    try:
        stream = path.open("rb")
    except OSError as exc:
        raise ELFParseError(f"Cannot open ELF file: {path}", hint=str(exc)) from exc

    try:
        magic = stream.read(len(ELF_MAGIC))
        if magic != ELF_MAGIC:
            raise UnsupportedBinaryError(
                f"File is not an ELF binary: {path}",
                hint="BinSolve currently supports ELF files only.",
            )
        stream.seek(0)
        yield ELFFile(stream)
    except (UnsupportedBinaryError, ELFParseError):
        raise
    except Exception as exc:
        # Parsing boundary: pyelftools can surface malformed input as struct, decode,
        # lookup, or unrelated exceptions. Hide them behind a stable domain error.
        raise ELFParseError(
            f"Malformed or unsupported ELF file: {path}",
            hint=str(exc) or None,
        ) from exc
    finally:
        stream.close()


def architecture_name(machine: str) -> str:
    """Map an ELF e_machine value such as EM_X86_64 to a friendly architecture name."""
    if machine in _ARCHITECTURE_NAMES:
        return _ARCHITECTURE_NAMES[machine]
    fallback = machine.removeprefix("EM_").lower()
    return fallback or "unknown"


def format_section_flags(flags: int) -> str:
    """Format ELF section flags using readelf-style shorthand letters."""
    text = "".join(letter for bit, letter in _SECTION_FLAG_BITS if flags & bit)
    return text or "-"


def format_segment_flags(flags: int) -> str:
    """Format ELF segment permission flags as R, W, and E letters."""
    parts = [letter for bit, letter in _SEGMENT_FLAG_BITS if flags & bit]
    return " ".join(parts) if parts else "-"


def get_dynamic_tags(elf: Any) -> list[Any]:
    """Return dynamic tags from PT_DYNAMIC, falling back to the .dynamic section."""
    tags: list[Any] = []
    for segment in elf.iter_segments():
        if segment["p_type"] == "PT_DYNAMIC":
            tags.extend(segment.iter_tags())
    if tags:
        return tags

    dynamic_section = elf.get_section_by_name(".dynamic")
    if dynamic_section is not None:
        tags.extend(dynamic_section.iter_tags())
    return tags


def get_dynamic_symbol_names(elf: Any) -> list[str]:
    """Return symbol names from .dynsym, falling back to dynamic segment metadata."""
    names: set[str] = set()
    dynsym = elf.get_section_by_name(".dynsym")
    if dynsym is not None:
        for symbol in dynsym.iter_symbols():
            name = str(symbol.name)
            if name:
                names.add(name)
        return sorted(names)

    for segment in elf.iter_segments():
        if segment["p_type"] == "PT_DYNAMIC" and hasattr(segment, "iter_symbols"):
            for symbol in segment.iter_symbols():
                name = str(symbol.name)
                if name:
                    names.add(name)
    return sorted(names)
