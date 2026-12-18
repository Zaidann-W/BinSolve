"""ELF symbol table extraction."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from binsolve import __version__
from binsolve.analyzers.elf.parser import open_elf
from binsolve.core.models import (
    AnalyzerMetadata,
    AnalyzerResult,
    Finding,
    FindingStatus,
    SymbolInfo,
)


def _symbol_sources(
    elf: Any,
) -> tuple[list[tuple[str, Iterable[Any]]], bool]:
    symtab = elf.get_section_by_name(".symtab")
    dynsym = elf.get_section_by_name(".dynsym")
    sources: list[tuple[str, Iterable[Any]]] = []
    if symtab is not None:
        sources.append(("symtab", symtab.iter_symbols()))
    if dynsym is not None:
        sources.append(("dynsym", dynsym.iter_symbols()))

    if not sources:
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_DYNAMIC" and hasattr(segment, "iter_symbols"):
                sources.append(("dynamic", segment.iter_symbols()))
                break
    return sources, symtab is not None


def _visibility(symbol: Any) -> str:
    other = symbol["st_other"]
    if "visibility" in other:
        return str(other["visibility"])
    return "STV_DEFAULT"


def _section_name(shndx: Any, section_names: dict[int, str]) -> tuple[str, bool]:
    if isinstance(shndx, int):
        if shndx == 0:
            return "UND", False
        return section_names.get(shndx, f"section[{shndx}]"), True
    token = str(shndx)
    if token == "SHN_UNDEF":
        return "UND", False
    return token, True


def extract_elf_symbols(elf: Any) -> tuple[list[SymbolInfo], bool]:
    """Return extracted symbols and whether a static .symtab section was present."""
    sources, has_symtab = _symbol_sources(elf)
    section_names = {index: str(section.name) for index, section in enumerate(elf.iter_sections())}
    symbols: list[SymbolInfo] = []
    seen: set[tuple[str, int, str, bool, str]] = set()

    for source, entries in sources:
        for symbol in entries:
            raw_name = str(symbol.name)
            if not raw_name:
                continue
            info = symbol["st_info"]
            symbol_type = str(info["type"])
            binding = str(info["bind"])
            section, defined = _section_name(symbol["st_shndx"], section_names)
            value = int(symbol["st_value"])
            size = int(symbol["st_size"])
            base_name = raw_name.partition("@")[0]
            key = (base_name, value, section, defined, symbol_type)
            if key in seen:
                continue
            seen.add(key)
            symbols.append(
                SymbolInfo(
                    name=raw_name,
                    type=symbol_type,
                    binding=binding,
                    visibility=_visibility(symbol),
                    section=section,
                    value=value,
                    size=size,
                    defined=defined,
                    source=source,
                )
            )
    return symbols, has_symtab


def missing_symtab_finding() -> Finding:
    """Build the finding used when static symbols are stripped."""
    return Finding(
        id="elf.symtab.missing",
        category="structure",
        title="Static symbol table is stripped",
        status=FindingStatus.INFO,
        evidence=["The .symtab section is not present."],
        explanation=(
            "Only dynamic symbols are available. Static function and variable names "
            "were removed from the file."
        ),
    )


class SymbolsAnalyzer:
    """Analyzer that lists static and dynamic ELF symbols."""

    def __init__(self) -> None:
        self.metadata = AnalyzerMetadata(
            id="elf.symbols",
            name="ELF Symbols Analyzer",
            version=__version__,
            description="Lists static and dynamic ELF symbols with addresses and bindings.",
        )

    def analyze(self, path: Path) -> AnalyzerResult:
        """Extract symbols from an ELF file."""
        with open_elf(path) as elf:
            symbols, has_symtab = extract_elf_symbols(elf)
        findings = [] if has_symtab else [missing_symtab_finding()]
        return AnalyzerResult(
            analyzer=self.metadata,
            symbols=symbols,
            findings=findings,
        )


def iter_defined_functions(symbols: Iterable[SymbolInfo]) -> Iterator[SymbolInfo]:
    """Yield defined STT_FUNC symbols in symbol order."""
    for symbol in symbols:
        if symbol.type == "STT_FUNC" and symbol.defined:
            yield symbol
