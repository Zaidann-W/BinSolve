"""Defined function symbols derived from ELF symbol tables."""

from __future__ import annotations

from pathlib import Path

from binsolve import __version__
from binsolve.analyzers.elf.parser import open_elf
from binsolve.analyzers.elf.symbols import extract_elf_symbols, iter_defined_functions
from binsolve.core.models import (
    AnalyzerMetadata,
    AnalyzerResult,
    Finding,
    FindingStatus,
    FunctionInfo,
    SymbolInfo,
)


def build_functions(symbols: list[SymbolInfo]) -> list[FunctionInfo]:
    """Build a deduplicated, address-sorted function list from symbols."""
    functions: list[FunctionInfo] = []
    seen: set[tuple[str, int, str]] = set()
    for symbol in iter_defined_functions(symbols):
        key = (symbol.name.partition("@")[0], symbol.value, symbol.section)
        if key in seen:
            continue
        seen.add(key)
        functions.append(
            FunctionInfo(
                name=symbol.name,
                address=symbol.value,
                size=symbol.size,
                section=symbol.section,
                source=symbol.source,
            )
        )
    functions.sort(key=lambda function: (function.address, function.name))
    return functions


class FunctionsAnalyzer:
    """Analyzer that lists defined function symbols."""

    def __init__(self) -> None:
        self.metadata = AnalyzerMetadata(
            id="elf.functions",
            name="ELF Functions Analyzer",
            version=__version__,
            description="Lists defined function symbols with addresses and sizes.",
        )

    def analyze(self, path: Path) -> AnalyzerResult:
        """Extract defined function symbols from an ELF file."""
        with open_elf(path) as elf:
            symbols, has_symtab = extract_elf_symbols(elf)
        functions = build_functions(symbols)
        findings: list[Finding] = []
        if not has_symtab:
            findings.append(
                Finding(
                    id="elf.functions.incomplete",
                    category="structure",
                    title="Function list may be incomplete",
                    status=FindingStatus.WARNING,
                    evidence=["The .symtab section is not present."],
                    explanation=(
                        "Only defined dynamic function symbols are listed. Stripped binaries "
                        "need disassembly-based function discovery, which BinSolve does not "
                        "perform yet."
                    ),
                )
            )
        return AnalyzerResult(
            analyzer=self.metadata,
            functions=functions,
            findings=findings,
        )
