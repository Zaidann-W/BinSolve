"""Rich-powered terminal presentation for human-readable scan output."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from binsolve import __version__
from binsolve.core.models import (
    AnalysisResult,
    Endianness,
    FindingStatus,
    ProtectionResult,
    ProtectionStatus,
)

_SECTION_STYLE = "bold cyan"
_STATUS_COLORS = {
    ProtectionStatus.ENABLED: "green",
    ProtectionStatus.DISABLED: "red",
    ProtectionStatus.UNKNOWN: "yellow",
}


def _human_size(size_bytes: int) -> str:
    size = float(size_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size_bytes} B"


def _print_section(console: Console, title: str) -> None:
    console.print()
    console.print(f"[{_SECTION_STYLE}]{title}[/{_SECTION_STYLE}]")


def _info_grid(rows: list[tuple[str, str]]) -> Table:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", no_wrap=True)
    grid.add_column(overflow="fold")
    for label, value in rows:
        grid.add_row(label, Text(value, overflow="fold"))
    return grid


def _protection_display(result: ProtectionResult) -> tuple[str, str]:
    if result.name == "RELRO" and result.status is ProtectionStatus.ENABLED:
        if result.detail == "full":
            return "Full", "green"
        if result.detail == "partial":
            return "Partial", "yellow"
    labels = {
        ProtectionStatus.ENABLED: "Enabled",
        ProtectionStatus.DISABLED: "Disabled",
        ProtectionStatus.UNKNOWN: "Unknown",
    }
    return labels[result.status], _STATUS_COLORS[result.status]


def _finding_marker(status: FindingStatus) -> tuple[str, str]:
    if status is FindingStatus.ERROR:
        return "x", "red"
    if status is FindingStatus.WARNING:
        return "!", "yellow"
    return "i", "cyan"


def _print_protections(console: Console, result: AnalysisResult) -> None:
    _print_section(console, "SECURITY MITIGATIONS")
    if not result.protections:
        console.print(Text("No protection results available.", style="dim"))
        return

    table = Table(
        box=None,
        show_edge=False,
        padding=(0, 2),
        header_style="bold dim",
        pad_edge=False,
    )
    table.add_column("Protection", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Evidence", overflow="fold")
    for protection in result.protections:
        label, color = _protection_display(protection)
        table.add_row(
            Text(protection.name, style="bold"),
            Text(label, style=color),
            Text(" ".join(protection.evidence), overflow="fold"),
        )
    console.print(table)


def _print_findings(console: Console, result: AnalysisResult) -> None:
    if not result.findings:
        return
    _print_section(console, "FINDINGS")
    for finding in result.findings:
        marker, color = _finding_marker(finding.status)
        line = Text()
        line.append(f"{marker} ", style=f"bold {color}")
        line.append(finding.title, style="bold")
        line.append(f" - {finding.explanation}", style="dim")
        console.print(line)


def _print_elf_metadata(console: Console, result: AnalysisResult) -> None:
    _print_section(console, "ELF METADATA")
    elf = result.elf
    if elf is None:
        console.print(Text("No ELF metadata available.", style="dim"))
        return

    entry_width = max(elf.bits // 4, 1)
    endianness = "Little Endian" if elf.endianness is Endianness.LITTLE else "Big Endian"
    libraries = ", ".join(elf.needed_libraries) if elf.needed_libraries else "None"
    rows = [
        ("Architecture", elf.architecture),
        ("Class", f"{elf.elf_class} ({elf.bits}-bit)"),
        ("Endianness", endianness),
        ("Type", elf.elf_type),
        ("Entry Point", f"0x{elf.entry_point:0{entry_width}x}"),
        ("Interpreter", elf.interpreter or "Not present"),
        ("Needed Libraries", libraries),
        ("Sections", str(len(elf.sections))),
        ("Program Headers", str(len(elf.program_headers))),
    ]
    console.print(_info_grid(rows))


def render_scan_result(result: AnalysisResult, console: Console | None = None) -> None:
    """Print a complete, human-readable analysis summary to the terminal."""
    active_console = console if console is not None else Console(highlight=False)
    active_console.print(
        f"[bold cyan]BinSolve[/bold cyan] [dim]v{__version__} | Binary Analysis Toolkit[/dim]"
    )

    _print_section(active_console, "FILE INFORMATION")
    binary = result.binary
    file_rows = [
        ("Name", binary.name),
        ("Path", str(binary.path)),
        ("Size", f"{_human_size(binary.size_bytes)} ({binary.size_bytes:,} bytes)"),
        ("SHA-256", binary.sha256),
        ("Format", binary.format),
    ]
    active_console.print(_info_grid(file_rows))

    _print_elf_metadata(active_console, result)
    _print_protections(active_console, result)
    _print_findings(active_console, result)

    _print_section(active_console, "ANALYSIS")
    analyzer_ids = ", ".join(metadata.id for metadata in result.analyzers) or "None"
    analysis_rows = [
        ("Status", result.status.value.title()),
        ("Analyzers", analyzer_ids),
        ("Execution", "Not executed (passive static analysis)"),
    ]
    active_console.print(_info_grid(analysis_rows))

    _print_section(active_console, "NEXT STEPS")
    if result.next_steps:
        for index, step in enumerate(result.next_steps, start=1):
            active_console.print(Text(f"{index}. {step}", overflow="fold"))
    else:
        active_console.print(Text("No follow-up steps suggested.", style="dim"))


def _render_inspection_header(
    console: Console,
    result: AnalysisResult,
    title: str,
) -> None:
    console.print(
        f"[bold cyan]BinSolve[/bold cyan] [dim]v{__version__} | Binary Analysis Toolkit[/dim]"
    )
    _print_section(console, title)
    binary = result.binary
    rows = [
        ("Name", binary.name),
        ("Path", str(binary.path)),
        ("Size", f"{_human_size(binary.size_bytes)} ({binary.size_bytes:,} bytes)"),
        ("SHA-256", binary.sha256),
    ]
    console.print(_info_grid(rows))


def _render_detail_table(
    console: Console,
    columns: list[tuple[str, bool]],
    rows: list[list[str]],
    *,
    empty_message: str,
) -> None:
    if not rows:
        console.print(Text(empty_message, style="dim"))
        return
    table = Table(
        box=None,
        show_edge=False,
        padding=(0, 2),
        header_style="bold dim",
        pad_edge=False,
    )
    for header, no_wrap in columns:
        table.add_column(header, no_wrap=no_wrap)
    for row in rows:
        table.add_row(*(Text(value, overflow="fold") for value in row))
    console.print(table)


def render_strings_result(result: AnalysisResult, console: Console | None = None) -> None:
    """Print extracted ASCII strings with offsets."""
    active = console if console is not None else Console(highlight=False)
    _render_inspection_header(active, result, "ASCII STRINGS")
    active.print()
    active.print(Text(f"{len(result.strings)} string(s) found.", style="bold"))
    _render_detail_table(
        active,
        [("Offset", True), ("String", False)],
        [[f"0x{item.offset:08x}", item.value] for item in result.strings],
        empty_message="No printable ASCII strings met the minimum length.",
    )
    _print_findings(active, result)


def render_symbols_result(result: AnalysisResult, console: Console | None = None) -> None:
    """Print ELF symbol table entries."""
    active = console if console is not None else Console(highlight=False)
    _render_inspection_header(active, result, "SYMBOLS")
    active.print()
    active.print(Text(f"{len(result.symbols)} symbol(s) found.", style="bold"))
    _render_detail_table(
        active,
        [
            ("Name", False),
            ("Type", True),
            ("Bind", True),
            ("Section", True),
            ("Value", True),
            ("Size", True),
            ("Source", True),
        ],
        [
            [
                symbol.name,
                symbol.type,
                symbol.binding,
                symbol.section,
                f"0x{symbol.value:x}",
                str(symbol.size),
                symbol.source,
            ]
            for symbol in result.symbols
        ],
        empty_message="No symbols were found.",
    )
    _print_findings(active, result)


def render_functions_result(result: AnalysisResult, console: Console | None = None) -> None:
    """Print defined function symbols."""
    active = console if console is not None else Console(highlight=False)
    _render_inspection_header(active, result, "FUNCTIONS")
    active.print()
    active.print(Text(f"{len(result.functions)} function(s) found.", style="bold"))
    _render_detail_table(
        active,
        [
            ("Name", False),
            ("Address", True),
            ("Size", True),
            ("Section", True),
            ("Source", True),
        ],
        [
            [
                function.name,
                f"0x{function.address:x}",
                str(function.size),
                function.section,
                function.source,
            ]
            for function in result.functions
        ],
        empty_message="No defined function symbols were found.",
    )
    _print_findings(active, result)


def render_sections_result(result: AnalysisResult, console: Console | None = None) -> None:
    """Print ELF section headers."""
    active = console if console is not None else Console(highlight=False)
    _render_inspection_header(active, result, "SECTIONS")
    active.print()
    elf = result.elf
    if elf is None:
        active.print(Text("No ELF metadata available.", style="dim"))
        return
    active.print(Text(f"{len(elf.sections)} section(s) found.", style="bold"))
    _render_detail_table(
        active,
        [
            ("Name", True),
            ("Type", True),
            ("Address", True),
            ("Offset", True),
            ("Size", True),
            ("Flags", True),
        ],
        [
            [
                section.name,
                section.type,
                f"0x{section.address:x}",
                f"0x{section.offset:x}",
                str(section.size),
                section.flags,
            ]
            for section in elf.sections
        ],
        empty_message="No section headers were found.",
    )


def render_segments_result(result: AnalysisResult, console: Console | None = None) -> None:
    """Print ELF program headers."""
    active = console if console is not None else Console(highlight=False)
    _render_inspection_header(active, result, "SEGMENTS")
    active.print()
    elf = result.elf
    if elf is None:
        active.print(Text("No ELF metadata available.", style="dim"))
        return
    active.print(Text(f"{len(elf.program_headers)} program header(s) found.", style="bold"))
    _render_detail_table(
        active,
        [
            ("Type", True),
            ("Flags", True),
            ("Offset", True),
            ("VAddr", True),
            ("FileSz", True),
            ("MemSz", True),
            ("Align", True),
        ],
        [
            [
                header.type,
                header.flags,
                f"0x{header.offset:x}",
                f"0x{header.virtual_address:x}",
                f"0x{header.file_size:x}",
                f"0x{header.memory_size:x}",
                f"0x{header.alignment:x}",
            ]
            for header in elf.program_headers
        ],
        empty_message="No program headers were found.",
    )
