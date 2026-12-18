"""Implementation of the ``binsolve strings`` command."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from binsolve.analyzers.elf import StringsAnalyzer
from binsolve.cli.common import run_analyzer_or_exit
from binsolve.reporting.json import render_json
from binsolve.reporting.terminal import render_strings_result


def strings(
    binary_path: Annotated[
        Path,
        typer.Argument(metavar="BINARY_PATH", help="Path to the ELF binary to inspect."),
    ],
    min_length: Annotated[
        int,
        typer.Option("--min-length", min=1, help="Minimum string length to print."),
    ] = 4,
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, help="Maximum number of strings to print."),
    ] = 1000,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Print the result as JSON."),
    ] = False,
) -> None:
    """Extract printable ASCII strings from an ELF binary."""
    analyzer = StringsAnalyzer(min_length=min_length, limit=limit)
    result = run_analyzer_or_exit(analyzer, binary_path)
    if json_output:
        typer.echo(render_json(result))
    else:
        render_strings_result(result)


def register(app: typer.Typer) -> None:
    """Attach the strings command to the root application."""
    app.command("strings", help="Extract printable ASCII strings from an ELF binary.")(strings)
