"""Implementation of the ``binsolve symbols`` command."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from binsolve.analyzers.elf import SymbolsAnalyzer
from binsolve.cli.common import run_analyzer_or_exit
from binsolve.reporting.json import render_json
from binsolve.reporting.terminal import render_symbols_result


def symbols(
    binary_path: Annotated[
        Path,
        typer.Argument(metavar="BINARY_PATH", help="Path to the ELF binary to inspect."),
    ],
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Print the result as JSON."),
    ] = False,
) -> None:
    """List static and dynamic symbols from an ELF binary."""
    result = run_analyzer_or_exit(SymbolsAnalyzer(), binary_path)
    if json_output:
        typer.echo(render_json(result))
    else:
        render_symbols_result(result)


def register(app: typer.Typer) -> None:
    """Attach the symbols command to the root application."""
    app.command("symbols", help="List static and dynamic ELF symbols.")(symbols)
