"""Implementation of the ``binsolve functions`` command."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from binsolve.analyzers.elf import FunctionsAnalyzer
from binsolve.cli.common import run_analyzer_or_exit
from binsolve.reporting.json import render_json
from binsolve.reporting.terminal import render_functions_result


def functions(
    binary_path: Annotated[
        Path,
        typer.Argument(metavar="BINARY_PATH", help="Path to the ELF binary to inspect."),
    ],
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Print the result as JSON."),
    ] = False,
) -> None:
    """List defined function symbols from an ELF binary."""
    result = run_analyzer_or_exit(FunctionsAnalyzer(), binary_path)
    if json_output:
        typer.echo(render_json(result))
    else:
        render_functions_result(result)


def register(app: typer.Typer) -> None:
    """Attach the functions command to the root application."""
    app.command("functions", help="List defined function symbols from an ELF binary.")(functions)
