"""Implementation of the ``binsolve scan`` command."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from binsolve.analyzers import build_default_registry
from binsolve.cli.common import print_error
from binsolve.core.errors import BinSolveError
from binsolve.core.orchestrator import AnalysisOrchestrator
from binsolve.reporting.json import render_json
from binsolve.reporting.terminal import render_scan_result


def scan(
    binary_path: Annotated[
        Path,
        typer.Argument(metavar="BINARY_PATH", help="Path to the ELF binary to analyze."),
    ],
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Print the full analysis result as JSON."),
    ] = False,
) -> None:
    """Analyze an ELF binary without executing it."""
    orchestrator = AnalysisOrchestrator(registry=build_default_registry())
    try:
        result = orchestrator.analyze(binary_path)
    except BinSolveError as exc:
        print_error(exc)
        raise typer.Exit(code=exc.exit_code) from exc

    if json_output:
        typer.echo(render_json(result))
    else:
        render_scan_result(result)


def register(app: typer.Typer) -> None:
    """Attach the scan command to the root application."""
    app.command("scan", help="Analyze an ELF binary without executing it.")(scan)
