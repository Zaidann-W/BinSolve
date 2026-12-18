"""Implementation of the ``binsolve segments`` command."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from binsolve.analyzers.elf import ElfMetadataAnalyzer
from binsolve.cli.common import run_analyzer_or_exit
from binsolve.reporting.json import render_json
from binsolve.reporting.terminal import render_segments_result


def segments(
    binary_path: Annotated[
        Path,
        typer.Argument(metavar="BINARY_PATH", help="Path to the ELF binary to inspect."),
    ],
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Print the result as JSON."),
    ] = False,
) -> None:
    """List ELF program headers."""
    result = run_analyzer_or_exit(ElfMetadataAnalyzer(), binary_path)
    if json_output:
        typer.echo(render_json(result))
    else:
        render_segments_result(result)


def register(app: typer.Typer) -> None:
    """Attach the segments command to the root application."""
    app.command("segments", help="List ELF program headers.")(segments)
