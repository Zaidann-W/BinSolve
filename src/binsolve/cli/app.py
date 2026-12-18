"""Root Typer application for the BinSolve CLI."""

from __future__ import annotations

from typing import Annotated

import typer

from binsolve import __version__
from binsolve.cli.commands import (
    functions,
    scan,
    sections,
    segments,
    strings,
    symbols,
)
from binsolve.core.config import configure_logging


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"BinSolve {__version__}")
        raise typer.Exit()


app = typer.Typer(
    name="binsolve",
    help="Modular toolkit for authorized ELF binary analysis and CTF challenges.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
    context_settings={"help_option_names": ["-h", "--help"]},
)


@app.callback()
def root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_show_version,
            is_eager=True,
            help="Show the BinSolve version and exit.",
        ),
    ] = False,
) -> None:
    """BinSolve - Binary Analysis Toolkit."""
    configure_logging()


scan.register(app)
strings.register(app)
symbols.register(app)
functions.register(app)
sections.register(app)
segments.register(app)
