"""Shared CLI helpers for error reporting and single-analyzer runs."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from binsolve.core.errors import BinSolveError
from binsolve.core.models import AnalysisResult
from binsolve.core.orchestrator import AnalysisOrchestrator
from binsolve.core.registry import Analyzer, AnalyzerRegistry


def print_error(exc: BinSolveError) -> None:
    """Print a domain error and optional hint to stderr."""
    console = Console(stderr=True, highlight=False)
    console.print(f"[bold red]Error:[/bold red] {escape(exc.message)}")
    if exc.hint:
        console.print(f"[dim]Hint: {escape(exc.hint)}[/dim]")


def run_analyzer_or_exit(analyzer: Analyzer, binary_path: Path) -> AnalysisResult:
    """Run one analyzer through the orchestrator, exiting cleanly on domain errors."""
    registry = AnalyzerRegistry()
    registry.register(analyzer)
    orchestrator = AnalysisOrchestrator(registry=registry)
    try:
        return orchestrator.analyze(binary_path)
    except BinSolveError as exc:
        print_error(exc)
        raise typer.Exit(code=exc.exit_code) from exc
