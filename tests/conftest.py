"""Shared pytest fixtures for BinSolve tests."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from binsolve.analyzers import build_default_registry
from binsolve.core.models import AnalysisResult
from binsolve.core.orchestrator import AnalysisOrchestrator

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "binaries"


@pytest.fixture(scope="session")
def fixture_dir() -> Path:
    """Directory containing compiled ELF fixtures."""
    return FIXTURES_DIR


@pytest.fixture(scope="session")
def orchestrator() -> AnalysisOrchestrator:
    """Orchestrator wired with all built-in analyzers."""
    return AnalysisOrchestrator(registry=build_default_registry())


@pytest.fixture(scope="session")
def analyze_fixture(orchestrator: AnalysisOrchestrator) -> Callable[[str], AnalysisResult]:
    """Return a helper that analyzes a named fixture binary."""

    def _analyze(name: str) -> AnalysisResult:
        return orchestrator.analyze(FIXTURES_DIR / name)

    return _analyze
