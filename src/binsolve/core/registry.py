"""Analyzer protocol and registration registry."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from binsolve.core.models import AnalyzerMetadata, AnalyzerResult


class Analyzer(Protocol):
    """Structural contract implemented by every BinSolve analyzer."""

    metadata: AnalyzerMetadata

    def analyze(self, path: Path) -> AnalyzerResult:
        """Analyze a validated file and return a standardized result."""
        ...


class AnalyzerRegistry:
    """Ordered collection of analyzers keyed by stable analyzer ID."""

    def __init__(self) -> None:
        self._analyzers: dict[str, Analyzer] = {}

    def register(self, analyzer: Analyzer) -> None:
        """Register an analyzer, rejecting duplicate identifiers."""
        analyzer_id = analyzer.metadata.id
        if not analyzer_id:
            raise ValueError("Analyzer metadata.id must not be empty")
        if analyzer_id in self._analyzers:
            raise ValueError(f"Analyzer already registered: {analyzer_id}")
        self._analyzers[analyzer_id] = analyzer

    def get(self, analyzer_id: str) -> Analyzer:
        """Return a registered analyzer by ID."""
        try:
            return self._analyzers[analyzer_id]
        except KeyError as exc:
            raise KeyError(f"Unknown analyzer: {analyzer_id}") from exc

    def all(self) -> tuple[Analyzer, ...]:
        """Return registered analyzers in registration order."""
        return tuple(self._analyzers.values())

    def __len__(self) -> int:
        return len(self._analyzers)
