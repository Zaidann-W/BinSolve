"""Built-in analyzers and default analyzer registration."""

from __future__ import annotations

from binsolve.analyzers.elf import ElfMetadataAnalyzer, ProtectionAnalyzer
from binsolve.core.registry import AnalyzerRegistry


def build_default_registry() -> AnalyzerRegistry:
    """Create a registry populated with the analyzers available in this milestone."""
    registry = AnalyzerRegistry()
    registry.register(ElfMetadataAnalyzer())
    registry.register(ProtectionAnalyzer())
    return registry


__all__ = ["build_default_registry"]
