"""JSON serialization for analysis results."""

from __future__ import annotations

from binsolve.core.models import AnalysisResult


def render_json(result: AnalysisResult) -> str:
    """Serialize an analysis result as pretty-printed, schema-stable JSON."""
    return result.model_dump_json(indent=2)
