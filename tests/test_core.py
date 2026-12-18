"""Tests for core models, registry, orchestration, settings, and reporting."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

import pytest

from binsolve.analyzers import build_default_registry
from binsolve.core.config import (
    DEFAULT_LOG_LEVEL,
    DEFAULT_MAX_BINARY_SIZE_BYTES,
    Settings,
    configure_logging,
)
from binsolve.core.errors import AnalysisError
from binsolve.core.models import (
    AnalysisResult,
    AnalyzerMetadata,
    AnalyzerResult,
    Finding,
    FindingStatus,
)
from binsolve.core.orchestrator import AnalysisOrchestrator
from binsolve.core.registry import AnalyzerRegistry
from binsolve.reporting.json import render_json
from binsolve.utils.hashing import sha256_file


class DummyAnalyzer:
    """Minimal analyzer used to prove registry and orchestrator extensibility."""

    def __init__(self, analyzer_id: str = "test.dummy") -> None:
        self.metadata = AnalyzerMetadata(
            id=analyzer_id,
            name="Dummy Analyzer",
            version="0.1.0",
            description="Test-only analyzer.",
        )

    def analyze(self, path: Path) -> AnalyzerResult:
        return AnalyzerResult(
            analyzer=self.metadata,
            findings=[
                Finding(
                    id="test.dummy.finding",
                    category="test",
                    title="Dummy finding",
                    status=FindingStatus.INFO,
                    evidence=[f"Analyzed {path.name}"],
                    explanation="Synthetic finding for registry tests.",
                )
            ],
        )


def test_default_registry_contains_built_in_analyzers() -> None:
    registry = build_default_registry()
    analyzer_ids = [analyzer.metadata.id for analyzer in registry.all()]

    assert analyzer_ids == ["elf.metadata", "elf.protections"]
    assert len(registry) == 2
    assert registry.get("elf.metadata").metadata.name == "ELF Metadata Analyzer"
    with pytest.raises(KeyError, match="Unknown analyzer"):
        registry.get("missing.analyzer")


def test_registry_rejects_duplicate_analyzer_id() -> None:
    registry = AnalyzerRegistry()
    registry.register(DummyAnalyzer())
    with pytest.raises(ValueError, match="already registered"):
        registry.register(DummyAnalyzer())


def test_registry_rejects_empty_analyzer_id() -> None:
    registry = AnalyzerRegistry()
    with pytest.raises(ValueError, match="must not be empty"):
        registry.register(DummyAnalyzer(analyzer_id=""))


def test_orchestrator_runs_custom_analyzer(fixture_dir: Path) -> None:
    registry = AnalyzerRegistry()
    registry.register(DummyAnalyzer())
    orchestrator = AnalysisOrchestrator(registry=registry)

    result = orchestrator.analyze(fixture_dir / "full_protected")

    assert result.elf is None
    assert result.findings[0].id == "test.dummy.finding"
    assert result.analyzers[0].id == "test.dummy"
    assert result.binary.sha256
    assert len(result.binary.sha256) == 64


def test_orchestrator_requires_registered_analyzer(fixture_dir: Path) -> None:
    orchestrator = AnalysisOrchestrator(registry=AnalyzerRegistry())
    with pytest.raises(AnalysisError, match="No analyzers are registered"):
        orchestrator.analyze(fixture_dir / "full_protected")


def test_json_report_contract_and_round_trip(analyze_fixture) -> None:
    result = analyze_fixture("full_protected")
    payload = render_json(result)

    assert not payload.startswith("\x1b")
    parsed = json.loads(payload)
    assert parsed["schema_version"] == "1.0"
    assert parsed["status"] == "completed"
    assert parsed["binary"]["sha256"] == result.binary.sha256
    assert len(parsed["binary"]["sha256"]) == 64
    assert parsed["elf"]["architecture"] == "x86_64"
    assert parsed["elf"]["endianness"] == "little"
    assert [item["name"] for item in parsed["protections"]] == ["NX", "PIE", "Canary", "RELRO"]
    assert parsed["protections"][3]["status"] == "enabled"
    assert parsed["protections"][3]["detail"] == "full"
    assert all(
        {"evidence", "explanation", "limitations"} <= set(item) for item in parsed["protections"]
    )
    assert [item["id"] for item in parsed["analyzers"]] == ["elf.metadata", "elf.protections"]
    assert parsed["strings"] == []
    assert parsed["symbols"] == []
    assert parsed["functions"] == []
    assert parsed["next_steps"]

    restored = AnalysisResult.model_validate_json(payload)
    assert restored.binary == result.binary
    assert restored.elf == result.elf
    assert restored.strings == result.strings
    assert restored.symbols == result.symbols
    assert restored.functions == result.functions
    assert restored.protections == result.protections
    assert restored.findings == result.findings
    assert restored.next_steps == result.next_steps


def test_next_steps_reflect_disabled_protections(analyze_fixture) -> None:
    result = analyze_fixture("exec_stack")
    steps = " ".join(result.next_steps)

    assert "NX is disabled" in steps
    assert "PIE is disabled" in steps
    assert "RELRO is disabled" in steps
    assert "binsolve symbols" in steps
    assert "binsolve strings" in steps

    protected = analyze_fixture("full_protected")
    protected_steps = " ".join(protected.next_steps)
    assert "all tested mitigations are enabled" in protected_steps
    assert "NX is disabled" not in protected_steps


def test_next_steps_reflect_unknown_canary_and_partial_relro(analyze_fixture) -> None:
    no_canary_steps = " ".join(analyze_fixture("no_canary").next_steps)
    assert "Canary is not confirmed" in no_canary_steps

    partial_steps = " ".join(analyze_fixture("partial_relro").next_steps)
    assert "RELRO is partial" in partial_steps


def test_settings_load_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BINSOLVE_MAX_BINARY_BYTES", "4096")
    monkeypatch.setenv("BINSOLVE_LOG_LEVEL", "debug")

    settings = Settings.from_env()

    assert settings.max_binary_size_bytes == 4096
    assert settings.log_level == "DEBUG"


def test_settings_fall_back_to_defaults_for_invalid_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BINSOLVE_MAX_BINARY_BYTES", "not-a-number")
    monkeypatch.setenv("BINSOLVE_LOG_LEVEL", "NOPE")

    settings = Settings.from_env()

    assert settings.max_binary_size_bytes == DEFAULT_MAX_BINARY_SIZE_BYTES
    assert settings.log_level == DEFAULT_LOG_LEVEL


def test_settings_reject_non_positive_size() -> None:
    with pytest.raises(ValueError, match="must be positive"):
        Settings(max_binary_size_bytes=0)


def test_sha256_file_streams_in_small_chunks(fixture_dir: Path) -> None:
    fixture = fixture_dir / "full_protected"
    expected = hashlib.sha256(fixture.read_bytes()).hexdigest()
    assert sha256_file(fixture, chunk_size=7) == expected
    with pytest.raises(ValueError, match="chunk_size must be positive"):
        sha256_file(fixture, chunk_size=0)


def test_configure_logging_writes_only_to_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging(Settings(log_level="DEBUG"))
    logging.getLogger("binsolve.test").debug("stderr-only diagnostic")

    captured = capsys.readouterr()
    assert "stderr-only diagnostic" in captured.err
    assert "stderr-only diagnostic" not in captured.out

    # Restore the default configuration for any code that runs after this test.
    configure_logging(Settings(log_level="WARNING"))
