"""Application service that coordinates analyzers into one analysis result."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path

from binsolve.core.config import Settings
from binsolve.core.errors import AnalysisError, FileAccessError
from binsolve.core.models import (
    AnalysisResult,
    AnalyzerResult,
    BinaryInfo,
    ELFMetadata,
    Finding,
    ProtectionResult,
    ProtectionStatus,
)
from binsolve.core.registry import AnalyzerRegistry
from binsolve.utils.filesystem import validate_binary_file
from binsolve.utils.hashing import sha256_file

logger = logging.getLogger(__name__)

_STATIC_ANALYSIS_NOTE = (
    "Inspect symbols, functions, and strings with binsolve symbols, "
    "binsolve functions, and binsolve strings."
)


def build_next_steps(
    protections: list[ProtectionResult],
    findings: list[Finding],
    *,
    has_elf: bool = False,
) -> list[str]:
    """Suggest follow-up analysis steps from observed mitigations and findings."""
    by_name = {result.name: result for result in protections}
    steps: list[str] = []

    nx = by_name.get("NX")
    if nx is not None and nx.status is ProtectionStatus.DISABLED:
        steps.append(
            "NX is disabled: review executable stack usage and check for stack-based input buffers."
        )

    pie = by_name.get("PIE")
    if pie is not None and pie.status is ProtectionStatus.DISABLED:
        steps.append("PIE is disabled: inspect fixed addresses and the entry-point call flow.")

    canary = by_name.get("Canary")
    if canary is not None and canary.status is ProtectionStatus.UNKNOWN:
        steps.append(
            "Canary is not confirmed: verify stack-protector checks in function prologues "
            "and epilogues during disassembly."
        )

    relro = by_name.get("RELRO")
    if relro is not None and relro.status is ProtectionStatus.DISABLED:
        steps.append("RELRO is disabled: inspect writable GOT entries as corruption targets.")
    elif relro is not None and relro.detail == "partial":
        steps.append("RELRO is partial: inspect .got.plt and lazy-binding behavior.")

    if any(finding.id == "elf.section_headers.missing" for finding in findings):
        steps.append(
            "Section headers are missing: rely on program headers and dynamic metadata "
            "for further inspection."
        )

    if any(finding.id == "strings.limit_reached" for finding in findings):
        steps.append("String output was limited: rerun with a larger --limit value.")

    if not steps and protections:
        steps.append("Review program logic and input handling; all tested mitigations are enabled.")
    if has_elf:
        steps.append(_STATIC_ANALYSIS_NOTE)
    return steps


class AnalysisOrchestrator:
    """Run registered analyzers against a validated binary and aggregate their results."""

    def __init__(self, registry: AnalyzerRegistry, settings: Settings | None = None) -> None:
        self._registry = registry
        self._settings = settings if settings is not None else Settings.from_env()

    def _run_analyzers(self, path: Path) -> list[AnalyzerResult]:
        analyzers = self._registry.all()
        if not analyzers:
            raise AnalysisError(
                "No analyzers are registered.",
                hint="Register at least one analyzer before running an analysis.",
            )

        results: list[AnalyzerResult] = []
        for analyzer in analyzers:
            logger.debug("Running analyzer %s", analyzer.metadata.id)
            results.append(analyzer.analyze(path))
        return results

    def analyze(self, raw_path: Path) -> AnalysisResult:
        """Validate, analyze, fingerprint, and summarize the target ELF file."""
        validated = validate_binary_file(
            raw_path,
            max_size_bytes=self._settings.max_binary_size_bytes,
        )
        analyzer_results = self._run_analyzers(validated.path)

        try:
            digest = sha256_file(validated.path)
        except OSError as exc:
            raise FileAccessError(
                f"Cannot read file: {raw_path}",
                hint=str(exc),
            ) from exc

        elf_candidates: list[ELFMetadata] = [
            result.elf for result in analyzer_results if result.elf is not None
        ]
        elf = elf_candidates[0] if elf_candidates else None
        protections = [
            protection for result in analyzer_results for protection in result.protections
        ]
        strings = [item for result in analyzer_results for item in result.strings]
        symbols = [item for result in analyzer_results for item in result.symbols]
        functions = [item for result in analyzer_results for item in result.functions]
        findings = [finding for result in analyzer_results for finding in result.findings]

        return AnalysisResult(
            generated_at=datetime.now(UTC),
            binary=BinaryInfo(
                name=validated.path.name,
                path=validated.path,
                size_bytes=validated.size_bytes,
                sha256=digest,
                format="ELF",
            ),
            elf=elf,
            strings=strings,
            symbols=symbols,
            functions=functions,
            protections=protections,
            findings=findings,
            analyzers=[result.analyzer for result in analyzer_results],
            next_steps=build_next_steps(protections, findings, has_elf=elf is not None),
        )
