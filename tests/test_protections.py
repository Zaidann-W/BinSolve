"""Tests for ELF mitigation detection and evidence quality."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from binsolve.analyzers.elf.protections import ProtectionAnalyzer
from binsolve.core.models import ProtectionResult, ProtectionStatus

ENABLED = ProtectionStatus.ENABLED
DISABLED = ProtectionStatus.DISABLED
UNKNOWN = ProtectionStatus.UNKNOWN

EXPECTED_PROTECTIONS: dict[str, dict[str, tuple[ProtectionStatus, str | None]]] = {
    "full_protected": {
        "NX": (ENABLED, None),
        "PIE": (ENABLED, None),
        "Canary": (ENABLED, None),
        "RELRO": (ENABLED, "full"),
    },
    "no_canary": {
        "NX": (ENABLED, None),
        "PIE": (ENABLED, None),
        "Canary": (UNKNOWN, None),
        "RELRO": (ENABLED, "full"),
    },
    "partial_relro": {
        "NX": (ENABLED, None),
        "PIE": (ENABLED, None),
        "Canary": (ENABLED, None),
        "RELRO": (ENABLED, "partial"),
    },
    "no_relro": {
        "NX": (ENABLED, None),
        "PIE": (ENABLED, None),
        "Canary": (ENABLED, None),
        "RELRO": (DISABLED, None),
    },
    "exec_stack": {
        "NX": (DISABLED, None),
        "PIE": (DISABLED, None),
        "Canary": (UNKNOWN, None),
        "RELRO": (DISABLED, None),
    },
    "non_pie": {
        "NX": (ENABLED, None),
        "PIE": (DISABLED, None),
        "Canary": (UNKNOWN, None),
        "RELRO": (ENABLED, "full"),
    },
    "libfixture.so": {
        "NX": (ENABLED, None),
        "PIE": (UNKNOWN, None),
        "Canary": (UNKNOWN, None),
        "RELRO": (ENABLED, "full"),
    },
}


def _by_name(result) -> dict[str, ProtectionResult]:
    return {protection.name: protection for protection in result.protections}


@pytest.mark.parametrize(("fixture_name", "expected"), EXPECTED_PROTECTIONS.items())
def test_protection_statuses(analyze_fixture, fixture_name: str, expected) -> None:
    result = analyze_fixture(fixture_name)
    protections = _by_name(result)

    assert [item.name for item in result.protections] == ["NX", "PIE", "Canary", "RELRO"]
    actual = {
        name: (protection.status, protection.detail) for name, protection in protections.items()
    }
    assert actual == expected


@pytest.mark.parametrize("fixture_name", sorted(EXPECTED_PROTECTIONS))
def test_every_protection_includes_evidence_explanation_and_limitations(
    analyze_fixture, fixture_name: str
) -> None:
    result = analyze_fixture(fixture_name)
    assert result.protections
    for protection in result.protections:
        assert protection.evidence
        assert all(evidence.strip() for evidence in protection.evidence)
        assert protection.explanation.strip()
        assert protection.limitations
        assert all(limit.strip() for limit in protection.limitations)


@pytest.mark.parametrize("fixture_name", ["no_canary", "non_pie", "exec_stack", "libfixture.so"])
def test_absent_canary_is_unknown_not_disabled(analyze_fixture, fixture_name: str) -> None:
    canary = _by_name(analyze_fixture(fixture_name))["Canary"]
    assert canary.status is UNKNOWN
    assert "does not prove" in canary.explanation


def test_canary_evidence_names_stack_check_symbol(analyze_fixture) -> None:
    canary = _by_name(analyze_fixture("full_protected"))["Canary"]
    assert canary.status is ENABLED
    assert any("__stack_chk" in evidence for evidence in canary.evidence)


def test_shared_library_is_not_misclassified_as_pie(analyze_fixture) -> None:
    pie = _by_name(analyze_fixture("libfixture.so"))["PIE"]
    assert pie.status is UNKNOWN
    assert "shared object" in pie.explanation.lower()


def test_full_relro_has_eager_binding_evidence(analyze_fixture) -> None:
    relro = _by_name(analyze_fixture("full_protected"))["RELRO"]
    assert relro.status is ENABLED
    assert relro.detail == "full"
    assert any("BIND_NOW" in evidence or "DF_1_NOW" in evidence for evidence in relro.evidence)


def test_partial_relro_reports_lazy_binding(analyze_fixture) -> None:
    relro = _by_name(analyze_fixture("partial_relro"))["RELRO"]
    assert relro.status is ENABLED
    assert relro.detail == "partial"
    assert any("No eager-binding flag" in evidence for evidence in relro.evidence)
    assert any(".got.plt" in limitation for limitation in relro.limitations)


def test_exec_stack_and_non_pie_evidence(analyze_fixture) -> None:
    exec_protections = _by_name(analyze_fixture("exec_stack"))
    assert exec_protections["NX"].status is DISABLED
    assert "execute flag" in exec_protections["NX"].evidence[0]
    assert exec_protections["PIE"].status is DISABLED
    assert "ET_EXEC" in exec_protections["PIE"].evidence[0]
    assert exec_protections["RELRO"].status is DISABLED
    assert "No PT_GNU_RELRO" in exec_protections["RELRO"].evidence[0]


def test_relro_unknown_for_relocatable_elf_type(fixture_dir: Path, tmp_path: Path) -> None:
    raw = bytearray((fixture_dir / "full_protected").read_bytes())
    struct.pack_into("<H", raw, 16, 1)  # e_type = ET_REL
    relocatable = tmp_path / "fake_relocatable"
    relocatable.write_bytes(raw)

    result = ProtectionAnalyzer().analyze(relocatable)
    protections = _by_name(result)
    assert protections["RELRO"].status is UNKNOWN
    assert "ET_REL" in protections["RELRO"].evidence[0]
    assert protections["PIE"].status is UNKNOWN
