"""Tests for ELF parsing, metadata extraction, and malformed input handling."""

from __future__ import annotations

import hashlib
import random
import struct
from pathlib import Path

import pytest

from binsolve.analyzers import build_default_registry
from binsolve.analyzers.elf.protections import ProtectionAnalyzer
from binsolve.core.config import Settings
from binsolve.core.errors import (
    BinaryNotFoundError,
    ELFParseError,
    EmptyFileError,
    FileTooLargeError,
    NotARegularFileError,
    UnsupportedBinaryError,
)
from binsolve.core.models import (
    AnalysisResult,
    AnalysisStatus,
    Endianness,
    FindingStatus,
    ProtectionStatus,
)
from binsolve.core.orchestrator import AnalysisOrchestrator


def test_binary_information_and_sha256(analyze_fixture, fixture_dir: Path) -> None:
    fixture = fixture_dir / "full_protected"
    result = analyze_fixture("full_protected")
    raw = fixture.read_bytes()

    assert result.status is AnalysisStatus.COMPLETED
    assert result.schema_version == "1.0"
    assert result.generated_at.tzinfo is not None
    assert result.binary.name == "full_protected"
    assert result.binary.path == fixture.resolve()
    assert result.binary.format == "ELF"
    assert result.binary.size_bytes == len(raw)
    assert result.binary.sha256 == hashlib.sha256(raw).hexdigest()


def test_metadata_extracts_elf_header_fields(analyze_fixture) -> None:
    result = analyze_fixture("full_protected")
    assert result.elf is not None
    elf = result.elf

    assert elf.elf_class == "ELF64"
    assert elf.bits == 64
    assert elf.endianness is Endianness.LITTLE
    assert elf.architecture == "x86_64"
    assert elf.machine == "EM_X86_64"
    assert elf.elf_type == "ET_DYN"
    assert elf.entry_point > 0
    assert elf.interpreter is not None
    assert "ld-linux" in elf.interpreter
    assert "libc.so.6" in elf.needed_libraries


def test_metadata_inspects_sections_and_program_headers(analyze_fixture) -> None:
    result = analyze_fixture("full_protected")
    assert result.elf is not None
    elf = result.elf

    sections = {section.name: section for section in elf.sections}
    assert ".text" in sections
    assert ".dynsym" in sections
    assert "X" in sections[".text"].flags
    assert sections[".text"].size > 0

    segment_types = {header.type for header in elf.program_headers}
    assert {"PT_LOAD", "PT_INTERP", "PT_DYNAMIC", "PT_GNU_STACK", "PT_GNU_RELRO"} <= segment_types
    stack_header = next(header for header in elf.program_headers if header.type == "PT_GNU_STACK")
    assert "E" not in stack_header.flags


def test_stripped_binary_reports_missing_symtab_finding(analyze_fixture) -> None:
    result = analyze_fixture("stripped")
    assert result.elf is not None

    section_names = {section.name for section in result.elf.sections}
    assert ".symtab" not in section_names
    stripped_findings = [
        finding for finding in result.findings if finding.id == "elf.symtab.missing"
    ]
    assert len(stripped_findings) == 1
    finding = stripped_findings[0]
    assert finding.status is FindingStatus.INFO
    assert finding.category == "structure"
    assert finding.evidence
    assert finding.explanation


def test_missing_section_headers_are_handled_safely(
    orchestrator: AnalysisOrchestrator, fixture_dir: Path, tmp_path: Path
) -> None:
    raw = bytearray((fixture_dir / "full_protected").read_bytes())
    assert raw[4] == 2  # ELF64 fixture
    struct.pack_into("<Q", raw, 40, 0)  # e_shoff
    struct.pack_into("<H", raw, 60, 0)  # e_shnum
    struct.pack_into("<H", raw, 62, 0)  # e_shstrndx
    patched = tmp_path / "sectionless_elf"
    patched.write_bytes(raw)

    result = orchestrator.analyze(patched)

    assert result.elf is not None
    assert result.elf.sections == []
    finding_ids = [finding.id for finding in result.findings]
    assert finding_ids == ["elf.section_headers.missing"]
    assert result.protections[0].name == "NX"
    assert result.protections[0].status is ProtectionStatus.ENABLED
    assert result.protections[2].name == "Canary"
    assert result.protections[2].status is ProtectionStatus.ENABLED
    assert next_steps_for(result, "Section headers are missing")


def next_steps_for(result: AnalysisResult, fragment: str) -> bool:
    return any(fragment in step for step in result.next_steps)


def test_rejects_missing_file(orchestrator: AnalysisOrchestrator, tmp_path: Path) -> None:
    with pytest.raises(BinaryNotFoundError, match="File not found") as exc_info:
        orchestrator.analyze(tmp_path / "does_not_exist")
    assert exc_info.value.hint is not None


def test_rejects_directory(orchestrator: AnalysisOrchestrator, tmp_path: Path) -> None:
    with pytest.raises(NotARegularFileError, match="Not a regular file"):
        orchestrator.analyze(tmp_path)


def test_rejects_empty_file(orchestrator: AnalysisOrchestrator, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    with pytest.raises(EmptyFileError, match="File is empty"):
        orchestrator.analyze(empty)


def test_rejects_non_elf_file(orchestrator: AnalysisOrchestrator, tmp_path: Path) -> None:
    text_file = tmp_path / "notes.txt"
    text_file.write_text("this is not an ELF binary", encoding="utf-8")
    with pytest.raises(UnsupportedBinaryError, match="not an ELF binary") as exc_info:
        orchestrator.analyze(text_file)
    assert exc_info.value.hint is not None
    assert "ELF" in exc_info.value.hint


def test_rejects_truncated_elf(
    orchestrator: AnalysisOrchestrator, fixture_dir: Path, tmp_path: Path
) -> None:
    truncated = tmp_path / "truncated"
    truncated.write_bytes((fixture_dir / "full_protected").read_bytes()[:32])
    with pytest.raises(ELFParseError, match="Malformed or unsupported ELF file"):
        orchestrator.analyze(truncated)


def test_rejects_invalid_elf_class(orchestrator: AnalysisOrchestrator, tmp_path: Path) -> None:
    invalid = tmp_path / "bad_class"
    invalid.write_bytes(b"\x7fELF\x09" + b"\x00" * 60)
    with pytest.raises(ELFParseError, match="Malformed or unsupported ELF file"):
        orchestrator.analyze(invalid)


def test_random_malformed_elf_payloads_fail_safely(
    orchestrator: AnalysisOrchestrator, tmp_path: Path
) -> None:
    rng = random.Random(1337)
    for index in range(12):
        payload = b"\x7fELF" + bytes(rng.getrandbits(8) for _ in range(rng.randint(4, 127)))
        target = tmp_path / f"malformed_{index}"
        target.write_bytes(payload)
        with pytest.raises(ELFParseError, match="Malformed or unsupported ELF file"):
            orchestrator.analyze(target)


def test_rejects_corrupt_section_header_table(
    orchestrator: AnalysisOrchestrator, fixture_dir: Path, tmp_path: Path
) -> None:
    raw = bytearray((fixture_dir / "full_protected").read_bytes())
    struct.pack_into("<Q", raw, 40, 0xFFFFFFFFFFFF)  # e_shoff far past EOF
    corrupt = tmp_path / "corrupt_sections"
    corrupt.write_bytes(raw)
    with pytest.raises(ELFParseError, match="Malformed or unsupported ELF file"):
        orchestrator.analyze(corrupt)


def test_rejects_file_over_configured_limit(fixture_dir: Path) -> None:
    limited = AnalysisOrchestrator(
        registry=build_default_registry(),
        settings=Settings(max_binary_size_bytes=16),
    )
    with pytest.raises(FileTooLargeError, match="size limit") as exc_info:
        limited.analyze(fixture_dir / "full_protected")
    assert exc_info.value.hint is not None
    assert "BINSOLVE_MAX_BINARY_BYTES" in exc_info.value.hint


def test_missing_gnu_stack_is_unknown_not_disabled(fixture_dir: Path, tmp_path: Path) -> None:
    raw = bytearray((fixture_dir / "full_protected").read_bytes())
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phentsize = struct.unpack_from("<H", raw, 54)[0]
    phnum = struct.unpack_from("<H", raw, 56)[0]
    patched_stack = False
    for index in range(phnum):
        offset = phoff + index * phentsize
        if struct.unpack_from("<I", raw, offset)[0] == 0x6474E551:  # PT_GNU_STACK
            struct.pack_into("<I", raw, offset, 0)  # PT_NULL
            patched_stack = True
            break
    assert patched_stack

    patched = tmp_path / "no_gnu_stack"
    patched.write_bytes(raw)
    result = ProtectionAnalyzer().analyze(patched)
    nx = next(item for item in result.protections if item.name == "NX")
    assert nx.status is ProtectionStatus.UNKNOWN
    assert "No PT_GNU_STACK" in nx.evidence[0]
