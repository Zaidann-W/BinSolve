"""ELF header, section, program header, and loader metadata extraction."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from binsolve import __version__
from binsolve.analyzers.elf.parser import (
    architecture_name,
    format_section_flags,
    format_segment_flags,
    get_dynamic_tags,
    open_elf,
)
from binsolve.core.models import (
    AnalyzerMetadata,
    AnalyzerResult,
    ELFMetadata,
    Endianness,
    Finding,
    FindingStatus,
    ProgramHeaderInfo,
    SectionInfo,
)


def _needed_libraries(elf: Any) -> list[str]:
    libraries: list[str] = []
    for tag in get_dynamic_tags(elf):
        if tag.entry.d_tag == "DT_NEEDED":
            library = str(tag.needed)
            if library and library not in libraries:
                libraries.append(library)
    return libraries


def _decode_interpreter(data: bytes) -> str:
    return data.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def extract_elf_metadata(elf: Any) -> ELFMetadata:
    """Extract structured metadata from an open pyelftools ELF object."""
    header = elf.header
    machine = str(header["e_machine"])

    sections = [
        SectionInfo(
            name=str(section.name),
            type=str(section["sh_type"]),
            address=int(section["sh_addr"]),
            offset=int(section["sh_offset"]),
            size=int(section["sh_size"]),
            flags=format_section_flags(int(section["sh_flags"])),
        )
        for section in elf.iter_sections()
    ]

    program_headers: list[ProgramHeaderInfo] = []
    interpreter: str | None = None
    for segment in elf.iter_segments():
        segment_type = str(segment["p_type"])
        program_headers.append(
            ProgramHeaderInfo(
                type=segment_type,
                flags=format_segment_flags(int(segment["p_flags"])),
                offset=int(segment["p_offset"]),
                virtual_address=int(segment["p_vaddr"]),
                file_size=int(segment["p_filesz"]),
                memory_size=int(segment["p_memsz"]),
                alignment=int(segment["p_align"]),
            )
        )
        if segment_type == "PT_INTERP" and interpreter is None:
            interpreter = _decode_interpreter(bytes(segment.data()))

    return ELFMetadata(
        elf_class=f"ELF{int(elf.elfclass)}",
        endianness=Endianness.LITTLE if elf.little_endian else Endianness.BIG,
        architecture=architecture_name(machine),
        machine=machine,
        elf_type=str(header["e_type"]),
        entry_point=int(header["e_entry"]),
        interpreter=interpreter,
        needed_libraries=_needed_libraries(elf),
        sections=sections,
        program_headers=program_headers,
    )


def _build_findings(metadata: ELFMetadata) -> list[Finding]:
    findings: list[Finding] = []
    sections = [section for section in metadata.sections if section.type != "SHT_NULL"]
    if not sections:
        findings.append(
            Finding(
                id="elf.section_headers.missing",
                category="structure",
                title="Section headers are missing",
                status=FindingStatus.WARNING,
                evidence=["No usable section headers were found in the ELF file."],
                explanation=(
                    "Section-based views may be unavailable, but program headers and "
                    "dynamic metadata can still be analyzed."
                ),
            )
        )
        return findings

    if not any(section.name == ".symtab" for section in sections):
        findings.append(
            Finding(
                id="elf.symtab.missing",
                category="structure",
                title="Symbol table is stripped",
                status=FindingStatus.INFO,
                evidence=["The .symtab section is not present."],
                explanation=(
                    "Static function and variable names were removed. Dynamic imports and "
                    "exported symbols may still be available."
                ),
            )
        )
    return findings


class ElfMetadataAnalyzer:
    """Analyzer that extracts ELF structure and loader metadata."""

    def __init__(self) -> None:
        self.metadata = AnalyzerMetadata(
            id="elf.metadata",
            name="ELF Metadata Analyzer",
            version=__version__,
            description="Extracts ELF header, section, program header, and loader metadata.",
        )

    def analyze(self, path: Path) -> AnalyzerResult:
        """Parse an ELF file and return its metadata plus structural findings."""
        with open_elf(path) as elf:
            metadata = extract_elf_metadata(elf)
        return AnalyzerResult(
            analyzer=self.metadata,
            elf=metadata,
            findings=_build_findings(metadata),
        )
