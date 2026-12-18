"""Shared, serializable data models for BinSolve analysis results."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Endianness(StrEnum):
    """Byte order used by an ELF image."""

    LITTLE = "little"
    BIG = "big"


class ProtectionStatus(StrEnum):
    """Tri-state result for a mitigation check."""

    ENABLED = "enabled"
    DISABLED = "disabled"
    UNKNOWN = "unknown"


class FindingStatus(StrEnum):
    """Severity of a general analysis finding."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class AnalysisStatus(StrEnum):
    """Lifecycle state of a completed analysis run."""

    COMPLETED = "completed"


class BinaryInfo(BaseModel):
    """Basic properties of the analyzed file."""

    model_config = ConfigDict(frozen=True)

    name: str
    path: Path
    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    format: str = "ELF"


class SectionInfo(BaseModel):
    """Summary of a single ELF section header."""

    model_config = ConfigDict(frozen=True)

    name: str
    type: str
    address: int = Field(ge=0)
    offset: int = Field(ge=0)
    size: int = Field(ge=0)
    flags: str


class ProgramHeaderInfo(BaseModel):
    """Summary of a single ELF program header."""

    model_config = ConfigDict(frozen=True)

    type: str
    flags: str
    offset: int = Field(ge=0)
    virtual_address: int = Field(ge=0)
    file_size: int = Field(ge=0)
    memory_size: int = Field(ge=0)
    alignment: int = Field(ge=0)


class ELFMetadata(BaseModel):
    """Static metadata extracted from an ELF file."""

    model_config = ConfigDict(frozen=True)

    elf_class: str
    endianness: Endianness
    architecture: str
    machine: str
    elf_type: str
    entry_point: int = Field(ge=0)
    interpreter: str | None = None
    needed_libraries: list[str] = Field(default_factory=list)
    sections: list[SectionInfo] = Field(default_factory=list)
    program_headers: list[ProgramHeaderInfo] = Field(default_factory=list)

    @property
    def bits(self) -> int:
        """Return 32 or 64 derived from the ELF class label."""
        return int(self.elf_class.removeprefix("ELF"))


class StringInfo(BaseModel):
    """One printable ASCII string found in a binary."""

    model_config = ConfigDict(frozen=True)

    offset: int = Field(ge=0)
    value: str


class SymbolInfo(BaseModel):
    """One symbol table entry from an ELF symbol table."""

    model_config = ConfigDict(frozen=True)

    name: str
    type: str
    binding: str
    visibility: str
    section: str
    value: int = Field(ge=0)
    size: int = Field(ge=0)
    defined: bool
    source: str


class FunctionInfo(BaseModel):
    """One function symbol with a resolved address."""

    model_config = ConfigDict(frozen=True)

    name: str
    address: int = Field(ge=0)
    size: int = Field(ge=0)
    section: str
    source: str


class ProtectionResult(BaseModel):
    """Result of one security mitigation check, including its evidence."""

    name: str
    status: ProtectionStatus
    detail: str | None = None
    evidence: list[str] = Field(min_length=1)
    explanation: str
    limitations: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """A general observation produced by an analyzer."""

    id: str
    category: str
    title: str
    status: FindingStatus
    evidence: list[str] = Field(default_factory=list)
    explanation: str


class AnalyzerMetadata(BaseModel):
    """Identity and version of a registered analyzer."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    version: str
    description: str


class AnalyzerResult(BaseModel):
    """Standardized envelope returned by every analyzer."""

    analyzer: AnalyzerMetadata
    elf: ELFMetadata | None = None
    strings: list[StringInfo] = Field(default_factory=list)
    symbols: list[SymbolInfo] = Field(default_factory=list)
    functions: list[FunctionInfo] = Field(default_factory=list)
    protections: list[ProtectionResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


class AnalysisResult(BaseModel):
    """Aggregated result of a single binary analysis run."""

    schema_version: Literal["1.0"] = "1.0"
    status: AnalysisStatus = AnalysisStatus.COMPLETED
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    binary: BinaryInfo
    elf: ELFMetadata | None = None
    strings: list[StringInfo] = Field(default_factory=list)
    symbols: list[SymbolInfo] = Field(default_factory=list)
    functions: list[FunctionInfo] = Field(default_factory=list)
    protections: list[ProtectionResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    analyzers: list[AnalyzerMetadata] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)
