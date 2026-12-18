"""Printable ASCII string extraction from ELF files."""

from __future__ import annotations

import re
from pathlib import Path

from binsolve import __version__
from binsolve.analyzers.elf.parser import open_elf
from binsolve.core.errors import FileAccessError
from binsolve.core.models import (
    AnalyzerMetadata,
    AnalyzerResult,
    Finding,
    FindingStatus,
    StringInfo,
)

_PRINTABLE_ASCII = re.compile(rb"[\x20-\x7e]+")
_CHUNK_SIZE = 1024 * 1024


class StringsAnalyzer:
    """Extract printable ASCII strings with file offsets."""

    def __init__(self, *, min_length: int = 4, limit: int = 1000) -> None:
        if min_length < 1:
            raise ValueError("min_length must be at least 1")
        if limit < 1:
            raise ValueError("limit must be at least 1")
        self._min_length = min_length
        self._limit = limit
        self.metadata = AnalyzerMetadata(
            id="strings.ascii",
            name="ASCII Strings Analyzer",
            version=__version__,
            description="Extracts printable ASCII strings with file offsets.",
        )

    def analyze(self, path: Path) -> AnalyzerResult:
        """Extract strings from an ELF file without executing it."""
        # Keep format validation consistent with the other ELF analyzers.
        with open_elf(path):
            pass

        strings: list[StringInfo] = []
        findings: list[Finding] = []
        carry = b""
        file_offset = 0
        limit_reached = False

        try:
            with path.open("rb") as stream:
                while True:
                    chunk = stream.read(_CHUNK_SIZE)
                    if not chunk:
                        break

                    data = carry + chunk
                    data_offset = file_offset - len(carry)
                    carry = b""

                    for match in _PRINTABLE_ASCII.finditer(data):
                        if match.end() == len(data):
                            carry = match.group()
                            break
                        if len(match.group()) < self._min_length:
                            continue
                        strings.append(
                            StringInfo(
                                offset=data_offset + match.start(),
                                value=match.group().decode("ascii"),
                            )
                        )
                        if len(strings) >= self._limit:
                            limit_reached = True
                            break

                    if limit_reached:
                        break
                    file_offset += len(chunk)

                if not limit_reached and len(carry) >= self._min_length:
                    strings.append(
                        StringInfo(
                            offset=file_offset - len(carry),
                            value=carry.decode("ascii"),
                        )
                    )
        except OSError as exc:
            raise FileAccessError(f"Cannot read file: {path}", hint=str(exc)) from exc

        if limit_reached:
            findings.append(
                Finding(
                    id="strings.limit_reached",
                    category="content",
                    title="String output limit reached",
                    status=FindingStatus.INFO,
                    evidence=[
                        f"Output stopped after {self._limit} strings "
                        f"(minimum length {self._min_length})."
                    ],
                    explanation="Increase --limit to include more strings.",
                )
            )

        return AnalyzerResult(
            analyzer=self.metadata,
            strings=strings,
            findings=findings,
        )
