"""Filesystem validation for untrusted binary inputs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from binsolve.core.errors import (
    BinaryNotFoundError,
    EmptyFileError,
    FileAccessError,
    FileTooLargeError,
    NotARegularFileError,
)


@dataclass(frozen=True, slots=True)
class ValidatedFile:
    """A readable regular file that passed input validation."""

    path: Path
    size_bytes: int


def validate_binary_file(raw_path: Path, *, max_size_bytes: int) -> ValidatedFile:
    """Validate that a path points to a readable, non-empty regular file within the size limit."""
    candidate = raw_path.expanduser()
    if not candidate.exists():
        raise BinaryNotFoundError(
            f"File not found: {raw_path}",
            hint="Check the path and try again.",
        )
    if not candidate.is_file():
        raise NotARegularFileError(
            f"Not a regular file: {raw_path}",
            hint="Pass a path to an ELF file, not a directory or special file.",
        )

    try:
        resolved = candidate.resolve(strict=True)
        size_bytes = resolved.stat().st_size
    except OSError as exc:
        raise FileAccessError(
            f"Cannot access file: {raw_path}",
            hint=str(exc),
        ) from exc

    if size_bytes == 0:
        raise EmptyFileError(
            f"File is empty: {raw_path}",
            hint="Pass a non-empty ELF binary.",
        )
    if size_bytes > max_size_bytes:
        raise FileTooLargeError(
            f"File exceeds the configured size limit of {max_size_bytes} bytes: {raw_path}",
            hint="Increase BINSOLVE_MAX_BINARY_BYTES to analyze larger files.",
        )

    try:
        with resolved.open("rb") as stream:
            stream.read(1)
    except OSError as exc:
        raise FileAccessError(
            f"Cannot read file: {raw_path}",
            hint=str(exc),
        ) from exc

    return ValidatedFile(path=resolved, size_bytes=size_bytes)
