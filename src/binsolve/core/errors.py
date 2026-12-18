"""Domain exceptions used across BinSolve boundaries."""

from __future__ import annotations

from typing import ClassVar


class BinSolveError(Exception):
    """Base class for expected, user-facing BinSolve errors."""

    exit_code: ClassVar[int] = 1

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class InputFileError(BinSolveError):
    """Raised when an input path cannot be used as an analysis target."""


class BinaryNotFoundError(InputFileError):
    """Raised when the requested binary path does not exist."""


class NotARegularFileError(InputFileError):
    """Raised when the requested path is not a regular file."""


class EmptyFileError(InputFileError):
    """Raised when the requested file has zero bytes."""


class FileTooLargeError(InputFileError):
    """Raised when the file exceeds the configured analysis size limit."""


class FileAccessError(InputFileError):
    """Raised when an input file cannot be read."""


class InvalidBinaryError(BinSolveError):
    """Raised when input content is not a supported, well-formed binary."""


class UnsupportedBinaryError(InvalidBinaryError):
    """Raised when the input file is a valid file but not an ELF binary."""


class ELFParseError(InvalidBinaryError):
    """Raised when an ELF file is malformed or uses an unsupported encoding."""


class AnalysisError(BinSolveError):
    """Raised when the analysis pipeline cannot produce a result."""
