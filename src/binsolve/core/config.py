"""Runtime settings and logging configuration loaded from environment variables."""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass

DEFAULT_MAX_BINARY_SIZE_BYTES = 512 * 1024 * 1024
DEFAULT_LOG_LEVEL = "WARNING"
ENV_MAX_BINARY_SIZE = "BINSOLVE_MAX_BINARY_BYTES"
ENV_LOG_LEVEL = "BINSOLVE_LOG_LEVEL"


def _parse_max_binary_size(raw_value: str | None) -> int:
    if raw_value is None:
        return DEFAULT_MAX_BINARY_SIZE_BYTES
    try:
        parsed = int(raw_value.strip())
    except ValueError:
        return DEFAULT_MAX_BINARY_SIZE_BYTES
    return parsed if parsed > 0 else DEFAULT_MAX_BINARY_SIZE_BYTES


def _parse_log_level(raw_value: str | None) -> str:
    if raw_value is None:
        return DEFAULT_LOG_LEVEL
    candidate = raw_value.strip().upper()
    if candidate in logging.getLevelNamesMapping():
        return candidate
    return DEFAULT_LOG_LEVEL


@dataclass(frozen=True, slots=True)
class Settings:
    """Application settings with environment-variable overrides."""

    max_binary_size_bytes: int = DEFAULT_MAX_BINARY_SIZE_BYTES
    log_level: str = DEFAULT_LOG_LEVEL

    def __post_init__(self) -> None:
        if self.max_binary_size_bytes <= 0:
            raise ValueError("max_binary_size_bytes must be positive")

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from environment variables, falling back to safe defaults."""
        return cls(
            max_binary_size_bytes=_parse_max_binary_size(os.environ.get(ENV_MAX_BINARY_SIZE)),
            log_level=_parse_log_level(os.environ.get(ENV_LOG_LEVEL)),
        )


def configure_logging(settings: Settings | None = None) -> None:
    """Configure diagnostic logging on stderr so stdout stays clean for data output."""
    active = settings if settings is not None else Settings.from_env()
    logging.basicConfig(
        stream=sys.stderr,
        level=active.log_level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        force=True,
    )
