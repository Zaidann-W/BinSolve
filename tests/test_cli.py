"""End-to-end tests for the BinSolve command-line interface."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from binsolve import __version__
from binsolve.cli.app import app

runner = CliRunner()


def _result_text(result) -> str:
    return result.output


def test_root_help_lists_scan() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "scan" in _result_text(result)
    assert "--version" in _result_text(result)


def test_version_option() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"BinSolve {__version__}" in _result_text(result)


def test_scan_help_documents_options() -> None:
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    text = _result_text(result)
    assert "--json" in text
    assert "BINARY_PATH" in text


def test_scan_human_output(fixture_dir: Path) -> None:
    result = runner.invoke(app, ["scan", str(fixture_dir / "full_protected")])
    assert result.exit_code == 0
    text = _result_text(result)
    for fragment in (
        "BinSolve",
        "FILE INFORMATION",
        "full_protected",
        "SHA-256",
        "ELF METADATA",
        "x86_64",
        "ELF64 (64-bit)",
        "Little Endian",
        "Entry Point",
        "SECURITY MITIGATIONS",
        "NX",
        "Canary",
        "RELRO",
        "Full",
        "Enabled",
        "ANALYSIS",
        "Completed",
        "Not executed",
        "NEXT STEPS",
        "all tested mitigations are enabled",
    ):
        assert fragment in text, f"missing {fragment!r}"


def test_scan_reports_stripped_finding(fixture_dir: Path) -> None:
    result = runner.invoke(app, ["scan", str(fixture_dir / "stripped")])
    assert result.exit_code == 0
    text = _result_text(result)
    assert "FINDINGS" in text
    assert "Symbol table is stripped" in text


def test_scan_json_output_is_pure_json(fixture_dir: Path) -> None:
    result = runner.invoke(app, ["scan", str(fixture_dir / "full_protected"), "--json"])
    assert result.exit_code == 0
    stdout = result.stdout
    payload = json.loads(stdout)

    assert stdout.lstrip().startswith("{")
    assert payload["status"] == "completed"
    assert payload["binary"]["name"] == "full_protected"
    assert payload["elf"]["architecture"] == "x86_64"
    assert [item["name"] for item in payload["protections"]] == ["NX", "PIE", "Canary", "RELRO"]
    assert payload["protections"][3]["detail"] == "full"


def test_scan_json_stdout_stays_clean_with_debug_logging(fixture_dir: Path) -> None:
    result = runner.invoke(
        app,
        ["scan", str(fixture_dir / "full_protected"), "--json"],
        env={"BINSOLVE_LOG_LEVEL": "DEBUG"},
    )
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["status"] == "completed"
    assert "Running analyzer" in result.stderr


def test_scan_missing_file_returns_exit_code_one(tmp_path: Path) -> None:
    missing = tmp_path / "missing_binary"
    result = runner.invoke(app, ["scan", str(missing)])
    assert result.exit_code == 1
    text = _result_text(result)
    assert "Error:" in text
    assert "File not found" in text
    assert "Hint:" in text
    assert "Traceback" not in text


def test_scan_non_elf_returns_exit_code_one(tmp_path: Path) -> None:
    text_file = tmp_path / "payload.txt"
    text_file.write_text("plain text", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(text_file)])
    assert result.exit_code == 1
    text = _result_text(result)
    assert "not an ELF binary" in text
    assert "ELF" in text
    assert "Traceback" not in text


def test_scan_malformed_elf_returns_exit_code_one(fixture_dir: Path, tmp_path: Path) -> None:
    truncated = tmp_path / "truncated_elf"
    truncated.write_bytes((fixture_dir / "full_protected").read_bytes()[:32])
    result = runner.invoke(app, ["scan", str(truncated)])
    assert result.exit_code == 1
    text = _result_text(result)
    assert "Malformed or unsupported ELF file" in text
    assert "Traceback" not in text


def test_scan_json_error_keeps_stdout_empty(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path / "missing"), "--json"])
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "File not found" in result.stderr


def test_scan_missing_argument_is_usage_error() -> None:
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 2


def test_scan_filename_with_markup_characters_is_escaped(fixture_dir: Path, tmp_path: Path) -> None:
    tricky = tmp_path / "[bold]chall"
    shutil.copyfile(fixture_dir / "full_protected", tricky)
    result = runner.invoke(app, ["scan", str(tricky)])
    assert result.exit_code == 0
    text = _result_text(result)
    assert "[bold]chall" in text
    assert "\x1b[" not in text
