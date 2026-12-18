"""Tests for static inspection commands: strings, symbols, functions, sections, segments."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest
from typer.testing import CliRunner

from binsolve.analyzers.elf import (
    FunctionsAnalyzer,
    StringsAnalyzer,
    SymbolsAnalyzer,
)
from binsolve.cli.app import app

runner = CliRunner()


def test_strings_extracts_printable_ascii_with_offsets(fixture_dir: Path) -> None:
    fixture = fixture_dir / "full_protected"
    result = StringsAnalyzer().analyze(fixture)

    assert result.findings == []
    match = next(item for item in result.strings if item.value == "hello from binsolve")
    raw = fixture.read_bytes()
    encoded = match.value.encode("ascii")
    assert raw[match.offset : match.offset + len(encoded)] == encoded


def test_strings_respects_min_length_and_limit(fixture_dir: Path) -> None:
    result = StringsAnalyzer(min_length=12, limit=3).analyze(fixture_dir / "full_protected")

    assert len(result.strings) == 3
    assert all(len(item.value) >= 12 for item in result.strings)
    assert [finding.id for finding in result.findings] == ["strings.limit_reached"]


def test_strings_rejects_invalid_options() -> None:
    with pytest.raises(ValueError, match="min_length"):
        StringsAnalyzer(min_length=0)
    with pytest.raises(ValueError, match="limit"):
        StringsAnalyzer(limit=0)


def test_strings_handles_values_spanning_read_chunks(
    fixture_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = (fixture_dir / "full_protected").read_bytes()
    chunk_size = 100
    target = (len(raw) // chunk_size + 2) * chunk_size
    start = target - 5
    marker = b"BOUNDARY_STRING"
    candidate = tmp_path / "chunked_elf"
    candidate.write_bytes(raw + b"\x00" * (start - len(raw)) + marker + b"\x00")

    monkeypatch.setattr("binsolve.analyzers.elf.strings._CHUNK_SIZE", chunk_size)
    result = StringsAnalyzer().analyze(candidate)

    found = next(item for item in result.strings if item.value == marker.decode("ascii"))
    assert found.offset == start


def test_symbols_lists_static_and_dynamic_entries(fixture_dir: Path) -> None:
    result = SymbolsAnalyzer().analyze(fixture_dir / "full_protected")
    by_name = {symbol.name: symbol for symbol in result.symbols}

    assert result.findings == []
    main = by_name["main"]
    assert main.type == "STT_FUNC"
    assert main.defined is True
    assert main.section == ".text"
    assert main.source == "symtab"
    imported = next(symbol for symbol in result.symbols if symbol.name.partition("@")[0] == "puts")
    assert imported.defined is False
    assert imported.section == "UND"
    assert imported.source == "symtab"


def test_symbols_reports_missing_static_symbol_table(fixture_dir: Path) -> None:
    result = SymbolsAnalyzer().analyze(fixture_dir / "stripped")

    assert result.symbols
    assert all(symbol.source == "dynsym" for symbol in result.symbols)
    assert [finding.id for finding in result.findings] == ["elf.symtab.missing"]


def test_symbols_falls_back_to_dynamic_segment_without_sections(
    fixture_dir: Path, tmp_path: Path
) -> None:
    raw = bytearray((fixture_dir / "full_protected").read_bytes())
    struct.pack_into("<Q", raw, 40, 0)
    struct.pack_into("<H", raw, 60, 0)
    struct.pack_into("<H", raw, 62, 0)
    sectionless = tmp_path / "sectionless_elf"
    sectionless.write_bytes(raw)

    result = SymbolsAnalyzer().analyze(sectionless)

    assert result.symbols
    assert all(symbol.source == "dynamic" for symbol in result.symbols)
    assert [finding.id for finding in result.findings] == ["elf.symtab.missing"]


def test_functions_are_sorted_and_deduplicated(fixture_dir: Path) -> None:
    result = FunctionsAnalyzer().analyze(fixture_dir / "full_protected")
    names = [function.name for function in result.functions]
    addresses = [function.address for function in result.functions]

    assert "main" in names
    assert "greet" in names
    assert addresses == sorted(addresses)
    assert len(names) == len(set(names))


def test_functions_warns_when_binary_is_stripped(fixture_dir: Path) -> None:
    result = FunctionsAnalyzer().analyze(fixture_dir / "stripped")

    assert result.functions == []
    assert [finding.id for finding in result.findings] == ["elf.functions.incomplete"]


def test_root_help_lists_inspection_commands() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    for command in ("scan", "strings", "symbols", "functions", "sections", "segments"):
        assert command in result.output


@pytest.mark.parametrize(
    ("command", "expected_header", "expected_text"),
    [
        ("strings", "ASCII STRINGS", "hello from binsolve"),
        ("symbols", "SYMBOLS", "main"),
        ("functions", "FUNCTIONS", "0x"),
        ("sections", "SECTIONS", ".text"),
        ("segments", "SEGMENTS", "PT_LOAD"),
    ],
)
def test_inspection_commands_render_human_output(
    fixture_dir: Path, command: str, expected_header: str, expected_text: str
) -> None:
    result = runner.invoke(app, [command, str(fixture_dir / "full_protected")])

    assert result.exit_code == 0, result.output
    assert expected_header in result.output
    assert expected_text in result.output


@pytest.mark.parametrize(
    ("command", "analyzer_id", "field"),
    [
        ("strings", "strings.ascii", "strings"),
        ("symbols", "elf.symbols", "symbols"),
        ("functions", "elf.functions", "functions"),
        ("sections", "elf.metadata", "elf"),
        ("segments", "elf.metadata", "elf"),
    ],
)
def test_inspection_commands_json_stdout_is_pure_json(
    fixture_dir: Path, command: str, analyzer_id: str, field: str
) -> None:
    result = runner.invoke(
        app,
        [command, str(fixture_dir / "full_protected"), "--json"],
    )

    assert result.exit_code == 0, result.output
    assert result.stdout.lstrip().startswith("{")
    payload = json.loads(result.stdout)
    assert payload["analyzers"][0]["id"] == analyzer_id
    assert payload[field]


def test_strings_cli_applies_min_length_and_limit(fixture_dir: Path) -> None:
    result = runner.invoke(
        app,
        [
            "strings",
            str(fixture_dir / "full_protected"),
            "--min-length",
            "10",
            "--limit",
            "2",
            "--json",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert len(payload["strings"]) == 2
    assert all(len(item["value"]) >= 10 for item in payload["strings"])
    assert [finding["id"] for finding in payload["findings"]] == ["strings.limit_reached"]


def test_inspection_command_missing_file_is_clean_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["symbols", str(tmp_path / "missing"), "--json"])

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Error:" in result.stderr
    assert "Traceback" not in result.stderr
