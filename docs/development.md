# Panduan Pengembangan BinSolve

## Lingkungan

Target utama adalah Linux dengan Python 3.11+. Pengembangan saat ini diverifikasi di WSL Ubuntu dengan Python 3.14.4. GCC dan binutils hanya dibutuhkan untuk membangun ulang fixture tes, bukan untuk menjalankan BinSolve.

Contoh setup dari WSL:

```bash
cd "/mnt/c/path/ke/BinSolve"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Menjalankan verifikasi:

```bash
pytest
ruff check .
ruff format --check .
mypy
```

## Perintah pemeriksaan manual

```bash
binsolve --help
binsolve --version
python -m binsolve --help
binsolve scan tests/fixtures/binaries/full_protected
binsolve scan tests/fixtures/binaries/full_protected --json
binsolve strings tests/fixtures/binaries/full_protected
binsolve strings tests/fixtures/binaries/full_protected --min-length 6 --limit 20
binsolve symbols tests/fixtures/binaries/full_protected
binsolve symbols tests/fixtures/binaries/stripped
binsolve functions tests/fixtures/binaries/full_protected
binsolve sections tests/fixtures/binaries/full_protected
binsolve segments tests/fixtures/binaries/full_protected
```

Untuk debugging pipeline:

```bash
BINSOLVE_LOG_LEVEL=DEBUG binsolve scan tests/fixtures/binaries/full_protected
```

Log selalu ke `stderr`, jadi output JSON di `stdout` tetap bisa diparse.

## Struktur tes

| File | Cakupan |
|---|---|
| `tests/test_cli.py` | Help, version, output manusia, JSON murni, error, exit code, escaping markup |
| `tests/test_core.py` | Model, registry, orchestrator, settings, logging, hashing, JSON round-trip |
| `tests/test_elf.py` | Metadata ELF, SHA-256, finding struktur, file hilang/kosong/direktori, non-ELF, ELF rusak, batas ukuran, payload acak |
| `tests/test_protections.py` | Matriks status NX/PIE/Canary/RELRO, evidence, limitasi, fallback `Unknown` |
| `tests/test_inspection.py` | Strings (offset, chunk, limit), symbols, functions, output CLI/JSON, error handling command inspeksi |

Fixture ELF berada di `tests/fixtures/binaries/`. Fixture ini adalah binary Linux x86_64 yang dikompilasi dari `tests/fixtures/src/`. Tes tidak menjalankan binary tersebut.

## Matriks fixture

| Fixture | Flag build utama | Ekspektasi |
|---|---|---|
| `full_protected` | `-fstack-protector-all -fPIE -pie -Wl,-z,relro,-z,now` | NX enabled, PIE enabled, Canary enabled, Full RELRO |
| `no_canary` | `-fno-stack-protector -fPIE -pie -Wl,-z,relro,-z,now` | Canary unknown |
| `partial_relro` | `-fstack-protector-all -fPIE -pie -Wl,-z,relro,-z,lazy` | Partial RELRO |
| `no_relro` | `-fstack-protector-all -fPIE -pie -Wl,-z,norelro` | RELRO disabled |
| `exec_stack` | `-fno-stack-protector -no-pie -Wl,-z,execstack -Wl,-z,norelro` | NX disabled, PIE disabled, RELRO disabled, Canary unknown |
| `non_pie` | `-fno-stack-protector -no-pie -Wl,-z,relro,-z,now` | PIE disabled |
| `libfixture.so` | `-shared -fPIC -fno-stack-protector -Wl,-z,relro,-z,now` | PIE unknown, RELRO Full |
| `stripped` | Salinan `full_protected` setelah `strip --strip-all` | Finding `elf.symtab.missing` |

Membangun ulang fixture:

```bash
bash tests/fixtures/build_fixtures.sh
```

Script membutuhkan `gcc` dan `strip`. Fixture yang tersimpan di repo adalah ELF x86_64. Jika dibangun di arsitektur lain, ekspektasi arsitektur di `tests/test_elf.py` perlu disesuaikan.

## Menambah analyzer

1. Buat kelas dengan atribut `metadata: AnalyzerMetadata` dan method `analyze(self, path: Path) -> AnalyzerResult`.
2. Gunakan `open_elf()` dari `analyzers/elf/parser.py` untuk parsing ELF agar error tetap konsisten.
3. Kembalikan `AnalyzerResult` dengan hanya field yang relevan.
4. Daftarkan analyzer di `analyzers/__init__.py` pada `build_default_registry()` bila analyzer harus ikut `scan`.
5. Untuk command inspeksi khusus, buat command baru yang memanggil `run_analyzer_or_exit()` dari `cli/common.py` agar validasi dan error handling tetap sama.
6. Tambahkan tes unit dan tes integrasi orchestrator.

Contoh kerangka:

```python
from pathlib import Path

from binsolve import __version__
from binsolve.analyzers.elf.parser import open_elf
from binsolve.core.models import AnalyzerMetadata, AnalyzerResult, Finding, FindingStatus


class ExampleAnalyzer:
    def __init__(self) -> None:
        self.metadata = AnalyzerMetadata(
            id="elf.example",
            name="Example Analyzer",
            version=__version__,
            description="Example analyzer.",
        )

    def analyze(self, path: Path) -> AnalyzerResult:
        with open_elf(path) as _elf:
            finding = Finding(
                id="elf.example.note",
                category="example",
                title="Example",
                status=FindingStatus.INFO,
                evidence=["Example evidence."],
                explanation="Example explanation.",
            )
        return AnalyzerResult(analyzer=self.metadata, findings=[finding])
```

Analyzer tidak boleh mengeksekusi input, memanggil jaringan, atau menulis ke file target.

## Konvensi kode

- Source code, identifier, dan komentar dalam bahasa Inggris. Dokumentasi dalam bahasa Indonesia.
- Gunakan type hints dan pathlib.
- Lempar error domain dari `core.errors` untuk kegagalan yang diharapkan.
- Hindari `except Exception` kecuali di batas eksternal seperti parser atau boundary CLI.
- Jangan menaruh parsing atau logika bisnis di command Typer.
- Saat menampilkan data dari file atau path di Rich, gunakan `Text` atau `markup.escape`.
- Jangan menambah dependency tanpa kebutuhan nyata.
- Jangan menambah direktori kosong atau modul tanpa pemakai.

## Environment variable

| Variabel | Default | Perilaku nilai tidak valid |
|---|---|---|
| `BINSOLVE_MAX_BINARY_SIZE_BYTES` | `536870912` | Kembali ke default |
| `BINSOLVE_LOG_LEVEL` | `WARNING` | Kembali ke default |

## Status milestone

- Milestone 0 selesai.
- Milestone 1 selesai.
- Milestone 2 sebagian selesai: `strings`, `symbols`, `functions`, `sections`, dan `segments`.
- Berikutnya di Milestone 2: imports, `disasm` dengan Capstone, dan `explain`. Jangan menambahkan command Milestone 3+ sebelum inspeksi statis dan tesnya stabil.

Lihat [architecture.md](architecture.md) untuk detail desain dan batasan.
