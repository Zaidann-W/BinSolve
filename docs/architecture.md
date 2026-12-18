# Arsitektur BinSolve

Dokumen ini menjelaskan arsitektur yang berlaku untuk Milestone 0, Milestone 1, dan tahap awal Milestone 2 (inspeksi statis: `strings`, `symbols`, `functions`, `sections`, `segments`). Fokusnya adalah scanner dan inspector ELF pasif dengan output terstruktur.

## Tujuan dan batasan

- Modular Monolith dengan pemisahan tanggung jawab yang jelas.
- Analyzer berdiri sendiri, dapat didaftarkan lewat registry, dan mengembalikan struktur standar.
- CLI hanya menangani argumen, exit code, dan pemanggilan layanan. Tidak ada logika parsing ELF di CLI.
- Core tidak bergantung pada Typer atau Rich.
- Tidak ada eksekusi binary, subprocess, atau akses jaringan pada milestone ini.
- Hanya format ELF yang didukung.

## Lapisan

```text
CLI (Typer)
  ├── scan -> default registry
  ├── strings/symbols/functions/sections/segments -> single-analyzer registry
  └── AnalysisOrchestrator
        ├── validate_binary_file()
        ├── AnalyzerRegistry
        │     ├── ElfMetadataAnalyzer
        │     ├── ProtectionAnalyzer
        │     ├── StringsAnalyzer
        │     ├── SymbolsAnalyzer
        │     └── FunctionsAnalyzer
        ├── sha256_file()
        └── build_next_steps()
              │
              ▼
        AnalysisResult (Pydantic)
              │
              ├── reporting/terminal.py (Rich)
              └── reporting/json.py (JSON)
```

Arah dependensi:

1. `cli` bergantung pada `analyzers` (untuk wiring), `core`, dan `reporting`.
2. `core.orchestrator` hanya bergantung pada kontrak `AnalyzerRegistry` dan model. Core tidak mengimpor analyzer konkret.
3. `analyzers.elf` bergantung pada `core.models`, `core.errors`, dan helper parser.
4. `reporting` hanya menerima `AnalysisResult`.
5. `utils` tidak bergantung pada lapisan lain, kecuali tipe error di `core.errors`.

## Alur `binsolve scan`

1. Typer memvalidasi bentuk argumen. Kesalahan bentuk argumen menghasilkan exit code `2`.
2. `scan` membuat orchestrator dengan registry default.
3. `AnalysisOrchestrator.analyze()` memvalidasi path dan ukuran file.
4. Orchestrator menjalankan analyzer sesuai urutan registrasi.
5. `ElfMetadataAnalyzer` membuka file, memeriksa magic ELF, mengekstrak metadata, dan membuat temuan struktural.
6. `ProtectionAnalyzer` membuka file dan menghitung NX, PIE, Canary, lalu RELRO.
7. Setelah analyzer berhasil, orchestrator menghitung SHA-256 secara streaming. File non-ELF gagal sebelum hashing.
8. Orchestrator menggabungkan hasil analyzer, membuat `BinaryInfo`, dan menyusun `next_steps`.
9. `scan` memilih renderer: tabel Rich atau JSON.
10. Error domain ditangkap di batas CLI, dicetak ke `stderr`, lalu dipetakan ke exit code.

## Alur command inspeksi statis

1. Typer memvalidasi argumen dan opsi command (`--json`, `--min-length`, `--limit`).
2. `cli/common.py` membuat registry berisi satu analyzer yang relevan.
3. `AnalysisOrchestrator.analyze()` tetap menjalankan validasi file, hashing, dan agregasi yang sama dengan `scan`.
4. Analyzer membaca file tanpa mengeksekusinya:
   - `StringsAnalyzer`: ekstraksi printable ASCII per chunk dengan offset file.
   - `SymbolsAnalyzer`: pembacaan `.symtab` dan `.dynsym` (fallback `PT_DYNAMIC` bila section header hilang).
   - `FunctionsAnalyzer`: filter `STT_FUNC` yang terdefinisi dari hasil ekstraksi simbol.
   - `ElfMetadataAnalyzer`: section header untuk `sections` dan program header untuk `segments`.
5. Renderer terminal atau JSON mencetak `AnalysisResult`.
6. Error domain yang sama dipetakan ke exit code `1`; kesalahan argumen tetap `2`.

## Tanggung jawab modul

| Modul | Tanggung jawab |
|---|---|
| `cli/app.py` | Root Typer app, opsi `--version`, registrasi command, konfigurasi logging |
| `cli/common.py` | Helper error printing dan eksekusi satu analyzer untuk command inspeksi |
| `cli/commands/scan.py` | Command `scan`, pemilihan renderer, pemetaan error ke exit code |
| `cli/commands/strings.py` | Command `strings` dengan opsi `--min-length` dan `--limit` |
| `cli/commands/symbols.py` | Command `symbols` |
| `cli/commands/functions.py` | Command `functions` |
| `cli/commands/sections.py` | Command `sections` |
| `cli/commands/segments.py` | Command `segments` |
| `core/models.py` | Model Pydantic untuk input, metadata, hasil analyzer, dan hasil agregat |
| `core/errors.py` | Hierarki exception domain |
| `core/config.py` | Settings dari environment dan konfigurasi logging ke `stderr` |
| `core/registry.py` | Protocol `Analyzer` dan `AnalyzerRegistry` |
| `core/orchestrator.py` | Validasi, eksekusi analyzer, hashing, agregasi, saran langkah berikutnya |
| `analyzers/elf/parser.py` | Pembukaan ELF yang aman dan helper metadata tingkat rendah |
| `analyzers/elf/metadata.py` | Ekstraksi header, section, program header, interpreter, library, temuan struktur |
| `analyzers/elf/protections.py` | Deteksi NX, PIE, Canary, RELRO |
| `analyzers/elf/strings.py` | Ekstraksi printable ASCII string dengan offset dan batas output |
| `analyzers/elf/symbols.py` | Ekstraksi simbol `.symtab`/`.dynsym` dan finding symtab hilang |
| `analyzers/elf/functions.py` | Daftar function symbol terdefinisi dari hasil ekstraksi simbol |
| `analyzers/__init__.py` | Composition root untuk registry default `scan` |
| `reporting/terminal.py` | Presentasi tabel Rich untuk scan dan command inspeksi |
| `reporting/json.py` | Serialisasi JSON |
| `utils/filesystem.py` | Validasi file input |
| `utils/hashing.py` | SHA-256 streaming |

## Model data

Semua model berada di `core/models.py` dan memakai Pydantic v2.

- `BinaryInfo`: nama, path, ukuran, SHA-256, format.
- `SectionInfo` dan `ProgramHeaderInfo`: ringkasan section dan program header.
- `ELFMetadata`: class, endianness, arsitektur, machine, tipe ELF, entry point, interpreter, needed libraries, sections, program headers.
- `StringInfo`: `offset`, `value`.
- `SymbolInfo`: `name`, `type`, `binding`, `visibility`, `section`, `value`, `size`, `defined`, `source`.
- `FunctionInfo`: `name`, `address`, `size`, `section`, `source`.
- `ProtectionResult`: `name`, `status`, `detail`, `evidence`, `explanation`, `limitations`.
- `Finding`: `id`, `category`, `title`, `status`, `evidence`, `explanation`.
- `AnalyzerMetadata`: `id`, `name`, `version`, `description`.
- `AnalyzerResult`: amplop standar yang dikembalikan analyzer. Field yang tidak diisi analyzer tetap bernilai default.
- `AnalysisResult`: hasil agregat yang dikonsumsi reporting, termasuk `strings`, `symbols`, dan `functions`.

Enum:

- `ProtectionStatus`: `enabled`, `disabled`, `unknown`.
- `FindingStatus`: `info`, `warning`, `error`.
- `Endianness`: `little`, `big`.
- `AnalysisStatus`: `completed`.

`AnalysisResult` memiliki `schema_version: "1.0"` agar perubahan format JSON di masa depan bisa dilacak.

## Registry dan ekstensibilitas

Analyzer cukup memenuhi protocol struktural:

```python
class Analyzer(Protocol):
    metadata: AnalyzerMetadata

    def analyze(self, path: Path) -> AnalyzerResult: ...
```

Registry menyimpan analyzer berdasarkan `metadata.id`, menolak ID duplikat, dan mempertahankan urutan registrasi. Orchestrator tidak mengetahui analyzer konkret. Untuk menambah analyzer, implementasikan protocol lalu daftarkan di `build_default_registry()` atau registry khusus pada pemanggil.

Setiap analyzer membuka file sendiri. Konsekuensinya analyzer tetap independen dan mudah diuji, tetapi file yang berubah saat proses scan berlangsung dapat menghasilkan data yang tidak konsisten. Ini diterima untuk analisis lokal pada milestone ini.

## Metode deteksi proteksi

### NX

- `PT_GNU_STACK` ada dan flag `PF_X` tidak aktif: `enabled`.
- `PT_GNU_STACK` ada dan flag `PF_X` aktif: `disabled`.
- `PT_GNU_STACK` tidak ada: `unknown`, karena perilaku stack bergantung pada kernel dan arsitektur.

Limitasi: metadata ini hanya menjelaskan izin stack, bukan semua mapping executable. NX tidak mencegah ROP.

### PIE

- `ET_EXEC`: `disabled`.
- `ET_DYN` dengan `DF_1_PIE` atau `PT_INTERP`: `enabled`.
- `ET_DYN` tanpa keduanya: `unknown`. File bisa berupa shared object atau static PIE tanpa penanda.
- Tipe selain `ET_EXEC`/`ET_DYN`: `unknown`.

Limitasi: PIE baru efektif bila ASLR aktif saat runtime. Static analysis tidak bisa memastikan kondisi kernel.

### Canary

- Simbol dinamis `__stack_chk_fail`, `__stack_chk_fail_local`, atau `__stack_chk_guard` ditemukan: `enabled`.
- Tidak ditemukan: `unknown`, bukan `disabled`.

Alasannya, stack check bisa di-inline, ditautkan statis, atau disediakan runtime lain. Kehadiran simbol juga hanya membuktikan runtime stack-check direferensikan, bukan bahwa setiap fungsi diproteksi.

### RELRO

- `PT_GNU_RELRO` tidak ada pada file loadable: `disabled`.
- `PT_GNU_RELRO` ada dan ada `DT_BIND_NOW`, `DF_BIND_NOW`, atau `DF_1_NOW`: `enabled` dengan `detail: "full"`.
- `PT_GNU_RELRO` ada tanpa eager binding: `enabled` dengan `detail: "partial"`.
- `ET_REL` atau `ET_CORE`: `unknown`, karena RELRO baru berlaku setelah linking atau loading.

Limitasi: Partial RELRO masih memungkinkan lazy binding dan dapat menyisakan `.got.plt` writable. Full RELRO hanya melindungi region yang tercakup `PT_GNU_RELRO`.

## Ekstraksi inspeksi statis

### Strings

- `StringsAnalyzer` membaca file per chunk 1 MiB dan mencari byte printable ASCII (`0x20`-`0x7e`).
- Nilai yang melintasi batas chunk digabung sebelum disimpan, dan offset dihitung relatif terhadap awal file.
- Default minimal panjang 4 karakter dan maksimal 1000 string; keduanya dapat diatur lewat opsi CLI.
- Bila limit tercapai, analyzer berhenti dan menambahkan finding `strings.limit_reached`.
- Hanya ASCII; UTF-16 dan encoding lain belum didukung.

### Symbols

- `SymbolsAnalyzer` membaca `.symtab` lalu `.dynsym`, dengan fallback ke `PT_DYNAMIC` bila section header tidak ada.
- Setiap entri menyimpan nama asli, tipe, binding, visibility, section, value, ukuran, status defined, dan sumber tabel.
- Entri duplikat dengan nama dasar, value, section, status defined, dan tipe yang sama digabung; `.symtab` diprioritaskan.
- Nama impor dapat membawa suffix versi, misalnya `puts@GLIBC_2.2.5`.
- Jika `.symtab` tidak ada, analyzer menambahkan finding `elf.symtab.missing` dan tetap mengembalikan simbol dinamis.

### Functions

- `FunctionsAnalyzer` memakai ekstraksi simbol yang sama dan mengambil symbol `STT_FUNC` yang terdefinisi.
- Hasil diduplikasi dan diurutkan berdasarkan alamat lalu nama.
- Binary stripped hanya punya simbol dinamis; analyzer menambahkan warning `elf.functions.incomplete`.
- Belum ada function discovery dari disassembly, jadi daftar fungsi binary stripped bisa kosong.

### Sections dan segments

- Keduanya memakai `ElfMetadataAnalyzer` yang sudah ada; command hanya memilih renderer tabel yang relevan.
- `sections` menampilkan nama, tipe, alamat, offset, ukuran, dan flag section.
- `segments` menampilkan tipe, flag, offset, virtual address, ukuran file/memori, dan alignment program header.
- Jika section header hilang, `sections` menampilkan pesan kosong; `segments` tetap dapat menampilkan program header.

## Error handling dan exit code

- Semua error yang diharapkan mewarisi `BinSolveError`.
- Error filesystem: `BinaryNotFoundError`, `NotARegularFileError`, `EmptyFileError`, `FileTooLargeError`, `FileAccessError`.
- Error konten: `UnsupportedBinaryError` dan `ELFParseError`.
- Error pipeline: `AnalysisError`.
- Semua error domain saat ini memakai exit code `1`.
- Kesalahan pemakaian CLI ditangani Typer dengan exit code `2`.
- `open_elf()` adalah batas parsing. Exception dari pyelftools untuk input rusak diubah menjadi `ELFParseError` dengan pesan stabil. `KeyboardInterrupt` dan `SystemExit` tidak ditangkap.

## Keamanan

- Tidak ada API eksekusi, subprocess, shell, atau jaringan di kode runtime.
- Input diperlakukan sebagai file tidak tepercaya.
- Batas ukuran default 512 MiB dapat diubah lewat environment.
- SHA-256 dihitung per chunk agar file besar tidak dimuat seluruhnya ke memori.
- `StringsAnalyzer` juga membaca per chunk, membatasi jumlah output, dan tidak menjalankan file.
- Nilai dari file atau path yang ditampilkan di Rich dirender sebagai `Text` atau di-escape agar markup terminal tidak diinterpretasikan.
- Analisis berjalan dalam proses yang sama dengan CLI. Belum ada timeout per analyzer atau isolasi proses karena belum ada eksekusi binary atau subprocess.

## Keputusan struktural

- `integrations/` dan `workspace/` tidak dibuat pada Milestone 0-1 dan tahap inspeksi statis ini karena belum ada fitur yang memakainya.
- `reporting/terminal.py` ditambahkan di luar daftar awal agar presentasi Rich terpisah dari CLI dan core.
- `tests/test_core.py` ditambahkan untuk model, registry, orchestrator, config, dan serialisasi.
- `tests/test_inspection.py` mencakup analyzer dan command inspeksi statis.
- Pydantic v2 dipilih dari opsi "Pydantic atau dataclasses" karena validasi model dan serialisasi JSON langsung tersedia.
- `analyzers/__init__.py` berfungsi sebagai composition root untuk registry default `scan`, sehingga `core` tidak mengimpor analyzer konkret.
- Command inspeksi membuat registry berisi satu analyzer lewat `cli/common.py`, sehingga `scan` tetap ringan dan JSON tetap fokus.

## Keterbatasan saat ini

- Hanya ELF; belum ada dukungan PE, Mach-O, arsip, atau file terkompresi.
- Deteksi bersifat statis dan terbatas pada empat mitigasi. Fortify, CET, seccomp, dan hardening lain belum diperiksa.
- `strings` hanya mendukung printable ASCII dan membatasi output default 1000 string.
- `symbols` dan `functions` bergantung pada tabel simbol; binary stripped tidak bisa dipulihkan nama fungsinya tanpa disassembly.
- Belum ada output Markdown, workspace SQLite, atau penyimpanan hasil.
- Analisis file dengan section header hilang memakai fallback ke `PT_DYNAMIC` untuk simbol dinamis, tetapi tool lain mungkin tetap membutuhkan section header.
- Belum ada timeout per file atau per analyzer. Perlindungan resource saat ini berupa batas ukuran file dan limit string.
- Belum diuji di Python 3.11-3.13 atau distribusi Linux native. Verifikasi dilakukan di WSL Ubuntu dengan Python 3.14.4.
