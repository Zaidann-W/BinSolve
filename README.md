# BinSolve

BinSolve adalah toolkit CLI modular untuk analisis binary, debugging, dan pembelajaran eksploitasi binary pada challenge CTF yang terotorisasi serta lab riset keamanan lokal.

Status saat ini: **Milestone 0 (Foundation)**, **Milestone 1 (Initial Binary Scanner)**, dan tahap awal **Milestone 2 (Static Inspection)** selesai. Command inspeksi statis yang tersedia: `strings`, `symbols`, `functions`, `sections`, dan `segments`. Fitur seperti `disasm`, `debug`, `explain`, `notes`, `report`, dan `doctor` belum diimplementasikan.

## Fitur yang tersedia

- `binsolve scan <binary-path>` untuk analisis statis file ELF.
- `binsolve strings <binary-path>` untuk ekstraksi printable ASCII string beserta offset file.
- `binsolve symbols <binary-path>` untuk daftar simbol statis (`.symtab`) dan dinamis (`.dynsym`).
- `binsolve functions <binary-path>` untuk daftar function symbol yang terdefinisi, terurut berdasarkan alamat.
- `binsolve sections <binary-path>` untuk detail section header.
- `binsolve segments <binary-path>` untuk detail program header.
- Validasi input: file harus ada, berupa file reguler, tidak kosong, bisa dibaca, dan tidak melebihi batas ukuran.
- Identifikasi ELF dan ekstraksi metadata: class, arsitektur, endianness, tipe ELF, entry point, interpreter, needed libraries, section header, dan program header.
- Analisis mitigasi keamanan dasar: **NX**, **PIE**, **Canary**, dan **RELRO**.
- Setiap hasil mitigasi memuat status, evidence, penjelasan, dan limitasi deteksi.
- Fingerprint **SHA-256** dihitung secara streaming.
- Output terminal dengan Rich dan output JSON penuh lewat `--json` untuk setiap command inspeksi.
- Exit code konsisten dan pesan error yang ramah tanpa traceback untuk input tidak valid.
- Registry analyzer yang bisa diperluas tanpa mengubah orchestrator.
- Tidak mengeksekusi binary yang dipindai.

Command yang **belum** tersedia: `init`, `elf`, `protections`, `disasm`, `debug`, `explain`, `notes`, `report`, dan `doctor`.

## Kebutuhan

- Python 3.11 atau lebih baru.
- Linux. Pengujian dilakukan di WSL Ubuntu dengan Python 3.14.4.
- Tidak perlu GDB, binutils, Docker, atau Podman untuk menjalankan BinSolve saat ini.

## Instalasi

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

Untuk lingkungan pengembangan, termasuk pytest, Ruff, dan mypy:

```bash
python -m pip install -e ".[dev]"
binsolve --help
```

Alternatif tanpa console script:

```bash
python -m binsolve --help
```

## Penggunaan

```bash
binsolve --help
binsolve --version
binsolve scan ./chall
binsolve scan ./chall --json
binsolve scan ./chall --json > hasil.json

binsolve strings ./chall
binsolve strings ./chall --min-length 6 --limit 200
binsolve strings ./chall --json

binsolve symbols ./chall
binsolve symbols ./chall --json

binsolve functions ./chall
binsolve functions ./chall --json

binsolve sections ./chall
binsolve sections ./chall --json

binsolve segments ./chall
binsolve segments ./chall --json
```

Semua command hanya membaca binary. Tidak ada command yang menjalankan file target.

### Contoh output terminal

```text
BinSolve v0.1.0 | Binary Analysis Toolkit

FILE INFORMATION
Name     no_canary
Path     /path/to/chall
Size     15.7 KiB (16,032 bytes)
SHA-256  fdd94c8720dd69e307ec4055af1a97eafdd06939b755fe24180f71f4c3c3a33d
Format   ELF

ELF METADATA
Architecture      x86_64
Class             ELF64 (64-bit)
Endianness        Little Endian
Type              ET_DYN
Entry Point       0x0000000000001080
Interpreter       /lib64/ld-linux-x86-64.so.2
Needed Libraries  libc.so.6
Sections          31
Program Headers   14

SECURITY MITIGATIONS
Protection    Status     Evidence
NX            Enabled    PT_GNU_STACK is present without the execute flag (flags: R W).
PIE           Enabled    Dynamic tag DF_1_PIE is set in DT_FLAGS_1. ELF type is ET_DYN and a
                         PT_INTERP dynamic loader is present.
Canary        Unknown    No imported __stack_chk_fail, __stack_chk_fail_local, or __stack_chk_guard
                         symbol was found in the dynamic symbol table.
RELRO         Full       PT_GNU_RELRO segment is present. DF_BIND_NOW is set in DT_FLAGS. DF_1_NOW
                         is set in DT_FLAGS_1.

ANALYSIS
Status     Completed
Analyzers  elf.metadata, elf.protections
Execution  Not executed (passive static analysis)

NEXT STEPS
1. Canary is not confirmed: verify stack-protector checks in function prologues and epilogues during
disassembly.
2. Inspect symbols, functions, and strings with binsolve symbols, binsolve functions, and binsolve
   strings.
```

### Perintah inspeksi statis

| Command | Isi output | Catatan |
|---|---|---|
| `strings` | Printable ASCII string dan offset file | Default minimal 4 karakter, maksimal 1000 string. Atur dengan `--min-length` dan `--limit`. |
| `symbols` | Nama, tipe, binding, section, value, ukuran, dan sumber (`.symtab`/`.dynsym`) | Binary stripped tetap menampilkan simbol dinamis dan finding `elf.symtab.missing`. |
| `functions` | Function symbol terdefinisi, alamat, ukuran, section, sumber | Binary stripped memberi warning `elf.functions.incomplete`; belum ada function discovery lewat disassembly. |
| `sections` | Section header: nama, tipe, alamat, offset, ukuran, flag | Kosong dengan pesan jelas bila section header dihapus. |
| `segments` | Program header: tipe, flag, offset, virtual address, ukuran, alignment | Tetap berguna saat section header hilang. |

Contoh output `strings`:

```bash
binsolve strings ./chall --min-length 6 --limit 20
```

Jika batas `--limit` tercapai, JSON menyertakan finding `strings.limit_reached` dan output terminal menampilkan finding yang sama.

### Output JSON

`--json` mencetak satu objek JSON valid ke `stdout`. Log dan error tetap dikirim ke `stderr`, sehingga `stdout` aman untuk dipipe atau di-redirect. Field `schema_version` tetap `"1.0"`; penambahan `strings`, `symbols`, dan `functions` bersifat aditif.

Field utama:

- `schema_version`, `status`, `generated_at`
- `binary`: nama, path, ukuran, SHA-256, format
- `elf`: metadata ELF, daftar section, dan daftar program header
- `strings`: daftar string ASCII dengan offset
- `symbols`: daftar symbol table entry
- `functions`: daftar function symbol terdefinisi
- `protections`: daftar hasil mitigasi lengkap dengan evidence dan limitasi
- `findings`: temuan struktural, misalnya binary stripped, section header hilang, atau limit string
- `analyzers`: metadata analyzer yang dijalankan
- `next_steps`: saran langkah analisis berikutnya

Command selain `scan` hanya menjalankan analyzer yang relevan, sehingga field lain tetap ada tetapi berisi nilai default/kosong.

### Exit code

| Kode | Arti |
|---|---|
| `0` | Analisis selesai |
| `1` | File tidak ditemukan, bukan ELF, ELF rusak, atau error analisis lain |
| `2` | Kesalahan pemakaian CLI, misalnya argumen kurang atau opsi tidak dikenal |

## Interpretasi hasil mitigasi

| Proteksi | Metode deteksi | Status yang mungkin |
|---|---|---|
| NX | Flag eksekusi pada program header `PT_GNU_STACK` | `Enabled`, `Disabled`, `Unknown` bila segment tidak ada |
| PIE | Tipe ELF, `DF_1_PIE`, dan keberadaan `PT_INTERP` | `Enabled`, `Disabled`, `Unknown` untuk shared object atau ELF non-loadable |
| Canary | Simbol dinamis `__stack_chk_fail`, `__stack_chk_fail_local`, atau `__stack_chk_guard` | `Enabled` bila simbol ditemukan, `Unknown` bila tidak |
| RELRO | `PT_GNU_RELRO` dan tag eager binding (`DT_BIND_NOW`, `DF_BIND_NOW`, `DF_1_NOW`) | `Full`, `Partial`, `Disabled`, `Unknown` untuk `ET_REL`/`ET_CORE` |

Aturan penting:

- Hasil yang tidak meyakinkan tidak pernah dilaporkan sebagai `Disabled`.
- Canary yang tidak ditemukan lewat simbol dinamis dilaporkan sebagai `Unknown`, karena pengecekan bisa di-inline atau ditautkan secara statis.
- Shared object tidak otomatis dianggap PIE.
- RELRO parsial dilaporkan sebagai `status: enabled` dengan `detail: partial`.

Detail metode, evidence, dan limitasi ada di [docs/architecture.md](docs/architecture.md).

## Konfigurasi environment

| Variabel | Default | Keterangan |
|---|---|---|
| `BINSOLVE_MAX_BINARY_SIZE_BYTES` | `536870912` (512 MiB) | Batas ukuran file yang diterima. Nilai tidak valid kembali ke default. |
| `BINSOLVE_LOG_LEVEL` | `WARNING` | Level logging Python, misalnya `DEBUG`, `INFO`, `WARNING`. Log ditulis ke `stderr`. |

## Keamanan

- Semua command hanya membaca dan mem-parsing file. Binary tidak dijalankan.
- Tidak ada subprocess, eksekusi shell, atau koneksi jaringan pada Milestone 0-1 dan inspeksi statis ini.
- File diperlakukan sebagai input tidak tepercaya. Error parser ditangkap di batas parsing dan diubah menjadi error domain.
- Ukuran file dibatasi untuk mengurangi risiko konsumsi resource berlebihan.
- Ekstraksi string membaca file per chunk 1 MiB dan dibatasi jumlah string yang dikembalikan.
- Fitur eksekusi binary di masa depan wajib memakai konfirmasi eksplisit dan sandbox terisolasi.

## Struktur proyek

```text
.
├── pyproject.toml
├── README.md
├── LICENSE
├── src/binsolve/
│   ├── main.py
│   ├── cli/
│   │   ├── app.py
│   │   ├── common.py
│   │   └── commands/
│   │       ├── scan.py
│   │       ├── strings.py
│   │       ├── symbols.py
│   │       ├── functions.py
│   │       ├── sections.py
│   │       └── segments.py
│   ├── core/
│   │   ├── models.py
│   │   ├── errors.py
│   │   ├── config.py
│   │   ├── registry.py
│   │   └── orchestrator.py
│   ├── analyzers/
│   │   ├── __init__.py
│   │   └── elf/
│   │       ├── __init__.py
│   │       ├── parser.py
│   │       ├── metadata.py
│   │       ├── protections.py
│   │       ├── strings.py
│   │       ├── symbols.py
│   │       └── functions.py
│   ├── reporting/
│   │   ├── json.py
│   │   └── terminal.py
│   └── utils/
│       ├── hashing.py
│       └── filesystem.py
├── tests/
│   ├── test_cli.py
│   ├── test_core.py
│   ├── test_elf.py
│   ├── test_inspection.py
│   ├── test_protections.py
│   └── fixtures/
└── docs/
    ├── architecture.md
    └── development.md
```

Direktori `integrations/` dan `workspace/` belum dibuat karena fiturnya belum tersedia. `cli/common.py` menangani error printing dan menjalankan satu analyzer untuk command inspeksi.

## Pengembangan dan pengujian

```bash
pytest
ruff check .
ruff format --check .
mypy
```

Fixture ELF dapat dibangun ulang di Linux atau WSL:

```bash
bash tests/fixtures/build_fixtures.sh
```

Panduan lengkap ada di [docs/development.md](docs/development.md).

## Roadmap

- **Milestone 0**: Foundation. Selesai.
- **Milestone 1**: Initial Binary Scanner. Selesai.
- **Milestone 2**: Static Analysis. Sebagian selesai: `strings`, `symbols`, `functions`, `sections`, `segments`. Berikutnya: imports, disassembler Capstone (`disasm`), dan `explain`.
- **Milestone 3**: Debugging Integration dengan GDB.
- **Milestone 4**: Guided Learning dan challenge notes.
- **Milestone 5**: Workspace persisten dan report engine.

## Lisensi

MIT. Lihat [LICENSE](LICENSE).
