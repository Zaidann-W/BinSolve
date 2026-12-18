# Fixture ELF

Direktori ini berisi fixture ELF Linux x86_64 yang sudah dikompilasi untuk tes.

- `src/challenge.c`: program kecil dengan stack buffer lokal untuk memicu stack protector.
- `src/library.c`: shared library sederhana.
- `build_fixtures.sh`: script kompilasi ulang dengan variasi flag linker.
- `binaries/`: hasil kompilasi yang dipakai tes.

Fixture sengaja bervariasi pada PIE, NX, Canary, RELRO, simbol, dan section header agar detektor diuji pada evidence nyata, bukan data sintetis.

Membangun ulang:

```bash
bash tests/fixtures/build_fixtures.sh
```

Kebutuhan: `gcc`, `strip`, dan host Linux/WSL. Fixture yang tersimpan di repo ditujukan untuk arsitektur x86_64.
