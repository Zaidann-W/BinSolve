#!/usr/bin/env bash
# Rebuild the ELF test fixtures. Requires gcc, strip, and a Linux host (or WSL).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="$SCRIPT_DIR/binaries"
CC="${CC:-gcc}"
STRIP="${STRIP:-strip}"

mkdir -p "$OUT_DIR"

COMMON_FLAGS=(-O0 -Wall -Wextra)
CHALLENGE_SRC="$SCRIPT_DIR/src/challenge.c"
LIBRARY_SRC="$SCRIPT_DIR/src/library.c"

# PIE + NX + stack canary + Full RELRO.
"$CC" "${COMMON_FLAGS[@]}" -fstack-protector-all -fPIE -pie \
    -Wl,-z,relro,-z,now "$CHALLENGE_SRC" -o "$OUT_DIR/full_protected"

# PIE + NX + Full RELRO, deliberately without stack protector.
"$CC" "${COMMON_FLAGS[@]}" -fno-stack-protector -fPIE -pie \
    -Wl,-z,relro,-z,now "$CHALLENGE_SRC" -o "$OUT_DIR/no_canary"

# PIE + NX + stack canary + Partial RELRO (lazy binding allowed).
"$CC" "${COMMON_FLAGS[@]}" -fstack-protector-all -fPIE -pie \
    -Wl,-z,relro,-z,lazy "$CHALLENGE_SRC" -o "$OUT_DIR/partial_relro"

# PIE + NX + stack canary, no RELRO segment.
"$CC" "${COMMON_FLAGS[@]}" -fstack-protector-all -fPIE -pie \
    -Wl,-z,norelro "$CHALLENGE_SRC" -o "$OUT_DIR/no_relro"

# ET_EXEC + executable stack (NX disabled) + no RELRO.
"$CC" "${COMMON_FLAGS[@]}" -fno-stack-protector -no-pie \
    -Wl,-z,execstack -Wl,-z,norelro "$CHALLENGE_SRC" -o "$OUT_DIR/exec_stack"

# ET_EXEC + NX + Full RELRO, no stack protector.
"$CC" "${COMMON_FLAGS[@]}" -fno-stack-protector -no-pie \
    -Wl,-z,relro,-z,now "$CHALLENGE_SRC" -o "$OUT_DIR/non_pie"

# Shared library: ET_DYN without PT_INTERP and without DF_1_PIE.
"$CC" "${COMMON_FLAGS[@]}" -shared -fPIC -fno-stack-protector \
    -Wl,-z,relro,-z,now "$LIBRARY_SRC" -o "$OUT_DIR/libfixture.so"

# Copy with .symtab removed but section headers retained.
cp "$OUT_DIR/full_protected" "$OUT_DIR/stripped"
"$STRIP" --strip-all "$OUT_DIR/stripped"

echo "Fixtures rebuilt in $OUT_DIR"
