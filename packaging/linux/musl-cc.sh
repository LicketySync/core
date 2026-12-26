#!/usr/bin/env bash
# The C compiler and linker of the static programs, in in-container.sh's
# container, where it has the name of a Rust target. Ubuntu has GNU compilers
# for all three processors and musl's headers for each, but no compiler for
# musl but x86-64's own, so this gives the one the other's headers. Rust brings
# musl itself and its start files.
# For ARM, Rust links a static program that always loads at the same address,
# which helps whoever exploits a flaw in it. It is made one that loads anywhere,
# as for x86-64: with the start files for that, which Rust has too, and linker
# options, since GCC takes no -static-pie for 32-bit ARM.
set -euo pipefail
case ${0##*/} in
  x86_64-unknown-linux-musl) compiler=gcc headers=x86_64-linux-musl ;;
  aarch64-unknown-linux-musl) compiler=aarch64-linux-gnu-gcc headers=aarch64-linux-musl ;;
  armv7-unknown-linux-musleabihf) compiler=arm-linux-gnueabihf-gcc headers=arm-linux-musleabihf ;;
  *) echo "musl-cc.sh: no target is named ${0##*/}" >&2; exit 2 ;;
esac
given=()
for argument in "$@"; do
  case $argument in
    -static) given+=(-static -Wl,-pie,--no-dynamic-linker,-z,text) ;;
    -no-pie) ;;
    # Rust puts more arguments than the system takes into a file.
    @*) echo "musl-cc.sh: reads no arguments from a file" >&2; exit 2 ;;
    */self-contained/crt1.o) given+=("${argument%crt1.o}rcrt1.o") ;;
    */self-contained/crtbegin.o | */self-contained/crtend.o) given+=("${argument%.o}S.o") ;;
    *) given+=("$argument") ;;
  esac
done
exec "$compiler" -nostdinc -isystem "/usr/include/$headers" \
  -isystem "$("$compiler" -print-file-name=include)" ${given[@]+"${given[@]}"}
