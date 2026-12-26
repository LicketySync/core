#!/usr/bin/env bash
# Clippy on every crate and its tests as another system compiles them, from
# Linux: CI's macOS and Windows jobs are the only builds of that code, once a
# day, and release.yml's of the static program for 32-bit ARM, whose sizes and
# C library (musl) differ from every other Linux build's. A lint links nothing
# and runs nothing, so the C libraries' build scripts get a stand-in for that
# system's compiler and archiver that writes empty files. A real build for that
# system must use another target directory, or it could take those for its own.
# Usage: ci/cross-clippy.sh macos|windows|arm. Needs `rustup target add` of the
# target below, and nothing of Apple's or Microsoft's. gate.sh and CI run it.
set -euo pipefail
cd "$(dirname "$0")/.."
case ${1:-} in
  macos) target=aarch64-apple-darwin ;;
  windows) target=x86_64-pc-windows-msvc ;;
  arm) target=armv7-unknown-linux-musleabihf ;;
  *)
    echo "usage: $0 macos|windows|arm" >&2
    exit 2
    ;;
esac

if ! rustup target list --installed | grep -qx "$target"; then
  echo "the Rust target $target is needed: rustup target add $target" >&2
  exit 1
fi

# At one path, not a temporary one: cargo runs the build scripts again, and lints
# every crate above them again, whenever these variables change.
tools=$(realpath -m "${CARGO_TARGET_DIR:-target}")/$1-stand-in
mkdir -p "$tools"
cat > "$tools/cc" <<'STAND_IN'
#!/bin/sh
# Makes each output it is asked for, empty: the file after -o, any archive, and
# what Microsoft's tools are given as -out:<file> and -Fo<file>.
previous=
for argument in "$@"; do
  case $previous:$argument in
    *:[-/]out:* | *:[-/]OUT:*) : > "${argument#?????}" ;;
    *:[-/]Fo*) : > "${argument#???}" ;;
    -o:* | *:*.a) : > "$argument" ;;
  esac
  previous=$argument
done
STAND_IN
chmod +x "$tools/cc"

export "CC_${target//-/_}=$tools/cc" "CXX_${target//-/_}=$tools/cc"
export "AR_${target//-/_}=$tools/cc" "RANLIB_${target//-/_}=true"
if [ "$1" = macos ]; then
  # Set, so that no build script asks xcrun for it; only the stand-in is told it.
  export SDKROOT=/
elif [ "$1" = windows ]; then
  # The objects that aws-lc-sys has ready, for want of the assembler NASM.
  export AWS_LC_SYS_PREBUILT_NASM=1
fi
# No sccache here: cc runs the C compiler through it too, and it refuses both the
# stand-in and an empty archive.
export RUSTC_WRAPPER='' CARGO_BUILD_RUSTC_WRAPPER=''
cargo clippy --workspace --all-targets --all-features --target "$target" -- -D warnings
