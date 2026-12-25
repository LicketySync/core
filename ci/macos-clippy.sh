#!/usr/bin/env bash
# Clippy on every crate and its tests as macOS compiles them, from Linux: CI's
# macOS job is the only build of that code, and may wait a day for a runner.
# A lint links nothing and runs nothing, so the C libraries' build scripts get
# a stand-in for Apple's compiler and archiver that writes empty files.
# A real macOS build needs another target directory: it could take those for its own.
# Needs `rustup target add aarch64-apple-darwin`, and nothing of Apple's.
# gate.sh and CI run it.
set -euo pipefail
cd "$(dirname "$0")/.."
target=aarch64-apple-darwin

if ! rustup target list --installed | grep -qx "$target"; then
  echo "the Rust target $target is needed: rustup target add $target" >&2
  exit 1
fi

# At one path, not a temporary one: cargo runs the build scripts again, and lints
# every crate above them again, whenever these variables change.
tools=$(realpath -m "${CARGO_TARGET_DIR:-target}")/macos-stand-in
mkdir -p "$tools"
cat > "$tools/cc" <<'EOF'
#!/bin/sh
# Makes each output it is asked for, empty: the file after -o, and any archive.
previous=
for argument in "$@"; do
  case $previous:$argument in
    -o:* | *:*.a) : > "$argument" ;;
  esac
  previous=$argument
done
EOF
chmod +x "$tools/cc"

export CC_aarch64_apple_darwin=$tools/cc CXX_aarch64_apple_darwin=$tools/cc
export AR_aarch64_apple_darwin=$tools/cc RANLIB_aarch64_apple_darwin=true
# Set, so that no build script asks xcrun for it; only the stand-in is told it.
export SDKROOT=/
# No sccache here: cc runs the C compiler through it too, and it refuses both the
# stand-in and an empty archive.
export RUSTC_WRAPPER='' CARGO_BUILD_RUSTC_WRAPPER=''
cargo clippy --workspace --all-targets --all-features --target "$target" -- -D warnings
