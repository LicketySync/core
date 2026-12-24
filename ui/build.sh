#!/usr/bin/env bash
# Builds the web GUI into ui/dist/: index.html, and in assets/ the program
# (ui.js, ui_bg.wasm), start.js, style.css and favicon.svg. Needs the
# wasm32-unknown-unknown target and the wasm-bindgen-cli of ../ci/pins.env.
# Usage: ui/build.sh
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=../ci/pins.env
. ../ci/pins.env
want=${WASM_BINDGEN_CLI:?ci/pins.env sets no WASM_BINDGEN_CLI}
have=$(wasm-bindgen --version 2> /dev/null) || have="not installed"
if [ "$have" != "wasm-bindgen $want" ]; then
  echo "wasm-bindgen $want is needed (found: $have); install it for this user:" >&2
  echo "  cargo install wasm-bindgen-cli --version $want --locked" >&2
  exit 1
fi
target=${CARGO_TARGET_DIR:-target}
cargo build --release --locked --target wasm32-unknown-unknown
rm -rf dist
mkdir -p dist/assets
wasm-bindgen --target web --no-typescript --out-name ui --out-dir dist/assets \
  "$target/wasm32-unknown-unknown/release/licketysync_ui.wasm"
cp static/index.html dist/
cp static/start.js static/style.css static/favicon.svg dist/assets/
wasm=dist/assets/ui_bg.wasm
echo "ui: $(stat -c %s "$wasm" 2>/dev/null || stat -f %z "$wasm") bytes of WebAssembly, $(gzip -9c "$wasm" | wc -c) compressed"
