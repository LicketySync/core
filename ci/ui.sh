#!/usr/bin/env bash
# Checks, tests and builds the web GUI, ui/, a workspace of its own for
# wasm32: its lockfile is current, audited, deny-checked against deny.toml and
# vetted against its own supply-chain/; its code is formatted and passes clippy
# for wasm32 and, with its tests, for this machine; its tests, which run on the
# host, pass; it builds; and rustc read only files the project rules scan
# (ci/check-dep-info.sh). Run by gate.sh and by the ui jobs of ci.yml and
# release.yml. ui/tests/browser.mjs needs Chrome and is run by hand. Needs the
# wasm32-unknown-unknown target and, at their ci/pins.env versions,
# cargo-audit, cargo-deny, cargo-vet and wasm-bindgen-cli. Stops at the first
# failure.
# Usage: ci/ui.sh
set -euo pipefail
cd "$(dirname "$0")/.."
step() { echo "== $*"; "$@"; }
manifest=ui/Cargo.toml
step cargo fetch --locked --manifest-path "$manifest"
step cargo audit --file ui/Cargo.lock
step cargo deny --manifest-path "$manifest" --config deny.toml check
step cargo vet --locked --manifest-path "$manifest"
step cargo fmt --manifest-path "$manifest" --check
step cargo clippy --manifest-path "$manifest" --locked \
  --target wasm32-unknown-unknown -- -D warnings
step cargo clippy --manifest-path "$manifest" --locked --all-targets -- -D warnings
step cargo test --manifest-path "$manifest" --locked
step ui/build.sh
step ci/check-dep-info.sh --workspace ui
