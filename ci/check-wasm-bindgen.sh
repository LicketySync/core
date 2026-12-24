#!/usr/bin/env bash
# The browser test crate and the web GUI (ui/) use wasm-bindgen at the version
# of the pinned wasm-bindgen-cli (WASM_BINDGEN_CLI in ci/pins.env): each one's
# Cargo.toml requires exactly that version and its Cargo.lock holds it, since
# wasm-bindgen and wasm-bindgen-test-runner refuse a wasm module built against
# another wasm-bindgen. Run by gate.sh and CI's deps job, so that a mismatch (a
# Dependabot pull request's among them) fails there and not first in the
# nightly. Tested by ci/test-check-wasm-bindgen.sh.
# Usage: ci/check-wasm-bindgen.sh [repo-root]. Exit 1 on a mismatch.
set -euo pipefail
root=${1:-$(dirname "$0")/..}
"$root/ci/check-pins.sh" "$root/ci/pins.env"
# shellcheck source=pins.env
. "$root/ci/pins.env"
want=${WASM_BINDGEN_CLI:?ci/pins.env sets no WASM_BINDGEN_CLI}
status=0
for crate in browser-tests/webtransport ui; do
  manifest=$root/$crate/Cargo.toml
  lock=$root/$crate/Cargo.lock
  required=$(sed -nE 's/^wasm-bindgen[[:space:]]*=[[:space:]]*"(.*)"[[:space:]]*$/\1/p' "$manifest")
  locked=$(awk '$0 == "name = \"wasm-bindgen\"" { getline; gsub(/^version = "|"$/, ""); print }' "$lock")
  if [ "$required" != "=$want" ]; then
    echo "$manifest requires wasm-bindgen \"${required:-(none)}\"; WASM_BINDGEN_CLI is $want, so it must be \"=$want\"" >&2
    status=1
  fi
  if [ "$locked" != "$want" ]; then
    echo "$lock holds wasm-bindgen ${locked:-(none)}; WASM_BINDGEN_CLI is $want" >&2
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "wasm-bindgen $want in the browser test crate and the web GUI, as WASM_BINDGEN_CLI"
exit "$status"
