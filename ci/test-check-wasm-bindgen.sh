#!/usr/bin/env bash
# Tests for ci/check-wasm-bindgen.sh. Each case is a tree in a temporary
# directory with this repository's ci/check-pins.sh, a pins.env, and the
# Cargo.toml and Cargo.lock lines that matter of the browser test crate and the
# web GUI; each case runs once with either crate as it says and the other right.
# The expected exit code is the assertion. Run by gate.sh and CI. Exit 1 if any
# case fails.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
n=0
fails=0
crate() { # crate <directory> <Cargo.toml requirement> <Cargo.lock version>
  mkdir -p "$1"
  printf '[target.x.dependencies]\nwasm-bindgen = "%s"\nwasm-bindgen-test = "=0.3.79"\n' "$2" > "$1/Cargo.toml"
  printf '[[package]]\nname = "wasm-bindgen"\nversion = "%s"\n\n[[package]]\nname = "wasm-bindgen-test"\nversion = "0.3.80"\n' "$3" \
    > "$1/Cargo.lock"
}
case_() { # case_ <name> <expected exit> <WASM_BINDGEN_CLI> <Cargo.toml requirement> <Cargo.lock version>
  local name=$1 expected=$2 pin=$3 which other dir rc
  for which in browser-tests/webtransport ui; do
    n=$((n + 1))
    dir="$tmp/$n" rc=0
    other=ui
    [ "$which" = ui ] && other=browser-tests/webtransport
    mkdir -p "$dir/ci"
    cp "$here/check-pins.sh" "$here/check-wasm-bindgen.sh" "$dir/ci/"
    printf 'WASM_BINDGEN_CLI=%s\n' "$pin" > "$dir/ci/pins.env"
    crate "$dir/$which" "$4" "$5"
    crate "$dir/$other" "=$pin" "$pin"
    "$dir/ci/check-wasm-bindgen.sh" "$dir" > "$dir/out" 2>&1 || rc=$?
    if [ "$rc" = "$expected" ]; then
      echo "ok   $name ($which)"
    else
      echo "FAIL $name ($which): exit $rc, expected $expected"
      cat "$dir/out"
      fails=$((fails + 1))
    fi
  done
}
case_ "all three agree"                         0 0.2.129 "=0.2.129" 0.2.129
case_ "a bumped requirement and lock"           1 0.2.129 "=0.2.130" 0.2.130
case_ "a bumped lock under a caret requirement" 1 0.2.129 "0.2.129" 0.2.130
case_ "a requirement that is not exact"         1 0.2.129 "0.2.129" 0.2.129
case_ "the pin moved without the crate"         1 0.2.130 "=0.2.129" 0.2.129
case_ "the lock moved alone"                    1 0.2.129 "=0.2.129" 0.2.130
if [ "$fails" -ne 0 ]; then
  echo "$fails of $n cases failed"
  exit 1
fi
echo "all $n cases passed"
