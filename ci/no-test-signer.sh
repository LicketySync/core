#!/usr/bin/env bash
# No shipped crate builds the deterministic ML-DSA-65 signer: `ml-dsa`, which
# only the keys crate's feature `deterministic-signing` brings in, for tests
# and the simulator (spec/suites.md 2.2 and 3.1). Lists the normal and build
# dependencies of each native binary's crate and of net, on every target and with every
# feature of its own, and fails if one names ml-dsa. The simulator's list must
# name it, so that a renamed crate cannot make the check pass by finding
# nothing. deny-production.toml cannot say this: its graph holds the simulator
# too. gate.sh and CI run it; ci/test-no-test-signer.sh tests it.
#
# It judges each crate built alone, so a release build must name its package
# (`cargo build -p`): a build of the whole workspace unifies features and gives
# the binaries the simulator's signer.
set -euo pipefail
cd "$(dirname "$0")/.."

# The packages crate $1 builds with, one "name version" a line.
packages() {
  cargo tree --locked -p "$1" -e no-dev --target all --all-features --prefix none --format '{p}'
}

names_ml_dsa() {
  local list
  list=$(packages "$1") || exit 1
  grep -q '^ml-dsa v' <<< "$list"
}

for crate in licketysync-daemon licketysync-cli licketysync-decrypt licketysync-net; do
  if names_ml_dsa "$crate"; then
    echo "$crate builds ml-dsa, the deterministic signer; run:" >&2
    echo "  cargo tree -p $crate -e no-dev --target all --all-features -i ml-dsa" >&2
    exit 1
  fi
done
if ! names_ml_dsa licketysync-sim; then
  echo "licketysync-sim does not build ml-dsa: this check no longer sees the crate it is for" >&2
  exit 1
fi
echo "== daemon, cli, decrypt and net build no ml-dsa"
