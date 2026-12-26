#!/usr/bin/env bash
# The gate every change must pass before it is committed (the plan's Engineering
# practice). It runs every CI check that can fail and fits on one machine,
# with the tools and Rust toolchains at the versions ci/pins.env pins for CI
# (required; bootstrap.sh installs them): the cargo checks, typos, the Semgrep
# rule cases and scans (ci/semgrep-scan.sh), the cargo-geiger counts, which
# must equal ci/geiger-baseline.txt, and the checks that every action in the
# workflows is pinned by commit and every toolchain they name is pinned
# (ci/pinned-actions.sh, ci/toolchains.sh). gitleaks runs over the working tree
# when it is installed (the plan's local check; CI scans the full history). CI
# adds the other operating systems, CodeQL, and ClusterFuzzLite once it is
# configured. Needs the network: cargo-audit and cargo-deny fetch the advisory
# database, each into its own clone (see deny.toml), and the Semgrep scan
# fetches the community rules. Works from any directory and stops at the first
# failing step.
#
# What the gate leaves to CI, besides the other operating systems:
# - nextest here skips the tests of the crates in `covered` below (keys,
#   protocol, index, engine and fs). The coverage loop at the end runs them,
#   once (engine's scenarios on seed 0 only: ci/engine-seeds.sh runs 0 to 39):
#   each crate with -p, so with only the features it and its dependencies ask
#   for (with --workspace, cargo unifies features across every crate), and
#   under cfg(coverage), which cargo-llvm-cov sets. CI runs them both ways.
# - ci/geiger.sh skips the cargo-geiger scan when its inputs are those of a
#   scan that passed (its header lists them). LICKETYSYNC_GEIGER_FULL=1 scans
#   anyway; CI always scans.
# Builds go through sccache, on a server only this user can reach, when it is
# installed (ci/rustc-wrapper.sh); LICKETYSYNC_SCCACHE=0 turns it off, and CI
# uses none.
set -euo pipefail
cd "$(dirname "$0")"
# The crates whose tests the coverage loop at the end runs, and nextest not.
covered=(keys protocol index engine fs)

# step <command...>: runs it and, when it passes, says how long it took, so that
# a step that grew slow is seen.
step() {
  local start=$SECONDS
  echo "== $*"
  "$@"
  echo "== took $((SECONDS - start)) s: $*"
}

# The pins first, so that a wrong version stops the gate before the long steps.
# Every version is ci/pins.env's (the pinning rule in .github/workflows/ci.yml's
# header): the gate stops when the tool or toolchain here is another, or when a
# workflow, or ci/geiger-baseline.txt, holds another copy than pins.env's. The
# cargo tools the gate runs are pinned so that the gate and CI judge alike (CI
# once took an older cargo-vet than the one that wrote supply-chain/imports.lock,
# and main went red, run 39160240196); cargo-mutants (mutants.yml), cargo-fuzz
# and cargo-careful (nightly.yml), which the gate does not run, so that a
# survivor, a crash or a finding they report reproduces here with the same tool.
# CONTRIBUTING.md ("Pins and the weekly refresh") says how to move a pin.
pins=ci/pins.env
# Only its listed keys, with plain values, so sourcing it sets nothing else.
ci/check-pins.sh "$pins"
# shellcheck source=ci/pins.env
. "$pins"
wf=.github/workflows
# The rule, for the messages below.
rule="ci/pins.env holds the version; the rule is in $wf/ci.yml's header"

# installs <workflow> <crate>: print each place the workflow installs the
# crate, one per line as written there: an item of an install-action `tool:`
# list, an install-action step named after the crate (`uses:
# taiki-e/install-action@<crate>`), or a `cargo install` command. install-action
# reads `nextest` as cargo-nextest and `typos` as typos-cli, so those names
# count as the crate too. Comments are not install lines.
installs() {
  awk -v crate="$2" '
    function canon(name) {
      if (name == "nextest") return "cargo-nextest"
      if (name == "typos") return "typos-cli"
      return name
    }
    {
      line = $0
      sub(/^[ \t]*(-[ \t]+)?/, "", line)
      sub(/[ \t]+#.*$/, "", line)
      sub(/[ \t]+$/, "", line)
    }
    line ~ /^tool:/ {
      sub(/^tool:[ \t]*/, "", line)
      gsub(/["\047]/, "", line)
      n = split(line, items, /[ \t,]+/)
      for (i = 1; i <= n; i++) {
        name = items[i]
        sub(/@.*/, "", name)
        if (canon(name) == crate) print items[i]
      }
      next
    }
    line ~ /^uses:[ \t]*taiki-e\/install-action@/ {
      name = line
      sub(/^uses:[ \t]*taiki-e\/install-action@/, "", name)
      if (canon(name) == crate) print line
      next
    }
    line ~ /^(run:[ \t]*)?cargo[ \t]+install[ \t]/ {
      sub(/^run:[ \t]*/, "", line)
      n = split(line, words, /[ \t]+/)
      for (i = 3; i <= n; i++) {
        name = words[i]
        sub(/@.*/, "", name)
        if (name == crate) { print line; break }
      }
    }
  ' "$1"
}
# first_version: the first X.Y.Z (or vX.Y.Z) on the first line of its input.
first_version() {
  awk 'NR == 1 { for (i = 1; i <= NF; i++) if ($i ~ /^v?[0-9]+\.[0-9]+\.[0-9]+$/) { sub(/^v/, "", $i); print $i; break } }'
}
# need_installs <crate> <version> <the one install line> <workflow...>: stop
# unless each workflow installs the crate only by that line (an install-action
# item without @version is another line).
need_installs() {
  local crate=$1 version=$2 spelled=$3 file found
  shift 3
  for file in "$@"; do
    if ! found=$(installs "$file" "$crate"); then
      echo "cannot read $file" >&2
      exit 1
    fi
    if [ -z "$found" ] || printf '%s\n' "$found" | grep -qvxF -- "$spelled"; then
      echo "$file must install $crate $version only as \`$spelled\` ($rule)." >&2
      echo "It installs $crate as:" >&2
      printf '%s\n' "${found:-(nothing)}" | sed 's/^/  /' >&2
      exit 1
    fi
  done
}
# need_tool <crate> <version> <the one install line> <workflow...>: as
# need_installs, and stop unless the installed crate is that version. The
# version is the first X.Y.Z of `cargo <tool> --version`, else of
# `<crate without -cli> --version` (typos-cli installs `typos`), else what cargo
# install recorded (cargo-careful has no --version).
need_tool() {
  local crate=$1 version=$2 have extra=
  have=$(cargo "${crate#cargo-}" --version 2> /dev/null | first_version) || true
  if [ -z "$have" ] && [ "${crate%-cli}" != "$crate" ] && command -v "${crate%-cli}" > /dev/null; then
    have=$("${crate%-cli}" --version 2> /dev/null | first_version) || true
  fi
  if [ -z "$have" ] && command -v "$crate" > /dev/null; then
    have=$(cargo install --list | awk -v c="$crate" '$1 == c { v = $2; sub(/^v/, "", v); sub(/:$/, "", v); print v }') || true
  fi
  if [ "$have" != "$version" ]; then
    case $crate in cargo-geiger | cargo-udeps) extra=' --features vendored-openssl' ;; esac
    echo "$crate $version is needed (found: ${have:-none}; $rule); install it for this user:" >&2
    echo "  cargo install --locked $crate --version $version$extra" >&2
    exit 1
  fi
  need_installs "$@"
}
# need_line <file> <ERE selecting the lines> <the one line>: stop unless the
# file has exactly that one line among those selected (indentation and a list
# dash aside).
need_line() {
  local file=$1 select=$2 want=$3 found
  found=$(grep -E "$select" "$file" | sed -E 's/^[[:space:]]*(-[[:space:]]+)?//; s/[[:space:]]+$//') || [ $? -eq 1 ]
  if [ "$found" != "$want" ]; then
    echo "$file must have exactly one line \`$want\` ($rule). It has:" >&2
    printf '%s\n' "${found:-(nothing)}" | sed 's/^/  /' >&2
    exit 1
  fi
}
need_tool cargo-nextest "$CARGO_NEXTEST" "cargo-nextest@$CARGO_NEXTEST" $wf/ci.yml
need_tool cargo-llvm-cov "$CARGO_LLVM_COV" "cargo-llvm-cov@$CARGO_LLVM_COV" $wf/ci.yml
need_tool cargo-udeps "$CARGO_UDEPS" "cargo-udeps@$CARGO_UDEPS" $wf/ci.yml
need_tool cargo-deny "$CARGO_DENY" "cargo-deny@$CARGO_DENY" $wf/ci.yml $wf/release.yml
need_tool cargo-audit "$CARGO_AUDIT" "cargo-audit@$CARGO_AUDIT" $wf/ci.yml $wf/nightly.yml $wf/release.yml
need_tool cargo-machete "$CARGO_MACHETE" "cargo-machete@$CARGO_MACHETE" $wf/ci.yml
need_tool cargo-vet "$CARGO_VET" "cargo install cargo-vet --version $CARGO_VET --locked" $wf/ci.yml $wf/release.yml
need_tool cargo-geiger "$CARGO_GEIGER" \
  "cargo install cargo-geiger --version $CARGO_GEIGER --locked --features vendored-openssl" $wf/ci.yml
need_tool typos-cli "$TYPOS" "typos@$TYPOS" $wf/ci.yml
need_tool cargo-mutants "$CARGO_MUTANTS" "cargo-mutants@$CARGO_MUTANTS" $wf/mutants.yml
need_tool cargo-fuzz "$CARGO_FUZZ" "cargo install cargo-fuzz --version $CARGO_FUZZ --locked" $wf/nightly.yml
need_tool cargo-careful "$CARGO_CAREFUL" "cargo-careful@$CARGO_CAREFUL" $wf/nightly.yml
# wasm-bindgen-cli builds the web GUI here (ci/ui.sh) and in CI, and runs
# nightly.yml's webtransport-chrome job. It must be the version that the web GUI
# and the browser test crate pin wasm-bindgen to (ci/check-wasm-bindgen.sh, below
# and in CI, checks that).
need_tool wasm-bindgen-cli "$WASM_BINDGEN_CLI" \
  "cargo install wasm-bindgen-cli --version $WASM_BINDGEN_CLI --locked" \
  $wf/ci.yml $wf/nightly.yml $wf/release.yml
# release.yml's tools, which the gate does not run.
need_installs cargo-auditable "$CARGO_AUDITABLE" "cargo-auditable@$CARGO_AUDITABLE" $wf/release.yml
need_installs cargo-cyclonedx "$CARGO_CYCLONEDX" "cargo-cyclonedx@$CARGO_CYCLONEDX" $wf/release.yml
# The other copies: cargo-geiger's in the baseline it measured, semgrep's image
# by version and digest, and the Codecov CLI's.
need_line ci/geiger-baseline.txt '^cargo-geiger ' "cargo-geiger $CARGO_GEIGER"
need_line $wf/ci.yml '^[[:space:]]*image:[[:space:]]*semgrep/' "image: semgrep/semgrep:$SEMGREP@$SEMGREP_IMAGE_DIGEST"
need_line $wf/ci.yml '^[[:space:]]*version:' "version: v$CODECOV_CLI"
# net-cross's NDK and Xcode, which only CI uses.
need_line $wf/ci.yml '^[[:space:]]*ANDROID_NDK:' "ANDROID_NDK: $ANDROID_NDK"
need_line $wf/ci.yml '^[[:space:]]*XCODE:' "XCODE: \"$XCODE\""
# semgrep, at the version of CI's image.
if ! have=$(semgrep --version 2> /dev/null) || [ "$have" != "$SEMGREP" ]; then
  echo "semgrep $SEMGREP is needed (found: ${have:-none}; $rule); install it for this user:" >&2
  echo "  pipx install --force semgrep==$SEMGREP" >&2
  exit 1
fi
# nfpm, which ci/test-package.sh writes the packages with, on Linux x86-64.
if [ "$(uname -sm)" = "Linux x86_64" ]; then
  have=$(nfpm --version 2> /dev/null | sed -n 's/^GitVersion: *//p') || true
  if [ "$have" != "$NFPM" ]; then
    echo "nfpm $NFPM is needed (found: ${have:-none}; $rule); install it for this user:" >&2
    echo "  ci/nfpm-install.sh ~/.local/bin" >&2
    exit 1
  fi
fi
# The Rust toolchains: RUST_STABLE, which rust-toolchain.toml's `channel =
# "stable"` must give this checkout, and RUST_NIGHTLY, installed by its dated
# name. Neither check downloads anything (RUSTUP_AUTO_INSTALL=0); then
# ci/toolchains.sh checks the workflows.
have=$(RUSTUP_AUTO_INSTALL=0 rustc --version 2> /dev/null | awk 'NR == 1 { print $2 }') || true
if [ "$have" != "$RUST_STABLE" ]; then
  echo "rustc $RUST_STABLE is needed in this checkout (found: ${have:-none}; $rule)." >&2
  echo "rust-toolchain.toml names stable: when stable is older, run \`rustup update stable\`;" >&2
  echo "when it is newer, move the pin, or install $RUST_STABLE and set it for this" >&2
  echo "directory (an override holds for one directory, so each worktree needs its own):" >&2
  echo "  rustup toolchain install $RUST_STABLE --profile minimal --component rustfmt,clippy,llvm-tools-preview" >&2
  echo "  rustup override set $RUST_STABLE" >&2
  exit 1
fi
installed=$(rustup toolchain list)
if ! grep -q "^$RUST_NIGHTLY-" <<< "$installed"; then
  echo "Rust $RUST_NIGHTLY is needed (found: none; $rule); install it for this user:" >&2
  echo "  rustup toolchain install $RUST_NIGHTLY --profile minimal --component miri,rust-src" >&2
  exit 1
fi
ci/toolchains.sh
# sccache as rustc's wrapper, when it is installed (the helper says why).
# shellcheck source=ci/rustc-wrapper.sh
. ci/rustc-wrapper.sh

step cargo fmt --all --check
step cargo clippy --workspace --all-targets --all-features -- -D warnings
# Every crate and its tests as Windows and macOS compile them (the script says
# how), with the platform-FFI crates' calls, which no Linux build compiles
# (TM-7). In a new worktree on a Raspberry Pi 500 the first takes 226 s and the
# second 63 s; then only what changed. And as the static program for 32-bit ARM
# does, 52 s on a laptop with two jobs.
step ci/cross-clippy.sh windows
step ci/cross-clippy.sh macos
step ci/cross-clippy.sh arm
# Every crate's tests but those of the crates the coverage loop at the end
# tests, so that each test runs once.
excluded=()
for c in "${covered[@]}"; do
  excluded+=(--exclude "licketysync-$c")
done
# nextest hides what a passing test prints, so a skip is said here.
[ -n "${LICKETYSYNC_REQUIRE_NS:-}" ] || unshare -Urmn ip link add a0 type veth 2> /dev/null ||
  echo "gate.sh: no namespaces here: the fs and net tests that need them are skipped" >&2
grep -qs '^fe80' /proc/net/if_inet6 ||
  echo "gate.sh: no IPv6 link-local address here: net's test of one checks nothing" >&2
step cargo nextest run --workspace --all-features "${excluded[@]}"
# The engine scenarios over seeds 0 to 39 (ci/engine-seeds.sh says why), where
# the coverage loop runs seed 0; CI's Linux test job runs them too. Measured on
# an 8-core machine: 140 s warm, and 56 s more to build cold. Under the
# coverage loop the 40 seeds took 382 s instead of 76, and in release 112 s
# with debug assertions off. Tested first on a stand-in cargo.
step ci/test-engine-seeds.sh
step ci/engine-seeds.sh
# The tests that race, 50 times in a row with no retries, each run on threads
# of one process as cargo test runs them (ci/repeat-races.sh names them and says
# why): one passing run proves little, and three races reached main past one
# (f427bca). The Windows and macOS CI step follows after a trial run there.
# About 1 s a run with the store's files in memory. Tested first on a stand-in
# cargo.
step ci/test-repeat-races.sh
step ci/repeat-races.sh 50
step cargo test --workspace --doc
step env RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --document-private-items
step cargo deny check
step cargo deny --config deny-production.toml check bans
# The daemon, the command line and the decrypt tool never build the simulator's
# deterministic signer.
step ci/test-no-test-signer.sh
step ci/no-test-signer.sh
step cargo audit
# fuzz/ is a workspace of its own, so its lockfile is audited on its own.
step cargo audit --file fuzz/Cargo.lock
step cargo machete
step cargo vet --locked
# browser-tests/webtransport is a workspace of its own: its
# lockfile is current, audited, deny-checked against deny.toml and vetted
# against its own supply-chain/; its code is formatted and passes clippy
# pedantic on wasm32, the only target it builds for; and its vendored
# libp2p-webtransport-websys is the copy vendor/SHA256SUMS lists.
step cargo fetch --locked --manifest-path browser-tests/webtransport/Cargo.toml
step cargo audit --file browser-tests/webtransport/Cargo.lock
step cargo deny --manifest-path browser-tests/webtransport/Cargo.toml --config deny.toml check
step cargo vet --locked --manifest-path browser-tests/webtransport/Cargo.toml
step cargo fmt --manifest-path browser-tests/webtransport/Cargo.toml --check
step cargo clippy --manifest-path browser-tests/webtransport/Cargo.toml \
  --target wasm32-unknown-unknown --all-targets -- -D warnings -W clippy::pedantic
step ci/check-vendored.sh
step ci/check-wasm-bindgen.sh
# ui/, the web GUI, a workspace of its own too.
step ci/ui.sh
# The program and that page, put together as a release does, and run; and the
# .deb and the .rpm made of them.
step ci/test-package.sh
# The trials of those packages in virtual machines are run by hand
# (packaging/linux/vm); this holds their scripts to what they promise.
step python3 -I ci/test-package-vms.py
# As CI, with -D warnings: the cargo inside cargo-udeps leaves unused
# dependencies to rustc, which judges each target alone. The cargo of the steps
# above has a lint of its own instead, which skips dev-dependencies and only
# ever warns.
step env RUSTFLAGS="-D warnings" cargo "+$RUST_NIGHTLY" udeps --workspace --all-targets
# fuzz/Cargo.lock, which nightly.yml's fuzz jobs build from, is current (fuzz/ is
# a workspace of its own).
step cargo fetch --locked --manifest-path fuzz/Cargo.toml
# Every fuzz target compiles against today's APIs: nothing else builds them before the
# nightly fuzz job, so an API change that broke one reached main unnoticed.
step env RUSTFLAGS="-D warnings" cargo check --manifest-path fuzz/Cargo.toml --bins --locked
step typos
# Semgrep as CI runs it: the project rules' cases, then the scans (the script
# says what it checks), first tested on made-up trees. The scans cover the
# files git tracks and the untracked ones it does not ignore.
step ci/test-semgrep-scan.sh
step ci/semgrep-scan.sh
# gitleaks, the gate's one optional step: bootstrap.sh does not install it.
if command -v gitleaks > /dev/null; then
  step ci/gitleaks.sh tree
else
  echo "== skipped: gitleaks (not installed; CI runs it). Install: ci/gitleaks-install.sh ~/.local/bin"
fi
step ci/test-geiger.sh
step ci/geiger.sh
step ci/test-no-hostnames.sh
step ci/no-hostnames.sh
# Every tracked path one Windows can hold: Git for Windows refuses to check out
# any other, and the whole checkout with it.
step ci/test-windows-paths.sh
step python3 -I ci/windows-paths.py
# Every action in the workflows pinned by commit, and the workflows' Rust
# toolchains (the pinning rule in ci.yml's header); ci/toolchains.sh itself ran
# with the pins above.
step ci/test-pinned-actions.sh
step ci/pinned-actions.sh
step ci/test-toolchains.sh
# ci/check-pins.sh, which checked ci/pins.env before the gate sourced it, on
# that file and made-up ones.
step ci/test-check-pins.sh
# The line-ending attributes of the test vectors and fuzz seeds (.gitattributes).
step ci/test-vector-line-endings.sh
# The scripts mutants.yml and nightly.yml's fuzz jobs run, on stand-ins for the tools.
step ci/test-mutants.sh
step ci/test-fuzz-targets.sh
# The net-log checker the nightly webtransport-chrome job runs, on made-up logs,
# and the two checks of the browser test crate above (ci/check-wasm-bindgen.sh
# and ci/check-vendored.sh), on trees made for each case.
step ci/test-check-netlog.sh
step ci/test-check-wasm-bindgen.sh
step ci/test-check-vendored.sh
# Every download in the CI scripts goes through ci/download.sh, which retries a
# transient failure (an HTTP 504 failed CI run 42568260092): the helper, and the
# three install scripts that use it, on a stand-in curl and on a server on
# 127.0.0.1; and the check that no script, gate.sh or workflow calls curl or
# wget on its own.
step ci/test-download.sh
step ci/check-downloads.sh
# The helper above that picks sccache, on a stand-in.
step ci/test-rustc-wrapper.sh
# The script that reruns jobs GitHub cancelled for runner capacity (ci-rerun.yml), on
# recorded GitHub answers.
step ci/test-rerun-capacity.sh
# The script that release.yml runs first, on made-up workflows.
step ci/test-release-ready.sh
# ci/check-dep-info.sh, which runs after the builds below, on toy crates.
step ci/test-check-dep-info.sh
# 90% line coverage on each of the crates the plan names, on the index crate,
# which TM-17, TM-40 and TM-41 name as their enforcer, and on fs, TM-4's,
# measured per crate: only that crate's own files count, so a well-tested
# neighbour cannot mask it. These are the gate's only runs of those crates'
# tests (nextest above leaves them out), but for the engine scenarios that
# ci/engine-seeds.sh runs over more seeds. The clean comes first.
# cargo-llvm-cov reports on every test binary of a workspace crate in
# target/llvm-cov-target, but before a run it removes only the crate it
# measures, so a binary of another crate from an earlier gate run stays:
# engine's, which links the index, carries the index code of that run, and its
# coverage map, counted against the new files, took the index from 98% to 75%
# in a rerun of the case (views.rs and write.rs at about half): the gate failed
# for no reason, twice. `clean --workspace` removes every workspace crate's
# artifacts and the profile data there and keeps the dependencies' build: the
# clean takes under a second, and the loop then takes 124 s against 119 s
# without it (measured without sccache). Wider, a plain `cargo llvm-cov clean`
# removes the whole directory, and the loop then builds the dependencies again
# (156 s); narrower, deleting the test binaries by hand would copy
# cargo-llvm-cov's own rules for which files are a crate's. Once is enough:
# what the loop builds itself is of this tree. The engine's scenarios run on
# seed 0 alone, since ci/engine-seeds.sh has just run 0 to 39: the engine's
# coverage took 132 s instead of 261 with seeds 0 to 4, for the same 97.81%.
step cargo llvm-cov clean --workspace
for c in "${covered[@]}"; do
  others=$(ls crates | grep -vx "$c" | paste -sd'|' -)
  step env LICKETYSYNC_ENGINE_SEEDS=1 cargo llvm-cov nextest --all-features --fail-under-lines 90 \
    -p "licketysync-$c" --ignore-filename-regex "crates/($others)/"
done
# The release build with default features, whose cfg the builds above do not
# have (debug_assertions off), checked only, with CI's -D warnings (its own
# profile, so the builds above keep their caches; 58 s cold, 0 to 4 s warm,
# 239 MB); then what rustc read for each workspace crate in every build above:
# only files the project rules scan (ci/check-dep-info.sh says why).
step env RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --release
step ci/check-dep-info.sh
echo "== gate passed"
