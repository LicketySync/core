#!/usr/bin/env bash
# Tests for ci/check-curve25519.sh on toy workspaces: a root one and fuzz/,
# each with its own lockfile, depending on toy crates named curve25519-dalek
# (4.1.3 for wasm32 only, 5.1.0 for every target), with a CARGO_HOME of their
# own holding the advisory as cargo-audit's database has it. The base must
# pass, and so must a copy with each of three lines the check must not take
# for a selector; every other copy, changed one way, must fail and say why
# (the cases below, one per way). Needs cargo and rustc, not the network
# (path dependencies only), and a user other than root (a file it cannot
# read). Works from any directory. Run by gate.sh and CI's deps job.
set -euo pipefail
shopt -s inherit_errexit
here=$(cd "$(dirname "$0")" && pwd)
# Under the repository's target/, which git ignores and the check does not
# scan; not under /tmp, whose .cargo/config.toml, which cargo reads here, any
# local user can write.
mkdir -p "$here/../target"
tmp=$(mktemp -d "$(cd "$here/../target" && pwd)/test-check-curve25519.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
for v in $(compgen -e); do
  case $v in RUSTFLAGS | CARGO_ENCODED_RUSTFLAGS | CARGO_BUILD_RUSTFLAGS | CARGO_TARGET_*_RUSTFLAGS) unset "$v" ;; esac
done
export CARGO_HOME=$tmp/home
advisory=advisory-db/crates/curve25519-dalek/RUSTSEC-2026-0620.md
mkdir -p "$CARGO_HOME/${advisory%/*}"
printf '%s\n' '```toml' '[advisory]' 'id = "RUSTSEC-2026-0620"' 'package = "curve25519-dalek"' '' \
  '[affected]' 'arch = ["x86_64"]' '' '[versions]' 'patched = [">= 5.1.0"]' 'unaffected = ["< 1.1.0"]' '```' \
  > "$CARGO_HOME/$advisory"
# crate <dir> <name> <version>: a crate with an empty library.
crate() {
  mkdir -p "$1/src" && : > "$1/src/lib.rs" &&
    printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2024"\n' "$2" "$3" > "$1/Cargo.toml"
}
# append <file> <line>...: the lines at the end of the file.
append() { printf '%s\n' "${@:2}" >> "$1"; }
# relock <workspace>: its lockfile written again from its manifests.
relock() { cargo generate-lockfile --offline --quiet --manifest-path "$1/Cargo.toml"; }
dalek4='dalek4 = { package = "curve25519-dalek", path = "../dalek4" }'
dalek5='dalek5 = { package = "curve25519-dalek", path = "../dalek5" }'
wasm="[target.'cfg(target_arch = \"wasm32\")'.dependencies]"
base=$tmp/base
crate "$base/dalek4" curve25519-dalek 4.1.3
crate "$base/dalek5" curve25519-dalek 5.1.0
crate "$base/app" app 0.0.1
append "$base/app/Cargo.toml" '[dependencies]' "$dalek5" "$wasm" "$dalek4"
printf '[workspace]\nresolver = "2"\nmembers = ["app"]\nexclude = ["dalek4", "dalek5", "fuzz"]\n' > "$base/Cargo.toml"
crate "$base/fuzz" fuzz 0.0.1
append "$base/fuzz/Cargo.toml" '[workspace]' '[dependencies]' "$dalek5"
relock "$base"
relock "$base/fuzz"
"$here/check-curve25519.sh" "$base" > /dev/null
failures=0
# prepare <case>: $tmp/up/case, the base changed by the function <case>, run
# in it. Beside the copy: home, its CARGO_HOME; env, lines NAME=value the
# check runs with; and what a case adds: bin, first on the check's PATH, and
# .cargo, above the copy's root.
prepare() {
  rm -rf "$tmp/up" && mkdir "$tmp/up" && cp -r "$base" "$tmp/up/case" && cp -r "$CARGO_HOME" "$tmp/up/home" &&
    : > "$tmp/up/env" && (cd "$tmp/up/case" && "$1") && return 0
  echo "test-check-curve25519: $1 could not change the copy" >&2
  failures=$((failures + 1))
  return 1
}
# run_check: the check on the copy, its errors in $tmp/err.
run_check() {
  local vars
  mapfile -t vars < "$tmp/up/env"
  env "${vars[@]}" CARGO_HOME="$tmp/up/home" PATH="$tmp/up/bin:$PATH" \
    "$here/check-curve25519.sh" "$tmp/up/case" 2> "$tmp/err" > /dev/null
}
# must_fail <case> <message> [<other>]: the check must fail on the case's copy
# with the message, and without the other.
must_fail() {
  prepare "$1" || return 0
  if run_check; then
    echo "test-check-curve25519: $1 passed" >&2
    failures=$((failures + 1))
  elif ! grep -qF -- "$2" "$tmp/err" || { [ -n "${3:-}" ] && grep -qF -- "$3" "$tmp/err"; }; then
    echo "test-check-curve25519: $1 failed for another reason:" >&2
    cat "$tmp/err" >&2
    failures=$((failures + 1))
  fi
}
# must_pass <case>: the check must pass on the case's copy.
must_pass() {
  prepare "$1" || return 0
  if ! run_check; then
    echo "test-check-curve25519: $1 failed:" >&2
    cat "$tmp/err" >&2
    failures=$((failures + 1))
  fi
}
no_wasm_table() { sed -i "/^\[target.'cfg(target_arch = \"wasm32\")'.dependencies\]$/d" app/Cargo.toml; }
# dalek4_as <table>: 4.1.3 moved from the wasm32 table to the table, and the
# workspace relocked.
dalek4_as() { sed -i '/^dalek4 = /d' app/Cargo.toml && no_wasm_table && append app/Cargo.toml "[$1]" "$dalek4" && relock .; }
# The wasm32 table's header gone, so that 4.1.3 is in [dependencies].
every_target() { no_wasm_table && relock .; }
freebsd_only() { dalek4_as "target.'cfg(target_os = \"freebsd\")'.dependencies"; }
build_dependency() { dalek4_as build-dependencies; }
dev_dependency() { dalek4_as dev-dependencies; }
feature() {
  no_wasm_table && sed -i 's/^dalek4 = { \(.*\) }$/dalek4 = { \1, optional = true }/' app/Cargo.toml &&
    append app/Cargo.toml '[features]' 'old = ["dep:dalek4"]' && relock .
}
second_lockfile() { append fuzz/Cargo.toml "$dalek4" && relock fuzz; }
fuzzing_only() { dalek4_as "target.'cfg(fuzzing)'.dependencies"; }
careful_only() { dalek4_as "target.'cfg(careful)'.dependencies"; }
miri_only() { dalek4_as "target.'cfg(miri)'.dependencies"; }
# With CARGO_ENCODED_RUSTFLAGS set, which outranks RUSTFLAGS.
fuzzing_encoded() { fuzzing_only && append ../env 'CARGO_ENCODED_RUSTFLAGS=-Dwarnings'; }
# 4.1.3 beneath a proc-macro, or as a build dependency, for wasm32 only.
wasm_proc_macro() {
  crate pm pm 0.0.1 && append pm/Cargo.toml '[lib]' 'proc-macro = true' '[dependencies]' "$dalek4" &&
    sed -i 's/^exclude = \[/exclude = ["pm", /' Cargo.toml && append app/Cargo.toml 'pm = { path = "../pm" }' && relock .
}
wasm_build_dependency() { append app/Cargo.toml "[target.'cfg(target_arch = \"wasm32\")'.build-dependencies]" "$dalek4" && relock .; }
# old5 <version>: a toy curve25519-dalek at the version, for wasm32 only,
# listed in Cargo.lock between 4.1.3 and 5.1.0.
old5() {
  crate dalek50 curve25519-dalek "$1" && sed -i 's/^exclude = \[/exclude = ["dalek50", /' Cargo.toml &&
    append app/Cargo.toml "dalek50 = { package = \"curve25519-dalek\", path = \"../dalek50\" }" && relock .
}
dalek_5_0_0() { old5 5.0.0; }
dalek_5_1_pre() { old5 5.1.0-pre.0; }
advisory_patched() { sed -i 's/^patched = .*/patched = [">= 5.1.1"]/' "../home/$advisory"; }
advisory_arch() { sed -i 's/^arch = .*/arch = ["x86_64", "aarch64"]/' "../home/$advisory"; }
advisory_missing() { rm "../home/$advisory"; }
# The old line kept, commented out, above the new one.
advisory_old_line() { sed -i 's/^patched = .*/# patched = [">= 5.1.0"]\npatched = [">= 5.2.0"]/' "../home/$advisory"; }
workspace_without_lockfile() { crate tools tools 0.0.1 && append tools/Cargo.toml '[workspace]'; }
workspace_table_without_lockfile() { crate tools tools 0.0.1 && append tools/Cargo.toml '[workspace.dependencies]'; }
# The flags in the files the check scans and in the environment.
cfg_in_config() { mkdir fuzz/.cargo && append fuzz/.cargo/config.toml '[build]' 'rustflags = ["--cfg", "curve25519_dalek_backend=\"simd\""]'; }
cfg_above_root() { mkdir ../.cargo && append ../.cargo/config.toml '[build]' 'rustflags = ["--cfg", "curve25519_dalek_backend=\"simd\""]'; }
config_without_extension() { mkdir fuzz/.cargo && append fuzz/.cargo/config '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
cargo_home_config() { append ../home/config.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
features_uppercase() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target-feature=+AVX512IFMA,+AVX512VL'; }
feature_with_underscore() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target_feature=+avx512vl'; }
avx10() { mkdir -p .github/actions/build && append .github/actions/build/action.yml 'run: RUSTFLAGS="-C target-feature=+avx10.1" cargo build'; }
cpu_in_manifest() { append app/Cargo.toml '[package.metadata.flags]' 'rustflags = ["-C", "target-cpu=native"]'; }
# In fuzz/, so that rustup never reads them: the check runs rustc and cargo here.
cpu_in_toolchain_file() { append fuzz/rust-toolchain.toml '[toolchain]' 'rustflags = "-Ctarget-cpu=native"'; }
cpu_in_plain_toolchain_file() { append fuzz/rust-toolchain 'target-cpu=native'; }
cpu_in_gate() { append gate.sh 'export RUSTFLAGS="-C target-cpu=native"'; }
cpu_with_underscore() { mkdir ci && append ci/build.sh "printf '[build]\\nrustflags = [\"-C\", \"target_cpu=sapphirerapids\"]\\n' > .cargo/config.toml"; }
env_rustflags() { append ../env 'RUSTFLAGS=-C target-cpu=native'; }
env_encoded() { printf 'CARGO_ENCODED_RUSTFLAGS=-C\037target-feature=+avx512ifma\n' >> ../env; }
env_build() { append ../env 'CARGO_BUILD_RUSTFLAGS=--cfg curve25519_dalek_backend="avx512"'; }
env_target() { append ../env 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-Ctarget-cpu=native'; }
# Lines that select nothing.
allowed_cpu() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target-cpu=x86-64-v3'; }
comment_line() { append gate.sh '  # RUSTFLAGS="-C target-cpu=native -C target-feature=+avx512ifma"'; }
blake3_feature() { append app/Cargo.toml '[package.metadata.blake3]' 'features = ["no_avx512"]'; }
# A dependency the lockfile does not have, not relocked.
stale_lockfile() {
  crate extra extra 0.0.1 && sed -i 's/^exclude = \[/exclude = ["extra", /' Cargo.toml &&
    append app/Cargo.toml '[build-dependencies]' 'extra = { path = "../extra" }'
}
unreadable_lockfile() { rm fuzz/Cargo.lock && mkdir fuzz/Cargo.lock; }
unreadable_config() { mkdir .cargo && : > .cargo/config.toml && chmod 000 .cargo/config.toml; }
# rustc, first on the check's PATH, whose target list (and only that) lists no
# x86_64 target, or fails.
rustc=$(command -v rustc)
fake_rustc() {
  mkdir ../bin && printf '#!/bin/sh\n[ "$*" != "--print target-list" ] || { %s; }\nexec "%s" "$@"\n' "$1" "$rustc" > ../bin/rustc &&
    chmod +x ../bin/rustc
}
no_x86_target() { fake_rustc 'echo wasm32-unknown-unknown; exit 0'; }
rustc_fails() { fake_rustc 'echo "rustc: cannot run" >&2; exit 1'; }
# 4.1.3 out of the graph and the lockfile.
none_below() { sed -i '/^dalek4 = /d' app/Cargo.toml && no_wasm_table && relock .; }
x86="curve25519-dalek 4.1.3 is built for x86_64 from"
nightly="curve25519-dalek 4.1.3 is built for x86_64 under the nightly tools' cfgs from ./Cargo.lock"
host="curve25519-dalek 4.1.3 is built for the host, by a proc-macro or a build script, from ./Cargo.lock"
must_fail every_target "$x86 ./Cargo.lock"
must_fail freebsd_only "$x86 ./Cargo.lock"
must_fail build_dependency "$x86 ./Cargo.lock"
must_fail dev_dependency "$x86 ./Cargo.lock"
must_fail feature "$x86 ./Cargo.lock"
must_fail second_lockfile "$x86 ./fuzz/Cargo.lock"
must_fail fuzzing_only "$nightly" "$x86"
must_fail careful_only "$nightly" "$x86"
must_fail miri_only "$nightly" "$x86"
must_fail fuzzing_encoded "$nightly" "$x86"
must_fail wasm_proc_macro "$host" "$x86"
must_fail wasm_build_dependency "$host" "$x86"
must_fail dalek_5_0_0 "curve25519-dalek 5.0.0 is locked in ./Cargo.lock" "built for"
must_fail dalek_5_1_pre "curve25519-dalek 5.1.0-pre.0 is locked in ./Cargo.lock" "built for"
must_fail advisory_patched 'RUSTSEC-2026-0620.md no longer has `patched = [">= 5.1.0"]`'
must_fail advisory_arch 'RUSTSEC-2026-0620.md no longer has `arch = ["x86_64"]`'
must_fail advisory_missing "cannot read $tmp/up/home/$advisory"
must_fail advisory_old_line 'RUSTSEC-2026-0620.md no longer has `patched = [">= 5.1.0"]`'
must_fail workspace_without_lockfile "./tools/Cargo.toml is a workspace with no Cargo.lock beside it"
must_fail workspace_table_without_lockfile "./tools/Cargo.toml is a workspace with no Cargo.lock beside it"
must_fail cfg_in_config "./fuzz/.cargo/config.toml:2:rustflags"
must_fail cfg_above_root "$tmp/up/.cargo/config.toml:2:rustflags"
must_fail config_without_extension "./fuzz/.cargo/config:2:rustflags"
must_fail cargo_home_config "$tmp/up/home/config.toml:2:rustflags"
must_fail features_uppercase "./.github/workflows/ci.yml:2:"
must_fail feature_with_underscore "./.github/workflows/ci.yml:2:"
must_fail avx10 "./.github/actions/build/action.yml:1:"
must_fail cpu_in_manifest "./app/Cargo.toml:10:rustflags"
must_fail cpu_in_toolchain_file "./fuzz/rust-toolchain.toml:2:"
must_fail cpu_in_plain_toolchain_file "./fuzz/rust-toolchain:1:"
must_fail cpu_in_gate "./gate.sh:1:export"
must_fail cpu_with_underscore "./ci/build.sh:1:"
must_fail env_rustflags "environment: RUSTFLAGS=-C target-cpu=native"
must_fail env_encoded "environment: CARGO_ENCODED_RUSTFLAGS=-C target-feature=+avx512ifma"
must_fail env_build "environment: CARGO_BUILD_RUSTFLAGS="
must_fail env_target "environment: CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="
must_pass allowed_cpu
must_pass comment_line
must_pass blake3_feature
must_fail stale_lockfile "cargo cannot answer for ./Cargo.lock"
must_fail unreadable_lockfile "cannot read ./fuzz/Cargo.lock"
must_fail unreadable_config "Permission denied"
must_fail no_x86_target "rustc lists no x86_64 target"
must_fail rustc_fails "rustc: cannot run"
must_fail none_below "no lockfile holds a curve25519-dalek below 5.1.0"
if [ "$failures" -ne 0 ]; then
  exit 1
fi
echo "test-check-curve25519: ok"
