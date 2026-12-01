#!/usr/bin/env bash
# Tests for ci/check-curve25519.sh on toy workspaces: a root one and fuzz/, each
# with its own lockfile, depending on toy crates named curve25519-dalek (5.1.0
# for every target; 4.1.3 beneath toy snow beneath toy libp2p-noise, for wasm32
# only) that sit beside the tree, in no workspace, with a CARGO_HOME of their
# own holding the advisory as cargo-audit's database has it. The base must pass,
# also through a symbolic link, and so must a copy changed in each way the check
# must accept; every other copy, changed one way, must fail and say why (the
# cases below, one per way). Needs cargo and rustc, not the network (path
# dependencies only), and a user other than root (a file it cannot read). Works
# from any directory. Run by gate.sh and CI's deps job.
set -euo pipefail
shopt -s inherit_errexit
here=$(cd "$(dirname "$0")" && pwd)
# Under the repository's target/, which git ignores and the check does not
# scan, rather than in TMPDIR: cargo reads every .cargo/config.toml above the
# toy tree, and a shared directory such as /tmp may hold one another local user
# wrote. Its physical path, as the check prints.
mkdir -p "$here/../target"
tmp=$(mktemp -d "$(cd "$here/../target" && pwd -P)/test-check-curve25519.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
for v in $(compgen -e); do
  case $v in *RUSTFLAGS) unset "$v" ;; esac
done
# The base: case, the tree the check runs on, and beside it home, its
# CARGO_HOME, and the toy crates.
base=$tmp/base
export CARGO_HOME=$base/home
advisory=advisory-db/crates/curve25519-dalek/RUSTSEC-2026-0620.md
mkdir -p "$CARGO_HOME/${advisory%/*}"
printf '%s\n' '```toml' '[advisory]' 'id = "RUSTSEC-2026-0620"' 'package = "curve25519-dalek"' '' \
  '[affected]' 'arch = ["x86_64"]' '' '[versions]' 'patched = [">= 5.1.0"]' 'unaffected = ["< 1.1.0"]' '```' '' \
  '# Scalar Multiplication Arithmetic Bug in AVX-512 Backend' > "$CARGO_HOME/$advisory"
# crate <dir> <name> <version>: a crate with an empty library.
crate() {
  mkdir -p "$1/src" && : > "$1/src/lib.rs" &&
    printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2024"\n' "$2" "$3" > "$1/Cargo.toml"
}
# append <file> <line>...: the lines at the end of the file.
append() { printf '%s\n' "${@:2}" >> "$1"; }
# relock <workspace>: its lockfile written again from its manifests.
relock() { cargo generate-lockfile --offline --quiet --manifest-path "$1/Cargo.toml"; }
# The toy crates, as dependencies of a crate one level down in the tree.
dalek4='dalek4 = { package = "curve25519-dalek", path = "../../dalek4" }'
dalek5='dalek5 = { package = "curve25519-dalek", path = "../../dalek5" }'
noise='noise = { package = "libp2p-noise", path = "../../noise" }'
wasm="[target.'cfg(target_arch = \"wasm32\")'.dependencies]"
crate "$base/dalek4" curve25519-dalek 4.1.3
crate "$base/dalek5" curve25519-dalek 5.1.0
crate "$base/snow" snow 0.10.0
append "$base/snow/Cargo.toml" '[dependencies]' 'dalek4 = { package = "curve25519-dalek", path = "../dalek4" }'
crate "$base/noise" libp2p-noise 0.47.0
append "$base/noise/Cargo.toml" '[dependencies]' 'snow = { path = "../snow" }'
crate "$base/case/app" app 0.0.1
append "$base/case/app/Cargo.toml" '[dependencies]' "$dalek5" "$wasm" "$noise"
printf '[workspace]\nresolver = "2"\nmembers = ["app"]\nexclude = ["fuzz"]\n' > "$base/case/Cargo.toml"
crate "$base/case/fuzz" fuzz 0.0.1
append "$base/case/fuzz/Cargo.toml" '[workspace]' '[dependencies]' "$dalek5"
relock "$base/case"
relock "$base/case/fuzz"
# Target directories, where cargo keeps what rustc printed for each target and
# cfg: the base's run fills them, and each copy reads them.
mkdir "$base/case/target" "$base/case/fuzz/target"
"$here/check-curve25519.sh" "$base/case" > /dev/null
# Through a symbolic link too: cargo prints the physical path.
ln -s base/case "$tmp/link"
"$here/check-curve25519.sh" "$tmp/link" > /dev/null
failures=0
# The target directories the check leaves out are those .gitignore ignores,
# written as it writes them.
ignored=$(sed -n "s/^ignored='\(.*\)'$/\1/p" "$here/check-curve25519.sh" | tr ' ' '\n' | sort)
gitignored=$(grep -E '(^|/)target/?$' "$here/../.gitignore" | sort)
if [ -z "$ignored" ] || [ "$ignored" != "$gitignored" ]; then
  echo "test-check-curve25519: the check's ignored list is not .gitignore's target lines:" >&2
  diff <(printf '%s\n' "$ignored") <(printf '%s\n' "$gitignored") >&2 || :
  failures=$((failures + 1))
fi
# prepare <case>: $tmp/up, a copy of the base, changed by the function <case>,
# run in up/case. Beside the tree, as well: env, lines NAME=value the check
# runs with; and what a case adds: bin, first on the check's PATH, .cargo,
# above the tree's root, and crates. A case may also make $tmp/case-link, a
# symbolic link to up/case, for the check to run through, and check/, a copy
# of the check to run instead.
prepare() {
  rm -rf "$tmp/up" "$tmp/case-link" && cp -r "$base" "$tmp/up" && : > "$tmp/up/env" &&
    (cd "$tmp/up/case" && "$1") && return 0
  echo "test-check-curve25519: $1 could not change the copy" >&2
  failures=$((failures + 1))
  return 1
}
# run_check: the check on the copy, its errors in $tmp/err.
run_check() {
  local vars root=$tmp/up/case check=$here/check-curve25519.sh
  mapfile -t vars < "$tmp/up/env"
  [ ! -L "$tmp/case-link" ] || root=$tmp/case-link
  [ ! -e "$tmp/up/check" ] || check=$tmp/up/check/check-curve25519.sh
  env "${vars[@]}" CARGO_HOME="$tmp/up/home" PATH="$tmp/up/bin:$PATH" "$check" "$root" 2> "$tmp/err" > /dev/null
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
# noise_as <table>: libp2p-noise, and 4.1.3 beneath it, moved from the wasm32
# table to the table, and the workspace relocked.
noise_as() { sed -i '/^noise = /d' app/Cargo.toml && no_wasm_table && append app/Cargo.toml "[$1]" "$noise" && relock .; }
# The wasm32 table's header gone, so that libp2p-noise is in [dependencies].
every_target() { no_wasm_table && relock .; }
freebsd_only() { noise_as "target.'cfg(target_os = \"freebsd\")'.dependencies"; }
build_dependency() { noise_as build-dependencies; }
dev_dependency() { noise_as dev-dependencies; }
feature() {
  no_wasm_table && sed -i 's/^noise = { \(.*\) }$/noise = { \1, optional = true }/' app/Cargo.toml &&
    append app/Cargo.toml '[features]' 'old = ["dep:noise"]' && relock .
}
second_lockfile() { append fuzz/Cargo.toml "$noise" && relock fuzz; }
# Under one tool's cfg, alone or with another's ruled out.
fuzzing_only() { noise_as "target.'cfg(fuzzing)'.dependencies"; }
careful_only() { noise_as "target.'cfg(careful)'.dependencies"; }
miri_only() { noise_as "target.'cfg(miri)'.dependencies"; }
coverage_only() { noise_as "target.'cfg(coverage)'.dependencies"; }
fuzzing_not_miri() { noise_as "target.'cfg(all(fuzzing, not(miri)))'.dependencies"; }
careful_not_fuzzing() { noise_as "target.'cfg(all(careful, not(fuzzing)))'.dependencies"; }
miri_not_coverage() { noise_as "target.'cfg(all(miri, not(coverage)))'.dependencies"; }
coverage_not_careful() { noise_as "target.'cfg(all(coverage, not(careful)))'.dependencies"; }
# With CARGO_ENCODED_RUSTFLAGS set, which outranks RUSTFLAGS.
fuzzing_encoded() { fuzzing_only && append ../env 'CARGO_ENCODED_RUSTFLAGS=-Dwarnings'; }
# 4.1.3 beneath a proc-macro, or as a build dependency, for wasm32 only.
wasm_proc_macro() {
  crate ../pm pm 0.0.1 && append ../pm/Cargo.toml '[lib]' 'proc-macro = true' '[dependencies]' \
    'noise = { package = "libp2p-noise", path = "../noise" }' &&
    append app/Cargo.toml 'pm = { path = "../../pm" }' && relock .
}
wasm_build_dependency() { append app/Cargo.toml "[target.'cfg(target_arch = \"wasm32\")'.build-dependencies]" "$noise" && relock .; }
# 4.1.3 by another route, for wasm32 only: beneath app itself, and beneath
# snow beneath app.
other_route() { append app/Cargo.toml "$dalek4" && relock .; }
snow_elsewhere() { append app/Cargo.toml 'snow = { path = "../../snow" }' && relock .; }
# old5 <version>: a toy curve25519-dalek at the version, for wasm32 only,
# listed in Cargo.lock between 4.1.3 and 5.1.0.
old5() {
  crate ../dalek50 curve25519-dalek "$1" &&
    append app/Cargo.toml 'dalek50 = { package = "curve25519-dalek", path = "../../dalek50" }' && relock .
}
dalek_5_0_0() { old5 5.0.0; }
dalek_5_1_pre() { old5 5.1.0-pre.0; }
advisory_patched() { sed -i 's/^patched = .*/patched = [">= 5.1.1"]/' "../home/$advisory"; }
advisory_arch() { sed -i 's/^arch = .*/arch = ["x86_64", "aarch64"]/' "../home/$advisory"; }
advisory_missing() { rm "../home/$advisory"; }
# The old line kept, commented out, above the new one.
advisory_old_line() { sed -i 's/^patched = .*/# patched = [">= 5.1.0"]\npatched = [">= 5.2.0"]/' "../home/$advisory"; }
advisory_arch_twice() { sed -i 's/^arch = .*/&\n&/' "../home/$advisory"; }
advisory_patched_twice() { sed -i 's/^patched = .*/&\n&/' "../home/$advisory"; }
# The front matter amended, and its old line quoted in the text after it.
advisory_quoted() { advisory_patched && append "../home/$advisory" '' 'Until 5.1.1, it read:' '' 'patched = [">= 5.1.0"]'; }
advisory_no_front_matter() { sed -i '1d' "../home/$advisory"; }
advisory_opened_with_more() { sed -i '1s/$/ # amended/' "../home/$advisory"; }
advisory_unclosed() { sed -i '/^```$/d' "../home/$advisory"; }
# Closed by a line that only starts with ```, as cargo-audit reads it.
advisory_closed_with_space() { sed -i 's/^```$/``` /' "../home/$advisory"; }
# A crate in the tree that is its own workspace root, each way the manifest
# can say so, and no lockfile.
workspace_without_lockfile() { crate tools tools 0.0.1 && append tools/Cargo.toml '[workspace]'; }
workspace_table_without_lockfile() { crate tools tools 0.0.1 && append tools/Cargo.toml '[workspace.dependencies]'; }
inline_workspace_without_lockfile() { crate tools tools 0.0.1 && sed -i '1i workspace = {}' tools/Cargo.toml; }
spaced_workspace_without_lockfile() { crate tools tools 0.0.1 && append tools/Cargo.toml '[ workspace ]'; }
# A member of a workspace beside the tree, whose lockfile the check never reads.
workspace_outside_tree() {
  mkdir ../outer && printf '[workspace]\nresolver = "2"\nmembers = ["../case/tools"]\n' > ../outer/Cargo.toml &&
    crate tools tools 0.0.1 && sed -i 's|^\[package\]$|&\nworkspace = "../../outer"|' tools/Cargo.toml && relock ../outer
}
# Excluded from the workspace: its own root, with no lockfile, where no
# workspace lies above the tree; where one does, as the repository's here,
# cargo finds that, which does not have it as a member, and cannot answer.
excluded_package() { crate tools tools 0.0.1 && sed -i 's/^exclude = \[/exclude = ["tools", /' Cargo.toml; }
unparsable_manifest() { mkdir tools && append tools/Cargo.toml '[package'; }
# A lockfile whose path holds the missing one's.
lockfile_path_holding_it() { workspace_without_lockfile && mkdir -p x./tools && : > x./tools/Cargo.lock; }
# A stray lockfile beside a member of a workspace beside the tree.
lockfile_beside_member() { workspace_outside_tree && : > tools/Cargo.lock; }
# The vendored crate, in no workspace: built only through the browser tests'
# [patch], and pinned by ci/check-vendored.sh.
vendored_crate() { crate browser-tests/webtransport/vendor/libp2p-webtransport-websys-0.6.0 libp2p-webtransport-websys 0.6.0; }
workspace_beside_vendored() {
  vendored_crate && crate browser-tests/webtransport/vendor/other other 0.0.1 &&
    append browser-tests/webtransport/vendor/other/Cargo.toml '[workspace]'
}
# Under the target directories .gitignore ignores, outside the tree; and under
# two it does not.
# ignored_as <list>: a copy of the check whose ignored list is the list.
ignored_as() {
  mkdir ../check && cp "$here/check-curve25519.sh" "$here/cargo-configs.sh" ../check/ &&
    sed -i "s|^ignored='.*'$|ignored='$1'|" ../check/check-curve25519.sh
}
# A trailing /, dropped; an entry not from the root, or with **, refused.
ignored_with_slash() { ignored_targets && ignored_as '/target /crates/*/target /fuzz/target/ /browser-tests/webtransport/target'; }
ignored_unanchored() { ignored_as 'target'; }
ignored_double_star() { ignored_as '/target /crates/**/target'; }
ignored_targets() {
  local d
  for d in target crates/x/target fuzz/target browser-tests/webtransport/target; do
    crate "$d/package/tools" tools 0.0.1 && append "$d/package/tools/Cargo.toml" '[workspace]' || return 1
  done
}
workspace_in_other_target() { crate ci/target/tool tool 0.0.1 && append ci/target/tool/Cargo.toml '[workspace]'; }
cpu_in_other_target() { mkdir -p crates/x/y/target/.cargo && append crates/x/y/target/.cargo/config.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
# The flags in the files the check scans and in the environment.
cfg_in_config() { mkdir fuzz/.cargo && append fuzz/.cargo/config.toml '[build]' 'rustflags = ["--cfg", "curve25519_dalek_backend=\"simd\""]'; }
cfg_above_root() { mkdir ../.cargo && append ../.cargo/config.toml '[build]' 'rustflags = ["--cfg", "curve25519_dalek_backend=\"simd\""]'; }
config_without_extension() { mkdir fuzz/.cargo && append fuzz/.cargo/config '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
cargo_home_config() { append ../home/config.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
# A configuration that includes another, each way cargo takes it.
flags() { append ../flags.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
config_include() { flags && mkdir .cargo && append .cargo/config.toml "include = [\"$(cd .. && pwd)/flags.toml\"]"; }
home_config_include() { flags && append ../home/config.toml "include = [{ path = \"$(cd .. && pwd)/flags.toml\" }]"; }
include_in_toml() { flags && append perf.toml "'include' = [\"$(cd .. && pwd)/flags.toml\"]"; }
include_quoted_table() { flags && mkdir .cargo && append .cargo/config.toml '[[ "include" ]]' "path = \"$(cd .. && pwd)/flags.toml\""; }
include_in_cargo_file() { flags && mkdir fuzz/.cargo && append fuzz/.cargo/flags "include = [\"$(cd .. && pwd)/flags.toml\"]"; }
include_in_extensionless_config() { flags && mkdir fuzz/.cargo && append fuzz/.cargo/config "include = [\"$(cd .. && pwd)/flags.toml\"]"; }
# A manifest's include: the files its package holds.
manifest_include() { sed -i 's/^\[package\]$/&\ninclude = ["src"]/' app/Cargo.toml; }
config_include_table() { flags && mkdir fuzz/.cargo && append fuzz/.cargo/config.toml '[[include]]' "path = \"$(cd .. && pwd)/flags.toml\""; }
# Above the tree's physical path, which the check runs through a link to.
cfg_above_linked_root() { cfg_above_root && ln -s up/case ../../case-link; }
# Symbolic links, which cargo follows: a manifest, a configuration, a .cargo.
elsewhere() { mkdir -p ../elsewhere && append ../elsewhere/config.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
manifest_link() { crate ../elsewhere/tools tools 0.0.1 && mkdir tools && ln -s ../../elsewhere/tools/Cargo.toml tools/Cargo.toml; }
config_link() { elsewhere && mkdir fuzz/.cargo && ln -s ../../../elsewhere/config.toml fuzz/.cargo/config.toml; }
cargo_dir_link() { elsewhere && ln -s ../../elsewhere fuzz/.cargo; }
# A directory link under a name the scan does not use.
dir_link() { elsewhere && ln -s ../elsewhere tools; }
script_link() { elsewhere && mkdir ci && ln -s ../../elsewhere/config.toml ci/build.sh; }
# Links where the scan leaves a file out, a dangling .cargo, and a lock's name
# that leads somewhere.
audit_link() { elsewhere && mkdir .cargo && ln -s ../../elsewhere/config.toml .cargo/audit.toml; }
check_link() { elsewhere && mkdir ci && ln -s ../../elsewhere/config.toml ci/check-curve25519.sh; }
dangling_cargo_link() { ln -s nowhere fuzz/.cargo; }
lock_name_link() { elsewhere && ln -s ../elsewhere/config.toml '.#perf.toml'; }
# A link elsewhere, with no scanned name, and editors' locks, dangling.
other_links() {
  mkdir -p tools/.bin ci && ln -s ../../app/Cargo.toml tools/.bin/tool && ln -s user@host.1234 '.#gate.sh' &&
    ln -s user@host.1234 '.#Cargo.toml' && ln -s user@host.1234 'ci/.#x.sh'
}
# cargo-mutants passes these to every cargo it runs.
cpu_in_mutants_config() {
  mkdir .cargo && append .cargo/mutants.toml 'additional_cargo_args = ["--config", "build.rustflags = [\"-C\", \"target-cpu=native\"]"]'
}
# Any file under a .cargo/, and any *.toml: cargo --config takes a file.
cpu_in_nested_cargo_file() { mkdir fuzz/.cargo && append fuzz/.cargo/flags 'build.rustflags = ["-C", "target-cpu=native"]'; }
cpu_in_toml_file() { append perf.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
# Semgrep's files, its cases among them, are read like any other.
cpu_in_semgrep_case() { mkdir -p .semgrep/tests && append .semgrep/tests/manifests.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
cpu_in_semgrep_file() { mkdir .semgrep && append .semgrep/settings.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
cfg_in_semgrep_case() { mkdir -p .semgrep/tests/x/.cargo && append .semgrep/tests/x/.cargo/config.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
semgrep_case_link() { elsewhere && mkdir -p .semgrep/tests && ln -s ../../../elsewhere/config.toml .semgrep/tests/manifests.toml; }
toolchain_in_semgrep_case() { mkdir -p .semgrep/tests && append .semgrep/tests/rust-toolchain 'target-cpu=native'; }
include_in_semgrep_case() { mkdir -p .semgrep/tests && append .semgrep/tests/manifests.toml 'include = ["flags.toml"]'; }
# Not cargo-audit's: only the root's .cargo/audit.toml is left out.
cpu_in_nested_audit_toml() { mkdir fuzz/.cargo && append fuzz/.cargo/audit.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
cpu_in_other_audit_toml() { append audit.toml '[build]' 'rustflags = ["-C", "target-cpu=native"]'; }
features_uppercase() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target-feature=+AVX512IFMA,+AVX512VL'; }
avx512_feature() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target-feature=+avx2,+avx512f'; }
feature_with_underscore() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target_feature=+avx512bw'; }
avx10() { mkdir -p .github/actions/build && append .github/actions/build/action.yml 'run: RUSTFLAGS="-C target-feature=+avx10.1" cargo build'; }
# A feature named on a line of its own, apart from target-feature.
feature_in_variable() { append gate.sh 'features=+avx512ifma' 'export RUSTFLAGS="-C target-feature=$features"'; }
avx10_in_variable() { append gate.sh 'features=+avx10.1' 'export RUSTFLAGS="-C target-feature=$features"'; }
feature_in_matrix() {
  mkdir -p .github/workflows && append .github/workflows/ci.yml 'jobs:' '  build:' '    strategy:' '      matrix:' \
    '        features: [+avx2, +avx512vl]' '    env:' '      RUSTFLAGS: -C target-feature=${{ matrix.features }}'
}
# A feature from outside the tree.
feature_from_input() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target-feature=${{ inputs.features }}'; }
feature_from_environment() { append gate.sh 'export RUSTFLAGS="-C target-feature=$FEATURES"'; }
feature_from_command() { append gate.sh 'export RUSTFLAGS="-C target-feature=`cat features`"'; }
feature_plus_input() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target-feature=+${{ inputs.feature }}'; }
feature_plus_variable() { append gate.sh 'export RUSTFLAGS="-C target-feature=+avx2,$MORE"'; }
feature_plus_command() { append gate.sh 'export RUSTFLAGS="-C target-feature=+avx2,`cat features`"'; }
feature_plus_template() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target-feature=+{{ features }}'; }
# A literal list, then other flags after a blank; and a substitution right
# after the quote that ends the list.
feature_then_variable() { append gate.sh 'export RUSTFLAGS="-C target-feature=+sse2 $EXTRA"' 'RUSTFLAGS="-C target-feature=+sse2" $EXTRA'; }
feature_then_quote_variable() { append gate.sh 'RUSTFLAGS="-C target-feature=+sse2,"$EXTRA'; }
feature_then_quote_command() { append gate.sh 'RUSTFLAGS="-C target-feature=+sse2,"`cat features`'; }
feature_then_quote_braces() { append gate.sh 'RUSTFLAGS="-C target-feature=+sse2,"{+avx2,+sse3}'; }
second_feature() { append gate.sh 'export RUSTFLAGS="-C target-feature=+crt-static -C target-feature=$FEATURES"'; }
cpu_in_manifest() { append app/Cargo.toml '[package.metadata.flags]' 'rustflags = ["-C", "target-cpu=native"]'; }
cpu_with_spaces() { append app/Cargo.toml '[package.metadata.flags]' 'target-cpu = "native"'; }
# In fuzz/, so that rustup never reads them: the check runs rustc and cargo here.
cpu_in_toolchain_file() { append fuzz/rust-toolchain.toml '[toolchain]' 'rustflags = "-Ctarget-cpu=native"'; }
cpu_in_plain_toolchain_file() { append fuzz/rust-toolchain 'target-cpu=native'; }
cpu_in_gate() { append gate.sh 'export RUSTFLAGS="-C target-cpu=native"'; }
cpu_with_comment() { append gate.sh 'export RUSTFLAGS="-C target-cpu=native" # fast'; }
# After a # that does not start a comment.
cpu_after_hash() { append gate.sh 'export RUSTFLAGS="${RUSTFLAGS#-Dwarnings} -C target-cpu=native"'; }
second_cpu() { append gate.sh 'export RUSTFLAGS="-C target-cpu=x86-64-v4 -C target-cpu=native"'; }
# A NUL byte, after which grep, unless told to read text, prints no line of the file.
cpu_in_binary_file() { printf 'export RUSTFLAGS="-C target-cpu=native"\n# \0\n' >> gate.sh; }
cpu_with_underscore() { mkdir ci && append ci/build.sh "printf '[build]\\nrustflags = [\"-C\", \"target_cpu=sapphirerapids\"]\\n' > .cargo/config.toml"; }
cpu_in_clusterfuzzlite() { mkdir .clusterfuzzlite && append .clusterfuzzlite/Dockerfile 'ENV RUSTFLAGS="-C target-cpu=native"'; }
env_rustflags() { append ../env 'RUSTFLAGS=-C target-cpu=native'; }
env_encoded() { printf 'CARGO_ENCODED_RUSTFLAGS=-C\037target-feature=+avx512ifma\n' >> ../env; }
env_build() { append ../env 'CARGO_BUILD_RUSTFLAGS=--cfg curve25519_dalek_backend="avx512"'; }
env_target() { append ../env 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-Ctarget-cpu=native'; }
env_host() { append ../env 'CARGO_HOST_RUSTFLAGS=-Ctarget-cpu=native'; }
# Lines that select nothing.
allowed_cpu() { mkdir -p .github/workflows && append .github/workflows/ci.yml 'env:' '  RUSTFLAGS: -C target-cpu=x86-64-v3'; }
allowed_cpu_v4() { append gate.sh 'export RUSTFLAGS="-C target-cpu=x86-64-v4"'; }
other_allowed_cpus() { append gate.sh 'export RUSTFLAGS="-C target-cpu=x86-64"' && append app/Cargo.toml '[package.metadata.cpu]' 'target-cpu = "x86-64-v2"'; }
comment_line() { append gate.sh '  # RUSTFLAGS="-C target-cpu=native -C target-feature=+avx512ifma"'; }
blake3_feature() { append app/Cargo.toml '[package.metadata.blake3]' 'features = ["no_avx512"]'; }
# Target features given as lists, quoted or not.
literal_features() {
  append app/Cargo.toml "[target.'cfg(target_feature = \"crt-static\")'.dependencies]" &&
    append gate.sh 'export RUSTFLAGS="-C target-feature=+crt-static"' "cargo rustc -- -C target-feature='-sse3'"
}
avx512f_mention() { append app/Cargo.toml '[package.metadata.simd]' 'levels = ["avx2", "avx512f"]'; }
# cargo-audit's settings, which select nothing.
audit_config() { mkdir .cargo && append .cargo/audit.toml '[advisories]' 'ignore = ["RUSTSEC-2026-0620"] # avx512ifma and avx512vl'; }
# A dependency the lockfile does not have, not relocked.
stale_lockfile() { crate ../extra extra 0.0.1 && append app/Cargo.toml '[build-dependencies]' 'extra = { path = "../../extra" }'; }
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
none_below() { sed -i '/^noise = /d' app/Cargo.toml && no_wasm_table && relock .; }
x86="curve25519-dalek 4.1.3 is built for x86_64 from"
under="curve25519-dalek 4.1.3 is built for x86_64 under --cfg"
route="curve25519-dalek 4.1.3 is reached from ./Cargo.lock other than through snow beneath libp2p-noise"
host="curve25519-dalek 4.1.3 is built for the host, by a proc-macro or a build script, from ./Cargo.lock"
front="RUSTSEC-2026-0620.md does not open with a \`\`\`toml block that closes"
arch='RUSTSEC-2026-0620.md no longer has `arch = ["x86_64"]` once in its front matter'
patched='RUSTSEC-2026-0620.md no longer has `patched = [">= 5.1.0"]` once in its front matter'
unchecked="nothing checks what ./tools/Cargo.toml builds"
unlocked="$unchecked: its workspace has no Cargo.lock in the tree"
unfound="$unchecked: cargo cannot find its workspace"
must_fail every_target "$x86 ./Cargo.lock"
must_fail freebsd_only "$x86 ./Cargo.lock"
must_fail build_dependency "$x86 ./Cargo.lock"
must_fail dev_dependency "$x86 ./Cargo.lock"
must_fail feature "$x86 ./Cargo.lock"
must_fail second_lockfile "$x86 ./fuzz/Cargo.lock"
must_fail fuzzing_only "$under fuzzing from ./Cargo.lock" "$x86"
must_fail careful_only "$under careful from ./Cargo.lock" "$x86"
must_fail miri_only "$under miri from ./Cargo.lock" "$x86"
must_fail coverage_only "$under coverage from ./Cargo.lock" "$x86"
must_fail fuzzing_not_miri "$under fuzzing from ./Cargo.lock" "$x86"
must_fail careful_not_fuzzing "$under careful from ./Cargo.lock" "$x86"
must_fail miri_not_coverage "$under miri from ./Cargo.lock" "$x86"
must_fail coverage_not_careful "$under coverage from ./Cargo.lock" "$x86"
must_fail fuzzing_encoded "$under fuzzing from ./Cargo.lock" "$x86"
must_fail wasm_proc_macro "$host" "$x86"
must_fail wasm_build_dependency "$host" "$x86"
must_fail other_route "$route" "$x86"
must_fail snow_elsewhere "$route" "$x86"
must_fail dalek_5_0_0 "curve25519-dalek 5.0.0 is locked in ./Cargo.lock" "built for"
must_fail dalek_5_1_pre "curve25519-dalek 5.1.0-pre.0 is locked in ./Cargo.lock" "built for"
must_fail advisory_patched "$patched"
must_fail advisory_arch "$arch"
must_fail advisory_missing "cannot read $tmp/up/home/$advisory"
must_fail advisory_old_line "$patched"
must_fail advisory_arch_twice "$arch"
must_fail advisory_patched_twice "$patched"
must_fail advisory_quoted "$patched"
must_fail advisory_no_front_matter "$front" "no longer has"
must_fail advisory_opened_with_more "$front" "no longer has"
must_fail advisory_unclosed "$front" "no longer has"
must_pass advisory_closed_with_space
must_fail workspace_without_lockfile "$unlocked"
must_fail workspace_table_without_lockfile "$unlocked"
must_fail inline_workspace_without_lockfile "$unlocked"
must_fail spaced_workspace_without_lockfile "$unlocked"
must_fail workspace_outside_tree "$unlocked"
must_fail excluded_package "$unchecked"
must_fail unparsable_manifest "$unfound"
must_fail lockfile_path_holding_it "$unlocked"
must_fail lockfile_beside_member "$unlocked"
must_pass vendored_crate
must_fail workspace_beside_vendored "nothing checks what ./browser-tests/webtransport/vendor/other/Cargo.toml builds: its workspace has no Cargo.lock"
must_pass ignored_targets
must_pass ignored_with_slash
must_fail ignored_unanchored 'cannot leave out "target"'
must_fail ignored_double_star 'cannot leave out "/crates/**/target"'
must_fail workspace_in_other_target "nothing checks what ./ci/target/tool/Cargo.toml builds: its workspace has no Cargo.lock"
must_fail cpu_in_other_target "./crates/x/y/target/.cargo/config.toml:2:rustflags"
must_fail cfg_in_config "./fuzz/.cargo/config.toml:2:rustflags"
must_fail cfg_above_root "$tmp/up/.cargo/config.toml:2:rustflags"
must_fail config_without_extension "./fuzz/.cargo/config:2:rustflags"
must_fail cargo_home_config "$tmp/up/home/config.toml:2:rustflags"
must_fail cfg_above_linked_root "$tmp/up/.cargo/config.toml:2:rustflags"
must_fail config_include "./.cargo/config.toml:1:include"
must_fail config_include_table "./fuzz/.cargo/config.toml:1:[[include]]"
must_fail home_config_include "$tmp/up/home/config.toml:1:include"
must_fail include_in_toml "./perf.toml:1:'include'"
must_fail include_quoted_table './.cargo/config.toml:1:[[ "include" ]]'
must_fail include_in_extensionless_config "./fuzz/.cargo/config:1:include"
must_fail include_in_cargo_file "./fuzz/.cargo/flags:1:include"
must_pass manifest_include
must_fail manifest_link "./tools/Cargo.toml is a symbolic link"
must_fail config_link "./fuzz/.cargo/config.toml is a symbolic link"
must_fail cargo_dir_link "./fuzz/.cargo is a symbolic link"
must_fail dir_link "./tools is a symbolic link"
must_fail script_link "./ci/build.sh is a symbolic link"
must_fail audit_link "./.cargo/audit.toml is a symbolic link"
must_fail check_link "./ci/check-curve25519.sh is a symbolic link"
must_fail dangling_cargo_link "./fuzz/.cargo is a symbolic link"
must_fail lock_name_link "./.#perf.toml is a symbolic link"
must_pass other_links
must_fail cpu_in_mutants_config "./.cargo/mutants.toml:1:additional_cargo_args"
must_fail cpu_in_nested_cargo_file "./fuzz/.cargo/flags:1:build.rustflags"
must_fail cpu_in_toml_file "./perf.toml:2:rustflags"
must_fail cpu_in_other_audit_toml "./audit.toml:2:rustflags"
must_fail cpu_in_nested_audit_toml "./fuzz/.cargo/audit.toml:2:rustflags"
must_fail cpu_in_semgrep_case "./.semgrep/tests/manifests.toml:2:rustflags"
must_fail cpu_in_semgrep_file "./.semgrep/settings.toml:2:rustflags"
must_fail cfg_in_semgrep_case "./.semgrep/tests/x/.cargo/config.toml:2:rustflags"
must_fail semgrep_case_link "./.semgrep/tests/manifests.toml is a symbolic link"
must_fail include_in_semgrep_case "./.semgrep/tests/manifests.toml:1:include"
must_fail toolchain_in_semgrep_case "./.semgrep/tests/rust-toolchain:1:"
must_fail features_uppercase "./.github/workflows/ci.yml:2:"
must_fail avx512_feature "./.github/workflows/ci.yml:2:"
must_fail feature_with_underscore "./.github/workflows/ci.yml:2:"
must_fail avx10 "./.github/actions/build/action.yml:1:"
must_fail feature_in_variable "./gate.sh:1:features=+avx512ifma"
must_fail avx10_in_variable "./gate.sh:1:features=+avx10.1"
must_fail feature_from_input "./.github/workflows/ci.yml:2:"
must_fail feature_from_environment "./gate.sh:1:export"
must_fail feature_from_command "./gate.sh:1:export"
must_fail second_feature "./gate.sh:1:export"
must_fail feature_plus_input "./.github/workflows/ci.yml:2:"
must_fail feature_plus_variable "./gate.sh:1:export"
must_fail feature_plus_command "./gate.sh:1:export"
must_fail feature_plus_template "./.github/workflows/ci.yml:2:"
must_pass feature_then_variable
must_fail feature_then_quote_variable "./gate.sh:1:RUSTFLAGS"
must_fail feature_then_quote_command "./gate.sh:1:RUSTFLAGS"
must_fail feature_then_quote_braces "./gate.sh:1:RUSTFLAGS"
must_fail feature_in_matrix "./.github/workflows/ci.yml:5:"
must_fail cpu_in_manifest "./app/Cargo.toml:10:rustflags"
must_fail cpu_with_spaces "./app/Cargo.toml:10:target-cpu"
must_fail cpu_in_toolchain_file "./fuzz/rust-toolchain.toml:2:"
must_fail cpu_in_plain_toolchain_file "./fuzz/rust-toolchain:1:"
must_fail cpu_in_gate "./gate.sh:1:export"
must_fail cpu_with_comment "./gate.sh:1:export"
must_fail cpu_after_hash "./gate.sh:1:export"
must_fail second_cpu "./gate.sh:1:export"
must_fail cpu_in_binary_file "./gate.sh:1:export"
must_fail cpu_with_underscore "./ci/build.sh:1:"
must_fail cpu_in_clusterfuzzlite "./.clusterfuzzlite/Dockerfile:1:ENV"
must_fail env_rustflags "environment: RUSTFLAGS=-C target-cpu=native"
must_fail env_encoded "environment: CARGO_ENCODED_RUSTFLAGS=-C target-feature=+avx512ifma"
must_fail env_build "environment: CARGO_BUILD_RUSTFLAGS="
must_fail env_target "environment: CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="
must_fail env_host "environment: CARGO_HOST_RUSTFLAGS="
must_pass allowed_cpu
must_pass allowed_cpu_v4
must_pass other_allowed_cpus
must_pass comment_line
must_pass blake3_feature
must_pass literal_features
must_pass avx512f_mention
must_pass audit_config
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
