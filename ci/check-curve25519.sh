#!/usr/bin/env bash
# .cargo/audit.toml and deny.toml ignore RUSTSEC-2026-0620, curve25519-dalek's
# AVX-512 backend, for 4.1.3 beneath snow (deny.toml says why). This fails if:
# - cargo-audit's copy of the advisory (run cargo audit first) cannot be read,
#   does not open with a line ```toml and close that block with a later line
#   starting with ``` (its front matter, as cargo-audit reads it), or does not
#   have in it `arch = ["x86_64"]` and `patched = [">= 5.1.0"]`, each as a whole
#   line exactly once;
# - the tree holds a symbolic link to a directory, one named .cargo, or one with
#   the name or path of a scanned file (below; its exclusions do not apply
#   here), but for an editor's dangling lock (.#*): cargo follows links, and
#   this check does not;
# - cargo cannot find the workspace of a Cargo.toml in the tree (but the
#   vendored libp2p-webtransport-websys-0.6.0's, whose every file
#   ci/check-vendored.sh pins), or finds one whose root has no Cargo.lock in the
#   tree. A stray Cargo.toml that fails this (a test fixture, a scratch crate,
#   vendor output) gets a [workspace] table and a Cargo.lock beside it, or an
#   exception here with its reason;
# - in any Cargo.lock in the tree, with every feature of every workspace member
#   on and normal, build and dev dependencies counted, a curve25519-dalek below
#   5.1.0 is reached, for any target, other than through snow beneath
#   libp2p-noise; is built for any x86_64 target rustc lists, also under each of
#   --cfg fuzzing, careful, miri and coverage alone (as cargo-fuzz,
#   cargo-careful, Miri and cargo-llvm-cov set them); or is built, for any
#   target, by a proc-macro or a build script, which run on the host;
# - a 5.x below 5.1.0 is locked at all;
# - a cargo configuration (one ci/cargo-configs.sh lists above the tree or in
#   CARGO_HOME), a scanned file under a .cargo/, or a scanned *.toml other than
#   a Cargo.toml (cargo --config takes one; a manifest's include lists its
#   package's files) has an include key, its name quoted or not: this check does
#   not read the files it names. Another tool's *.toml with an include key
#   (ruff's, taplo's) gets an exception here with its reason;
# - a line whose first non-blank character is not # (a comment after the text
#   counts; files are read as text, whatever bytes they hold), in a scanned file
#   or in a variable of the environment whose name ends in RUSTFLAGS, names, in
#   any letter case, curve25519_dalek_backend, avx512ifma, avx512vl or avx10
#   (avx10.1 and avx10.2 turn on both of the others), or target-feature (or
#   target_feature) with avx512 after it or with a value that, past one quote
#   and up to a blank or a quote, starts with none of a letter, a digit, + and
#   -, holds $, a backtick or {{, or ends at a quote that $, a backtick or {
#   follows (a substitution, such as $FEATURES), or sets target-cpu (or
#   target_cpu) to anything but x86-64 and x86-64-v2 to -v4 (none of which has
#   avx512ifma). A vet note or deny reason that only names such a feature can
#   say AVX-512 IFMA instead. The scanned files: every *.toml in the tree but
#   the root's .cargo/audit.toml (cargo --config takes a *.toml), any other file
#   under a .cargo/ in the tree (cargo-mutants passes mutants.toml's
#   additional_cargo_args to every build), a cargo configuration above the tree
#   or in CARGO_HOME (ci/cargo-configs.sh), a rust-toolchain file, .github/,
#   .clusterfuzzlite/, gate.sh and ci/ (but this check and its test);
# - cargo cannot answer with a lockfile as it is, a file cannot be read, or
#   rustc lists no x86_64 target;
# - no lockfile holds a curve25519-dalek below 5.1.0, so that the ignore goes.
# It does not see a cargo --config file outside a .cargo/ whose name does not
# end in .toml, --config .cargo/audit.toml, an inline --config 'include=...' on
# a command line, TOML escapes in keys or values, or a cfg combination no tool
# sets (the route rule above still holds 4.1.3 to snow). The tree: repo-root,
# its physical path, but .git directories and the target directories .gitignore
# ignores (ignored, below: each a path from the root, without **; a trailing /
# is dropped). Usage: ci/check-curve25519.sh [repo-root]. Run by gate.sh, CI's
# deps job and nightly.yml's audit job, each after cargo audit; tested by
# ci/test-check-curve25519.sh.
set -euo pipefail
shopt -s inherit_errexit
here=$(cd "$(dirname "$0")" && pwd)
cd -P "${1:-$here/..}"
g() { grep "$@" || [ $? -eq 1 ]; }
status=0
fail() {
  echo "check-curve25519: $*" >&2
  status=1
}
stop() {
  echo "check-curve25519: $*" >&2
  exit 1
}
# below <version>: whether it is below 5.1.0, a 5.1.0 pre-release included.
below() {
  [[ $1 =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-?) ]] || stop "cannot read the version \"$1\""
  local major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]} pre=${BASH_REMATCH[4]}
  ((10#$major < 5 || (10#$major == 5 && (10#$minor == 0 || (10#$minor == 1 && 10#$patch == 0 && ${#pre} == 1)))))
}
# ignored: the target directories .gitignore ignores, as it writes them
# (ci/test-check-curve25519.sh compares the two). prune: find's arguments that
# leave out those and .git.
ignored='/target /crates/*/target /fuzz/target /browser-tests/webtransport/target'
read -ra dirs <<< "$ignored"
prune=(\( -name .git)
for d in "${dirs[@]}"; do
  d=${d%/}
  [[ $d == /* && $d != *'**'* ]] || stop "cannot leave out \"$d\": only a path from the root, without **, is understood here"
  prune+=(-o -regex "\.${d//\*/[^/]*}")
done
prune+=(\) -prune -o)
# named: find's tests for the names and paths of the files the check reads;
# scanned: those files but .cargo/audit.toml, this check and its test.
named=(\( -name '*.toml' -o -path '*/.cargo/*' -o -name rust-toolchain -o -path './.github/*' -o -path './.clusterfuzzlite/*'
  -o -path './ci/*' -o -path ./gate.sh \))
scanned=("${named[@]}" ! -path ./.cargo/audit.toml ! -path ./ci/check-curve25519.sh ! -path ./ci/test-check-curve25519.sh)

advisory=${CARGO_HOME:-$HOME/.cargo}/advisory-db/crates/curve25519-dalek/RUSTSEC-2026-0620.md
[ -f "$advisory" ] || stop "cannot read $advisory (cargo audit fetches it)"
front=$(awk 'NR == 1 { if ($0 != "```toml") exit; next } /^```/ { closed = 1; exit } { print } END { exit !closed }' \
  "$advisory") || stop "$advisory does not open with a \`\`\`toml block that closes: read the advisory again"
for want in 'arch = ["x86_64"]' 'patched = [">= 5.1.0"]'; do
  n=$(g -cxF -- "$want" <<< "$front")
  [ "$n" = 1 ] || fail "$advisory no longer has \`$want\` once in its front matter: read the advisory again before keeping the ignore"
done

while IFS= read -r link; do
  [ -z "$link" ] || fail "$link is a symbolic link, which cargo follows and this check does not"
done <<< "$(find . "${prune[@]}" -type l \( -xtype d -o -name .cargo -o "${named[@]}" \) ! \( -name '.#*' -xtype l \) -print)"

locks=$(find . "${prune[@]}" -name Cargo.lock -print | sort)
[ -n "$locks" ] || stop "no Cargo.lock in the tree"
manifests=$(find . "${prune[@]}" -path ./browser-tests/webtransport/vendor/libp2p-webtransport-websys-0.6.0 -prune \
  -o -type f -name Cargo.toml -print)
while IFS= read -r manifest; do
  [ -n "$manifest" ] || continue
  root=$(cargo locate-project --workspace --offline --message-format plain --manifest-path "$manifest" < /dev/null) ||
    { fail "nothing checks what $manifest builds: cargo cannot find its workspace"; continue; }
  # cargo prints an absolute, physical path, as $PWD is after cd -P; one
  # outside the tree keeps its leading / below, so names no lockfile found here.
  rel=${root#"$PWD/"}
  grep -qxF -- "./${rel%Cargo.toml}Cargo.lock" <<< "$locks" ||
    fail "nothing checks what $manifest builds: its workspace has no Cargo.lock in the tree (root: $root)"
done <<< "$manifests"

list=$(find . "${prune[@]}" -type f "${scanned[@]}" -print)
# shellcheck source=ci/cargo-configs.sh
. "$here/cargo-configs.sh"
cargo_configs "$PWD"
# An include key, its name quoted or not, in a cargo configuration, any other
# file under a .cargo/, or a *.toml but a manifest (whose include lists the
# package's files).
mapfile -t files < <({ printf '%s\n' "${configs[@]}"; g -E '/\.cargo/|\.toml$' <<< "$list" | g -v '/Cargo\.toml$'; } | g -v '^$')
q="[\"']?"
includes=$(g -aHnE "^[[:space:]]*(\\[+[[:space:]]*)?${q}include${q}[[:space:]]*([=.]|\\]+)" -- /dev/null "${files[@]}")
[ -z "$includes" ] || fail "these configurations or *.toml files include files this check does not read:"$'\n'"$includes"
mapfile -t files < <(printf '%s\n' "$list" "${configs[@]}" | g -v '^$')
lines=$(g -aHnvE '^[[:space:]]*#' -- /dev/null "${files[@]}")
for v in $(compgen -e); do
  case $v in *RUSTFLAGS) lines+=$'\n'"environment: $v=$(tr '\037' ' ' <<< "${!v}")" ;; esac
done
hits=$(awk '{
  s = tolower($0)
  hit = s ~ /curve25519_dalek_backend|avx512ifma|avx512vl|avx10|target[-_]feature.*avx512/
  # A target feature whose value, past one quote and up to a blank or a quote,
  # starts with none of a letter, a digit, + and -, holds $, a backtick or {{,
  # or ends at a quote that $, a backtick or { follows: a substitution, such as
  # $FEATURES, ${{ inputs.f }} or "+sse2,"$MORE.
  t = s
  while (!hit && match(t, /target[-_]feature[ \t]*=[ \t]*["\047]?/)) {
    t = substr(t, RSTART + RLENGTH)
    v = t
    sub(/[ \t"\047].*/, "", v)
    hit = v !~ /^[a-z0-9+-]/ || v ~ /[$`]/ || index(v, "{{") || substr(t, length(v) + 1) ~ /^["\047][$`{]/
  }
  while (!hit && match(s, /target[-_]cpu[ \t]*=[ \t]*[^a-z0-9_.+-]?[a-z0-9_.+-]*/)) {
    cpu = substr(s, RSTART, RLENGTH)
    s = substr(s, RSTART + RLENGTH)
    sub(/^target[-_]cpu[ \t]*=[ \t]*[^a-z0-9_.+-]?/, "", cpu)
    hit = cpu !~ /^x86-64(-v[234])?$/
  }
  if (hit) print
}' <<< "$lines")
[ -z "$hits" ] || fail "these lines can select curve25519-dalek's AVX-512 backend (a note or reason that only names a" \
  "feature can say AVX-512 IFMA instead):"$'\n'"$hits"

targets=$(rustc --print target-list)
x86=()
for t in $targets; do
  case $t in x86_64*) x86+=(--target "$t") ;; esac
done
[ "${#x86[@]}" -gt 0 ] || stop "rustc lists no x86_64 target"
# inverted <lock> <version> <cargo tree argument>...: what builds that
# version, from that lockfile.
inverted() {
  cargo tree --locked --quiet --manifest-path "${1%Cargo.lock}Cargo.toml" --workspace --invert \
    "curve25519-dalek@$2" --edges normal,build,dev --all-features "${@:3}" || stop "cargo cannot answer for $1"
}
held=0
while IFS= read -r lock; do
  # In Cargo.lock, a package's version line follows its name line.
  versions=$(g -A1 -xF 'name = "curve25519-dalek"' "$lock" | sed -n 's/^version = "\(.*\)"$/\1/p') ||
    stop "cannot read $lock"
  for v in $versions; do
    below "$v" || continue
    held=1
    case $v in 5.*) fail "curve25519-dalek $v is locked in $lock: below 5.1.0, the fix" ;; esac
    # Only beneath snow beneath libp2p-noise (deny.toml's reason), whatever the
    # target or cfg, so that a new route fails.
    tree=$(inverted "$lock" "$v" --target all --depth 2 --prefix depth)
    [ -z "$(awk '/^1/ && !/^1snow v/ || /^2/ && !/^2libp2p-noise v/' <<< "$tree")" ] ||
      fail "curve25519-dalek $v is reached from $lock other than through snow beneath libp2p-noise:"$'\n'"$tree"
    tree=$(inverted "$lock" "$v" "${x86[@]}")
    [ -z "$tree" ] || fail "curve25519-dalek $v is built for x86_64 from $lock:"$'\n'"$tree"
    # Each tool's cfg alone, as cargo-fuzz, cargo-careful, Miri and
    # cargo-llvm-cov set them. RUSTFLAGS gives cargo the cfg;
    # CARGO_ENCODED_RUSTFLAGS would outrank it.
    for cfg in fuzzing careful miri coverage; do
      tree=$(unset CARGO_ENCODED_RUSTFLAGS && RUSTFLAGS="--cfg $cfg" && export RUSTFLAGS &&
        inverted "$lock" "$v" "${x86[@]}")
      [ -z "$tree" ] || fail "curve25519-dalek $v is built for x86_64 under --cfg $cfg from $lock:"$'\n'"$tree"
    done
    tree=$(inverted "$lock" "$v" --target all)
    [ -z "$(g -E '\(proc-macro\)|\[build-dependencies\]' <<< "$tree")" ] ||
      fail "curve25519-dalek $v is built for the host, by a proc-macro or a build script, from $lock:"$'\n'"$tree"
  done
done <<< "$locks"
[ "$held" -eq 1 ] || stop "no lockfile holds a curve25519-dalek below 5.1.0: remove RUSTSEC-2026-0620 from .cargo/audit.toml and deny.toml, and this check"
[ "$status" -ne 0 ] || echo "check-curve25519: ok"
exit "$status"
