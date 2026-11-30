#!/usr/bin/env bash
# .cargo/audit.toml and deny.toml ignore RUSTSEC-2026-0620, curve25519-dalek's
# AVX-512 backend, for 4.1.3 beneath snow (deny.toml says why). This fails if:
# - cargo-audit's copy of the advisory no longer says `arch = ["x86_64"]` and
#   `patched = [">= 5.1.0"]`, or cannot be read (run cargo audit first);
# - a Cargo.toml in the tree declares a workspace with no Cargo.lock beside it;
# - in any Cargo.lock in the tree, a curve25519-dalek below 5.1.0 is built,
#   with every feature of every workspace member on, as a normal, build or dev
#   dependency, for any x86_64 target rustc lists; for one under the cfgs of
#   the nightly tools (--cfg fuzzing, careful, miri); or, for any target, by
#   a proc-macro or a build script, which run on the host;
# - a 5.x below 5.1.0 is locked at all;
# - a line that is not a comment, in a cargo configuration (.cargo/config and
#   .cargo/config.toml in the tree, those above it and in CARGO_HOME:
#   ci/cargo-configs.sh), a Cargo.toml, a toolchain file, .github/, gate.sh or
#   ci/, or RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, CARGO_BUILD_RUSTFLAGS or
#   CARGO_TARGET_*_RUSTFLAGS, names curve25519_dalek_backend, a target feature
#   with avx512 or avx10 in it, or a target CPU other than x86-64 and
#   x86-64-v2 to -v4 (none of which has avx512ifma);
# - cargo cannot answer with a lockfile as it is, a file cannot be read, or
#   rustc lists no x86_64 target;
# - no lockfile holds a curve25519-dalek below 5.1.0, so that the ignore goes.
# Usage: ci/check-curve25519.sh [repo-root]. Run by gate.sh, CI's deps job and
# nightly.yml's audit job, each after cargo audit; tested by
# ci/test-check-curve25519.sh.
set -euo pipefail
shopt -s inherit_errexit
here=$(cd "$(dirname "$0")" && pwd)
cd "${1:-$here/..}"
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
# prune: find's arguments that leave out .git and every target directory.
prune=(\( -name .git -o -name target \) -prune -o)

advisory=${CARGO_HOME:-$HOME/.cargo}/advisory-db/crates/curve25519-dalek/RUSTSEC-2026-0620.md
[ -f "$advisory" ] || stop "cannot read $advisory (cargo audit fetches it)"
for want in 'arch = ["x86_64"]' 'patched = [">= 5.1.0"]'; do
  n=$(g -cxF -- "$want" "$advisory")
  [ "$n" = 1 ] || fail "$advisory no longer has \`$want\`: read the advisory again before keeping the ignore"
done

manifests=$(find . "${prune[@]}" -type f -name Cargo.toml -print)
while IFS= read -r manifest; do
  [ -n "$manifest" ] || continue
  n=$(g -cE '^[[:space:]]*\[workspace[].]' "$manifest")
  [ "$n" = 0 ] || [ -e "${manifest%Cargo.toml}Cargo.lock" ] ||
    fail "$manifest is a workspace with no Cargo.lock beside it, so nothing checks what it builds"
done <<< "$manifests"

list=$(find . "${prune[@]}" -type f \( -path '*/.cargo/config' -o -path '*/.cargo/config.toml' \
  -o -name Cargo.toml -o -name rust-toolchain -o -name rust-toolchain.toml -o -path './.github/*' \
  -o -path './ci/*' -o -path ./gate.sh \) ! -path ./ci/check-curve25519.sh ! -path ./ci/test-check-curve25519.sh -print)
# shellcheck source=ci/cargo-configs.sh
. "$here/cargo-configs.sh"
cargo_configs "$PWD"
mapfile -t files < <(printf '%s\n' "$list" "${configs[@]}" | g -v '^$')
lines=$(g -HnvE '^[[:space:]]*#' -- /dev/null "${files[@]}")
for v in $(compgen -e); do
  case $v in
    RUSTFLAGS | CARGO_ENCODED_RUSTFLAGS | CARGO_BUILD_RUSTFLAGS | CARGO_TARGET_*_RUSTFLAGS)
      lines+=$'\n'"environment: $v=$(tr '\037' ' ' <<< "${!v}")"
      ;;
  esac
done
hits=$(awk '{
  s = tolower($0)
  hit = s ~ /curve25519_dalek_backend/ || s ~ /target[-_]feature.*(avx512|avx10)/
  while (!hit && match(s, /target[-_]cpu[ \t]*=[ \t]*[^a-z0-9_.+-]?[a-z0-9_.+-]*/)) {
    cpu = substr(s, RSTART, RLENGTH)
    s = substr(s, RSTART + RLENGTH)
    sub(/^target[-_]cpu[ \t]*=[ \t]*[^a-z0-9_.+-]?/, "", cpu)
    hit = cpu !~ /^x86-64(-v[234])?$/
  }
  if (hit) print
}' <<< "$lines")
[ -z "$hits" ] || fail "these lines can select curve25519-dalek's AVX-512 backend:"$'\n'"$hits"

targets=$(rustc --print target-list)
x86=()
for t in $targets; do
  case $t in x86_64*) x86+=(--target "$t") ;; esac
done
[ "${#x86[@]}" -gt 0 ] || stop "rustc lists no x86_64 target"
locks=$(find . "${prune[@]}" -name Cargo.lock -print | sort)
[ -n "$locks" ] || stop "no Cargo.lock in the tree"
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
    tree=$(inverted "$lock" "$v" "${x86[@]}")
    [ -z "$tree" ] || fail "curve25519-dalek $v is built for x86_64 from $lock:"$'\n'"$tree"
    # RUSTFLAGS gives cargo the cfgs; CARGO_ENCODED_RUSTFLAGS would outrank it.
    tree=$(unset CARGO_ENCODED_RUSTFLAGS && RUSTFLAGS='--cfg fuzzing --cfg careful --cfg miri' &&
      export RUSTFLAGS && inverted "$lock" "$v" "${x86[@]}")
    [ -z "$tree" ] || fail "curve25519-dalek $v is built for x86_64 under the nightly tools' cfgs from $lock:"$'\n'"$tree"
    tree=$(inverted "$lock" "$v" --target all)
    [ -z "$(g -E '\(proc-macro\)|\[build-dependencies\]' <<< "$tree")" ] ||
      fail "curve25519-dalek $v is built for the host, by a proc-macro or a build script, from $lock:"$'\n'"$tree"
  done
done <<< "$locks"
[ "$held" -eq 1 ] || stop "no lockfile holds a curve25519-dalek below 5.1.0: remove RUSTSEC-2026-0620 from .cargo/audit.toml and deny.toml, and this check"
[ "$status" -ne 0 ] || echo "check-curve25519: ok"
exit "$status"
