#!/usr/bin/env bash
# packaging/package.sh, on the page that ci/ui.sh built just before and with
# the dev profile: the package works (packaging/check.py), and a second one
# never replaces it. And the builds that must not be: with a digest that is
# none, and of a stand-in service that carries the page. Run by gate.sh and by
# ci.yml's ui job.
# Usage: ci/test-package.sh
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
packaging/package.sh --page ui/dist --dev "$work/licketysync"
cp -a "$work/licketysync" "$work/before"
if LC_ALL=C packaging/package.sh --page ui/dist --dev "$work/licketysync" 2> "$work/log" ||
  ! grep -qF "File exists" "$work/log" || ! diff -r "$work/before" "$work/licketysync"; then
  echo "test-package: a package that was there is not left alone" >&2
  cat "$work/log" >&2
  exit 1
fi
# refused DIGEST WHY OPTION...: the daemon does not compile with this digest.
refused() {
  local digest=$1 why=$2
  shift 2
  if LICKETYSYNC_PAGE_DIGEST=$digest cargo check --locked -p licketysync-daemon "$@" 2> "$work/log"; then
    echo "test-package: built with the digest '$digest' $*" >&2
    exit 1
  fi
  grep -qF "$why" "$work/log" || { cat "$work/log" >&2; exit 1; }
}
refused no-digest "LICKETYSYNC_PAGE_DIGEST is not a digest"
refused "$(printf '0%.0s' {1..64})" "so it has no stand-in" --features stand-in
echo "test-package: ok"
