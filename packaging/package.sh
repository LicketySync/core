#!/usr/bin/env bash
# Puts the program, its web page and its manual pages in a new directory, ready
# to run or to be moved elsewhere whole (spec/local-api.md section 8):
#   OUT/licketysync            the program
#   OUT/licketysync-page/      the page, which the program looks for beside it
#   OUT/share/                 manual pages and completions for bash, zsh and
#                              fish, each where /usr/share has them
# The program is built with the page's digest and shows no other page, so the
# two always go together. Then packaging/check.py runs the program against the
# page and the manual pages. Run by release.yml, and by gate.sh and ci.yml through
# ci/test-package.sh. Needs a Unix system, Python 3 and, without --page, what
# ui/build.sh needs.
# Usage: packaging/package.sh [--page DIR] [--target TRIPLE] [--dev]
#   [--auditable] OUT
#   --page       a page that ui/build.sh built already, instead of building it
#   --target     for this target, whose programs run on this machine, or in what
#                CARGO_TARGET_<TRIPLE>_RUNNER tells cargo to run them with
#   --dev        with cargo's dev profile, which builds faster
#   --auditable  with cargo auditable, as releases are
set -euo pipefail
usage() { sed -n '/^# Usage/,/^set/ { /^set/d; s/^# \{0,1\}//; p; }' "$0" >&2; exit 2; }
page='' target='' profile=(--release) kind=release build=(build) out=''
while [ $# -gt 0 ]; do
  case $1 in
    --page) page=$(realpath -- "${2:?--page needs a directory}"); shift ;;
    --target) target=${2:?--target needs a triple}; shift ;;
    --dev) profile=() kind=debug ;;
    --auditable) build=(auditable build) ;;
    -*) usage ;;
    *) [ -z "$out" ] || usage; out=$1 ;;
  esac
  shift
done
[ -n "$out" ] || usage
# Only their owner may change a package's directories.
umask 022
# Nothing of anyone's is replaced: past this line, OUT is this run's own.
mkdir -- "$out"
out=$(realpath -- "$out")
trap 'rm -rf -- "$out"' EXIT # a package is whole or not there
cd "$(dirname "$0")/.."
# Where cargo builds is said here, not by these.
unset CARGO_BUILD_TARGET CARGO_BUILD_TARGET_DIR
if [ -z "$page" ]; then
  ui/build.sh
  page=$PWD/ui/dist
fi
built=${CARGO_TARGET_DIR:-target}
options=(--locked "${profile[@]}" ${target:+--target "$target"} --target-dir "$built")
program=$built/${target:+$target/}$kind/licketysync

# The copy is what is hashed, so nothing can change in between.
mkdir "$out/licketysync-page" "$out/licketysync-page/assets"
(cd "$page" && find . -type f -print0) | while IFS= read -r -d '' file; do
  install -m 644 -- "$page/$file" "$out/licketysync-page/$file"
done
digest=$(env -u LICKETYSYNC_PAGE_DIGEST cargo run --quiet "${options[@]}" \
  --package licketysync-daemon --example page_digest -- "$out/licketysync-page")
# The compiler refuses any other too, but sccache takes an empty one for none.
[[ $digest =~ ^[0-9a-f]{64}$ ]] || { echo "not a digest: '$digest'" >&2; exit 1; }
rm -f -- "$program" # so that an older one is never packaged
LICKETYSYNC_PAGE_DIGEST=$digest cargo "${build[@]}" "${options[@]}" --package licketysync-cli
install -m 755 -- "$program" "$out/licketysync"
env -u LICKETYSYNC_PAGE_DIGEST cargo run --quiet "${options[@]}" \
  --package licketysync-cli --example manuals -- "$out/share"
runner=()
if [ -n "$target" ]; then
  name=CARGO_TARGET_$(tr a-z- A-Z_ <<< "$target")_RUNNER
  read -r -a runner <<< "${!name-}"
fi
python3 -I packaging/check.py "$out" ${runner[@]+"${runner[@]}"}
trap - EXIT
