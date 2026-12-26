#!/usr/bin/env bash
# Writes the .deb and the .rpm, for x86-64, from what packaging/package.sh put
# together: OUT/licketysync_VERSION-1_amd64.deb and
# OUT/licketysync-VERSION-1.x86_64.rpm. nfpm.yaml says what is in them, and
# check_packages.py then checks both. Neither is signed.
# A package asks for the C library that its program was linked against, so a
# release is built where that is an old one (in-container.sh). Needs nfpm (ci/nfpm-install.sh),
# readelf and Python 3.
# Usage: packaging/linux/packages.sh [--glibc VERSION] BUILT OUT
#   --glibc  fail if the program needs a newer C library than this one
#   BUILT    the directory that packaging/package.sh made
#   OUT      a new directory
set -euo pipefail
usage() { sed -n '/^# Usage/,/^set/ { /^set/d; s/^# \{0,1\}//; p; }' "$0" >&2; exit 2; }
most=''
while [ $# -gt 0 ]; do
  case $1 in
    --glibc) most=${2:?--glibc needs a version}; shift ;;
    -*) usage ;;
    *) break ;;
  esac
  shift
done
[ $# -eq 2 ] || usage
built=$(realpath -- "$1")
umask 022
mkdir -- "$2" # nothing of anyone's is replaced
out=$(realpath -- "$2")
work=$(mktemp -d)
trap 'rm -rf -- "$work" "$out"' EXIT # both packages, or none
cd "$(dirname "$0")/../.."
ci/check-pins.sh
# shellcheck source=../../ci/pins.env
. ci/pins.env
fail() { echo "packages.sh: $*" >&2; exit 1; }
have=$(nfpm --version | sed -n 's/^GitVersion: *//p')
[ "$have" = "$NFPM" ] || fail "nfpm $NFPM is needed (found: ${have:-none}): ci/nfpm-install.sh ~/.local/bin"

program=$built/licketysync
readelf --file-header --wide "$program" | grep -q 'Machine: .*X86-64' || fail "$program is not for x86-64"
# What nfpm.yaml's dependencies stand for, and nothing else.
other=$(readelf --dynamic --wide "$program" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' |
  grep -vxE 'libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|ld-linux-x86-64\.so\.2') || true
[ -z "$other" ] || fail "the program needs libraries that the packages do not ask for: $other"
LS_GLIBC=$(readelf --version-info --wide "$program" | grep -oE 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -n 1)
[ -n "$LS_GLIBC" ] || fail "cannot tell which C library the program needs"
if [ -n "$most" ] && [ "$(printf '%s\n' "$most" "$LS_GLIBC" | sort -V | tail -n 1)" != "$most" ]; then
  fail "the program needs glibc $LS_GLIBC, newer than $most"
fi
LS_VERSION=$("$program" --version | sed -n 's/^licketysync \([0-9][0-9A-Za-z.-]*\)$/\1/p')
[ -n "$LS_VERSION" ] || fail "the program does not say its version"
LS_ARCH=amd64 LS_BUILT=$built LS_MANUALS=$work/man
export LS_GLIBC LS_VERSION LS_ARCH LS_BUILT LS_MANUALS
# One time for every file, the commit's, so that a second run gives the same bytes.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

mkdir "$LS_MANUALS"
for page in "$built"/share/man/man1/*.1; do
  gzip -9n < "$page" > "$LS_MANUALS/${page##*/}.gz"
done
for kind in deb rpm; do
  nfpm package --config packaging/linux/nfpm.yaml --packager "$kind" --target "$out/"
done
python3 -I packaging/linux/check_packages.py "$built" "$out"
trap 'rm -rf -- "$work"' EXIT
