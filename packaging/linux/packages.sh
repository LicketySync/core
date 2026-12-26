#!/usr/bin/env bash
# Writes the .deb and the .rpm from what packaging/package.sh put together:
# OUT/licketysync_VERSION-1_ARCH.deb and OUT/licketysync-VERSION-1.ARCH.rpm, for
# the processor that the program is for: x86-64, 64-bit ARM or, static only,
# 32-bit ARM (ARMv7). nfpm.yaml says what is in them, and check_packages.py then
# checks both. Neither is signed.
# A package asks for the C library that its program was linked against, so a
# release is built where that is an old one (in-container.sh); one with a static
# program asks for none. What else is in them is the commit's: what is not
# committed is left out. Runs nothing of the program. Needs git, nfpm
# (ci/nfpm-install.sh), readelf and Python 3.
# Usage: packaging/linux/packages.sh [--glibc VERSION] BUILT OUT
#   --glibc  fail if the program needs a newer C library than this one
#   BUILT    the directory that packaging/package.sh made
#   OUT      a new directory
set -euo pipefail
export LC_ALL=C # what readelf says is read
unset GZIP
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
header=$(readelf --file-header --wide "$program")
loader=''
case $header in
  *'Machine: '*X86-64*) LS_ARCH=amd64 loader='ld-linux-x86-64\.so\.2' ;;
  *'Machine: '*AArch64*) LS_ARCH=arm64 loader='ld-linux-aarch64\.so\.1' ;;
  *'Machine: '*ARM*'hard-float ABI'*) LS_ARCH=arm7 ;;
  *) fail "$program is for no processor that there are packages for" ;;
esac
# check-hardened.sh asks for more, of what in-container.sh builds.
[[ $header == *'Type: '*'DYN '* ]] || fail "the program always loads at the same address"
LS_DEB_LIBC='' LS_DEB_LIBGCC='' LS_RPM_LIBC='' LS_RPM_LIBGCC=''
needed=$(readelf --dynamic --wide "$program" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
if [ -n "$needed" ]; then
  [ -n "$loader" ] || fail "a program for 32-bit ARM has to be static"
  # What the dependencies below stand for, and nothing else.
  other=$(grep -vxE "libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|$loader" <<< "$needed") || true
  [ -z "$other" ] || fail "the program needs libraries that the packages do not ask for: $other"
  glibc=$(readelf --version-info --wide "$program" | grep -oE 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -n 1) || true
  [ -n "$glibc" ] || fail "cannot tell which C library the program needs"
  if [ -n "$most" ] && [ "$(printf '%s\n' "$most" "$glibc" | sort -V | tail -n 1)" != "$most" ]; then
    fail "the program needs glibc $glibc, newer than $most"
  fi
  LS_DEB_LIBC="libc6 (>= $glibc)" LS_DEB_LIBGCC=libgcc-s1
  LS_RPM_LIBC="libc.so.6(GLIBC_$glibc)(64bit)" LS_RPM_LIBGCC='libgcc_s.so.1()(64bit)'
elif [[ $(readelf --program-headers --wide "$program") == *INTERP* ]]; then
  fail "the program is not static, but names no library"
fi
# As its manual page has it, which check.py held against the program: this
# computer may not be able to run it.
LS_VERSION=$(sed -n 's/^\.TH licketysync 1 .*"LicketySync \([0-9][0-9A-Za-z.-]*\)".*$/\1/p' "$built/share/man/man1/licketysync.1")
[ -n "$LS_VERSION" ] || fail "the manual page does not say the version"
LS_BUILT=$built LS_MANUALS=$work/man
export LS_DEB_LIBC LS_DEB_LIBGCC LS_RPM_LIBC LS_RPM_LIBGCC LS_VERSION LS_ARCH LS_BUILT LS_MANUALS
# One time for every file, the commit's, so that a second run gives the same bytes.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --no-show-signature --format=%ct)}
export SOURCE_DATE_EPOCH

[ -z "$(git status --porcelain)" ] || echo "packages.sh: what is not committed is not packed" >&2
mkdir "$LS_MANUALS"
# Without the person's and this checkout's settings for git, which can change
# the files.
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
  git clone --quiet --depth 1 "file://$PWD" "$work/src"
cd "$work/src"
for page in "$built"/share/man/man1/*.1; do
  gzip -9n < "$page" > "$LS_MANUALS/${page##*/}.gz"
done
# rpm itself refuses a processor that is too old for a package; dpkg does not.
if [ "$LS_ARCH" = arm7 ]; then
  sed 's|^  deb:$|&\n    scripts: { preinstall: packaging/linux/preinst-armhf.sh }|' packaging/linux/nfpm.yaml
else
  cat packaging/linux/nfpm.yaml
fi > "$work/nfpm.yaml"
for kind in deb rpm; do
  nfpm package --config "$work/nfpm.yaml" --packager "$kind" --target "$out/"
done
python3 -I packaging/linux/check_packages.py "$built" "$out"
trap 'rm -rf -- "$work"' EXIT
