#!/usr/bin/env bash
# packaging/package.sh, on the page that ci/ui.sh built just before and with
# the dev profile: the package works (packaging/check.py), and a second one
# never replaces it. And the builds that must not be: with a digest that is
# none, and of a stand-in service that carries the page. Run by gate.sh and by
# ci.yml's ui job. On Linux x86-64 it then writes the .deb and the .rpm from it
# (packaging/linux/packages.sh, which checks them) and tries the script that
# stops LicketySync before a removal.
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
if [ "$(uname -sm)" != "Linux x86_64" ]; then
  echo "test-package: ok, but no .deb or .rpm: those are written on Linux x86-64"
  exit
fi

# As small as a release, so that packing it takes seconds.
strip "$work/before/licketysync"
cp -r "$work/before" "$work/older" # the same files with another time
find "$work/older" -exec touch -d 2001-01-01 {} +
packaging/linux/packages.sh "$work/older" "$work/again" > "$work/again.log" 2>&1 &
again=$!
packaging/linux/packages.sh "$work/before" "$work/packages" | tee "$work/log"
grep -qF "hold what they should" "$work/log" # check_packages.py ran
wait "$again" || { cat "$work/again.log" >&2; exit 1; }
diff -r "$work/packages" "$work/again" || {
  echo "test-package: the same program gives other packages the second time" >&2
  exit 1
}
# not_packed WHY COMMAND...: it fails for this reason.
not_packed() {
  local why=$1
  shift
  if "$@" > "$work/log" 2>&1 || ! grep -qF -- "$why" "$work/log"; then
    echo "test-package: not refused ($why): $*" >&2
    cat "$work/log" >&2
    exit 1
  fi
}
not_packed "newer than 2.17" packaging/linux/packages.sh --glibc 2.17 "$work/before" "$work/old"
not_packed "File exists" env LC_ALL=C packaging/linux/packages.sh "$work/before" "$work/packages"
# other_program NAME: a program directory in which the test then changes it.
other_program() {
  mkdir "$work/$1"
  cp "$work/before/licketysync" "$work/$1/"
}
other_program arm # e_machine, of an ELF header, says ARM
printf '\xb7' | dd of="$work/arm/licketysync" bs=1 seek=18 conv=notrunc status=none
not_packed "is not for x86-64" packaging/linux/packages.sh "$work/arm" "$work/old"
other_program library
echo 'int main(void) { return 0; }' |
  cc -x c - -o "$work/library/licketysync" -Wl,--no-as-needed -lresolv
not_packed "do not ask for: libresolv.so.2" packaging/linux/packages.sh "$work/library" "$work/old"
mkdir "$work/stand-ins"
printf '#!/bin/sh\necho "GitVersion: 0.0.1"\n' > "$work/stand-ins/nfpm"
printf '#!/bin/sh\necho "a stand-in docker" >&2\nexit 1\n' > "$work/stand-ins/docker"
chmod +x "$work/stand-ins/"*
with=(env LC_ALL=C PATH="$work/stand-ins:$PATH")
not_packed "(found: 0.0.1)" "${with[@]}" packaging/linux/packages.sh "$work/before" "$work/old"
# The container's build itself is only run by release.yml.
not_packed "a stand-in docker" "${with[@]}" packaging/linux/in-container.sh "$work/old"
not_packed "File exists" "${with[@]}" packaging/linux/in-container.sh "$work/before"
[ ! -e "$work/old" ] || { echo "test-package: half a pair of packages is left" >&2; exit 1; }
echo >> "$work/before/licketysync-page/assets/start.js"
not_packed "start.js is not the file it was made from" \
  python3 -I packaging/linux/check_packages.py "$work/before" "$work/packages"

# preremove.sh, told that the program is in $work/home, with a shell in its
# place: only a removal stops what runs from there, also after an update has
# replaced it, and nothing else.
mkdir "$work/home" "$work/other"
sed "s|^program=.*|program=$work/home/licketysync|" packaging/linux/preremove.sh > "$work/preremove"
grep -qF "$work/home" "$work/preremove"
mkfifo "$work/never"
exec 7<> "$work/never"
runs() { # runs DIR: starts a program from there that ends by itself after a minute
  cp -- "$(command -v bash)" "$1/licketysync"
  "$1/licketysync" -c 'read -r -t 60 _ <&7' &
  started=$!
  # Until it is that program and no longer this shell's copy.
  until [ "$(readlink "/proc/$started/exe")" = "$1/licketysync" ]; do kill -0 "$started"; done
}
ended() { # ended PID: how it ended
  local status=0
  wait "$1" || status=$?
  echo "$status"
}
runs "$work/home"
replaced=$started
rm -- "$work/home/licketysync"
runs "$work/home"
ours=$started
runs "$work/other"
other=$started
for update in upgrade 1 ""; do sh "$work/preremove" "$update"; done
# In a container the program has another root than the script.
sed "s|-ef / |-ef $work |" "$work/preremove" > "$work/elsewhere"
if cmp -s "$work/preremove" "$work/elsewhere"; then exit 1; fi
sh "$work/elsewhere" remove
kill -0 "$replaced"
kill -0 "$ours"
sh "$work/preremove" remove
have="$(ended "$replaced") $(ended "$ours")"
kill -0 "$other" || have+=" and another program"
runs "$work/home"
sh "$work/preremove" 0
have+=" $(ended "$started")"
kill "$other"
# 143: ended by SIGTERM.
[ "$have" = "143 143 143" ] || { echo "test-package: a removal ended: $have" >&2; exit 1; }
echo "test-package: ok"
