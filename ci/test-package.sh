#!/usr/bin/env bash
# packaging/package.sh, on the page that ci/ui.sh built just before and with
# the dev profile: the package works (packaging/check.py), and a second one
# never replaces it. A program with another page than the one built is found, and
# a stand-in service that carries the page does not compile. Run by gate.sh and by
# ci.yml's ui job. On Linux x86-64 it then writes the .deb and the .rpm from it
# (packaging/linux/packages.sh, which checks them), and those for ARM from
# stand-ins for its programs, and tries the scripts that packages run. The
# builds for ARM and the static ones themselves are only run by release.yml.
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
for file in $(cd ui/dist && find . -type f); do
  rm -rf "$work/page"
  cp -r ui/dist "$work/page"
  echo >> "$work/page/$file"
  not_packed "does not serve" python3 -I packaging/check.py "$work/licketysync" "$work/page"
  rm "$work/page/$file"
  not_packed "is not a whole page" python3 -I packaging/check.py "$work/licketysync" "$work/page"
done
not_packed "is not a whole page" python3 -I packaging/check.py "$work/licketysync" "$work/no-page"
not_packed "so it has no stand-in" env LICKETYSYNC_PAGE="$(realpath "${CARGO_TARGET_DIR:-target}")/licketysync-page" \
  cargo rustc --locked --profile check -p licketysync-cli --bin licketysync --features stand-in -- --cfg licketysync_page
if [ "$(uname -sm)" != "Linux x86_64" ]; then
  echo "test-package: ok, but no .deb or .rpm: those are written on Linux x86-64"
  exit
fi

# As small as a release, so that packing it takes seconds.
strip "$work/before/licketysync"
cp -r "$work/before" "$work/older" # the same files with another time
find "$work/older" -exec touch -d 2001-01-01 {} +
# Nor do a person's settings for git change them.
printf '[core]\n\tautocrlf = true\n[log]\n\tshowSignature = true\n' > "$work/gitconfig"
GIT_CONFIG_GLOBAL="$work/gitconfig" packaging/linux/packages.sh "$work/older" "$work/again" > "$work/again.log" 2>&1 &
again=$!
packaging/linux/packages.sh "$work/before" "$work/packages" | tee "$work/log"
grep -qF "hold what they should" "$work/log" # check_packages.py ran
wait "$again" || { cat "$work/again.log" >&2; exit 1; }
diff -r "$work/packages" "$work/again" || {
  echo "test-package: the same program gives other packages the second time" >&2
  exit 1
}
# So does the archive, whoever's umask made the files.
chmod -R g+w "$work/older"
find "$work/older" -type d -exec chmod g+s {} +
packaging/linux/archive.sh "$work/before" "$work/archive.tar.gz"
GZIP=--rsyncable packaging/linux/archive.sh "$work/older" "$work/again.tar.gz"
cmp "$work/archive.tar.gz" "$work/again.tar.gz"
not_packed "newer than 2.17" packaging/linux/packages.sh --glibc 2.17 "$work/before" "$work/old"
not_packed "File exists" env LC_ALL=C packaging/linux/packages.sh "$work/before" "$work/packages"
not_packed "cannot overwrite existing file" packaging/linux/archive.sh "$work/before" "$work/archive.tar.gz"
# other_program NAME: a program directory in which the test then changes it.
other_program() {
  mkdir "$work/$1"
  cp "$work/before/licketysync" "$work/$1/"
}
# is_for NUMBER FILE: its ELF header names another processor (e_machine).
is_for() { printf "\\x$1" | dd of="$2" bs=1 seek=18 conv=notrunc status=none; }
# compiled SOURCE FILE OPTION..., and linked FILE OPTION...: a program that does
# nothing, linked so.
compiled() {
  local source=$1 file=$2
  shift 2
  cc -x c - -x none -o "$file" "$@" <<< "$source"
}
linked() { compiled 'int main(void) { return 0; }' "$@"; }
other_program riscv
is_for f3 "$work/riscv/licketysync"
not_packed "for no processor that there are packages for" packaging/linux/packages.sh "$work/riscv" "$work/old"
other_program library
linked "$work/library/licketysync" -Wl,--no-as-needed -lresolv
not_packed "do not ask for: libresolv.so.2" packaging/linux/packages.sh "$work/library" "$work/old"
# Each protection that check-hardened.sh asks for is missed when it is not there.
packaging/linux/check-hardened.sh "$work/before/licketysync"
not_packed "is not static" packaging/linux/check-hardened.sh --static "$work/before/licketysync"
unprotected() { # unprotected WHY OPTION...: a program linked so
  local why=$1
  shift
  linked "$work/unprotected" -fPIE -pie -Wl,-z,relro,-z,now "$@"
  not_packed "$why" packaging/linux/check-hardened.sh "$work/unprotected"
}
unprotected "always loads at the same address" -no-pie
unprotected "bound at its start" -Wl,-z,lazy
unprotected "open to writing" -Wl,-z,norelro
unprotected "may hold code" -Wl,-z,execstack
# With nothing but a loader it is not static; without one it is.
compiled 'void _start(void) {}' "$work/unprotected" \
  -nostdlib -pie -Wl,-z,relro,-z,now,--dynamic-linker=/lib/none
not_packed "is not static" packaging/linux/check-hardened.sh --static "$work/unprotected"
compiled 'void _start(void) {}' "$work/unprotected" \
  -nostdlib -pie -Wl,-z,relro,-z,now,--no-dynamic-linker
packaging/linux/check-hardened.sh --static "$work/unprotected"
cp packaging/linux/musl-cc.sh "$work/x86_64-unknown-linux-musl"
not_packed "no arguments from a file" "$work/x86_64-unknown-linux-musl" @arguments
other_program fixed
linked "$work/fixed/licketysync" -no-pie
not_packed "always loads at the same address" packaging/linux/packages.sh "$work/fixed" "$work/old"
other_program loader
compiled 'void _start(void) {}' "$work/loader/licketysync" -nostdlib -pie -Wl,--dynamic-linker=/lib/none
not_packed "is not static, but names no library" packaging/linux/packages.sh "$work/loader" "$work/old"
compiled 'int it;' "$work/libc.so" -shared -nostdlib -Wl,-soname,libc.so.6
compiled 'void _start(void) {}' "$work/loader/licketysync" -nostdlib -pie -Wl,--no-as-needed "$work/libc.so"
not_packed "cannot tell which C library" packaging/linux/packages.sh "$work/loader" "$work/old"
# To the header of a program for 32-bit ARM with hard-float ABI.
other_program arm
linked "$work/arm/licketysync"
is_for 28 "$work/arm/licketysync"
printf '\x00\x04\x00\x05' | dd of="$work/arm/licketysync" bs=1 seek=48 conv=notrunc status=none
not_packed "32-bit ARM has to be static" packaging/linux/packages.sh "$work/arm" "$work/old"
# The packages have the manual page's version, which is to be the program's.
cp -r "$work/before" "$work/version"
sed -i '/^\.TH/s/"LicketySync [0-9][^"]*"/"LicketySync 9.9.9"/' "$work/version/share/man/man1/licketysync.1"
not_packed "its manual page's title" python3 packaging/check.py "$work/version" ui/dist
sed -i '/^\.TH/s/"LicketySync 9.9.9"/""/' "$work/version/share/man/man1/licketysync.1"
not_packed "does not say the version" packaging/linux/packages.sh "$work/version" "$work/old"
# packed_for DIR PROGRAM DEB RPM NEED: the packages of a program like this one
# for another processor. packages.sh runs none, so a header is enough.
packed_for() {
  cp -r "$work/before" "$work/$1"
  cp "$2" "$work/$1/licketysync"
  packaging/linux/packages.sh "$work/$1" "$work/$1-packages" > "$work/log"
  grep -qF "$3.deb and" "$work/log" && grep -qF "$4.rpm hold what they should, and need $5" "$work/log" || {
    cat "$work/log" >&2
    exit 1
  }
}
# With its loader by name, as ours has it.
compiled 'int it;' "$work/loader.so" -shared -nostdlib -Wl,-soname,ld-linux-aarch64.so.1
linked "$work/arm64" -Wl,--no-as-needed "$work/loader.so"
is_for b7 "$work/arm64"
packed_for arm64-glibc "$work/arm64" _arm64 .aarch64 "glibc 2."
# elf_header CLASS MACHINE FLAGS: the header of a program with nothing in it.
elf_header() {
  python3 -c '
import struct, sys
bits, machine, flags = (int(it, 0) for it in sys.argv[1:])
word, size = ("I", 52) if bits == 32 else ("Q", 64)
sys.stdout.buffer.write(
    bytes([*b"\x7fELF", bits // 32, 1, 1]).ljust(16, b"\0")
    + struct.pack(f"<HHI3{word}I6H", 3, machine, 1, 0, 0, 0, flags, size, 0, 0, 0, 0, 0)
)' "$@"
}
elf_header 64 62 0 > "$work/header64"
packed_for static "$work/header64" _amd64 .x86_64 "no library"
elf_header 32 40 0x5000400 > "$work/header32"
packed_for armv7 "$work/header32" _armhf .armv7hl "no library"
elf_header 32 40 0x5000200 > "$work/riscv/licketysync" # no hard-float ABI
not_packed "for no processor that there are packages for" packaging/linux/packages.sh "$work/riscv" "$work/old"
# The first Raspberry Pis are refused, and nothing newer.
for processor in armv5tel armv6l armv7l armv8l aarch64; do
  printf '#!/bin/sh\necho %s\n' "$processor" > "$work/uname"
  mkdir -p "$work/$processor"
  install -m 755 "$work/uname" "$work/$processor/uname"
  if PATH="$work/$processor:$PATH" DPKG_MAINTSCRIPT_ARCH=armhf packaging/linux/preinst.sh upgrade 2> "$work/log"; then
    [[ $processor != armv[56]* ]]
  else
    [[ $processor == armv[56]* ]] && grep -qF "needs an ARMv7 processor" "$work/log"
  fi || { echo "test-package: preinst.sh on $processor" >&2; exit 1; }
done
PATH="$work/armv6l:$PATH" DPKG_MAINTSCRIPT_ARCH=amd64 packaging/linux/preinst.sh upgrade
# The address of the updates, on a disk of this test's: apt neither complains nor
# asks there while the package is gone, and nothing switches it on again.
mkdir "$work/apt"
address=$work/apt/licketysync.sources
for script in preinst postrm; do
  sed "s|^source=/etc/apt/sources.list.d/licketysync.sources$|source=$address|" "packaging/linux/$script.sh" > "$work/$script"
  grep -qxF "source=$address" "$work/$script"
done
is_there() { # is_there WHEN NAME...: the only files there
  local when=$1
  shift
  [ "$(ls "$work/apt")" = "$(printf '%s\n' "$@")" ] || { echo "test-package: after $when: $(ls "$work/apt")" >&2; exit 1; }
}
echo mine > "$address"
for word in upgrade failed-upgrade abort-upgrade disappear; do sh "$work/postrm" "$word"; done
is_there "an update" licketysync.sources
sh "$work/postrm" remove
is_there "a removal" licketysync.sources.dpkg-removed
sh "$work/preinst" install
is_there "its return" licketysync.sources
sh "$work/postrm" remove
sh "$work/preinst" upgrade
is_there "its return after a removal that was cut off" licketysync.sources
[ "$(cat "$address")" = mine ]
sh "$work/postrm" abort-install
is_there "a return that failed" licketysync.sources.dpkg-removed
echo new > "$address"
sh "$work/preinst" install
[ "$(cat "$address")" = new ] || { echo "test-package: a file of the person's is replaced" >&2; exit 1; }
echo moved > "$address.dpkg-removed"
sh "$work/postrm" purge
is_there "a purge" licketysync.sources # which dpkg removes by itself
rm "$address"
sh "$work/postrm" remove
sh "$work/preinst" install
# In an .rpm a changed address file only gets the part that goes with the keys.
sed "s|^repo=/etc/yum.repos.d/licketysync.repo$|repo=$work/apt/repo|
  s|^keys=/etc/pki/rpm-gpg/RPM-GPG-KEY-licketysync$|keys=$work/apt/key|" packaging/linux/rpm-post.sh > "$work/rpm-post"
grep -qxF "repo=$work/apt/repo" "$work/rpm-post"
grep -qxF "keys=$work/apt/key" "$work/rpm-post"
echo baseurl=https://x/0123456789abcdef/../rpm > "$work/apt/repo"
sh "$work/rpm-post" # from a package without keys
grep -qF 0123456789abcdef "$work/apt/repo"
for it in "" -repository -repository2; do echo "$it" > "$work/apt/key$it"; done
now=$(printf '%s\n' "" -repository -repository2 | sha256sum | cut -c 1-16)
old=0123456789abcdef
printf '# /%s/../\nbaseurl=https://x/%s/../rpm\n  https://y/%s/../rpm\nenabled=0\n' $old "$now" $old > "$work/apt/repo"
sh "$work/rpm-post"
[ "$(cat "$work/apt/repo")" = "$(printf '# /%s/../\nbaseurl=https://x/%s/../rpm\n  https://y/%s/../rpm\nenabled=0' $old "$now" "$now")" ] ||
  { echo "test-package: rpm-post.sh wrote $(cat "$work/apt/repo")" >&2; exit 1; }
for own in "$(cat "$work/apt/repo")" baseurl=https://mirror/rpm; do
  echo "$own" > "$work/apt/repo"
  touch -d 2001-01-01 "$work/apt/repo"
  sh "$work/rpm-post"
  [ "$(stat -c %Y "$work/apt/repo")" -lt 1000000000 ]
done
echo baseurl=https://x/0123456789abcdef/../rpm > "$work/apt/linked"
ln -sf linked "$work/apt/repo"
sh "$work/rpm-post"
[ -L "$work/apt/repo" ]
grep -qF "/$now/" "$work/apt/linked"
rm "$work/apt/repo"
sh "$work/rpm-post"
[ ! -e "$work/apt/repo" ]
# With keys the packages say where updates come from; check_packages.py looks at
# what they say. The keys are no real ones, which nothing here reads.
git -c advice.detachedHead=false clone --quiet --depth 1 "file://$PWD" "$work/clone"
mkdir -p "$work/clone/packaging/release-keys" "$work/clone/packaging/repository-keys"
keys=(release-keys/licketysync.asc repository-keys/licketysync-repository{.asc,2.asc,.gpg})
in_clone() { git -C "$work/clone" -c user.name=a -c user.email=a@example.com "$@"; }
for key in "${keys[@]}"; do echo "$key" > "$work/clone/packaging/$key"; done
in_clone add packaging
in_clone commit --quiet --message keys
for it in before static armv7; do
  "$work/clone/packaging/linux/packages.sh" "$work/$it" "$work/$it-with-keys" > "$work/log" 2>&1 || { cat "$work/log" >&2; exit 1; }
  if grep -qF "get no updates" "$work/log"; then exit 1; fi
done
in_clone rm --quiet packaging/repository-keys/licketysync-repository2.asc
in_clone commit --quiet --message "one less"
not_packed "licketysync-repository2.asc is missing" "$work/clone/packaging/linux/packages.sh" "$work/before" "$work/old"
mkdir "$work/stand-ins"
printf '#!/bin/sh\necho "GitVersion: 0.0.1"\n' > "$work/stand-ins/nfpm"
printf '#!/bin/sh\necho "a stand-in docker" >&2\nexit 1\n' > "$work/stand-ins/docker"
chmod +x "$work/stand-ins/"*
with=(env LC_ALL=C PATH="$work/stand-ins:$PATH")
not_packed "(found: 0.0.1)" "${with[@]}" packaging/linux/packages.sh "$work/before" "$work/old"
# The container's build itself is only run by release.yml.
not_packed "a stand-in docker" "${with[@]}" packaging/linux/in-container.sh --page ui/dist "$work/old"
# A docker that builds this program: it goes no further without its protections.
cat > "$work/stand-ins/docker" << 'EOF'
#!/usr/bin/env bash
set -eu
pinned() { sed -n "s/^$1=//p" ci/pins.env; }
if [ "$1" = build ]; then
  file=$(cat)
  for pin in BUILD_IMAGE_DIGEST BUILD_IMAGE_SNAPSHOT BUILD_IMAGE_SNAPSHOT_SHA256; do
    [[ $file == *"$(pinned "$pin")"* ]] || { echo "the image is not $pin's" >&2; exit 1; }
  done
  [[ $file != *archive.ubuntu.com* && $file != *ports.ubuntu.com* ]]
  echo image > "$3"
  exit
fi
[[ " $* " == *" --workdir /build/src "*" --env SOURCE_DATE_EPOCH=$(git log -1 --no-show-signature --format=%ct) "* ]] ||
  { echo "another directory or time" >&2; exit 1; }
for confined in "--cap-drop ALL" "--security-opt no-new-privileges" "--user $(id -u):"; do
  [[ " $* " == *" $confined"* ]] || { echo "without $confined" >&2; exit 1; }
done
all=" $* "
while [ $# -gt 0 ]; do
  if [ "$1" = --volume ]; then
    # Paths go into what is built, so inside they are the same everywhere.
    [[ $2 =~ :/(build|rust:ro|musl:ro)$ ]] || { echo "in the container: $2" >&2; exit 1; }
    [[ $2 != *:/build ]] || build=${2%:/build}
    [[ $2 != *:/rust:ro || ! -d ${2%:/rust:ro}/lib/rustlib/src || $all == *" --tmpfs /rust/lib/rustlib/src "* ]] ||
      { echo "with the standard library's source" >&2; exit 1; }
  fi
  shift
done
# A copy of the commit, so without the page that ci/ui.sh built just before.
cmp "$build/src/ui/build.sh" <(git show HEAD:ui/build.sh)
[ ! -e "$build/src/ui/dist" ] || { echo "not the commit" >&2; exit 1; }
grep -qx "  ci/check-dep-info.sh" "$build/run.sh"
[ "$(grep -c "ci/check-dep-info.sh --workspace ui$" "$build/run.sh")" = 2 ]
install -D "$BUILT" "$build/out/licketysync"
[ -z "${LINK-}" ] || ln -s /etc/passwd "$build/out/link"
EOF
from_container() { # from_container PROGRAM OPTION...
  "${with[@]}" BUILT="$1" packaging/linux/in-container.sh --page ui/dist "${@:2}" "$work/old"
}
not_packed "always loads at the same address" from_container "$work/fixed/licketysync"
not_packed "is not static" \
  from_container "$work/before/licketysync" --target x86_64-unknown-linux-musl
"${with[@]}" BUILT="$work/before/licketysync" packaging/linux/in-container.sh --page ui/dist \
  --target x86_64-unknown-linux-gnu "$work/built-musl"
cmp "$work/before/licketysync" "$work/built-musl/licketysync"
# Nor do a person's settings for git or for the time change it.
GIT_CONFIG_GLOBAL="$work/gitconfig" SOURCE_DATE_EPOCH=1 BUILT="$work/before/licketysync" "${with[@]}" \
  packaging/linux/in-container.sh --page ui/dist "$work/built-anyhow"
printf '#!/bin/sh\necho "a stand-in rustup: $*" >&2\nexit 1\n' > "$work/stand-ins/rustup"
chmod +x "$work/stand-ins/rustup"
not_packed "rustup: run $(sed -n 's/^RUST_STABLE=//p' ci/pins.env)-x86_64-unknown-linux-gnu rustc" \
  "${with[@]}" packaging/linux/in-container.sh --page ui/dist "$work/old"
mkdir -p "$work/rust/lib/rustlib/src"
printf '#!/bin/sh\necho "%s"\n' "$work/rust" > "$work/stand-ins/rustup"
BUILT="$work/before/licketysync" "${with[@]}" packaging/linux/in-container.sh --page ui/dist "$work/built-with-source"
rm "$work/stand-ins/rustup"
# A download of the container's tools that is not the pinned one.
cat > "$work/stand-ins/curl" << 'EOF'
#!/bin/sh
for argument in "$@"; do last=$before before=$argument; [ "$last" != -o ] || echo other > "$argument"; done
EOF
chmod +x "$work/stand-ins/curl"
not_packed "did NOT match" from_container "$work/before/licketysync" --auditable
rm "$work/stand-ins/curl"
not_packed "neither a file nor a directory" env LINK=1 "${with[@]}" BUILT="$work/before/licketysync" \
  packaging/linux/in-container.sh --page ui/dist "$work/old"
not_packed "Usage: " packaging/linux/in-container.sh --page-only --auditable "$work/old"
not_packed "Usage: " packaging/linux/in-container.sh --parts-only --auditable "$work/old"
not_packed "File exists" "${with[@]}" packaging/linux/in-container.sh "$work/before"
[ ! -e "$work/old" ] || { echo "test-package: half a pair of packages is left" >&2; exit 1; }
echo >> "$work/before/share/fish/vendor_completions.d/licketysync.fish"
not_packed "licketysync.fish is not the file it was made from" \
  env SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" python3 -I packaging/linux/check_packages.py "$work/before" "$work/packages"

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
