#!/usr/bin/env bash
# Tries sign_release.py with the real programs and keys that are thrown away: in
# a Debian container without a network it makes keys, in a KeePass database, and
# signs the packages in PACKAGES; then the systems that the .rpm files are for
# check them with rpm, and refuse one that was changed. Run by hand after a change to signing or to
# the packages; the gate has only stand-ins (ci/test-sign-release.py). It
# publishes nothing. Needs docker, and the network for the containers' programs.
# Usage: packaging/try-signing.sh PACKAGES
#   PACKAGES  a directory with .deb and .rpm files (packaging/linux/packages.sh)
set -euo pipefail
[ $# -eq 1 ] || { sed -n '/^# Usage/,/^set/ { /^set/d; s/^# \{0,1\}//; p; }' "$0" >&2; exit 2; }
packages=$(realpath -- "$1")
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/compared"
cp -- "$packages"/licketysync* "$work/compared/"
python3 -I - "$work/compared" << 'EOF'
import os, sys
sys.path.insert(0, "packaging")
import sign_release as it
at = sys.argv[1]
text = it.compared_text("0.0.0", "0" * 40, {name: it.digest(at, name) for name in os.listdir(at)}, "none")
it.write(text, at, it.LIST)
it.write(it.code(text), os.path.dirname(at), "code")
EOF
cp packaging/sign_release.py "$work/"
ci/minisign-install.sh "$work" > "$work/log"
image=$(docker build --quiet - << 'EOF'
FROM debian:trixie
RUN apt-get update && apt-get install --yes --no-install-recommends gnupg keepassxc-minimal rpm python3
EOF
)
passphrase=only-for-this-trial
offline() {
  docker run --rm --interactive --network none --user "$(id -u):$(id -g)" --env HOME=/tmp \
    --tmpfs "/small:mode=1777,size=${small-64k}" --volume "$work:/work" --workdir /work "$image" "$@"
}
# getpass takes the lines from standard input when there is no terminal.
echo "$passphrase" | offline python3 -c 'import sign_release as it; it.draw = lambda: "only-for-this-trial"; it.new_keys("keys.kdbx", "public")'
# What the stand-ins of the tests only claim: a wrong passphrase gets a reason, and
# a full disk leaves the database as it was.
sign_small='cp keys.kdbx /small/ && cp keys.kdbx /tmp/ && ! python3 -I sign_release.py sign /small/keys.kdbx compared /tmp/out && cmp /small/keys.kdbx /tmp/keys.kdbx && ls /small'
{ echo wrong; echo; } | { ! offline python3 -I sign_release.py sign keys.kdbx compared never 2>&1; } | grep -i credentials
said=$({ echo "$passphrase"; cat "$work/code"; echo; } | small=8k offline sh -c "$sign_small" 2>&1) || { echo "$said"; exit 1; }
[ "$(tail -1 <<< "$said")" = keys.kdbx ] && grep -q "No space left" <<< "$said" || { echo "$said"; exit 1; }
echo "a full disk leaves the keys as they were"
{ echo "$passphrase"; cat "$work/code"; echo; } | offline python3 -I sign_release.py sign keys.kdbx compared signed
python3 -I "$work/sign_release.py" check "$work/public" "$work/signed"
for system in almalinux:9 fedora:45 opensuse/leap:16.0; do
  docker run --rm --volume "$work:/work:ro" "$system" bash -euc '
    rpmkeys --import /work/public/licketysync.asc
    for it in /work/signed/*.rpm; do
      rpmkeys --checksig "$it" | grep -q "signatures OK$" || { echo "refused: $it"; rpmkeys -Kv "$it"; exit 1; }
      cp "$it" /tmp/changed.rpm
      printf x | dd of=/tmp/changed.rpm bs=1 seek=$(($(stat -c %s "$it") / 2)) conv=notrunc status=none
      ! rpmkeys --checksig /tmp/changed.rpm > /dev/null || { echo "a changed one passes: $it"; exit 1; }
    done'
  echo "$system takes the signed .rpm files and refuses changed ones"
done
