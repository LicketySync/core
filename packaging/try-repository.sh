#!/usr/bin/env bash
# Tries sign_repository.py and the packages' own way to updates with the real
# apt and dnf, and keys that are thrown away: small programs in the place of
# LicketySync are packed, signed as two releases and put into a repository,
# which a web server on a closed network of docker serves under the real name.
# On each system the old package, installed as a downloaded file, has to bring
# the new one by itself, and whatever is wrong with the repository has to be
# refused. Run by hand after a change to any of that; the gate has only
# ci/test-repository.py. It publishes nothing, and asks nothing of the real name.
# Needs docker, and the network for the containers' programs; nfpm, a C compiler.
# Usage: packaging/try-repository.sh [SYSTEM...]   (docker images; all if none)
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || set -- ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 debian:12 debian:13 fedora:45 almalinux:9 almalinux:10
work=$(mktemp -d)
name=licketysync-trial-$$
host=packages.licketysync.com
finish() {
  docker rm --force "$name" > /dev/null 2>&1 || true
  docker network rm "$name" > /dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap finish EXIT

image=$(docker build --quiet - << 'EOF'
FROM debian:trixie
RUN apt-get update && apt-get install --yes --no-install-recommends \
  apt-utils createrepo-c gnupg keepassxc-minimal openssl python3 rpm
EOF
)
offline() {
  docker run --rm --interactive --network none --user "$(id -u):$(id -g)" --env HOME=/tmp \
    --volume "$work:/work" --workdir /work "$image" "$@"
}
cp packaging/sign_release.py packaging/sign_repository.py "$work/"
ci/minisign-install.sh "$work" > "$work/log"
passphrase=only-for-this-trial
# together COMMAND [WORD...] [-- COMMAND ...]: all of them at once; stops if one fails.
together() {
  local started=() words=() it
  for it in "$@" --; do
    if [ "$it" = -- ]; then
      "${words[@]}" &
      started+=($!) words=()
    else
      words+=("$it")
    fi
  done
  for it in "${started[@]}"; do wait "$it" || exit 1; done
}
# quietly COMMAND...: what it says only if it fails.
quietly() {
  local said
  said=$("$@" 2>&1) || { echo "$said"; exit 1; }
}
new_keys() { # new_keys SCRIPT ARGUMENT...
  printf '%s\n' "$passphrase" "$passphrase" | quietly offline python3 -c '
import sys, sign_release
sign_release.draw = lambda: "only-for-this-trial"
script, _, command = sys.argv[1].partition(".")
__import__(script).main([command or "new-keys", *sys.argv[2:]])' "$@"
}
together new_keys sign_release keys.kdbx release-keys \
  -- new_keys sign_repository repository.kdbx spare.kdbx repository-keys \
  -- new_keys sign_repository other.kdbx other-spare.kdbx other-keys

# As after a theft: the spare key is the one in use, and there is a new spare.
new_keys sign_repository.new-spare repository-keys newer-spare.kdbx newer-keys

# commit NAME KEYS: the commit that is packed, with these keys of the repository.
commit() {
  git clone --quiet . "$work/$1"
  cp -r "$work/release-keys" "$work/$1/packaging/"
  cp -r "$work/$2" "$work/$1/packaging/repository-keys"
  git -C "$work/$1" add --all
  git -C "$work/$1" -c user.name=trial -c user.email= -c commit.gpgsign=false commit --quiet --message trial
}
commit clone repository-keys
commit newer newer-keys

# release VERSION CLONE: its packages, signed, in $work/signed-VERSION.
release() {
  local version=$1 clone=$2 computer built packed=$work/packed-$1
  mkdir "$packed" "$work/compared-$version"
  for computer in 62 183 40; do
    built=$work/built-$version-$computer
    mkdir -p "$built/share/"{man/man1,bash-completion/completions,fish/vendor_completions.d,zsh/site-functions}
    touch "$built/share/"{bash-completion/completions/licketysync,fish/vendor_completions.d/licketysync.fish,zsh/site-functions/_licketysync}
    echo ".TH licketysync 1 \"\" \"LicketySync $version\"" > "$built/share/man/man1/licketysync.1"
    # It says its version and needs no library.
    cc -x c - -o "$built/licketysync" -nostdlib -static-pie -fPIE -fno-stack-protector << EOF
void _start(void) {
  static const char it[] = "licketysync $version\n";
  long done;
  __asm__ volatile("syscall" : "=a"(done) : "a"(1), "D"(1), "S"(it), "d"(sizeof it - 1) : "rcx", "r11", "memory");
  __asm__ volatile("syscall" : : "a"(60), "D"(0) : "rcx", "r11");
}
EOF
    if [ "$computer" != 62 ]; then # another processor's by its header alone
      python3 - "$built/licketysync" "$computer" << 'EOF'
import struct, sys
machine = int(sys.argv[2])
bits, word, size = (32, "I", 52) if machine == 40 else (64, "Q", 64)
flags = 0x5000400 if machine == 40 else 0
head = bytes([*b"\x7fELF", bits // 32, 1, 1]).ljust(16, b"\0")
head += struct.pack(f"<HHI3{word}I6H", 3, machine, 1, 0, 0, 0, flags, size, 0, 0, 0, 0, 0)
open(sys.argv[1], "wb").write(head)
EOF
    fi
    quietly "$work/$clone/packaging/linux/packages.sh" "$built" "$packed/$computer"
    cp "$packed/$computer/"* "$work/compared-$version/"
  done
  # The names of a release, without the "~" of a test version.
  (cd "$work/compared-$version" && for it in *~*; do [ ! -e "$it" ] || mv "$it" "${it/\~/-}"; done)
  # Each is the first that its copy of the keys signs, so that they can be made at once.
  cp "$work/keys.kdbx" "$work/keys-$version.kdbx"
  python3 -I - "$work" "$version" << 'EOF'
import os, sys
sys.path.insert(0, sys.argv[1])
sys.dont_write_bytecode = True
import sign_release as it
work, version = sys.argv[1:]
at = f"{work}/compared-{version}"
commit = version.encode().hex().rjust(40, "0")
text = it.compared_text(version, commit, {name: it.digest(at, name) for name in os.listdir(at)}, "none")
it.write(text, at, it.LIST)
it.write(it.code(text), work, f"code-{version}")
EOF
  { echo "$passphrase"; cat "$work/code-$version"; echo; } |
    quietly offline python3 -I sign_release.py sign "keys-$version.kdbx" "compared-$version" "signed-$version"
}
together release 0.1.0-rc.1 clone -- release 0.1.0 clone -- release 0.1.1 clone \
  -- release 0.1.2 newer -- release 0.1.3 newer

# repository OUT KEYS PUBLIC SIGNED...
repository() {
  printf '%s\n' "${4#signed-}" "$passphrase" |
    quietly offline python3 -I sign_repository.py sign "$2" "$3" release-keys "$1" "${@:4}"
}
mkdir "$work/web"
together repository web/old repository.kdbx repository-keys signed-0.1.0 signed-0.1.0-rc.1 \
  -- repository web/good repository.kdbx repository-keys signed-0.1.1 signed-0.1.0 \
  -- repository web/spare spare.kdbx repository-keys signed-0.1.1 signed-0.1.0 \
  -- repository web/replaced spare.kdbx newer-keys signed-0.1.2 signed-0.1.1 \
  -- repository web/stolen repository.kdbx repository-keys signed-0.1.3 signed-0.1.2 \
  -- repository web/stranger other.kdbx other-keys signed-0.1.1 signed-0.1.0
offline python3 -I sign_repository.py check repository-keys web/good
# Later than the good one, or apt is told that nothing has changed.
find "$work/web/replaced" -exec touch -d "1 minute" {} +
find "$work/web/stolen" -exec touch -d "2 minutes" {} +
cp -r "$work/web/good" "$work/web/changed"
# A package and a list that were swapped after signing.
for it in "$work/web/changed/deb/pool/licketysync_0.1.1-1_amd64.deb" "$work/web/changed/rpm/licketysync-0.1.1-1.x86_64.rpm"; do
  printf x | dd of="$it" bs=1 seek=$(($(stat -c %s "$it") / 2)) conv=notrunc status=none
done
cp -r "$work/web/good" "$work/web/relisted"
echo >> "$work/web/relisted/deb/dists/stable/main/binary-amd64/Packages"
rm "$work/web/relisted/deb/dists/stable/main/binary-amd64/Packages.gz"
sed -i 's/<revision>/<revision>1/' "$work/web/relisted/rpm/repodata/repomd.xml"
# One that another package was put into, signed with our key as by a thief.
quietly offline sh -c '
  set -e
  cp -r web/good web/greedy
  mkdir -p greedy/DEBIAN
  printf "Package: hello-thief\nVersion: 99\nArchitecture: all\nMaintainer: x <x>\nDescription: x\n" > greedy/DEBIAN/control
  dpkg-deb --root-owner-group --build greedy web/greedy/deb/pool/hello-thief_99_all.deb
  printf "Name: hello-thief\nVersion: 99\nRelease: 1\nSummary: x\nLicense: x\nBuildArch: noarch\n%%description\nx\n%%files\n" > greedy.spec
  rpmbuild --quiet --define "_topdir /tmp/rpm" -bb greedy.spec
  cp /tmp/rpm/RPMS/noarch/*.rpm web/greedy/rpm/
  mv web/greedy/deb/dists web/greedy/rpm/repodata /tmp/
  # With the key of the releases, so that only includepkgs keeps it away.
  echo "$1" | python3 -c "
import os, shutil, sys
import sign_release as it
with it.in_memory() as work:
    database = it.Database(work, sys.stdin.readline().strip())
    shutil.copyfile(\"keys.kdbx\", database.path)
    database.get(it.OPENPGP_SECRET, work)
    with it.OpenPGP(work) as openpgp:
        openpgp.gpg(\"--import\", os.path.join(work, it.OPENPGP_SECRET))
        openpgp.unlock(database.passphrase)
        openpgp.sign(\"web/greedy/rpm/hello-thief-99-1.noarch.rpm\", \"release-keys\")
"
  echo "$1" | python3 -c "
import datetime, os, shutil, sys
import sign_repository as it, sign_release
with sign_release.in_memory() as work:
    database = sign_release.Database(work, sys.stdin.readline().strip())
    shutil.copyfile(\"repository.kdbx\", database.path)
    database.get(it.SECRET, work)
    it.index_debs(\"web/greedy\", datetime.datetime.now(datetime.UTC))
    it.index_rpms(\"web/greedy\")
    with sign_release.OpenPGP(work) as openpgp:
        openpgp.gpg(\"--import\", os.path.join(work, it.SECRET))
        openpgp.unlock(database.passphrase)
        openpgp.gpg(\"--clear-sign\", \"--output\", f\"web/greedy/{it.SUITE}/InRelease\", f\"web/greedy/{it.SUITE}/Release\")
        openpgp.gpg(\"--armor\", \"--detach-sign\", \"--output\", f\"web/greedy/{it.RPM_INDEX}.asc\", f\"web/greedy/{it.RPM_INDEX}\")
"' sh "$passphrase"
# One whose time has run out, which only apt can tell.
quietly offline sh -c 'cp -r web/good web/expired && echo "$1" | python3 -c "
import os, shutil, sys
import sign_repository as it, sign_release
at = f\"web/expired/{it.SUITE}\"
text = sign_release.read(at, \"Release\")
start, end = text.index(\"Valid-Until: \"), text.index(\"SHA256:\")
for name in \"Release\", \"InRelease\", \"Release.gpg\":
    os.remove(f\"{at}/{name}\")
sign_release.write(text[:start] + \"Valid-Until: Thu, 01 Jan 2026 00:00:00 GMT\n\" + text[end:], at, \"Release\")
with sign_release.in_memory() as work:
    database = sign_release.Database(work, sys.stdin.readline().strip())
    shutil.copyfile(\"repository.kdbx\", database.path)
    database.get(it.SECRET, work)
    with sign_release.OpenPGP(work) as openpgp:
        openpgp.gpg(\"--import\", os.path.join(work, it.SECRET))
        openpgp.unlock(database.passphrase)
        openpgp.gpg(\"--clear-sign\", \"--output\", f\"{at}/InRelease\", f\"{at}/Release\")
"' sh "$passphrase"

# The server, with a certificate of a throwaway authority.
quietly offline sh -euc '
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=trial authority" -keyout ca.key -out ca.crt \
    -addext basicConstraints=critical,CA:TRUE
  openssl req -newkey rsa:2048 -nodes -subj "/CN=trial" -keyout tls.key -out tls.csr
  printf "subjectAltName=DNS:%s\n" "$1" > san
  openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile san -out tls.crt' \
  sh "$host"
cat > "$work/serve.py" << 'EOF'
import http.server, ssl
class Handler(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # or a connection ends as one that was cut off
    # Each system has its own choice of repository: the first part of the path
    # is a cookie of ours, the address of who asks.
    def translate_path(self, path):
        try:
            with open("/work/choice/" + self.client_address[0]) as file:
                choice = file.read().strip()
        except FileNotFoundError:
            choice = "none"
        with open("/work/asked", "a") as file:
            print(self.client_address[0], choice, path, file=file)
        return super().translate_path(f"/{choice}{path}")
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()
    def __init__(self, *words):
        super().__init__(*words, directory="/work/web")
server = http.server.ThreadingHTTPServer(("", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/work/tls.crt", "/work/tls.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
EOF
mkdir "$work/choice"
chmod 777 "$work/choice"
docker network create --internal "$name" > /dev/null
docker run --detach --name "$name" --network "$name" --network-alias "$host" --volume "$work:/work" \
  "$image" python3 -I /work/serve.py > /dev/null
cp packaging/linux/repository/try.sh "$work/try.sh"

try() {
  local system=$1 ready log=$work/log-${1//[:\/]/-}
  ready=$(docker build --quiet --build-arg "SYSTEM=$system" - << 'EOF'
ARG SYSTEM
FROM $SYSTEM
RUN if command -v apt-get; then apt-get update && apt-get install --yes --no-install-recommends ca-certificates; else dnf install --assumeyes ca-certificates; fi
EOF
  ) || { echo "$system: no image"; return 1; }
  if timeout 600 docker run --rm --network "$name" --volume "$work:/work" "$ready" bash /work/try.sh > "$log" 2>&1; then
    echo "$system: ok"
    grep '^NOTE' "$log" | sort -u | sed "s/^/$system: /" || true
  else
    echo "$system: FAILED"
    tail -n 40 "$log"
    return 1
  fi
}
started=()
for system; do
  try "$system" &
  started+=($!)
done
failed=0
for it in "${started[@]}"; do wait "$it" || failed=1; done
[ "$failed" = 0 ] || exit 1
echo "try-repository: ok on $# systems"
