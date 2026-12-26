#!/usr/bin/env bash
# Installs the pinned minisign, which signs a release's checksums and checks
# them (packaging/sign_release.py), into a directory, after checking the tarball
# against its SHA-256. Linux x86_64 only. Distributions have versions before 2,
# which do not know SLH-DSA. The download is ci/download.sh's.
# The release and its SHA-256 are MINISIGN and MINISIGN_LINUX_SHA256 in
# ci/pins.env; Dependabot cannot see them. To move to release <v>: download
# minisign-<v>-linux.tar.gz with its .minisig and .minisig2, check both with the
# minisign that is installed and the author's two keys,
#   minisign -Vm minisign-<v>-linux.tar.gz -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
#   minisign -Vm minisign-<v>-linux.tar.gz -P U0ydTozIP3s57PgrY/1q9ZDA1h28+6Yg2Omth5KCXI18cSA/YcLZe3ks
# and change both values in one reviewed commit (CONTRIBUTING.md, "Pins and the
# weekly refresh").
# Usage: ci/minisign-install.sh <directory>
set -euo pipefail
pins=$(dirname "$0")/pins.env
# Only its listed keys, with plain values, so sourcing it sets nothing else.
"$(dirname "$0")/check-pins.sh" "$pins"
# shellcheck source=pins.env
. "$pins"
version=${MINISIGN:?$pins sets no MINISIGN}
sha256=${MINISIGN_LINUX_SHA256:?$pins sets no MINISIGN_LINUX_SHA256}
dest=${1:?usage: ci/minisign-install.sh <directory>}
tarball="minisign-${version}-linux.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$(dirname "$0")/download.sh" \
  "https://github.com/jedisct1/minisign/releases/download/${version}/$tarball" "$tmp/$tarball"
echo "$sha256  $tmp/$tarball" | sha256sum --check --strict
# It was packed on a Mac, whose notes tar warns about.
tar -xzf "$tmp/$tarball" -C "$tmp" --warning=no-unknown-keyword minisign-linux/x86_64/minisign
mkdir -p "$dest"
install -m 0755 "$tmp/minisign-linux/x86_64/minisign" "$dest/minisign"
echo "minisign $version installed in $dest"
