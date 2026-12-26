#!/usr/bin/env bash
# Installs the pinned nfpm, which writes the .deb and the .rpm
# (packaging/linux/packages.sh), into a directory, after checking the tarball
# against the SHA-256 its release publishes. Linux x86_64 only. The download is
# ci/download.sh's, which retries a transient failure.
# The release and its SHA-256 are NFPM and NFPM_LINUX_X86_64_SHA256 in
# ci/pins.env; Dependabot cannot see them. To move to release <v>: take the
# Linux_x86_64.tar.gz line of its checksums,
#   gh release download v<v> -R goreleaser/nfpm -p checksums.txt -O - | grep Linux_x86_64.tar.gz$
# and change both values in one reviewed commit (CONTRIBUTING.md, "Pins and the
# weekly refresh").
# Usage: ci/nfpm-install.sh <directory>
set -euo pipefail
pins=$(dirname "$0")/pins.env
# Only its listed keys, with plain values, so sourcing it sets nothing else.
"$(dirname "$0")/check-pins.sh" "$pins"
# shellcheck source=pins.env
. "$pins"
version=${NFPM:?$pins sets no NFPM}
sha256=${NFPM_LINUX_X86_64_SHA256:?$pins sets no NFPM_LINUX_X86_64_SHA256}
dest=${1:?usage: ci/nfpm-install.sh <directory>}
tarball="nfpm_${version}_Linux_x86_64.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$(dirname "$0")/download.sh" \
  "https://github.com/goreleaser/nfpm/releases/download/v${version}/$tarball" "$tmp/$tarball"
echo "$sha256  $tmp/$tarball" | sha256sum --check --strict
tar -xzf "$tmp/$tarball" -C "$tmp" nfpm
mkdir -p "$dest"
install -m 0755 "$tmp/nfpm" "$dest/nfpm"
echo "nfpm $version installed in $dest"
