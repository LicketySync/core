#!/usr/bin/env bash
# packaging/package.sh in a container of Ubuntu 22.04, for x86-64, so that the
# program needs no newer C library than that system's, 2.35, and the packages
# (packages.sh) install on every system that has it or a newer one. Run by
# release.yml. As the user who runs this, never as root: package.sh tries the
# program, whose service refuses to run as root.
# The image is the one that ci/pins.env names by digest, with build tools from
# Ubuntu's signed archive as it is when docker first builds it here. The Rust
# toolchain and cargo's tools are this user's own; cargo fetches every crate
# anew. This is no wall against what is built: that can change this checkout. The
# build goes into target/, where one made outside the container would be in its
# way: use a fresh checkout. Needs docker.
# Usage: packaging/linux/in-container.sh [OPTION...] OUT
#   as packaging/package.sh; a page (--page) is a directory in the repository
set -euo pipefail
[[ $# -gt 0 && ${!#} != -* ]] || { sed -n '/^# Usage/,/^set/ { /^set/d; s/^# \{0,1\}//; p; }' "$0" >&2; exit 2; }
[ "$(id -u)" != 0 ] || { echo "in-container.sh: not as root" >&2; exit 1; }
umask 022
mkdir -- "${!#}" # nothing of anyone's is replaced
out=$(realpath -- "${!#}")
work=$(mktemp -d)
trap 'rm -rf -- "$work" "$out"' EXIT # whole, or not there
cd "$(dirname "$0")/../.."
ci/check-pins.sh
# shellcheck source=../../ci/pins.env
. ci/pins.env
tools=$(realpath -- "${CARGO_HOME:-$HOME/.cargo}/bin")
rustup=$(realpath -- "${RUSTUP_HOME:-$HOME/.rustup}")
docker build --iidfile "$work/image" - << EOF
FROM ubuntu:22.04@$BUILD_IMAGE_DIGEST
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
  ca-certificates cmake g++ gcc git libc6-dev make perl python3
EOF
# The checkout has the same path inside, as the lists of what rustc read name
# files by it (ci/check-dep-info.sh).
mkdir "$work/build"
docker run --rm --init --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges \
  --volume "$PWD:$PWD" --workdir "$PWD" --volume "$work/build:/build" \
  --volume "$tools:/tools:ro" --volume "$rustup:/rustup:ro" \
  --env HOME=/build --env CARGO_HOME=/build/cargo --env RUSTUP_HOME=/rustup \
  --env RUSTUP_TOOLCHAIN --env PATH=/tools:/usr/local/bin:/usr/bin:/bin \
  "$(cat "$work/image")" packaging/package.sh "${@:1:$#-1}" /build/out
cp -a -- "$work/build/out/." "$out/"
trap 'rm -rf -- "$work"' EXIT
