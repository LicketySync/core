#!/usr/bin/env bash
# packaging/package.sh in a container of Ubuntu 22.04 for x86-64, which builds
# the program for each kind of Linux computer (--target; else the first):
#   x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu, for the packages
#     (packages.sh): the program needs no newer C library than that system's,
#     2.35; today 2.34 is enough, which RHEL 9 has and release.yml holds it to
#   x86_64-unknown-linux-musl, aarch64-unknown-linux-musl and
#   armv7-unknown-linux-musleabihf: one static file, which needs no library
#     (musl-cc.sh)
# What is built for ARM is tried in QEMU, which runs programs for another
# processor. Run by release.yml. As the user who runs this, never as root:
# package.sh tries the program, whose service refuses to run as root.
# The image is the one that ci/pins.env names by digest, with build tools from
# Ubuntu's signed archive as it is when docker first builds it here. The Rust
# toolchain and cargo's tools are this user's own; cargo fetches every crate
# anew. This is no wall against what is built: that can change this checkout. The
# build goes into target/, where one made outside the container would be in its
# way: use a fresh checkout. Needs docker and readelf.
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
# musl's files for ARM come from the archive of Ubuntu's ports, under the same
# signature.
docker build --iidfile "$work/image" - << EOF
FROM ubuntu:22.04@$BUILD_IMAGE_DIGEST
RUN sed -i 's/^deb http/deb [arch=amd64] http/' /etc/apt/sources.list && \
  for suite in jammy jammy-updates jammy-security; do \
    echo "deb [arch=arm64,armhf] http://ports.ubuntu.com/ubuntu-ports \$suite main universe"; \
  done > /etc/apt/sources.list.d/ports.list && \
  dpkg --add-architecture arm64 && dpkg --add-architecture armhf && \
  apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
  ca-certificates cmake g++ gcc git libc6-dev make perl python3 \
  gcc-aarch64-linux-gnu gcc-arm-linux-gnueabihf libc6-dev-arm64-cross libc6-dev-armhf-cross \
  musl-dev musl-dev:arm64 musl-dev:armhf qemu-user-static
EOF
# What cargo and the cc crate need to know of a target that is not the
# container's own: its compiler, and what runs its programs.
settings=()
target() { # target TRIPLE COMPILER [RUNNER]
  local name=${1//-/_}
  settings+=(--env "CC_$name=$2" --env "CARGO_TARGET_${name^^}_LINKER=$2")
  [ -z "${3-}" ] || settings+=(--env "CARGO_TARGET_${name^^}_RUNNER=$3")
}
target aarch64-unknown-linux-gnu aarch64-linux-gnu-gcc "qemu-aarch64-static -L /usr/aarch64-linux-gnu"
target x86_64-unknown-linux-musl /musl/x86_64-unknown-linux-musl
target aarch64-unknown-linux-musl /musl/aarch64-unknown-linux-musl qemu-aarch64-static
target armv7-unknown-linux-musleabihf /musl/armv7-unknown-linux-musleabihf qemu-arm-static
mkdir "$work/musl"
for triple in x86_64-unknown-linux-musl aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf; do
  install -m 755 packaging/linux/musl-cc.sh "$work/musl/$triple"
done
# The checkout has the same path inside, as the lists of what rustc read name
# files by it (ci/check-dep-info.sh).
mkdir "$work/build"
docker run --rm --init --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges \
  --volume "$PWD:$PWD" --workdir "$PWD" --volume "$work/build:/build" \
  --volume "$tools:/tools:ro" --volume "$rustup:/rustup:ro" \
  --volume "$work/musl:/musl:ro" "${settings[@]}" \
  --env HOME=/build --env CARGO_HOME=/build/cargo --env RUSTUP_HOME=/rustup \
  --env RUSTUP_TOOLCHAIN --env PATH=/tools:/usr/local/bin:/usr/bin:/bin \
  "$(cat "$work/image")" packaging/package.sh "${@:1:$#-1}" /build/out
kind=()
[[ " ${*:1:$#-1} " != *' --target '*-musl* ]] || kind=(--static)
packaging/linux/check-hardened.sh ${kind[@]+"${kind[@]}"} "$work/build/out/licketysync"
cp -a -- "$work/build/out/." "$out/"
trap 'rm -rf -- "$work"' EXIT
