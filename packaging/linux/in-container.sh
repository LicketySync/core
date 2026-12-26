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
# The same commit gives the same bytes on every x86-64 Linux computer. For that:
# - The commit is built, in a copy that has the same path everywhere; what is
#   not committed is left out. The page depends on that path too, so a release's
#   is built here first, once for all targets (--page-only), then given (--page).
# - The image is the one that ci/pins.env names by digest, with build tools from
#   Ubuntu's signed archive as it was at the time that is named there, whose
#   lists have the SHA-256 that is named there.
# - Rust is ci/pins.env's, from this user's rustup, without the standard
#   library's source, whose place rustc would write into the program. The tools
#   that write a part of what is built, cargo auditable, wasm-bindgen and
#   cargo-cyclonedx, are ci/pins.env's too, by SHA-256, and built here: the
#   first cannot say its version.
# - cargo fetches every crate anew, to the same place.
# When it is built, ci/check-dep-info.sh reads what rustc read. All of it is in
# a directory in target/ that goes away. Needs docker, git, readelf and, to
# build the page, Rust's target wasm32-unknown-unknown.
# Usage: packaging/linux/in-container.sh [OPTION...] OUT
#        packaging/linux/in-container.sh --page-only OUT
#        packaging/linux/in-container.sh --parts-only OUT
#   OPTION       as packaging/package.sh
#   --page-only  OUT is only the page, for --page
#   --parts-only OUT is only the parts lists (SBOMs, CycloneDX): the crates of
#                the program for each target and of the page, with their versions
set -euo pipefail
usage() { sed -n '/^# Usage/,/^set/ { /^set/d; s/^# \{0,1\}//; p; }' "$0" >&2; exit 2; }
[[ $# -gt 0 && ${!#} != -* ]] || usage
[[ $# -eq 2 || " $* " != *' --page-only '* && " $* " != *' --parts-only '* ]] || usage
[ "$(id -u)" != 0 ] || { echo "in-container.sh: not as root" >&2; exit 1; }
umask 022
mkdir -- "${!#}" # nothing of anyone's is replaced
out=$(realpath -- "${!#}")
trap 'rm -rf -- "$out"' EXIT # whole, or not there
options=("${@:1:$#-1}") page=''
for ((i = 0; i < ${#options[@]}; i++)); do
  [ "${options[i]}" = --page ] || continue
  page=$(realpath -- "${options[i + 1]:?--page needs a directory}")
  options[i + 1]=/build/page
done
cd "$(dirname "$0")/../.."
ci/check-pins.sh
# shellcheck source=../../ci/pins.env
. ci/pins.env
mkdir -p target
work=$(mktemp -d "$PWD/target/container.XXXXXX")
trap 'rm -rf -- "$work" "$out"' EXIT
# By its full name: a distribution's own Rust of that version is another one.
rust=$(RUSTUP_AUTO_INSTALL=0 rustup run "$RUST_STABLE-x86_64-unknown-linux-gnu" rustc --print sysroot)
# The image has no certificates to check the server's with, so apt is told not
# to: the lists are Ubuntu's by their signatures, and this day's by their
# SHA-256, and they have the SHA-256 of every package.
docker build --iidfile "$work/image" - << EOF
FROM ubuntu:22.04@$BUILD_IMAGE_DIGEST
RUN for suite in jammy jammy-updates jammy-security; do \
    echo "deb [arch=amd64,arm64,armhf] https://snapshot.ubuntu.com/ubuntu/$BUILD_IMAGE_SNAPSHOT \$suite main universe"; \
  done > /etc/apt/sources.list && \
  echo 'Acquire::https::snapshot.ubuntu.com { Verify-Peer "false"; Verify-Host "false"; };' \
    > /etc/apt/apt.conf.d/snapshot && \
  dpkg --add-architecture arm64 && dpkg --add-architecture armhf && \
  apt-get update --error-on=any && \
  cat /var/lib/apt/lists/*_InRelease | sha256sum | tee /dev/stderr | grep -q '^$BUILD_IMAGE_SNAPSHOT_SHA256 ' && \
  DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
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
[ -z "$(git status --porcelain)" ] || echo "in-container.sh: what is not committed is not built" >&2
mkdir "$work/build"
# Without the person's settings for git, which can change the files.
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
  git clone --quiet --depth 1 "file://$PWD" "$work/build/src"
time=$(git -C "$work/build/src" log -1 --no-show-signature --format=%ct)
mkdir "$work/musl"
for triple in x86_64-unknown-linux-musl aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf; do
  install -m 755 "$work/build/src/packaging/linux/musl-cc.sh" "$work/musl/$triple"
done
mkdir "$work/build/tools"
tool() { # tool NAME VERSION SHA256: its source, which run.sh builds
  local crate=$work/$1.crate
  ci/download.sh "https://static.crates.io/crates/$1/$1-$2.crate" "$crate"
  echo "$3  $crate" | sha256sum --check --strict --quiet
  tar -xzf "$crate" -C "$work/build/tools"
}
[[ " ${options[*]-} " != *' --auditable '* ]] ||
  tool cargo-auditable "$CARGO_AUDITABLE" "$CARGO_AUDITABLE_SHA256"
if [ -n "$page" ]; then
  cp -r -- "$page" "$work/build/page"
elif [ "${options[*]-}" = --parts-only ]; then
  tool cargo-cyclonedx "$CARGO_CYCLONEDX" "$CARGO_CYCLONEDX_SHA256"
else
  tool wasm-bindgen-cli "$WASM_BINDGEN_CLI" "$WASM_BINDGEN_CLI_SHA256"
fi
# What runs inside. CI: check-dep-info.sh lets no name of a missing file pass.
cat > "$work/build/run.sh" << 'EOF'
set -euo pipefail
export CI=true
shopt -s nullglob
for tool in /build/tools/*; do
  cargo install --quiet --locked --path "$tool"
done
if [ "$1" = --page-only ]; then
  ui/build.sh
  cp -r ui/dist "$2"
  ci/check-dep-info.sh --workspace ui
elif [ "$1" = --parts-only ]; then
  mkdir "$2"
  parts() { # parts CRATE TARGET NAME
    cargo cyclonedx --format json --target "$2" --manifest-path "$1/Cargo.toml" --override-filename parts
    mv "$1/parts.json" "$OUT/licketysync-$3.cdx.json"
  }
  OUT=$2
  for target in x86_64-unknown-linux-{gnu,musl} aarch64-unknown-linux-{gnu,musl} armv7-unknown-linux-musleabihf; do
    parts crates/cli "$target" "$target"
  done
  parts ui wasm32-unknown-unknown page
  git diff --exit-code # the tool has no --locked
else
  packaging/package.sh "$@"
  ci/check-dep-info.sh
  [ ! -d ui/target ] || ci/check-dep-info.sh --workspace ui
fi
EOF
no_source=()
[ ! -d "$rust/lib/rustlib/src" ] || no_source=(--tmpfs /rust/lib/rustlib/src)
docker run --rm --init --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges \
  --volume "$work/build:/build" --workdir /build/src \
  --volume "$rust:/rust:ro" ${no_source[@]+"${no_source[@]}"} \
  --volume "$work/musl:/musl:ro" "${settings[@]}" \
  --env HOME=/build --env CARGO_HOME=/build/cargo --env PATH=/rust/bin:/build/cargo/bin:/usr/bin:/bin \
  --env SOURCE_DATE_EPOCH="$time" \
  "$(cat "$work/image")" bash /build/run.sh ${options[@]+"${options[@]}"} /build/out
# A link would lead whoever copies or packs it to a file of this computer.
odd=$(find "$work/build/out" ! -type f ! -type d)
[ -z "$odd" ] || { echo "in-container.sh: neither a file nor a directory: $odd" >&2; exit 1; }
if [[ ${options[*]-} != --*-only ]]; then
  kind=()
  [[ " ${options[*]-} " != *' --target '*-musl* ]] || kind=(--static)
  packaging/linux/check-hardened.sh ${kind[@]+"${kind[@]}"} "$work/build/out/licketysync"
fi
cp -a -- "$work/build/out/." "$out/"
trap 'rm -rf -- "$work"' EXIT
