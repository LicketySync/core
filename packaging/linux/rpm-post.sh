#!/bin/sh
# Run as root after the .rpm is installed or updated. rpm leaves an address file
# that the person has changed as it is, so its part that goes with the keys
# (packages.sh) is brought up to date here: dnf would go on trusting a stolen key
# that this version replaces. Whether it is switched off stays theirs.
set -u
repo=/etc/yum.repos.d/licketysync.repo
keys=/etc/pki/rpm-gpg/RPM-GPG-KEY-licketysync
if [ -f "$repo" ] && [ -f "$keys-repository" ]; then
  now=$(cat "$keys" "$keys-repository" "$keys-repository2" | sha256sum | cut -c 1-16)
  change="/^[[:space:]]*[#;]/!s|/[0-9a-f]\\{16\\}/\\.\\./|/$now/../|g"
  # Else it stays as it is, so that rpm still knows the package's own.
  if [ "$(sed "$change" "$repo")" != "$(cat "$repo")" ]; then
    sed -i --follow-symlinks "$change" "$repo"
  fi
fi
exit 0
