#!/bin/sh
# Run as root after the .deb is removed. dpkg keeps the settings files of a
# package that is removed and not purged, but the key goes: apt would then fail
# at every update over a source that it cannot check, and still contact it. So the
# source gets a name that apt passes over without a word, and preinst.sh puts it
# back when the package returns.
set -u
source=/etc/apt/sources.list.d/licketysync.sources
case ${1-} in
  remove | abort-install) [ ! -f "$source" ] || mv "$source" "$source.dpkg-removed" ;;
  purge) rm -f "$source.dpkg-removed" ;;
esac
exit 0
