#!/bin/sh
# Run as root before the .deb is unpacked.
set -u
# Raspberry Pi OS calls the ARMv6 processors of the first Raspberry Pis armhf as
# well, and the program would crash there: it is for ARMv7 and later.
if [ "${DPKG_MAINTSCRIPT_ARCH-}" = armhf ]; then
  case $(uname -m) in
    armv[3456]*)
      echo "LicketySync does not run on this computer: it needs an ARMv7 processor or newer. The first" >&2
      echo "Raspberry Pi, the Pi Zero and the Pi Zero W have an older one; the Pi Zero 2 W works." >&2
      exit 1
      ;;
  esac
fi
# Back from where postrm.sh put it, before dpkg compares it: a file that is
# missing now would stay away for good. Not only at an "install": after a removal
# that was cut off dpkg says "upgrade".
source=/etc/apt/sources.list.d/licketysync.sources
if [ -f "$source.dpkg-removed" ] && [ ! -e "$source" ]; then
  mv "$source.dpkg-removed" "$source"
fi
exit 0
