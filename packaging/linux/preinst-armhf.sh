#!/bin/sh
# Run as root before the .deb for 32-bit ARM is unpacked. Raspberry Pi OS calls
# the ARMv6 processors of the first Raspberry Pis armhf as well, and the program
# would crash there: it is for ARMv7 and later.
set -u
case $(uname -m) in
  armv[3456]*)
    echo "LicketySync does not run on this computer: it needs an ARMv7 processor or newer. The first" >&2
    echo "Raspberry Pi, the Pi Zero and the Pi Zero W have an older one; the Pi Zero 2 W works." >&2
    exit 1
    ;;
esac
exit 0
