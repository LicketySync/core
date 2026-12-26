#!/usr/bin/env bash
# Fails unless a program is linked so that a flaw in it is harder to exploit: it
# loads at a random address, its stack holds no code, and what the start of the
# program fills in is marked to be closed to writing after it. A program that
# lacks one runs just as well, so no other test would tell. Run by
# in-container.sh on what it built. Needs readelf; runs nothing of the program.
# Usage: packaging/linux/check-hardened.sh [--static] PROGRAM
#   --static  and it needs no library or loader
set -euo pipefail
static=''
[ "${1-}" != --static ] || { static=yes; shift; }
[ $# -eq 1 ] || { sed -n '/^# Usage/,/^set/ { /^set/d; s/^# \{0,1\}//; p; }' "$0" >&2; exit 2; }
said=$(LC_ALL=C readelf --file-header --program-headers --dynamic --wide -- "$1")
fail() { echo "check-hardened.sh: $1 $2" >&2; exit 1; }
has() { grep -qE -- "$1" <<< "$said"; }
has '^ *Type: +DYN ' || fail "$1" "always loads at the same address"
has '\(FLAGS_1\).* NOW.* PIE' || fail "$1" "is no position-independent program that is bound at its start"
has '^ *GNU_RELRO ' || fail "$1" "leaves its tables of functions open to writing"
has '^ *GNU_STACK .* RW +0' || fail "$1" "has a stack that may hold code"
! has 'TEXTREL' || fail "$1" "changes its own code as it starts"
[ -z "$static" ] || ! has '\(NEEDED\)|^ *INTERP ' || fail "$1" "is not static"
