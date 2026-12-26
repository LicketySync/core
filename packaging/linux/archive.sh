#!/usr/bin/env bash
# Writes the archive of what packaging/package.sh put together, for any Linux:
# OUT, a new .tar.gz with the directory licketysync/ in it. The same files give
# the same bytes: sorted by name, root's, closed to other users' changes, with
# the time SOURCE_DATE_EPOCH, else the commit's. Then it is unpacked and
# compared. Needs GNU tar and gzip. The format is GNU's, which tar 1.34 and 1.35
# write alike; ustar they do not.
# Usage: packaging/linux/archive.sh BUILT OUT
set -euo pipefail
export LC_ALL=C
unset GZIP TAR_OPTIONS
[ $# -eq 2 ] || { sed -n '/^# Usage/,/^set/ { /^set/d; s/^# \{0,1\}//; p; }' "$0" >&2; exit 2; }
built=$(realpath -- "$1")
time=${SOURCE_DATE_EPOCH:-$(git -C "$(dirname "$0")" log -1 --no-show-signature --format=%ct)}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tar --create --directory "$built" --format=gnu --sort=name --mtime="@$time" \
  --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX,a-st \
  --transform='s,^\.,licketysync,' . | gzip -9n > "$work/archive"
mkdir "$work/unpacked"
tar --extract --gzip --directory "$work/unpacked" --file "$work/archive"
diff -r "$built" "$work/unpacked/licketysync"
set -o noclobber # nothing of anyone's is replaced
: > "$2"
trap 'rm -rf -- "$work" "$2"' EXIT # whole, or not there
cat "$work/archive" >| "$2"
trap 'rm -rf -- "$work"' EXIT
