#!/bin/sh
# Run as root before the package is removed; dpkg says "remove" and rpm 0. An
# update removes nothing: the service sees the new program by itself. It stops
# every LicketySync that runs from this package, whoever's it is, and touches
# nobody's settings, keys or files.
set -u
case ${1-} in
  remove | 0) ;;
  *) exit 0 ;;
esac
program=/usr/lib/licketysync/licketysync
for process in /proc/[0-9]*; do
  running=$(readlink "$process/exe" 2> /dev/null) || continue
  # One that an update replaced and that has not started over yet is ours too.
  case $running in
    "$program" | "$program (deleted)") ;;
    *) continue ;;
  esac
  # In a container the same path is another program.
  [ "$process/root" -ef / ] || continue
  # sh cannot hold on to a process: if this one ended just now and its number
  # went to another, that one gets the signal.
  kill -TERM "${process#/proc/}" 2> /dev/null
done
exit 0
