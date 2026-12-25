#!/bin/sh
# Runs the model once per variant, each under a time and a memory limit: the
# three bound variants one after another (4 GB, 1 h each), beside unbound and
# noise one after another (9 GB, 3 h each); then compares each result with
# expected/. Usage: run.sh [proverif]. Exits 0 only if every result is as
# expected.
set -u
PV=${1:-proverif}
cd "$(dirname "$0")" || exit 2
mkdir -p out || exit 2
"$PV" -help 2>&1 | head -n 1 | grep -q '^Proverif 2\.05\.' || { echo "needs ProVerif 2.05"; exit 2; }
timeout --version 2>&1 | grep -q coreutils || { echo "needs coreutils timeout"; exit 2; }
rm -f out/*.pid
one() {
  # timeout runs in its own process group; its pid is kept so that an
  # interrupt can stop it, and it passes the signal on to ProVerif.
  ( ulimit -v "$2" || exit 125
    timeout "$3" "$PV" -lib "variants/$1" handshake.pv & echo $! > "out/$1.pid"; wait $!
  ) > "out/$1.log" 2>&1
  echo "rc=$?" >> "out/$1.log"; rm -f "out/$1.pid"
  # Names ProVerif numbers, and the typed attacker's attacker_<type>, would
  # make the comparison fail on edits that change no result.
  grep -E '^(RESULT|Error)|^rc=' "out/$1.log" \
    | sed -e 's/attacker_[A-Za-z0-9]*(/attacker(/g' -e 's/\([a-z0-9]\)_[0-9][0-9]*\([],)]\)/\1\2/g' > "out/$1.txt"
}
( for v in tls-exporter recorded compat; do one "$v" 4000000 3600; done ) & l1=$!
( for v in unbound noise; do one "$v" 9000000 10800; done ) & l2=$!
trap 'kill $l1 $l2 $(cat out/*.pid 2>/dev/null) 2>/dev/null; exit 130' INT TERM
wait
fail=0
for v in tls-exporter recorded compat unbound noise; do
  if [ ! -f "expected/$v.txt" ]; then echo "$v: no expected file"; fail=1
  elif diff -u "expected/$v.txt" "out/$v.txt"; then echo "$v: as expected"
  else echo "$v: DIFFERS"; fail=1; fi
done
exit $fail
