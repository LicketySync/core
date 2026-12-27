#!/usr/bin/env bash
# One shard of the weekly mutation test (mutants.yml):
# cargo-mutants over the crates the plan names (keys, protocol, engine), the
# index crate, which TM-17, TM-40 and TM-41 name as their enforcer, and fs,
# TM-4's, shard
# <k>/<n> of their mutants dealt round-robin, stopped after <budget> (a
# duration as timeout(1) reads it, such as 180m). cargo-mutants first builds and
# tests the unmutated tree (its baseline), with no time limit but the budget,
# then each mutant of the shard with a limit on its tests of twice the
# baseline's test time, at least 300 s (below), and leaves mutants.out/ in the
# repository root, which the job uploads. Every build it runs, the unmutated
# tree's and each mutant's, caps rustc's lints at warn: cap_lints in
# .cargo/mutants.toml, which cargo-mutants reads from the repository root, here
# and in any run by hand, and which says why (a mutant that only leaves
# something unused is tested, not counted unviable). ci/test-mutants.sh checks
# that the listing and the run both get it. They build through sccache when it
# is installed (ci/rustc-wrapper.sh, sourced before the listing; CI installs
# none).
#
# On Linux every test process runs under caps on its memory and on the files
# it writes (below), so that a mutant whose tests grow without bound fails its
# own tests (caught) instead of taking the runner down. Before the run the log
# lists the shard's mutants, numbered in the order they are tested; during it,
# the outcome of each mutant as it ends, caught and unviable ones included. If
# a runner dies anyway, the mutant it was testing is the one after the last
# outcome in its log.
#
# Surviving mutants (missed: the tests still pass with the code broken) and
# mutants whose tests ran past their limit (timeout) are reported, not failing,
# until the backlog is cleared in phase 1; then a surviving mutant fails the
# job. A mutant killed by a cap is caught, like any whose tests fail, and the
# counts say about how many of the caught were. The script fails (exit 1) when
# rustc cannot name the host, when cargo-mutants cannot list the shard's
# mutants, when the unmutated tree does not build or its tests fail
# (cargo-mutants exit 4; naming the cap when a test process went past one),
# when the shard runs past <budget> (saying so apart when no mutant was tested
# yet), or when cargo-mutants stops on any other error (a usage or internal
# error, a signal). Every case after the listing first prints the counts and
# the surviving and timed-out mutants found so far, to the log and, on GitHub,
# to the job summary. Usage: ci/mutants.sh <k>/<n> <budget> [repo-root]
# (defaults to this repository). Tested by ci/test-mutants.sh, which gate.sh,
# ci.yml and mutants.yml run.
#
# The tests run under cargo-nextest, by the profile `mutants` of
# .config/nextest.toml: the first failing test ends a mutant's run, and a test
# that hangs fails by itself. Under `cargo test`, which runs every test of a
# binary whatever failed before, an engine mutant's tests took 40 s on average,
# and 107 of 129 mutants that timed out, at 300 s and more each, had a failed
# test already (run 51986954381, whose every shard ran out of its budget).
# nextest runs no doc-tests, so a mutant that only a doc-test catches is
# reported missed: it needs a test of its own.
#
# ci/mutants.sh --shards <mutants> [repo-root] prints the shards that a run
# needs with at most that many mutants each, as the JSON list that mutants.yml's
# matrix takes, such as [0,1,2]: the run grows with the code instead of
# outgrowing its budget.
set -euo pipefail
if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  echo "usage: $0 <k>/<n> <budget, e.g. 180m> [repo-root], or $0 --shards <mutants> [repo-root]" >&2
  exit 1
fi
crates=(--package licketysync-keys --package licketysync-protocol --package licketysync-index
  --package licketysync-engine --package licketysync-fs)
if [ "$1" = --shards ]; then
  if ! [[ $2 =~ ^[1-9][0-9]*$ ]]; then
    echo "the mutants of a shard must be a whole number above 0; got: $2" >&2
    exit 1
  fi
  cd "${3:-$(dirname "$0")/..}"
  total=$(cargo mutants --list "${crates[@]}" | grep -c .) || total=0
  shards=$(((total + $2 - 1) / $2))
  # GitHub's limit on the jobs of one matrix.
  if [ "$shards" -lt 1 ] || [ "$shards" -gt 256 ]; then
    echo "::error title=cargo-mutants::$total mutants at $2 a shard make $shards shards; a matrix takes 1 to 256" >&2
    exit 1
  fi
  echo "$total mutants in $shards shards" >&2
  seq -s, 0 $((shards - 1)) | sed 's/.*/[&]/'
  exit 0
fi
shard=$1
budget=$2
if ! [[ $shard =~ ^(0|[1-9][0-9]*)/([1-9][0-9]*)$ ]] || [ "${BASH_REMATCH[1]}" -ge "${BASH_REMATCH[2]}" ]; then
  echo "the shard must be k/n with 0 <= k < n; got: $shard" >&2
  exit 1
fi
if ! [[ $budget =~ ^[1-9][0-9]*[smh]$ ]]; then
  echo "the budget must be a whole number of s, m or h, such as 180m; got: $budget" >&2
  exit 1
fi
# This script's directory, for ci/rustc-wrapper.sh below.
ci_dir=$(cd "$(dirname "$0")" && pwd)
cd "${3:-$(dirname "$0")/..}"

# timeout(1) by its path where it is there: a `timeout` earlier on PATH can be
# another program (the dev machine has one without options). It sends SIGINT,
# which cargo-mutants handles by stopping its build or test and writing what it
# has, even when its caller ignored SIGINT (ctrlc's set_handler, which it
# calls, replaces an ignored disposition). No --kill-after: uutils' timeout
# (the dev machine's /usr/bin/timeout) sends the SIGKILL at once with it; the
# job's timeout-minutes is the backstop.
tmo=/usr/bin/timeout
[ -x "$tmo" ] || tmo=timeout

title="title=cargo-mutants shard $shard"

# The caps, set by prlimit(1) (util-linux, so Linux only) as cargo's runner for
# the host's target (CARGO_TARGET_<TRIPLE>_RUNNER, the triple from rustc -vV, as
# cargo reads it): nextest starts every test through it, each in a process of
# its own, never rustc or a build script. On another host the tests run
# uncapped, and the log says so. Without the caps, CI runs lost 3 to 5 shards
# each to "The runner has received a shutdown signal". Those that were traced
# died one to three minutes into a mutant whose tests allocate without end (such
# as `replace < with > in Connection::has_room` in the protocol crate, or
# `replace <= with > in build` in the index crate's trie) until
# the 16 GiB runner died, before the 300 s limit on their tests could stop
# them; the others were not traced.
# - data, 3 GiB: the heap and every other private writable mapping. The four
#   tests that the profile runs at once take 12 GiB at most, which leaves 4 of
#   the runner's 16 to the rest: with 6 GiB each, four tests of one mutant
#   grew to 18.3 GiB together and took the runner down (run 52051569031). The
#   unmutated tests peak at 1.6 GiB, or 3.9 GiB for four at once. Not the
#   address space (--as): it also counts the malloc arenas each test thread
#   reserves without using, so it grows with the core count (converge: 2.8 GiB
#   with 4 test threads, 5.3 GiB with 20).
# - fsize, 1 GiB: the largest file a test process may write, its own output
#   included, which cargo-mutants sends straight into the mutant's log in
#   mutants.out. The tests write no file but the test vectors, under 200 kB,
#   and only when told to regenerate them.
# - core, 0: no core dump of a capped process (up to 3 GiB) on the disk.
# A test process past a cap dies: Rust aborts the process when an allocation
# is refused, and a write past fsize raises SIGXFSZ. The test then fails, and
# cargo-mutants counts the mutant caught: run so, each of the five
# mutants that killed runners was caught within 70 s.
# The baseline runs under the same caps, so tests that outgrow them fail it
# (exit 4 below) instead of having every mutant counted caught.
data_cap=$((3 << 30))
file_cap=$((1 << 30))
host=$(rustc -vV | sed -n 's/^host: //p') || host=
if [ -z "$host" ]; then
  echo "::error $title::rustc -vV did not name the host, so the test processes cannot be capped"
  exit 1
fi
caps=
case $host in
  *-linux-*)
    runner=${host^^}
    runner=CARGO_TARGET_${runner//[-.]/_}_RUNNER
    caps="prlimit --data=$data_cap --fsize=$file_cap --core=0 --"
    export "$runner=$caps"
    echo "== each test process runs under: $caps"
    ;;
  *) echo "== the test processes run uncapped: prlimit is Linux only, and the host is $host" ;;
esac

# sccache as rustc's wrapper, when it is installed (the helper says why).
# shellcheck source=ci/rustc-wrapper.sh
. "$ci_dir/rustc-wrapper.sh"

picked=("${crates[@]}" --no-shuffle --sharding round-robin --shard "$shard")
# The shard's mutants, numbered in the order the run below tests them (the
# same selection, unshuffled), folded on GitHub.
echo "::group::The mutants of shard $shard, in the order they are tested"
listed=0
cargo mutants --list "${picked[@]}" | awk '{ printf "%5d  %s\n", NR, $0 }' || listed=$?
echo "::endgroup::"
if [ "$listed" != 0 ]; then
  echo "::error $title::cargo-mutants could not list the mutants (exit $listed)"
  exit 1
fi

# Each mutant's time limit. cargo-mutants 27.1.0 (src/timeouts.rs) gives an
# explicit --timeout to the baseline's tests as well as to each mutant's, and
# ends the run with exit 4, as if they had failed, when the baseline's pass it:
# with a fixed 300 s, whose baselines tested for 143 to
# 295 s, a slower runner or a few more tests would have failed the shard. So
# no --timeout: the baseline's tests have no limit but <budget>, and each
# mutant's limit is their time times --timeout-multiplier, rounded up, at least
# --minimum-test-timeout (the log says "Auto-set test timeout to <n>s").
# - 2 times: a mutant's tests are its own crate's, and the engine crate's, the
#   slowest, take most of each shard's baseline, so an engine mutant may run its
#   tests about twice as slowly as unmutated before it counts as timed out. A
#   test that hangs ends sooner, by the profile's own limit.
# - at least 300 s, the earlier fixed limit: no mutant times out sooner on a
#   fast runner than it did then.
# Without debug information an engine mutant builds in 43 s instead of 55, on
# four cores; a panic still names its line.
# --caught and --unviable print those outcomes too, as each mutant ends, the
# way cargo-mutants prints the missed and timed-out ones.
# No colours, which GitHub's runs ask for: the signs looked for in the logs
# below have none.
status=0
CARGO_TERM_COLOR=never CARGO_PROFILE_TEST_DEBUG=false NEXTEST_PROFILE=mutants \
  "$tmo" --signal=INT "$budget" cargo mutants "${picked[@]}" --test-tool nextest \
  --timeout-multiplier 2 --minimum-test-timeout 300 --caught --unviable || status=$?

count() { # count <outcome>: the lines of mutants.out/<outcome>.txt, 0 when absent
  if [ -f "mutants.out/$1.txt" ]; then grep -c . "mutants.out/$1.txt" || true; else echo 0; fi
}
caught=$(count caught)
missed=$(count missed)
timeouts=$(count timeout)
unviable=$(count unviable)
counts="$caught caught, $missed missed, $timeouts timed out, $unviable unviable"
echo "== cargo-mutants shard $shard: $counts"
# The sign each cap leaves in a log of mutants.out/log/ (a mutant's, or the
# unmutated tree's baseline.log): past the data cap, Rust's "memory allocation
# of <n> bytes failed", printed before it aborts; past the file cap, SIGXFSZ,
# which nextest 0.9.154 gives by its number, "ABORT SIG 25 [   0.077s] ..."
# (checked with a toy crate).
mem_sign="memory allocation of [0-9]+ bytes failed"
file_sign="^ *ABORT SIG 25 \\["
# caught_with <sign>: how many of the caught mutants have a log with that sign:
# those whose log's first "*** " line names the mutant as caught.txt does (the
# logs of missed, timed-out and unviable mutants and the baseline's are not
# counted).
caught_with() {
  local log name n=0
  while IFS= read -r log; do
    name=$(awk '/^\*\*\* / { sub(/^\*\*\* /, ""); print; exit }' "$log")
    if [ -n "$name" ] && grep -qxF -- "$name" mutants.out/caught.txt 2> /dev/null; then
      n=$((n + 1))
    fi
  done < <(grep -lE -- "$1" mutants.out/log/*.log 2> /dev/null || true)
  echo "$n"
}
# Those stopped by a cap. Approximate both ways: Rust prints the same message
# for any refused allocation, cap or not, and a test process past a cap that
# fails some other way (a thread refused its stack, a library that handles the
# refusal) leaves no sign. A rising count means tests drifting toward a cap.
if [ -n "$caps" ]; then
  counts_capped="$(caught_with "$mem_sign|$file_sign") of the caught were stopped by a cap (memory or file size)"
  echo "== $counts_capped"
fi
# Those caught because a test ran past the profile's limit, which nextest
# reports as "     TIMEOUT [ 180.002s] ...": tests that hang, or only grew slow.
counts_slow="$(caught_with '^ *TIMEOUT \[') of the caught had a test run past its limit"
echo "== $counts_slow"
list() { # list <outcome> <heading>: print the mutants of that outcome, if any
  if [ -s "mutants.out/$1.txt" ]; then
    echo "== $2:"
    sed 's/^/  /' "mutants.out/$1.txt"
  fi
}
list missed "Surviving mutants (missed: the tests still pass with this change)"
list timeout "Mutants whose tests ran past their limit (timeout)"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### cargo-mutants shard $shard"
    echo
    echo "$counts (exit $status)${caps:+; $counts_capped}; $counts_slow."
    for o in missed timeout; do
      if [ -s "mutants.out/$o.txt" ]; then
        printf '\n%s:\n\n```\n' "$o"
        cat "mutants.out/$o.txt"
        printf '```\n'
      fi
    done
  } >> "$GITHUB_STEP_SUMMARY"
fi

case $status in
  0) echo "== every mutant of this shard was caught" ;;
  2 | 3)
    echo "::notice $title::$missed missed, $timeouts timed out; reported, not failing, until the backlog is cleared in phase 1"
    ;;
  # Never a time-out: the unmutated tree's tests have no limit but <budget>
  # (124 below). When the baseline's log carries a cap's sign, the message
  # names the cap: the tests have outgrown it, or one runs away unmutated.
  4)
    past=
    if [ -n "$caps" ]; then
      if grep -qE -- "$mem_sign" mutants.out/log/baseline.log 2> /dev/null; then
        past="the data cap ($((data_cap >> 30)) GiB)"
      fi
      if grep -qE -- "$file_sign" mutants.out/log/baseline.log 2> /dev/null; then
        past="${past:+$past and }the file-size cap ($((file_cap >> 30)) GiB)"
      fi
    fi
    echo "::error $title::the unmutated tree does not build or its tests fail (mutants.out/log/baseline.log)${past:+; a test process of the unmutated tree went past $past, set in ci/mutants.sh}"
    exit 1
    ;;
  124)
    # Nothing tested: the unmutated tree took the budget, or so much of it
    # that the first mutant used the rest (its build has no limit either).
    if [ "$((caught + missed + timeouts + unviable))" = 0 ]; then
      echo "::error $title::stopped after $budget before any mutant was tested: the unmutated tree's build and tests, which have no time limit but this budget, took it all, or all but what the first mutant used (mutants.out/log/)"
    else
      echo "::error $title::stopped after $budget, before the shard finished: lower the mutants of a shard in mutants.yml, or see the slow ones listed above"
    fi
    exit 1
    ;;
  *)
    echo "::error $title::cargo-mutants failed with exit $status"
    exit 1
    ;;
esac
