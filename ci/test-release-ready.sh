#!/usr/bin/env bash
# Tests for ci/release-ready.sh. Each case is a git ref and a workflow
# directory made in a temporary directory; the expected exit code is the
# assertion, and each name says the result. The last cases check that
# release.yml runs the script before anything else. Run by gate.sh and CI.
# Exit 1 if any case fails.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
case_() { # case_ <name> <expected exit> <ref> <workflow directory>
  local rc=0
  "$here/release-ready.sh" "$3" "$4" > "$tmp/out" 2>&1 || rc=$?
  if [ "$rc" = "$2" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: exit $rc, expected $2"
    cat "$tmp/out"
    fails=$((fails + 1))
  fi
}
mkdir "$tmp/reduced" "$tmp/yaml" "$tmp/full" "$tmp/alone" "$tmp/broken"
for d in reduced yaml full alone broken; do
  printf '# the REDUCED-CI check\non: push\n' > "$tmp/$d/release.yml"
done
printf 'on: push\n' | tee "$tmp/reduced/a.yml" "$tmp/yaml/a.yml" "$tmp/full/a.yml" > "$tmp/broken/a.yml"
printf '# REDUCED-CI: daily\non: workflow_dispatch\n' | tee "$tmp/reduced/ci.yml" > "$tmp/yaml/ci.yaml"
ln -s missing "$tmp/broken/ci.yml"

for tag in v1.0.0 v1.0.0-rc.1 v1 v1.2.3 v2.0.0 v10.0.0; do
  case_ "refused: $tag while CI is reduced"            1 "refs/tags/$tag" "$tmp/reduced"
  case_ "passes: $tag with every trigger restored"     0 "refs/tags/$tag" "$tmp/full"
done
for tag in v0.1.0 v0.10.0 v0.99.0-rc.1; do
  case_ "passes: $tag while CI is reduced"             0 "refs/tags/$tag" "$tmp/reduced"
done
case_ "refused: a tag that is no version"              1 refs/tags/vnext "$tmp/reduced"
case_ "refused: v01.0.0, which is not v0.x"            1 refs/tags/v01.0.0 "$tmp/reduced"
case_ "refused: the marker in a .yaml workflow"        1 refs/tags/v1.0.0 "$tmp/yaml"
case_ "passes: a branch, run by hand"                  0 refs/heads/main "$tmp/reduced"
case_ "passes: a branch named like a tag"              0 refs/heads/v1.0.0 "$tmp/reduced"
case_ "refused: no workflow but release.yml"           1 refs/tags/v1.0.0 "$tmp/alone"
case_ "refused: a workflow that cannot be read"        1 refs/tags/v1.0.0 "$tmp/broken"
case_ "error: a short ref"                             2 v1.0.0 "$tmp/full"
rc=0
"$here/release-ready.sh" > "$tmp/out" 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then echo "ok   error: no ref"; else echo "FAIL error: no ref: exit 0"; fails=$((fails + 1)); fi

# release.yml: the job `ready` runs the script, with nothing that skips it or
# ignores its failure, and every other job needs another job and has no
# condition that runs it after a failure, so all of them wait for it.
if out=$(awk '
  /^jobs:/ { jobs = 1; next }
  jobs && /^  [A-Za-z0-9_-]+:/ { job = $1; sub(/:$/, "", job); order[++n] = job; next }
  job == "ready" && /^      - run: ci\/release-ready\.sh "\$GITHUB_REF"$/ { runs = 1 }
  job != "" && /^    needs: / { needs[job] = $2 }
  /^ *#/ { next }
  job == "ready" && /^ +(- )?(if|continue-on-error):/ { print "ready has a condition or ignores a failure: " $0; bad = 1 }
  job != "" && /(always|failure|cancelled)\(\)/ { print job " can run after a job it needs failed"; bad = 1 }
  END {
    if (order[1] != "ready" || !runs || ("ready" in needs)) { print "the first job must be ready, which runs ci/release-ready.sh"; bad = 1 }
    if (n < 2) { print "no job after ready was read"; bad = 1 }
    for (i = 2; i <= n; i++) if (!(order[i] in needs)) { print order[i] " needs no job"; bad = 1 }
    exit bad
  }' "$here/../.github/workflows/release.yml"); then
  echo "ok   release.yml runs the check before every other job"
else
  echo "FAIL release.yml does not run the check before every other job:"
  printf '%s\n' "$out"
  fails=$((fails + 1))
fi
if [ "$fails" -ne 0 ]; then
  echo "$fails cases failed"
  exit 1
fi
echo "test-release-ready: ok"
