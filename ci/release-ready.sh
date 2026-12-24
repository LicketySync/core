#!/usr/bin/env bash
# Refuses a release of version 1.0 or later while CI is still reduced: until
# 1.0 some workflows run daily instead of on every push, and each says so in a
# comment with the marker REDUCED-CI. Run by .github/workflows/release.yml's
# first job, which every other job there needs; tested by
# ci/test-release-ready.sh.
# Usage: ci/release-ready.sh <git ref> [workflow directory] (defaults to this
# repository's .github/workflows, not the current directory). A ref that is no
# tag (a run by hand from a branch, which publishes nothing) and a v0 tag
# (v0.x) pass. Any other tag passes only when no workflow but release.yml
# contains the marker, so a tag it cannot read as v0 counts as 1.0 or later.
# Exit 1 when refused, or when the directory holds no other workflow or one
# cannot be read; exit 2 on a ref that is not a full one (refs/...).
set -euo pipefail
ref=${1:?usage: ci/release-ready.sh <git ref> [workflow directory]}
dir=${2:-$(dirname "$0")/../.github/workflows}
case $ref in
  refs/tags/v0.*) echo "release-ready: ok (a version before 1.0)"; exit 0 ;;
  refs/tags/*) ;;
  refs/*) echo "release-ready: ok (not a tag)"; exit 0 ;;
  *) echo "not a full git ref: $ref" >&2; exit 2 ;;
esac

shopt -s nullglob
files=()
for f in "$dir"/*.yml "$dir"/*.yaml; do
  [ "${f##*/}" = release.yml ] || files+=("$f")
done
if [ ${#files[@]} -eq 0 ]; then
  echo "no workflow but release.yml in $dir" >&2
  exit 1
fi
# Finding nothing (exit 1) is an answer; anything else, such as an unreadable
# file (exit 2), stops the check.
found=$(grep -nHF REDUCED-CI -- "${files[@]}") || [ $? -eq 1 ]
if [ -n "$found" ]; then
  printf '%s\n' "$found" >&2
  echo "${ref#refs/tags/} is not a v0.x version, and the workflows above still run on the reduced schedule. Restore their push triggers, as each comment says, delete the comments, and tag that commit." >&2
  exit 1
fi
echo "release-ready: ok"
