#!/usr/bin/env bash
# Makes a draft on GitHub from what packaging/release.py put together, for the
# tag that this run of release.yml was started by. A draft is seen only by those
# who may write to the repository; nothing here publishes one. It is refused
# when the tag has a release or a draft already, or names another commit by now,
# which is looked at once more at the end. Then too the draft's files are
# downloaded and compared with what was sent.
# Needs gh, with GH_TOKEN, and what GitHub sets for a job: GITHUB_REPOSITORY,
# GITHUB_REF and GITHUB_SHA. Tested by ci/test-release.py, on a stand-in for gh.
# Usage: packaging/draft-release.sh DIR
set -euo pipefail
[ $# -eq 1 ] || { sed -n '/^# Usage/ s/^# //p' "$0" >&2; exit 2; }
fail() { echo "draft-release.sh: $*" >&2; exit 1; }
cd -- "$1"
export GH_REPO=$GITHUB_REPOSITORY
[[ $GITHUB_REF == refs/tags/v* ]] || fail "$GITHUB_REF is not a version's tag"
tag=${GITHUB_REF#refs/tags/}
same_commit() {
  local commit
  commit=$(gh api "repos/$GH_REPO/commits/tags/$tag" --jq .sha)
  [ "$commit" = "$GITHUB_SHA" ] || fail "$tag is $commit now, and $GITHUB_SHA was built${1-}"
}
same_commit
releases=$(gh api --paginate "repos/$GH_REPO/releases?per_page=100" --jq '.[].tag_name')
if grep -qxF -- "$tag" <<< "$releases"; then
  fail "$tag has a release or a draft already; delete a draft by hand before this job runs again"
fi
kind=()
[ ! -e prerelease ] || kind=(--prerelease)
# Without --target: with one, GitHub refuses a job's token once a workflow on the
# main branch differs from the commit's.
gh release create "$tag" --draft --verify-tag "${kind[@]}" \
  --title "LicketySync ${tag#v}" --notes-file notes.md files/*
back=$(mktemp -d)
trap 'rm -rf -- "$back"' EXIT
gh release download "$tag" --dir "$back"
diff -r files "$back" || fail "the draft does not hold the files that were sent; delete it"
same_commit "; delete the draft"
echo "draft-release.sh: a draft of $tag with $(find files -type f | wc -l) files"
