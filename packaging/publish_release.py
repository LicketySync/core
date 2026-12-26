#!/usr/bin/env python3
"""Puts what sign_release.py signed into the draft on GitHub, and publishes it
(CONTRIBUTING.md, "Making a release"). Run it from a checkout of the version's
tag in the person's own clone, whose packaging/release-keys the signatures are
checked with. Needs gh, signed in as an administrator of the repository, and
minisign 2 (ci/minisign-install.sh).
Usage: python3 -I packaging/publish_release.py upload VERSION SIGNED
       python3 -I packaging/publish_release.py publish VERSION SIGNED
SIGNED is the directory that sign_release.py made.
upload   replaces the draft's .rpm files with the signed ones, adds SHA256SUMS
         and its signatures, and sets the notes anew. Refuses a draft that holds
         anything but the files that were signed
publish  asks once, then publishes the draft, which can never be changed again
Both look at the tag on GitHub, download the whole draft afterwards and compare
it with SIGNED. Both can be run again after a failure."""

import json
import os
import re
import sys
import tempfile

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, "packaging"))
import compare_release  # noqa: E402
import release  # noqa: E402
import sign_release  # noqa: E402
from sign_release import SUMS, run  # noqa: E402

REPOSITORY = "licketysync/core"
FIELDS = "tag_name, draft, prerelease, immutable, assets: [.assets[] | {id, name, state}]"


def gh(*words, **how):
    return run("gh", *words, env={**os.environ, "GH_REPO": REPOSITORY}, **how)


def api(path, *words, **how):
    return gh("api", *words, f"repos/{REPOSITORY}/{path}", **how)


def the_release(tag):
    """What GitHub says of the one release or draft for this tag."""
    said = api("releases?per_page=100", "--paginate", "--jq", f".[] | {{{FIELDS}}} | tojson")
    found = [it for it in map(json.loads, said.splitlines()) if it["tag_name"] == tag]
    if len(found) != 1:
        sys.exit(f"GitHub has {len(found)} releases and drafts for {tag}, and one is needed")
    return found[0]


def check_tag(tag, commit):
    # Publishing a draft without its tag would make the tag, at another commit.
    if (there := api(f"commits/tags/{tag}", "--jq", ".sha").strip()) != commit:
        sys.exit(f"{tag} is {there} on GitHub, not {commit}")


def ready(top, version, signed):
    """The commit and the names of the files, after all that can be looked at first."""
    commit = compare_release.tagged_commit(top, version)
    release.check_keys(top, f"refs/tags/v{version}")
    if sign_release.check(os.path.join(top, release.PUBLIC), signed)[:2] != (version, commit):
        sys.exit(f"{signed} is another version")
    names = {name for name, _ in release.expected(version).values()} | {release.BUILD_SUMS}
    names |= {SUMS, *(SUMS + suffix for _, _, suffix, _ in sign_release.MINISIGN)}
    sign_release.exactly(signed, names)
    check_tag(f"v{version}", commit)
    # When it is off, GitHub says so or "Not Found", as to somebody who may not ask.
    said = api("immutable-releases", may_fail=True)
    if not re.search(r'"enabled": *true', said):
        sys.exit(
            "a published release could still be changed. As an administrator, turn on immutable releases at\n"
            f"https://github.com/{REPOSITORY}/settings, under Releases. GitHub said: {said.strip()}"
        )
    return commit, names


def download(tag, directory):
    gh("release", "download", tag, "--dir", directory)


def check_whole(tag, signed, names):
    with tempfile.TemporaryDirectory() as back:
        download(tag, back)
        sign_release.exactly(back, names)
        if other := sorted(it for it in names if sign_release.digest(back, it) != sign_release.digest(signed, it)):
            sys.exit(f"GitHub does not have what was signed: {', '.join(other)}")


def upload(top, version, signed):
    commit, names = ready(top, version, signed)
    tag = f"v{version}"
    rpms = {name for name in names if name.endswith(".rpm")}
    ours = {name for name in names if name.startswith(SUMS)}
    draft = the_release(tag)
    if not draft["draft"]:
        sys.exit(f"{tag} is published already")
    # gh deletes a file before it uploads another in its place, so what goes up
    # here may be missing, or there in part, after an upload that was cut off.
    whole = {it["name"] for it in draft["assets"] if it["state"] == "uploaded"}
    parts = [it for it in draft["assets"] if it["state"] != "uploaded"]
    there = whole | {it["name"] for it in parts}
    if odd := sorted((there - names) | (names - rpms - ours - whole)):
        sys.exit(f"missing from the draft, or no file of a release: {', '.join(odd)}")
    with tempfile.TemporaryDirectory() as work:
        for it in parts:
            api(f"releases/assets/{it['id']}", "--method", "DELETE")
        have = os.path.join(work, "draft")
        download(tag, have)
        sign_release.exactly(have, whole)
        for name in sorted(whole - ours):
            look = sign_release.without_signature if name in rpms else sign_release.digest
            if look(os.path.join(have, name)) != look(os.path.join(signed, name)):
                sys.exit(f"{name} in the draft is not what was compared and signed")
        notes = os.path.join(work, "notes.md")
        sign_release.write(release.full_notes(top, version, f"refs/tags/{tag}", commit), notes)
        gh("release", "upload", tag, "--clobber", *(os.path.join(signed, name) for name in sorted(rpms | ours)))
        # The notes and the rest can be changed by whoever can write to the repository.
        test = str(release.is_test_version(version)).lower()
        title = f"LicketySync {version}"
        edit(tag, "--draft", f"--prerelease={test}", "--title", title, "--notes-file", notes)
    check_whole(tag, signed, names)
    print(f"The draft of {version} has the signed files. Install it now from the draft, on another computer:")
    print("  sign_release.py check there says whether what was downloaded is what was signed.")
    print("When it works: packaging/publish_release.py publish")


def edit(tag, *words):
    gh("release", "edit", tag, "--tag", tag, "--verify-tag", *words)  # the second looks only with the first


def publish(top, version, signed):
    commit, names = ready(top, version, signed)
    tag, test = f"v{version}", release.is_test_version(version)
    draft = the_release(tag)
    if draft["draft"]:
        if draft["prerelease"] != test:
            sys.exit("the draft's mark as a test version is wrong: upload again")
        check_whole(tag, signed, names)
        print(f"LicketySync {version}, commit {commit}\n{gh('release', 'view', tag)}")
        print("No file of it can be changed once it is published.")
        if input("Type the version to publish it: ").strip() != version:
            sys.exit("not published")
        # Once more, as the question may have stood there for long.
        check_whole(tag, signed, names)
        check_tag(tag, commit)
    try:
        if draft["draft"]:
            edit(tag, "--draft=false")
        check_tag(tag, commit)
        now = the_release(tag)
        if now["draft"] or not now["immutable"] or now["prerelease"] != test:
            sys.exit(f"GitHub says of the release: {now}")
        check_whole(tag, signed, names)
    except sign_release.ProgramFailed as error:
        sys.exit(f"{error}\n{version} may be public or not: GitHub could not be asked. Run this again.")
    except SystemExit as error:
        sys.exit(f"{error}\nPUBLISHED, BUT NOT AS IT SHOULD BE. Run this again; if it says the same, delete the release.")
    print(f"Published and checked: https://github.com/{REPOSITORY}/releases/tag/{tag}")


def main(words):
    match words:
        case ["upload", version, signed]:
            upload(TOP, version, signed)
        case ["publish", version, signed]:
            publish(TOP, version, signed)
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
