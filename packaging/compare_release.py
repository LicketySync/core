#!/usr/bin/env python3
"""Builds a version once more, on a computer that GitHub has nothing to do with,
and compares every file with the draft's (CONTRIBUTING.md, "Making a release").
Run it from a checkout of the version's tag that came from the person's own
clone, never from the draft. No secret key belongs on this computer: it runs
what is built. Needs what packaging/linux/in-container.sh needs, and nfpm.
Usage: python3 -I packaging/compare_release.py VERSION DRAFT OUT [JOBS]
  DRAFT  a directory with all files of the draft on GitHub
  OUT    a new directory for sign_release.py: the files that were built here,
         and COMPARED, the list of them. There only if all of them are the
         same as the draft's
  JOBS   how many programs are built at a time; else 1"""

import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, "packaging"))
import release  # noqa: E402
import sign_release  # noqa: E402


def git(top, *words, may_fail=False):
    done = subprocess.run(["git", "-C", top, *words], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if done.returncode and not may_fail:
        sys.exit(f"git {words[0]} failed: {done.stderr}")
    return done.stdout.strip()


def tagged_commit(top, version):
    """The commit of this checkout, which has to be the version's, unchanged."""
    if version != release.workspace_version(top):
        sys.exit(f"this checkout is version {release.workspace_version(top)}, not {version}")
    commit = git(top, "rev-parse", "HEAD")
    if git(top, "rev-parse", f"refs/tags/v{version}^{{commit}}") != commit:
        sys.exit(f"check out v{version} first: this checkout is {commit}")
    if changed := git(top, "status", "--porcelain"):
        sys.exit(f"this checkout is not as it was committed:\n{changed}")
    return commit


def last_version(top, version):
    """The tag of the version before this one and its commit, or none and "none".
    Anybody who may write to the repository can add a tag, so sign_release.py
    asks whether that commit was signed."""
    words = "describe", "--tags", "--abbrev=0", "--match", "v*", "--exclude", f"v{version}", "HEAD"
    if not (tag := git(top, *words, may_fail=True)):
        return None, "none"
    return tag, git(top, "rev-parse", f"refs/tags/{tag}^{{commit}}")


def check_tools(top):
    """Stops before an hour of building if a program is missing."""
    with open(os.path.join(top, "ci/pins.env"), encoding="utf-8") as file:
        nfpm = re.search(r"^NFPM=(.*)$", file.read(), re.M)[1]
    for tool in "docker", "readelf", "nfpm":
        if not shutil.which(tool):
            sys.exit(f"{tool} is not on this computer")
    if not re.search(rf"^GitVersion: *{re.escape(nfpm)}$", sign_release.run("nfpm", "--version"), re.M):
        sys.exit(f"nfpm {nfpm} is needed: ci/nfpm-install.sh ~/.local/bin")


def build(top, work, version, jobs):
    """What release.yml builds, the same way, each artifact in a directory."""
    # It would stand in for the commit's time.
    env = {name: value for name, value in os.environ.items() if name != "SOURCE_DATE_EPOCH"}

    def run(log, *words):
        with open(os.path.join(work, f"{log}.log"), "a", encoding="utf-8") as file:
            if subprocess.run(words, cwd=top, env=env, stdout=file, stderr=subprocess.STDOUT).returncode:
                sys.exit(f"{words[0]} failed: {file.name}")

    container = "packaging/linux/in-container.sh"
    built = os.path.join(work, "built")
    page, parts = os.path.join(work, "page"), os.path.join(built, "parts")
    os.mkdir(built)
    run("page", container, "--page-only", page)
    run("parts", container, "--parts-only", parts)
    files = release.expected(version)

    def one(target):
        program, artifact = os.path.join(work, target), f"licketysync-{target}"
        names = [name for where, name in files if where == artifact]
        run(target, container, "--page", page, "--target", target, "--auditable", program)
        release.check_parts(os.path.join(program, "licketysync"), os.path.join(parts, f"{artifact}.cdx.json"))
        os.mkdir(os.path.join(built, artifact))
        for name in names:
            if name.endswith(".tar.gz"):
                run(target, "packaging/linux/archive.sh", program, os.path.join(built, artifact, name))
        if any(name.endswith(".deb") for name in names):
            packages = os.path.join(work, f"{target}-packages")
            run(target, "packaging/linux/packages.sh", "--glibc", "2.34", program, packages)
            for name in os.listdir(packages):
                os.rename(os.path.join(packages, name), os.path.join(built, artifact, name))

    pool = concurrent.futures.ThreadPoolExecutor(jobs)
    try:
        for done in concurrent.futures.as_completed([pool.submit(one, target) for target in release.COMPUTERS]):
            done.result()
    finally:
        pool.shutdown(cancel_futures=True)  # what has not begun after a failure, or Ctrl-C, never does
    return built


def compare(top, version, draft, out, jobs):
    commit = tagged_commit(top, version)
    names = {name for name, _ in release.expected(version).values()} | {release.BUILD_SUMS}
    sign_release.exactly(draft, names)
    if os.path.lexists(out):
        sys.exit(f"{out} is there already")
    check_tools(top)
    tag, since = last_version(top, version)
    print(f"LicketySync {version}, commit {commit}")
    if tag:
        log = git(top, "log", "--oneline", "--no-decorate", f"{since}..HEAD").split("\n")
        print(f"New since {tag}, commit {since}: {len([line for line in log if line])}")
        print("(If that version was never signed: stop, delete its tag here and in your clone, and begin again.)")
        # A control character in a commit's subject could hide lines on the terminal.
        print("\n".join(line if line.isprintable() else ascii(line) for line in log), flush=True)
    else:
        print("The first version: no commit is listed.", flush=True)
    os.makedirs(os.path.join(top, "target"), exist_ok=True)
    work = tempfile.mkdtemp(prefix="compare.", dir=os.path.join(top, "target"))
    print(f"Building in {work}", flush=True)
    built = build(top, work, version, jobs)
    release.gather(top, built, os.path.join(work, "release"), f"refs/tags/v{version}", commit)
    ours = os.path.join(work, "release", "files")
    sums = {name: sign_release.digest(ours, name) for name in names}
    if other := sorted(name for name in names if sign_release.digest(draft, name) != sums[name]):
        sys.exit(f"NOT THE SAME, do not sign: {', '.join(other)}\nThe files built here are kept in {ours}")
    text = sign_release.compared_text(version, commit, sums, since)
    shutil.copytree(ours, out)
    sign_release.write(text, out, sign_release.LIST)
    shutil.rmtree(work)
    print(f"All {len(names)} files are the same: {out}\nThe code to type when signing: {sign_release.code(text)}")


def main(words):
    match words:
        case [version, draft, out]:
            compare(TOP, version, draft, out, 1)
        case [version, draft, out, jobs] if jobs.isdecimal() and int(jobs) > 0:
            compare(TOP, version, draft, out, int(jobs))
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
