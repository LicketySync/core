#!/usr/bin/env python3
"""Puts the package repository that sign_repository.py signed on the web, by
pushing it to the branch that GitHub Pages serves (CONTRIBUTING.md, "The package
repository"). Run it from a checkout of the newest version's tag, whose
packaging/repository-keys it is checked with.
Usage: python3 -I packaging/publish_repository.py REMOTE DIR
REMOTE is the git repository, and DIR what sign_repository.py made. The branch
main there gets one commit with exactly these files and no history, which would
keep every old package. Refuses to go back: to an older version, or to a list
signed before the one that is there. Can be run again after a failure."""

import datetime
import os
import shutil
import sys
import tempfile

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, "packaging"))
import sign_repository  # noqa: E402
from release import REPOSITORY_PUBLIC as PUBLIC  # noqa: E402
from sign_release import run, write  # noqa: E402

HOST = "packages.licketysync.com"
# What GitHub Pages wants beside the packages: the name it serves, and that it
# hands out the files as they are.
PAGES = {
    "CNAME": f"{HOST}\n",
    ".nojekyll": "",
    "index.html": "<!doctype html>\n<title>LicketySync's packages</title>\n"
    '<p>apt and dnf take LicketySync\'s updates from here. To install it, see <a href="https://licketysync.com">licketysync.com</a>.\n',
}


def publish(top, remote, directory):
    if remote.startswith("-"):
        sys.exit(f"not a repository: {remote}")
    public = os.path.join(top, PUBLIC)
    (newest, *before), signed, until = sign_repository.check(public, directory)
    with tempfile.TemporaryDirectory(dir=os.path.dirname(directory)) as work:

        def git(*words):
            # What git or ssh warns of is no answer, and goes to the terminal.
            return run("git", "-C", work, *words, errors=None).strip()

        git("init", "--quiet", "--initial-branch", "main")
        # Nothing of the person's settings for git may leave a file out or change it.
        write("* -text -filter -ident\n", work, ".git", "info", "attributes")
        there = git("ls-remote", remote, "refs/heads/main").split("\t")[0]
        if there:
            git("fetch", "--quiet", "--depth", "1", remote, there)
            git("checkout", "--quiet", "--detach", there)
            offered, last = look(public, work)
            # A list from the future is one that apt refuses, so any may replace it.
            ahead = offered and last > datetime.datetime.now(datetime.UTC)
            if offered and (sign_repository.order(newest) < sign_repository.order(offered) or (signed < last and not ahead)):
                sys.exit(f"{offered}, signed {last}, is there already: {newest}, signed {signed}, would take people back")
            print(f"There now: {offered or 'no packages'}" + (f", signed {last}" if offered else ""))
            git("checkout", "--quiet", "--orphan", "next")
            git("rm", "-r", "--quiet", "--force", "--ignore-unmatch", ".")
        shutil.copytree(directory, work, dirs_exist_ok=True)
        for name, text in PAGES.items():
            write(text, work, name)
        git("add", "--all", "--force")
        git("commit", "--quiet", "--message", f"LicketySync {newest}")
        print(f"To {remote}: LicketySync {', '.join([newest, *before])}, valid until {until:%d %B %Y}")
        if input("Type the newest version to publish this: ").strip() != newest:
            sys.exit("not published")
        # Fails if somebody else pushed meanwhile.
        git("push", "--quiet", f"--force-with-lease=refs/heads/main:{there}", remote, "HEAD:refs/heads/main")
        if git("ls-remote", remote, "refs/heads/main").split("\t")[0] != git("rev-parse", "HEAD"):
            sys.exit(f"{remote} does not have it: run this again")
    print(f"Published. In some minutes, try it on a computer that has LicketySync: https://{HOST}")


def look(public, work):
    """The newest version that is offered there and when that was signed. What
    somebody else signed or changed stops this: CONTRIBUTING.md says what to do."""
    if not os.path.isdir(os.path.join(work, "deb")):
        return None, None
    with tempfile.TemporaryDirectory(dir=work) as copy:
        for name in "deb", "rpm":
            os.rename(os.path.join(work, name), os.path.join(copy, name))
        versions, signed, _ = sign_repository.check(public, copy, published=True)
    return versions[0], signed


def main(words):
    match words:
        case [remote, directory]:
            publish(TOP, remote, os.path.abspath(directory))
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
