#!/usr/bin/env python3
"""What packaging/release.py and packaging/draft-release.sh promise: a release
has exactly its files, its parts lists name what is in the programs, a test
version is marked as one, and what is made on GitHub is a draft, whole, of the
commit that was built. gh is a stand-in and nothing leaves this computer. Run by
gate.sh and CI. Usage: python3 -I ci/test-release.py"""

import contextlib
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest import mock

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, "packaging"))
sys.dont_write_bytecode = True
import release  # noqa: E402

# A gh that has the releases in $STATE/tags and the files of drafts in
# $STATE/draft, and writes down what it is told. CHANGE is run after an upload.
GH = """#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$STATE/said"
[ "$GH_REPO" = o/r ]
case "$*" in
  "api repos/o/r/commits/tags/v0.1.0 --jq .sha")
    if [ -e "$STATE/draft" ]; then echo "${LATER-$TAGGED}"; else echo "$TAGGED"; fi ;;
  "api --paginate repos/o/r/releases?per_page=100 --jq .[].tag_name") cat "$STATE/tags" ;;
  "release create v0.1.0 "*) mkdir "$STATE/draft"; for it; do [[ $it != files/* ]] || cp "$it" "$STATE/draft/"; done
    eval "${CHANGE-}" ;;
  "release download v0.1.0 --dir "*) cp "$STATE"/draft/* "$5" ;;
  *) echo "a stand-in gh: $*" >&2; exit 1 ;;
esac
"""


def program(crates, bits=64, section=b".dep-v0"):
    """The least that is an ELF file with cargo auditable's section."""
    listed = json.dumps({"packages": [{"name": n, "version": v} for n, v in crates]}).encode()
    data = zlib.compress(listed)
    names = b"\0" + section + b"\0.shstrtab\0"
    word, head, entry = ("Q", 64, 64) if bits == 64 else ("I", 52, 40)
    at = head + len(data) + len(names)
    header = bytes([*b"\x7fELF", bits // 32, 1, 1]).ljust(16, b"\0")
    header += struct.pack(f"<HHI3{word}I6H", 3, 62, 1, 0, 0, at, 0, head, 0, 0, entry, 3, 2)
    # name, type, flags, address, offset, size, link, info, alignment, entry size
    table = b"".join(
        struct.pack(f"<II4{word}II2{word}", *it)
        for it in (
            (0,) * 10,
            (1, 1, 0, 0, head, len(data), 0, 0, 1, 0),
            (len(section) + 2, 3, 0, 0, head + len(data), len(names), 0, 0, 1, 0),
        )
    )
    return header + data + names + table


def parts_list(*crates):
    first, *rest = [{"name": n, "version": v} for n, v in crates]
    return json.dumps({"bomFormat": "CycloneDX", "metadata": {"component": first}, "components": rest})


class Release(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.top = directory.name
        self.version("0.1.0")
        self.write("docs/releases/0.1.0.md", "What is missing: much.\n")

    def path(self, *names):
        return os.path.join(self.top, *names)

    def write(self, name, content):
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "wb") as file:
            file.write(content if isinstance(content, bytes) else content.encode())
        return self.path(name)

    def read(self, *names):
        with open(self.path(*names), encoding="utf-8") as file:
            return file.read()

    def version(self, version, page=None):
        self.write("Cargo.toml", f'[workspace.package]\nversion = "{version}"\n')
        self.write("ui/Cargo.toml", f'[workspace]\n[package]\nversion = "{page or version}"\n')

    def built(self, version):
        for name in release.expected(version):
            self.write("/".join(("built", *name)), f"it is {name[1]}")

    def refused(self, why, function, *arguments):
        with self.assertRaisesRegex(SystemExit, why):
            function(*arguments)

    def quietly(self, function, *arguments):
        with contextlib.redirect_stdout(io.StringIO()):
            function(*arguments)

    def gather(self, ref="refs/tags/v0.1.0"):
        self.quietly(release.gather, self.top, self.path("built"), self.path("out"), ref, "c0ffee")

    def test_a_tag_needs_its_version_and_its_notes(self):
        notes = lambda ref: release.notes_for(self.top, "0.1.0", ref)  # noqa: E731
        self.assertEqual(notes("refs/tags/v0.1.0"), "What is missing: much.\n")
        self.assertIn("Not a release", notes("refs/heads/v0.1.0"))
        for ref in "refs/tags/v0.1.1", "refs/tags/0.1.0", "refs/tags/v0.1.0-rc.1":
            self.refused("is not the tag of version 0.1.0", notes, ref)
        self.refused("not a full git ref", notes, "v0.1.0")
        self.write("docs/releases/0.1.0.md", " \n")
        self.refused("does not say what is in", notes, "refs/tags/v0.1.0")
        os.remove(self.path("docs/releases/0.1.0.md"))
        self.refused("does not say what is in", notes, "refs/tags/v0.1.0")

    def test_a_tag_needs_the_public_keys(self):
        for public, names in (release.PUBLIC, release.KEYS), (release.REPOSITORY_PUBLIC, release.REPOSITORY_KEYS):
            for name in names:
                self.refused(f"{public}/{name} is missing", release.check_keys, self.top, "refs/tags/v0.1.0")
                self.write(f"{public}/{name}", "")
        release.check_keys(self.top, "refs/tags/v0.1.0")
        release.check_keys(self.path("elsewhere"), "refs/heads/main")
        with mock.patch.object(release, "TOP", self.top):
            self.quietly(release.main, ["ready", "refs/tags/v0.1.0"])
            os.remove(self.path(release.PUBLIC, release.KEYS[2]))
            self.refused("licketysync.asc is missing", release.main, ["ready", "refs/tags/v0.1.0"])

    def test_the_program_and_the_page_have_one_plain_version(self):
        self.assertEqual(release.workspace_version(self.top), "0.1.0")
        self.version("0.1.0", "0.1.1")
        self.refused("different versions", release.workspace_version, self.top)
        for version in "1.0", "1.0.0-RC~1", "1.0.0+x", "../1.0.0":
            self.version(version)
            self.refused("not a version that can be released", release.workspace_version, self.top)

    def test_this_repository_can_be_tried(self):
        release.notes_for(TOP, release.workspace_version(TOP), "refs/heads/main")

    def test_a_parts_list_has_exactly_the_crates_of_the_program(self):
        crates = ("licketysync-cli", "0.1.0"), ("aws-lc-sys", "0.30.0")
        for bits in 32, 64:
            it = self.write("program", program(crates, bits))
            self.quietly(release.check_parts, it, self.write("list", parts_list(*crates)))
            for odd, other in (
                ("aws-lc-sys', '0.30.0", crates[:1]),
                ("aws-lc-sys', '0.30.1", (crates[0], ("aws-lc-sys", "0.30.1"))),
                ("cc', '1.0.0", (*crates, ("cc", "1.0.0"))),
            ):
                self.refused(f"not both in .*{odd}", release.check_parts, it, self.write("list", parts_list(*other)))
        self.refused("not built with cargo auditable", release.crates_in, self.write("p", program(crates, 64, b".other")))
        self.refused("not a program for Linux", release.crates_in, self.write("p", "#!/bin/sh"))
        self.refused("not a parts list", release.crates_listed, self.write("list", "{}"))

    def test_a_release_has_its_files_and_their_checksums(self):
        self.built("0.1.0")
        self.gather()
        names = {it[0] for it in release.expected("0.1.0").values()}
        self.assertEqual(set(os.listdir(self.path("out/files"))), names | {release.BUILD_SUMS})
        self.assertIn("licketysync_0.1.0-1_armhf.deb", names)
        self.assertIn("licketysync-0.1.0-1.armv7hl.rpm", names)
        self.assertIn("licketysync-aarch64-unknown-linux-musl.tar.gz", names)
        self.assertIn("licketysync-page.cdx.json", names)
        self.assertEqual(len(names), 15)
        sums = dict(reversed(line.split("  ")) for line in self.read("out/files", release.BUILD_SUMS).splitlines())
        self.assertEqual(sums.keys(), names)
        for (_, built), (released, _) in release.expected("0.1.0").items():
            self.assertEqual(self.read("out/files", released), f"it is {built}")
        for name, digest in sums.items():
            self.assertEqual(digest, hashlib.sha256(self.read("out/files", name).encode()).hexdigest())
        self.refused("File exists", self.gather_again)

    def gather_again(self):
        try:
            self.gather()
        except FileExistsError as error:
            sys.exit(str(error))

    def test_a_missing_or_an_odd_file_stops_a_release(self):
        self.built("0.1.0")
        name = "licketysync-page.cdx.json"
        os.rename(self.path("built/parts", name), self.path("kept"))
        self.refused(f"missing from .*: parts/{name}", self.gather)
        os.symlink(self.path("kept"), self.path("built/parts", name))
        self.refused(f"not a file of a release: parts/{name}", self.gather)
        os.remove(self.path("built/parts", name))
        os.rename(self.path("kept"), self.path("built/parts", name))
        # Also one with a right name that another job hands on.
        gnu, musl = "licketysync-x86_64-unknown-linux-gnu", "licketysync-x86_64-unknown-linux-musl"
        for odd in f"{gnu}/licketysync_0.0.9-1_amd64.deb", f"{gnu}/{musl}.tar.gz", f"licketysync-x/{musl}.tar.gz":
            self.write(f"built/{odd}", "")
            self.refused(f"not a file of a release: {odd}", self.gather)
            os.remove(self.path("built", odd))
        self.refused("not a file of a release: licketysync-x/", self.gather)
        os.rmdir(self.path("built/licketysync-x"))
        self.write(f"built/{musl}.tar.gz", "")
        self.refused(f"not an artifact: {musl}", self.gather)
        self.assertFalse(os.path.exists(self.path("out")))

    def test_the_program_warns_in_the_same_words(self):
        with open(os.path.join(TOP, "crates/api/src/texts.rs"), encoding="utf-8") as texts:
            self.assertIn(release.WARNING.strip("*"), texts.read())

    def test_a_test_version_says_so_and_1_0_does_not(self):
        for version, test in {"0.1.0": True, "1.0.0-rc.1": True, "1.0.0": False, "10.0.0": False}.items():
            with self.subTest(version):
                self.version(version)
                self.write(f"docs/releases/{version}.md", "News.")
                self.built(version)
                self.gather(f"refs/tags/v{version}")
                notes = self.read("out/notes.md")
                self.assertEqual(notes.startswith(release.WARNING + "\n\nNews.\n"), test)
                self.assertEqual(notes.startswith("News.\n"), not test)
                self.assertEqual(os.path.exists(self.path("out/prerelease")), test)
                self.assertIn(f"| `licketysync_{version}-1_arm64.deb` | Debian, Ubuntu and the like, 64-bit ARM |", notes)
                self.assertIn("Built from commit c0ffee.\n", notes)
                self.assertNotIn("~", "".join(os.listdir(self.path("out/files"))))
                for name in "built", "out":
                    os.rename(self.path(name), self.path(f"{name}-{version}"))

    def test_the_packages_have_the_names_that_they_are_built_with(self):
        built = {name for _, name in release.expected("1.0.0-rc.1")}
        for name in (
            "licketysync_1.0.0~rc.1-1_amd64.deb",
            "licketysync_1.0.0~rc.1-1_arm64.deb",
            "licketysync_1.0.0~rc.1-1_armhf.deb",
            "licketysync-1.0.0~rc.1-1.x86_64.rpm",
            "licketysync-1.0.0~rc.1-1.aarch64.rpm",
            "licketysync-1.0.0~rc.1-1.armv7hl.rpm",
        ):
            self.assertIn(name, built)

    def test_the_commands_that_the_workflow_runs(self):
        def status(*words):
            script = [sys.executable, "-I", os.path.join(TOP, "packaging/release.py"), *words]
            return subprocess.run(script, capture_output=True).returncode

        self.assertEqual(status("ready", "refs/heads/main"), 0)
        self.assertEqual(status("ready", "refs/tags/v9.9.9"), 1)
        it = self.write("program", program([("a", "1.0.0")]))
        self.assertEqual(status("parts", it, self.write("list", parts_list(("a", "1.0.0")))), 0)
        self.assertEqual(status("parts", it, self.write("list", parts_list(("a", "1.0.1")))), 1)
        built, out = self.path("built"), self.path("out")
        self.built(release.workspace_version(TOP))
        self.assertEqual(status("gather", built, out, "refs/heads/main", "c0ffee"), 0)
        self.assertIn("Built from commit c0ffee", self.read("out/notes.md"))
        for words in (), ("ready",), ("gather", built, self.path("other")):
            self.assertEqual(status(*words), 1)

    def draft(self, **changed):
        """Runs the script on a release with one file; what it says, and its status."""
        for name in "release/files/a.deb", "release/files/b.rpm", "release/notes.md":
            self.write(name, name)
        if not os.path.exists(self.path("state/tags")):
            self.write("state/tags", "v0.0.9\nv0.1.0-rc.1\n")
        os.chmod(self.write("bin/gh", GH), 0o755)
        environment = {
            "PATH": self.path("bin") + ":" + os.environ["PATH"],
            "STATE": self.path("state"),
            "TAGGED": "abc",
            "GITHUB_SHA": "abc",
            "GITHUB_REF": "refs/tags/v0.1.0",
            "GITHUB_REPOSITORY": "o/r",
            **changed,
        }
        script = [os.path.join(TOP, "packaging/draft-release.sh"), self.path("release")]
        done = subprocess.run(script, env=environment, capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    def created(self):
        return re.findall("^release create .*", self.read("state/said"), re.M)

    def test_only_a_draft_is_made(self):
        self.assertEqual(self.draft(), (0, "draft-release.sh: a draft of v0.1.0 with 2 files\n"))
        want = "release create v0.1.0 --draft --verify-tag --title LicketySync 0.1.0 --notes-file notes.md"
        self.assertEqual(self.created(), [f"{want} files/a.deb files/b.rpm"])

    def test_a_test_version_is_a_prerelease(self):
        self.write("release/prerelease", "")
        self.assertEqual(self.draft()[0], 0)
        self.assertIn(" --draft --verify-tag --prerelease ", self.created()[0])

    def test_no_draft_of_a_tag_that_moved_or_has_one_or_of_a_branch(self):
        for why, changed, tags in (
            ("v0.1.0 is def now, and abc was built", {"TAGGED": "def"}, "v0.0.9"),
            ("v0.1.0 has a release or a draft already", {}, "v0.0.9\nv0.1.0"),
            ("is not a version's tag", {"GITHUB_REF": "refs/heads/main"}, ""),
        ):
            with self.subTest(why):
                self.write("state/tags", tags + "\n")
                self.write("state/said", "")
                status, said = self.draft(**changed)
                self.assertEqual(status, 1)
                self.assertIn(why, said)
                self.assertEqual(self.created(), [])

    def test_no_draft_when_github_does_not_answer(self):
        os.makedirs(self.path("state/tags"))  # which the stand-in cannot read
        self.assertNotEqual(self.draft()[0], 0)
        self.assertEqual(self.created(), [])

    def test_a_similar_tag_is_another(self):
        self.write("state/tags", "v0.1.0-rc.1\nv0x1.0\nv0.1.00\n")
        self.assertEqual(self.draft()[0], 0)

    def test_a_tag_that_moves_meanwhile_fails(self):
        status, said = self.draft(LATER="def")
        self.assertEqual(status, 1)
        self.assertIn("v0.1.0 is def now, and abc was built; delete the draft", said)

    def test_a_draft_with_other_files_than_were_sent_fails(self):
        for change in "mv a.deb c.deb", "echo >> b.rpm", "rm a.deb":
            with self.subTest(change):
                status, said = self.draft(CHANGE=f'cd "$STATE/draft"; {change}')
                self.assertEqual(status, 1)
                self.assertIn("does not hold the files that were sent", said)
                os.rename(self.path("state"), self.path(f"state-{change}"))


if __name__ == "__main__":
    unittest.main()
