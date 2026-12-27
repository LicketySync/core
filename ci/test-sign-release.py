#!/usr/bin/env python3
"""What packaging/compare_release.py, sign_release.py and publish_release.py
promise: only files that a build of our own gives are signed, only what was
signed is published, and nothing of either is left behind when a step fails.
The programs that build, sign and talk to GitHub are stand-ins, and nothing
leaves this computer; packaging/try-signing.sh tries the real ones. Run by
gate.sh and CI. Usage: python3 -I ci/test-sign-release.py"""

import contextlib
import io
import json
import os
import re
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, "packaging"))
sys.dont_write_bytecode = True
import compare_release  # noqa: E402
import publish_release  # noqa: E402
import release  # noqa: E402
import sign_release  # noqa: E402

IN_MEMORY = sign_release.MEMORY
PASSPHRASE = "aaaaa-bbbbb-ccccc-ddddd"
VERSION = "0.1.0"
TAG = "v0.1.0"
RPM = "licketysync-0.1.0-1.x86_64.rpm"
DEB = "licketysync_0.1.0-1_amd64.deb"

# Every program that the scripts start but git and the ones that build, by the name
# it is started with. It writes down its words in $STATE/said. BREAK names what
# goes wrong. Run in this process: a Python of its own for each takes half a minute.
PROGRAMS = "minisign", "keepassxc-cli", "gpg", "gpgconf", "rpmsign", "rpmkeys", "gh"
STAND_IN = compile(
    r"""
import base64, hashlib, json, os, shutil, sys
name, words, state = os.path.basename(sys.argv[0]), sys.argv[1:], os.environ["STATE"]
wrong = os.environ.get("BREAK", "")
with open(os.path.join(state, "said"), "a") as file:
    print(name, *words, file=file)
def after(word):
    return words[words.index(word) + 1]
def get(path, mode="r"):
    with open(path, mode) as file:
        return file.read()
def put(path, text, mode="w"):
    with open(path, mode) as file:
        file.write(text)
def fail(why):
    sys.exit(f"stand-in {name}: {why}")
def hash_of(path):
    return hashlib.sha256(get(path, "rb")).hexdigest()

def minisign():
    if words == ["-v"]:
        print("minisign 0.12" if wrong == "old minisign" else "minisign 2.0.1")
    elif "-G" in words:
        first, again = sys.stdin.read().splitlines()
        if "/memory/" not in after("-s"):
            fail("a secret key on a disk")
        kind = "Ed" if "-E" in words else "SL"
        put(after("-p"), "untrusted comment: a key\n" + base64.b64encode(kind.encode() + bytes(40)).decode() + "\n")
        put(after("-s"), f"{kind} {first}")
    elif "-S" in words:
        kind, passphrase = get(after("-s")).split(" ", 1)
        if sys.stdin.read() != passphrase + "\n":
            fail("wrong password")
        put(after("-x"), json.dumps([kind, hash_of(after("-m")), "x" * (wrong == "comment") + after("-t")]))
    elif "-V" in words:
        kind, value, comment = json.loads(get(after("-x")))
        if base64.b64decode(get(after("-p")).splitlines()[1])[:2].decode() != kind or value != hash_of(after("-m")):
            fail("verification failed")
        print(comment)

def keepassxc_cli():
    if words == ["--version"]:
        return
    command, *rest = words
    if os.environ["QT_QPA_PLATFORM"] != "offscreen" or "--quiet" in words:
        fail("no reason is given, or a screen is looked for")
    if wrong == "full disk" and command == "attachment-import":
        put(next(it for it in rest if it.endswith(".kdbx")), "")  # and no failure
        return
    if command == "db-create":
        if "--set-password" not in rest:
            fail("no password")
        first, again = sys.stdin.read().splitlines()
        put(rest[-1], json.dumps([first, None, {}]))
        return
    path = next(it for it in rest if it.endswith(".kdbx"))
    if not get(path):
        fail("not a database")
    passphrase, entry, files = json.loads(get(path))
    if sys.stdin.read() != passphrase + "\n":
        fail("Invalid credentials were provided")
    if command == "add":
        entry = rest[-1]
    elif rest[-3] != entry:
        fail("no such entry")
    elif command == "attachment-import":
        if rest[-2] in files and "--force" not in rest:
            fail("already exists")
        files[rest[-2]] = get(rest[-1]) + "x" * (wrong == "bad database" and rest[-2] == "signed")
    elif command == "attachment-export":
        put(rest[-1], "" if wrong == "full memory" and rest[-2] == "signed" else files[rest[-2]])
    put(path, json.dumps([passphrase, entry, files]))

def gpg():
    home = after("--homedir") if "--homedir" in words else os.environ.get("GNUPGHOME")
    if words == ["--version"]:
        return
    if not home:
        fail("the person's own directory")
    if "--show-keys" in words:
        print(("pub:-:4096:1:X:\nfpr:::::::::" + "AB" * 20 + ":\n") * (2 if wrong == "two keys" else 1))
    elif "--quick-generate-key" in words:
        if wrong == "gpg":
            fail("no key")
        put(home + "/secret", sys.stdin.read())
    elif "--export-secret-keys" in words:
        if sys.stdin.read() != get(home + "/secret"):
            fail("bad passphrase")
        put(after("--output"), get(home + "/secret"))
    elif "--import" in words:
        put(home + "/secret", get(words[-1]))
    elif "--export" in words:
        put(after("--output"), "an OpenPGP key")
    elif "--detach-sign" in words:
        if sys.stdin.read() != get(home + "/secret"):
            fail("bad passphrase")
        put(state + "/agent", "")

def gpgconf():
    if words != ["--kill", "gpg-agent"]:
        fail(words)
    if os.path.exists(state + "/agent"):
        os.remove(state + "/agent")

def rpmsign():
    if words == ["--version"]:
        return
    if not os.path.exists(state + "/agent") or not any("AB" * 20 in it for it in words):
        fail("no key")
    data = get(words[-1], "rb")
    # A header that begins at 96 with one entry and eight bytes becomes one with two and 16.
    head = b"\x8e\xad\xe8\x01" + bytes(4) + (2).to_bytes(4, "big") + (16).to_bytes(4, "big")
    rest = data[136:] if wrong != "rpmsign" else data[136:] + b"more"
    put(words[-1], data[:96] + head + b"S" * 48 + rest, "wb")

def rpmkeys():
    if "--checksig" in words:
        print(words[-1] + ":")
        if wrong == "other key":
            print("    Header V4 RSA/SHA256 Signature, key ID " + "cd" * 4 + ": OK")
        elif wrong != "rpmkeys":
            print("    Header V4 RSA/SHA256 Signature, key ID " + "ab" * 4 + ": " + ("BAD" if wrong == "bad" else "OK"))
        print("    Header SHA256 digest: OK")

def gh():
    if os.environ["GH_REPO"] != "licketysync/core":
        fail("which repository?")
    draft, about = state + "/draft", json.loads(get(state + "/about"))
    if words[0] == "api":
        path = next(it for it in words if it.startswith("repos/")).removeprefix("repos/licketysync/core/")
        if path == "commits/tags/v0.1.0":
            print(about["commit"])
        elif path == "immutable-releases":
            if wrong == "not found":
                fail('{"message":"Not Found"} (HTTP 404)')
            print('{"enabled": false}' if wrong == "changeable" else '{"enabled":true}')
        elif path.startswith("releases?"):
            if "--paginate" not in words:
                fail("one page only")
            parts = about.get("parts", [])
            for it in about["releases"]:
                assets = [{"id": name, "name": name, "state": "starter" if name in parts else "uploaded"} for name in os.listdir(draft)]
                print(json.dumps({**it, "assets": assets}))
        elif path.startswith("releases/assets/") and after("--method") == "DELETE":
            about["parts"].remove(path.split("/")[2])
            put(state + "/about", json.dumps(about))
            os.remove(draft + "/" + path.split("/")[2])
        else:
            fail(path)
    elif words[1] == "download":
        if about.get("parts") or (wrong == "no answer" and not about["releases"][0]["draft"]):
            fail("cannot download")
        shutil.copytree(draft, after("--dir"), dirs_exist_ok=True)
    elif words[1] == "upload":
        for it in words[words.index("--clobber") + 1 :]:
            shutil.copy(it, draft)
        if wrong == "upload":
            put(draft + "/" + "licketysync_0.1.0-1_amd64.deb", "swapped")
    elif words[1] == "edit":
        it = about["releases"][0]
        if after("--tag") != words[2] or "--verify-tag" not in words:
            fail("the tag is not looked at")
        if "--draft" in words:
            put(state + "/notes", get(after("--notes-file")))
            it["prerelease"] = "--prerelease=true" in words
        if "--draft=false" in words:
            it["draft"], it["immutable"] = False, wrong != "not immutable"
            it["prerelease"] ^= wrong == "mark"
            if wrong == "tag":
                about["commit"] = "f" * 40
            if wrong == "swap":
                put(draft + "/licketysync_0.1.0-1_amd64.deb", "swapped")
        put(state + "/about", json.dumps(about))
        if wrong == "lost answer":
            fail("timeout")
    elif words[1] != "view":
        fail(words)

globals()[name.replace("-", "_")]()
""",
    "stand-in",
    "exec",
)
REAL_RUN = subprocess.run


def run(words, **how):
    """subprocess.run, with the stand-ins."""
    if words[0] not in PROGRAMS:
        return REAL_RUN(words, **how)
    out, status = io.StringIO(), 0
    with (
        mock.patch.dict(os.environ, how["env"] or os.environ, clear=True),
        mock.patch.object(sys, "argv", list(words)),
        mock.patch.object(sys, "stdin", io.StringIO(how["input"])),
        contextlib.redirect_stdout(out),
    ):
        try:
            exec(STAND_IN, {})
        except SystemExit as error:
            print(error)
            status = 1
    return subprocess.CompletedProcess(words, status, out.getvalue())


def rpm(payload):
    header = b"\x8e\xad\xe8\x01" + bytes(4) + struct.pack(">II", 1, 5)
    signature = header + bytes(16) + b"01234" + bytes(3)
    return b"\xed\xab\xee\xdb".ljust(96, b"\0") + signature + header + payload


class Base(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.top = directory.name
        self.write("state/said", "")
        environment = {
            "PATH": os.environ["PATH"],
            "STATE": self.path("state"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        self.addCleanup(os.umask, os.umask(0o022))
        os.mkdir(self.path("memory"))
        self.addCleanup(lambda: self.assertEqual(os.listdir(self.path("memory")), []))
        # None of what the person has set, as GNUPGHOME.
        for patch in (
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch("subprocess.run", run),
            mock.patch.object(sign_release, "MEMORY", self.path("memory")),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def path(self, *names):
        return os.path.join(self.top, *names)

    def write(self, name, content):
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "wb") as file:
            file.write(content if isinstance(content, bytes) else content.encode())
        return self.path(name)

    def read(self, *names):
        with open(self.path(*names), encoding="utf-8", errors="replace") as file:
            return file.read()

    def files(self, directory):
        """Every file there, by its name."""
        found = {}
        for name in os.listdir(self.path(directory)):
            with open(self.path(directory, name), "rb") as file:
                found[name] = file.read()
        return found

    def quietly(self, function, *arguments, typed=(), passphrases=(), wrong=""):
        """Runs it as somebody who types this; what it prints."""
        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            mock.patch("builtins.input", side_effect=typed),
            mock.patch("getpass.getpass", side_effect=passphrases),
            mock.patch.dict(os.environ, {"BREAK": wrong}),
        ):
            function(*arguments)
        return out.getvalue()

    def refused(self, why, function, *arguments, **more):
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, why):
            function(*arguments, **more)

    def git(self, *words):
        who = "-c", "user.name=a", "-c", "user.email=a@example.com"
        done = subprocess.run(["git", "-C", self.path("clone"), *who, *words], capture_output=True, text=True, check=True)
        return done.stdout.strip()

    def clone(self):
        """A repository of version 0.1.0, with keys; its commit."""
        self.write("clone/Cargo.toml", f'[workspace.package]\nversion = "{VERSION}"\n')
        self.write("clone/ui/Cargo.toml", f'[workspace]\n[package]\nversion = "{VERSION}"\n')
        self.write(f"clone/docs/releases/{VERSION}.md", "News.")
        self.write("clone/.gitignore", "/target/\n")
        self.git("init", "--quiet")
        self.commit_all("first")
        self.git("tag", TAG)
        return self.git("rev-parse", "HEAD")

    def commit_all(self, message):
        self.git("add", ".")
        self.git("commit", "--quiet", "--message", message)

    def new_keys(self):
        with mock.patch.object(sign_release, "draw", return_value=PASSPHRASE):
            self.quietly(sign_release.new_keys, self.path("keys.kdbx"), self.path("public"), passphrases=[PASSPHRASE])

    def attached(self):
        """What the database holds, by name."""
        return json.loads(self.read("keys.kdbx"))[2]

    def compared(self, commit, files=None, since="none"):
        """What the comparison hands on; the code to type."""
        names = {name for name, _ in release.expected(VERSION).values()} | {release.BUILD_SUMS}
        files = files or {name: rpm(name.encode()) if name.endswith(".rpm") else name for name in names}
        for name, content in files.items():
            self.write(f"compared/{name}", content)
        sums = {name: sign_release.digest(self.path("compared"), name) for name in files}
        text = sign_release.compared_text(VERSION, commit, sums, since)
        self.write(f"compared/{sign_release.LIST}", text)
        return sign_release.code(text)

    def sign(self, code, passphrase=PASSPHRASE, **more):
        words = [self.path(name) for name in ("keys.kdbx", "compared", "signed")]
        return self.quietly(sign_release.sign, *words, typed=[code], passphrases=[passphrase], **more)


class Compare(Base):
    def setUp(self):
        super().setUp()
        patch = mock.patch.object(compare_release, "check_tools")
        self.tools = patch.start()
        self.addCleanup(patch.stop)

    def compare(self, jobs=2):
        return self.quietly(compare_release.compare, self.path("clone"), VERSION, self.path("draft"), self.path("out"), jobs)

    def built(self, change=lambda name, content: content):
        """Makes the draft, and a build that gives the same but for the change."""
        self.clone()
        for script in "in-container", "archive", "packages":
            os.chmod(self.write(f"clone/packaging/linux/{script}.sh", self.SCRIPTS[script]), 0o755)
        self.commit_all("scripts \x1b[1A\x1b[2K")
        self.git("tag", "--force", TAG)
        with mock.patch.object(release, "check_parts") as self.parts:
            work = self.path("elsewhere")
            os.mkdir(work)
            it = compare_release.build(self.path("clone"), work, VERSION, 1)
            self.quietly(release.gather, self.path("clone"), it, self.path("draft-all"), f"refs/tags/{TAG}", "c")
        for name, content in self.files("draft-all/files").items():
            if (content := change(name, content)) is not None:
                self.write(f"draft/{name}", content)
        patch = mock.patch.object(release, "check_parts")
        self.parts = patch.start()
        self.addCleanup(patch.stop)

    SCRIPTS = {
        "in-container": """#!/usr/bin/env bash
set -euo pipefail
[ -z "${SOURCE_DATE_EPOCH-}" ]
echo "$*" >> "$STATE/said"
mkdir "${!#}"
case $1 in
  --page-only) echo page > "$2/index.html" ;;
  --parts-only) for it in x86_64-unknown-linux-{gnu,musl} aarch64-unknown-linux-{gnu,musl} armv7-unknown-linux-musleabihf page; do
    echo "$it" > "$2/licketysync-$it.cdx.json"; done ;;
  *) [ -e "$2/index.html" ]; echo "$4" > "${!#}/licketysync" ;;
esac
""",
        "archive": '#!/bin/sh\ncat "$1/licketysync" > "$2"\n',
        "packages": """#!/usr/bin/env bash
set -euo pipefail
[ "$1 $2" = "--glibc 2.34" ]
mkdir "$4"
read -r target < "$3/licketysync"
case $target in x86*) deb=amd64 rpm=x86_64 ;; aarch*) deb=arm64 rpm=aarch64 ;; *) deb=armhf rpm=armv7hl ;; esac
echo "$target" | tee "$4/licketysync_0.1.0-1_$deb.deb" > "$4/licketysync-0.1.0-1.$rpm.rpm"
""",
    }

    def test_the_same_files_get_a_list_that_can_be_signed(self):
        self.built()
        os.environ["SOURCE_DATE_EPOCH"] = "1"
        said = self.compare()
        text = self.read("out", sign_release.LIST)
        version, commit, sums, since = sign_release.parse_compared(text, "it")
        self.assertEqual((version, commit, since), (VERSION, self.git("rev-parse", "HEAD"), "none"))
        self.assertIn(f"The code to type when signing: {sign_release.code(text)}\n", said)
        self.assertIn("All 16 files are the same", said)
        self.assertIn("The first version: no commit is listed.", said)
        have = self.files("out")
        del have[sign_release.LIST]
        self.assertEqual(have, self.files("draft"))
        self.assertEqual(sums.keys(), have.keys())
        self.assertEqual(self.parts.call_count, len(release.COMPUTERS))
        self.assertEqual(os.listdir(self.path("clone/target")), [])

    def test_a_file_that_differs_is_named_and_nothing_is_handed_on(self):
        self.built(lambda name, content: content + b"x" if name in (DEB, RPM) else content)
        self.refused(f"(?s)NOT THE SAME.*: {RPM}, {DEB}\n.*kept in", self.compare)
        self.assertFalse(os.path.exists(self.path("out")))

    def test_what_is_handed_on_was_built_here(self):
        self.built()
        real = sign_release.compared_text

        def swap_the_draft(*words):
            self.write(f"draft/{DEB}", "swapped after the comparison")
            return real(*words)

        with mock.patch.object(sign_release, "compared_text", swap_the_draft):
            self.compare()
        self.assertNotIn("swapped", self.read("out", DEB))
        self.refused("is there already", self.compare)

    def test_a_draft_with_other_files_is_refused_before_anything_is_built(self):
        self.built(lambda name, content: None if name == DEB else content)
        self.write("state/said", "")
        self.refused(f"listed: {DEB}", self.compare)
        self.write(f"draft/{DEB}", "")
        self.write("draft/more", "")
        self.refused("listed: more", self.compare)
        self.assertEqual(self.read("state/said"), "")

    def test_a_build_that_fails_stops_it_and_says_where_to_look(self):
        self.built()
        self.write("clone/packaging/linux/archive.sh", "#!/bin/sh\necho broken\nexit 1\n")
        self.commit_all("broken")
        self.git("tag", "--force", TAG)
        self.write("state/said", "")
        with self.assertRaisesRegex(SystemExit, "archive.sh failed: (.*)") as caught:
            self.compare(jobs=1)
        self.assertIn("broken", self.read(str(caught.exception).split(": ")[1]))
        self.assertFalse(os.path.exists(self.path("out")))
        # The second target fails: at most one more has begun by then.
        self.assertLess(self.read("state/said").count("--target"), len(release.COMPUTERS))

    def test_only_the_tag_as_it_was_committed_is_built(self):
        commit = self.clone()
        tagged = lambda version=VERSION: compare_release.tagged_commit(self.path("clone"), version)  # noqa: E731
        self.assertEqual(tagged(), commit)
        self.refused("is version 0.1.0, not 0.1.1", tagged, "0.1.1")
        self.write("clone/new", "")
        self.refused("not as it was committed:\n.*new", tagged)
        self.commit_all("second")
        self.refused(f"check out {TAG} first", tagged)
        self.git("tag", "--delete", TAG)
        self.refused("git rev-parse failed", tagged)

    def test_the_tools_are_looked_at_before_the_build(self):
        self.built()
        self.tools.side_effect = SystemExit("no docker")
        self.refused("no docker", self.compare)
        self.assertFalse(os.path.exists(self.path("clone/target")))

    def test_the_commits_since_the_last_version_are_shown(self):
        self.built()
        self.git("tag", "v0.0.9", "HEAD^")
        commit = self.git("rev-parse", "HEAD^")
        said = self.compare()
        self.assertRegex(said, rf"New since v0.0.9, commit {commit}: 1\n\(If that .*\)\n'[0-9a-f]+ scripts \\x1b\[1A\\x1b\[2K'\nBuilding")
        self.assertIn(f"\nsince {commit}\n", self.read("out", sign_release.LIST))


class Tools(Base):
    def test_a_missing_or_another_program_is_found_before_the_build(self):
        self.write("clone/ci/pins.env", "NFPM=2.0.1\nNFPM_X=3\n")
        check = lambda: compare_release.check_tools(self.path("clone"))  # noqa: E731
        with mock.patch.dict(os.environ, {"PATH": self.path("bin")}):
            for name in "docker", "readelf", "nfpm":
                self.refused(f"{name} is not on this computer", check)
                os.chmod(self.write(f"bin/{name}", '#!/bin/sh\necho "GitVersion:    2.0.1"\n'), 0o755)
            check()
            self.write("clone/ci/pins.env", "NFPM=2.0.2\n")
            self.refused("nfpm 2.0.2 is needed", check)


class Sign(Base):
    COMMIT = "0123456789" * 4

    def setUp(self):
        super().setUp()
        self.new_keys()
        self.code = self.compared(self.COMMIT)

    def not_signed(self, why, code=None, **more):
        before = self.attached()
        self.refused(why, self.sign, code or self.code, **more)
        self.assertEqual([it for it in os.listdir(self.top) if it.startswith("signed")], [])
        self.assertEqual(self.attached(), before)
        self.assertFalse(os.path.exists(self.path("keys.kdbx.new")))
        self.assertFalse(os.path.exists(self.path("state/agent")))

    def signed_before(self, line):
        passphrase, entry, files = json.loads(self.read("keys.kdbx"))
        files["signed"] += line
        self.write("keys.kdbx", json.dumps([passphrase, entry, files]))

    def check(self):
        return sign_release.check(self.path("public"), self.path("signed"))

    def test_what_was_compared_is_signed(self):
        self.sign(self.code.upper())
        before, after = self.files("compared"), self.files("signed")
        self.assertEqual(before.keys() - after.keys(), {sign_release.LIST})
        self.assertEqual(after.keys() - before.keys(), {"SHA256SUMS", "SHA256SUMS.minisig", "SHA256SUMS.minisig2"})
        changed = {name for name in before.keys() & after.keys() if before[name] != after[name]}
        self.assertEqual(changed, {name for name in before if name.endswith(".rpm")})
        self.assertEqual(self.check()[:2], (VERSION, self.COMMIT))
        self.assertFalse(os.path.exists(self.path("state/agent")))
        # What people run on it.
        subprocess.run(["sha256sum", "--check", "--strict", "--quiet", "SHA256SUMS"], cwd=self.path("signed"), check=True)

    def test_the_passphrase_is_in_no_command_and_no_file(self):
        self.sign(self.code)
        self.assertNotIn(PASSPHRASE, self.read("state/said"))
        for name, content in self.files("signed").items():
            self.assertNotIn(PASSPHRASE.encode(), content, name)

    def test_another_code_or_passphrase_signs_nothing(self):
        for code in "", "0000 0000 0000 0000 0000", self.code[:-1]:
            self.not_signed("do not sign them", code or " ")
        self.not_signed("Invalid credentials", passphrase="another one, also long")
        self.refused("is not a KeePass database", sign_release.sign, self.path("public"), self.path("compared"), self.path("signed"))

    def test_files_other_than_the_compared_ones_are_not_signed(self):
        name = self.path("compared", DEB)
        self.write(f"compared/{DEB}", "swapped")
        self.not_signed(f"{DEB} is not the file that was compared")
        os.remove(name)
        self.not_signed(f"listed: {DEB}")
        os.symlink("/etc/passwd", name)
        self.not_signed("not plain files")
        os.remove(name)
        self.write(f"compared/{DEB}", DEB)
        self.write("compared/more", "")
        self.not_signed("listed: more")

    def test_a_list_that_was_written_by_hand_is_refused(self):
        text = self.read("compared", sign_release.LIST)
        for change in (
            text + "\n",
            text.replace("\n", "\r\n"),
            text.replace(DEB, f"../{DEB}"),
            text.replace("commit ", "Commit "),
            text.replace("LicketySync 0.1.0", "LicketySync 0.1.0 "),
            text + text.splitlines(keepends=True)[-1],
            "",
        ):
            with self.subTest(change[-80:]):
                self.write(f"compared/{sign_release.LIST}", change)
                self.not_signed("is not as it is written")

    def test_a_list_cannot_name_a_signature(self):
        for name in self.files("compared"):
            os.remove(self.path("compared", name))
        code = self.compared(self.COMMIT, {"SHA256SUMS.minisig": "x"})
        self.not_signed("the name of a signature", code)

    def test_a_version_is_signed_once(self):
        self.sign(self.code)
        os.rename(self.path("signed"), self.path("first"))
        self.assertIn("Signed before with these keys: 0.1.0\n", self.sign(self.code))
        self.assertRegex(self.attached()["signed"], f"^# .*\n0.1.0 {self.COMMIT} {self.code}\n$")
        os.rename(self.path("signed"), self.path("second"))
        code = self.compared("f" * 40)
        self.refused("other files were signed as 0.1.0", self.sign, code)

    def test_commits_that_a_foreign_tag_would_hide_are_not_signed(self):
        first, bad = "a" * 40, "b" * 40
        self.not_signed("which is not among", self.compared(self.COMMIT, since=bad))
        self.signed_before(f"0.0.9 {first} {'0000 ' * 4}0000\n")
        self.refused(f"new commits since {bad}, which is not among", self.sign, self.compared(self.COMMIT, since=bad))
        self.refused("knew no version before this one", self.sign, self.compared(self.COMMIT, since="none"))
        self.sign(self.compared(self.COMMIT, since=first))

    def test_nothing_of_anyones_is_replaced(self):
        self.write("signed/mine", "")
        self.refused("signed is there already", self.sign, self.code)
        self.assertEqual(self.files("signed"), {"mine": b""})
        keys = self.read("keys.kdbx")
        self.refused("keys.kdbx is there already", self.new_keys)
        self.assertEqual(self.read("keys.kdbx"), keys)
        os.rename(self.path("keys.kdbx"), self.path("away"))
        self.refused("public is there already", self.new_keys)
        self.assertFalse(os.path.exists(self.path("keys.kdbx")))

    def test_an_rpm_that_is_not_signed_well_stops_it(self):
        self.not_signed("has changed more than its signature", wrong="rpmsign")
        for wrong in "rpmkeys", "bad", "other key":
            self.not_signed("has no good signature", wrong=wrong)

    def test_a_signature_that_the_database_did_not_note_is_not_handed_on(self):
        self.not_signed("does not hold signed as it was written", wrong="bad database")

    def test_a_full_disk_does_not_take_the_keys(self):
        self.not_signed("not a database", wrong="full disk")
        with mock.patch("shutil.copyfileobj", side_effect=OSError("no space")), self.assertRaisesRegex(OSError, "no space"):
            self.sign(self.code)
        self.assertEqual([it for it in os.listdir(self.top) if it.startswith(("signed", "keys"))], ["keys.kdbx"])
        self.sign(self.code)

        os.rename(self.path("signed"), self.path("first"))
        for left in "keys.kdbx.new", "signed.unfinished":
            self.write(left, "")
            self.refused(f"{left} is from a run that was cut off", self.sign, self.code)
            os.remove(self.path(left))

    def test_what_was_signed_has_its_name_only_once_the_database_knows(self):
        def replace(*_):
            self.assertFalse(os.path.exists(self.path("signed")))
            raise OSError("not allowed")

        with mock.patch.object(sign_release, "replace", replace), self.assertRaisesRegex(OSError, "not allowed"):
            self.sign(self.code)
        with mock.patch("os.replace", side_effect=OSError("not allowed")), self.assertRaisesRegex(OSError, "not allowed"):
            self.sign(self.code)
        self.assertEqual([it for it in os.listdir(self.top) if it.startswith(("signed", "keys"))], ["keys.kdbx"])

    def test_a_note_that_was_cut_off_is_not_taken_for_none(self):
        self.not_signed("cannot be read from", wrong="full memory")
        self.signed_before("0.0.9 " + "a" * 40)
        self.not_signed("cannot be read from")

    def test_a_database_that_somebody_else_changes_is_not_replaced(self):
        def check(*_):
            self.signed_before("0.0.9\n")
            return VERSION, self.COMMIT, {}

        with mock.patch.object(sign_release, "check", check):
            self.refused("was changed meanwhile", self.sign, self.code)
        self.assertIn("0.0.9", self.attached()["signed"])
        self.assertFalse(os.path.exists(self.path("signed")))

    def test_a_link_to_the_database_stays_one(self):
        os.rename(self.path("keys.kdbx"), self.path("stick.kdbx"))
        os.symlink("stick.kdbx", self.path("keys.kdbx"))
        self.sign(self.code)
        self.assertTrue(os.path.islink(self.path("keys.kdbx")))
        self.assertIn(self.COMMIT, self.attached()["signed"])
        self.assertEqual(os.stat(self.path("keys.kdbx")).st_mode & 0o077, 0)

    def test_the_public_keys_in_the_database_are_looked_at(self):
        passphrase, entry, files = json.loads(self.read("keys.kdbx"))
        files["licketysync.pub"] = files["licketysync2.pub"]
        self.write("keys.kdbx", json.dumps([passphrase, entry, files]))
        self.not_signed("licketysync.pub is not a public key of its kind")

    def test_a_path_is_no_option(self):
        seen = []
        with mock.patch.object(sign_release, "sign", lambda *paths: seen.extend(paths)), mock.patch.object(sign_release, "careful"):
            sign_release.main(["sign", "-k", "c", "/o"])
        self.assertEqual(seen, [os.path.abspath("-k"), os.path.abspath("c"), "/o"])

    def test_an_older_minisign_is_refused(self):
        self.not_signed("minisign 2 or later", wrong="old minisign")

    def test_without_its_signature_an_rpm_is_the_same_and_another_is_not(self):
        look = sign_release.without_signature
        one, two = self.path("compared", RPM), self.write("two.rpm", rpm(b"other"))
        self.sign(self.code)
        self.assertEqual(look(one), look(self.path("signed", RPM)))
        self.assertNotEqual(look(one), look(two))
        self.refused("is not an .rpm file", look, self.write("x", "x" * 200))
        self.refused("is not a whole .rpm file", look, self.write("x", rpm(b"")[:130]))

    def test_a_download_is_checked_with_both_keys(self):
        self.sign(self.code)
        self.write(f"signed/{DEB}", "swapped")
        self.refused(f"{DEB} is not the file that was signed", self.check)
        self.write(f"signed/{DEB}", DEB)
        self.check()
        for suffix in "minisig", "minisig2":
            name = f"signed/SHA256SUMS.{suffix}"
            good = self.read(name)
            self.write(name, good.replace(self.COMMIT, "f" * 40))
            self.refused("is for something else", self.check)
            self.write(name, "[0, 0, 0]")
            self.refused("minisign failed", self.check)
            self.write(name, good)
        self.write("signed/SHA256SUMS", self.read("signed/SHA256SUMS").replace("on GitHub", "somewhere"))
        self.refused("is not as it is written", self.check)

    def test_a_download_has_all_files_and_no_other(self):
        self.sign(self.code)
        self.write("signed/more", "")
        self.refused("listed: more", self.check)
        os.remove(self.path("signed/more"))
        os.remove(self.path("signed", DEB))
        self.refused(f"listed: {DEB}", self.check)

    def test_a_signature_with_another_comment_is_not_handed_on(self):
        self.not_signed("is for something else", wrong="comment")

    def test_a_public_key_is_the_only_thing_in_its_file(self):
        good = self.read("public/licketysync.pub")
        for other in good + good, good.replace("a key", "a\u2028key"), good.replace("a key", "a\fkey"), good[:-1], "":
            self.write("public/licketysync.pub", other)
            self.refused("is not a public key of its kind", sign_release.fingerprints, self.path("public"))
        self.write("public/licketysync.pub", good)
        with mock.patch.dict(os.environ, {"BREAK": "two keys"}):
            self.refused("is not one OpenPGP key", sign_release.fingerprints, self.path("public"))

    def test_the_two_public_keys_cannot_change_places(self):
        os.replace(self.path("public/licketysync2.pub"), self.path("public/licketysync.pub"))
        self.refused("licketysync.pub is not a public key of its kind", sign_release.check_public, self.path("public"))

    def test_new_keys_are_in_the_database_only_and_have_a_long_passphrase(self):
        self.assertEqual(self.files("public").keys(), set(release.KEYS))
        secrets = {"licketysync.key", "licketysync2.key", "licketysync-openpgp.key"}
        self.assertEqual(self.attached().keys(), {*release.KEYS, *secrets, "signed"})
        said = self.read("state/said")
        self.assertIn(" --quick-generate-key LicketySync releases rsa4096 sign never\n", said)
        self.assertNotIn(PASSPHRASE, said)
        self.assertIn("keepassxc-cli --version\n", said)
        self.assertEqual(os.stat(self.path("keys.kdbx")).st_mode & 0o077, 0)
        self.assertFalse(os.path.exists(self.path("state/agent")))
        self.assertRegex(sign_release.draw(), "^[a-z2-9]{5}(-[a-z2-9]{5}){3}$")
        self.assertNotEqual(sign_release.draw(), sign_release.draw())

    def test_new_keys_that_cannot_be_kept_leave_nothing(self):
        paths = self.path("others.kdbx"), self.path("others")
        new = lambda **more: self.quietly(sign_release.new_keys, *paths, passphrases=[PASSPHRASE], **more)  # noqa: E731
        self.refused("that is another one", new)
        with mock.patch.object(sign_release, "draw", return_value=PASSPHRASE):
            for wrong, why in ("gpg", "no key"), ("full disk", "not a database"), ("bad database", "does not hold signed"):
                self.refused(why, new, wrong=wrong)
                self.assertFalse(any(map(os.path.exists, paths)))
            with mock.patch("shutil.copyfileobj", side_effect=OSError("no space")), self.assertRaisesRegex(OSError, "no space"):
                new()
            self.assertFalse(any(map(os.path.exists, paths)))

    def test_new_keys_stop_before_the_passphrase_is_shown(self):
        new = lambda *names, **more: self.quietly(sign_release.new_keys, *map(self.path, names), **more)  # noqa: E731
        os.symlink("nowhere", self.path("link.kdbx"))
        self.refused("minisign 2 or later", new, "others.kdbx", "others", wrong="old minisign")
        self.refused("link.kdbx is there already", new, "link.kdbx", "others")
        self.refused("there is no directory for", new, "none/others.kdbx", "others")
        self.refused("there is no directory for", new, "others.kdbx", "none/others")

    def test_what_appears_while_new_keys_are_made_is_not_removed(self):
        for name in "others.kdbx", "others":
            new = [self.path("others.kdbx"), self.path("others")]
            with (
                mock.patch.object(sign_release, "draw", return_value=PASSPHRASE),
                mock.patch("getpass.getpass", side_effect=lambda _, name=name: os.mkdir(self.path(name)) or PASSPHRASE),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaises(FileExistsError),
            ):
                sign_release.new_keys(*new)
            self.assertEqual([path for path in new if os.path.exists(path)], [self.path(name)])
            os.rmdir(self.path(name))

    def test_a_closed_terminal_leaves_no_keys_in_memory(self):
        # In a process of its own, as signals and limits are the whole process's.
        code = """
import ctypes, os, resource, signal, subprocess, sys
sys.path.insert(0, sys.argv[1])
import sign_release as it
it.MEMORY = sys.argv[2]
def wait(*_):
    with it.in_memory() as work:
        it.write("a key", work, "key")
        assert set(resource.getrlimit(resource.RLIMIT_CORE)) <= {0, 1}
        assert ctypes.CDLL(None).prctl(3) == 0
        try:
            os.kill(os.getpid(), int(sys.argv[3]))
            signal.pause()
        finally:
            for again in signal.SIGHUP, signal.SIGTERM:
                os.kill(os.getpid(), again)
            subprocess.run(["sh", "-c", "kill -HUP $$; echo x > $0/tidied", sys.argv[2]], check=True)
it.sign = it.new_keys = wait
it.main(sys.argv[4:])
"""
        for number in signal.SIGHUP, signal.SIGTERM:
            for words in ["sign", "k", "c", "o"], ["new-keys", "k", "p"]:
                done = REAL_RUN([sys.executable, "-c", code, os.path.join(TOP, "packaging"), self.path("memory"), str(int(number)), *words])
                self.assertEqual(done.returncode, 128 + number)
                os.remove(self.path("memory/tidied"))
                self.assertEqual(os.listdir(self.path("memory")), [])

    def test_the_keys_are_in_memory(self):
        self.assertEqual(IN_MEMORY, "/dev/shm")

    def test_the_fingerprints_to_publish(self):
        said = self.quietly(sign_release.main, ["fingerprints", self.path("public")])
        self.assertEqual(len(said.splitlines()), 4)
        self.assertRegex(said, r"Ed25519: RWQA.*\n.*SLH-DSA: U0wA.*\nOpenPGP, .rpm files: (ABAB ?){10}\n")


class Publish(Base):
    def setUp(self):
        super().setUp()
        self.new_keys()
        for name, content in self.files("public").items():
            self.write(f"clone/{release.PUBLIC}/{name}", content)
        for name in release.REPOSITORY_KEYS:
            self.write(f"clone/{release.REPOSITORY_PUBLIC}/{name}", "")
        self.commit = self.clone()
        self.sign(self.compared(self.commit))
        for name, content in self.files("compared").items():
            if name != sign_release.LIST:
                self.write(f"state/draft/{name}", content)
        self.about()

    def about(self, commit=None, releases=None, parts=(), **more):
        it = {"tag_name": TAG, "draft": True, "prerelease": False, "immutable": False, **more}
        old = {**it, "tag_name": "v0.0.9"}
        self.write("state/about", json.dumps({"commit": commit or self.commit, "releases": releases or [it, old], "parts": list(parts)}))

    def upload(self, **more):
        return self.quietly(publish_release.upload, self.path("clone"), VERSION, self.path("signed"), **more)

    def publish(self, typed=VERSION, **more):
        return self.quietly(publish_release.publish, self.path("clone"), VERSION, self.path("signed"), typed=[typed], **more)

    def changed(self):
        return re.findall("^gh release (?:upload|edit) .*", self.read("state/said"), re.M)

    def test_the_draft_gets_what_was_signed_and_is_then_published(self):
        self.upload()
        self.assertEqual(self.files("state/draft"), self.files("signed"))
        notes = self.read("state/notes")
        self.assertTrue(notes.startswith(release.WARNING + "\n\nNews.\n"))
        self.assertIn(f"Built from commit {self.commit}.", notes)
        self.assertNotIn("--draft=false", self.read("state/said"))
        self.assertIn("Published and checked", self.publish())
        self.assertEqual(self.changed()[-1], f"gh release edit {TAG} --tag {TAG} --verify-tag --draft=false")
        self.assertIn(" --prerelease=true --title LicketySync 0.1.0 --notes-file ", self.changed()[-2])
        self.assertNotIn(".deb", self.changed()[0])
        # Run again, it looks once more and changes nothing.
        before = self.changed()
        self.assertIn("Published and checked", self.publish())
        self.assertEqual(self.changed(), before)
        self.refused("is published already", self.upload)

    def test_an_upload_that_was_cut_off_can_be_run_again(self):
        self.upload()
        # gh deletes a file before it uploads the new one, and GitHub keeps the
        # name of one that did not arrive whole.
        os.remove(self.path("state/draft/SHA256SUMS.minisig"))
        os.remove(self.path("state/draft", RPM))
        self.write("state/draft/SHA256SUMS", "half")
        self.write("state/draft/licketysync-0.1.0-1.aarch64.rpm", "")
        self.about(parts=["licketysync-0.1.0-1.aarch64.rpm"])
        self.upload()
        self.assertEqual(self.files("state/draft"), self.files("signed"))

    def test_a_draft_without_a_file_that_is_not_uploaded_here_is_refused(self):
        os.remove(self.path("state/draft", DEB))
        self.refused(f"missing from the draft.*: {DEB}", self.upload)
        self.write(f"state/draft/{DEB}", DEB)
        self.about(parts=[DEB])
        self.refused(f"missing from the draft.*: {DEB}", self.upload)
        self.assertEqual(self.changed(), [])

    def test_nothing_is_changed_unless_everything_fits(self):
        good = self.files("signed")
        cases = {
            "is f{40} on GitHub": lambda: self.about(commit="f" * 40),
            "has 0 releases and drafts": lambda: self.about(releases=[{"tag_name": "v0.0.9"}]),
            "has 2 releases and drafts": lambda: self.about(releases=[{"tag_name": TAG}] * 2),
            "is published already": lambda: self.about(draft=False),
            f"{DEB} in the draft is not": lambda: self.write(f"state/draft/{DEB}", "swapped"),
            f"{RPM} in the draft is not": lambda: self.write(f"state/draft/{RPM}", rpm(b"swapped")),
            "no file of a release: more": lambda: self.write("state/draft/more", ""),
            f"{DEB} is not the file that was signed": lambda: self.write(f"signed/{DEB}", "swapped"),
            "not as it was committed": lambda: self.write("clone/new", ""),
        }
        for why, change in cases.items():
            with self.subTest(why):
                change()
                self.refused(why, self.upload)
                self.assertEqual(self.changed(), [])
                self.about()
                for name, content in good.items():
                    self.write(f"signed/{name}", content)
                self.write(f"state/draft/{DEB}", DEB)
                self.write(f"state/draft/{RPM}", good[RPM])
                for extra in "state/draft/more", "clone/new":
                    if os.path.exists(self.path(extra)):
                        os.remove(self.path(extra))
        for wrong, answer in ("changeable", '{"enabled": false}'), ("not found", ".*Not Found"):
            self.refused(f"turn on immutable releases.*\n.*GitHub said: {answer}", self.upload, wrong=wrong)
        self.assertEqual(self.changed(), [])
        self.upload()

    def test_the_keys_have_to_be_in_the_repository(self):
        self.git("rm", "--quiet", f"{release.PUBLIC}/licketysync2.pub")
        self.commit_all("no key")
        self.git("tag", "--force", TAG)
        self.about(commit=self.git("rev-parse", "HEAD"))
        self.refused("licketysync2.pub is missing", self.upload)

    def test_signatures_for_another_commit_are_refused(self):
        self.write("clone/new", "")
        self.commit_all("second")
        self.git("tag", "--force", TAG)
        self.about(commit=self.git("rev-parse", "HEAD"))
        self.refused("is another version", self.upload)

    def test_what_changes_meanwhile_is_not_published(self):
        self.refused(f"does not have what was signed: {DEB}", self.upload, wrong="upload")
        self.refused(f"does not have what was signed: {DEB}", self.publish)
        self.assertNotIn("--draft=false", self.read("state/said"))

    def test_only_the_version_typed_out_publishes(self):
        self.upload()
        for typed in "", "yes", "0.1":
            self.refused("not published", self.publish, typed)
        self.assertNotIn("--draft=false", self.read("state/said"))

    def test_what_changes_while_the_question_stands_there_is_not_published(self):
        self.upload()
        draft = self.read("state/about")
        for why, change in (
            ("is f{40} on GitHub", lambda: self.write("state/about", draft.replace(self.commit, "f" * 40))),
            (f"does not have what was signed: {DEB}", lambda: self.write(f"state/draft/{DEB}", "swapped")),
            ("listed: more", lambda: self.write("state/draft/more", "")),
        ):
            self.write("state/about", draft)
            self.write(f"state/draft/{DEB}", DEB)

            def answer(_, change=change):
                change()
                return VERSION

            with contextlib.redirect_stdout(io.StringIO()), mock.patch("builtins.input", answer):
                self.refused(why, publish_release.publish, self.path("clone"), VERSION, self.path("signed"))
        self.assertNotIn("--draft=false", self.read("state/said"))

    def test_a_draft_with_the_wrong_mark_is_not_published(self):
        self.upload()
        self.write("state/about", self.read("state/about").replace('"prerelease": true', '"prerelease": false'))
        self.refused("mark as a test version is wrong", self.publish)

    def test_a_release_that_came_out_wrong_is_shouted_about(self):
        self.upload()
        draft = self.read("state/about")
        for wrong, why in {
            "not immutable": "'immutable': False",
            "mark": "'prerelease': False",
            "tag": "is f{40} on GitHub",
            "swap": f"does not have what was signed: {DEB}",
        }.items():
            with self.subTest(wrong):
                self.write("state/about", draft)
                self.refused(f"(?s){why}.*PUBLISHED, BUT NOT AS IT SHOULD BE", self.publish, wrong=wrong)

    def test_no_answer_from_github_is_not_taken_for_a_bad_release(self):
        self.upload()
        draft = self.read("state/about")
        for wrong in "lost answer", "no answer":
            self.write("state/about", draft)
            self.refused("(?s)failed.*may be public or not.*Run this again", self.publish, wrong=wrong)
            self.assertIn("Published and checked", self.publish())


class Commands(unittest.TestCase):
    def test_other_words_show_how_each_is_used(self):
        for script in compare_release, sign_release, publish_release:
            for words in [], ["sign"], ["0.1.0", "a", "b", "0"]:
                with self.assertRaisesRegex(SystemExit, "Usage: "):
                    script.main(words)


if __name__ == "__main__":
    unittest.main()
