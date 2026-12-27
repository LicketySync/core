#!/usr/bin/env python3
"""What packaging/sign_repository.py and publish_repository.py promise: apt and
dnf are only offered whole versions of LicketySync that were signed as releases,
in lists signed with one of our two keys, and never an older one than before.
gpg and git are the real ones; the KeePass database and the programs that write
the lists are stand-ins, and nothing leaves this computer.
packaging/try-repository.sh has apt and dnf try the real thing. Run by gate.sh
and CI. Usage: python3 -I ci/test-repository.py"""

import contextlib
import datetime
import email.utils
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, "packaging"))
sys.dont_write_bytecode = True
import publish_repository  # noqa: E402
import release  # noqa: E402
import sign_release  # noqa: E402
import sign_repository  # noqa: E402

PASSPHRASE = "aaaaa-bbbbb-ccccc-ddddd"
OLD, NEW = "0.1.0", "0.1.1"
SUITE = "deb/dists/stable"
AMD64 = f"{SUITE}/main/binary-amd64/Packages"


class Database:
    """What sign_release.Database does, without KeePassXC."""

    def __init__(self, work, passphrase):
        self.path, self.passphrase = os.path.join(work, "keys.kdbx"), passphrase

    def create(self):
        sign_release.write(json.dumps([self.passphrase, {}]), self.path)

    def open(self):
        passphrase, files = json.loads(sign_release.read(self.path))
        if passphrase != self.passphrase:
            sys.exit("Invalid credentials")
        return files

    def put(self, name, directory):
        files = {**self.open(), name: sign_release.read(directory, name)}
        os.remove(self.path)
        sign_release.write(json.dumps([self.passphrase, files]), self.path)

    def get(self, name, directory):
        sign_release.write(self.open()[name], directory, name)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def content(path):
    with open(path, "rb") as file:
        return file.read()


def packages_in(directory):
    """The made-up packages there: name, version, processor, file."""
    return [(*content(os.path.join(directory, it)).decode().split(), it) for it in sorted(os.listdir(directory))]


def write_lists(words, cwd):
    """apt-ftparchive and createrepo_c, on made-up packages."""
    if words[-1] in ("--version", "--help"):
        return "--general-compress-type"
    if words[0] == "apt-ftparchive":
        _, _, computer, _, pool = words
        return "".join(
            f"Package: {name}\nVersion: {version}\nArchitecture: {it}\nFilename: {pool}/{file}\n"
            f"SHA256: {sha256(content(os.path.join(cwd, pool, file)))}\nDescription: one\n more\n\n"
            for name, version, it, file in packages_in(os.path.join(cwd, pool))
            if it == computer
        )
    assert "--general-compress-type=gz" in words
    listed = "".join(
        f"<package type='rpm'><name>{name}</name><arch>{it}</arch><version epoch='0' ver='{version.split('-')[0]}' rel='{version.split('-')[1]}'/>"
        f"<checksum type='sha256' pkgid='YES'>{sha256(content(os.path.join(words[-1], file)))}</checksum><location href='{file}'/></package>"
        for name, version, it, file in packages_in(words[-1])
    )
    os.mkdir(os.path.join(words[-1], "repodata"))
    for name in "filelists", "other":
        write_gzip("<nothing/>", words[-1], f"repodata/{name}.xml.gz")
    write_gzip(f"<metadata xmlns='http://linux.duke.edu/metadata/common'>{listed}</metadata>", words[-1], "repodata/primary.xml.gz")
    write_repomd(words[-1])
    return ""


def write_gzip(text, *path):
    with open(os.path.join(*path), "wb") as file:
        file.write(gzip.compress(text.encode()))


def write_repomd(directory, lists=("primary", "filelists", "other"), more=""):
    """Names the lists as they are now."""
    named = "".join(
        f"<data type='{it}'><checksum type='sha256'>{sha256(content(os.path.join(directory, f'repodata/{it}.xml.gz')))}</checksum>"
        f"<location href='repodata/{it}.xml.gz'/></data>"
        for it in lists
    )
    with open(os.path.join(directory, "repodata/repomd.xml"), "w", encoding="utf-8") as file:
        file.write(f"<repomd xmlns='http://linux.duke.edu/metadata/repo'><revision>1</revision>{named}{more}</repomd>")


REAL_RUN = sign_release.run


def run(*words, cwd=None, **how):
    if words[0] in ("apt-ftparchive", "createrepo_c"):
        return write_lists(words, cwd)
    return REAL_RUN(*words, cwd=cwd, **how)


def checked(public, directory):
    """sign_release.check, which ci/test-sign-release.py tests."""
    if os.path.basename(public) != "release-keys":
        sys.exit("checked with other keys")
    names = [it for it in os.listdir(directory) if it != "version"]
    return sign_release.read(directory, "version"), "c" * 40, {it: sign_release.digest(directory, it) for it in names}


def quietly(function, *arguments, typed=(), passphrases=()):
    """Runs it as somebody who types this; what it prints."""
    out = io.StringIO()
    with (
        contextlib.redirect_stdout(out),
        mock.patch("builtins.input", side_effect=typed),
        mock.patch("getpass.getpass", side_effect=passphrases),
    ):
        function(*arguments)
    return out.getvalue()


def new_keys(*paths):
    with mock.patch.object(sign_release, "draw", return_value=PASSPHRASE):
        return quietly(sign_repository.new_keys, *paths, passphrases=[PASSPHRASE] * 2)


def quick_gpg(self, *words, real=sign_release.OpenPGP.gpg, **how):
    """gpg, but with a key and a passphrase that it is done with sooner."""
    with open(os.path.join(self.home, "gpg-agent.conf"), "w", encoding="utf-8") as file:
        file.write("s2k-count 65536\n")
    if words[0] == "--quick-generate-key":
        assert words[2:] == ("rsa4096", "sign", "never")
        words = *words[:2], "rsa2048", *words[3:]
    return real(self, *words, **how)


def setUpModule():
    """What every test starts from, made once: the keys and a repository."""
    made = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(made.cleanup)
    unittest.addModuleCleanup(os.umask, os.umask(0o022))
    Base.made = made.name
    os.mkdir(os.path.join(Base.made, "memory"))
    environment = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_GLOBAL": os.path.join(Base.made, "gitconfig"),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    sign_release.write("[user]\n\tname = a\n\temail = a@example.com\n[core]\n\tautocrlf = true\n\texcludesFile = " + made.name + "/ignored\n", Base.made, "gitconfig")
    sign_release.write("*.deb\n*.gz\n", Base.made, "ignored")
    for patch in (
        mock.patch.dict(os.environ, environment, clear=True),
        mock.patch.object(sign_release, "MEMORY", os.path.join(Base.made, "memory")),
        mock.patch.object(sign_release, "Database", Database),
        mock.patch.object(sign_release, "tools"),
        mock.patch.object(sign_release, "check", checked),
        mock.patch.object(sign_release.OpenPGP, "gpg", quick_gpg),
        mock.patch.object(sign_repository, "run", run),
    ):
        patch.start()
        unittest.addModuleCleanup(patch.stop)
    Base.said = new_keys(*(os.path.join(Base.made, it) for it in ("keys.kdbx", "spare.kdbx", "public")))
    for version in OLD, NEW:
        Base.release(version)
    Base.sign("good", NEW, OLD)


class Base(unittest.TestCase):
    @classmethod
    def release(cls, version, name="licketysync"):
        directory = os.path.join(cls.made, version)
        os.mkdir(directory)
        sign_release.write(version, directory, "version")
        for files in sign_repository.names(version):
            for file, computer in files.items():
                sign_release.write(f"{name} {sign_repository.packed(version)} {computer}", directory, file)

    @classmethod
    def sign(cls, out, *versions, keys="keys", public="public", typed=None, passphrase=PASSPHRASE):
        words = f"{keys}.kdbx", public, "release-keys", out, *versions
        words = [os.path.join(cls.made, it) for it in words]
        return quietly(sign_repository.sign, *words, typed=[typed or versions[0]], passphrases=[passphrase])

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.top = directory.name
        self.public = os.path.join(self.made, "public")
        self.addCleanup(lambda: self.assertEqual(os.listdir(os.path.join(self.made, "memory")), []))

    def path(self, *names):
        return os.path.join(self.top, *names)

    def good(self, name="good"):
        """A copy of the repository, to be changed."""
        shutil.copytree(os.path.join(self.made, "good"), self.path(name))
        return self.path(name)

    def change(self, name, change, repository="good"):
        path = self.path(repository, name)
        before = content(path)
        after = change(before)
        self.assertNotEqual(before, after)
        with open(path, "wb") as file:
            file.write(after)

    def refused(self, why, function, *arguments, **more):
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, why):
            function(*arguments, **more)

    def check(self, directory=None, **more):
        return sign_repository.check(self.public, directory or self.path("good"), **more)

    def sign_again(self, repository="good", keys="keys.kdbx"):
        """Signs whatever the lists say now, as somebody with the key could."""
        at = self.path(repository, SUITE)
        text = sign_release.read(at, "Release")
        head = text[: text.index("SHA256:\n") + 8]
        with open(os.path.join(at, "Release"), "w", encoding="utf-8") as file:
            file.write(head)
            for name in sorted(sign_repository.tree(at) - {"Release", "InRelease", "Release.gpg"}):
                file.write(f" {sign_release.digest(at, name)} {os.path.getsize(os.path.join(at, name))} {name}\n")
        index = self.path(repository, "rpm/repodata")
        signatures = (["--clear-sign"], at, "Release", "InRelease"), (["--detach-sign"], at, "Release", "Release.gpg")
        with tempfile.TemporaryDirectory() as work:
            database = Database(work, PASSPHRASE)
            shutil.copyfile(os.path.join(self.made, keys), database.path)
            database.get(sign_repository.SECRET, work)
            with sign_release.OpenPGP(work) as openpgp:
                openpgp.gpg("--import", os.path.join(work, sign_repository.SECRET))
                for how, where, name, to in *signatures, (["--detach-sign"], index, "repomd.xml", "repomd.xml.asc"):
                    words = "--yes", "--armor", *how, "--output", os.path.join(where, to), os.path.join(where, name)
                    openpgp.gpg(*words, passphrase=PASSPHRASE)


class Keys(Base):
    def test_each_key_is_in_its_own_database_only(self):
        self.assertEqual(set(os.listdir(self.public)), set(release.REPOSITORY_KEYS))
        secrets = []
        for name in "keys.kdbx", "spare.kdbx":
            path = os.path.join(self.made, name)
            self.assertEqual(os.stat(path).st_mode & 0o077, 0)
            files = json.loads(content(path))[1]
            self.assertEqual(files.keys(), {sign_repository.SECRET})
            self.assertIn("BEGIN PGP PRIVATE KEY BLOCK", files[sign_repository.SECRET])
            secrets.append(files[sign_repository.SECRET])
        self.assertNotEqual(*secrets)
        for name in os.listdir(self.public):
            self.assertNotIn(b"PRIVATE", content(os.path.join(self.public, name)))
        for fingerprint in sign_repository.check_public(self.public):
            self.assertIn(fingerprint, self.said)

    def test_the_public_keys_are_looked_at(self):
        first, spare, both = release.REPOSITORY_KEYS
        for why, change in (
            ("is not one OpenPGP public key", lambda it: it[first].write_bytes(it[first].read_bytes() * 2)),
            ("is not one OpenPGP public key", lambda it: it[spare].write_bytes(b"other")),
            ("does not hold the two other keys", lambda it: it[both].write_bytes(it[both].read_bytes()[:-1])),
            ("missing from", lambda it: it[both].unlink()),
            ("missing from", lambda it: (it[both].parent / "more").touch()),
            (
                "has the same key twice",
                lambda it: (
                    it[spare].write_bytes(it[first].read_bytes()),
                    it[both].write_bytes(sign_repository.dearmored(it[first].read_text(), "") * 2),
                ),
            ),
        ):
            with self.subTest(why), tempfile.TemporaryDirectory() as work:
                public = shutil.copytree(self.public, os.path.join(work, "public"))
                change({name: pathlib.Path(public, name) for name in release.REPOSITORY_KEYS})
                self.refused(why, sign_repository.check_public, public)

    def test_nothing_of_anyones_is_replaced(self):
        paths = [self.path(it) for it in ("a.kdbx", "b.kdbx", "public")]
        for path in paths:
            os.symlink("nowhere", path)
            self.refused(f"{path} is there already", new_keys, *paths)
            os.remove(path)
        self.refused("different names are needed", new_keys, paths[0], paths[0], paths[2])
        self.refused("there is no directory for", new_keys, *paths[:2], self.path("none/public"))
        self.assertEqual(os.listdir(self.top), [])

    def test_a_new_spare_key_goes_with_the_spare_of_before(self):
        paths = [self.path(it) for it in ("newer.kdbx", "newer")]
        with mock.patch.object(sign_release, "draw", return_value=PASSPHRASE):
            quietly(sign_repository.new_spare, self.public, *paths, passphrases=[PASSPHRASE])
        before, after = sign_repository.check_public(self.public), sign_repository.check_public(paths[1])
        self.assertEqual(before[1], after[0])
        self.assertNotIn(after[1], before)
        with mock.patch.object(sign_release, "draw", return_value=PASSPHRASE):
            self.refused("is there already", quietly, sign_repository.new_spare, self.public, *paths)
        # What the spare key signs is good for both, and what the lost one signed is not.
        self.good()
        self.sign_again(keys="spare.kdbx")
        for public in self.public, paths[1]:
            sign_repository.check(public, self.path("good"))
        self.refused("gpg failed", sign_repository.check, paths[1], os.path.join(self.made, "good"))

    def test_keys_that_cannot_be_kept_leave_nothing(self):
        paths = [self.path(it) for it in ("a.kdbx", "b.kdbx", "public")]
        self.refused("that is another one", quietly, sign_repository.new_keys, *paths, passphrases=["x"])
        copy, calls = sign_release.copy_new, []

        def second_fails(*words):
            calls.append(words)
            if len(calls) == 2:
                raise OSError("no space")
            copy(*words)

        with mock.patch.object(sign_release, "copy_new", second_fails), self.assertRaisesRegex(OSError, "no space"):
            new_keys(*paths)
        self.assertEqual(os.listdir(self.top), [])


class Sign(Base):
    def not_signed(self, why, *versions, **more):
        self.refused(why, self.sign, "out", *versions, **more)
        self.assertEqual([it for it in os.listdir(self.made) if it.startswith("out")], [])

    def test_what_was_released_is_offered(self):
        good = os.path.join(self.made, "good")
        versions, signed, until = self.check(good)
        self.assertEqual(versions, [NEW, OLD])
        self.assertEqual(until - signed, datetime.timedelta(days=183))
        self.assertLess(datetime.datetime.now(datetime.UTC) - signed, datetime.timedelta(minutes=10))
        for version in OLD, NEW:
            for files, where in zip(sign_repository.names(version), ("deb/pool", "rpm")):
                for name in files:
                    self.assertEqual(content(os.path.join(good, where, name)), content(os.path.join(self.made, version, name)))
        for name in sign_repository.tree(good):
            self.assertNotIn(PASSPHRASE.encode(), content(os.path.join(good, name)))
        said = quietly(sign_repository.main, ["check", self.public, good])
        self.assertIn("LicketySync 0.1.1, 0.1.0, as signed, valid until", said)

    def test_the_first_version_has_none_before_it(self):
        self.sign("first", OLD)
        self.assertEqual(self.check(os.path.join(self.made, "first"))[0], [OLD])

    def test_the_spare_key_signs_too_and_another_does_not(self):
        self.sign("by-spare", NEW, OLD, keys="spare")
        self.check(os.path.join(self.made, "by-spare"))
        with tempfile.TemporaryDirectory() as work:
            new_keys(*(os.path.join(work, it) for it in ("other.kdbx", "x.kdbx", "public")))
            shutil.copyfile(os.path.join(work, "other.kdbx"), os.path.join(self.made, "other.kdbx"))
        self.not_signed("is none of those in", NEW, OLD, keys="other")
        self.good()
        self.sign_again(keys="other.kdbx")
        self.refused("gpg failed", self.check)

    def test_the_newest_version_comes_first_and_is_typed(self):
        self.not_signed("give the newest version first", OLD, NEW)
        self.not_signed("give the newest version first", NEW, NEW)
        self.not_signed("that is not 0.1.1", NEW, OLD, typed=OLD)
        self.not_signed("Invalid credentials", NEW, OLD, passphrase="another")
        self.not_signed("is not a KeePass database", NEW, OLD, keys="none")

    def test_nothing_of_anyones_is_replaced(self):
        self.refused("good is there already", self.sign, "good", NEW, OLD)
        left = os.path.join(self.made, "cut.unfinished")
        os.mkdir(left)
        self.refused("cut.unfinished is from a run that was cut off: remove it", self.sign, "cut", NEW, OLD)
        os.rmdir(left)

    def test_a_release_without_a_package_or_with_another_is_not_signed(self):
        self.release("0.2.0")
        lost = "licketysync_0.2.0-1_arm64.deb"
        os.remove(os.path.join(self.made, "0.2.0", lost))
        self.not_signed(f"lacks {lost}", "0.2.0", NEW)
        self.release("0.3.0", name="thief")
        self.not_signed("offers other packages", "0.3.0", NEW)

    def test_a_package_that_is_swapped_after_the_check_is_not_signed(self):
        with mock.patch.object(shutil, "copyfile", side_effect=lambda _, to, real=shutil.copyfile: real(os.path.join(self.made, "keys.kdbx"), to)):
            self.not_signed("is not the file that was signed", NEW, OLD)

    def test_versions_are_sorted_as_apt_and_rpm_do(self):
        versions = ["0.1.0-rc.1", "0.1.0-rc.2", "0.1.0-rc.10", "0.1.0", "0.1.1", "0.2.0", "0.10.0", "1.0.0-alpha.9", "1.0.0-beta.1", "1.0.0"]
        self.assertEqual(sorted(reversed(versions), key=sign_repository.order), versions)
        for odd in "1.0.0-beta2", "1.0.0-rc", "1.0", "1.0.0-rc.1.1", "1.0.0~rc.1":
            self.refused("not a version that can be released", sign_repository.order, odd)
        self.assertEqual(sign_repository.packed("1.0.0-rc.1"), "1.0.0~rc.1-1")


class Check(Base):
    def test_a_changed_file_is_refused(self):
        self.good()
        names = sorted(sign_repository.tree(self.path("good")))
        self.assertEqual(len(names), 12 + 3 + 6 + 5)
        for name in names:
            with self.subTest(name):
                before = content(self.path("good", name))
                # In the middle, where a signature or a list has something to say.
                half = len(before) // 2
                self.change(name, lambda it, half=half: it[:half] + bytes([it[half] ^ 1]) + it[half + 1 :])
                with self.assertRaises(SystemExit):
                    self.check()
                with open(self.path("good", name), "wb") as file:
                    file.write(before)
        self.check()

    def test_a_missing_or_another_file_is_refused(self):
        self.good()
        name = f"rpm/licketysync-{OLD}-1.x86_64.rpm"
        os.rename(self.path("good", name), self.path("kept"))
        self.refused(f"{name} is missing", self.check)
        os.symlink(self.path("kept"), self.path("good", name))
        self.refused("is no plain file", self.check)
        os.remove(self.path("good", name))
        os.rename(self.path("kept"), self.path("good", name))
        sign_release.write("", self.path("good/deb/pool/more.deb"))
        self.refused("in no list: deb/pool/more.deb", self.check)

    def dated(self, day):
        """Signs it as on that day."""
        until = day + datetime.timedelta(days=183)
        form = "%a, %d %b %Y %H:%M:%S GMT"
        lines = f"Date: {day:{form}}\nValid-Until: {until:{form}}\n".encode()
        self.change(f"{SUITE}/Release", lambda it: re.sub(rb"Date: .*\nValid-Until: .*\n", lines, it))
        self.sign_again()

    def test_a_list_from_another_time_is_refused_unless_it_is_there_already(self):
        self.good()
        now = datetime.datetime.now(datetime.UTC)
        for why, days in ("is valid no longer", -183.01), ("a clock is wrong", 0.01):
            self.dated(now + datetime.timedelta(days=days))
            self.refused(why, self.check)
            self.assertEqual(self.check(published=True)[0], [NEW, OLD])
        self.dated(now)
        self.check()
        self.change(f"{SUITE}/Release", lambda it: re.sub(rb"(Valid-Until: .*)20\d\d", rb"\g<1>2999", it))
        self.sign_again()
        self.refused("is valid for", self.check)

    def test_signed_lists_for_apt_with_anything_else_are_refused(self):
        more = b"Package: licketysync\nVersion: 99\nArchitecture: amd64\nFilename: pool/x.deb\nSHA256: 0\n"
        for why, change in {
            "offers other packages": lambda it: it.replace(b"Package: licketysync\n", b"Package: licketysync-more\n", 1),
            "offers other packages than": lambda it: it.replace(b"Version: 0.1.1-1\n", b"Version: 9.9.9-1\n", 1),
            "pool/x.deb is missing": lambda it: it + more,
            "an odd line: ' '": lambda it: it.rstrip(b"\n") + b"\n \n" + more.lower(),
            "an odd line: 'version: 99'": lambda it: b"version: 99\n" + it,
            "a field twice, .*: Filename": lambda it: it.replace(b"\nSHA256", b"\nFilename: pool/x.deb\nSHA256", 1),
            "one that is not ours: Provides": lambda it: b"Provides: sudo\n" + it,
            "odd characters": lambda it: it.replace(b"more\n", b"more\r\n", 1),
            "lacks .'Version'.": lambda it: it.replace(b"Version: 0.1.1-1\n", b"", 1),
        }.items():
            with self.subTest(why):
                self.good()
                self.change(AMD64, change)
                write_gzip(content(self.path("good", AMD64)).decode(), self.path("good", AMD64 + ".gz"))
                self.sign_again()
                self.refused(why, self.check)
                shutil.rmtree(self.path("good"))
        self.good()
        self.change(AMD64, lambda it: it + b"\n")
        self.sign_again()
        self.refused("the two lists for amd64 differ", self.check)
        shutil.rmtree(self.path("good"))
        self.good()
        self.change(f"{SUITE}/Release", lambda it: b"Acquire-By-Hash: yes\n" + it)
        self.sign_again()
        self.refused("one that is not ours: Acquire-By-Hash", self.check)

    def test_signed_lists_for_dnf_with_anything_else_are_refused(self):
        primary = lambda change: (  # noqa: E731
            lambda at: write_gzip(change(gzip.decompress(content(f"{at}/repodata/primary.xml.gz")).decode()), at, "repodata/primary.xml.gz")
            or write_repomd(at)
        )
        for why, change in {
            "names other lists": lambda at: write_repomd(at, ("primary", "other")),
            "names something odd: .*data other": lambda at: write_repomd(at, ("primary", "filelists", "other", "other")),
            "names other lists, or .*updateinfo": lambda at: (
                write_gzip("", at, "repodata/updateinfo.xml.gz"),
                write_repomd(at, ("primary", "filelists", "other", "updateinfo")),
            ),
            "that not every rpm reads: .*zst": lambda at: (
                os.rename(f"{at}/repodata/other.xml.gz", f"{at}/repodata/other.xml.zst"),
                write_repomd(
                    at,
                    ("primary", "filelists"),
                    f"<data type='other'><checksum>{sha256(content(f'{at}/repodata/other.xml.zst'))}</checksum>"
                    "<location href='repodata/other.xml.zst'/></data>",
                ),
            ),
            "names something odd: more": lambda at: write_repomd(at, more="<more xmlns=''/>"),
            "something else than packages": primary(lambda it: it.replace("<package ", "<package xmlns='x' ", 1)),
            "that replaces others: .*obsoletes": primary(
                lambda it: it.replace("</package>", "<format><o:obsoletes xmlns:o='http://linux.duke.edu/metadata/rpm'/></format></package>", 1)
            ),
            "that replaces others: .*conflicts": primary(lambda it: it.replace("</package>", "<format><conflicts/></format></package>", 1)),
            "has 2 times name": primary(lambda it: it.replace("<name>", "<name>sudo</name><name>", 1)),
            "more of a place than its path": primary(lambda it: it.replace("<location ", "<location xml:base='https://example.com/' ", 1)),
            "or before every other version": primary(lambda it: it.replace("epoch='0'", "epoch='1'", 1)),
            "has rpm/.* twice": primary(lambda it: it.replace("<package ", it[it.index("<package ") : it.index("</package>") + 10] + "<package ", 1)),
            "offers other packages": primary(lambda it: it.replace("<name>licketysync<", "<name>sudo<", 1)),
        }.items():
            with self.subTest(why):
                self.good()
                change(self.path("good/rpm"))
                self.sign_again()
                self.refused(why, self.check)
                shutil.rmtree(self.path("good"))

    def test_lists_that_were_signed_at_two_times_are_refused(self):
        self.good()
        before = content(self.path("good", SUITE, "InRelease"))
        self.dated(datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=1))
        with open(self.path("good", SUITE, "InRelease"), "wb") as file:
            file.write(before)
        self.refused("InRelease and Release differ", self.check)

    def test_a_signed_release_file_of_another_form_is_refused(self):
        for change in (
            lambda it: it.replace(b"Label: LicketySync\n", b""),
            lambda it: b"Origin: other\n\n" + it,
        ):
            self.good()
            self.change(f"{SUITE}/Release", change)
            self.sign_again()
            self.refused("Release has other fields", self.check)
            shutil.rmtree(self.path("good"))

    def test_lists_that_are_not_signed_are_refused(self):
        self.good()
        at = self.path("good", SUITE)
        os.remove(os.path.join(at, "InRelease"))
        # A message in gpg's form, but with no signature.
        REAL_RUN("gpg", "--homedir", self.top, "--batch", "--armor", "--output", f"{at}/InRelease", "--store", f"{at}/Release")
        self.refused("gpg failed", self.check)

    def test_signed_lists_with_too_few_are_refused(self):
        self.good()
        os.remove(self.path("good", AMD64 + ".gz"))
        self.sign_again()
        self.refused("names other lists", self.check)


class Publish(Base):
    def setUp(self):
        super().setUp()
        self.git("init", "--quiet", "--bare", "--initial-branch", "main", self.path("remote"))
        shutil.copytree(self.public, self.path("top", release.REPOSITORY_PUBLIC))
        self.good()

    def git(self, *words):
        return REAL_RUN("git", *words).strip()

    def there(self):
        """The commit on the branch, or nothing."""
        return self.git("-C", self.path("remote"), "for-each-ref", "--format=%(objectname)", "refs/heads/main")

    def publish(self, directory="good", typed=NEW):
        words = self.path("top"), self.path("remote"), self.path(directory)
        before = os.listdir(self.top)
        try:
            return quietly(publish_repository.publish, *words, typed=[typed])
        finally:
            self.assertEqual(os.listdir(self.top), before)

    def older(self):
        """Another repository with an older version, signed later."""
        self.sign("older", OLD)
        self.addCleanup(shutil.rmtree, os.path.join(self.made, "older"))
        shutil.copytree(os.path.join(self.made, "older"), self.path("older"))

    def signed_before(self, repository):
        """As if it had been signed yesterday, and so valid for a day less."""
        text = sign_release.read(self.path(repository, SUITE), "Release")
        for name in "Date", "Valid-Until":
            old = re.search(rf"^{name}: (.*)$", text, re.M)[1]
            day = email.utils.parsedate_to_datetime(old) - datetime.timedelta(days=1)
            text = text.replace(old, email.utils.format_datetime(day, usegmt=True))
        self.change(f"{SUITE}/Release", lambda _: text.encode(), repository)
        self.sign_again(repository)

    def test_exactly_the_files_are_there_in_one_commit(self):
        self.assertIn("LicketySync 0.1.1, 0.1.0", self.publish())
        self.git("clone", "--quiet", "--config", "core.autocrlf=false", self.path("remote"), self.path("elsewhere"))
        shutil.rmtree(self.path("elsewhere/.git"))
        self.assertEqual(content(self.path("elsewhere/CNAME")), b"packages.licketysync.com\n")
        for name in "CNAME", ".nojekyll", "index.html":
            os.remove(self.path("elsewhere", name))
        self.assertEqual(self.check(self.path("elsewhere"))[0], [NEW, OLD])
        self.assertIn("There now: 0.1.1", self.publish())
        self.assertEqual(self.git("-C", self.path("remote"), "rev-list", "--count", "main"), "1")

    def test_the_first_versions_make_way_for_the_next(self):
        self.older()
        self.publish("older", OLD)
        self.sign("later", NEW, OLD)
        self.addCleanup(shutil.rmtree, os.path.join(self.made, "later"))
        shutil.copytree(os.path.join(self.made, "later"), self.path("later"))
        self.assertIn("There now: 0.1.0, signed", self.publish("later"))
        files = self.git("-C", self.path("remote"), "ls-tree", "-r", "--name-only", "main").split("\n")
        self.assertEqual(len(files), 26 + 3)

    def test_nobody_is_taken_back(self):
        self.publish()
        before = self.there()
        self.older()
        self.refused("0.1.1, signed .*, is there already: 0.1.0, .* would take people back", self.publish, "older", OLD)
        shutil.copytree(self.path("good"), self.path("later"))
        self.signed_before("later")
        self.refused("would take people back", self.publish, "later")
        self.assertEqual(self.there(), before)

    def test_a_newer_version_in_an_older_list_is_refused(self):
        self.older()
        self.publish("older", OLD)
        self.signed_before("good")
        # apt keeps the list that it has when it is offered one from before it.
        self.refused("would take people back", self.publish)

    def test_a_list_from_the_future_can_be_replaced(self):
        ahead = datetime.timedelta(days=400)
        with mock.patch.object(publish_repository.sign_repository, "check", lambda *it, real=sign_repository.check, **_: real(*it, published=True)):
            text = sign_release.read(self.path("good", SUITE), "Release")
            for name in "Date", "Valid-Until":
                old = re.search(rf"^{name}: (.*)$", text, re.M)[1]
                text = text.replace(old, email.utils.format_datetime(email.utils.parsedate_to_datetime(old) + ahead, usegmt=True))
            self.change(f"{SUITE}/Release", lambda _: text.encode())
            self.sign_again()
            self.publish()
        shutil.rmtree(self.path("good"))
        self.good()
        self.publish()

    def test_what_git_warns_of_is_no_answer(self):
        with mock.patch.object(publish_repository, "run", self.warning):
            for _ in "with nothing there", "with a repository there":
                self.publish()
        self.assertNotEqual(self.there(), "")

    def warning(self, *words, **how):
        """git, which warns of something each time."""
        return run("sh", "-c", 'echo "Warning: a new host" >&2; exec "$0" "$@"', *words, **how)

    def test_a_push_that_did_not_arrive_is_told(self):
        def lost(*words, **how):
            return "" if "push" in words else run(*words, **how)

        with mock.patch.object(publish_repository, "run", lost):
            self.refused("does not have it: run this again", self.publish)

    def test_a_remote_is_no_option(self):
        words = self.path("top"), f"--upload-pack=touch {self.path('ran')}", self.path("good")
        self.refused("not a repository", publish_repository.publish, *words)
        self.assertFalse(os.path.exists(self.path("ran")))

    def test_only_the_version_typed_out_publishes(self):
        for typed in "", "yes", OLD:
            self.refused("not published", self.publish, typed=typed)
        self.assertEqual(self.there(), "")

    def test_what_is_not_signed_well_is_not_published(self):
        self.change(f"deb/pool/licketysync_{NEW}-1_amd64.deb", lambda it: it + b"x")
        self.refused("is not the file that the signed list names", self.publish)
        self.assertEqual(self.there(), "")

    def test_what_somebody_else_put_there_stops_it(self):
        self.publish()
        self.git("clone", "--quiet", self.path("remote"), self.path("elsewhere"))
        sign_release.write("", self.path("elsewhere/deb/pool/thief.deb"))
        self.git("-C", self.path("elsewhere"), "add", "--force", ".")
        self.git("-C", self.path("elsewhere"), "commit", "--quiet", "--message", "x")
        self.git("-C", self.path("elsewhere"), "push", "--quiet", "origin", "HEAD")
        self.refused("in no list: deb/pool/thief.deb", self.publish)
        # As CONTRIBUTING.md has it.
        with open(os.path.join(TOP, "CONTRIBUTING.md"), encoding="utf-8") as file:
            command = re.search(r"`(git push --force REMOTE .*)`", file.read())[1]
        REAL_RUN("sh", "-ec", command.replace("REMOTE", self.path("remote")), cwd=self.path("elsewhere"))
        self.assertIn("There now: no packages", self.publish())

    def test_a_push_from_elsewhere_meanwhile_is_not_lost(self):
        def push_first(_):
            self.git("clone", "--quiet", self.path("remote"), self.path("elsewhere"))
            self.git("-C", self.path("elsewhere"), "commit", "--quiet", "--allow-empty", "--message", "x")
            self.git("-C", self.path("elsewhere"), "push", "--quiet", "origin", "HEAD:main")
            return NEW

        words = self.path("top"), self.path("remote"), self.path("good")
        for _ in "with nothing there", "with a repository there":
            with contextlib.redirect_stdout(io.StringIO()), mock.patch("builtins.input", push_first):
                self.refused("git failed", publish_repository.publish, *words)
            self.assertEqual(self.there(), self.git("-C", self.path("elsewhere"), "rev-parse", "HEAD"))
            shutil.rmtree(self.path("elsewhere"))
            self.git("-C", self.path("remote"), "update-ref", "-d", "refs/heads/main")
            self.publish()


class Commands(unittest.TestCase):
    def test_other_words_show_how_each_is_used(self):
        for script in sign_repository, publish_repository:
            for words in [], ["sign", "a", "b", "c", "d"], ["new-keys"], ["a", "b", "c"]:
                with self.assertRaisesRegex(SystemExit, "Usage: "):
                    script.main(words)

    def test_the_words_get_where_they_belong(self):
        here = os.path.abspath
        for script, function, words, given in (
            (sign_repository, "new_keys", ["new-keys", "-k", "s", "p"], [here("-k"), here("s"), here("p")]),
            (sign_repository, "new_spare", ["new-spare", "p", "s", "n"], [here("p"), here("s"), here("n")]),
            (sign_repository, "sign", ["sign", "k", "p", "r", "o", "1", "0"], [here(it) for it in ("k", "p", "r", "o", "1", "0")]),
            (publish_repository, "publish", ["user@host:it", "d"], [publish_repository.TOP, "user@host:it", here("d")]),
        ):
            with mock.patch.object(script, function) as called, mock.patch.object(sign_release, "careful") as careful:
                script.main(words)
            called.assert_called_once_with(*given)
            self.assertEqual(careful.called, script is sign_repository)
        with self.assertRaisesRegex(SystemExit, "Usage: "):
            sign_repository.main(["sign", "k", "p", "r", "o", "2", "1", "0"])

    def settings(self, name):
        """The lines of a file that a package brings, but the comments."""
        with open(os.path.join(TOP, "packaging/linux/repository", name), encoding="utf-8") as file:
            return [it for it in file.read().split("\n") if it and not it.startswith("#")]

    def test_the_packages_let_the_repository_do_no_more_than_this(self):
        """threat-model.md TM-29. check_packages.py only sees that they are packed."""
        self.assertEqual(
            self.settings("licketysync.sources"),
            [
                "Enabled: yes",
                "Types: deb",
                "URIs: https://packages.licketysync.com/deb",
                "Suites: stable",
                "Components: main",
                "Architectures: @ARCHITECTURE@",
                "Signed-By: /usr/share/keyrings/licketysync-repository.gpg",
            ],
        )
        self.assertEqual(
            [it for it in self.settings("preferences") if not it.startswith("Explanation: ")],
            [
                "Package: licketysync",
                "Pin: origin packages.licketysync.com",
                "Pin-Priority: 500",
                "Package: *",
                "Pin: origin packages.licketysync.com",
                "Pin-Priority: -1",
            ],
        )
        self.assertEqual(
            self.settings("licketysync.repo"),
            [
                "[licketysync]",
                "name=LicketySync",
                "baseurl=https://packages.licketysync.com/@KEYS@/../rpm",
                "enabled=1",
                "includepkgs=licketysync",
                "gpgcheck=1",
                "repo_gpgcheck=1",
                "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-licketysync",
                "       file:///etc/pki/rpm-gpg/RPM-GPG-KEY-licketysync-repository",
                "       file:///etc/pki/rpm-gpg/RPM-GPG-KEY-licketysync-repository2",
                "skip_if_unavailable=1",
            ],
        )
        packed = "\n".join(self.settings("contents.yaml"))
        for path in (
            "/etc/apt/sources.list.d/licketysync.sources",
            "/etc/apt/preferences.d/licketysync",
            "/usr/share/keyrings/licketysync-repository.gpg",
            "/etc/yum.repos.d/licketysync.repo",
            *(f"/etc/pki/rpm-gpg/RPM-GPG-KEY-licketysync{it}" for it in ("", "-repository", "-repository2")),
        ):
            self.assertIn(f"    dst: {path}\n", packed)

    def test_both_scripts_name_the_same_keys_and_place(self):
        self.assertEqual({sign_repository.KEY, sign_repository.SPARE, sign_repository.BOTH}, set(release.REPOSITORY_KEYS))
        self.assertEqual(sign_repository.VERSION, release.VERSION)
        self.assertEqual(publish_repository.HOST, "packages.licketysync.com")
        self.assertEqual(sign_repository.COMPUTERS, {deb: rpm for _, deb, rpm in release.COMPUTERS.values() if deb})


if __name__ == "__main__":
    unittest.main()
