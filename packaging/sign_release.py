#!/usr/bin/env python3
"""Signs a release that compare_release.py has compared, with keys that are in a
KeePass database of their own (CONTRIBUTING.md, "Making a release"). This one
file is all of ours that has to be there. It uses no network and never the
person's own GnuPG directory or KeePass database. Outside the database the keys
are only in /dev/shm, under their passphrase, while this runs. Needs Linux,
minisign 2 (ci/minisign-install.sh; the one beside this file is taken first),
keepassxc-cli, gpg, and rpm's rpmsign and rpmkeys.
Usage: python3 -I sign_release.py new-keys KEYS PUBLIC
       python3 -I sign_release.py sign KEYS COMPARED OUT
       python3 -I sign_release.py check PUBLIC DIR
       python3 -I sign_release.py fingerprints PUBLIC
new-keys      makes KEYS, a new KeePass database (.kdbx) with three secret keys,
              under one passphrase that it draws and shows, and PUBLIC, a new
              directory that goes into the repository as packaging/release-keys
sign          asks for the passphrase and for the code that the comparison
              showed; then makes OUT, a new directory, with the files of
              COMPARED, the .rpm files signed, SHA256SUMS and its two
              signatures, and notes in KEYS what it has signed
check         fails unless DIR has exactly the files that its SHA256SUMS names,
              signed with both keys in PUBLIC
fingerprints  prints the public keys as they are published elsewhere"""

import base64
import ctypes
import getpass
import hashlib
import os
import re
import resource
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import tempfile

LIST = "COMPARED"
SUMS = "SHA256SUMS"
# minisign's keys: the file, what a key of its kind begins with, what a signature
# ends in, its name. Ed25519 is for minisign before 2.0, which distributions have.
MINISIGN = (
    ("licketysync.pub", b"Ed", ".minisig", "minisign, Ed25519"),
    ("licketysync2.pub", b"SL", ".minisig2", "minisign 2, SLH-DSA"),
)
OPENPGP = "licketysync.asc"
OWNER = "LicketySync releases"
# What the database holds, as attachments of its one entry.
ENTRY = OWNER
OPENPGP_SECRET = "licketysync-openpgp.key"
SIGNED = "signed"
NOTE = "# what was signed: version, commit, code\n"  # how it begins; then a line for each version
MEMORY = "/dev/shm"
# What a file and a directory are called until they are whole.
NEW, UNFINISHED = ".new", ".unfinished"
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"  # none that look alike


def secret(public):
    return public.replace(".pub", ".key")


PUBLIC = *(name for name, *_ in MINISIGN), OPENPGP
SECRET = *(secret(name) for name, *_ in MINISIGN), OPENPGP_SECRET


class ProgramFailed(SystemExit):
    """Something else than a check: a program could not do its work."""


def run(*words, say=None, env=None, may_fail=False, timeout=None, cwd=None, errors=subprocess.STDOUT):
    """What a program writes; stops if it fails. `say` is its standard input, and
    `errors` where its complaints go: None leaves them to the terminal."""
    try:
        done = subprocess.run(
            words,
            input=say or "",
            env=env,
            stdout=subprocess.PIPE,
            stderr=errors,
            cwd=cwd,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise ProgramFailed(f"{words[0]} did not end") from None
    except FileNotFoundError:
        sys.exit(f"{words[0]} is not on this computer")
    if done.returncode and not may_fail:
        raise ProgramFailed(f"{words[0]} failed:\n{done.stdout}")
    return done.stdout


def minisign(*words, say=None):
    beside = os.path.join(os.path.dirname(os.path.abspath(__file__)), "minisign")
    return run(beside if os.path.exists(beside) else "minisign", *words, say=say)


def read(*path):
    with open(os.path.join(*path), encoding="utf-8", newline="") as file:
        return file.read()


def write(text, *path):
    with open(os.path.join(*path), "x", encoding="utf-8", newline="") as file:
        file.write(text)


def digest(*path):
    with open(os.path.join(*path), "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def plain_files(directory):
    """The names in a directory that holds plain files only."""
    with os.scandir(directory) as found:
        files = {it.name: it.is_file(follow_symlinks=False) for it in found}
    if odd := sorted(name for name, plain in files.items() if not plain):
        sys.exit(f"not plain files in {directory}: {odd}")
    return files.keys()


def exactly(directory, names):
    if odd := sorted(plain_files(directory) ^ set(names)):
        sys.exit(f"missing from {directory}, or there and not listed: {', '.join(odd)}")


# The two lists. Both are written in one way only, so whatever reads as one and
# is not written back the same is refused.


def compared_text(version, commit, sums, since):
    """`since` is the commit of the version before, or "none"."""
    return f"LicketySync {version}\ncommit {commit}\nsince {since}\n" + lines(sums)


def sums_text(version, commit, sums):
    # sha256sum --check passes over lines with a "#".
    return (
        f"# LicketySync {version}, built from commit {commit}\n"
        "# Every file was built on GitHub and again on a computer of our own, with the same result.\n"
        "# The .rpm files were signed after that; BUILD-SHA256SUMS has their checksums from before.\n"
    ) + lines(sums)


def lines(sums):
    return "".join(f"{sums[name]}  {name}\n" for name in sorted(sums))


def parse(text, write_back, what):
    """The version, the commit and the checksums in a list."""
    head = re.search(r"LicketySync (\d[0-9a-z.-]*)[^0-9a-z.-].*?commit ([0-9a-f]{40})\n", text, re.DOTALL)
    sums = {name: value for value, name in re.findall(r"^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)$", text, re.M)}
    if not head or not sums or write_back(*head.groups(), sums) != text:
        sys.exit(f"{what} is not as it is written by these scripts")
    return *head.groups(), sums


def parse_compared(text, what):
    """The same, and the commit of the version before."""
    since = re.search(r"^since (none|[0-9a-f]{40})$", text, re.M)
    since = since and since[1]
    return *parse(text, lambda *it: compared_text(*it, since), what), since


def code(text):
    """Of a whole list, short enough to be typed."""
    it = hashlib.sha256(text.encode()).hexdigest()[:20]
    return " ".join(it[i : i + 4] for i in range(0, 20, 4))


# Public keys and signatures.


def public_key(public, name, kind):
    # The whole file, so that minisign cannot find another key in it.
    it = re.fullmatch(r"untrusted comment: [ -~]+\n([0-9A-Za-z+/]{56})\n", read(public, name))
    if not it or base64.b64decode(it[1])[:2] != kind:
        sys.exit(f"{public}/{name} is not a public key of its kind")
    return it[1]


def check_public(public):
    for name, kind, *_ in MINISIGN:
        public_key(public, name, kind)


def comment(version, commit):
    return f"LicketySync {version}, commit {commit}"


def check(public, directory):
    """The version, the commit and the checksums that both keys have signed."""
    check_public(public)
    text = read(directory, SUMS)
    version, commit, sums = parse(text, sums_text, f"{directory}/{SUMS}")
    for name, _, suffix, _ in MINISIGN:
        path = os.path.join(directory, SUMS)
        said = minisign("-Q", "-V", "-p", os.path.join(public, name), "-m", path, "-x", path + suffix)
        if said != comment(version, commit) + "\n":
            sys.exit(f"the signature {SUMS}{suffix} is for something else: {said}")
    exactly(directory, [*sums, SUMS, *(SUMS + suffix for _, _, suffix, _ in MINISIGN)])
    for name, value in sums.items():
        if digest(directory, name) != value:
            sys.exit(f"{directory}/{name} is not the file that was signed")
    return version, commit, sums


def without_signature(path):
    """What an .rpm file holds apart from the header with its signatures."""
    with open(path, "rb") as file:
        data = file.read()
    # The lead; then a header: a magic number, how many entries it has and how
    # many bytes they point into, both of them, and nothing up to a multiple of 8.
    if data[:4] != b"\xed\xab\xee\xdb" or data[96:100] != b"\x8e\xad\xe8\x01":
        sys.exit(f"{path} is not an .rpm file")
    entries, size = struct.unpack_from(">II", data, 104)
    end = 112 + 16 * entries + size
    end += -end % 8
    if data[end : end + 4] != b"\x8e\xad\xe8\x01":
        sys.exit(f"{path} is not a whole .rpm file")
    return data[:96], data[end:]


def openpgp_fingerprint(public, name=OPENPGP):
    with tempfile.TemporaryDirectory() as home:  # or gpg uses the person's own directory
        words = "--homedir", home, "--batch", "--no-options", "--show-keys", "--with-colons"
        said = run("gpg", *words, os.path.join(public, name))
    keys = re.findall(r"^fpr:(?:[^:]*:){8}([0-9A-F]{40}):", said, re.M)
    if len(keys) != 1:
        sys.exit(f"{public}/{name} is not one OpenPGP key")
    return keys[0]


def fingerprints(public):
    text = "The public keys of LicketySync's releases\n"
    for name, kind, _, title in MINISIGN:
        text += f"{title}: {public_key(public, name, kind)}\n"
    key = openpgp_fingerprint(public)
    return text + f"OpenPGP, .rpm files: {' '.join(key[i : i + 4] for i in range(0, 40, 4))}\n"


# What needs the secret keys. The passphrase goes to a program's standard input
# only, never into a file, a command line or the environment.


def tools():
    """Stops before anything is asked or made if a program is missing."""
    if re.match(r"minisign [01]\.", said := minisign("-v")):
        sys.exit(f"minisign 2 or later is needed: {said}")
    for tool in "rpmsign", "rpmkeys", "gpg", "keepassxc-cli":
        run(tool, "--version")


def in_memory():
    """A directory for this user alone that no disk has, unless it is swapped
    out, and that is gone at the end."""
    return tempfile.TemporaryDirectory(dir=MEMORY)


class Database:
    """A KeePass database in `work`, and never the person's own file: when a disk
    is full, keepassxc-cli cuts off the one that it writes and reports nothing.
    Its passphrase is that of the keys in it as well."""

    def __init__(self, work, passphrase):
        self.path, self.passphrase = os.path.join(work, "keys.kdbx"), passphrase

    def cli(self, command, *words, times=1):
        # Without a screen, as Qt looks for one.
        env = {**os.environ, "QT_QPA_PLATFORM": "offscreen"}
        # Not --quiet, which leaves out why it failed. It can hang on a full disk.
        return run("keepassxc-cli", command, *words, say=f"{self.passphrase}\n" * times, env=env, timeout=120)

    def create(self):
        # The passphrase is too long to be guessed, so each opening may be quick.
        self.cli("db-create", "--set-password", "--decryption-time", "100", self.path, times=2)
        self.cli("add", self.path, ENTRY)

    def put(self, name, directory):
        """Keeps a file, in place of the one with its name, and reads it back."""
        self.cli("attachment-import", "--force", self.path, ENTRY, name, os.path.join(directory, name))
        with in_memory() as back:
            self.get(name, back)
            if digest(back, name) != digest(directory, name):
                sys.exit(f"the database does not hold {name} as it was written; {MEMORY} may be full")

    def get(self, name, directory):
        self.cli("attachment-export", self.path, ENTRY, name, os.path.join(directory, name))


class OpenPGP:
    """GnuPG with a new directory in `work`, and an agent that ends with this."""

    def __init__(self, work):
        self.home = os.path.join(work, "gnupg")
        os.mkdir(self.home, 0o700)
        self.env = {**os.environ, "GNUPGHOME": self.home}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        run("gpgconf", "--kill", "gpg-agent", env=self.env, may_fail=True)

    def gpg(self, *words, passphrase=None):
        if passphrase is not None:
            words = ("--pinentry-mode", "loopback", "--passphrase-fd", "0", *words)
        return run("gpg", "--batch", "--quiet", "--no-options", *words, say=passphrase, env=self.env)

    def fingerprints(self):
        """Of every key that is here, secret ones included."""
        return set(re.findall(r"^fpr:(?:[^:]*:){8}([0-9A-F]{40}):", self.gpg("--with-colons", "--list-secret-keys"), re.M))

    def unlock(self, passphrase):
        """The agent keeps the passphrase for the ten minutes that follow."""
        with tempfile.TemporaryDirectory() as work:
            write("", work, "nothing")
            self.gpg("--output", os.path.join(work, "signature"), "--detach-sign", os.path.join(work, "nothing"), passphrase=passphrase)

    def sign(self, path, public):
        key, (lead, rest) = openpgp_fingerprint(public), without_signature(path)
        run("rpmsign", f"--define=_gpg_name {key}", f"--define=_gpg_path {self.home}", "--addsign", path, env=self.env)
        if without_signature(path) != (lead, rest):
            sys.exit(f"signing {path} has changed more than its signature")
        with tempfile.TemporaryDirectory() as work:
            database = f"--define=_dbpath {work}"
            run("rpmkeys", database, "--import", os.path.join(public, OPENPGP))
            said = run("rpmkeys", database, "--checksig", "--verbose", path)
        # An .rpm file without a signature passes as well, so this one is looked for.
        if not re.search(rf"^ .*signature.*(?:{key[-16:]}|{key[-8:]}): ok$", said, re.M | re.I):
            sys.exit(f"{path} has no good signature:\n{said}")


def minisign_all(keys, path, text, passphrase):
    for name, _, suffix, _ in MINISIGN:
        key = os.path.join(keys, secret(name))
        minisign("-S", "-s", key, "-m", path, "-x", path + suffix, "-t", text, say=passphrase + "\n")


def sign(keys, compared, out):
    tools()
    if not os.path.isfile(keys):
        sys.exit(f"{keys} is not a KeePass database")
    if os.path.lexists(out):  # nothing of anyone's is replaced
        sys.exit(f"{out} is there already")
    for left in os.path.realpath(keys) + NEW, out + UNFINISHED:
        if os.path.lexists(left):
            sys.exit(f"{left} is from a run that was cut off: remove it, and sign again")
    with in_memory() as work:
        database = Database(work, getpass.getpass("Passphrase of the keys: "))
        shutil.copyfile(keys, database.path)
        sign_with(database, keys, work, compared, out)
    print(f"Signed and checked: {out}. Copy {keys} to its second place: it knows now what was signed.")
    print("Next, on the computer with the repository: packaging/publish_release.py")


def sign_with(database, keys, work, compared, out):
    was = digest(database.path)
    for name in (*PUBLIC, *SECRET, SIGNED):
        database.get(name, work)
    text = read(compared, LIST)
    version, commit, sums, since = parse_compared(text, f"{compared}/{LIST}")
    exactly(compared, [*sums, LIST])
    if SUMS in {name[: len(SUMS)] for name in sums}:
        sys.exit(f"{compared} has a file with the name of a signature")
    note = read(work, SIGNED)
    if not re.fullmatch(re.escape(NOTE) + r"([0-9][0-9a-z.-]* [0-9a-f]{40} [0-9a-f ]{24}\n)*", note):
        sys.exit(f"what was signed before cannot be read from {keys}; {MEMORY} may be full")
    before = note.splitlines()[1:]
    line = f"{version} {commit} {code(text)}"
    others = [it.split() for it in before if it.split()[0] != version]
    print(f"LicketySync {version}, {len(sums)} files\ncommit {commit}")
    print("Signed before with these keys: " + (", ".join(it.split()[0] for it in before) or "nothing"))
    if any(it.split()[0] == version and it != line for it in before):
        sys.exit(f"other files were signed as {version} before; a version is signed once")
    # The comparison listed the commits after `since`. A tag that somebody else
    # added would have hidden those before it.
    if since not in {it[1] for it in others} and (others or since != "none"):
        if since == "none":
            sys.exit("the comparison knew no version before this one: push the tag of the last one there, and compare again")
        sys.exit(
            f"the comparison listed the new commits since {since}, which is not among those signed.\n"
            f"Is {keys} the newest copy? If it is, look at the tags in your clone, remove one that is no\n"
            "release, and compare again"
        )
    if "".join(input("The code that the comparison showed: ").lower().split()) != code(text).replace(" ", ""):
        sys.exit("that is not the code of these files: do not sign them")
    # It gets its name when the database knows of it.
    done, out = out, out + UNFINISHED
    os.mkdir(out)
    try:
        for name, value in sums.items():
            # What is signed is the copy, and that is what is looked at.
            shutil.copyfile(os.path.join(compared, name), os.path.join(out, name))
            if digest(out, name) != value:
                sys.exit(f"{name} is not the file that was compared")
        with OpenPGP(work) as openpgp:
            openpgp.gpg("--import", os.path.join(work, OPENPGP_SECRET))
            openpgp.unlock(database.passphrase)
            for name in sorted(sums):
                if name.endswith(".rpm"):
                    openpgp.sign(os.path.join(out, name), work)
                    sums[name] = digest(out, name)
        write(sums_text(version, commit, sums), out, SUMS)
        minisign_all(work, os.path.join(out, SUMS), comment(version, commit), database.passphrase)
        check(work, out)
        if line not in before:
            with open(os.path.join(work, SIGNED), "a", encoding="utf-8") as file:
                file.write(line + "\n")
            database.put(SIGNED, work)
            if digest(keys) != was:
                sys.exit(f"{keys} was changed meanwhile: close it elsewhere, and sign again")
            replace(keys, database.path)
        os.rename(out, done)
    except BaseException:
        shutil.rmtree(out)
        raise


def copy_new(source, path):
    """A new file of this user's alone with what `source` holds, on the disk when
    this returns, or none."""
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as file:
        try:
            with open(source, "rb") as it:
                shutil.copyfileobj(it, file)
            file.flush()
            os.fsync(file.fileno())
        except BaseException:
            os.remove(path)
            raise


def replace(path, source):
    """The file is the old one or the whole new one, whatever happens."""
    path = os.path.realpath(path)
    new = path + NEW
    copy_new(source, new)
    try:
        os.replace(new, path)
    except BaseException:
        os.remove(new)
        raise
    directory = os.open(os.path.dirname(path), os.O_RDONLY)
    os.fsync(directory)
    os.close(directory)


def draw():
    """A passphrase of 99 bits: GnuPG does little to slow down who guesses."""
    return "-".join("".join(secrets.choice(LETTERS) for _ in range(5)) for _ in range(4))


def new_keys(keys, public):
    tools()
    for path in keys, public:  # nothing of anyone's is replaced
        if os.path.lexists(path):
            sys.exit(f"{path} is there already")
        if not os.path.isdir(os.path.dirname(os.path.abspath(path))):
            sys.exit(f"there is no directory for {path}")
    passphrase = draw()
    print(f"The passphrase of the new keys, which is shown only now:\n\n    {passphrase}\n")
    if getpass.getpass("Keep it elsewhere than beside the keys, then type it from there: ") != passphrase:
        sys.exit("that is another one; no keys were made")
    with in_memory() as work:
        for name, kind, *_ in MINISIGN:
            files = "-p", os.path.join(work, name), "-s", os.path.join(work, secret(name))
            minisign("-G", *(["-E"] if kind == b"Ed" else []), *files, say=f"{passphrase}\n" * 2)
        with OpenPGP(work) as openpgp:
            # RSA, as rpm on RHEL in FIPS mode takes no Ed25519. It never expires:
            # an old package would stop to install, and rpm fetches no newer key.
            openpgp.gpg("--quick-generate-key", OWNER, "rsa4096", "sign", "never", passphrase=passphrase)
            openpgp.gpg("--armor", "--output", os.path.join(work, OPENPGP), "--export", OWNER)
            to = os.path.join(work, OPENPGP_SECRET)
            openpgp.gpg("--armor", "--output", to, "--export-secret-keys", OWNER, passphrase=passphrase)
        write(NOTE, work, SIGNED)
        shown = fingerprints(work)
        database = Database(work, passphrase)
        database.create()
        for name in (*PUBLIC, *SECRET, SIGNED):
            database.put(name, work)
        # Both are made here or it fails, and only what was made here is removed.
        os.mkdir(public)
        try:
            for name in PUBLIC:
                shutil.copyfile(os.path.join(work, name), os.path.join(public, name))
            copy_new(database.path, keys)
        except BaseException:
            shutil.rmtree(public)
            raise
    print(shown, end="")
    print(f"Made: {keys} and {public}. Copy {keys} to a second place, and again after each release.")
    print("Close this terminal: it still shows the passphrase.")


def careful():
    """No core dump has the passphrase, and a closed terminal ends this as an
    error does: the keys leave /dev/shm and gpg's agent stops."""
    # Linux hands a dump to a program such as apport whatever the limit is, except
    # when it is 1. One that is 0 already cannot be raised.
    limit = 0 if resource.getrlimit(resource.RLIMIT_CORE)[1] == 0 else 1
    resource.setrlimit(resource.RLIMIT_CORE, (limit, limit))
    ctypes.CDLL(None).prctl(4, 0)  # PR_SET_DUMPABLE: this process has no dump at all
    signals = signal.SIGHUP, signal.SIGTERM

    def end(number, _):
        for it in signals:  # a second one would end the tidying up, or gpgconf in it
            signal.signal(it, signal.SIG_IGN)
        sys.exit(128 + number)

    for it in signals:
        signal.signal(it, end)


def main(words):
    # So that none begins with a "-" where it is handed on to a program.
    match [*words[:1], *map(os.path.abspath, words[1:])]:
        case ["new-keys", keys, public]:
            careful()
            new_keys(keys, public)
        case ["sign", keys, compared, out]:
            careful()
            sign(keys, compared, out)
        case ["check", public, directory]:
            version, commit, sums = check(public, directory)
            print(f"LicketySync {version}, commit {commit}: {len(sums)} files, as signed")
        case ["fingerprints", public]:
            print(fingerprints(public), end="")
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
