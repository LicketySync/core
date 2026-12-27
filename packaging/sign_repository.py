#!/usr/bin/env python3
"""Makes and signs the package repository that apt and dnf take updates from
(CONTRIBUTING.md, "The package repository"), out of releases that
sign_release.py has signed. It uses no network; the keys are handled as there.
Needs that file beside it and what it needs, and apt-ftparchive (Debian's
package apt-utils) and createrepo_c.
Usage: python3 -I sign_repository.py new-keys KEYS SPARE PUBLIC
       python3 -I sign_repository.py new-spare PUBLIC SPARE NEW_PUBLIC
       python3 -I sign_repository.py sign KEYS PUBLIC RELEASE_PUBLIC OUT SIGNED [PREVIOUS]
       python3 -I sign_repository.py check PUBLIC DIR
new-keys  makes two KeePass databases with a secret key each: KEYS, and SPARE to
          be kept elsewhere for the day when KEYS is lost or stolen; and PUBLIC,
          a new directory that goes into the repository as
          packaging/repository-keys, so that every package knows both keys
new-spare for when KEYS is lost or stolen: makes NEW_PUBLIC, in which the spare
          key of PUBLIC is the one in use, and SPARE, a database with a new spare
sign      makes OUT, a new directory, with the packages of the release in SIGNED
          and of the one before it in PREVIOUS, both as sign_release.py made them
          and checked with the keys in RELEASE_PUBLIC. It is valid for half a
          year: sign the same releases again before that if there is no new one
check     fails unless DIR is such a repository, whole, signed by a key in PUBLIC,
          still valid, and with nothing else in its lists than those packages. It
          does not compare what the lists say a package needs with the package"""

import base64
import contextlib
import datetime
import email.utils
import getpass
import gzip
import os
import re
import shutil
import sys
import tempfile
import xml.etree.ElementTree as xml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # which -I leaves out
import sign_release  # noqa: E402
from sign_release import OpenPGP, digest, in_memory, read, run, write  # noqa: E402

SECRET = "licketysync-repository.key"
# The key in use, the spare one, and both for apt, which takes one file.
KEY, SPARE, BOTH = "licketysync-repository.asc", "licketysync-repository2.asc", "licketysync-repository.gpg"
OWNERS = {KEY: "LicketySync repository", SPARE: "LicketySync repository, spare"}
VALID = datetime.timedelta(days=183)
# release.py lets no other through: apt, rpm and order() sort these alike.
VERSION = r"\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?"
# What the .deb and the .rpm call a processor.
COMPUTERS = {"amd64": "x86_64", "arm64": "aarch64", "armhf": "armv7hl"}
SUITE = "deb/dists/stable"
RPM_INDEX = "rpm/repodata/repomd.xml"


# Keys.


def dearmored(text, what):
    """The bytes of one OpenPGP public key, and nothing beside it."""
    it = re.fullmatch(
        r"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n([0-9A-Za-z+/=\n]+?)\n(?:=[0-9A-Za-z+/]{4}\n)?-----END PGP PUBLIC KEY BLOCK-----\n", text
    )
    if not it:
        sys.exit(f"{what} is not one OpenPGP public key")
    return base64.b64decode(it[1])


def check_public(public):
    """The fingerprints of both keys."""
    sign_release.exactly(public, [KEY, SPARE, BOTH])
    both = b"".join(dearmored(read(public, name), f"{public}/{name}") for name in (KEY, SPARE))
    with open(os.path.join(public, BOTH), "rb") as file:
        if file.read() != both:
            sys.exit(f"{public}/{BOTH} does not hold the two other keys")
    found = [sign_release.openpgp_fingerprint(public, name) for name in (KEY, SPARE)]
    if found[0] == found[1]:
        sys.exit(f"{public} has the same key twice")
    return found


def new_passphrase(path, use):
    passphrase = sign_release.draw()
    print(f"The passphrase of {path}, {use}, which is shown only now:\n\n    {passphrase}\n")
    if getpass.getpass("Keep it elsewhere than beside the keys, then type it from there: ") != passphrase:
        sys.exit("that is another one; no keys were made")
    return passphrase


def make_keys(uses, public, known=()):
    """A new key in a new database for each use, by the name of its public half;
    and `public` with those and with the ones known before."""
    tools()
    paths = [path for path, _ in uses.values()] + [public]
    for path in paths:  # nothing of anyone's is replaced
        if os.path.lexists(path):
            sys.exit(f"{path} is there already")
        if not os.path.isdir(os.path.dirname(path)):
            sys.exit(f"there is no directory for {path}")
    if len(set(paths)) != len(paths):
        sys.exit("different names are needed")
    made = []
    with tempfile.TemporaryDirectory() as shown, contextlib.ExitStack() as stack:
        databases = {}
        for name, text in known:
            write(text, shown, name)
        for name, use in uses.items():
            work = stack.enter_context(in_memory())
            passphrase = new_passphrase(*use)
            with OpenPGP(work) as openpgp:
                # RSA, which every apt and rpm that we support takes. It never
                # expires: what is signed with it does, and an installed package
                # could not fetch a newer key.
                openpgp.gpg("--quick-generate-key", OWNERS[name], "rsa4096", "sign", "never", passphrase=passphrase)
                openpgp.gpg("--armor", "--output", os.path.join(shown, name), "--export", OWNERS[name])
                to = os.path.join(work, SECRET)
                openpgp.gpg("--armor", "--output", to, "--export-secret-keys", OWNERS[name], passphrase=passphrase)
            databases[name] = sign_release.Database(work, passphrase)
            databases[name].create()
            databases[name].put(SECRET, work)
        with open(os.path.join(shown, BOTH), "xb") as file:
            for name in KEY, SPARE:
                file.write(dearmored(read(shown, name), name))
        fingerprints = check_public(shown)
        try:
            os.mkdir(public)
            made.append(public)
            for name in KEY, SPARE, BOTH:
                shutil.copyfile(os.path.join(shown, name), os.path.join(public, name))
            for name, (path, _) in uses.items():
                sign_release.copy_new(databases[name].path, path)
                made.append(path)
        except BaseException:
            for path in made:
                shutil.rmtree(path) if path == public else os.remove(path)
            raise
    print(f"The key in use: {fingerprints[0]}\nThe spare key:  {fingerprints[1]}")
    print(f"Made: {', '.join(paths)}.")


def new_keys(keys, spare, public):
    make_keys({KEY: (keys, "the key in use"), SPARE: (spare, "the spare key")}, public)
    print(f"Copy {keys} to a second place, and take {spare}, with its passphrase, where nobody who")
    print("gets at the first would find it. Close this terminal: it shows both passphrases.")


def new_spare(public, spare, out):
    check_public(public)
    make_keys({SPARE: (spare, "the new spare key")}, out, [(KEY, read(public, SPARE))])
    print(f"The spare key of {public} is the one in use now. Take {spare}, with its passphrase, where nobody")
    print("who gets at that one would find it. Close this terminal: it shows the passphrase.")


# The repository.


def order(version):
    """Sorts versions as apt and rpm do: 1.0.0-rc.1 before 1.0.0."""
    if not re.fullmatch(VERSION, version):
        sys.exit(f"not a version that can be released: {version}")
    numbers, _, test = version.partition("-")
    word, _, number = test.partition(".")
    return [int(it) for it in numbers.split(".")], not test, word, int(number or 0)


def names(version):
    """The packages of a version, as release.py names them."""
    debs = {f"licketysync_{version}-1_{it}.deb": it for it in COMPUTERS}
    rpms = {f"licketysync-{version}-1.{it}.rpm": it for it in COMPUTERS.values()}
    return debs, rpms


def packed(version):
    """The version as the packages have it."""
    return version.replace("-", "~", 1) + "-1"


def tools():
    sign_release.tools()
    for tool in "apt-ftparchive", "createrepo_c":
        run(tool, "--version")


def index_debs(out, now):
    os.makedirs(os.path.join(out, SUITE))
    for computer in COMPUTERS:
        said = run("apt-ftparchive", "--arch", computer, "packages", "pool", cwd=os.path.join(out, "deb"), errors=None)
        at = os.path.join(out, SUITE, "main", f"binary-{computer}")
        os.makedirs(at)
        write(said, at, "Packages")
        with open(os.path.join(at, "Packages.gz"), "xb") as file:
            file.write(gzip.compress(said.encode(), mtime=0))
    fields = {
        "Origin": "LicketySync",
        "Label": "LicketySync",
        "Suite": "stable",
        "Codename": "stable",
        "Architectures": " ".join(COMPUTERS),
        "Components": "main",
        "Description": "LicketySync, for apt",
    }
    # Written here, as apt-ftparchive cannot be told the time.
    text = "".join(f"{name}: {value}\n" for name, value in fields.items())
    text += f"Date: {email.utils.format_datetime(now, usegmt=True)}\n"
    text += f"Valid-Until: {email.utils.format_datetime(now + VALID, usegmt=True)}\n"
    text += "SHA256:\n"
    for name in sorted(tree(os.path.join(out, SUITE))):
        path = os.path.join(out, SUITE, name)
        text += f" {digest(path)} {os.path.getsize(path)} {name}\n"
    write(text, out, SUITE, "Release")


def index_rpms(out):
    # gzip, since zstd, which newer versions of it choose, is not read everywhere.
    known = run("createrepo_c", "--help")
    words = ["--general-compress-type=gz"] if "--general-compress-type" in known else []
    run("createrepo_c", "--quiet", "--no-database", *words, os.path.join(out, "rpm"))


def sign(keys, public, release_public, out, *signed):
    tools()
    fingerprints = check_public(public)
    if not os.path.isfile(keys):
        sys.exit(f"{keys} is not a KeePass database")
    if os.path.lexists(out):  # nothing of anyone's is replaced
        sys.exit(f"{out} is there already")
    unfinished = out + sign_release.UNFINISHED
    if os.path.lexists(unfinished):
        sys.exit(f"{unfinished} is from a run that was cut off: remove it, and sign again")
    versions = {}
    for directory in signed:
        version, commit, sums = sign_release.check(release_public, directory)
        packages = [*names(version)[0], *names(version)[1]]
        if missing := sorted(set(packages) - sums.keys()):
            sys.exit(f"{directory} lacks {', '.join(missing)}")
        print(f"LicketySync {version}, commit {commit}")
        versions[version] = {name: (directory, sums[name]) for name in packages}
    newest = list(versions)[0]
    if len(versions) != len(signed) or newest != max(versions, key=order):
        sys.exit("give the newest version first, then the one before it")
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    print(f"Now it is {now:%d %B %Y, %H:%M} UTC. If not, set this computer's clock first: nobody could update.")
    if input("The version that everybody is to get: ").strip() != newest:
        sys.exit(f"that is not {newest}: nothing was signed")
    with in_memory() as work:
        database = sign_release.Database(work, getpass.getpass("Passphrase of the repository's key: "))
        shutil.copyfile(keys, database.path)
        database.get(SECRET, work)
        os.mkdir(unfinished)
        try:
            for packages in versions.values():
                for name, (directory, value) in packages.items():
                    to = os.path.join(unfinished, "deb/pool" if name.endswith(".deb") else "rpm")
                    os.makedirs(to, exist_ok=True)
                    shutil.copyfile(os.path.join(directory, name), os.path.join(to, name))
                    if digest(to, name) != value:
                        sys.exit(f"{name} is not the file that was signed")
            index_debs(unfinished, now)
            index_rpms(unfinished)
            with OpenPGP(work) as openpgp:
                openpgp.gpg("--import", os.path.join(work, SECRET))
                if openpgp.fingerprints() - set(fingerprints):
                    sys.exit(f"the key in {keys} is none of those in {public}")
                openpgp.unlock(database.passphrase)
                make = lambda how, name, to: openpgp.gpg(  # noqa: E731
                    "--digest-algo", "SHA512", *how, "--output", os.path.join(unfinished, to), os.path.join(unfinished, name)
                )
                make(["--clear-sign"], f"{SUITE}/Release", f"{SUITE}/InRelease")
                make(["--armor", "--detach-sign"], f"{SUITE}/Release", f"{SUITE}/Release.gpg")
                make(["--armor", "--detach-sign"], RPM_INDEX, f"{RPM_INDEX}.asc")
            have, _, until = check(public, unfinished)
            if have != sorted(versions, key=order, reverse=True):
                sys.exit(f"the lists name other versions: {have}")
            os.rename(unfinished, out)
        except BaseException:
            shutil.rmtree(unfinished)
            raise
    print(f"Signed and checked: {out}, valid until {until:%d %B %Y}.")
    print("Next, on the computer with the repository: packaging/publish_repository.py")


# Checking it, whatever the programs that wrote the lists have put into them.


def tree(directory):
    """Every file below it, by its path; stops if there is anything else."""
    found = set()
    for at, directories, files in os.walk(directory):
        for name in *directories, *files:
            path = os.path.join(at, name)
            if os.path.islink(path) or not (os.path.isfile(path) or os.path.isdir(path)):
                sys.exit(f"{path} is no plain file")
        found |= {os.path.relpath(os.path.join(at, name), directory) for name in files}
    return found


def same(directory, name, value):
    if not os.path.isfile(os.path.join(directory, name)):
        sys.exit(f"{directory}/{name} is missing")
    if digest(directory, name) != value:
        sys.exit(f"{directory}/{name} is not the file that the signed list names")


RELEASE_FIELDS = "Origin", "Label", "Suite", "Codename", "Architectures", "Components", "Description", "Date", "Valid-Until", "SHA256"
PACKAGE_FIELDS = (
    *("Package", "Version", "Architecture", "Filename", "Size", "MD5sum", "SHA1", "SHA256", "SHA512"),
    *("Priority", "Section", "Maintainer", "Installed-Size", "Homepage", "Description"),
    *("Depends", "Recommends", "Suggests"),
)


def stanzas(text, known, what):
    """The fields of each part of a list for apt. Whatever apt might read in
    another way than this is refused."""
    if not re.fullmatch(r"[ -~\n]*", text):
        sys.exit(f"{what} has odd characters")
    found = []
    for part in re.split(r"\n\n+", text.strip("\n")):
        fields = {}
        for line in part.split("\n"):
            if name := re.fullmatch(r"([A-Z][A-Za-z0-9-]*):(?: (\S.*))?", line):
                if name[1] in fields or name[1] not in known:
                    sys.exit(f"{what} has a field twice, or one that is not ours: {name[1]}")
                fields[name[1]] = name[2] or ""
                last = name[1]
            elif fields and re.fullmatch(r" \S.*", line):
                fields[last] += "\n" + line
            else:
                sys.exit(f"{what} has an odd line: {line!r}")
        found.append(fields)
    return found


def only(element, name, space):
    """The one child of this name."""
    found = element.findall(f"{space}{name}")
    if len(found) != 1:
        sys.exit(f"a list for dnf has {len(found)} times {name} where one belongs")
    return found[0]


def location(element, space):
    it = only(element, "location", space)
    if it.keys() != ["href"]:  # it could lead to another server
        sys.exit(f"a list for dnf says more of a place than its path: {it.attrib}")
    return "rpm/" + it.get("href")


def check(public, directory, published=False):
    """The versions, the newest first; when it was signed, and until when it is
    valid. One that is published already may be too old, or from a wrong clock."""
    check_public(public)
    have = tree(directory)
    suite = os.path.join(directory, SUITE)
    with tempfile.TemporaryDirectory() as home:
        run("gpg", "--batch", "--no-options", "--homedir", home, "--import", os.path.join(public, BOTH))
        # Only our keys are there.
        verify = lambda *words: run("gpg", "--batch", "--no-options", "--homedir", home, "--trust-model", "always", *words)  # noqa: E731
        covered = os.path.join(home, "covered")
        verify("--output", covered, "--verify", os.path.join(suite, "InRelease"))
        release = read(covered)
        verify("--verify", os.path.join(suite, "Release.gpg"), os.path.join(suite, "Release"))
        verify("--verify", os.path.join(directory, f"{RPM_INDEX}.asc"), os.path.join(directory, RPM_INDEX))
    if release != read(suite, "Release"):
        sys.exit(f"{suite}: InRelease and Release differ")
    parts = stanzas(release, RELEASE_FIELDS, f"{suite}/Release")
    if [it.keys() for it in parts] != [set(RELEASE_FIELDS)]:
        sys.exit(f"{suite}/Release has other fields")
    (fields,) = parts
    signed, until = (email.utils.parsedate_to_datetime(fields[it]) for it in ("Date", "Valid-Until"))
    if until - signed != VALID:
        sys.exit(f"{directory} is valid for {until - signed}")
    now = datetime.datetime.now(datetime.UTC)
    if not published and until < now:
        sys.exit(f"{directory} is valid no longer, since {until}: sign it again")
    if not published and signed > now + datetime.timedelta(minutes=5):
        sys.exit(f"{directory} was signed in the future, at {signed}: a clock is wrong, and apt would refuse it")
    named = {f"{SUITE}/{it}" for it in ("InRelease", "Release", "Release.gpg")} | {RPM_INDEX, f"{RPM_INDEX}.asc"}
    versions, lists = {}, dict((name, value) for value, name in re.findall(r"^ ([0-9a-f]{64}) \d+ (\S+)$", fields["SHA256"], re.M))
    expected = {f"main/binary-{it}/Packages{end}" for it in COMPUTERS for end in ("", ".gz")}
    if lists.keys() != expected or fields["SHA256"].count("\n") != len(expected):
        sys.exit(f"{suite}/Release names other lists: {sorted(lists)}")
    for name, value in lists.items():
        same(suite, name, value)
        named.add(f"{SUITE}/{name}")
    for computer in COMPUTERS:
        text = read(suite, f"main/binary-{computer}/Packages")
        with gzip.open(os.path.join(suite, f"main/binary-{computer}/Packages.gz"), "rt", encoding="utf-8", newline="") as file:
            if file.read() != text:
                sys.exit(f"{suite}: the two lists for {computer} differ")
        for it in stanzas(text, PACKAGE_FIELDS, f"the list for {computer}"):
            if missing := {"Package", "Version", "Architecture", "Filename", "SHA256"} - it.keys():
                sys.exit(f"the list for {computer} lacks {sorted(missing)}")
            file = f"deb/{it['Filename']}"
            same(directory, file, it["SHA256"])
            named.add(file)
            versions.setdefault((it["Version"], file), set()).add((it["Package"], it["Architecture"], computer))
    space = "{http://linux.duke.edu/metadata/repo}"
    index = {}
    for it in xml.parse(os.path.join(directory, RPM_INDEX)).getroot():
        if it.tag == f"{space}revision":
            continue
        if it.tag != f"{space}data" or it.get("type") in index:
            sys.exit(f"{directory}/{RPM_INDEX} names something odd: {it.tag} {it.get('type')}")
        file = index[it.get("type")] = location(it, space)
        same(directory, file, only(it, "checksum", space).text)
        named.add(file)
    if index.keys() != {"primary", "filelists", "other"} or not all(it.endswith(".gz") for it in index.values()):
        sys.exit(f"{directory}/{RPM_INDEX} names other lists, or some that not every rpm reads: {index}")
    space = "{http://linux.duke.edu/metadata/common}"
    with gzip.open(os.path.join(directory, index["primary"])) as file:
        root = xml.parse(file).getroot()
    for it in root:
        if it.tag != f"{space}package":
            sys.exit(f"{index['primary']} has something else than packages: {it.tag}")
        # dnf would remove what these name, whatever the package itself says.
        if odd := {part.tag for part in it.iter() if part.tag.rpartition("}")[2] in ("obsoletes", "conflicts")}:
            sys.exit(f"{index['primary']} has a package that replaces others: {odd}")
        file, version = location(it, space), only(it, "version", space)
        same(directory, file, only(it, "checksum", space).text)
        named.add(file)
        name, computer = (only(it, what, space).text for what in ("name", "arch"))
        number = f"{version.get('ver')}-{version.get('rel')}"
        if version.get("epoch") != "0" or (number, file) in versions:
            sys.exit(f"{index['primary']} has {file} twice, or before every other version")
        versions[number, file] = {(name, computer, computer)}
    if odd := sorted(have ^ named):
        sys.exit(f"missing from {directory}, or there and in no list: {', '.join(odd)}")
    # Each version has all of its packages, under its own names, and nothing else is offered.
    found = {re.sub("^licketysync[_-]|-1[_.][a-z0-9_]+[.](deb|rpm)$", "", os.path.basename(file)) for _, file in versions}
    wanted = {}
    for version in found:
        debs, rpms = names(version)
        for where, files in ("deb/pool", debs), ("rpm", rpms):
            wanted |= {(packed(version), f"{where}/{name}"): {("licketysync", it, it)} for name, it in files.items()}
    if versions != wanted:
        sys.exit(f"{directory} offers other packages than whole versions of LicketySync")
    return sorted(found, key=order, reverse=True), signed, until


def main(words):
    # So that none begins with a "-" where it is handed on to a program.
    match [*words[:1], *map(os.path.abspath, words[1:])]:
        case ["new-keys", keys, spare, public]:
            sign_release.careful()
            new_keys(keys, spare, public)
        case ["new-spare", public, spare, out]:
            sign_release.careful()
            new_spare(public, spare, out)
        case ["sign", keys, public, release_public, out, *signed] if len(signed) in (1, 2):
            sign_release.careful()
            sign(keys, public, release_public, out, *signed)
        case ["check", public, directory]:
            versions, _, until = check(public, directory)
            print(f"LicketySync {', '.join(versions)}, as signed, valid until {until:%d %B %Y}")
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
