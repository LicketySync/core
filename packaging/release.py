#!/usr/bin/env python3
"""Puts a release's files together (.github/workflows/release.yml). Runs
nothing of what was built.
Usage: python3 -I packaging/release.py ready REF
       python3 -I packaging/release.py parts PROGRAM LIST
       python3 -I packaging/release.py gather BUILT OUT REF COMMIT
REF is a full git ref. One that is no tag gives files to look at, never a release.
ready   fails if REF is a tag that cannot become a release: another version than
        the workspace's, one without notes in docs/releases/VERSION.md, or one
        in a commit without the public keys of releases and of their updates
parts   fails unless LIST, the parts list (SBOM) for PROGRAM, has exactly the
        crates that cargo auditable wrote into the program
gather  fails unless BUILT holds exactly the workflow's artifacts, a directory
        each, and each of them exactly its own archives, packages or parts lists
        of a release; then makes OUT, a new directory:
          files/      all of them, and BUILD-SHA256SUMS, their checksums as built
          notes.md    the release's notes, under a warning if it is a test version,
                      with a table of the files and the commit
          prerelease  there only if it is a test version"""

import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tomllib
import zlib

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Every kind of computer there is a program for, by Rust's name of it: what a
# person calls it, then what the .deb and the .rpm call it if there are
# packages. The programs in the archives are static; a -gnu one is only packed.
COMPUTERS = {
    "x86_64-unknown-linux-gnu": ("64-bit PC", "amd64", "x86_64"),
    "x86_64-unknown-linux-musl": ("64-bit PC", None, None),
    "aarch64-unknown-linux-gnu": ("64-bit ARM", "arm64", "aarch64"),
    "aarch64-unknown-linux-musl": ("64-bit ARM", None, None),
    "armv7-unknown-linux-musleabihf": ("32-bit ARM (ARMv7)", "armhf", "armv7hl"),
}
# The tests' suffixes are the ones that apt, rpm and sign_repository.py sort alike.
VERSION = r"\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?"
BUILD_SUMS = "BUILD-SHA256SUMS"
# The public keys that sign_release.py makes, in this repository:
# minisign's Ed25519 key, its SLH-DSA key, and the OpenPGP key of the .rpm files.
PUBLIC = "packaging/release-keys"
KEYS = "licketysync.pub", "licketysync2.pub", "licketysync.asc"
# And those that sign_repository.py makes, for the packages' updates.
REPOSITORY_PUBLIC = "packaging/repository-keys"
REPOSITORY_KEYS = "licketysync-repository.asc", "licketysync-repository2.asc", "licketysync-repository.gpg"
WARNING = "**This is an early test version. Use it only for folders that are backed up.**"


def workspace_version(top):
    versions = set()
    for manifest in "Cargo.toml", "ui/Cargo.toml":
        with open(os.path.join(top, manifest), "rb") as file:
            it = tomllib.load(file)
        versions.add((it.get("package") or it["workspace"]["package"])["version"])
    if len(versions) != 1:
        sys.exit(f"the program and the page have different versions: {sorted(versions)}")
    (version,) = versions
    # A name of a file and of a tag, so nothing else is let through.
    if not re.fullmatch(VERSION, version):
        sys.exit(f"not a version that can be released: {version}")
    return version


def is_test_version(version):
    return version.startswith("0.") or "-" in version


def notes_for(top, version, ref):
    """What docs/releases/ says of this version; a tag has to have it."""
    if not ref.startswith("refs/"):
        sys.exit(f"not a full git ref: {ref}")
    if not ref.startswith("refs/tags/"):
        return "Not a release: built from a branch, to try the workflow.\n"
    if ref != f"refs/tags/v{version}":
        sys.exit(f"{ref} is not the tag of version {version}, v{version}")
    path = os.path.join(top, "docs/releases", version + ".md")
    try:
        with open(path, encoding="utf-8") as file:
            notes = file.read().strip()
    except FileNotFoundError:
        notes = ""
    if not notes:
        sys.exit(f"docs/releases/{version}.md does not say what is in this version")
    return notes + "\n"


def full_notes(top, version, ref, commit):
    """The notes as people read them on GitHub."""
    table = sorted(f"| `{name}` | {use} |\n" for name, use in expected(version).values() if use)
    return (
        (f"{WARNING}\n\n" if is_test_version(version) else "")
        + f"{notes_for(top, version, ref)}\n## Files\n\n| File | For |\n| --- | --- |\n{''.join(table)}\n"
        + "The `.cdx.json` files list the crates that each program and the page were built from.\n"
        + f"`SHA256SUMS` has the checksum of every file and is signed twice; the keys are in `{PUBLIC}`.\n"
        + f"Built from commit {commit}.\n"
    )


def check_keys(top, ref):
    if ref.startswith("refs/tags/"):
        for name in KEYS:
            if not os.path.isfile(os.path.join(top, PUBLIC, name)):
                sys.exit(f"{PUBLIC}/{name} is missing: nobody could check this release")
        for name in REPOSITORY_KEYS:
            if not os.path.isfile(os.path.join(top, REPOSITORY_PUBLIC, name)):
                sys.exit(f"{REPOSITORY_PUBLIC}/{name} is missing: the packages would get no updates")


def crates_in(program):
    """The name and version of each crate that cargo auditable wrote into this
    program for Linux, a little-endian ELF file."""
    with open(program, "rb") as file:
        data = file.read()
    if data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] != 1:
        sys.exit(f"{program} is not a program for Linux")
    # Where the section headers are, how large each is, how many there are and
    # which one has the names; then a section's name, place and size.
    if data[4] == 2:
        (at,), counts, header = struct.unpack_from("<Q", data, 40), 58, "<I20xQQ"
    else:
        (at,), counts, header = struct.unpack_from("<I", data, 32), 46, "<I12xII"
    size, many, names = struct.unpack_from("<HHH", data, counts)
    sections = [struct.unpack_from(header, data, at + size * i) for i in range(many)]
    for name, start, length in sections:
        begin = sections[names][1] + name
        if data[begin : data.index(b"\0", begin)] == b".dep-v0":
            listed = json.loads(zlib.decompress(data[start : start + length]))
            return {(it["name"], it["version"]) for it in listed["packages"]}
    sys.exit(f"{program} does not say what is in it: it was not built with cargo auditable")


def crates_listed(path):
    with open(path, encoding="utf-8") as file:
        listed = json.load(file)
    if listed.get("bomFormat") != "CycloneDX":
        sys.exit(f"{path} is not a parts list")
    parts = [listed["metadata"]["component"], *listed["components"]]
    return {(it["name"], it["version"]) for it in parts}


def check_parts(program, path):
    inside, listed = crates_in(program), crates_listed(path)
    if other := inside ^ listed:
        sys.exit(f"not both in the program and in {path}: {sorted(other)}")
    print(f"release.py: {path} lists the {len(inside)} crates of the program")


def expected(version):
    """Each file of a release, by its artifact and its name as it was built: its
    name in the release, and what it is for if a person may want it. GitHub changes a "~" in
    a name, which the packages have in a test version of 1.0."""
    # Both kinds of package write 1.0.0-beta.1 so, to sort before 1.0.0.
    packed = version.replace("-", "~")
    files = {}
    for target, (computer, deb, rpm) in COMPUTERS.items():
        artifact = f"licketysync-{target}"
        if not target.endswith("-gnu"):
            name = f"licketysync-{target}.tar.gz"
            files[artifact, name] = (name, f"any Linux, {computer}")
        if deb:
            files[artifact, f"licketysync_{packed}-1_{deb}.deb"] = (
                f"licketysync_{version}-1_{deb}.deb",
                f"Debian, Ubuntu and the like, {computer}",
            )
            files[artifact, f"licketysync-{packed}-1.{rpm}.rpm"] = (
                f"licketysync-{version}-1.{rpm}.rpm",
                f"Fedora, RHEL and the like, {computer}",
            )
    for part in *COMPUTERS, "page":
        name = f"licketysync-{part}.cdx.json"
        files["parts", name] = (name, None)
    return files


def gather(top, built, out, ref, commit):
    version = workspace_version(top)
    notes = full_notes(top, version, ref, commit)
    files = expected(version)
    have = {}
    with os.scandir(built) as artifacts:
        for artifact in artifacts:
            if not artifact.is_dir(follow_symlinks=False):
                sys.exit(f"not an artifact: {artifact.name}")
            with os.scandir(artifact) as found:
                inside = {(artifact.name, it.name): it.is_file(follow_symlinks=False) for it in found}
            have.update(inside or {(artifact.name, ""): False})
    # The odd ones first: a file in another's artifact is also missing in its own.
    if odd := sorted("/".join(it) for it in have if it not in files or not have[it]):
        sys.exit(f"not a file of a release: {', '.join(odd)}")
    if missing := sorted("/".join(it) for it in files.keys() - have.keys()):
        sys.exit(f"missing from {built}: {', '.join(missing)}")
    os.mkdir(out)  # nothing of anyone's is replaced
    os.mkdir(os.path.join(out, "files"))
    sums = []
    for name, (released, _) in sorted(files.items(), key=lambda it: it[1][0]):
        path = os.path.join(out, "files", released)
        shutil.copyfile(os.path.join(built, *name), path)
        with open(path, "rb") as file:
            sums.append(f"{hashlib.file_digest(file, 'sha256').hexdigest()}  {released}\n")
    write(out, f"files/{BUILD_SUMS}", "".join(sums))
    write(out, "notes.md", notes)
    if is_test_version(version):
        write(out, "prerelease", "")
    print(f"release.py: version {version}, {len(files)} files")


def write(directory, name, text):
    with open(os.path.join(directory, name), "x", encoding="utf-8") as file:
        file.write(text)


def main(words):
    match words:
        case ["ready", ref]:
            notes_for(TOP, workspace_version(TOP), ref)
            check_keys(TOP, ref)
            print("release.py: ready")
        case ["parts", program, path]:
            check_parts(program, path)
        case ["gather", built, out, ref, commit]:
            gather(TOP, built, out, ref, commit)
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
