#!/usr/bin/env python3
"""Holds the .deb and the .rpm that packages.sh wrote against what they are to
be: the same files, each with the content it was made from, all of them root's
and closed to changes by others; what the packages need; and one script, which
runs before a removal.
Usage: python3 -I packaging/linux/check_packages.py BUILT PACKAGES
BUILT is what packaging/package.sh made, PACKAGES the directory with both."""

import gzip
import hashlib
import io
import lzma
import os
import re
import stat
import struct
import subprocess
import sys
import tarfile

LINUX = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(LINUX))
HOME = "/usr/lib/licketysync"
# The directories that no other package has.
OWN = {HOME, f"{HOME}/licketysync-page", f"{HOME}/licketysync-page/assets"}
FIREWALL = "/etc/ufw/applications.d/licketysync"
LICENCE = "/usr/share/licenses/licketysync/LICENSE"
SITE = "https://licketysync.com"
SUMMARY = "Keeps your folders the same on all your devices"
ABOUT = """LicketySync syncs folders between your own devices and the people you share
them with, over encrypted connections, with no account and no server.
This is a test version. Use it only for folders that are backed up."""


def read(*path):
    with open(os.path.join(*path), "rb") as f:
        return f.read()


def expected(built, kind):
    """Each file of a package: its mode, and its content or where it leads."""
    share = os.path.join(built, "share")
    files = {
        f"{HOME}/licketysync": (0o755, read(built, "licketysync")),
        "/usr/bin/licketysync": (None, "../lib/licketysync/licketysync"),
        "/usr/share/icons/hicolor/scalable/apps/app.licketysync.svg": (0o644, read(TOP, "ui/static/favicon.svg")),
        "/usr/share/bash-completion/completions/licketysync": (
            0o644,
            read(share, "bash-completion/completions/licketysync"),
        ),
        "/usr/share/fish/vendor_completions.d/licketysync.fish": (
            0o644,
            read(share, "fish/vendor_completions.d/licketysync.fish"),
        ),
    }
    for path, file in {
        "/usr/lib/systemd/user/licketysync.service": "licketysync.service",
        "/usr/share/polkit-1/actions/app.licketysync.policy": "app.licketysync.policy",
        "/usr/share/applications/app.licketysync.desktop": "app.licketysync.desktop",
        FIREWALL: "ufw/licketysync",
    }.items():
        files[path] = (0o644, read(LINUX, file))
    page = os.path.join(built, "licketysync-page")
    for directory, _, names in os.walk(page):
        for name in names:
            path = os.path.join(directory, name)
            files[f"{HOME}/licketysync-page/{os.path.relpath(path, page)}"] = (0o644, read(path))
    for name in os.listdir(os.path.join(share, "man/man1")):
        page = gzip.compress(read(share, "man/man1", name), mtime=0)
        files[f"/usr/share/man/man1/{name}.gz"] = (0o644, page)
    zsh = read(share, "zsh/site-functions/_licketysync")
    if kind == "deb":
        files["/usr/share/zsh/vendor-completions/_licketysync"] = (0o644, zsh)
        files["/usr/share/doc/licketysync/copyright"] = (0o644, read(LINUX, "copyright"))
    else:
        files["/usr/share/zsh/site-functions/_licketysync"] = (0o644, zsh)
        files[LICENCE] = (0o644, read(TOP, "LICENSE"))
    return files


def plain(path, content):
    """What a gzipped page holds: two versions of gzip may pack it differently."""
    return gzip.decompress(content) if path.endswith(".gz") else content


def deb(path):
    """The files, the directories and the control files of a .deb."""
    data = read(path)
    if data[:8] != b"!<arch>\n":
        sys.exit(f"{path} is no .deb")
    parts, at = {}, 8
    while at < len(data):
        name, size = data[at : at + 16].decode().strip().rstrip("/"), int(data[at + 48 : at + 58])
        parts[name] = data[at + 60 : at + 60 + size]
        at += 60 + size + size % 2
    if list(parts) != ["debian-binary", "control.tar.gz", "data.tar.xz"]:
        sys.exit(f"{path} has the parts {list(parts)}")
    control = {}
    with tarfile.open(fileobj=io.BytesIO(parts["control.tar.gz"])) as tar:
        for entry in tar:
            control[entry.name.removeprefix("./")] = (entry.mode, tar.extractfile(entry).read())
    files, directories = {}, {}
    with tarfile.open(fileobj=io.BytesIO(parts["data.tar.xz"])) as tar:
        for entry in tar:
            at = entry.name.removeprefix(".").rstrip("/")
            if (entry.uid, entry.gid, entry.uname, entry.gname) != (0, 0, "root", "root"):
                sys.exit(f"{path}: {at} is not root's")
            if entry.isdir():
                directories[at] = entry.mode
            elif entry.issym():
                files[at] = (None, entry.linkname)
            elif entry.isreg():
                files[at] = (entry.mode, tar.extractfile(entry).read())
            else:
                sys.exit(f"{path}: {at} is no file, directory or link")
    return files, directories, control


# The tags of an .rpm's header that are looked at.
TAGS = {
    1000: "name",
    1001: "version",
    1002: "release",
    1003: "epoch",
    1004: "summary",
    1005: "about",
    1007: "host",
    1011: "vendor",
    1014: "license",
    1015: "packager",
    1020: "site",
    1022: "arch",
    1030: "modes",
    1035: "digests",
    1036: "links",
    1037: "flags",
    1039: "users",
    1040: "groups",
    1047: "provides",
    1049: "requires",
    1054: "conflicts",
    1090: "obsoletes",
    1116: "in",
    1117: "names",
    1118: "directories",
    1125: "compressor",
    5046: "recommends",
    5049: "suggests",
    5052: "supplements",
    5055: "enhances",
}
# Every script that rpm runs, what triggers run, and the programs that run
# them, which can also stand alone.
SCRIPTS = {
    1023: "pre",
    1024: "post",
    1025: "preun",
    1026: "postun",
    1065: "trigger",
    1085: "pre program",
    1086: "post program",
    1087: "preun program",
    1088: "postun program",
    1091: "verify program",
    1079: "verify",
    1151: "pretrans",
    1152: "posttrans",
    1153: "pretrans program",
    1154: "posttrans program",
    5069: "filetrigger",
    5079: "transfiletrigger",
    5104: "preuntrans",
    5105: "postuntrans",
}


def rpm_header(data, at):
    """The header at this place, by its tags' numbers, and where it ends."""
    if data[at : at + 4] != b"\x8e\xad\xe8\x01":
        sys.exit("no rpm header where one should be")
    count, size = struct.unpack(">II", data[at + 8 : at + 16])
    store = at + 16 + 16 * count
    found = {}
    for i in range(count):
        tag, kind, offset, many = struct.unpack_from(">IIII", data, at + 16 + 16 * i)
        start = store + offset
        if kind in (3, 4):
            found[tag] = list(struct.unpack_from(f">{many}{'HI'[kind - 3]}", data, start))
        elif kind in (6, 8, 9):
            values = []
            for _ in range(many):
                end = data.index(b"\0", start)
                values.append(data[start:end].decode())
                start = end + 1
            found[tag] = values
    return found, store + size


def rpm(path):
    """The same of an .rpm, with a digest for each file's content, and the header."""
    data = read(path)
    _, end = rpm_header(data, 96)
    found, end = rpm_header(data, end + -end % 8)
    head = {name: found.get(tag, []) for tag, name in TAGS.items()}
    if head["compressor"] != ["xz"]:
        sys.exit(f"{path} is packed with {head['compressor']}")
    payload = cpio(lzma.decompress(data[end:]))
    files, directories = {}, {}
    names = [head["directories"][i] + name for i, name in zip(head["in"], head["names"])]
    for i, at in enumerate(names):
        if (head["users"][i], head["groups"][i]) != ("root", "root"):
            sys.exit(f"{path}: {at} is not root's")
        mode = head["modes"][i]
        if stat.S_ISDIR(mode):
            directories[at] = stat.S_IMODE(mode)
        elif stat.S_ISLNK(mode):
            files[at] = (None, head["links"][i])
        elif stat.S_ISREG(mode):
            content = payload.get(at)
            if content is None or hashlib.sha256(content).hexdigest() != head["digests"][i]:
                sys.exit(f"{path}: {at} is not what the header says")
            files[at] = (stat.S_IMODE(mode), content)
        else:
            sys.exit(f"{path}: {at} is no file, directory or link")
    if set(payload) != set(names):
        sys.exit(f"{path} holds other files than its header names: {set(payload) ^ set(names)}")
    head["flags"] = {at: flags for at, flags in zip(names, head["flags"]) if flags}
    head["scripts"] = {name: found[tag] for tag, name in SCRIPTS.items() if tag in found}
    return files, directories, head


def cpio(data):
    """The files in an .rpm's payload."""
    files, at = {}, 0
    while True:
        if data[at : at + 6] not in (b"070701", b"070702"):
            sys.exit("an .rpm's payload is no cpio archive")
        size, name = int(data[at + 54 : at + 62], 16), int(data[at + 94 : at + 102], 16)
        path = data[at + 110 : at + 110 + name - 1].decode()
        start = at + 110 + name
        start += -start % 4
        if path == "TRAILER!!!":
            return files
        files["/" + path.removeprefix(".").lstrip("/")] = data[start : start + size]
        at = start + size
        at += -at % 4


def same(what, found, want):
    if found != want:
        sys.exit(f"{what}: found\n  {found}\nand not\n  {want}")


def same_files(package, files, want):
    same(f"{package}: the files", sorted(files), sorted(want))
    for path, (mode, content) in want.items():
        same(f"{package}: the mode of {path}", files[path][0] and oct(files[path][0]), mode and oct(mode))
        if (content if mode is None else plain(path, content)) != (
            files[path][1] if mode is None else plain(path, files[path][1])
        ):
            sys.exit(f"{package}: {path} is not the file it was made from")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    built, packages = sys.argv[1:]
    said = subprocess.run([os.path.join(built, "licketysync"), "--version"], capture_output=True, text=True, check=True)
    # As both formats write 1.0.0-beta.1, so that it comes before 1.0.0.
    version = said.stdout.split()[1].replace("-", "~", 1)
    script = read(LINUX, "preremove.sh")
    # What the test of the script puts another path in the place of.
    if f"\nprogram={HOME}/licketysync\n" not in script.decode():
        sys.exit("preremove.sh does not name the installed program")
    names = [f"licketysync_{version}-1_amd64.deb", f"licketysync-{version}-1.x86_64.rpm"]
    same("the packages", sorted(os.listdir(packages)), sorted(names))

    files, directories, control = deb(os.path.join(packages, names[0]))
    same_files("the .deb", files, expected(built, "deb"))
    same("the .deb: directories with another mode", {at for at, mode in directories.items() if mode != 0o755}, set())
    same("the .deb: control files", sorted(control), ["conffiles", "control", "md5sums", "prerm"])
    same("the .deb: the script", control["prerm"], (0o755, script))
    same("the .deb: conffiles", control["conffiles"][1].decode().split(), [FIREWALL])
    fields = dict(re.findall(r"^([A-Za-z-]+): (.*(?:\n .*)*)$", control["control"][1].decode(), re.M))
    glibc = re.fullmatch(r"libc6 \(>= (2\.\d+)\), libgcc-s1", fields.pop("Depends", ""))
    if not glibc or not fields.pop("Installed-Size", ""):
        sys.exit(f"the .deb needs something else, or has no size:\n{control['control'][1].decode()}")
    # Every field, as one more could make apt remove another package.
    want = {
        "Package": "licketysync",
        "Version": f"{version}-1",
        "Section": "net",
        "Priority": "optional",
        "Architecture": "amd64",
        "Maintainer": f"LicketySync <{SITE}>",
        "Suggests": "polkitd | policykit-1, xdg-utils, libnotify-bin",
        "Homepage": SITE,
        "Description": "\n ".join([SUMMARY, *ABOUT.split("\n")]),
    }
    same("the .deb: its fields", fields, want)

    files, directories, head = rpm(os.path.join(packages, names[1]))
    same_files("the .rpm", files, expected(built, "rpm"))
    same("the .rpm: directories", directories, dict.fromkeys(OWN, 0o755))
    same("the .rpm: scripts", head["scripts"], {"preun": [script.decode()], "preun program": ["/bin/sh"]})
    # 1 is a configuration file and 128 a licence.
    same("the .rpm: what its files are", head["flags"], {FIREWALL: 1, LICENCE: 128})
    needs = {it for it in head["requires"] if not it.startswith("rpmlib(")}
    same("the .rpm: needs", needs, {f"libc.so.6(GLIBC_{glibc[1]})(64bit)", "libgcc_s.so.1()(64bit)", "/bin/sh"})
    want = {
        "name": ["licketysync"],
        "version": [version],
        "release": ["1"],
        "epoch": [],
        "arch": ["x86_64"],
        "summary": [SUMMARY],
        "about": [f"{SUMMARY}\n{ABOUT}"],
        # Not the computer that packed it.
        "host": ["licketysync.com"],
        "vendor": ["LicketySync"],
        "license": ["MPL-2.0"],
        "packager": [f"LicketySync <{SITE}>"],
        "site": [SITE],
        "provides": ["licketysync", "licketysync(x86-64)"],
        "conflicts": [],
        "obsoletes": [],
        "recommends": [],
        "suggests": ["polkit", "xdg-utils", "libnotify"],
        "supplements": [],
        "enhances": [],
    }
    same("the .rpm: its fields", {name: head[name] for name in want}, want)
    print(f"packages: {' and '.join(names)} hold what they should, and need glibc {glibc[1]}")


if __name__ == "__main__":
    main()
