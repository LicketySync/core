#!/usr/bin/env python3
"""Runs a packaged program against the page beside it (packaging/package.sh),
in a data directory of its own that goes away: it must hand out a sign-in link
and serve every file of the page as it is on the disk; and, with one byte of
the page changed in a copy, no link. Then it compares the manual pages and the
shells' completions with the program's own help.
Usage: python3 -I packaging/check.py DIR [RUNNER...]
RUNNER is the command that runs programs for another processor, if it is for one."""

import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

RUNNING = "LicketySync is running"
TIMEOUT = 60
RUNNER = []
# What a browser wants to be told of each file; it runs no script and applies no
# style of another type.
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".wasm": "application/wasm",
    ".svg": "image/svg+xml",
}


class Private(http.client.HTTPConnection):
    """The service's private listener."""

    def __init__(self, path):
        super().__init__("licketysync", timeout=TIMEOUT)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(TIMEOUT)
        self.sock.connect(self.path)


def fetch(connection, method, path, body=None, headers=None):
    connection.request(method, path, body, headers or {})
    answer = connection.getresponse()
    return answer.status, answer.read(), answer.getheader("Content-Type")


def with_service(package, scratch, use):
    """What `use` gives, called with what the packaged program said as it
    started and its answer to a request for a sign-in code, while it serves."""
    data = os.path.join(scratch, "data")
    # Nothing of the person's: no home, no keyring, not this directory.
    service = subprocess.Popen(
        [*RUNNER, os.path.join(package, "licketysync"), "--data-dir", data, "serve"],
        env={"HOME": scratch, "PATH": os.defpath},
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    # A service that hangs ends here, and with it every wait below.
    timer = threading.Timer(TIMEOUT, service.kill)
    timer.start()
    try:
        said = []
        for line in service.stderr:
            said.append(line)
            if line.startswith(RUNNING):
                break
        else:
            sys.exit(f"the packaged program did not start: {''.join(said)}")
        with open(os.path.join(data, "run", "token"), encoding="ascii") as f:
            token = f.read().strip()
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        private = Private(os.path.join(data, "run", "api.sock"))
        status, body, _ = fetch(private, "POST", "/api/v1/sign-in-codes", "{}", headers)
        return use("".join(said), status, body)
    finally:
        service.terminate()
        service.wait()
        timer.cancel()
        service.stderr.close()


def page_files(package):
    """Where each file of the page is served, what is in it and its type."""
    root = os.path.join(package, "licketysync-page")
    files = {}
    for directory, _, names in os.walk(root):
        for name in names:
            path = os.path.join(directory, name)
            served = "/" + os.path.relpath(path, root)
            with open(path, "rb") as f:
                kind = TYPES[os.path.splitext(name)[1]]
                files["/" if served == "/index.html" else served] = (f.read(), kind)
    return files


def serves_the_page(package):
    files = page_files(package)

    def use(_, status, body):
        if status != 200:
            sys.exit(f"the packaged program gives no sign-in link: {status} {body!r}")
        code = json.loads(body)
        for path, (want, kind) in files.items():
            browser = http.client.HTTPConnection(code["address"], code["port"], timeout=TIMEOUT)
            status, got, told = fetch(browser, "GET", path)
            browser.close()
            if (status, got, told) != (200, want, kind):
                sys.exit(f"the packaged program does not serve {path} as it is ({status}, {told})")

    return use


def refuses(said, status, body):
    if "not the one made for this version" not in said:
        sys.exit(f"the packaged program says nothing of a changed page: {said!r}")
    if status != 501 or json.loads(body)["code"] != "no-page":
        sys.exit(f"a changed page is not refused: {status} {body!r}")


def words_of(text):
    """The text with its default at the end and single spaces, since the help and
    a page place both differently."""
    defaults = "".join(re.findall(r" *\[default: .*?\]", text, re.S))
    return " ".join((re.sub(r"\[default: .*?\]", "", text, flags=re.S) + defaults).split())


def help_of(package, *words):
    """What the program says of a command, as the page's sections have it, with the
    values that each of its arguments and options takes if they are few."""
    done = subprocess.run(
        [*RUNNER, os.path.join(package, "licketysync"), *words, "--help"],
        env={"PATH": os.defpath},
        capture_output=True,
        text=True,
        check=True,
    )
    about, usage, *rest = done.stdout.strip().split("\n\n")
    page = {"NAME": about, "SYNOPSIS": usage.removeprefix("Usage: ")}
    entries, values, commands = [], {}, []
    for part in rest:
        heading, _, lines = part.partition("\n")
        # An entry begins with two spaces, or more before a long option.
        found = re.findall(r"^(?:  |      (?=--))(\S.*?)  +(\S.*)$", lines, re.M)
        if heading == "Commands:":
            commands = [name for name, _ in found if name != "help"]
            name = "-".join(["licketysync", *words])
            page["SUBCOMMANDS"] = [f"{name}-{it}(1) {what}" for it, what in found if it != "help"]
        elif heading in ("Arguments:", "Options:"):
            for entry, what in found:
                few = re.search(r" \[possible values: (.*)\]$", what)
                values[entry] = few[1].split(", ") if few else []
                what = what[: few.start()] if few else what
                listed = " ".join(["", "Possible values:", *values[entry]]) if few else ""
                entries.append(words_of(f"{entry.removesuffix('...')} {what}") + listed)
        elif part.startswith("Exit codes: "):
            page["EXIT STATUS"] = part.removeprefix("Exit codes: ")
        else:
            page["NOTES"] = part
    page["OPTIONS"] = entries
    return page, values, commands


def page_of(path):
    """The text of each section of a manual page; of those that list something,
    each entry's."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    text = re.sub(r"^\.(ie|el|TH|br|RS|RE).*\n", "", text, flags=re.M)
    text = re.sub(r"^\.IP .*\n", "", text, flags=re.M)
    text = re.sub(r"\\f[BIR]|\\&", "", text).replace("\\*(Aq", "'").replace("\\-", "-")
    sections = {}
    for section in text.split(".SH ")[1:]:
        heading, _, body = section.partition("\n")
        first, *entries = body.split(".TP\n")
        if entries:
            sections[heading] = [
                words_of(few[0]) + "".join(" Possible values: " + " ".join(it.split()) for it in few[1:])
                for few in (entry.split("Possible values:") for entry in entries)
            ]
        else:
            sections[heading.strip('"')] = " ".join(first.split())
    return sections


def completes(package, *words):
    """What bash offers for the last of these words."""
    script = os.path.join(package, "share/bash-completion/completions/licketysync")
    # As bash calls it: the command, the word and the one before it.
    ask = (
        'source "$1"; shift; COMP_WORDS=("$@"); COMP_CWORD=$(($# - 1)); '
        '_licketysync "$1" "${*: -1}" "${*: -2:1}"; printf "%s\\n" "${COMPREPLY[@]}"'
    )
    done = subprocess.run(
        ["bash", "--norc", "-c", ask, "bash", script, "licketysync", *words],
        env={"PATH": os.defpath},
        cwd="/",
        capture_output=True,
        text=True,
        check=True,
    )
    return set(done.stdout.split())


def manuals_match(package, others, *words):
    """The page of a command, and those of the commands below it, say what its help
    says, bash completes the same, and the other shells' scripts have it all.
    Returns the pages' names."""
    help_page, values, commands = help_of(package, *words)
    name = "-".join(["licketysync", *words])
    path = os.path.join(package, "share/man/man1", name + ".1")
    page = page_of(path) if os.path.exists(path) else {}
    help_page["NAME"] = f"{name} - {help_page['NAME']}"
    for heading, said in help_page.items():
        shown = page.get(heading)
        # The help has arguments before options, and a page after them.
        if (sorted(shown) if isinstance(shown, list) else shown) != (
            sorted(said) if isinstance(said, list) else " ".join(said.split())
        ):
            sys.exit(f"{name}.1 has under {heading}:\n{shown}\nand the program's help:\n{said}")

    options = {re.search(r"--[a-z-]+", it)[0]: few for it, few in values.items() if "--" in it}
    offered = {word for word in completes(package, *words, "--") if word.startswith("--")}
    if offered != set(options):
        sys.exit(f"bash offers {offered} after {words}, and the program has {set(options)}")
    for option, few in options.items():
        if few and completes(package, *words, option, "") != set(few):
            sys.exit(f"bash does not offer {few} after {words} {option}")
    anywhere = [*commands, *(it for entry, few in values.items() if "--" not in entry for it in few)]
    if missing := set(anywhere) - completes(package, *words, ""):
        sys.exit(f"bash does not offer {missing} after {words}")

    for shell, text in others.items():
        for part in (
            *(SHELLS[shell]["command"].format(it) for it in commands),
            *(SHELLS[shell]["option"].format(it[2:]) for it in options),
            *(SHELLS[shell]["values"](few) for few in options.values() if few),
        ):
            if not re.search(part, text):
                sys.exit(f"{shell}'s completions lack {part!r}, of {name}")

    pages = {name + ".1"}
    for command in commands:
        pages |= manuals_match(package, others, *words, command)
    return pages


# How the scripts of the shells that are not run here say each thing, as patterns.
SHELLS = {
    "zsh": {
        "script": "zsh/site-functions/_licketysync",
        "command": "\n'{}:",
        "option": r"--{}=?\[",
        "values": lambda few: rf":\({' '.join(few)}\)'",
    },
    "fish": {
        "script": "fish/vendor_completions.d/licketysync.fish",
        "command": ' -a "{}" -d ',
        "option": " -l {} -d ",
        "values": lambda few: ' -a "' + "\n".join(rf"{it}\\t''" for it in few) + '"',
    },
}


def check_version(package):
    """The first manual page has the program's version, where packages.sh reads it."""
    program = [*RUNNER, os.path.join(package, "licketysync"), "--version"]
    said = subprocess.run(program, capture_output=True, text=True, check=True).stdout.strip()
    with open(os.path.join(package, "share/man/man1/licketysync.1"), encoding="utf-8") as f:
        titles = [line for line in f if line.startswith(".TH licketysync 1 ")]
    if len(titles) != 1 or f'"{said.replace("licketysync", "LicketySync")}"' not in titles[0]:
        sys.exit(f"the program is {said!r}, and its manual page's title {titles}")


def check_manuals(package):
    others = {}
    for shell, its in SHELLS.items():
        with open(os.path.join(package, "share", its["script"]), encoding="utf-8") as f:
            others[shell] = f.read()
        # Of the service's own start: no person types them.
        if hidden := re.search(r"by-system|background", others[shell]):
            sys.exit(f"{shell}'s completions offer what the program hides: {hidden[0]}")
    pages = manuals_match(package, others)
    there = set(os.listdir(os.path.join(package, "share/man/man1")))
    if len(pages) < 20 or pages != there:
        sys.exit(f"the manual pages are {there}, and the commands' {pages}")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    package = os.path.abspath(sys.argv[1])
    RUNNER.extend(sys.argv[2:])
    check_version(package)
    # Short, since a socket's path must be.
    with tempfile.TemporaryDirectory(prefix="ls-") as scratch:
        with_service(package, scratch, serves_the_page(package))
    with tempfile.TemporaryDirectory(prefix="ls-") as scratch:
        changed = os.path.join(scratch, "changed")
        shutil.copytree(package, changed)
        with open(os.path.join(changed, "licketysync-page", "assets", "style.css"), "ab") as f:
            f.write(b"\n")
        with_service(changed, scratch, refuses)
    check_manuals(package)
    print(f"package: {package} serves its own page and no other, and its manual pages match it")


if __name__ == "__main__":
    main()
