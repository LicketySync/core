#!/usr/bin/env python3
"""Runs a packaged program against the page beside it (packaging/package.sh),
in a data directory of its own that goes away: it must hand out a sign-in link
and serve every file of the page as it is on the disk; and, with one byte of
the page changed in a copy, no link.
Usage: python3 -I packaging/check.py DIR"""

import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

RUNNING = "LicketySync is running"
TIMEOUT = 60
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
        [os.path.join(package, "licketysync"), "--data-dir", data, "serve"],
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


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    package = os.path.abspath(sys.argv[1])
    # Short, since a socket's path must be.
    with tempfile.TemporaryDirectory(prefix="ls-") as scratch:
        with_service(package, scratch, serves_the_page(package))
    with tempfile.TemporaryDirectory(prefix="ls-") as scratch:
        changed = os.path.join(scratch, "changed")
        shutil.copytree(package, changed)
        with open(os.path.join(changed, "licketysync-page", "assets", "style.css"), "ab") as f:
            f.write(b"\n")
        with_service(changed, scratch, refuses)
    print(f"package: {package} serves its own page and no other")


if __name__ == "__main__":
    main()
