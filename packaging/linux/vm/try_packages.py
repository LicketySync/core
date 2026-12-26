#!/usr/bin/env python3
"""Tries the packages on the systems of images.txt, each a virtual machine
(machine.py) that is thrown away: installing, the start at sign-in, an update
while LicketySync runs, removing, and installing again. It also says what
systemd there can do with a security chip.
Usage: python3 -I packaging/linux/vm/try_packages.py [OPTION...] OLD NEW
  OLD, NEW         two directories that packages.sh wrote, NEW later or with a
                   later SOURCE_DATE_EPOCH; only those for this computer's
                   processor are used
  --only SYSTEM    only this one of images.txt; may be repeated
  --at-once N      so many machines at a time, 2 GiB of memory each (default 2)
  --disk-speed N   the most that each machine's disk reads and writes, in MB a
                   second, for a computer that others need meanwhile
  --images DIR     where the images are kept (default: licketysync/vm-images in
                   the user's cache; about 5 GB)
  --keep DIR       a new directory for the machines' disks and logs, which
                   otherwise go away, but for the log of one that failed"""

import argparse
import concurrent.futures
import glob
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)  # which -I leaves out
sys.dont_write_bytecode = True
from machine import KEEPER, TESTER, Failure, Machine, fetch, images, stop_all  # noqa: E402

PROGRAM = "/usr/lib/licketysync/licketysync"
UNIT = "licketysync.service"
PASSPHRASE = "a trial passphrase of six words\n"
# An update is noticed within 15 seconds and has to be still for 30
# (spec/local-api.md section 7.1).
UPDATED = 120
NAMES = {
    "deb": {"x86_64": "_amd64.deb", "aarch64": "_arm64.deb"},
    "rpm": {"x86_64": ".x86_64.rpm", "aarch64": ".aarch64.rpm"},
}


def package(directory, image):
    ending = NAMES[image.package][image.processor]
    found = glob.glob(os.path.join(glob.escape(directory), f"*{ending}"))
    if len(found) != 1:
        raise Failure(f"{directory} has {len(found)} packages that end in {ending}, not one")
    return found[0]


def expect(what, have, want):
    if have != want:
        raise Failure(f"{what}: {have!r}, not {want!r}")


class Trial:
    def __init__(self, machine):
        self.machine = machine
        self.is_deb = machine.image.package == "deb"

    def root(self, command, **options):
        return self.machine.run(KEEPER, f"sudo {command}", **options)

    def tester(self, command, **options):
        return self.machine.run(TESTER, command, **options)

    def running(self):
        """The numbers of every LicketySync that runs."""
        status, said = self.machine.ask(KEEPER, "pgrep -x licketysync")
        if status not in (0, 1):
            raise Failure(f"pgrep ended with {status}: {said}")
        return said.split()

    def apt(self, command):
        self.root(f"DEBIAN_FRONTEND=noninteractive apt-get -y -o DPkg::Lock::Timeout=120 {command}", timeout=300)

    def install(self, name):
        if self.is_deb:
            self.apt(f"install --reinstall --allow-downgrades ./{name}.deb")
            expect("what dpkg finds changed", self.root("dpkg --verify licketysync"), "")  # it always ends with 0
        else:
            # Unsigned: that these are the right files is the caller's to know.
            self.root(f"rpm -U --force --nosignature {name}.rpm", timeout=300)
            self.root("rpm --verify licketysync")

    def service_starts(self):
        """It runs by itself, in its unit."""
        active = f"systemctl --user is-active {UNIT}"
        self.machine.wait("the start at sign-in", lambda: self.machine.ask(TESTER, active)[0] == 0, 30)

    def service_is_gone(self, why):
        self.machine.wait(f"LicketySync to end after {why}", lambda: not self.running(), 60)

    def signed_out(self):
        """The tester's systemd stays a while, and a sign-in meanwhile starts
        nothing anew."""
        manager = f"systemctl is-active user@$(id -u {TESTER})"
        ended = ("inactive", "failed")
        self.machine.wait("the tester to be signed out", lambda: self.machine.ask(KEEPER, manager)[1].strip() in ended, 60)
        self.service_is_gone("signing out")

    def folder_is_there(self):
        self.tester("licketysync unlock", given=PASSPHRASE)
        if "Things" not in self.tester("licketysync folder list"):
            raise Failure("the folder is gone from the list")
        expect("the file in it", self.tester("cat Things/note"), "kept")

    def first_install(self):
        """On a computer that is online, so that apt fetches what the package
        recommends. Nothing of ours runs before it is offline."""
        if self.is_deb:
            self.apt("update")
        self.install("old")
        expect("what runs after installing", self.running(), [])
        expect("the start at sign-in", self.machine.ask(KEEPER, f"systemctl --global is-enabled {UNIT}")[1].strip(), "disabled")

    def set_up(self):
        with self.machine.session():
            self.tester("licketysync --version")
            self.tester("licketysync open --no-browser", terminal=True)
            self.service_starts()
            self.tester("licketysync setup --recommended")
            self.tester("licketysync key passphrase", given=PASSPHRASE)
            self.tester("mkdir Things && echo kept > Things/note && licketysync folder add Things --yes")
            self.tester("licketysync start-at-sign-in on")
        self.signed_out()

    def sign_in(self):
        with self.machine.session():
            self.service_starts()
            self.folder_is_there()
        self.signed_out()

    def after_restart(self):
        expect("what runs before anyone signs in", self.running(), [])
        self.sign_in()

    def update(self):
        """The service goes over to the new program by itself, in the same process."""
        with self.machine.session():
            self.service_starts()
            before = self.running()
            expect("how many run", len(before), 1)
            old = self.root(f"stat -c %i {PROGRAM}")
            self.install("new")
            new = self.root(f"stat -c %i {PROGRAM}")
            if new == old:
                raise Failure("the update left the old program in place")
            runs = f"stat -L -c %i /proc/{before[0]}/exe"
            self.machine.wait("the service to notice the update", lambda: self.root(runs) == new, UPDATED, 5)
            expect("what runs", self.running(), before)
            self.service_starts()
            self.folder_is_there()

    def removal(self):
        """Everything of the package goes, nothing of the person's; and it can
        come back."""
        with self.machine.session():
            self.service_starts()
            if self.is_deb:
                self.apt("remove licketysync")
            else:
                self.root("rpm --erase licketysync")
            self.service_is_gone("removing it")
            self.tester(f"! command -v licketysync && ! test -e {os.path.dirname(PROGRAM)}")
            expect("the file in the folder", self.tester("cat Things/note"), "kept")
        self.signed_out()
        self.install("new")
        self.sign_in()

    def denials(self):
        """SELinux lets it do all that it tries."""
        if self.is_deb:
            return
        expect("SELinux", self.root("getenforce"), "Enforcing")
        audit = "/var/log/audit/audit.log"
        self.root(f"sh -c 'journalctl --no-pager; ! test -e {audit} || cat {audit}' > told && test -s told")
        expect("what SELinux refused", self.root("grep 'avc: .*denied.*lickety' told || test $? = 1"), "")

    def seal(self):
        """Has systemd keep a secret that only this chip opens; gives None, or
        why it cannot, where images.txt says so."""
        version = self.root("cat /sys/class/tpm/tpm0/tpm_version_major")
        expect("the chip's version", version, "2")
        status, said = self.machine.ask(
            KEEPER, "printf secret | sudo systemd-creds encrypt --with-key=tpm2 --name=trial - /var/lib/trial.cred"
        )
        expect(f"keys in the chip ({said.strip()})", "keys" if status == 0 else "none", self.machine.image.chip)
        return None if status == 0 else (said.strip() or "it does not say why").splitlines()[-1]

    def opens(self):
        status, said = self.machine.ask(KEEPER, "sudo systemd-creds decrypt --name=trial /var/lib/trial.cred -")
        return status == 0 and said.endswith("secret")


def trial(image, old, new, disks, work, say, disk_speed=None):
    """All of it on one system."""
    disk = fetch(image, disks)
    with Machine(image, disk, work, disk_speed) as machine:
        machine.start(online=True)
        it = Trial(machine)
        for name, path in ("old", package(old, image)), ("new", package(new, image)):
            machine.copy(path, f"{name}.{image.package}")

        def step(name, action):
            began = time.monotonic()
            machine.note(f"== {name}")
            action()
            say(f"{name}: ok, {time.monotonic() - began:.0f} s")

        step("installing", it.first_install)
        machine.stop()
        machine.start()
        step("setting up, signing out", it.set_up)
        step("signing in", it.sign_in)
        no_chip = it.seal()
        step("a restart of the computer", machine.restart)
        step("signing in after it", it.after_restart)
        if no_chip is None:
            expect("the chip's secret after a restart", it.opens(), True)
        step("an update while it runs", it.update)
        step("removing, and installing again", it.removal)
        step("what SELinux says", it.denials)

        def other_chips():
            machine.stop()
            machine.clear_chip()
            machine.start()
            if no_chip is None:
                expect("a secret of a chip that was cleared", it.opens(), False)
            machine.stop()
            machine.has_chip = False
            machine.start()
            it.root("test ! -e /sys/class/tpm/tpm0")

        step("a cleared chip, and none", other_chips)
        systemd = it.root("systemctl --version").splitlines()[0]
        say(f"{systemd}; keys in the chip: {'yes' if no_chip is None else 'no, ' + no_chip}")
        machine.stop()


def tidy(directory):
    """Leaves what the machine and the trial said."""
    for entry in os.scandir(directory):
        if entry.is_dir():
            shutil.rmtree(entry.path)
        elif entry.name not in ("log", "console"):
            os.remove(entry.path)


def main():
    parser = argparse.ArgumentParser(usage=__doc__[__doc__.index("Usage: ") + 7 :], add_help=False)
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--at-once", type=int, default=2)
    parser.add_argument("--disk-speed", type=int)
    cache = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    parser.add_argument("--images", default=os.path.join(cache, "licketysync/vm-images"))
    parser.add_argument("--keep")
    options = parser.parse_args()
    if options.disk_speed is not None and options.disk_speed < 1:
        parser.error("--disk-speed is a number of MB a second, 1 or more")
    known = images()
    systems = list(dict.fromkeys(options.only)) or list(known)
    wrong = set(systems) - set(known)
    if wrong:
        sys.exit(f"try_packages: images.txt has no {', '.join(sorted(wrong))} for {platform.machine()}")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        sys.exit("try_packages: /dev/kvm is missing or not yours to use (often: be in the group kvm)")
    for system in systems:  # said before any machine starts
        for directory in options.old, options.new:
            package(directory, known[system])
    if options.keep:
        os.mkdir(options.keep)
        work = os.path.abspath(options.keep)
    else:
        # Not in /tmp, which is held in memory on many systems.
        os.makedirs(options.images, exist_ok=True)
        work = tempfile.mkdtemp(prefix="trial-", dir=options.images)

    def one(system):
        directory = os.path.join(work, system)
        os.mkdir(directory)
        try:
            say = lambda text: print(f"{system}: {text}", flush=True)  # noqa: E731
            trial(known[system], options.old, options.new, options.images, directory, say, options.disk_speed)
            return True
        except (Failure, OSError, subprocess.SubprocessError) as error:
            print(f"{system}: FAILED: {error}", flush=True)
            return False
        finally:
            if not options.keep:
                tidy(directory)

    for sign in signal.SIGINT, signal.SIGTERM:
        signal.signal(sign, stop_all)
    with concurrent.futures.ThreadPoolExecutor(options.at_once) as pool:
        went_well = list(pool.map(one, systems))
    if options.keep is None and all(went_well):
        shutil.rmtree(work)
    if not all(went_well):
        sys.exit(f"try_packages: failed; the logs are in {work}")
    print(f"try_packages: ok on {len(went_well)} systems")


if __name__ == "__main__":
    try:
        main()
    except (Failure, OSError, ValueError) as wrong:
        sys.exit(f"try_packages: {wrong}")
