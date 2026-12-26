"""A throwaway virtual machine of a Linux distribution, with a security chip (a
software TPM) that can be cleared or left out. For trials that a container
cannot stand in for: signing in, starting the computer, keys in the chip.

It runs as the user who starts it, needs no rights but the use of /dev/kvm, and
reaches nothing outside itself, not this computer, its network or the internet,
unless it is started with `online`, for what a system has to fetch.
All that it writes is in the directory it is given, and for the chip in one of its
own among the temporary files. It ends with the thread that started it, however
that ends. Needs QEMU, qemu-img, swtpm, UEFI firmware
for virtual machines, OpenSSH and util-linux."""

import collections
import fcntl
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# In a machine: who may become root, and who has no rights.
KEEPER = "keeper"
TESTER = "tester"
# How long to wait for a start; many times what one takes.
START = 300

Image = collections.namedtuple("Image", "system processor package chip address checksum")

# For each processor its QEMU machine, the device that its chip is, and where
# distributions put the UEFI firmware: the code, and its settings.
QEMU = {
    "x86_64": (
        "q35",
        "tpm-crb",
        [
            ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
            ("/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"),
        ],
    ),
    "aarch64": (
        "virt,gic-version=host",
        "tpm-tis-device",
        [
            ("/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd"),
            ("/usr/share/edk2/aarch64/QEMU_CODE.fd", "/usr/share/edk2/aarch64/QEMU_VARS.fd"),
        ],
    ),
}


class Failure(Exception):
    """What went wrong, in words for whoever runs the trial."""


# The programs that run, and whether no more may start.
PROGRAMS = set()
STOPPED = threading.Event()


def begin(command, **options):
    """Starts a program that is killed when the thread that started it ends."""
    if STOPPED.is_set():
        raise Failure("stopped")
    program = subprocess.Popen(["setpriv", "--pdeathsig", "KILL", "--", *command], **options)
    PROGRAMS.add(program)
    if STOPPED.is_set():  # since the look above
        program.kill()
    return program


def end(program):
    program.kill()
    program.wait()
    PROGRAMS.discard(program)


def stop_all(*_):
    """For a signal: every trial fails soon, and tidies up after itself."""
    STOPPED.set()
    for program in list(PROGRAMS):
        program.kill()


def images(path=os.path.join(HERE, "images.txt")):
    """The images for this computer's processor, by the system's name."""
    found = {}
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            image = Image(*line.split())
            if image.processor == platform.machine():
                found[image.system] = image
    return found


def fetch(image, directory):
    """The image's file in the directory, downloaded if it is not there. Not by
    ci/download.sh, whose limit of five minutes is for smaller files: this goes
    on where it stopped, and gives up when nothing comes for a minute."""
    path = os.path.join(directory, f"{image.checksum[:16]}-{os.path.basename(image.address)}")
    os.makedirs(directory, exist_ok=True)
    part = f"{path}.part"
    with open(f"{path}.lock", "ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # another trial may be fetching it
        if not os.path.exists(path):
            download(image.address, part)
            check(part, image)
            os.rename(part, path)
        else:
            check(path, image)
    return path


def download(address, path):
    limits = ["--connect-timeout", "30", "--speed-limit", "1000", "--speed-time", "60"]
    again = ["--retry", "8", "--retry-all-errors", "--continue-at", "-"]
    curl = ["curl", "--proto", "=https", "--tlsv1.2", "-fSL", "--no-progress-meter", *limits, *again]
    program = begin([*curl, "--output", path, address])
    try:
        if program.wait() != 0:
            raise Failure(f"cannot download {address}")
    finally:
        end(program)


def check(path, image):
    """An image with other bytes goes, so that the next run fetches it anew."""
    kind = {64: "sha256", 128: "sha512"}[len(image.checksum)]
    with open(path, "rb") as file:
        found = hashlib.file_digest(file, kind).hexdigest()
    if found != image.checksum:
        os.remove(path)
        raise Failure(f"{path} was not the image that images.txt names, and is removed")


def firmware(processor):
    for code, settings in QEMU[processor][2]:
        if os.path.exists(code) and os.path.exists(settings):
            return code, settings
    raise Failure("no UEFI firmware for virtual machines: install ovmf (for ARM, qemu-efi-aarch64)")


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class Machine:
    """One machine with a disk of its own. In a `with` block it is gone at the
    end; its directory stays."""

    def __init__(self, image, disk, work, disk_speed=None):
        """`disk` is the image's file, which is only read; `work` a new
        directory; `disk_speed` the most that its disk reads and writes, in MB
        a second."""
        # QEMU's options are split at commas, ssh's at blanks, and a socket's
        # name has at most 107 bytes, 33 of them the chip's own.
        temporary = tempfile.gettempdir()
        for directory in work, temporary:
            if re.search(r"[,\s%]", directory):
                raise Failure(f"a machine cannot be in {directory}: use a path without commas, blanks and %")
        if len(os.fsencode(temporary)) > 74:
            raise Failure(f"the TPM cannot be in {temporary}: set TMPDIR to a shorter path")
        self.image = image
        self.work = work
        self.disk_speed = disk_speed
        self.has_chip = True
        self.running = []
        self.port = None
        self.firmware, settings = firmware(image.processor)
        shutil.copyfile(settings, self.path("firmware"))
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "trial", "-f", self.path("key")], check=True)
        subprocess.run(
            ["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", os.path.abspath(disk), self.path("disk"), "12G"],
            check=True,
        )
        # Not in `work`: Ubuntu's AppArmor lets swtpm use only /tmp and the home directory.
        self.chip = tempfile.TemporaryDirectory(prefix="licketysync-chip-", dir=temporary)
        self.log = open(self.path("log"), "a", encoding="utf-8")
        self.first_start()

    def path(self, name):
        return os.path.join(self.work, name)

    def chip_path(self, name):
        return os.path.join(self.chip.name, name)

    def first_start(self):
        """What cloud-init, which these images have, reads at the first start."""
        os.mkdir(self.path("seed"))
        with open(self.path("key.pub"), encoding="utf-8") as file:
            key = file.read().strip()
        user = {"shell": "/bin/bash", "ssh_authorized_keys": [key]}
        users = [{"name": KEEPER, "sudo": "ALL=(ALL) NOPASSWD:ALL", **user}, {"name": TESTER, **user}]
        # What would hold apt's lock, and what waits two minutes for a network.
        quiet = "systemctl mask --now apt-daily.timer apt-daily-upgrade.timer systemd-networkd-wait-online.service || true"
        with open(self.path("seed/user-data"), "w", encoding="utf-8") as file:
            file.write("#cloud-config\n" + json.dumps({"users": users, "ssh_pwauth": False, "bootcmd": [quiet]}))
        with open(self.path("seed/meta-data"), "w", encoding="utf-8") as file:
            file.write(json.dumps({"instance-id": "trial", "local-hostname": "trial"}))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.kill()
        self.chip.cleanup()
        self.log.close()

    def note(self, text):
        self.log.write(f"{time.strftime('%T')} {text}\n")
        self.log.flush()

    def spawn(self, command):
        self.note(shlex.join(command))
        program = begin(command, stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log)
        self.running.append(program)
        return program

    def command(self, online=False):
        """QEMU's command for this machine."""
        board, chip, _ = QEMU[self.image.processor]
        # By QEMU, since `ionice` does nothing on some file systems, ZFS among them.
        speed = f",throttling.bps-total={self.disk_speed * 1_000_000}" if self.disk_speed else ""
        command = [
            f"qemu-system-{self.image.processor}",
            *("-name", "licketysync-trial", "-nodefaults", "-no-user-config", "-display", "none"),
            *("-machine", board, "-accel", "kvm", "-cpu", "host", "-smp", "2", "-m", "2048"),
            *("-serial", f"file:{self.path('console')}"),
            *("-drive", f"if=pflash,format=raw,readonly=on,file={self.firmware}"),
            *("-drive", f"if=pflash,format=raw,file={self.path('firmware')}"),
            *("-drive", f"if=virtio,format=qcow2,cache=unsafe,file={self.path('disk')}{speed}"),
            # A small disk with the seed's files, by the name cloud-init looks for.
            "-drive",
            f"if=virtio,format=raw,read-only=on,file.driver=vvfat,file.label=CIDATA,file.dir={self.path('seed')}",
            # "restrict" keeps the machine from this computer and its network;
            # only this port leads in, and only from here.
            *("-netdev", f"user,id=net,restrict={'off' if online else 'on'},hostfwd=tcp:127.0.0.1:{self.port}-:22"),
            *("-device", "virtio-net-pci,netdev=net,romfile=", "-device", "virtio-rng-pci"),
        ]
        if self.has_chip:
            command += ["-chardev", f"socket,id=chip,path={self.chip_path('socket')}"]
            command += ["-tpmdev", "emulator,id=tpm,chardev=chip", "-device", f"{chip},tpmdev=tpm"]
        return command

    def start(self, online=False):
        """Starts it and waits until one can sign in."""
        assert not self.running
        if self.has_chip:
            os.makedirs(self.chip_path("state"), exist_ok=True)
            socket_path = self.chip_path("socket")
            state = f"dir={self.chip_path('state')}"
            chip = self.spawn(["swtpm", "socket", "--tpm2", "--tpmstate", state, "--ctrl", f"type=unixio,path={socket_path}"])
            self.wait("the software TPM", lambda: os.path.exists(socket_path) or chip.poll() is not None, 10)
        self.port = free_port()
        self.spawn(self.command(online))
        self.wait("the machine to start", self.answers, START)

    def wait(self, what, is_there, seconds, pause=1):
        end = time.monotonic() + seconds
        while not is_there():
            if STOPPED.is_set():
                raise Failure("stopped")
            if time.monotonic() > end:
                raise Failure(f"waited {seconds} s for {what}")
            time.sleep(pause)

    def ssh(self, program="ssh", port="-p"):
        return [
            *(program, "-F", "/dev/null", "-i", self.path("key"), port, str(self.port)),
            *("-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "LogLevel=ERROR"),
            *("-o", f"UserKnownHostsFile={self.path('known')}", "-o", "StrictHostKeyChecking=accept-new"),
            *("-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=15"),
        ]

    def answers(self):
        if any(program.poll() is not None for program in self.running):
            raise Failure(f"QEMU or swtpm ended; {self.path('log')} says why")
        # cloud-init starts sshd again on the way. It ends with 1 where it failed, and
        # with 2 where it only found something to complain about.
        status, said = self.attempt(KEEPER, "cloud-init status --wait --long", timeout=START)
        if status == 1:
            raise Failure(f"cloud-init failed: {said.strip()[-1500:]}")
        return status in (0, 2)

    def ask(self, user, command, **options):
        """Signs in, runs a command and gives its exit status and what it wrote."""
        status, said = self.attempt(user, command, **options)
        if status in (255, -1):  # ssh's own, and too late
            raise Failure(f"as {user}: {command}\n  got no answer: {said.strip()[-1500:]}")
        return status, said

    def attempt(self, user, command, given="", timeout=120, terminal=False):
        """As `ask`, while the machine may not be there."""
        try:
            done = subprocess.run(
                [*self.ssh(), *(["-tt"] if terminal else []), f"{user}@127.0.0.1", command],
                input=given,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
            status, said = done.returncode, done.stdout
        except subprocess.TimeoutExpired:
            status, said = -1, f"no end after {timeout} s"
        self.note(f"{user}$ {command}\n{said.rstrip()}\n[{status}]")
        return status, said

    def run(self, user, command, **options):
        """As `ask`, for a command that has to succeed; gives what it wrote."""
        status, said = self.ask(user, command, **options)
        if status != 0:
            raise Failure(f"as {user}: {command}\n  ended with {status}: {said.strip()[-1500:]}")
        return said.strip()

    def copy(self, source, target):
        """Copies a file or directory in, for the keeper."""
        subprocess.run([*self.ssh("scp", "-P"), "-q", "-r", source, f"{KEEPER}@127.0.0.1:{target}"], check=True)

    def session(self):
        return Session(self)

    def restart(self):
        """Restarts the system in it."""
        boot = "cat /proc/sys/kernel/random/boot_id"
        before = self.run(KEEPER, boot)
        self.attempt(KEEPER, "sudo systemctl reboot")

        def is_back():
            if not self.answers():
                return False
            status, now = self.attempt(KEEPER, boot, timeout=20)
            return status == 0 and now.strip() != before

        self.wait("the machine to restart", is_back, START)

    def stop(self):
        """Shuts the system in it down."""
        self.attempt(KEEPER, "sudo systemctl poweroff")
        try:
            self.running[-1].wait(START)
        except subprocess.TimeoutExpired:
            raise Failure("the machine does not shut down") from None
        self.kill()

    def clear_chip(self):
        """As the firmware's menu does, or another board: its keys are gone."""
        assert not self.running
        shutil.rmtree(self.chip_path("state"))

    def kill(self):
        for program in reversed(self.running):
            end(program)
        self.running.clear()
        if os.path.exists(self.chip_path("socket")):
            os.remove(self.chip_path("socket"))


class Session:
    """The tester, signed in over SSH for as long as the `with` block lasts."""

    def __init__(self, machine):
        self.machine = machine

    def __enter__(self):
        # What it runs has to end when the connection does, or the session stays.
        self.machine.note("the tester signs in")
        self.program = subprocess.Popen(
            [*self.machine.ssh(), f"{TESTER}@127.0.0.1", "echo in; cat"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        if self.program.stdout.readline() != "in\n":
            self.__exit__()
            raise Failure("the tester cannot sign in")
        return self

    def __exit__(self, *_):
        self.program.stdin.close()
        self.program.wait()
        self.program.stdout.close()
        self.machine.note("the tester signed out")
