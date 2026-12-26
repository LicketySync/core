#!/usr/bin/env python3
"""What packaging/linux/vm promises beside the trials themselves, which need
minutes and /dev/kvm and are run by hand: a machine reaches nothing outside
itself, nothing of it runs on, and an image is the one that images.txt names.
QEMU and the rest are stand-ins. Linux only; run by gate.sh and CI.
Usage: python3 -I ci/test-package-vms.py"""

import contextlib
import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

VM = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "packaging/linux/vm")
sys.path.insert(0, VM)
sys.dont_write_bytecode = True
import machine  # noqa: E402
import try_packages  # noqa: E402

DEB = machine.Image("debian-13", "x86_64", "deb", "none", "https://example.com/d.qcow2", hashlib.sha256(b"it").hexdigest())
FILE = f"{DEB.checksum[:16]}-d.qcow2"
# Each stand-in writes its number and arguments down and stays.
STAY = """#!/bin/sh
for a; do case $a in type=unixio,path=*) : > "${a#*path=}" ;; esac; done
echo "$@" >> "$PIDS.$(basename "$0")"
echo $$ >> "$PIDS"
exec sleep 1000
"""


def runs(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as file:
            return file.read().rpartition(")")[2].split()[0] not in "ZX"
    except FileNotFoundError:
        return False


class Vms(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.top = directory.name
        self.work = self.path("work")
        os.mkdir(self.work)
        os.mkdir(self.path("bin"))
        for name in "code", "settings", "image", "pids":
            self.write(name, "")
        self.addCleanup(self.kill_left)
        self.program("qemu-img", "#!/bin/sh\n")
        for name in "qemu-system-x86_64", "swtpm":
            self.program(name, STAY)
        firmware = [(self.path("code"), self.path("settings"))]
        self.replace(machine.QEMU, x86_64=(*machine.QEMU["x86_64"][:2], firmware))
        self.replace(os.environ, PATH=f"{self.path('bin')}:{os.environ['PATH']}", PIDS=self.path("pids"))

    def replace(self, names, **values):
        patch = mock.patch.dict(names, values)
        patch.start()
        self.addCleanup(patch.stop)

    def path(self, name):
        return os.path.join(self.top, name)

    def write(self, name, text):
        with open(self.path(name), "w", encoding="utf-8") as file:
            file.write(text)

    def program(self, name, text):
        self.write(f"bin/{name}", text)
        os.chmod(self.path(f"bin/{name}"), 0o755)

    def machine(self):
        made = machine.Machine(DEB, self.path("image"), self.work)
        self.addCleanup(made.log.close)
        self.addCleanup(made.chip.cleanup)
        return made

    def pids(self, count):
        end = time.monotonic() + 30
        while time.monotonic() < end:
            with open(self.path("pids"), encoding="utf-8") as file:
                found = file.read().split()
            if len(found) >= count:
                return found
            time.sleep(0.02)
        self.fail(f"{count} programs did not start")

    def kill_left(self):
        with open(self.path("pids"), encoding="utf-8") as file:
            for pid in filter(runs, file.read().split()):
                os.kill(int(pid), signal.SIGKILL)

    def gone(self, pids):
        end = time.monotonic() + 30
        while any(map(runs, pids)):
            self.assertLess(time.monotonic(), end, "a program runs on")
            time.sleep(0.02)

    def test_a_machine_reaches_nothing_and_only_this_computer_reaches_it(self):
        made = self.machine()
        made.port = 4242
        network = [part for part in made.command() if part.startswith("user,")]
        self.assertEqual(network, ["user,id=net,restrict=on,hostfwd=tcp:127.0.0.1:4242-:22"])
        self.assertEqual(made.command().count("-netdev"), 1)
        self.assertIn("restrict=off", " ".join(made.command(online=True)))
        self.assertIn("-nodefaults", made.command())

    def test_a_machine_has_a_chip_unless_told_otherwise(self):
        made = self.machine()
        self.assertIn("tpm-crb,tpmdev=tpm", made.command())
        made.has_chip = False
        self.assertNotIn("tpm", " ".join(made.command()).replace(self.top, ""))

    def test_the_chip_is_among_the_temporary_files_and_goes_with_the_machine(self):
        # Ubuntu's AppArmor refuses swtpm any other place but the home directory.
        self.program("ssh", "#!/bin/sh\n")
        temporary = self.path("temporary")
        os.mkdir(temporary)
        with mock.patch.object(machine.tempfile, "tempdir", temporary), self.machine() as made:
            made.start()
            self.pids(2)
            self.assertIn(f"dir={temporary}/", self.read("pids.swtpm"))
            self.assertIn(f"path={temporary}/", self.read("pids.swtpm"))
            self.assertIn(f"path={temporary}/", self.read("pids.qemu-system-x86_64"))
            made.kill()
            self.assertTrue(os.path.isdir(made.chip_path("state")))  # its keys outlast a stop
            self.assertFalse(os.path.exists(made.chip_path("socket")))  # or the next start does not wait for it
        self.assertEqual(os.listdir(temporary), [])

    def test_only_a_disk_with_a_limit_is_slowed(self):
        made = self.machine()
        self.assertNotIn("throttling", " ".join(made.command()))
        made.disk_speed = 50
        slowed = [part for part in made.command() if "throttling" in part]
        self.assertEqual(slowed, [f"if=virtio,format=qcow2,cache=unsafe,file={made.path('disk')},throttling.bps-total=50000000"])

    def test_the_chip_is_cleared_with_all_its_state(self):
        made = self.machine()
        os.mkdir(made.chip_path("state"))
        made.clear_chip()
        self.assertFalse(os.path.exists(made.chip_path("state")))

    def test_nothing_runs_on_after_a_failure(self):
        with self.assertRaisesRegex(machine.Failure, "a mistake"), self.machine() as made:
            made.spawn(["swtpm"])
            made.spawn(["qemu-system-x86_64"])
            pids = self.pids(2)
            self.assertTrue(all(map(runs, pids)))
            raise machine.Failure("a mistake")
        self.gone(pids)

    def test_nothing_runs_on_when_the_trial_is_killed(self):
        script = (
            f"import sys, time; sys.dont_write_bytecode = True; sys.path.insert(0, {VM!r}); import machine\n"
            f"machine.QEMU['x86_64'] = {machine.QEMU['x86_64']!r}\n"
            f"made = machine.Machine(machine.Image{tuple(DEB)!r}, {self.path('image')!r}, {self.work!r})\n"
            "made.spawn(['swtpm']); time.sleep(1000)"
        )
        # Killed, it leaves the chip's directory.
        trial = subprocess.Popen([sys.executable, "-I", "-c", script], env={**os.environ, "TMPDIR": self.top})
        try:
            pids = self.pids(1)
        finally:
            trial.send_signal(signal.SIGKILL)
            trial.wait()
        self.gone(pids)

    def test_a_qemu_that_ends_is_told_at_once(self):
        self.program("qemu-system-x86_64", "#!/bin/sh\nexit 1\n")
        with self.assertRaisesRegex(machine.Failure, "QEMU or swtpm ended"), self.machine() as made:
            made.has_chip = False
            made.start()

    def test_an_image_with_other_bytes_is_refused(self):
        self.write(FILE, "something else")
        with self.assertRaisesRegex(machine.Failure, "not the image"):
            machine.fetch(DEB, self.top)
        self.assertFalse(os.path.exists(self.path(FILE)))

    def test_an_image_with_its_own_bytes_is_taken(self):
        self.write("d", "it")
        for tool in "sha256sum", "sha512sum":
            checksum = subprocess.run([tool, self.path("d")], stdout=subprocess.PIPE, text=True, check=True).stdout.split()[0]
            self.write(f"{checksum[:16]}-d.qcow2", "it")
            image = DEB._replace(checksum=checksum)
            self.assertEqual(machine.fetch(image, self.top), self.path(f"{checksum[:16]}-d.qcow2"))

    def test_every_image_is_named_by_a_fixed_address_and_a_checksum(self):
        with open(os.path.join(VM, "images.txt"), encoding="utf-8") as file:
            lines = [line.split() for line in file if not line.startswith("#")]
        seen = set()
        for system, processor, package, chip, address, checksum in lines:
            self.assertIn(processor, machine.QEMU)
            self.assertIn(processor, try_packages.NAMES[package])
            self.assertIn(chip, ("keys", "none"))
            self.assertRegex(address, r"^https://")
            self.assertNotRegex(address, "latest|current")
            self.assertRegex(checksum, r"^([0-9a-f]{64}|[0-9a-f]{128})$")
            seen.add((system, processor))
        self.assertEqual(len(seen), len(lines))
        with mock.patch("platform.machine", return_value="x86_64"):
            found = {(name, image.processor) for name, image in machine.images().items()}
        self.assertEqual(found, {one for one in seen if one[1] == "x86_64"})

    def test_each_directory_has_one_package_for_the_system(self):
        with self.assertRaisesRegex(machine.Failure, "0 packages"):
            try_packages.package(self.top, DEB)
        self.write("licketysync_1_arm64.deb", "")
        self.write("licketysync_1_amd64.deb", "")
        self.assertEqual(try_packages.package(self.top, DEB), self.path("licketysync_1_amd64.deb"))
        self.write("licketysync_2_amd64.deb", "")
        with self.assertRaisesRegex(machine.Failure, "2 packages"):
            try_packages.package(self.top, DEB)

    def test_a_download_goes_on_where_it_stopped(self):
        self.program("curl", """#!/bin/sh
echo "$@" >> "$PIDS.curl"
while [ "$1" != --output ]; do shift; done
printf t >> "$2"
""")
        self.write(f"{FILE}.part", "i")
        self.assertEqual(machine.fetch(DEB, self.top), self.path(FILE))
        self.assertFalse(os.path.exists(self.path(f"{FILE}.part")))
        asked = self.read("pids.curl")
        for option in "--proto =https", "--continue-at -", DEB.address:
            self.assertIn(option, asked)
        self.assertEqual(machine.fetch(DEB, self.top), self.path(FILE))
        self.assertEqual(self.read("pids.curl"), asked)
        os.remove(self.path(FILE))
        with self.assertRaisesRegex(machine.Failure, "not the image"):  # "t" alone
            machine.fetch(DEB, self.top)
        self.assertEqual([name for name in os.listdir(self.top) if name.startswith(FILE)], [f"{FILE}.lock"])

    def read(self, name):
        with open(self.path(name), encoding="utf-8") as file:
            return file.read()

    def test_a_machine_is_online_only_when_it_is_started_so(self):
        self.program("ssh", "#!/bin/sh\n")
        with self.machine() as made:
            made.start(online=True)
            self.pids(2)
            made.kill()
            made.start()
            self.pids(4)
        first, second = self.read("pids.qemu-system-x86_64").splitlines()
        self.assertIn("restrict=off", first)
        self.assertIn("restrict=on", second)

    def test_a_signal_ends_the_machines_and_no_other_starts(self):
        self.addCleanup(machine.STOPPED.clear)
        with self.machine() as made:
            made.spawn(["swtpm"])
            pids = self.pids(1)
            machine.stop_all(signal.SIGTERM, None)
            made.running[0].wait(30)
            self.gone(pids)
            with self.assertRaisesRegex(machine.Failure, "stopped"):
                made.spawn(["swtpm"])
            with self.assertRaisesRegex(machine.Failure, "stopped"):
                made.wait("nothing", lambda: False, 30)

    def test_only_the_keeper_may_become_root(self):
        self.machine()
        seed = json.loads(self.read("work/seed/user-data").removeprefix("#cloud-config\n"))
        self.assertEqual([user["name"] for user in seed["users"] if "sudo" in user], [machine.KEEPER])
        self.assertEqual({user["name"] for user in seed["users"]}, {machine.KEEPER, machine.TESTER})

    def test_a_path_that_qemu_or_ssh_would_split_is_refused(self):
        for work in "a,b", "a b":
            with self.assertRaisesRegex(machine.Failure, "without commas"):
                machine.Machine(DEB, self.path("image"), work)
        for temporary, why in ("/a,b", "without commas"), ("/a b", "without commas"), ("/" + "a" * 74, "shorter"):
            with mock.patch.object(machine.tempfile, "tempdir", temporary):
                with self.assertRaisesRegex(machine.Failure, why):
                    machine.Machine(DEB, self.path("image"), self.work)

    def test_the_chips_socket_has_a_name_that_fits(self):
        temporary = f"{self.top}/".ljust(74, "a")
        os.mkdir(temporary)
        with mock.patch.object(machine.tempfile, "tempdir", temporary):
            self.assertEqual(len(self.machine().chip_path("socket")), 107)

    def answering(self, status, said=""):
        self.program("ssh", f"#!/bin/sh\nprintf '{said}'\nexit {status}\n")
        made = self.machine()
        made.port = 1
        return try_packages.Trial(made)

    def test_a_command_that_fails_fails_the_trial(self):
        it = self.answering(3, "why")
        with self.assertRaisesRegex(machine.Failure, "ended with 3: why"):
            it.tester("true")
        with self.assertRaisesRegex(machine.Failure, "pgrep ended with 3"):
            it.running()

    def test_a_sign_in_that_fails_is_no_answer(self):
        it = self.answering(255)
        for asks in it.running, it.opens, it.signed_out:
            with self.assertRaisesRegex(machine.Failure, "no answer"):
                asks()

    def test_a_machine_whose_sshd_starts_again_is_asked_again(self):
        made = self.answering(255).machine
        self.assertFalse(made.answers())
        for status in 0, 2:
            self.program("ssh", f"#!/bin/sh\nexit {status}\n")
            self.assertTrue(made.answers())

    def test_a_cloud_init_that_fails_is_told_with_its_reason(self):
        with self.assertRaisesRegex(machine.Failure, "cloud-init failed: no such user"):
            self.answering(1, "no such user").machine.answers()

    def test_a_package_that_dpkg_finds_damaged_fails_the_trial(self):
        # dpkg ends with 0 all the same.
        it = self.answering(0, "missing /usr/bin/licketysync")
        with self.assertRaisesRegex(machine.Failure, "dpkg finds changed: 'missing"):
            it.install("old")

    def test_a_chip_that_keeps_no_keys_where_it_should_fails_the_trial(self):
        it = self.answering(1, "no library")
        it.root = lambda _: "2"
        self.assertEqual(it.seal(), "no library")
        it.machine.image = DEB._replace(chip="keys")
        with self.assertRaisesRegex(machine.Failure, "no library"):
            it.seal()

    def test_a_machine_is_offline_from_the_first_time_licketysync_runs(self):
        for name in "licketysync_1_amd64.deb", FILE:
            self.write(name, "it")
        did = mock.MagicMock()
        did.Trial.return_value.seal.return_value = None
        did.Trial.return_value.opens.side_effect = [True, False]
        with mock.patch.multiple(try_packages, Machine=did.Machine, Trial=did.Trial):
            try_packages.trial(DEB, self.top, self.top, self.top, self.work, lambda _: None)
        names = "Machine().__enter__().start", "Machine().__enter__().stop", "Trial().first_install", "Trial().set_up"
        calls = [one for one in did.mock_calls if one[0] in names]
        self.assertEqual(calls[0][2], {"online": True})
        self.assertEqual([one[0].rpartition(".")[2] for one in calls[1:5]], ["first_install", "stop", "start", "set_up"])
        self.assertEqual([one[2] for one in calls[1:]], [{}] * (len(calls) - 1))

    def try_all(self, trial, *options):
        """The whole script with this for a trial: what it says, how it ends,
        and what it leaves."""
        self.write("licketysync_1_amd64.deb", "")
        systems = {"one": DEB, "two": DEB}
        said = io.StringIO()
        images = self.path("images")
        with (
            mock.patch.multiple(try_packages, trial=trial, images=lambda: systems),
            mock.patch.object(sys, "argv", ["try", *options, "--images", images, self.top, self.top]),
            mock.patch.object(try_packages.os, "access", return_value=True),
            mock.patch.object(try_packages.signal, "signal"),
            contextlib.redirect_stdout(said),
        ):
            try:
                try_packages.main()
                ended = None
            except SystemExit as end:
                ended = str(end)
        left = [os.path.relpath(os.path.join(at, name), images) for at, _, names in os.walk(images) for name in names]
        return said.getvalue(), ended, sorted(name.partition("/")[2] for name in left)

    def test_one_system_that_fails_fails_the_script_and_leaves_its_logs(self):
        def trial(image, old, new, disks, work, say, _):
            for name in "log", "console", "disk":
                with open(os.path.join(work, name), "w", encoding="utf-8"):
                    pass
            if work.endswith("two"):
                try_packages.expect("it", 1, 2)

        said, ended, left = self.try_all(trial)
        self.assertIn("two: FAILED: it: 1, not 2", said)
        self.assertRegex(ended, "failed; the logs are in")
        self.assertEqual(left, ["one/console", "one/log", "two/console", "two/log"])

    def test_the_limit_for_the_disk_reaches_each_machine(self):
        for options, speed in ((), None), (("--disk-speed", "50"), 50):
            did = mock.MagicMock(side_effect=machine.Failure("far enough"))
            with mock.patch.multiple(try_packages, Machine=did, fetch=lambda *_: "disk"):
                self.try_all(try_packages.trial, *options)
            self.assertEqual([one.args[3] for one in did.call_args_list], [speed, speed])

    def test_a_limit_of_nothing_is_refused(self):
        for speed in "0", "-1":
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.try_all(self.fail, f"--disk-speed={speed}")[1:], ("2", []))

    def test_a_script_that_went_well_leaves_nothing(self):
        said, ended, left = self.try_all(lambda *_: None)
        self.assertEqual((said, ended, left), ("try_packages: ok on 2 systems\n", None, []))


if __name__ == "__main__":
    unittest.main()
