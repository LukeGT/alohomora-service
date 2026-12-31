"""What the tests in a throwaway virtual machine share: the simulated phone, and somebody who uses sudo.

`run.py` starts such a machine. Everything here refuses to run anywhere else.
"""

import json
import os
import pathlib
import pty
import select
import signal
import socket
import subprocess
import sys
import time

FILES = pathlib.Path("/root/alohomora-test")
PACKAGE = FILES / "alohomora.deb"
# The library's test program, which takes the place of the network process and of a phone
# (src/network/relay/tests/virtual_machine.rs).
TEST_PROGRAM = pathlib.Path("/usr/lib/alohomora-test/phone")
TESTS = "network::relay::tests::virtual_machine::"
PHONE = pathlib.Path("/var/lib/alohomora-test")
STATE = pathlib.Path("/var/lib/alohomora/current")
PASSWORD = "throwaway-password"
USER = "tester"
HOME = f"/home/{USER}"
SOCKETS = ["alohomora-core.socket", "alohomora-sudo.socket", "alohomora-programs.socket"]
STAND_IN = pathlib.Path("/etc/systemd/system/alohomora-network.service.d/test.conf")


def as_user(user):
    """With nothing of root's, as somebody who is logged in."""
    return ["setpriv", f"--reuid={user}", f"--regid={user}", "--init-groups", "--inh-caps=-all"]


def only_in_a_throwaway_machine():
    if os.geteuid() != 0 or socket.gethostname() != "alohomora-throwaway":
        sys.exit("not the throwaway machine")
    if subprocess.run(["systemd-detect-virt", "--quiet", "--vm"]).returncode:
        sys.exit("not a virtual machine")


def run(*command, **options):
    end = subprocess.run(command, text=True, capture_output=True, **options)
    assert end.returncode == 0, f"{command}: {end.returncode} {end.stdout}{end.stderr}"
    return end.stdout


def install_package(package=PACKAGE):
    environment = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    # There is no network to get what it recommends from: libraries for a TPM, and on Debian the session bus.
    # `run.py` can be given that.
    if recommended := [file for file in FILES.glob("*.deb") if "alohomora" not in file.name]:
        run("dpkg", "--install", *recommended)
        for file in recommended:
            file.unlink()
    options = ["-y", "--reinstall", "--allow-downgrades", "--no-install-recommends"]
    return run("apt-get", "install", *options, package, env=environment)


def phone_in_place_of_the_network():
    """The unit stays, with another program in it and without what keeps that from running."""
    TEST_PROGRAM.parent.mkdir(exist_ok=True)
    run("install", "-m", "0755", FILES / "phone", TEST_PROGRAM)
    run("install", "-d", "-o", "alohomora-network", PHONE)
    the_phone("away")
    STAND_IN.parent.mkdir(exist_ok=True)
    STAND_IN.write_text(f"""[Service]
ExecStart=
ExecStart={TEST_PROGRAM} --ignored --exact {TESTS}act_as_the_network_and_a_phone
Environment=ALOHOMORA_TEST_DIRECTORY={PHONE}
ReadWritePaths={PHONE}
NoExecPaths=
IPAddressDeny=
SocketBindDeny=
""")
    # The name that the stand-in for the relay has, and enough requests for these tests.
    pathlib.Path("/etc/alohomora.conf").write_text(
        "ALOHOMORA_RELAY=127.0.0.1\nALOHOMORA_REQUESTS_PER_MINUTE=1000\n"
    )
    run("systemctl", "daemon-reload")


def linux_password(password, user=USER):
    """`None` for an account without one."""
    if password is None:
        run("usermod", "--password", "!", user)
    else:
        run("chpasswd", input=f"{user}:{password}\n")


# ---- The phone ----


def the_phone(habit):
    new = PHONE / "phone.new"
    new.write_text(habit)
    new.chmod(0o644)
    new.rename(PHONE / "phone")


def log():
    try:
        return [json.loads(line) for line in (PHONE / "log").read_text().splitlines()]
    except FileNotFoundError:
        return []


def events(kind, since=0):
    return [event for event in log()[since:] if event["event"] == kind]


def wait_until(is_so, what, seconds=20):
    end = time.monotonic() + seconds
    while True:
        found = is_so()
        if found:
            return found
        if time.monotonic() > end:
            raise AssertionError(f"waited in vain for {what}")
        time.sleep(0.02)


# ---- sudo ----


class Sudo:
    """A command line of the user's, at a terminal of its own or without one."""

    def __init__(self, command, terminal=True, env=None, user=USER):
        self.since = len(log())
        self.shown = ""
        base = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": f"/home/{user}", "SHELL": "/bin/bash", "TERM": "xterm"}
        options = {"cwd": f"/home/{user}", "env": {**base, **(env or {})}}
        self.terminal = None
        if terminal:
            pid, self.terminal = pty.fork()
            if pid == 0:
                os.chdir(options["cwd"])
                os.execvpe("setpriv", [*as_user(user), "bash", "-c", command], options["env"])
            self.pid, self.process = pid, None
        else:
            self.process = subprocess.Popen(
                [*as_user(user), "bash", "-c", command], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, **options)
            self.pid = self.process.pid
        self.output = self.terminal if terminal else self.process.stdout.fileno()
        self.status = None

    def read(self):
        while select.select([self.output], [], [], 0)[0]:
            try:
                text = os.read(self.output, 65536)
            except OSError:
                return False
            if not text:
                return False
            self.shown += text.decode(errors="replace")
        return True

    def shows(self, text, seconds=20):
        def is_so():
            self.read()
            return text in self.shown
        try:
            wait_until(is_so, repr(text), seconds)
        except AssertionError as error:
            raise AssertionError(f"{error} in {self.shown!r}") from None
        self.shown = self.shown.split(text, 1)[1]

    def asks(self):
        """For the password. The older sudo forgets what is typed before that, and Alohomora's own line has the
        word too."""
        self.shows("[sudo")
        self.shows("assword")

    def types(self, text):
        os.write(self.terminal, text.encode())

    def ends(self, seconds=20):
        """Its exit status, and what it had shown."""
        def is_so():
            self.read()
            if self.process:
                self.status = self.process.poll()
            else:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
                self.status = os.waitstatus_to_exitcode(status) if pid else None
            return self.status is not None
        try:
            wait_until(is_so, "its end", seconds)
        except AssertionError as error:
            raise AssertionError(f"{error}, {self.shown!r}") from None
        self.read()
        return self.status

    def request(self, seconds=20):
        """What the phone was asked."""
        return wait_until(lambda: events("request", self.since), "a request", seconds)[0]

    def outcome(self, request):
        settled = lambda: [e for e in events("settled", self.since) if e["hash"] == request["hash"]]
        return wait_until(settled, "its end on the phone")[0]["outcome"]


def processes(name):
    found = subprocess.run(["pgrep", "-x", name], text=True, capture_output=True).stdout.split()
    return [int(pid) for pid in found]


def nothing_is_left():
    names = ("alohomora-sudo", "alohomora-guard", "sudo")
    left = lambda: [(name, pid) for name in names for pid in processes(name)]
    wait_until(lambda: not left(), f"nothing left, but there is {left()}", 2)


def equal(found, expected):
    assert found == expected, f"{found!r} and not {expected!r}"


def core(action):
    if action == "killed":
        main = run("systemctl", "show", "-P", "MainPID", "alohomora-core.service").strip()
        os.kill(int(main), signal.SIGKILL)
    else:
        subprocess.Popen(["systemctl", "restart", "alohomora-core.service"])


def alohomora(*words, typed="", status=0):
    """The command, as root and without a terminal."""
    end = subprocess.run(["alohomora", *words], input=typed, text=True, capture_output=True)
    assert end.returncode == status, f"{words}: {end}"
    return end.stdout + end.stderr


def types_password(password, command="sudo id -u", user=USER):
    """Past the phone, and then this. The next prompt or the end follows."""
    sudo = Sudo(command, user=user)
    sudo.shows("Press Enter for password: ")
    sudo.types("\n")
    sudo.asks()
    sudo.types(password + "\n")
    return sudo
