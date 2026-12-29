#!/usr/bin/python3
"""Tests sudo with Protocol v2 as it will really run: the real sudo, PAM, helper, core and units.

ONLY FOR A THROWAWAY VIRTUAL MACHINE named `alohomora-throwaway`: it rewrites PAM and sudoers, and
leaves everything there.

Usage, as root: test_sudo.py BIN_DIR REPOSITORY [NAME...]
  BIN_DIR     holds alohomora-core, alohomora-sudo, and the library's test program as `phone`, which
              takes the place of the network process (src/network/relay/tests/virtual_machine.rs)
  REPOSITORY  this repository's directory, for the files that it installs
  NAME        only the tests whose names contain one of these
"""

import json
import os
import pathlib
import pty
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import time

BIN, REPOSITORY = map(pathlib.Path, sys.argv[1:3])
ONLY = sys.argv[3:]
STATE = pathlib.Path("/var/lib/alohomora/current")
PHONE = pathlib.Path("/run/alohomora-test")
LIB = pathlib.Path("/usr/local/lib/alohomora")
UNITS = REPOSITORY / "systemd/protocol-v2"
PASSWORD = "throwaway-password"
HOME = "/home/tester"
SOCKETS = ["alohomora-core.socket", "alohomora-sudo.socket"]
# A user with nothing of root's, as somebody who is logged in.
AS_USER = ["setpriv", "--reuid=tester", "--regid=tester", "--init-groups", "--inh-caps=-all"]


def run(*command, **options):
    return subprocess.run(command, check=True, text=True, capture_output=True, **options).stdout


def install():
    # From an earlier run.
    subprocess.run(["systemctl", "stop", *SOCKETS, "alohomora-core.service"], capture_output=True)
    LIB.mkdir(parents=True, exist_ok=True)
    for name in ("alohomora-core", "alohomora-sudo"):
        shutil.copy(BIN / name, LIB / name)
    for unit in ("alohomora-core.service", *SOCKETS):
        shutil.copy(UNITS / unit, "/etc/systemd/system")
    pathlib.Path("/etc/sysusers.d").mkdir(exist_ok=True)
    shutil.copy(UNITS / "alohomora.sysusers", "/etc/sysusers.d/alohomora.conf")
    run("systemd-sysusers")
    settings = pathlib.Path("/etc/systemd/system/alohomora-core.service.d")
    settings.mkdir(exist_ok=True)
    # The stand-in for the relay, and enough requests for these tests.
    (settings / "test.conf").write_text(
        "[Service]\nEnvironment=ALOHOMORA_RELAY=127.0.0.1 ALOHOMORA_REQUESTS_PER_MINUTE=1000\n"
    )
    for name in ("sudo", "sudo-i"):
        shutil.copy(REPOSITORY / "pam/protocol-v2" / name, "/etc/pam.d")
    rules = pathlib.Path("/etc/sudoers.d/tester")
    rules.write_text("tester ALL=(ALL:ALL) ALL\n")
    rules.chmod(0o440)
    shutil.copy(REPOSITORY / "pam/protocol-v2/sudoers", "/etc/sudoers.d/alohomora")
    os.chmod("/etc/sudoers.d/alohomora", 0o440)
    run("chpasswd", input=f"tester:{PASSWORD}\n")
    os.chmod(HOME, 0o700)

    shutil.rmtree(STATE.parent, ignore_errors=True)
    STATE.mkdir(parents=True, mode=0o700)
    STATE.parent.chmod(0o700)
    tests = "network::relay::tests::virtual_machine::"
    make = [BIN / "phone", "--ignored", "--exact", tests + "make_a_store_with_a_phone"]
    run(*make, env={**os.environ, "ALOHOMORA_TEST_DIRECTORY": str(STATE)})
    key = STATE / "dummy_local_key"
    run("systemd-creds", "encrypt", "--with-key=host", "--name=local_key", key, STATE / "local_key.cred")
    key.unlink()

    PHONE.mkdir(exist_ok=True)
    (PHONE / "log").write_text("")
    (PHONE / "phone").write_text("away")
    shutil.move(STATE / "host_public_key", PHONE / "host_public_key")
    run("chown", "-R", "alohomora-network", PHONE)
    run("systemctl", "daemon-reload")
    run("systemctl", "start", *SOCKETS, "alohomora-core.service")
    act = ["--ignored", "--exact", tests + "act_as_the_network_and_a_phone"]
    user = ["setpriv", "--reuid=alohomora-network", "--regid=alohomora-network", "--clear-groups"]
    phone = subprocess.Popen(
        [*user, BIN / "phone", *act],
        env={"ALOHOMORA_TEST_DIRECTORY": str(PHONE), "PATH": os.environ["PATH"]},
        stdout=open("/root/phone.log", "w"),
        stderr=subprocess.STDOUT,
    )
    wait_until(lambda: events("ready"), "the phone")
    return phone


# ---- The phone ----


def the_phone(habit):
    new = PHONE / "phone.new"
    new.write_text(habit)
    new.chmod(0o644)
    new.rename(PHONE / "phone")


def log():
    return [json.loads(line) for line in (PHONE / "log").read_text().splitlines()]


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

    def __init__(self, command, terminal=True, env=None):
        self.since = len(log())
        self.shown = ""
        base = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": HOME, "SHELL": "/bin/bash", "TERM": "xterm"}
        options = {"cwd": HOME, "env": {**base, **(env or {})}}
        self.terminal = None
        if terminal:
            pid, self.terminal = pty.fork()
            if pid == 0:
                os.chdir(HOME)
                os.execvpe("setpriv", [*AS_USER, "bash", "-c", command], options["env"])
            self.pid, self.process = pid, None
        else:
            self.process = subprocess.Popen(
                [*AS_USER, "bash", "-c", command], stdin=subprocess.DEVNULL,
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
    names = ("alohomora-sudo", "sudo")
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


# ---- The tests ----


def approved_at_a_terminal():
    the_phone("hold")
    sudo = Sudo("sudo id -u")
    sudo.shows("Alohomora: asking your phone. Press Enter for password: ")
    sudo.shows("Alohomora: reached your phone. Press Enter for password: ")
    request = sudo.request()
    the_phone("approve")
    equal(sudo.ends(), 0)
    assert sudo.shown.split() == ["0"], sudo.shown
    equal(request["argv"], ["sudo", "id", "-u"])
    equal((request["user"], request["target"], request["group"]), ("tester", "root", "root"))
    equal((request["operation"], request["input"]), ("RUN", "TERMINAL"))
    equal((request["command"], request["directory"]), ("/usr/bin/id", HOME))
    equal((request["grace"], request["changeable"]), (0, []))
    assert re.fullmatch(r"/dev/pts/\d+", request["terminal"]), request
    equal(request["chain"][0], "sudo")
    equal(request["chain"][-1], "systemd")


def denied_then_password():
    the_phone("deny")
    sudo = Sudo("sudo id -u")
    sudo.shows("\r\nAlohomora: denied. Use your password.\r\n")
    sudo.shows("assword")
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    assert sudo.shown.split()[-1] == "0", sudo.shown


def enter_then_password():
    the_phone("hold")
    sudo = Sudo("sudo id -u")
    request = sudo.request()
    sudo.shows("reached your phone")
    sudo.types("\n")
    sudo.shows("assword")
    equal(sudo.outcome(request), "CANCELLED")
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    nothing_is_left()


def a_wrong_password_asks_again():
    """As today: sudo begins again with the phone."""
    the_phone("hold")
    sudo = Sudo("sudo id -u")
    sudo.shows("reached your phone")
    sudo.types("\n")
    sudo.shows("assword")
    sudo.types("wrong\n")
    sudo.shows("reached your phone")
    the_phone("approve")
    equal(sudo.ends(), 0)


def without_a_terminal():
    the_phone("approve")
    sudo = Sudo("sudo id -u", terminal=False)
    equal((sudo.ends(), sudo.shown), (0, "0\n"))
    equal((sudo.request()["terminal"], sudo.request()["input"]), (None, "EMPTY"))
    the_phone("deny")
    sudo = Sudo("sudo id -u", terminal=False)
    assert sudo.ends() != 0
    print("   ", repr(sudo.shown))
    assert sudo.shown.startswith("Alohomora: denied\n"), sudo.shown
    equal(len(events("request", sudo.since)), 1)


def non_interactive():
    waiting = "Alohomora: waiting for approval on your phone, for up to an hour"
    for terminal in (False, True):
        end = "\r\n" if terminal else "\n"
        the_phone("approve")
        sudo = Sudo("sudo -n id -u", terminal)
        equal((sudo.ends(), sudo.shown), (0, f"{waiting}{end}0{end}"))
        assert sudo.request()["non_interactive"]
        the_phone("deny")
        sudo = Sudo("sudo -n id -u", terminal)
        assert sudo.ends() != 0
        print("   ", repr(sudo.shown))
        assert sudo.shown.startswith(f"{waiting}{end}Alohomora: denied{end}"), sudo.shown
        assert "assword" not in sudo.shown, sudo.shown
        equal(len(events("request", sudo.since)), 1)
    nothing_is_left()


def every_kind_of_call():
    the_phone("approve")
    cases = [
        ("sudo -i id -u", {"operation": "LOGIN", "shell": "/bin/bash"}),
        ("sudo -s id -u", {"operation": "SHELL", "shell": "/bin/bash", "command": "/usr/bin/bash"}),
        ("SHELL=/bin/sh sudo -s id -u", {"operation": "SHELL", "shell": "/bin/sh"}),
        ("sudo -l", {"operation": "LIST", "command": None}),
        ("sudo -v", {"operation": "VALIDATE", "command": None}),
        ("EDITOR=true sudoedit /etc/hostname", {"operation": "EDIT"}),
        ("sudo -u nobody -g adm id", {"target": "nobody", "group": "adm"}),
        ("sudo -g adm id", {"target": "tester", "group": "adm"}),
        ("sudo sh -c 'exit 0'", {"command": "/usr/bin/sh", "command_target": "/usr/bin/dash"}),
        ("KEPT='a b' sudo --preserve-env=KEPT true", {"kept": [["KEPT", "a b"]]}),
        ("echo id | sudo cat", {"input": "PIPE"}),
        ("sudo cat <<EOF\nid\nEOF", {"input": "PIPE", "writers": []}),
        ("sudo cat < /etc/hostname", {"input": "FILE", "input_path": "/etc/hostname"}),
        ("(sleep 3; echo late) | sudo cat", {"input": "PIPE", "writers": ["bash"]}),
        ("sudo true <&-", {"input": "EMPTY"}),
    ]
    for command, expected in cases:
        sudo = Sudo(command)
        status = sudo.ends()
        assert status == 0, f"{command}: {status} {sudo.shown!r}"
        request = sudo.request()
        found = {name: request[name] for name in expected}
        assert found == expected, f"{command}: {found}"


def every_call_is_asked():
    the_phone("approve")
    sudo = Sudo("sudo true && sudo true && sudo -n true")
    equal(sudo.ends(), 0)
    equal(len(events("request", sudo.since)), 3)


def files_of_the_user():
    """In a home directory that nobody else may read, and in /tmp, which the core has its own of."""
    for place in (HOME, "/tmp"):
        script = pathlib.Path(place, "script.sh")
        script.write_text("#!/bin/sh\necho first\n")
        script.chmod(0o755)
        shutil.chown(script, "tester", "tester")
        the_phone("hold")
        sudo = Sudo(f"cd {place} && sudo ./script.sh")
        request = sudo.request()
        equal((request["command"], request["changeable"]), (str(script), [str(script)]))
        the_phone("approve")
        equal(sudo.ends(), 0)
        assert "first" in sudo.shown, sudo.shown

        the_phone("hold")
        sudo = Sudo(f"sudo sh {script}")
        request = sudo.request()
        equal(request["changeable"], [str(script)])
        script.write_text("#!/bin/sh\necho second\n")
        the_phone("approve")
        sudo.shows("Alohomora: refused, something changed after you were asked. Use your password.")
        equal(sudo.outcome(request), "REFUSED")
        sudo.types("\x03")
        assert sudo.ends() != 0
        assert "second" not in sudo.shown
        script.unlink()


def ends_with_sudo():
    the_phone("hold")
    for how in ("ctrl-c", signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP, signal.SIGKILL):
        sudo = Sudo("sudo touch /root/ran; echo after")
        request = sudo.request()
        sudo.shows("reached your phone")
        start = time.monotonic()
        if how == "ctrl-c":
            sudo.types("\x03")
        else:
            os.kill(processes("sudo")[0], how)
        nothing_is_left()
        took = time.monotonic() - start
        equal(sudo.outcome(request), "CANCELLED")
        sudo.ends()
        print(f"    {how}: {took * 1000:.0f} ms, {sudo.shown!r}")
        assert took < 1
    assert not os.path.exists("/root/ran")


def suspended():
    the_phone("hold")
    sudo = Sudo("sudo id -u")
    sudo.request()
    sudo.shows("reached your phone")
    pid = processes("sudo")[0]
    os.kill(pid, signal.SIGSTOP)
    the_phone("approve")
    time.sleep(1)
    os.kill(pid, signal.SIGCONT)
    equal(sudo.ends(), 0)


def survives_restarts():
    for command, terminal in (("sudo id -u", True), ("sudo -n id -u", False)):
        for how in ("restarted", "killed"):
            the_phone("hold")
            sudo = Sudo(command, terminal)
            first = sudo.request()
            if terminal:
                sudo.shows("reached your phone")
            time.sleep(0.5)
            the_phone("away")
            wait_until(lambda: len(events("push", sudo.since)) <= 1, "one push")
            for _ in range(2):
                core(how)
                if terminal:
                    sudo.shows("Alohomora: restarting. Press Enter for password: ")
                    sudo.shows("Alohomora: reached your phone. Press Enter for password: ")
                time.sleep(6)
            the_phone("hold")
            wait_until(lambda: len(events("request", sudo.since)) >= 2, "the next version")
            last = events("request", sudo.since)[-1]
            equal(last["id"], first["id"])
            assert last["hash"] != first["hash"] and last["remaining"] < first["remaining"] - 10_000
            equal({**last, "hash": 0, "remaining": 0}, {**first, "hash": 0, "remaining": 0})
            assert not [e for e in events("settled", sudo.since) if e["hash"] == first["hash"]]
            the_phone("approve")
            equal(sudo.ends(), 0)
            assert sudo.shown.split()[-1] == "0", sudo.shown
            assert len(events("push", sudo.since)) <= 1, events("push", sudo.since)
    nothing_is_left()


def interrupted_during_the_restart():
    the_phone("hold")
    sudo = Sudo("sudo id -u")
    sudo.request()
    sudo.shows("reached your phone")
    time.sleep(0.5)
    the_phone("away")
    time.sleep(0.5)
    core("killed")
    sudo.shows("restarting")
    sudo.types("\x03")
    sudo.ends(2)
    nothing_is_left()
    # The phone is told that it is over, without an alert.
    before = len(log())
    wait_until(lambda: events("push", before), "the quiet push", 60)
    equal([push["urgent"] for push in events("push", before)], [False])
    the_phone("hold")
    equal(wait_until(lambda: events("listed", before), "the list", 30)[0]["waiting"], 0)


def stopped_for_good():
    the_phone("hold")
    first, second = Sudo("sudo id -u"), Sudo("sudo -n id -u", terminal=False)
    first.shows("reached your phone")
    second.request()
    run("systemctl", "stop", *SOCKETS, "alohomora-core.service")
    start = time.monotonic()
    first.shows("restarting")
    first.shows("Alohomora: stopped while you waited. Use your password.", 70)
    assert 55 < time.monotonic() - start < 70
    first.shows("assword")
    first.types(PASSWORD + "\n")
    equal(first.ends(), 0)
    assert second.ends() != 0
    print("   ", repr(second.shown))
    assert "Alohomora: stopped while you waited\n" in second.shown, second.shown

    # From the start.
    start = time.monotonic()
    sudo = Sudo("sudo id -u")
    sudo.shows("Alohomora: not running. Use your password.")
    sudo.shows("assword")
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    sudo = Sudo("sudo -n id -u", terminal=False)
    assert sudo.ends() != 0
    assert "Alohomora: not running\n" in sudo.shown, sudo.shown
    assert time.monotonic() - start < 5
    run("systemctl", "start", *SOCKETS, "alohomora-core.service")


TESTS = [
    approved_at_a_terminal, denied_then_password, enter_then_password, a_wrong_password_asks_again,
    without_a_terminal, non_interactive, every_kind_of_call, every_call_is_asked, files_of_the_user,
    ends_with_sudo, suspended, survives_restarts, interrupted_during_the_restart, stopped_for_good,
]


def main():
    if os.geteuid() != 0 or socket.gethostname() != "alohomora-throwaway":
        sys.exit("not the throwaway machine")
    if subprocess.run(["systemd-detect-virt", "--quiet", "--vm"]).returncode:
        sys.exit("not a virtual machine")
    phone = install()
    failed = []
    for test in TESTS:
        if ONLY and not any(name in test.__name__ for name in ONLY):
            continue
        # Three denials in ten minutes would block the user. A new core knows of none.
        run("systemctl", "restart", "alohomora-core.service")
        try:
            test()
            print(f"ok      {test.__name__}", flush=True)
        except AssertionError as error:
            failed.append(test.__name__)
            print(f"FAILED  {test.__name__}: {error}", flush=True)
            subprocess.run(["pkill", "-KILL", "-x", "sudo"])
            run("systemctl", "start", *SOCKETS, "alohomora-core.service")
    phone.kill()
    print(f"{len(failed)} failed: {failed}" if failed else "ALL PASSED")
    sys.exit(bool(failed))


main()
