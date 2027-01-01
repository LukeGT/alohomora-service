#!/usr/bin/python3
"""Tests the package as a hoster's customer meets it: a new server whose user has no Linux password and never
types one for sudo. From the installation to the removal, and that somebody can become root after every step.
ONLY FOR A THROWAWAY VIRTUAL MACHINE, which `run.py` starts.

Usage, as root:
  test_install.py all          everything but the power cuts
  test_install.py classic      the same with the older sudo, where sudo-rs is what the distribution uses
  test_install.py endings      every way that `alohomora sudo on` can end, and what can be in its way
  test_install.py power-cuts   cuts the power at every step of `alohomora sudo on` and `off`
  test_install.py harm         what other users, packages and full disks can do to it
  test_install.py by-hand      somebody takes the lines out of sudo's files, and starts the machine again
  test_install.py sudoers      whether the sudoers files are read as the real sudo reads them
  test_install.py calls        whether what the phone gets is what the real sudo runs
  test_install.py copied       what becomes of a copy of the machine
"""

import base64
import os
import pathlib
import pwd
import re
import shutil
import subprocess
import sys
import time

import calls
import sudoers
from common import (
    FILES, HOME, PACKAGE, PASSWORD, PHONE, SOCKETS, STAND_IN, STATE, USER, Sudo, alohomora, as_user, equal, events,
    install_package, linux_password, only_in_a_throwaway_machine, phone_in_place_of_the_network, run, the_phone,
    types_password, wait_until,
)

# As support.rs has it.
BACKUP = "Lamp river cloud basket  window pencil"
PAM = [pathlib.Path("/etc/pam.d/sudo"), pathlib.Path("/etc/pam.d/sudo-i")]
SUDOERS = pathlib.Path("/etc/sudoers.d/zz-alohomora")
TRIAL = STATE.parent / "sudo-trial"
SECRETS = "org.freedesktop.secrets"
KEYRING_NAMES = [SECRETS, "org.gnome.keyring", "org.freedesktop.impl.portal.Secret"]
ORIGINAL = FILES / "original"
POWER_CUT = 75


def user_of_the_image():
    """The one that a hoster gives out."""
    for name in ("ubuntu", "debian"):
        try:
            return pwd.getpwnam(name).pw_name
        except KeyError:
            pass
    sys.exit("no user")


CLOUD = user_of_the_image()
ON = "sudo alohomora sudo on"
APPROVED = "Approved: sudo asks your phone from now on. To stop that: sudo alohomora sudo off"
FROM_NOW_ON = "sudo doesn't ask for a password now. From now on it will ask your phone."


def as_cloud(command, status=0, terminal=False):
    """What they see. For what does not wait for the phone."""
    sudo = Sudo(command, terminal, user=CLOUD)
    equal((sudo.ends(60), sudo.shown if sudo.status != status else ""), (status, ""))
    return sudo.shown


def keep_the_original():
    ORIGINAL.mkdir()
    for file in PAM:
        (ORIGINAL / file.name).write_bytes(file.read_bytes())


def sudo_is_as_before():
    for file in PAM:
        equal(file.read_bytes(), (ORIGINAL / file.name).read_bytes())
    left = [str(file) for place in ("/etc/pam.d", "/etc/sudoers.d") for file in pathlib.Path(place).glob("*alohomora*")]
    equal((left, TRIAL.exists()), ([], False))
    before = len(events("request"))
    equal(as_cloud("sudo -n id -u"), "0\n")
    equal(len(events("request")), before)


def sudo_asks_the_phone():
    the_phone("approve")
    sudo = Sudo("sudo -n id -u", terminal=False, user=CLOUD)
    equal(sudo.ends(), 0)
    equal(sudo.request()["user"], CLOUD)


def says(text, *words, status=0):
    said = alohomora(*words, status=status)
    assert text in said, f"{words}: no {text!r} in {said}"
    print("\n".join(f"    | {line}" for line in said.splitlines() if not any(block in line for block in "█▀▄")))
    return said


def wrong_in(said):
    return [line.split()[1].rstrip(":") for line in said.splitlines() if line.startswith("WRONG")]


# ---- The tests, in this order ----


def installing_changes_nothing():
    keep_the_original()
    install_package()
    sudo_is_as_before()
    assert not STATE.exists()
    for unit in (*SOCKETS, "alohomora-core.service", "alohomora-network.service", "alohomora-undo.service"):
        equal(run("systemctl", "is-enabled", unit), "enabled\n")
        equal(subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0, False)
    equal(run("systemctl", "list-units", "--failed", "--no-legend", "alohomora*"), "")
    said = says("not set up yet", "doctor", status=3)
    assert "sudo on" not in said, said
    says("not set up yet", "status", status=3)
    # Nothing to undo either.
    says("Nothing was changed", "sudo", "off")


def doctor_agrees(text):
    """With `status`. Neither says to begin again, nor to do what would be refused."""
    said = says(text, "doctor", status=1)
    assert "not set up yet" not in said and "sudo on" not in said, said
    assert said.split(text)[1].splitlines()[0].split("(")[0] in alohomora("status", status=2), said


def setting_up():
    phone_in_place_of_the_network()
    said = as_cloud("sudo alohomora setup --name server")
    link = next(line for line in said.splitlines() if line.startswith("https://alohomora.lukegt.com/pair#"))
    has_tpm = pathlib.Path("/dev/tpmrm0").exists()
    equal("no TPM" in said, not has_tpm)
    # A credential begins with the kind of its key. This one is made with the host's alone.
    run("systemd-creds", "encrypt", "--with-key=host", "--name=other", "/etc/hostname", FILES / "other.cred")
    kind, by_host = (base64.b64decode(file.read_bytes())[:16] for file in
                     (STATE / "local_key.cred", FILES / "other.cred"))
    equal(kind == by_host, not has_tpm)
    equal(oct(STATE.stat().st_mode & 0o777), "0o700")
    says("open the link", "status", status=2)
    says("needs a paired phone and a backup password", "sudo", "on", "--user", CLOUD, status=1)
    doctor_agrees("waiting  Setup: open the link on the new phone.")
    (PHONE / "link").write_text(link)
    the_phone("hold")
    shown = wait_until(lambda: events("code"), "the code")[0]
    doctor_agrees("waiting  Setup: the phone ")
    equal(shown["host"], "server")
    as_cloud(f"sudo alohomora code {shown['code']}")
    wait_until(lambda: events("paired"), "the pairing")
    said = says("Done: the phone", "status")
    assert "sudo alohomora sudo on" in said, said
    # A second setup does no harm.
    before = (STATE / "local_key.cred").read_bytes()
    says("set up already", "setup", status=1)
    equal((STATE / "local_key.cred").read_bytes(), before)
    # The stand-in for the relay is none for this.
    said = says("does not ask your phone", "doctor", status=1)
    equal(wrong_in(said), ["Relay"])
    sudo_is_as_before()
    # Once it is on, that is not what to do next.
    turned_on("--without-linux-password")
    said = says("Done: the phone", "status")
    assert "sudo on" not in said, said
    equal(Sudo("sudo alohomora sudo off", user=CLOUD).ends(), 0)
    assert "sudo alohomora sudo on" in says("Done: the phone", "status")
    sudo_is_as_before()


def what_is_in_the_way_is_said():
    said = as_cloud(ON, status=1)
    print("\n".join(f"    | {line}" for line in said.splitlines()))
    warning = f"""Your account has no Linux password. If Alohomora breaks, you could lose root access.
To set one: sudo passwd {CLOUD}
To go on without one: sudo alohomora sudo on --without-linux-password

Nothing was changed.
"""
    equal(said, warning)
    sudo_is_as_before()
    linux_password(PASSWORD, CLOUD)


def turned_on(*options, user=CLOUD):
    """Approved on the phone."""
    the_phone("approve")
    sudo = Sudo(" ".join([ON, *options]), user=user)
    equal((sudo.ends(), sudo.shown if sudo.status else ""), (0, ""))
    assert APPROVED in sudo.shown, sudo.shown
    equal((is_on(), run("systemctl", "show", "-P", "ActiveState", "alohomora-undo.timer")), (True, "inactive\n"))
    return sudo


def the_phone_turns_it_on():
    sudo = turned_on()
    print("\n".join(f"    | {line}" for line in sudo.shown.splitlines()))
    assert FROM_NOW_ON in sudo.shown, sudo.shown
    # NOPASSWD: the only request is that of the command itself, for this user.
    requests = events("request", sudo.since)
    equal([(request["user"], request["argv"][-2:]) for request in requests], [(CLOUD, ["sudo", "confirm"])])
    sudo_asks_the_phone()
    says("asks your phone already", "sudo", "on", "--user", CLOUD)
    sudo = Sudo("sudo alohomora doctor", user=CLOUD)
    sudo.ends()
    print("\n".join(f"    | {line}" for line in sudo.shown.splitlines()[1:]))
    equal(wrong_in(sudo.shown), ["Relay"])
    assert "sudo: asks your phone" in sudo.shown, sudo.shown


def denied():
    the_phone("deny")
    sudo = Sudo(ON, user=CLOUD)
    equal(sudo.ends(), 1)
    print("\n".join(f"    | {line}" for line in sudo.shown.splitlines()))
    assert "sudo is as it was before: it was denied on your phone.\r\n" in sudo.shown, sudo.shown
    sudo_is_as_before()


def every_way_into_sudo():
    sudo_asks_the_phone()
    for command in ("sudo id -u", "sudo -i id -u"):
        sudo = Sudo(command, user=CLOUD)
        equal(sudo.ends(), 0)
        sudo.request()
    # Nothing is remembered.
    sudo = Sudo("sudo true && sudo true", user=CLOUD)
    equal(sudo.ends(), 0)
    equal(len(events("request", sudo.since)), 2)
    the_phone("deny")
    sudo = Sudo("sudo -n id -u", terminal=False, user=CLOUD)
    assert sudo.ends() != 0 and "Alohomora: denied" in sudo.shown, sudo.shown
    sudo = Sudo("sudo id -u", user=CLOUD)
    sudo.shows("denied. Use your password or backup password.")
    sudo.asks()
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    # The other user of the machine is asked too.
    linux_password(PASSWORD)
    the_phone("approve")
    sudo = Sudo("sudo id -u")
    equal((sudo.ends(), sudo.request()["user"]), (0, "tester"))


def without_the_daemon():
    run("systemctl", "stop", *SOCKETS, "alohomora-core.service")
    sudo = Sudo("sudo id -u", user=CLOUD)
    sudo.shows("not running. Use your Linux password.")
    sudo.asks()
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    says("WRONG    Service", "doctor", status=1)
    run("systemctl", "start", "alohomora-core.service")
    sudo_asks_the_phone()


def without_the_relay():
    """The real network process, which reaches nothing here."""
    kept = STAND_IN.read_text()
    STAND_IN.unlink()
    run("systemctl", "daemon-reload")
    run("systemctl", "restart", "alohomora-network.service")
    says("WRONG    Relay: 127.0.0.1 does not answer", "doctor", status=1)
    for password in (PASSWORD, BACKUP):
        equal(types_password(password, user=CLOUD).ends(), 0)
    STAND_IN.write_text(kept)
    run("systemctl", "daemon-reload")
    run("systemctl", "restart", "alohomora-network.service")
    sudo_asks_the_phone()


def newer(name, change=None):
    """The same package with a higher version."""
    root = FILES / name
    run("dpkg-deb", "-R", PACKAGE, root)
    control = root / "DEBIAN/control"
    control.write_text(control.read_text().replace("\nVersion: ", "\nVersion: 9.").replace("9.0.7", f"9.{name}.0.7"))
    if change:
        change(root)
    package = FILES / f"alohomora-{name}.deb"
    run("dpkg-deb", "--root-owner-group", "-b", root, package)
    return package


def an_upgrade_with_a_request_waiting():
    package = newer("1")
    the_phone("hold")
    waiting = Sudo("sudo -n id -u", terminal=False, user=CLOUD)
    first = waiting.request()
    core = run("systemctl", "show", "-P", "MainPID", "alohomora-core")
    install_package(package)
    assert run("systemctl", "show", "-P", "MainPID", "alohomora-core") != core
    wait_until(lambda: len(events("request", waiting.since)) == 2, "it again", 60)
    equal(events("request", waiting.since)[1]["id"], first["id"])
    the_phone("approve")
    equal(waiting.ends(), 0)
    sudo_asks_the_phone()


def an_upgrade_that_does_not_start():
    def broken(root):
        core = root / "usr/lib/alohomora/alohomora-core"
        core.write_text("#!/bin/sh\nexit 1\n")
    install_package(newer("2", broken))
    sudo_is_as_before()
    install_package(newer("3"))
    turned_on()
    sudo_asks_the_phone()


def off_and_on_again():
    the_phone("approve")
    sudo = Sudo("sudo alohomora sudo off", user=CLOUD)
    equal(sudo.ends(), 0)
    assert "sudo is as it was before" in sudo.shown, sudo.shown
    sudo_is_as_before()
    turned_on()
    sudo_asks_the_phone()


def left_of_the_go_between():
    homes = [pathlib.Path("/home", user, ".local/share/dbus-1/services") for user in (USER, CLOUD)]
    left = [file for place in [pathlib.Path("/etc/systemd"), *homes] for file in place.rglob("*")]
    ours = lambda file: file.is_file() and "lohomora" in file.read_text() and file != STAND_IN
    # Enabling a unit makes links, of which only the go-between's belong to a user.
    return [str(file) for file in left if ("programs@" in file.name if file.is_symlink() else ours(file))]


def another_keyring(uid, answers):
    """gnome-keyring, which `programs.sh` got. It may never have the name while programs ask Alohomora."""
    (FILES / "keyring").mkdir()
    run("tar", "-x", "-C", FILES / "keyring", "-f", FILES / "keyring.tar")
    environment = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    run("dpkg", "--install", *(FILES / "keyring").glob("*.deb"), env=environment)
    theirs = run("sh", "-c", "dpkg -V gnome-keyring; ls -lR /usr/share/dbus-1 /usr/lib/systemd/user | md5sum")
    session = [*as_user(USER), "env", f"HOME={HOME}", f"XDG_RUNTIME_DIR=/run/user/{uid}",
               f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"]

    def calls(name=SECRETS):
        """What a program sees: the name of the program that answers, or the error."""
        ask = ["busctl", "--user", "--timeout=5", "call", name, "/org/freedesktop/secrets", "org.freedesktop.DBus.Peer", "Ping"]
        end = subprocess.run([*session, *ask], text=True, capture_output=True)
        return who() if end.returncode == 0 else "error"

    def who():
        ask = [*session, "busctl", "--user", "status", SECRETS]
        said = subprocess.run(ask, text=True, capture_output=True).stdout
        return next((line[5:] for line in said.splitlines() if line.startswith("Comm=")), "nobody")

    ends = lambda: subprocess.run(["pkill", "-u", USER, "gnome-keyring"]) and wait_until(lambda: who() == "nobody", "its end")
    # A bus that started without that directory does not see it by itself.
    run(*session, "busctl", "--user", "call", "org.freedesktop.DBus", "/", "org.freedesktop.DBus", "ReloadConfig")
    # A desktop would start it at the next login. What to do about that is said word for word.
    for user in (USER, CLOUD):
        said = says("that starts another keyring", "programs", "on", "--user", user, status=1)
        assert "/etc/xdg/autostart/gnome-keyring-secrets.desktop" in said, said
        equal(left_of_the_go_between(), [])
        # A server has none, and its administrator need not care.
        says("can now ask", *next(line for line in said.splitlines() if "--without-desktop" in line).split()[2:])
        says("Now no program can ask", "programs", "off")
        equal(left_of_the_go_between(), [])
        command = next(line for line in said.splitlines() if line.startswith("  mkdir"))
        run(*as_user(user), "env", f"HOME=/home/{user}", "sh", "-c", command)
    # So it would be: anybody who asks gets an empty keyring.
    for name in KEYRING_NAMES:
        calls(name)
        wait_until(lambda: who() == "gnome-keyring-d", f"gnome-keyring, started for {name}")
        # One that runs keeps the name, and is named.
        says("another keyring that is running (gnome-keyring-d", "programs", "on", "--user", USER, status=1)
        equal(left_of_the_go_between(), [])
        ends()
    says("Note: they don't get any from the other keyring", "programs", "on", "--user", USER)
    unit = f"alohomora-programs@{uid}.service"
    wait_until(answers, "the go-between")
    equal(calls(), "alohomora-progr")

    def never_the_other():
        for name in KEYRING_NAMES:
            equal(calls(name), "error")
        # As PAM does at a login, and the unit for a desktop.
        subprocess.run([*session, "systemctl", "--user", "start", "gnome-keyring-daemon.socket", "gnome-keyring-daemon.service"], capture_output=True)
        # It takes its names one after the other.
        time.sleep(1)
        equal(who(), "nobody")
    run("systemctl", "stop", unit)
    never_the_other()
    print("    stopped: an error")
    # Started by hand it takes the name all the same. That is at least said.
    run(*session, "sh", "-c", "gnome-keyring-daemon --start --components=secrets > /dev/null 2>&1")
    wait_until(lambda: who() == "gnome-keyring-d", "gnome-keyring")
    says("WRONG    Programs: another program has the name", "doctor", status=1)
    said = says("Warning: another program has the name", "status", status=3)
    assert "gnome-keyring-d, process" in said, said
    ends()
    run("systemctl", "start", unit)
    wait_until(answers, "the go-between")
    seen = set()
    for _ in range(3):
        run("systemctl", "kill", "--kill-whom=main", "--signal=KILL", unit)
        end = time.monotonic() + 3
        while time.monotonic() < end:
            seen.add(calls())
        wait_until(answers, "the go-between")
    assert seen <= {"error", "nobody", "alohomora-progr"} and "alohomora-progr" in seen, seen
    print("    crashed:", sorted(seen))
    # A login, with the go-between held back.
    run("systemctl", "disable", "--now", unit)
    run("systemctl", "restart", f"user@{uid}.service")
    equal(answers(), False)
    never_the_other()
    print("    not yet started after a login: an error")
    run("systemctl", "enable", unit)
    run("systemctl", "restart", f"user@{uid}.service")
    wait_until(answers, "the go-between after a login")
    assert "Warning" not in alohomora("status", status=3)
    # Whatever the user makes of it, it can be switched off, and the package removed.
    services = pathlib.Path(HOME, ".local/share/dbus-1/services")
    pipe = services / "org.gnome.keyring.service"
    pipe.unlink()
    os.mkfifo(pipe)
    shutil.chown(pipe, USER, USER)
    # The bus itself reads the pipe too, and answers nobody any more.
    end = ends_within(120, "alohomora", "programs", "off")
    print("    with a pipe:", end.stdout, end.stderr)
    equal(end.returncode, 0)
    assert "may be left" in end.stdout, end.stdout
    equal(ends_within(120, "alohomora", "programs", "on", "--user", USER).returncode, 1)
    pipe.unlink()
    subprocess.run(["pkill", "-KILL", "-u", USER, "dbus"])
    run("systemctl", "restart", f"user@{uid}.service")
    says(f"Programs of {USER} can now ask", "programs", "on", "--user", USER)
    wait_until(answers, "the go-between")
    # Another user keeps theirs, and so does this one afterwards.
    says("no program can ask", "programs", "off")
    for empty in (services.parent, pathlib.Path("/etc/systemd/system/alohomora-programs.socket.d")):
        assert not empty.exists(), empty
    equal(left_of_the_go_between(), [])
    equal(calls(), "gnome-keyring-d")
    ends()
    equal(run("sh", "-c", "dpkg -V gnome-keyring; ls -lR /usr/share/dbus-1 /usr/lib/systemd/user | md5sum"), theirs)


def whose_programs_ask():
    # Without these it would be a test of nothing.
    for needed in (FILES / "keyring.tar", pathlib.Path("/usr/lib/systemd/user/dbus.socket")):
        assert needed.exists(), f"{needed} is missing: give run.py what tests/vm/programs.sh got"

    def uid(user):
        return pwd.getpwnam(user).pw_uid

    def answers(user):
        """Whether the go-between has the name on that user's bus."""
        bus = f"--address=unix:path=/run/user/{uid(user)}/bus"
        ask = [*as_user(user), "busctl", bus, "status", "org.freedesktop.secrets"]
        said = subprocess.run(ask, text=True, capture_output=True).stdout
        return "Comm=alohomora-progr" in said

    # `setup` chose who ran it, who is not there yet.
    equal(run("stat", "-c", "%U", "/run/alohomora-programs.sock"), f"{CLOUD}\n")
    run("loginctl", "enable-linger", CLOUD, USER)
    wait_until(lambda: answers(CLOUD), "the go-between of the user who ran setup")
    says(f"those of user {uid(CLOUD)} can ask", "doctor", status=1)
    says(f"Programs of {USER} can now ask", "programs", "on", "--user", USER)
    wait_until(lambda: answers(USER), "the go-between of the other user")
    equal(answers(CLOUD), False)
    equal(run("stat", "-c", "%U", "/run/alohomora-programs.sock"), f"{USER}\n")
    says("Programs of root cannot ask", "programs", "on", "--user", "root", status=1)
    says("no program can ask", "programs", "off")
    equal(answers(USER), False)
    # Everything is as before, also in the home directory and for the user's own systemd.
    equal(left_of_the_go_between(), [])
    another_keyring(uid(USER), lambda: answers(USER))
    says(f"Programs of {CLOUD} can now ask", "programs", "on", "--user", CLOUD)
    wait_until(lambda: answers(CLOUD), "the go-between")
    # sudo still works after all these restarts.
    the_phone("approve")
    sudo_asks_the_phone()
    a_program_stores_and_reads(uid(CLOUD), lambda: answers(CLOUD))


def a_program_stores_and_reads(uid, answers):
    """With the package's own go-between and the phone, also while the package is upgraded."""
    session = [*as_user(CLOUD), "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"]
    lookup = [*session, "secret-tool", "lookup", "service", "test"]
    stored = subprocess.run([*session, "secret-tool", "store", "--label=Test", "service", "test"], input="a value", text=True, capture_output=True, timeout=30)
    equal((stored.returncode, stored.stderr), (0, ""))
    equal(run(*lookup, timeout=30), "a value")
    the_phone("deny")
    denied = subprocess.run(lookup, text=True, capture_output=True, timeout=30)
    assert denied.returncode and not denied.stdout, denied

    def upgraded(name):
        the_phone("hold")
        before = len(events("program"))
        waiting = subprocess.Popen(lookup, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wait_until(lambda: len(events("program")) > before, "the request")
        old = go_between()
        install_package(newer(name))
        wait_until(lambda: answers() and go_between() != old, "the new go-between")
        # Who asked the go-between that was replaced gets an error, and never the answer that there is nothing.
        said = waiting.communicate(timeout=60)
        assert waiting.returncode and not said[0] and said[1], (waiting.returncode, said)
        print("    an upgrade meanwhile:", said[1].strip())
        the_phone("approve")
        equal(run(*lookup, timeout=30), "a value")

    go_between = lambda: run("systemctl", "show", "-P", "MainPID", f"alohomora-programs@{uid}.service")
    for name in ("4", "5"):
        upgraded(name)
    # It starts each time, also when everything else starts too. What failed before was killed by the tests.
    journal = lambda *since: run("journalctl", "-b", "--no-pager", "-o", "short-precise", "-u", "alohomora-programs@*", *since)
    print("".join(f"    before: {line}\n" for line in journal().splitlines() if "Failed with result" in line), end="")
    since = f"@{time.time()}"
    for _ in range(30):
        old = go_between()
        run("systemctl", "restart", "--no-block", "alohomora-core.service", f"alohomora-programs@{uid}.service")
        wait_until(lambda: answers() and go_between() not in (old, "0\n"), "the go-between")
    assert "Failed with result" not in journal("--since", since), journal("--since", since)


def removing_and_installing_again():
    the_phone("approve")
    sudo = Sudo("sudo -n apt-get remove -y alohomora", terminal=False, user=CLOUD)
    equal(sudo.ends(120), 0)
    sudo_is_as_before()
    equal(run("systemctl", "list-units", "--failed", "--no-legend", "alohomora*"), "")
    assert (STATE / "store").exists()
    said = subprocess.run(["apt-get", "purge", "-y", "alohomora"], text=True, capture_output=True)
    assert "still in /var/lib/alohomora" in said.stderr + said.stdout, said
    assert (STATE / "store").exists()
    equal(left_of_the_go_between(), [])
    install_package()
    phone_in_place_of_the_network()
    run("systemctl", "restart", "alohomora-core.service", "alohomora-network.service")
    says("Paired phones", "devices")
    turned_on()


def without_a_linux_password():
    alohomora("sudo", "off")
    linux_password(None, CLOUD)
    as_cloud(ON, status=1)
    turned_on("--without-linux-password")
    sudo_asks_the_phone()
    the_phone("hold")
    equal(types_password(BACKUP, user=CLOUD).ends(), 0)
    # Without the daemon there is no way for them, as they were told. Somebody with a password has one.
    run("systemctl", "stop", *SOCKETS, "alohomora-core.service")
    sudo = Sudo("sudo -n id -u", terminal=False, user=CLOUD)
    assert sudo.ends() != 0
    sudo = Sudo("sudo id -u")
    sudo.asks()
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    run("systemctl", "start", "alohomora-core.service")
    alohomora("sudo", "off")
    sudo_is_as_before()


def a_file_that_is_not_understood():
    changed = PAM[0].read_text().replace("@include common-auth", "auth optional pam_own.so\n@include common-auth")
    PAM[0].write_text(changed)
    said = as_cloud(f"{ON} --without-linux-password", status=1)
    assert "is not as this version of Alohomora knows it" in said and "pam_own.so" in said, said
    equal((PAM[0].read_text(), SUDOERS.exists(), TRIAL.exists()), (changed, False, False))
    PAM[0].write_bytes((ORIGINAL / "sudo").read_bytes())
    sudo_is_as_before()


def without_a_phone():
    """Nothing says that one is paired, or that it is asked."""
    turned_on("--without-linux-password")
    phone = says("Paired phones:", "devices").splitlines()[1].split(" (")[0].strip()
    says("Removed", "revoke", phone)
    said = says("The backup password is set. No phone is paired.", "status", status=3)
    assert "Done" not in said and "sudo alohomora pair --backup-password" in said, said
    said = says("cannot ask a phone, so only a password works", "doctor", status=1)
    assert "asks your phone" not in said and "sudo on" not in said, said
    equal(wrong_in(said), ["Phones", "Relay"])
    sudo = Sudo("sudo id -u", user=CLOUD)
    only_word = "Alohomora: no phone is paired. Use your password or backup password.\r\n"
    wait_until(lambda: sudo.read() and "assword" in sudo.shown.split("\n", 1)[-1], "the prompt")
    assert sudo.shown.startswith(only_word), sudo.shown
    sudo.types(BACKUP + "\n")
    equal(sudo.ends(), 0)
    sudo = Sudo("sudo -n id -u", terminal=False, user=CLOUD)
    assert sudo.ends() != 0
    print("   ", repr(sudo.shown))
    assert sudo.shown.startswith("Alohomora: no phone is paired\n"), sudo.shown
    alohomora("sudo", "off")
    said = says("does not ask your phone", "doctor", status=1)
    assert "sudo on" not in said, said
    says("needs a paired phone", "sudo", "on", "--user", CLOUD, status=1)
    sudo_is_as_before()


ALL = [
    installing_changes_nothing, setting_up, what_is_in_the_way_is_said, denied, the_phone_turns_it_on, every_way_into_sudo, without_the_daemon, without_the_relay,
    an_upgrade_with_a_request_waiting, an_upgrade_that_does_not_start, off_and_on_again,
    whose_programs_ask, removing_and_installing_again, without_a_linux_password, a_file_that_is_not_understood,
    without_a_phone,
]


# ---- What others do to it ----

NEEDS_NO_PASSWORD = "NOPASSWD: ALL"


def short_trials():
    """As the timer, but sooner."""
    short = pathlib.Path("/etc/systemd/system/alohomora-undo.timer.d/test.conf")
    short.parent.mkdir(exist_ok=True)
    short.write_text("[Timer]\nOnActiveSec=\nOnActiveSec=8s\n")
    run("systemctl", "daemon-reload")


def normal_trials():
    pathlib.Path("/etc/systemd/system/alohomora-undo.timer.d/test.conf").unlink(missing_ok=True)
    run("systemctl", "daemon-reload")


def switched_on(*options, user=CLOUD):
    the_phone("approve")
    said = alohomora("sudo", "on", "--user", user, *options)
    assert is_on() and APPROVED in said, said
    return said


def waiting_for_the_phone(*options, user=CLOUD):
    """The command, as root and with nobody left to put things back but the timer."""
    the_phone("hold")
    before = len(events("request"))
    command = subprocess.Popen(["alohomora", "sudo", "on", "--user", user, *options], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_until(lambda: len(events("request")) > before, "the request")
    assert TRIAL.exists() and SUDOERS.exists()
    return command


def cut_short(*options, user=CLOUD):
    normal_trials()
    command = waiting_for_the_phone(*options, user=user)
    command.kill()
    command.wait()
    assert TRIAL.exists()
    # From now on, however long that took.
    short_trials()
    run("systemctl", "restart", "alohomora-undo.timer")


def gets_root(user=CLOUD):
    """With nothing but the phone."""
    the_phone("approve")
    sudo = Sudo("sudo -n id -u", terminal=False, user=user)
    return sudo.ends() == 0 and sudo.shown.split()[-1] == "0"


def ends_within(seconds, *command):
    try:
        return subprocess.run(command, text=True, capture_output=True, timeout=seconds)
    except subprocess.TimeoutExpired:
        raise AssertionError(f"{command} hangs") from None


HOLDS = """
import fcntl, os, sys, time
for top in ("/run", "/var/lib/alohomora"):
    for place, _, files in os.walk(top):
        for file in files:
            path = os.path.join(place, file)
            if "lohomora" not in path or "test" in path or not os.path.isfile(path):
                continue
            for flags in (os.O_RDONLY, os.O_WRONLY):
                try:
                    fcntl.flock(held := os.open(path, flags), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    continue
                os.dup(held)
                print("held", path, flush=True)
print("ready", flush=True)
time.sleep(600)
"""


def locks_of_others():
    alohomora("sudo", "off")
    holder = subprocess.Popen([*as_user(USER), "python3", "-c", HOLDS], stdout=subprocess.PIPE, text=True)
    try:
        held = list(iter(holder.stdout.readline, "ready\n"))
        print("   ", held)
        equal(ends_within(60, "alohomora", "sudo", "off").returncode, 0)
        cut_short()
        wait_until(lambda: not TRIAL.exists(), "the end of the trial", 40)
        sudo_is_as_before()
        equal(held, [])
    finally:
        holder.kill()


def a_command_that_never_ends():
    """Root's own, for example one that somebody stopped. The undoing must come as soon as it is gone."""
    cut_short()
    lock = next(file for file in pathlib.Path("/run").rglob("*sudo.lock"))
    holder = subprocess.Popen(["flock", lock, "sleep", "600"], start_new_session=True)
    try:
        time.sleep(1)
        end = ends_within(40, "alohomora", "sudo", "off")
        assert end.returncode == 1 and "Another" in end.stderr, end
        assert TRIAL.exists()
    finally:
        os.killpg(holder.pid, 9)
    wait_until(lambda: not TRIAL.exists(), "the end of the trial", 60)
    sudo_is_as_before()


def a_trial_for_somebody_else():
    switched_on()
    rules = SUDOERS.read_bytes()
    free = pathlib.Path("/etc/sudoers.d/tester")
    free.write_text(f"{USER} ALL=(ALL) {NEEDS_NO_PASSWORD}\n")
    free.chmod(0o440)
    # It says no, and then the command is cut short.
    the_phone("deny")
    alohomora("sudo", "on", "--user", USER, "--without-linux-password", status=1)
    equal((is_on(), SUDOERS.read_bytes()), (True, rules))
    cut_short("--without-linux-password", user=USER)
    assert TRIAL.exists() and SUDOERS.read_bytes() != rules
    wait_until(lambda: not TRIAL.exists(), "the end of the trial", 40)
    equal((is_on(), SUDOERS.read_bytes()), (True, rules))
    sudo_asks_the_phone()
    # Confirmed, it stays.
    switched_on("--without-linux-password", user=USER)
    assert USER in SUDOERS.read_text() and CLOUD in SUDOERS.read_text()
    alohomora("sudo", "off")
    sudo_is_as_before()
    free.unlink()


def in_place(text):
    for file in PAM:
        file.write_text(text(file))


def by_name(text):
    for file in PAM:
        new = file.with_suffix(".new")
        new.write_text(text(file))
        new.rename(file)


def original(file):
    return (ORIGINAL / file.name).read_text()


def says_why_it_is_off(why):
    """Also if the service does not run, and until somebody settles it."""
    text = f"sudo does not ask your phone any more: {why}"
    problems = []
    for command, services in (("status", True), ("doctor", True), ("status", False)):
        if not services:
            run("systemctl", "stop", *SOCKETS, "alohomora-core.service")
        end = subprocess.run(["alohomora", command], text=True, capture_output=True)
        said = end.stdout + end.stderr
        if text not in said or "sudo alohomora sudo on" not in said:
            problems.append(f"{command}: {said}")
    run("systemctl", "start", *SOCKETS, "alohomora-core.service", "alohomora-network.service")
    if problems:
        print("     ", problems)
    else:
        print("      |", next(line for line in said.splitlines() if text in line))
    return not problems


def pam_files_that_are_replaced():
    """Whoever takes the lines out means it. A user who needed no password and has none is never without a way
    in."""
    linux_password(None, CLOUD)
    switched_on("--without-linux-password")
    ours = {file: file.read_text() for file in PAM}
    without_the_phone = lambda file: "".join(
        line for line in ours[file].splitlines(True) if "pam_exec.so quiet /usr/lib/alohomora" not in line)
    without_the_end = lambda file: ours[file].replace("# END Alohomora\n", "")
    another_first = lambda file: "auth required pam_deny.so\n" + original(file)
    both = "/etc/pam.d/sudo and /etc/pam.d/sudo-i"
    removed = f"Alohomora's lines were removed by hand from {both}."
    changed = f"Alohomora's lines were changed by hand in {both}."
    gone = lambda _: [file.unlink() for file in PAM]
    cases = {
        "written over": (in_place, original, removed), "replaced": (by_name, original, removed),
        "one of our lines taken out": (by_name, without_the_phone, changed),
        "our last line taken out": (by_name, without_the_end, changed),
        "another way of asking": (by_name, another_first, "somebody changed /etc/pam.d/sudo, and it has the line \"auth required"),
        "gone": (gone, None, "/etc/pam.d/sudo is missing."),
    }
    problems = []
    for name, (how, text, why) in cases.items():
        how(text)
        time.sleep(6)
        found = (gets_root(), is_on(), SUDOERS.exists())
        print(f"    {name}: root {found[0]}, asks the phone {found[1]}")
        if found != (True, False, False) or not says_why_it_is_off(why):
            problems.append(name)
        subprocess.run(["alohomora", "sudo", "off"], capture_output=True)
        assert "any more" not in subprocess.run(["alohomora", "status"], text=True, capture_output=True).stdout
        for file in PAM:
            file.write_text(original(file))
        time.sleep(3)
        run("systemctl", "restart", "alohomora-core.service")
        switched_on("--without-linux-password")
    assert not problems, problems


def pam_files_that_are_being_written():
    """What is there for less than a second says nothing."""
    linux_password(None, CLOUD)
    switched_on("--without-linux-password")
    ours = {file: file.read_text() for file in PAM}
    half = lambda file: ours[file][:len(ours[file]) // 2]
    cases = {"half": lambda: in_place(half), "missing": lambda: [file.unlink() for file in PAM], "empty": lambda: in_place(lambda _: "")}
    problems = []
    for name, begin_writing in cases.items():
        begin_writing()
        time.sleep(0.5)
        in_place(ours.get)
        time.sleep(4)
        found = (gets_root(), is_on())
        print(f"    {name} for a moment: root {found[0]}, asks the phone {found[1]}")
        if found != (True, True):
            problems.append(name)
            subprocess.run(["alohomora", "sudo", "off"], capture_output=True)
            in_place(original)
            switched_on("--without-linux-password")
    alohomora("sudo", "off")
    assert not problems, problems


def a_package_replaces_pam_files():
    """As an upgrade of the sudo package whose question is answered with its version. The lines come back, also
    if dpkg alone has to do it."""
    linux_password(None, CLOUD)
    if not is_on():
        switched_on("--without-linux-password")
    for version, watches in ((1, False), (2, True)):
        subprocess.run(["systemctl", "start" if watches else "stop", "alohomora-check.path"], capture_output=True)
        text = lambda file: original(file) + f"# of version {version}\n"
        run("dpkg", "--force-confnew", "--force-overwrite", "--install", another_package(version, text))
        assert f"of version {version}" in PAM[0].read_text()
        # What watches the files must not come before dpkg, and leave it alone afterwards.
        time.sleep(4)
        equal((gets_root(), is_on()), (True, True))
    # Those of an older version of ours are no change by hand, and an upgrade renews them.
    older = {file: file.read_text().replace("# One prompt", "# A prompt") for file in PAM}
    in_place(older.get)
    time.sleep(4)
    equal((SUDOERS.exists(), PAM[0].read_text()), (True, older[PAM[0]]))
    install_package()
    equal((gets_root(), is_on()), (True, True))
    # A version that cannot have the lines.
    text = lambda file: "auth required pam_deny.so\n" + original(file)
    run("dpkg", "--force-confnew", "--force-overwrite", "--install", another_package(3, text))
    equal((gets_root(), is_on()), (True, False))
    assert says_why_it_is_off("a package replaced /etc/pam.d/sudo, and it has the line")
    in_place(original)


def another_package(version, text):
    root = FILES / f"other-{version}"
    for file in PAM:
        copy = root / str(file)[1:]
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(text(file))
    (root / "DEBIAN").mkdir()
    (root / "DEBIAN/control").write_text(
        f"Package: other-sudo\nVersion: {version}\nArchitecture: all\nMaintainer: nobody <n@example.org>\nDescription: test\n")
    (root / "DEBIAN/conffiles").write_text("".join(f"{file}\n" for file in PAM))
    # It takes its time, with the files replaced already.
    (root / "DEBIAN/postinst").write_text("#!/bin/sh\nsleep 4\n")
    (root / "DEBIAN/postinst").chmod(0o755)
    package = FILES / f"alohomora-other-{version}.deb"
    run("dpkg-deb", "--root-owner-group", "-b", root, package)
    return package


def no_room_for_a_file():
    place = PAM[0].parent
    kept = FILES / "pam.d"
    run("cp", "-a", place, kept)
    run("mount", "-t", "tmpfs", "-o", "nr_inodes=200,size=2m,mode=0755", "tmpfs", place)
    try:
        run("cp", "-a", f"{kept}/.", place)
        cut_short("--without-linux-password")
        try:
            for number in range(1000):
                (place / f"full-{number}").touch()
        except OSError as error:
            print("   ", error)
        wait_until(lambda: not TRIAL.exists(), "the end of the trial", 40)
        for file in PAM:
            equal(file.read_bytes(), (ORIGINAL / file.name).read_bytes())
        assert gets_root()
    finally:
        run("umount", "-l", place)
    subprocess.run(["alohomora", "sudo", "off"], capture_output=True)
    sudo_is_as_before()


def an_undoing_that_fails_at_first():
    cut_short("--without-linux-password")
    run("chattr", "+i", PAM[0])
    time.sleep(15)
    run("chattr", "-i", PAM[0])
    wait_until(lambda: not TRIAL.exists(), "another try", 60)
    sudo_is_as_before()


def a_rule_after_ours():
    sudoers = pathlib.Path("/etc/sudoers")
    original = sudoers.read_text()
    sudoers.write_text(f"{original}\n{CLOUD} ALL=(ALL:ALL) {NEEDS_NO_PASSWORD}\n")
    try:
        end = ends_within(60, "alohomora", "sudo", "on", "--user", CLOUD, "--without-linux-password")
        print("   ", end.stderr)
        equal(end.returncode, 1)
        number = len(sudoers.read_text().splitlines())
        assert "comes after" in end.stderr and f"/etc/sudoers, line {number}." in end.stderr, end.stderr
        sudo_is_as_before()
    finally:
        sudoers.write_text(original)
        subprocess.run(["alohomora", "sudo", "off"], capture_output=True)


HARM = [
    locks_of_others, a_command_that_never_ends, a_trial_for_somebody_else, no_room_for_a_file,
    an_undoing_that_fails_at_first, a_rule_after_ours, pam_files_that_are_being_written,
    pam_files_that_are_replaced, a_package_replaces_pam_files,
]


def one_after_the_other(tests):
    keep_the_original()
    install_package()
    setting_up_quietly()
    failed = []
    for test in tests:
        linux_password(PASSWORD, CLOUD)
        run("systemctl", "restart", "alohomora-core.service")
        wait_until(lambda: events("ready"), "the phone")
        try:
            test()
            print(f"ok      {test.__name__}", flush=True)
        except (AssertionError, StopIteration, OSError) as error:
            failed.append(test.__name__)
            print(f"FAILED  {test.__name__}: {error!r}"[:600], flush=True)
            subprocess.run(["pkill", "-KILL", "-f", "alohomora sudo"])
            subprocess.run(["systemctl", "stop", "alohomora-undo.timer", "alohomora-undo.service"])
            TRIAL.unlink(missing_ok=True)
            SUDOERS.unlink(missing_ok=True)
            for file in PAM:
                file.write_bytes((ORIGINAL / file.name).read_bytes())
    if failed:
        sys.exit(f"FAILED: {failed}")


# ---- How it can end ----


def ends_as_before(sudo, why, seconds=20, status=1):
    equal((sudo.ends(seconds), sudo.shown if sudo.status != status else ""), (status, ""))
    said = sudo.shown.replace("\r", "")
    assert f"sudo is as it was before: {why}.\n" in said, said
    print("      |", said.strip().splitlines()[-1])
    sudo_is_as_before()


def asking(phone="hold", terminal=True):
    the_phone(phone)
    sudo = Sudo(ON, terminal, user=CLOUD)
    sudo.shows("Asking your phone.")
    if phone == "hold":
        sudo.asked = sudo.request()
    assert TRIAL.exists() and SUDOERS.exists()
    return sudo


def the_phone_says_no():
    ends_as_before(asking("deny"), "it was denied on your phone")


def control_c():
    sudo = asking()
    sudo.types("\x03")
    ends_as_before(sudo, "you pressed Ctrl+C")
    equal(sudo.outcome(sudo.asked), "CANCELLED")


def the_terminal_is_closed():
    sudo = asking()
    os.close(sudo.terminal)
    wait_until(lambda: not TRIAL.exists(), "the undoing", 5)
    sudo_is_as_before()
    says("`sudo on` was cut short before your phone approved it", "status", status=3)
    equal(sudo.outcome(sudo.asked), "CANCELLED")


def it_is_killed():
    sudo = asking()
    run("pkill", "-KILL", "-x", "alohomora")
    run("systemctl", "is-active", "alohomora-undo.timer")
    short_trials()
    run("systemctl", "restart", "alohomora-undo.timer")
    says_the_trial_runs()
    says("sudo: is on trial until ", "doctor", status=1)
    assert TRIAL.exists()
    # What the phone says now counts for nothing.
    the_phone("approve")
    wait_until(lambda: not TRIAL.exists(), "the undoing", 30)
    sudo_is_as_before()
    says("`sudo on` was cut short before your phone approved it", "status", status=3)
    normal_trials()


def says_the_trial_runs():
    end = time.strftime("%H:%M %Z", time.localtime(TRIAL.stat().st_mtime + 11 * 60))
    text = f"sudo is on trial until {end} at the latest, because no phone has approved it yet. Then it goes back to how it was. To end the trial now: sudo alohomora sudo undo"
    says(text, "status", status=3)


def it_is_killed_and_ended_now():
    """As `status` says it."""
    asking()
    run("pkill", "-KILL", "-x", "alohomora")
    # As somebody has it who does not live by UTC.
    run("timedatectl", "set-timezone", "Europe/Zurich")
    time.tzset()
    says_the_trial_runs()
    alohomora("sudo", "undo")
    sudo_is_as_before()


def off_is_interrupted():
    """By a kill at each step. It is finished without a word of `sudo on`."""
    steps, waited = 0, False
    while True:
        steps += 1
        switched_on()
        short_trials()
        CUT.unlink(missing_ok=True)
        environment = {**os.environ, "LD_PRELOAD": str(FILES / "cut.so"), "CUT_AT": str(steps), "CUT_FILE": str(CUT)}
        off = subprocess.Popen(["alohomora", "sudo", "off"], env=environment, stdout=subprocess.DEVNULL)
        wait_until(lambda: CUT.exists() or off.poll() is not None, f"step {steps}")
        if off.poll() is not None:
            break
        off.kill()
        off.wait()
        if TRIAL.exists():
            said = says("`sudo off` was interrupted, so sudo may still ask your phone", "status", status=3)
            assert "sudo on" not in said, said
            says("`sudo off` was interrupted", "doctor", status=1)
            run("systemctl", "is-active", "alohomora-undo.timer")
            if not waited:
                wait_until(lambda: not TRIAL.exists(), "the undoing", 30)
                waited = True
            run("systemctl", "start", "alohomora-undo.service")
            said = alohomora("status", status=3)
            assert "sudo on" not in said, said
            sudo_is_as_before()
        else:
            alohomora("sudo", "off")
    assert steps > 4, steps
    print(f"      off was interrupted at {steps - 1} steps")
    CUT.unlink(missing_ok=True)
    normal_trials()
    sudo_is_as_before()


def it_is_killed_and_run_again():
    asking()
    run("pkill", "-KILL", "-x", "alohomora")
    assert TRIAL.exists()
    turned_on()
    alohomora("sudo", "off")
    sudo_is_as_before()


def two_at_once():
    sudo = asking()
    end = subprocess.run(["alohomora", "sudo", "on", "--user", CLOUD], text=True, capture_output=True)
    assert end.returncode == 1 and "waits for a phone already" in end.stderr, end
    alohomora("sudo", "off")
    ends_as_before(sudo, "the trial was ended before your phone approved it")
    equal(sudo.outcome(sudo.asked), "CANCELLED")


def the_helper_hangs():
    sudo = asking()
    os.kill(int(run("pgrep", "-x", "alohomora-sudo")), 19)
    ends_as_before(sudo, "Alohomora: stopped responding", 40)


def the_daemon_is_stopped():
    sudo = asking()
    run("systemctl", "stop", *SOCKETS, "alohomora-core.service")
    ends_as_before(sudo, "Alohomora: stopped while you waited", 90)
    run("systemctl", "start", *SOCKETS, "alohomora-core.service")


def the_backup_password_is_no_phone():
    """Typed for the very request on another terminal."""
    sudo = asking()
    listed = alohomora("approve")
    request = re.search(r"^  ([0-9a-f]+) ", listed, re.MULTILINE)[1]
    said = alohomora("approve", request, typed=BACKUP + "\n")
    print("      |", said.strip().splitlines()[-1])
    ends_as_before(sudo, "it was not approved on your phone")


def the_request_of_somebody_else():
    sudo = asking()
    linux_password(PASSWORD)
    other = Sudo("sudo -n alohomora sudo confirm", terminal=False)
    other.request()
    the_phone("approve")
    equal(other.ends(), 0)
    # Both were approved, and each says so only of itself.
    equal(sudo.ends(), 0)
    assert int(other.shown.split()[-1]) and APPROVED in sudo.shown, (other.shown, sudo.shown)
    alohomora("sudo", "off")
    # Theirs alone, while this one is denied.
    the_phone("deny")
    sudo = Sudo(f"{ON}; sudo -n alohomora sudo confirm", user=CLOUD)
    sudo.shows("it was denied on your phone")
    sudo.ends()
    sudo_is_as_before()


def nobody_is_there_for_ten_minutes():
    """The real time, with a phone that is not connected."""
    start = time.monotonic()
    sudo = asking("away")
    ends_as_before(sudo, "it was not approved in time. Your phone may be offline", 640)
    assert 595 < time.monotonic() - start < 625
    assert "Alohomora: phone not reached yet, open the app" in sudo.shown, sudo.shown


# ---- What can be in its way ----


def accounts_and_passwords():
    """With and without NOPASSWD, and with every kind of password."""
    free = [file for file in pathlib.Path("/etc/sudoers.d").iterdir() if "NOPASSWD" in file.read_text()]
    kept = {file: file.read_text() for file in free}
    shadow = pathlib.Path("/etc/shadow").read_text()
    kinds = {
        "a password": (lambda: linux_password(PASSWORD, CLOUD), None),
        "none": (lambda: linux_password(None, CLOUD), "has no Linux password."),
        "locked": (lambda: (linux_password(PASSWORD, CLOUD), run("usermod", "--lock", CLOUD)), "has a Linux password that is locked."),
        "expired": (lambda: (linux_password(PASSWORD, CLOUD), run("chage", "-d", "0", CLOUD)), "has a Linux password that has expired."),
        "empty": (lambda: run("usermod", "--password", "", CLOUD), "has an empty Linux password"),
    }
    for asks_nobody in (True, False):
        for file, text in kept.items():
            file.write_text(text if asks_nobody else text.replace("NOPASSWD:", ""))
        for kind, (change, warning) in kinds.items():
            pathlib.Path("/etc/shadow").write_text(shadow)
            change()
            before = {file: file.read_bytes() for file in [*PAM, *free]}
            words = ["sudo", "on", "--user", CLOUD]
            the_phone("approve")
            asked = len(events("request"))
            if warning:
                said = alohomora(*words, status=1)
                assert warning in said and FROM_NOW_ON not in said and "Nothing was changed." in said, said
                equal(len(events("request")), asked)
                assert not SUDOERS.exists() and not TRIAL.exists()
                words.append("--without-linux-password")
            end = subprocess.run(["alohomora", *words], text=True, capture_output=True)
            said = end.stdout + end.stderr
            print(f"    NOPASSWD {asks_nobody}, {kind}: {end.returncode} {said.strip().splitlines()[-1]}")
            works = kind not in ("empty", "expired")
            if works:
                equal(end.returncode, 0)
                equal(FROM_NOW_ON in said, asks_nobody)
                equal(len(events("request")), asked + 1)
                assert is_on() and gets_root()
            else:
                equal(end.returncode, 1)
            alohomora("sudo", "off")
            equal({file: file.read_bytes() for file in before}, before)
            assert not SUDOERS.exists()
    for file, text in kept.items():
        file.write_text(text)
    pathlib.Path("/etc/shadow").write_text(shadow)
    sudo_is_as_before()


def other_grace_periods():
    """Each that would win over ours stops it. Those that come later are said, and the phone hears of them."""
    main = pathlib.Path("/etc/sudoers")
    original_text = main.read_text()
    early, late = (pathlib.Path("/etc/sudoers.d", name) for name in ("aa-other", "zzz-other"))
    elsewhere = pathlib.Path("/etc/other-sudoers")
    host = run("hostname").strip()
    at_the_end = lambda line: main.write_text(f"{original_text}\n{line}\n")
    number = len(original_text.splitlines()) + 2
    line = "timestamp_timeout=5"
    cases = [
        ("for everybody, before ours", early, f"Defaults {line}", False),
        ("for everybody, after ours", late, f"Defaults {line}", True),
        ("for a user", early, f"Defaults:{CLOUD} {line}", True),
        ("for two users", late, f"Defaults:{USER}, {CLOUD} {line}", True),
        ("for a host", early, f"Defaults@{host} {line}", True),
        ("for a target", early, f"Defaults>root {line}", True),
        ("for a command", early, f"Defaults!/usr/bin/true {line}", True),
        ("after @includedir", None, f"Defaults {line}", True),
        ("in an included file", elsewhere, f"Defaults {line}", True),
        ("without an end", late, "Defaults timestamp_timeout=-1", True),
    ]
    problems = []
    for name, file, text, counts in cases:
        def put():
            if file is None:
                at_the_end(text)
                return f"/etc/sudoers, line {number}"
            file.write_text(f"# by somebody else\n{text}\n")
            file.chmod(0o440)
            if file == elsewhere:
                at_the_end(f"@include {elsewhere}")
            return f"{file}, line 2"

        def take_away():
            main.write_text(original_text)
            for other in (early, late, elsewhere):
                other.unlink(missing_ok=True)
        try:
            place = put()
            if subprocess.run(["visudo", "-c"], capture_output=True).returncode:
                print(f"    {name}: this sudo does not know it")
                continue
            time_of = "without a time limit" if "=-1" in text else "for 5 minutes"
            message = f"sudo is set to skip approval {time_of} after each command: {place}. Remove that line."
            the_phone("approve")
            if counts:
                end = subprocess.run(["alohomora", "sudo", "on", "--user", CLOUD], text=True, capture_output=True)
                assert end.returncode == 1 and f"{message} Then run this again.\n\nNothing was changed." in end.stderr, end
                assert not SUDOERS.exists() and not TRIAL.exists()
                take_away()
                switched_on()
                put()
            else:
                switched_on()
            # What it really does.
            sudo = Sudo("sudo true && sudo true", user=CLOUD)
            equal(sudo.ends(), 0)
            requests = events("request", sudo.since)
            is_real = len(requests) < 2
            print(f"    {name}: stops it {counts}, a second sudo is not asked {is_real}, the phone hears {requests[0]['grace']} s")
            assert counts or not is_real
            equal(requests[0]["grace"], (2**32 - 1 if "=-1" in text else 300) if counts else 0)
            for command, status in (("status", 3), ("doctor", 1)):
                equal(message in alohomora(command, status=status), counts)
            assert is_on()
        except AssertionError as error:
            print(f"    {name}: {error}"[:700])
            problems.append(name)
        finally:
            take_away()
            alohomora("sudo", "off")
    # Nothing that it cannot read is taken for harmless.
    at_the_end("# a long comment \\")
    says("Cannot tell whether sudo is set to skip approval", "sudo", "on", "--user", CLOUD, status=1)
    main.write_text(original_text)
    assert not problems, problems
    sudo_is_as_before()


ENDINGS = [
    the_phone_says_no, control_c, the_terminal_is_closed, it_is_killed, it_is_killed_and_ended_now,
    it_is_killed_and_run_again, off_is_interrupted, two_at_once,
    the_helper_hangs, the_daemon_is_stopped, the_backup_password_is_no_phone, the_request_of_somebody_else,
    accounts_and_passwords, other_grace_periods, nobody_is_there_for_ten_minutes,
]


# ---- Power cuts ----

PROGRESS = FILES / "progress"
CUT = pathlib.Path("/run/alohomora-cut")


def remember(phase, step):
    PROGRESS.write_text(f"{phase} {step}")
    run("sync")


def cut_at(step, command):
    """Whether it came to that step."""
    environment = f"env LD_PRELOAD={FILES}/cut.so CUT_AT={step} CUT_FILE={CUT}"
    started = Sudo(f"sudo -n {environment} {command}", terminal=False, user=CLOUD)
    wait_until(lambda: CUT.exists() or started.read() is None or ended(started), f"step {step}", 60)
    return CUT.exists()


def ended(sudo):
    sudo.status = sudo.process.poll()
    return sudo.status is not None


def is_on():
    return all(file.exists() and "# BEGIN Alohomora" in file.read_text() and "# END Alohomora" in file.read_text() for file in PAM) and (
        SUDOERS.exists() and not TRIAL.exists()
    )


def power_cuts():
    """`waiting` is cut while the phone has the request."""
    command = f"alohomora sudo on --user {CLOUD}"
    phases = ["on", "denied", "waiting", "off"]
    if not PROGRESS.exists():
        keep_the_original()
        install_package()
        setting_up_quietly()
        linux_password(PASSWORD, CLOUD)
        phase, step = phases[0], 0
    else:
        phase, step = PROGRESS.read_text().split()
        # The simulated phone does not sync what it writes, so this can be full of zeros.
        (PHONE / "log").unlink(missing_ok=True)
        run("systemctl", "restart", "alohomora-network.service")
        step = int(step)
        # Whoever is let in finds either the one or the other.
        wait_until(lambda: not TRIAL.exists(), "the undoing", 1)
        found = "on" if is_on() else "off"
        if found == "off":
            sudo_is_as_before()
        elif phase in ("denied", "waiting"):
            raise AssertionError("it was never approved")
        else:
            the_phone("approve")
            sudo_asks_the_phone()
        print(f"ok      power cut at step {step} of {phase}: sudo is {found}", flush=True)
        if phase == "waiting":
            phase, step = "off", 0
    while True:
        step += 1
        wait_until(lambda: events("ready"), "the phone")
        the_phone("approve")
        alohomora("sudo", "off")
        # A user may ask five times in a minute. A new core knows of none of them.
        run("systemctl", "restart", "alohomora-core.service")
        remember(phase, step)
        if phase == "waiting":
            waiting_for_the_phone()
            run("sync")
            sys.exit(POWER_CUT)
        if phase == "off":
            switched_on()
        if phase == "denied":
            the_phone("deny")
        if cut_at(step, "alohomora sudo off" if phase == "off" else command):
            sys.exit(POWER_CUT)
        print(f"        {phase} has {step - 1} steps", flush=True)
        if phase == "off":
            return
        phase, step = phases[phases.index(phase) + 1], 0


def copied():
    """As a hoster copies a disk: the machine ID is another one."""
    if not PROGRESS.exists():
        keep_the_original()
        install_package()
        setting_up_quietly()
        linux_password(PASSWORD, CLOUD)
        turned_on()
        pathlib.Path("/etc/machine-id").write_text(run("systemd-id128", "new"))
        remember("copied", 0)
        sys.exit(POWER_CUT)
    # A copy must not pass for the original.
    says("WRONG    Service: not running", "doctor", status=1)
    said = says("a copy of another", "setup", status=1)
    equal(types_password_without_the_daemon(), 0)
    assert "move /var/lib/alohomora away" in said, said
    alohomora("sudo", "off")
    sudo_is_as_before()
    STATE.parent.rename("/var/lib/alohomora.old")
    (PHONE / "token").unlink()
    says("https://", "setup")
    print("ok      copied")


def by_hand():
    """Whoever took the lines out, to become root again, may not find them there after the next start."""
    if not PROGRESS.exists():
        keep_the_original()
        install_package()
        setting_up_quietly()
        linux_password(None, CLOUD)
        switched_on("--without-linux-password")
        # Nothing sees it before the machine is off.
        run("systemctl", "stop", "alohomora-check.path")
        in_place(original)
        remember("by-hand", 0)
        sys.exit(POWER_CUT)
    wait_until(lambda: not SUDOERS.exists(), "sudo as it was")
    sudo_is_as_before()
    assert says_why_it_is_off("Alohomora's lines were removed by hand from /etc/pam.d/sudo and /etc/pam.d/sudo-i.")
    wait_until(lambda: events("ready"), "the phone")
    switched_on("--without-linux-password")
    says("Nothing is in progress", "status", status=3)
    print("ok      by hand")


def types_password_without_the_daemon():
    sudo = Sudo("sudo id -u", user=CLOUD)
    sudo.shows("Use your Linux password.", 90)
    sudo.asks()
    sudo.types(PASSWORD + "\n")
    return sudo.ends()


def setting_up_quietly():
    phone_in_place_of_the_network()
    said = alohomora("setup")
    (PHONE / "link").write_text(next(line for line in said.splitlines() if line.startswith("https://")))
    the_phone("approve")
    alohomora("code", wait_until(lambda: events("code"), "the code")[0]["code"])
    wait_until(lambda: events("paired"), "the pairing")


def main():
    only_in_a_throwaway_machine()
    os.umask(0o022)
    if sys.argv[1:] == ["power-cuts"]:
        power_cuts()
    elif sys.argv[1:] == ["harm"]:
        one_after_the_other(HARM)
    elif sys.argv[1:] == ["endings"]:
        one_after_the_other(ENDINGS)
    elif sys.argv[1:] == ["by-hand"]:
        by_hand()
    elif sys.argv[1] == "sudoers":
        sudoers.compare()
    elif sys.argv[1] == "calls":
        calls.compare()
    elif sys.argv[1:] == ["copied"]:
        copied()
    elif sys.argv[1:] in (["all"], ["classic"]):
        if sys.argv[1] == "classic":
            run("update-alternatives", "--set", "sudo", "/usr/bin/sudo.ws")
        print(run("sudo", "--version").splitlines()[0], "|", run("systemd-creds", "--version").splitlines()[0])
        for test in ALL:
            start = time.monotonic()
            # A user may ask five times in a minute. A new core knows of none of them.
            run("systemctl", "restart", "alohomora-core.service") if STATE.exists() else None
            try:
                test()
            except AssertionError as error:
                print(run("journalctl", "-b", "--no-pager", "-o", "cat", "-n", "60", "-u", "alohomora*"))
                sys.exit(f"FAILED  {test.__name__}: {error}")
            print(f"ok      {test.__name__} ({time.monotonic() - start:.0f} s)", flush=True)
    else:
        sys.exit(__doc__)
    print("ALL PASSED")


main()
