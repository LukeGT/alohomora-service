#!/usr/bin/python3
"""Tests the package as a hoster's customer meets it: a new server whose user has no Linux password and never
types one for sudo. From the installation to the removal, and that somebody can become root after every step.
ONLY FOR A THROWAWAY VIRTUAL MACHINE, which `run.py` starts.

Usage, as root:
  test_install.py all          everything but the power cuts
  test_install.py classic      the same with the older sudo, where sudo-rs is what the distribution uses
  test_install.py power-cuts   cuts the power at every step of `alohomora sudo on` and `off`
  test_install.py copied       what becomes of a copy of the machine
"""

import base64
import os
import pathlib
import pwd
import subprocess
import sys
import time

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
    says("not set up yet", "doctor", status=3)
    says("not set up yet", "status", status=3)
    # Nothing to undo either.
    says("Nothing was changed", "sudo", "off")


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
    (PHONE / "link").write_text(link)
    the_phone("hold")
    shown = wait_until(lambda: events("code"), "the code")[0]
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


def what_is_in_the_way_is_said():
    said = as_cloud(ON, status=1)
    print("\n".join(f"    | {line}" for line in said.splitlines()))
    for part in ("--end-nopasswd", f"sudo passwd {CLOUD}", "--without-linux-password", "Nothing was changed"):
        assert part in said, said
    sudo_is_as_before()
    linux_password(PASSWORD, CLOUD)
    said = as_cloud(ON, status=1)
    assert "--end-nopasswd" in said and f"passwd {CLOUD}" not in said, said
    sudo_is_as_before()


def begin():
    said = as_cloud(f"{ON} --end-nopasswd")
    assert "on trial for 10 minutes" in said, said
    return said


def a_trial_ends_by_itself():
    # As the timer, but sooner.
    short = pathlib.Path("/etc/systemd/system/alohomora-undo.timer.d/test.conf")
    short.parent.mkdir()
    short.write_text("[Timer]\nOnActiveSec=\nOnActiveSec=8s\n")
    run("systemctl", "daemon-reload")
    begin()
    assert TRIAL.exists() and SUDOERS.exists()
    says("on trial", "doctor", status=1)
    wait_until(lambda: not TRIAL.exists(), "its end", 30)
    sudo_is_as_before()
    short.unlink()
    run("systemctl", "daemon-reload")


def only_the_phone_ends_a_trial():
    said = begin()
    print("\n".join(f"    | {line}" for line in said.splitlines()))
    the_phone("deny")
    sudo = Sudo(ON, user=CLOUD)
    sudo.shows("denied. Use your password or backup password.")
    sudo.asks()
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 1)
    assert "The trial goes on" in sudo.shown, sudo.shown
    # Root is not asked, so that proves nothing.
    says("The trial goes on", "sudo", "on", status=1)
    the_phone("approve")
    sudo = Sudo(ON, user=CLOUD)
    equal(sudo.ends(), 0)
    assert "Done: sudo asks your phone" in sudo.shown, sudo.shown
    equal((TRIAL.exists(), run("systemctl", "show", "-P", "ActiveState", "alohomora-undo.timer")), (False, "inactive\n"))
    sudo_asks_the_phone()
    says("asks your phone already", "sudo", "on", "--user", CLOUD)
    sudo = Sudo("sudo alohomora doctor", user=CLOUD)
    sudo.ends()
    print("\n".join(f"    | {line}" for line in sudo.shown.splitlines()[1:]))
    equal(wrong_in(sudo.shown), ["Relay"])
    assert "sudo: asks your phone" in sudo.shown, sudo.shown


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
    begin()
    the_phone("approve")
    equal(Sudo(ON, user=CLOUD).ends(), 0)
    sudo_asks_the_phone()


def off_and_on_again():
    the_phone("approve")
    sudo = Sudo("sudo alohomora sudo off", user=CLOUD)
    equal(sudo.ends(), 0)
    assert "sudo is as it was before" in sudo.shown, sudo.shown
    sudo_is_as_before()
    begin()
    sudo = Sudo(ON, user=CLOUD)
    equal(sudo.ends(), 0)
    sudo_asks_the_phone()


def left_of_the_go_between():
    homes = [pathlib.Path("/home", user, ".local/share/dbus-1/services") for user in (USER, CLOUD)]
    left = [file for place in [pathlib.Path("/etc/systemd"), *homes] for file in place.rglob("*")]
    ours = lambda file: file.is_file() and "lohomora" in file.read_text() and file != STAND_IN
    # Enabling a unit makes links, of which only the go-between's belong to a user.
    return [str(file) for file in left if ("programs@" in file.name if file.is_symlink() else ours(file))]


def another_keyring(uid, answers):
    """gnome-keyring, if `run.py` was given it. It may never have the name while programs ask Alohomora."""
    if (FILES / "keyring.tar").exists():
        (FILES / "keyring").mkdir()
        run("tar", "-x", "-C", FILES / "keyring", "-f", FILES / "keyring.tar")
        environment = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        run("dpkg", "--install", *(FILES / "keyring").glob("*.deb"), env=environment)
    else:
        return print("    without gnome-keyring")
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
    # Another user keeps theirs, and so does this one afterwards.
    says("no program can ask", "programs", "off")
    equal(left_of_the_go_between(), [])
    equal(calls(), "gnome-keyring-d")
    ends()
    equal(run("sh", "-c", "dpkg -V gnome-keyring; ls -lR /usr/share/dbus-1 /usr/lib/systemd/user | md5sum"), theirs)


def whose_programs_ask():
    if not pathlib.Path("/usr/lib/systemd/system/alohomora-programs.socket").exists():
        return print("    this package has no go-between for programs")
    if not pathlib.Path("/usr/lib/systemd/user/dbus.socket").exists():
        return print("    this machine has no session bus")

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
    begin()
    the_phone("approve")
    equal(Sudo(ON, user=CLOUD).ends(), 0)


def without_a_linux_password():
    alohomora("sudo", "off")
    linux_password(None, CLOUD)
    as_cloud(f"{ON} --end-nopasswd", status=1)
    said = as_cloud(f"{ON} --end-nopasswd --without-linux-password")
    assert "on trial" in said, said
    the_phone("approve")
    equal(Sudo(ON, user=CLOUD).ends(), 0)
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
    said = as_cloud(f"{ON} --end-nopasswd --without-linux-password", status=1)
    assert "is not as this version of Alohomora knows it" in said and "pam_own.so" in said, said
    equal((PAM[0].read_text(), SUDOERS.exists(), TRIAL.exists()), (changed, False, False))
    PAM[0].write_bytes((ORIGINAL / "sudo").read_bytes())
    sudo_is_as_before()


ALL = [
    installing_changes_nothing, setting_up, what_is_in_the_way_is_said, a_trial_ends_by_itself,
    only_the_phone_ends_a_trial, every_way_into_sudo, without_the_daemon, without_the_relay,
    an_upgrade_with_a_request_waiting, an_upgrade_that_does_not_start, off_and_on_again,
    whose_programs_ask, removing_and_installing_again, without_a_linux_password, a_file_that_is_not_understood,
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
    return all("# BEGIN Alohomora" in file.read_text() and "# END Alohomora" in file.read_text() for file in PAM) and (
        SUDOERS.exists() and not TRIAL.exists()
    )


def power_cuts():
    begin_command = f"alohomora sudo on --user {CLOUD} --end-nopasswd"
    if not PROGRESS.exists():
        keep_the_original()
        install_package()
        setting_up_quietly()
        linux_password(PASSWORD, CLOUD)
        phase, step = "on", 0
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
        elif phase == "on":
            raise AssertionError("it was never confirmed")
        else:
            the_phone("approve")
            sudo_asks_the_phone()
        print(f"ok      power cut at step {step} of {phase}: sudo is {found}", flush=True)
    while True:
        step += 1
        the_phone("approve")
        wait_until(lambda: events("ready"), "the phone")
        alohomora("sudo", "off")
        command = begin_command
        if phase != "on":
            equal(Sudo(f"sudo -n {begin_command}", terminal=False, user=CLOUD).ends(), 0)
            command = "alohomora sudo on"
        if phase == "off":
            equal(Sudo(ON, terminal=False, user=CLOUD).ends(), 0)
            command = "alohomora sudo off"
        remember(phase, step)
        if cut_at(step, command):
            sys.exit(POWER_CUT)
        print(f"        {phase} has {step - 1} steps", flush=True)
        phases = ["on", "keep", "off"]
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
        begin()
        equal(Sudo(ON, user=CLOUD).ends(), 0)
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
    elif sys.argv[1:] == ["copied"]:
        copied()
    elif sys.argv[1:] in (["all"], ["classic"]):
        if sys.argv[1] == "classic":
            run("update-alternatives", "--set", "sudo", "/usr/bin/sudo.ws")
        print(run("sudo", "--version").splitlines()[0], "|", run("systemd-creds", "--version").splitlines()[0])
        for test in ALL:
            start = time.monotonic()
            # Three denials in ten minutes would block the user. A new core knows of none.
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
