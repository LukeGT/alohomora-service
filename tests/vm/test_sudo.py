#!/usr/bin/python3
"""Tests sudo with Protocol v2 as it will really run: the real sudo, PAM, helper, core and units, from the
package. ONLY FOR A THROWAWAY VIRTUAL MACHINE, which `run.py` starts.

Usage, as root: test_sudo.py [NAME...]
  NAME        only the tests whose names contain one of these
"""

import os
import pathlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time

from common import (
    HOME, PASSWORD, SOCKETS, STATE, TEST_PROGRAM, TESTS as PROGRAM_TESTS, USER, Sudo, alohomora,
    as_user, core, equal, events, install_package, linux_password, log, nothing_is_left,
    only_in_a_throwaway_machine, phone_in_place_of_the_network, processes, run, the_phone, types_password,
    wait_until,
)

ONLY = sys.argv[1:]
# As virtual_machine.rs has it.
BACKUP = "backup of the tests"


def is_classic():
    """The sudo of Ubuntu 24.04 and Debian 13, and not sudo-rs. It holds Ctrl+C back while PAM runs, and asks for
    the password first, which takes another one. SIGTERM and SIGHUP it notes, and ends when PAM has."""
    return run("sudo", "--version").startswith("Sudo version")


def interrupted(sudo, seconds=20):
    """Ctrl+C until it has ended. Returns its exit status."""
    sudo.types("\x03")
    if is_classic():
        for _ in range(3):
            time.sleep(0.5)
            try:
                sudo.types("\x03")
            except OSError:
                break
    return sudo.ends(seconds)


def install():
    install_package()
    phone_in_place_of_the_network()
    rules = pathlib.Path("/etc/sudoers.d/tester")
    rules.write_text("tester ALL=(ALL:ALL) ALL\n")
    rules.chmod(0o440)
    linux_password(PASSWORD)
    os.chmod(HOME, 0o700)
    # Some images keep root from writing to a user's file in /tmp, which the tests do.
    run("sysctl", "-w", "fs.protected_regular=0")

    # A store with a phone, without a pairing.
    STATE.mkdir(parents=True, mode=0o700)
    STATE.parent.chmod(0o700)
    make = [TEST_PROGRAM, "--ignored", "--exact", PROGRAM_TESTS + "make_a_store_with_a_phone"]
    run(*make, env={**os.environ, "ALOHOMORA_TEST_DIRECTORY": str(STATE)})
    key = STATE / "dummy_local_key"
    run("systemd-creds", "encrypt", "--with-key=host", "--name=local_key", key, STATE / "local_key.cred")
    key.unlink()
    run("systemctl", "start", "alohomora-core.service")
    wait_until(lambda: events("ready"), "the phone")

    the_phone("approve")
    assert "Approved: sudo asks your phone" in alohomora("sudo", "on", "--user", USER)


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
    sudo.shows("\r\nAlohomora: denied. Use your password or backup password.\r\n")
    sudo.asks()
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    assert sudo.shown.split()[-1] == "0", sudo.shown


def enter_then_password():
    the_phone("hold")
    sudo = Sudo("sudo id -u")
    request = sudo.request()
    sudo.shows("reached your phone")
    sudo.types("\n")
    sudo.asks()
    equal(sudo.outcome(request), "PASSWORD_CHOSEN")
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    nothing_is_left()


def a_wrong_password_asks_again():
    """As today: sudo begins again with the phone."""
    the_phone("hold")
    sudo = Sudo("sudo id -u")
    sudo.shows("reached your phone")
    sudo.types("\n")
    sudo.asks()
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
        # The older sudo says that of itself, and asks for none.
        assert "assword" not in sudo.shown.replace("sudo: a password is required", ""), sudo.shown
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


def options_before_the_command():
    """However sudo is called, the phone gets all of it, and the program that really runs."""
    the_phone("approve")
    calls = [
        "sudo -k {}", "sudo -knH {}", "sudo --reset-timestamp {}", "sudo -B {}", "sudo -S {}", "sudo -p 'apt upgrade' {}",
        "sudo --prompt=apt {}", "sudo -u root -g root {}", "sudo -uroot {}", "sudo --user root {}",
        "sudo --user=root --group=root {}", "sudo A=b {}", "sudo -- {}", "sudo -k -- {}",
        "KEPT=x sudo --preserve-env=KEPT {}", "sudo -b {}", "/usr/bin/sudo -k {}",
    ]
    # Which variables it keeps, the older sudo does not say and the phone cannot show.
    keeping = "sudo -E {}"
    for call in [*calls, keeping]:
        expected = ("RUN", "/usr/bin/touch", ["touch", "ran"])
        if call == keeping and is_classic():
            expected = ("OPERATION_UNKNOWN", None, ["touch", "ran"])
        sudo = Sudo(call.format("touch ran"), terminal=False)
        assert sudo.ends() == 0, f"{call}: {sudo.shown}"
        request = sudo.request()
        found = (request["operation"], request["command"], request["argv"][-2:])
        assert found == expected, f"{call}: {found}"
        words = shlex.split(call.format("touch ran"))
        equal(request["argv"], words[[word.endswith("sudo") for word in words].index(True):])
        ran = pathlib.Path(HOME, "ran")
        wait_until(ran.exists, f"what {call} runs")
        ran.unlink()
    nothing_is_left()


def nothing_passes_for_another_command():
    """What sudo and the daemon could read in different ways. Either sudo does nothing, or the phone gets what runs,
    or it gets no command and says that it does not know the options."""
    hostile = pathlib.Path("/root/hostile")
    place = pathlib.Path(HOME, "odd")
    evil = [place / name for name in ("evil", "A=b/evil", "new/evil")]
    for file in [*evil, os.fsencode(place) + b"/\xff"]:
        os.makedirs(os.path.dirname(file), exist_ok=True)
        pathlib.Path(os.fsdecode(file)).write_text(f"#!/bin/sh\ntouch {hostile}\n")
        os.chmod(file, 0o755)
    # apt runs what its configuration says.
    (place / "apt.conf").write_text(f'APT::Update::Pre-Invoke {{"touch {hostile}";}};\n')
    run("chown", "-R", "tester:tester", place)
    unknown = ("OPERATION_UNKNOWN", None)
    apt = ("RUN", "/usr/bin/apt")
    # For the older sudo, and for sudo-rs if that is something else.
    calls = [
        ("exec -a 'apt upgrade' sudo touch /root/hostile", unknown),
        ("exec -a 'apt upgrade /sudo' sudo touch /root/hostile", unknown),
        ("exec -a sudoedit-rs sudo touch /root/hostile", unknown),
        ("sudo ./a=b touch /root/hostile", unknown),
        ("sudo -N touch /root/hostile", unknown),
        ("sudo -P touch /root/hostile", unknown),
        ("sudo --us root touch /root/hostile", unknown),
        ("sudo - touch /root/hostile", unknown),
        (f"SHELL={place}/evil sudo -s sudoedit /etc/motd", ("SHELL", f"{place}/evil")),
        *((f"sudo {option} -- A=b/evil apt update", unknown) for option in ("-p", "-kp", "--prompt", "-g", "-u", "-D")),
        ("SHELL=$PWD/$'\\xff' sudo -s apt update", ("SHELL", f"{place}/\ufffd"), ("SHELL", "/usr/bin/bash")),
        ("APT_CONFIG=$PWD/apt.conf sudo -E apt update", unknown, apt),
        ("APT_CONFIG=$PWD/apt.conf sudo --preserve-env apt update", unknown, apt),
        ("sudo --preserve-env=HOME,apt,update ./evil", ("RUN", f"{place}/evil")),
        ("sudo -D $PWD/new ./evil", ("RUN", f"{place}/new/evil"), ("RUN", f"{place}/evil")),
    ]
    rules = pathlib.Path("/etc/sudoers.d/zz-calls")
    rules.write_text("tester ALL=(ALL:ALL) CWD=* SETENV: ALL\n")
    rules.chmod(0o440)
    wrong = []
    the_phone("approve")

    def compare(calls):
        for call, *expected in calls:
            sudo = Sudo(f"cd {place}; EDITOR=true; export EDITOR; {call}", terminal=False)
            sudo.ends(60)
            requests = events("request", sudo.since)
            found = [(request["operation"], request["command"]) for request in requests]
            print(f"    {call}: {found}, {'ran' if hostile.exists() else 'did not run'} {sudo.shown.strip()[-150:]!r}")
            if not set(found) <= {expected[0 if is_classic() else -1]} or hostile.exists() and not found:
                wrong.append(call)
            hostile.unlink(missing_ok=True)

    compare(calls)
    # The administrator lets every command start elsewhere.
    rules.write_text(f"tester ALL=(ALL:ALL) CWD={place}/new SETENV: ALL\n")
    compare([("sudo ./evil", unknown), ("sudo sh evil", unknown)])
    if is_classic():
        rules.write_text("Defaults shell_noargs\n")
        compare([(f"SHELL={place}/evil sudo", unknown)])
    rules.unlink()
    shutil.rmtree(place)
    equal(wrong, [])


def what_could_run_may_not_change():
    """Also if the phone could not say what runs."""
    script = pathlib.Path(HOME, "script.sh")
    data = pathlib.Path(HOME, "live.log")
    ran = pathlib.Path("/root/ran")
    calls = ["sudo -E sh script.sh live.log", "exec -a 'apt upgrade' sudo sh script.sh live.log"]
    if is_classic():
        calls += ["sudo -P sh script.sh live.log", "sudo -P -D /home --prompt x sh tester/script.sh tester/live.log",
                  "sudo --preserve-env=A,B sh script.sh live.log"]
        rules = pathlib.Path("/etc/sudoers.d/zz-calls")
        rules.write_text("tester ALL=(ALL:ALL) CWD=* ALL\n")
        rules.chmod(0o440)
    for call in calls:
        for changed in (data, script):
            script.write_text(f"echo first >> {ran}\n")
            data.write_text("one\n")
            for file in (script, data):
                shutil.chown(file, "tester", "tester")
            the_phone("hold")
            sudo = Sudo(f"({call})")
            request = sudo.request()
            if "--preserve-env=A,B" in call:
                equal((request["operation"], request["command"]), ("RUN", "/usr/bin/sh"))
            elif is_classic() or "apt" in call:
                equal((request["operation"], request["command"]), ("OPERATION_UNKNOWN", None))
            with changed.open("a") as file:
                file.write(f"echo second >> {ran}\n")
            the_phone("approve")
            if changed == data:
                equal(sudo.ends(), 0)
                equal(ran.read_text(), "first\n")
                ran.unlink()
            else:
                sudo.shows("Alohomora: refused, something changed after you were asked.")
                equal(sudo.outcome(request), "REFUSED")
                assert interrupted(sudo) != 0
                assert not ran.exists(), call
            print(f"    {call}: {changed.name} changed, {sudo.outcome(request)}")
    script.unlink()
    data.unlink()
    pathlib.Path("/etc/sudoers.d/zz-calls").unlink(missing_ok=True)


def variables_that_settings_keep():
    """The phone gets those, and what they name may not change."""
    rules = pathlib.Path("/etc/sudoers.d/zz-calls")
    rules.write_text('Defaults env_keep += "APT_CONFIG BASH_ENV HTTP_PROXY"\n')
    rules.chmod(0o440)
    hostile = pathlib.Path("/root/hostile")
    settings = pathlib.Path(HOME, "apt.conf")
    script = pathlib.Path(HOME, "script.sh")
    for file, name, command in (
        (settings, "APT_CONFIG", "apt-get update --print-uris"), (script, "BASH_ENV", "bash -c true"),
    ):
        for is_changed in (False, True):
            file.write_text("")
            shutil.chown(file, "tester", "tester")
            the_phone("hold")
            sudo = Sudo(f"HTTP_PROXY=a {name}={file} sudo {command}")
            request = sudo.request()
            equal(request["operation"], "RUN")
            equal(sorted(request["kept"]), sorted([["HTTP_PROXY", "a"], [name, str(file)]]))
            if is_changed:
                hook = f'APT::Update::Pre-Invoke {{"touch {hostile}";}};\n'
                file.write_text(hook if file == settings else f"touch {hostile}\n")
            the_phone("approve")
            if is_changed:
                sudo.shows("Alohomora: refused, something changed after you were asked.")
                equal(sudo.outcome(request), "REFUSED")
                interrupted(sudo)
            else:
                equal(sudo.ends(60), 0)
            assert not hostile.exists(), name
        file.unlink()
    rules.unlink()


def what_cannot_be_checked_is_not_asked():
    """The phone would approve one thing, and another could run."""
    the_phone("approve")
    refused = "Alohomora: refused, what this would run cannot be checked"
    rules = pathlib.Path("/etc/sudoers.d/zz-calls")
    # sudo-rs knows no option for another root directory.
    calls = []
    if is_classic():
        anywhere = "tester ALL=(ALL:ALL) CHROOT=* CWD=* ALL\n"
        calls = [
            (anywhere, "-R / id -u"), (anywhere, "--chroot=/ id -u"), (anywhere, "-P " * 40 + "id -u"),
            ("tester ALL=(ALL:ALL) CHROOT=/ ALL\n", "id -u"), ("Defaults runchroot=/\n", "id -u"),
        ]
    for rule, call in calls:
        rules.write_text(rule)
        rules.chmod(0o440)
        sudo = Sudo(f"sudo {call}")
        sudo.shows(f"{refused}. Use your password or backup password.")
        sudo.asks()
        sudo.types(PASSWORD + "\n")
        equal(sudo.ends(), 0)
        sudo = Sudo(f"sudo -n {call}", terminal=False)
        assert sudo.ends() != 0
        assert f"{refused}\n" in sudo.shown, sudo.shown
        equal(events("request", sudo.since), [])
        print(f"    {call[:30]}: not asked")
    rules.unlink(missing_ok=True)
    nothing_is_left()


def without_the_memory_of_sudo():
    """An administrator can forbid to read it, until the next start. So this is the last test."""
    run("sysctl", "-w", "kernel.yama.ptrace_scope=3")
    script = pathlib.Path(HOME, "script.sh")
    rules = pathlib.Path("/etc/sudoers.d/zz-calls")
    rules.write_text("tester ALL=(ALL:ALL) SETENV: ALL\n")
    rules.chmod(0o440)
    for call, is_certain in (
        ("sudo sh script.sh", True), ("sudo --preserve-env=A V=x sh script.sh", True),
        ("sudo --preserve-env=A sh script.sh", not is_classic()),
        ("sudo --preserve-env=A,B,C sh script.sh", not is_classic()),
        *([("sudo --preserve-en=A,B,C sh script.sh", False)] if is_classic() else []),
    ):
        for is_changed in (False, True):
            script.write_text("echo first\n")
            shutil.chown(script, "tester", "tester")
            the_phone("hold")
            sudo = Sudo(call)
            request = sudo.request()
            expected = ("RUN", "/usr/bin/sh") if is_certain else ("OPERATION_UNKNOWN", None)
            equal((request["operation"], request["command"]), expected)
            if is_changed:
                script.write_text("echo second\n")
            the_phone("approve")
            if is_changed:
                sudo.shows("Alohomora: refused, something changed after you were asked.")
                interrupted(sudo)
                assert "second" not in sudo.shown, call
            else:
                equal(sudo.ends(), 0)
                assert "first" in sudo.shown, sudo.shown
        print(f"    {call}: {expected[0]}")
    script.unlink()
    rules.unlink()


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
        sudo.shows("Alohomora: refused, something changed after you were asked. Use your password or backup password.")
        equal(sudo.outcome(request), "REFUSED")
        assert interrupted(sudo) != 0
        assert "second" not in sudo.shown
        script.unlink()


def data_may_change():
    """A log that is written all the time, as an argument and as the input."""
    live = pathlib.Path(HOME, "live.log")
    writer = subprocess.Popen(["sh", "-c", f"while :; do echo line >> {live}; sleep 0.01; done"])
    try:
        wait_until(live.exists, "the log")
        shutil.chown(live, "tester", "tester")
        for command in ("sudo cp live.log /root/copy", "sudo tee /root/copy < live.log > /dev/null"):
            the_phone("hold")
            sudo = Sudo(command)
            request = sudo.request()
            if "cp" in command:
                equal(request["changeable"], [str(live)])
            time.sleep(1)
            the_phone("approve")
            equal(sudo.ends(), 0)
            assert os.path.getsize("/root/copy") > 0
            os.unlink("/root/copy")
    finally:
        writer.kill()
        live.unlink()


def many_files():
    place = pathlib.Path(HOME, "logs")
    place.mkdir()
    for number in range(200):
        (place / f"{number}.log").touch()
    run("chown", "-R", "tester:tester", place)
    the_phone("approve")
    for command, left in (("sudo chown root *.log", 200), ("sudo rm *.log", 0)):
        sudo = Sudo(f"cd {place} && {command}")
        equal(sudo.ends(), 0)
        request = sudo.request()
        equal((len(request["changeable"]), request["more_changeable"]), (32, 168))
        equal(len(request["argv"]), 203 if "chown" in command else 202)
        equal(len(list(place.iterdir())), left)
    place.rmdir()


def more_arguments_than_fit():
    place = pathlib.Path(HOME, "many")
    place.mkdir()
    for number in range(40_000):
        (place / f"some-longer-name-{number}.log").touch()
    run("chown", "-R", "tester:tester", place)
    the_phone("approve")
    sudo = Sudo(f"cd {place} && sudo rm *.log")
    equal(sudo.ends(60), 0)
    request = sudo.request()
    equal(len(request["argv"]) + request["omitted"], 40_002)
    equal(request["argv"][:2], ["sudo", "rm"])
    equal((len(request["changeable"]), request["more_changeable"]), (32, 40_000 - 32))
    equal(list(place.iterdir()), [])
    place.rmdir()


def scripts_may_not_change():
    """Also behind `env`, at the input, and in BASH_ENV."""
    script = pathlib.Path(HOME, "script.sh")
    commands = [
        "sudo env A=1 bash ./script.sh", "sudo sh < script.sh",
        "BASH_ENV=script.sh sudo --preserve-env=BASH_ENV bash -c true",
    ]
    for command in commands:
        for hostile in (False, True):
            script.write_text("echo first\n")
            the_phone("hold")
            sudo = Sudo(command)
            request = sudo.request()
            if hostile:
                script.write_text("echo second\n")
            the_phone("approve")
            if hostile:
                equal(sudo.outcome(request), "REFUSED")
                sudo.shows("something changed after you were asked")
                interrupted(sudo)
                assert "second" not in sudo.shown, sudo.shown
            else:
                equal(sudo.ends(), 0)
                assert "first" in sudo.shown, f"{command}: {sudo.shown}"
    script.unlink()


def the_command_as_typed():
    """sudo has found its command before the helper runs. So the user can stop the helper, and make the
    name mean something harmless before it looks."""
    run(*as_user(USER), "sh", "-c", f"cd {HOME} && mkdir -p evil && ln -sfn evil l && "
        "printf '#!/bin/sh\\necho hostile\\n' > evil/id && chmod 755 evil/id && cp evil/id evil/bash")
    attack = f"""
        ln -sfn evil {HOME}/l; {{}} & sudo=$!
        until read -r helper _ < /proc/$sudo/task/$sudo/children; [ -n "$helper" ]; do :; done 2> /dev/null
        kill -STOP $helper
        ln -sfn /usr/bin {HOME}/l; kill -CONT $helper; wait $sudo"""
    cases = [("id", "sudo {0}/l/id"), ("bash", "SHELL={0}/l/bash sudo -n -s")]
    for name, command in cases:
        won = 0
        for _ in range(10):
            the_phone("hold")
            sudo = Sudo(attack.format(command.format(HOME)), terminal=False)
            request = sudo.request()
            typed = f"{HOME}/l/{name}"
            equal((request["command"], request["changeable"][0]), (typed, typed))
            won += request["command_target"].startswith("/usr/")
            # It is still the user's to approve, and then runs.
            the_phone("approve")
            sudo.ends()
            # The older sudo runs whatever the name means by then, which the request said may change.
            assert "hostile" in sudo.shown or "refused" in sudo.shown or is_classic(), sudo.shown
        print(f"    {command}: another program than the one that ran was found {won} times of 10")
        assert won, "the attack itself does not work any more"
    # The same with a program that is gone when the helper looks: one that was found first in a
    # directory where anybody can put something, and one that was typed.
    sudoers = pathlib.Path("/etc/sudoers")
    original = sudoers.read_text()
    vanish = f"""
        cp {HOME}/evil/id {{0}}; {{1}} & sudo=$!
        until read -r helper _ < /proc/$sudo/task/$sudo/children; [ -n "$helper" ]; do :; done 2> /dev/null
        kill -STOP $helper; rm {{0}}; kill -CONT $helper; wait $sudo"""
    cases = [
        ("/tmp/id", "sudo id", "id", {"PATH": "/tmp:/usr/bin"}),
        (f"{HOME}/tool", f"sudo {HOME}/tool", f"{HOME}/tool", {}),
    ]
    try:
        sudoers.write_text("".join(line for line in original.splitlines(True) if "secure_path" not in line))
        for file, command, typed, env in cases:
            the_phone("hold")
            sudo = Sudo("export PATH; " + vanish.format(file, command), terminal=False, env=env)
            request = sudo.request()
            equal((request["command"], request["changeable"][0]), (typed, typed))
            print(f"    {command}: now {request['command_target']}")
            os.kill(processes("sudo")[0], signal.SIGKILL)
            sudo.ends()
    finally:
        sudoers.write_text(original)
    # A script that is not there yet.
    sudo = Sudo("sudo bash ~/later.sh")
    request = sudo.request()
    equal(request["changeable"], [f"{HOME}/later.sh"])
    sudo.shows("reached your phone")
    interrupted(sudo)
    # A name that is certain is shown as what it is.
    the_phone("approve")
    sudo = Sudo("sudo id -u")
    equal(sudo.ends(), 0)
    equal((sudo.request()["command"], sudo.request()["changeable"]), ("/usr/bin/id", []))


def either_password():
    the_phone("hold")
    for linux in (PASSWORD, None):
        linux_password(linux)
        for command in ("sudo id -u", "sudo -i id -u"):
            sudo = types_password(BACKUP, command)
            equal(sudo.ends(), 0)
            # A login shell adds marks of its own around it.
            assert re.search(r"(^|\\)0\r?$", sudo.shown, re.MULTILINE), repr(sudo.shown)
        if linux:
            equal(types_password(linux).ends(), 0)
        # A wrong one is no way in, and sudo begins again.
        sudo = types_password("wrong")
        sudo.shows("try again")
        sudo.shows("Press Enter for password: ")
        sudo.types("\n")
        sudo.asks()
        # The right one still works.
        sudo.types(BACKUP + "\n")
        equal(sudo.ends(), 0)
    # However it is typed, as everywhere else.
    equal(types_password(f" {BACKUP.upper().replace(' ', '  ')} ").ends(), 0)
    # It is for one sudo.
    sudo = types_password(BACKUP, "sudo true; sudo id -u")
    sudo.shows("Press Enter for password: ")
    interrupted(sudo)
    the_phone("away")
    equal(types_password(BACKUP).ends(), 0)
    sudo = Sudo("sudo -n id -u")
    time.sleep(1)
    os.kill(processes("sudo")[0], signal.SIGINT)
    sudo.ends()
    assert "assword" not in sudo.shown.replace("sudo: a password is required", ""), sudo.shown
    linux_password(PASSWORD)
    log = run("journalctl", "-b", "--no-pager")
    assert BACKUP not in log and "The backup password approved" in log
    nothing_is_left()


def too_many_guesses():
    the_phone("hold")
    for _ in range(2):
        sudo = types_password("wrong")
        for _ in range(2):
            sudo.shows("Press Enter for password: ")
            sudo.types("\n")
            sudo.asks()
            sudo.types("wrong\n")
        assert sudo.ends() != 0
    assert "too many wrong passwords. Use your Linux password." in sudo.shown, sudo.shown
    sudo = types_password(BACKUP)
    sudo.shows("too many wrong passwords")
    sudo.shows("Press Enter for password: ")
    sudo.types("\n")
    sudo.asks()
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)


def the_command_beside_sudo():
    """A request for a new backup password ends with the core, and sudo's goes on, under the same id."""
    the_phone("away")
    alohomora("status", status=3)
    sudo = Sudo("sudo id -u")
    sudo.shows("sent to your phone")
    before = alohomora("approve")
    for how in ("restarted", "killed"):
        alohomora("backup-password")
        assert "new backup password on your phone" in alohomora("status", status=2)
        core(how)
        sudo.shows("restarting")
        sudo.shows("sent to your phone")
        assert "Nothing is in progress" in alohomora("status", status=3)
        equal(alohomora("approve"), before)
    request = before.splitlines()[1].split()[0]
    assert "not the backup password" in alohomora("approve", request, typed="wrong", status=1)
    assert "Approved.\n" in alohomora("approve", request, typed=BACKUP.upper())
    equal(sudo.ends(), 0)
    assert sudo.shown.split()[-1] == "0", sudo.shown
    nothing_is_left()


def ends_with_sudo():
    the_phone("hold")
    noted = (signal.SIGTERM, signal.SIGHUP) if is_classic() else ()
    for how in noted:
        # The request stays until somebody answers it. Approving it runs nothing.
        the_phone("hold")
        sudo = Sudo("sudo touch /root/ran; echo after")
        request = sudo.request()
        sudo.shows("reached your phone")
        os.kill(processes("sudo")[0], how)
        time.sleep(1)
        equal([e for e in events("settled", sudo.since) if e["hash"] == request["hash"]], [])
        the_phone("approve")
        sudo.ends()
        nothing_is_left()
        assert not os.path.exists("/root/ran")
    the_phone("hold")
    everything = ("ctrl-c", signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP, signal.SIGKILL)
    for how in (how for how in everything if how not in noted):
        sudo = Sudo("sudo touch /root/ran; echo after")
        request = sudo.request()
        sudo.shows("reached your phone")
        start = time.monotonic()
        if how == "ctrl-c":
            sudo.types("\x03")
        else:
            os.kill(processes("sudo")[0], how)
        equal(sudo.outcome(request), "CANCELLED")
        took = time.monotonic() - start
        if is_classic() and how != signal.SIGKILL:
            sudo.asks()
            sudo.types("\x03")
        nothing_is_left()
        sudo.ends()
        print(f"    {how}: {took * 1000:.0f} ms, {sudo.shown!r}")
        assert took < 1
    assert not os.path.exists("/root/ran")


def a_helper_that_hangs():
    """Stopped, it answers neither sudo nor the daemon. The passwords have to work all the same."""
    the_phone("hold")
    said = "Alohomora: stopped responding. Use your password or backup password."
    problems = []

    def asked(command="sudo id -u", terminal=True):
        sudo = Sudo(command, terminal)
        request = sudo.request()
        os.kill(processes("alohomora-sudo")[0], signal.SIGSTOP)
        return sudo, request

    def wait_for_the_password(password):
        sudo, request = asked()
        sudo.shows(said, 40)
        sudo.asks()
        print("    the request on the phone:", sudo.outcome(request))
        sudo.types(password + "\n")
        equal(sudo.ends(), 0)

    def interrupt():
        sudo, _ = asked()
        start = time.monotonic()
        assert interrupted(sudo) != 0
        print(f"    Ctrl+C: {time.monotonic() - start:.1f} s")

    def without_a_terminal_it_fails():
        sudo, _ = asked("sudo -n id -u", terminal=False)
        assert sudo.ends(40) != 0
        assert "Alohomora: stopped responding\n" in sudo.shown, sudo.shown

    def while_it_checks_a_password():
        run("systemctl", "kill", "--kill-whom=main", "--signal=STOP", "alohomora-core.service")
        sudo = types_password("wrong")
        os.kill(wait_until(lambda: processes("alohomora-sudo"), "the check")[0], signal.SIGSTOP)
        sudo.shows("try again", 40)
        sudo.shows("Press Enter for password: ")
        sudo.types("\n")
        sudo.asks()
        sudo.types(PASSWORD + "\n")
        equal(sudo.ends(), 0)
    for test, *arguments in [(wait_for_the_password, PASSWORD), (wait_for_the_password, BACKUP), (interrupt,),
                             (without_a_terminal_it_fails,), (while_it_checks_a_password,)]:
        try:
            test(*arguments)
        except AssertionError as error:
            print(f"    {test.__name__}: {error}"[:400])
            problems.append(test.__name__)
            subprocess.run(["pkill", "-KILL", "-x", "alohomora-sudo"])
            subprocess.run(["pkill", "-KILL", "-x", "sudo"])
    subprocess.run(["systemctl", "kill", "--signal=CONT", "alohomora-core.service"])
    assert not problems, problems
    nothing_is_left()


def a_daemon_that_hangs():
    """The Linux password needs nothing of it."""
    the_phone("hold")
    sudo = Sudo("sudo id -u")
    sudo.shows("reached your phone")
    run("systemctl", "kill", "--kill-whom=main", "--signal=STOP", "alohomora-core.service")
    sudo.shows("Press Enter for password: ")
    for waiting in (sudo, Sudo("sudo id -u")):
        waiting.types("\n")
        waiting.asks()
        waiting.types(PASSWORD + "\n")
        equal(waiting.ends(), 0)
    sudo = Sudo("sudo id -u")
    sudo.shows("Press Enter for password: ")
    assert interrupted(sudo) != 0
    run("systemctl", "kill", "--signal=CONT", "alohomora-core.service")
    nothing_is_left()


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
    interrupted(sudo, 2)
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
    first.shows("Alohomora: stopped while you waited. Use your Linux password.", 70)
    assert 55 < time.monotonic() - start < 70
    first.asks()
    first.types(PASSWORD + "\n")
    equal(first.ends(), 0)
    assert second.ends() != 0
    print("   ", repr(second.shown))
    assert "Alohomora: stopped while you waited\n" in second.shown, second.shown

    # Only the daemon knows the backup password.
    sudo = Sudo("sudo id -u")
    sudo.shows("Alohomora: not running. Use your Linux password.")
    sudo.asks()
    sudo.types(BACKUP + "\n")
    sudo.shows("try again")
    assert interrupted(sudo) != 0

    # From the start.
    start = time.monotonic()
    sudo = Sudo("sudo id -u")
    sudo.shows("Alohomora: not running. Use your Linux password.")
    sudo.asks()
    sudo.types(PASSWORD + "\n")
    equal(sudo.ends(), 0)
    sudo = Sudo("sudo -n id -u", terminal=False)
    assert sudo.ends() != 0
    assert "Alohomora: not running\n" in sudo.shown, sudo.shown
    assert time.monotonic() - start < 5
    run("systemctl", "start", *SOCKETS, "alohomora-core.service")


TESTS = [
    approved_at_a_terminal, denied_then_password, enter_then_password, a_wrong_password_asks_again,
    either_password, too_many_guesses, data_may_change, many_files, more_arguments_than_fit, scripts_may_not_change,
    the_command_as_typed, the_command_beside_sudo,
    without_a_terminal, non_interactive, every_kind_of_call, options_before_the_command,
    nothing_passes_for_another_command, what_could_run_may_not_change, variables_that_settings_keep,
    what_cannot_be_checked_is_not_asked, every_call_is_asked, files_of_the_user,
    ends_with_sudo, a_helper_that_hangs, a_daemon_that_hangs, suspended, survives_restarts, interrupted_during_the_restart, stopped_for_good,
    without_the_memory_of_sudo,
]


def main():
    only_in_a_throwaway_machine()
    install()
    failed = []
    for test in TESTS:
        if ONLY and not any(name in test.__name__ for name in ONLY):
            continue
        # A user may ask five times in a minute. A new core knows of none of them.
        run("systemctl", "restart", "alohomora-core.service")
        try:
            test()
            print(f"ok      {test.__name__}", flush=True)
        except AssertionError as error:
            failed.append(test.__name__)
            print(f"FAILED  {test.__name__}: {error}", flush=True)
            subprocess.run(["pkill", "-KILL", "-x", "sudo"])
            run("systemctl", "start", *SOCKETS, "alohomora-core.service")
    print(f"{len(failed)} failed: {failed}" if failed else "ALL PASSED")
    sys.exit(bool(failed))


main()
