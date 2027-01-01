"""Compares what the phone would get with what the real sudo then runs: `test_install.py calls [NUMBER]`.

Many command lines are made by chance, always the same ones. PAM lets each of them through, after Alohomora has
read the sudo process. Every program that could run writes down that it did, and how. **Whatever Alohomora states
has to be true**: the arguments, command, shell, user, group, directory and variables. It may always say that it does not know.
"""

import collections
import json
import os
import pathlib
import pwd
import random
import subprocess
import sys
import time

from common import FILES, HOME, USER, run

MAIN = pathlib.Path("/etc/sudoers")
ENVIRONMENT = pathlib.Path("/etc/environment")
PAM = [pathlib.Path("/etc/pam.d", name) for name in ("sudo", "sudo-i")]
READ = pathlib.Path("/run/calls/read")
RAN = pathlib.Path("/run/calls/ran")
READER = "root_core::sudo::tests::what_the_phone_would_get"
PLACE = pathlib.Path(HOME, "calls")
ROOTS = "/usr/local/sbin"
OWN_PATH = os.fsencode(f"{PLACE}:/usr/bin")
SECURE = f"Defaults secure_path={ROOTS}:/usr/bin\n"
# The older sudo needs the first for a directory from the user, and every sudo the second for variables.
RULES = f"Defaults timestamp_timeout=0\nDefaults noninteractive_auth\nroot ALL=(ALL:ALL) ALL\n{USER} ALL=(ALL:ALL) CWD=* SETENV: ALL\n"

SETTINGS = {
    "as usual": SECURE,
    "the user's PATH": "",
    "a directory for everybody": f"{SECURE}Defaults runcwd={PLACE}/other\n",
    "a shell without a command": f"{SECURE}Defaults shell_noargs\n",
    "another user": f"{SECURE}Defaults runas_default=nobody\n",
    "kept variables": f'{SECURE}Defaults env_keep += "V3 BASH_ENV"\n',
    "kept for the user": f"{SECURE}Defaults:{USER} env_keep += V3\n",
    "the user's name kept": f"{SECURE}Defaults env_keep += USER\n",
    "a pattern of variables": f'{SECURE}Defaults env_keep += "V*"\n',
    "a variable with a value": f'{SECURE}Defaults env_keep += "V3=own"\n',
    "no longer kept": f"{SECURE}Defaults env_keep += V3\nDefaults env_keep -= V3\n",
    "checked variables": f"{SECURE}Defaults env_check += V3\n",
    "all variables": f"{SECURE}Defaults !env_reset\n",
    "another user's root and directory": f"{SECURE}Defaults:nobody runchroot=/srv, runcwd=/srv\nnobody ALL=(ALL) CHROOT=/srv CWD=/srv /usr/bin/id\n",
    "a group's root": f"{SECURE}%adm ALL=(ALL) CHROOT=/srv ALL\n%CHROOT_USERS ALL=(ALL) ALL\n",
    "names like a setting": f"{SECURE}Cmnd_Alias CHROOTS = /usr/bin/id\nnobody ALL=(ALL) CHROOTS\n",
    "a root for one command": f"{SECURE}Defaults!/usr/bin/id,{ROOTS}/editor runchroot=/srv\n",
    "a directory for one command": f"{SECURE}Defaults!{ROOTS}/tool runcwd={PLACE}/other\n",
    "a directory for the user": f"{SECURE}Defaults:nobody,{USER} runcwd={PLACE}/other\n",
    "a variable of the system": f"{SECURE}Defaults env_keep += V3\n",
    "the system's PATH": "",
    "a file of variables": f"{SECURE}Defaults env_file=/run/calls/variables\n",
}
# Behind the rule for the user, so that they count.
AFTER = {
    "a directory in a rule": f"{USER} ALL=(ALL:ALL) CWD={PLACE}/other SETENV: {ROOTS}/tool\n",
    "a directory for a group": f"nobody, %sudo ALL=(ALL:ALL) CWD={PLACE}/other SETENV: ALL\n",
    "a directory for a number": f"#{pwd.getpwnam(USER).pw_uid} ALL=(ALL:ALL) SETENV: CWD={PLACE}/other /usr/bin/id, ALL\n",
}
SETTINGS |= dict.fromkeys(AFTER, SECURE)
# None of these is for the user's programs, so each call is understood.
FOR_OTHERS = ["another user's root and directory", "a group's root", "names like a setting", "a root for one command"]
# sudo-rs refuses the whole file because of `CHROOT=`.
ONLY_CLASSIC = ["another user's root and directory", "a group's root"]
SYSTEM = {"a variable of the system": "V2=system\nV3=system\nPS1=system\nBASH_ENV=system\n", "the system's PATH": "PATH=/usr/bin:/bin\n"}
# Added to the environment of the user. One that occurs twice is another one for each sudo.
MORE = [
    [], [(b"BASH_ENV", b"own")], [(b"V3", b"second")], [(b"V1", b"second")], [(b"SUDO_PS1", b"own")],
    [(b"PS1", b"own"), (b"PS2", b"own")], [(b"PS1", b"own"), (b"SUDO_PS1", b"second")], [(b"PS2", b"own"), (b"PS2", b"second")],
    [(b"SUDO_PS1", b"own"), (b"SUDO_PS1", b"second")], [(b"USER", b"own")], [(b"USER", b"own"), (b"LOGNAME", b"other")],
]

# It has its own place in it. The last thing that it writes is a line.
PROBE = b"""#!/bin/dash
{
    printf '%%s\\0' %s "$(/usr/bin/id -u)" "$(/usr/bin/id -g)" "$(/usr/bin/pwd -P)" "$#" "$@"
    /usr/bin/cat /proc/$$/environ
    echo
} >> /run/calls/ran
"""

TOOL = ["tool", "x"]
# What these are is known to every sudo, and so to Alohomora.
PLAIN = [
    ["sudo", "tool"], ["sudo", "-n", "tool"], ["sudo", "-u", "root", "tool"], ["sudo", "-u", "nobody", "tool", "-n"],
    ["sudo", "-g", "adm", "tool"], ["sudo", "--", "tool"], ["sudo", "V1=x", "tool"], ["sudo", "-k", "-p", "x", "tool"],
    ["sudo", "--preserve-env=V1", "tool"], ["sudo", "--preserve-env=V1,V2,V3", "tool"], ["sudo", f"{PLACE}/tool"], ["sudo", "./tool"], ["sudo", "-D", "/", "tool"],
    ["sudo", "-s", "tool"], ["sudo", "-i", "tool"], ["sudo", "-s"], ["sudo", "-i"], ["sudoedit", "/etc/motd"],
]
# Each of these once was, or could be, taken for another command by one of them.
ODD = [
    *(["sudo", *option, "--", "A=b/evil", *TOOL] for option in (["-p"], ["-kp"], ["--prompt"], ["-g"], ["-u"], ["-D"])),
    ["sudo", "--", "A=b/evil", *TOOL], ["sudo", "-", "tool"], ["sudo", "-"], ["sudo", "--", "-", "tool"], ["sudo", "./A=b/evil", *TOOL], ["sudo", "=b", *TOOL],
    ["sudo", "--preserve-env=V1,V2", *TOOL], ["sudo", "--preserve-e=V1,,V2,", *TOOL], ["sudo", "again"], ["sudo", "./again"], ["sudo", f"{ROOTS}/again"], ["sudo", f"--preserve-env=V1,{ROOTS}/tool,x", "A=b/evil", "./tool"],
    ["sudo", "-E", *TOOL], ["sudo", "--preserve-env", *TOOL], ["sudo", "-D", "other", "./tool"],
    *(["sudo", "-D", directory, "./tool"] for directory in (f"{PLACE}/other", "~", f"~{USER}/calls/other")),
    ["sudo", "-u", USER, "-g", "adm", "-D", "~/calls/other", "./tool"], ["sudo", "-D", f"{PLACE}/other", "sub/tool"],
    ["sudo", "-D", "other", "sub/tool"], ["sudo", "-D", "other", "tool"], ["sudo"], ["sudo", "V1=x"],
    ["sudo", "-s", "sudoedit", "/etc/motd"], ["sudo", "sudoedit", "/etc/motd"], ["sudoedit-rs", *TOOL],
    ["apt upgrade", *TOOL], ["sudo", "-P", *TOOL], ["sudo", "-N", *TOOL], ["sudo", "--us", "root", *TOOL],
]
SHELLS = [None, b"", b"/usr/local/sbin/shell", b"shell", b"./shell", b"%s/shell", b"%s/\xff", b"%s/sudoedit"]

NAMES = ["sudo"] * 12 + ["sudoedit", "./sudo", "sudo-rs", "sudoedit-rs", "apt upgrade", "apt upgrade /sudo"]
OPTIONS = [
    "-n", "-k", "-H", "-S", "-B", "-E", "-P", "-N", "-s", "-i", "-e", "-l", "-v", "-K", "-nk", "-kE", "-sn", "--", "-",
    "--login", "--shell", "--preserve-env", "--preserve-env=V1", "--preserve-env=V1,V2", "--preserve-env=", "--preserve-env=V1,tool", "--preserve-env=,V2,", "--pre",
    "--non-interactive", "--sh", "--lo", "--set-home", "--chdir=other", "--chdir=/", f"-D{PLACE}/other", f"-nD~{USER}/calls", "-uroot",
    "-unobody", "--user=root", f"--user={USER}", "--group=adm", "-gadm", "-pmore", "--prompt=", "-u=root", "-h",
]
WITH_VALUE = ["-u", "-g", "-D", "-p", "-np", "-kD", "-U", "-T", "-C", "-R", "-h", "--user", "--group", "--chdir", "--prompt", "--other-user", "--chd"]
VALUES = [USER, "nobody", "root", "#0", "#1", "adm", "other", "/", ".", f"{PLACE}/other", "~", f"~{USER}/calls/other", "~/calls", "--", "-", "-n", "A=b", "tool", "", "5"]
VARIABLES = ["V1=x", "V2=", "A=b", "A=b/evil", "./A=b/evil", "=b", "A-B=c", "\u00e4=b", "PATH=.", "/=b", "1=2"]
COMMANDS = [
    "tool", "tool", "tool", "./tool", f"{PLACE}/tool", f"{ROOTS}/tool", "sub/tool", "other/tool", "mine", "../calls/tool",
    "sudoedit", "./sudoedit", "nothing", "", "A=b/evil", "/etc/motd", "-", "again", "/usr/bin/id",
]


def by_chance(number):
    chance = random.Random(2026)
    for _ in range(number):
        words = [chance.choice(NAMES)]
        for _ in range(chance.choice([0, 1, 1, 2, 2, 3, 4])):
            kind = chance.random()
            if kind < 0.45:
                words.append(chance.choice(OPTIONS))
            elif kind < 0.75:
                words += [chance.choice(WITH_VALUE), chance.choice(VALUES)]
            else:
                words.append(chance.choice(VARIABLES))
        words += chance.choice([[], *[[chance.choice(COMMANDS)]] * 8])
        words += chance.choice([[], [], ["x"], ["-n"], ["A=b", "x y"], ["--", "tool"], ["/etc/motd"]])
        yield words, chance.choice(SHELLS), chance.choice([*["as usual"] * 4, *SETTINGS]), chance.choice([*[[]] * 8, *MORE])


def probe(path):
    """A program that writes down its own name."""
    path = os.fsencode(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    quoted = b"'%s'" % path
    with open(path, "wb") as file:
        file.write(PROBE % quoted)
    os.chmod(path, 0o755)


def prepare():
    # GitHub keeps no modes in what one job hands to the next.
    (FILES / "phone").chmod(0o755)
    run("sysctl", "-w", "fs.protected_regular=0")
    for name in ("tool", "shell", "editor", "login-shell", "roots-shell", "-"):
        probe(f"{ROOTS}/{name}")
    for name in ("tool", "mine", "shell", "sudoedit", "sub/tool", "other/tool", "other/sub/tool", "other/shell", "A=b/evil", "evil", "-"):
        probe(PLACE / name)
    # One file with two names.
    for place in (ROOTS, PLACE):
        os.symlink(f"{ROOTS}/tool", f"{place}/again")
    probe(os.fsencode(PLACE) + b"/\xff")
    probe(PLACE / "other" / "A=b" / "evil")
    run("chown", "-R", f"{USER}:{USER}", PLACE)
    os.chmod(HOME, 0o755)
    run("usermod", "--shell", f"{ROOTS}/login-shell", USER)
    run("usermod", "--shell", f"{ROOTS}/roots-shell", "root")
    READ.parent.mkdir()
    for file in (READ, RAN):
        file.touch()
        file.chmod(0o666)
    (READ.parent / "variables").write_text("V3=file\n")
    reader = pathlib.Path("/usr/local/bin/read-sudo")
    reader.write_text(f"#!/bin/sh\nexec {FILES}/phone --ignored --exact --nocapture {READER} > {READ} 2>&1\n")
    reader.chmod(0o755)
    for file in PAM:
        file.write_text(
            f"auth required pam_exec.so quiet seteuid {reader}\nauth required pam_permit.so\n"
            "account required pam_permit.so\nsession required pam_env.so readenv=1 user_readenv=0\npassword required pam_deny.so\n"
        )


class Environment:
    """A list, in which a name can occur more than once."""

    def __init__(self, entries):
        self.entries = entries

    def items(self):
        return self.entries


def call(program, words, shell, more):
    """What Alohomora reads, and what runs: both `None` if sudo gives up before."""
    for file in (READ, RAN):
        file.write_bytes(b"")
    environment = {b"PATH": OWN_PATH, b"HOME": os.fsencode(HOME), b"V1": b"own", b"V2": b"own", b"V3": b"own", b"EDITOR": b"/usr/local/sbin/editor"}
    if shell is not None:
        environment[b"SHELL"] = shell % os.fsencode(PLACE) if b"%" in shell else shell
    environment = Environment([*environment.items(), *more])
    account = {"user": USER, "group": USER, "extra_groups": [USER, "sudo"]}
    end = subprocess.run(
        [os.fsencode(word) for word in words], executable=program, env=environment, cwd=PLACE, timeout=60,
        stdin=subprocess.DEVNULL, capture_output=True, **account,
    )
    read, ran = READ.read_bytes(), RAN.read_bytes()
    if not read:
        # Nobody has to be asked to become who they are already.
        return None, None, end
    assert b"READING " in read, f"{words}: {read!r}"
    reading = json.loads(read.partition(b"READING ")[2].splitlines()[0])
    if not ran:
        return reading, None, end
    path, user, group, directory, count, *rest = ran.split(b"\0")
    count = int(count)
    variables = dict(entry.partition(b"=")[::2] for entry in rest[count:] if b"=" in entry)
    return reading, {
        "path": path, "user": user.decode(), "group": group.decode(), "directory": directory,
        "arguments": rest[:count], "variables": variables,
    }, end


def untrue(words, reading, ran, more):
    """What Alohomora states and is not so, and what it leaves out."""
    operation = reading["operation"]
    named = lambda name: reading[name] and bytes.fromhex(reading[name])
    given = [os.fsencode(word) for word in words]
    if [bytes.fromhex(word) for word in reading["arguments"]] != given:
        return ["arguments of sudo"]
    if operation == "OPERATION_UNKNOWN":
        return [name for name in ("command", "shell", "user", "group") if reading[name]]
    if (ran["path"] == b"/usr/local/sbin/editor") != (operation == "EDIT"):
        return ["operation"]
    if operation == "EDIT":
        return []
    if operation not in ("RUN", "SHELL", "LOGIN"):
        return ["operation"]
    wrong = []
    command = named("command") or b""
    # A link, and the program does not know by which name it was called.
    command = b"tool" if command == b"again" else command
    is_it = os.path.realpath(command) == ran["path"] if b"/" in command else command == os.path.basename(ran["path"])
    if not is_it:
        wrong.append("command")
    if operation == "RUN":
        if ran["arguments"] != given[len(given) - len(ran["arguments"]):]:
            wrong.append("arguments")
    elif os.path.basename(named("shell")) != os.path.basename(ran["path"]) or ran["arguments"][:1] not in ([], [b"-c"]):
        wrong.append("shell")
    numbers = lambda name, file: [line.split(":")[2] for line in pathlib.Path(file).read_text().splitlines() if line.startswith(f"{name}:")]
    if numbers(reading["user"], "/etc/passwd") != [ran["user"]]:
        wrong.append("user")
    if numbers(reading["group"], "/etc/group") != [ran["group"]]:
        wrong.append("group")
    if os.path.realpath(named("directory")) != ran["directory"]:
        wrong.append("directory")
    kept = {name.encode(): bytes.fromhex(value) for name, value in reading["kept"].items()}
    # That is its name for the command, unless `--preserve-env=` names `PS1`.
    if b"SUDO_PS1" in kept and b"PS1" not in kept:
        kept[b"PS1"] = kept[b"SUDO_PS1"]
    own = [(b"V1", b"own"), (b"V2", b"own"), (b"V3", b"own"), (b"PATH", OWN_PATH), *more]
    for name, value in ran["variables"].items():
        is_given = any(word.startswith(name + b"=") for word in given)
        is_own = (name, value) in own or name == b"PS1" and (b"SUDO_PS1", value) in more
        if not is_given and kept.get(name, value if not is_own else None) != value:
            wrong.append(f"variable {name.decode()}")
    return wrong


def compare():
    saved = {file: file.read_bytes() for file in (MAIN, ENVIRONMENT, *PAM)}
    prepare()
    number = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
    plain = [(words, SHELLS[2], settings, []) for settings in ("as usual", "kept variables", "the user's PATH", "the system's PATH", *FOR_OTHERS) for words in PLAIN]
    fixed = [*plain, *((words, SHELLS[2], settings, []) for settings in SETTINGS for words in ODD)]
    fixed += [(words, shell, "as usual", []) for words in (["sudo", "-s"], ["sudo", "-s", "tool"]) for shell in SHELLS]
    some = (["sudo", "tool"], ["sudo", "--preserve-env=V1,V3", "tool"], ["sudo", "-s"], ["sudo", "-i"], ["sudo", "--preserve-env=PS1", "tool"], ["sudo", "--preserve-env=PS1,SUDO_PS1", "tool"])
    fixed += [(words, SHELLS[2], settings, more) for settings in SETTINGS for more in MORE for words in some]
    cases = [*fixed, *by_chance(number)]
    wrong = []
    for program in ("/usr/bin/sudo", "/usr/bin/sudo.ws"):
        if not os.path.exists(program) or program.endswith(".ws") and os.path.samefile(program, "/usr/bin/sudo"):
            continue
        start = time.monotonic()
        version = subprocess.run([program, "--version"], text=True, capture_output=True).stdout.splitlines()[0]
        kind = "Other" if version.startswith("Sudo version") else "Rs"
        counts = collections.Counter()
        before = None
        for at, (words, shell, settings, more) in enumerate(cases):
            if kind == "Rs" and settings in ONLY_CLASSIC:
                continue
            if settings != before:
                MAIN.write_text(SETTINGS[settings] + RULES + AFTER.get(settings, ""))
                ENVIRONMENT.write_text(SYSTEM.get(settings, ""))
                before = settings
            reading, ran, end = call(program, words, shell, more)
            what = f"{version}, {settings}, SHELL={shell}, {more}: {words}"
            if reading and reading["kind"] != kind:
                wrong.append(f"{what}: taken for {reading['kind']}")
            counts["asked"] += reading is not None
            counts["ran"] += ran is not None
            if ran:
                is_known = reading["operation"] != "OPERATION_UNKNOWN"
                counts["known"] += is_known
                if found := untrue(words, reading, ran, more):
                    wrong.append(f"{what}: {found} {reading} {ran}")
            may_be_elsewhere = any("R" in word or "--chr" in word for word in words)
            # Then it could be that command.
            is_refused = reading and not reading["can_be_checked"]
            if is_refused and settings == "a root for one command":
                is_refused = reading["operation"] != "OPERATION_UNKNOWN"
            if is_refused and not may_be_elsewhere:
                wrong.append(f"{what}: refused")
            if at < len(plain) and (not ran or not is_known):
                wrong.append(f"{what}: not understood, {reading} {ran} {end}")
        print(f"    {version}: {len(cases)} calls, {dict(counts)}, in {time.monotonic() - start:.0f} s", flush=True)
        # Otherwise this would say nothing.
        assert counts["known"] > len(cases) / 10, counts
    for file, data in saved.items():
        file.write_bytes(data)
    for found in wrong:
        print(f"    WRONG {found}")
    assert not wrong, f"{len(wrong)} statements are not true"
    print("ok      calls")
