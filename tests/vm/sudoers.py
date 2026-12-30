"""Compares how Alohomora reads the sudoers files with what the real sudo makes of them: `test_install.py sudoers`.

sudo is asked twice, and PAM counts how often it asks back. **If the second time is free, Alohomora must have found
a grace period, or say that it cannot tell.** The other way round is only shown: that stops `sudo on` for nothing.
"""

import pathlib
import random
import shutil
import subprocess
import sys

from common import FILES, USER, as_user

MAIN = pathlib.Path("/etc/sudoers")
RS = pathlib.Path("/etc/sudoers-rs")
OTHERS = pathlib.Path("/etc/sudoers.d")
MORE = pathlib.Path("/etc/more-sudoers")
PAM = pathlib.Path("/etc/pam.d/sudo")
COUNT = pathlib.Path("/run/asked")
READER = "root_core::sudo::sudoers::tests::what_this_machine_says"
RULES = f"root ALL=(ALL:ALL) ALL\n{USER} ALL=(ALL:ALL) ALL\n"
NONE = "Defaults timestamp_timeout=0\n"
SOME = "Defaults timestamp_timeout=5\n"
G, Z = "timestamp_timeout=5", "timestamp_timeout=0"

# Each has to be read as what it is: whether there is a grace period, and whether that is certain.
PLAIN = {
    "nothing": ("", True),
    "none": (NONE, False),
    "five minutes": (SOME, True),
    "none after some": (SOME + NONE, False),
    "some after none": (NONE + SOME, True),
    "tabs and blanks": (f"\t Defaults\t timestamp_timeout  = 0 \n", False),
    "a comment behind it": (f"{NONE.strip()} # {G}\n", False),
    "in a comment": (f"{NONE}# Defaults {G}\n#Defaults {G}\n", False),
    "several": (f"Defaults env_reset, {G}\n{NONE}", False),
    "several that go on": (f"{NONE}Defaults env_reset, \\\n    {G}\n", True),
    "goes on in a rule": (f"{NONE}User_Alias ADMINS = root, \\\n    {USER}\nADMINS ALL = (ALL) ALL\n", False),
    "a rule for a uid": (f"{NONE}#0 ALL = (ALL) ALL\n", False),
    "for a user": (f"{NONE}Defaults:{USER} {G}\n", True),
    "a path": (f'{NONE}Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"\n', False),
    "a text with a number sign": (f'{NONE}Defaults badpass_message="a # b, {G[:9]}"\n', False),
}

NUMBERS = [
    ".0", "0.", ".", "00.00", "0.001", "0.01", "0.0166", "1e-9", "0e0", "0a", "0x0", "0b0", "inf", "nan", "0.0.0", "0:0", "0-0", "0+0",
    "4294967296", "71582788.27", "9223372036854775807", "9223372036854775808", "18446744073709551616",
    "307445734561825861", "153722867280912931", "0_0", "\u0660", "'0'", "0m", "-0.0", "+0.0", "--0", "-",
]

# What may only be read as a grace period, or not at all.
ODD = {
    # Only sudo 1.9 takes it for 0.
    "none, quoted": f'{SOME}Defaults timestamp_timeout="0"\n',
    "backslash and blank": f"{NONE}Defaults env_reset, \\ \n {G}\n",
    "backslash and tab": f"{NONE}Defaults env_reset, \\\t\t\n {G}\n",
    "backslash and blank before none": f"{SOME}Defaults env_reset, \\ \n {Z}\n",
    "hidden behind a comment": f"{NONE}# a \\\nDefaults {G}\n",
    "hidden behind a comment and a blank": f"{NONE}# a \\ \nDefaults {G}\n",
    "hidden behind a comment at the end": f"{NONE}Defaults env_reset # a \\\nDefaults {G}\n",
    "hidden behind a rule's comment": f"{NONE}root ALL=(ALL) ALL # a \\\nDefaults {G}\n",
    "none behind a comment": f"{SOME}# a \\\nDefaults {Z}\n",
    "none behind a rule": f"{SOME}root ALL=(ALL) ALL \\\nDefaults {Z}\n",
    "some behind a rule": f"{NONE}root ALL=(ALL) ALL \\\nDefaults {G}\n",
    "the word goes on": f"{NONE}Defaults timestamp_\\\ntimeout=5\n",
    "the word goes on, none": f"{SOME}Defaults timestamp_\\\ntimeout=0\n",
    "the number goes on": f"{NONE}Defaults timestamp_timeout=0\\\n5\n",
    "the number goes on after blanks": f"{NONE}Defaults timestamp_timeout=0\\\n  5\n",
    "Defaults goes on": f"{NONE}Defaults\\\n {G}\n",
    "Defaults goes on without a blank": f"{NONE}Defaults\\\n{G}\n",
    "Defaults itself goes on": f"{NONE}Def\\\naults {G}\n",
    "two backslashes": f"{NONE}Defaults env_reset, \\\\\n {G}\n",
    "a quote that goes on": f'{NONE}Defaults badpass_message="a \\\n b", {G}\n',
    "a quote with a backslash and a blank": f'{NONE}Defaults badpass_message="a \\ \n b", {G}\n',
    "a quote without an end": f'{NONE}Defaults badpass_message="a\nDefaults {G}\n',
    "a quote without an end, none": f'{SOME}Defaults badpass_message="a\nDefaults {Z}\nDefaults badpass_message="b"\n',
    "an escaped quote": f'{NONE}Defaults badpass_message="a\\", {G}, passprompt="b"\n',
    "an escaped quote outside": f'{NONE}Defaults badpass_message=a\\"b, {G}\n',
    "an escaped comma": f"{NONE}Defaults badpass_message=a\\, {G}\n",
    "an escaped number sign": f"{NONE}Defaults badpass_message=a\\#b, {G}\n",
    "a number sign in a word": f"{NONE}Defaults badpass_message=a#b, {G}\n",
    "a number sign and a number": f"{NONE}Defaults env_reset #1, {G}\n",
    "none before a number sign and a number": f"{SOME}Defaults {Z} #1 reason\n",
    "none with an unknown word": f"{SOME}Defaults {Z} other\n",
    "none with an unknown setting": f"{SOME}Defaults no_such_setting, {Z}\n",
    "none after a comma": f"{SOME}Defaults , {Z}\n",
    "none before a comma": f"{SOME}Defaults {Z},\n",
    "none, twice": f"{SOME}Defaults {Z}, {G}\n",
    "off": f"{SOME}Defaults !timestamp_timeout\n",
    "off with blanks": f"{SOME}Defaults ! timestamp_timeout\n",
    "off twice": f"{SOME}Defaults !!timestamp_timeout\n",
    "off with a number": f"{SOME}Defaults !{G}\n",
    "without a number": f"{SOME}Defaults timestamp_timeout\n",
    "without a number behind it": f"{SOME}Defaults timestamp_timeout=\n",
    "plus": f"{NONE}Defaults timestamp_timeout+=5\n",
    "minus": f"{SOME}Defaults timestamp_timeout-=5\n",
    "a tiny number": f"{NONE}Defaults timestamp_timeout=0.1\n",
    "a negative number": f"{NONE}Defaults timestamp_timeout=-1\n",
    "minus nothing": f"{SOME}Defaults timestamp_timeout=-0\n",
    "plus nothing": f"{SOME}Defaults timestamp_timeout=+0\n",
    "nothing and an exponent": f"{NONE}Defaults timestamp_timeout=0e1\n",
    "a hexadecimal number": f"{NONE}Defaults timestamp_timeout=0x5\n",
    **{f"{count} zeros": f"{SOME}Defaults timestamp_timeout={'0' * count}\n" for count in (2, 9, 10, 18, 19, 40)},
    **{f"0.{count} zeros": f"{SOME}Defaults timestamp_timeout=0.{'0' * count}\n" for count in (1, 7, 8, 16, 17, 40)},
    **{f"number {number}": f"{SOME}Defaults timestamp_timeout={number}\n" for number in NUMBERS},
    "zeros": f"{NONE}Defaults timestamp_timeout=005\n",
    "an escaped number": f"{NONE}Defaults timestamp_timeout=\\5\n",
    "a quoted blank": f'{NONE}Defaults timestamp_timeout=" 5"\n',
    "a quoted name": f'{NONE}Defaults "timestamp_timeout"=5\n',
    "capitals": f"{NONE}Defaults TIMESTAMP_TIMEOUT=5\n",
    "defaults": f"{NONE}defaults {G}\n",
    "return characters": f"{NONE}Defaults {G}\r\n",
    "return characters that go on": f"{NONE}Defaults env_reset, \\\r\n {G}\r\n",
    "none with return characters": f"{SOME}Defaults {Z}\r\n",
    "a return character alone": f"{NONE}# a\rDefaults {G}\n",
    "a form feed": f"{NONE}Defaults\f{G}\n",
    "a form feed at the start": f"{NONE}\fDefaults {G}\n",
    "a vertical tab": f"{NONE}Defaults\v{G}\n",
    "a hard blank": f"{NONE}Defaults\u00a0{G}\n",
    "a hard blank, none": f"{SOME}Defaults\u00a0{Z}\n",
    "a hard blank and Defaults": f"{SOME}\u00a0Defaults {Z}\n",
    "a zero byte": f"{NONE}# a\0\nDefaults {G}\n",
    "none after a zero byte": f"{SOME}# a\0\nDefaults {Z}\n",
    "half a letter": f"{NONE}# ".encode() + b"\xff\n" + f"Defaults {G}\n".encode(),
    "no end of the last line": f"{NONE}Defaults {G}",
    "goes on at the end": f"{NONE}Defaults {G} \\",
    "none that goes on at the end": f"{SOME}Defaults {Z} \\",
    "some groups": f"{NONE}Defaults:%{USER} {G}\n",
    "an alias": f"{NONE}User_Alias US = {USER}\nDefaults:US {G}\n",
    "an alias that goes on": f"{NONE}User_Alias US = {USER}\nDefaults:\\\nUS \\\n{G}\n",
    "a quoted user": f'{NONE}Defaults:"{USER}" {G}\n',
    "a list of users": f"{NONE}Defaults:root, {USER} {G}\n",
    "a uid": f"{NONE}Defaults:#1001 {G}\nDefaults:#1000 {G}\n",
    "not root": f"{NONE}Defaults:!root {G}\n",
    "blanks before whom": f"{NONE}Defaults : {USER} {G}\n",
    "a target": f"{NONE}Defaults>root {G}\n",
    "a host": f"{NONE}Defaults@ALL {G}\n",
    "a command": f"{NONE}Defaults!/usr/bin/true {G}\n",
    "a command with a comma": f"{NONE}Defaults!/usr/bin/a\\,b,/usr/bin/true {G}\n",
    "included": f"{NONE}@include {MORE}\n",
    "included in the old way": f"{NONE}#include {MORE}\n",
    "included after blanks": f"{NONE}  @include   {MORE}  \n",
    "included and quoted": f'{NONE}@include "{MORE}"\n',
    "included with an escaped letter": f"{NONE}@include /etc/more\\-sudoers\n",
    "included, on the next line": f"{NONE}@include \\\n{MORE}\n",
    "included, with a comment": f"{NONE}@include {MORE} # a\n",
    "included, from its directory": f"{NONE}@include more-sudoers\n",
    "included, after what goes on": f"{NONE}root ALL=(ALL) ALL, \\\n@include {MORE}\n",
    "included without a blank": f'{NONE}@include"{MORE}"\n',
    "a directory": f"{NONE}@includedir {MORE}.d\n",
    "a directory with a slash": f"{NONE}@includedir {MORE}.d/\n",
}
INSERTED = [
    " ", "\t", "\\", "\\\n", "\\ \n", "\n", '"', "#", "#1", "# ", ",", "!", "=", ":", "\\\\", "\r", "@", "0", "5", "\\\"",
    "Defaults ", "env_reset", "000", "0" * 19, ".", "-", "+", "e", "\f", ", ", f'"\n{NONE}', f"\\\n{SOME}",
]


def by_chance(number):
    """Ordinary files with something odd somewhere."""
    chance = random.Random(2026)
    texts = [
        f"{NONE}Defaults env_reset, {G}\n",
        f"{SOME}Defaults env_reset, {Z}\n",
        f'{NONE}Defaults badpass_message="a, b" , {G} # c\n',
        f'{SOME}Defaults {Z}, badpass_message="a, b" # c\n',
        f"{NONE}# a comment\nDefaults:{USER} env_reset, {G}\n",
        f"{SOME}# a comment\nDefaults {Z}\n",
        f"{NONE}root ALL = (ALL) ALL\nDefaults {G}\n",
    ]
    for at in range(number):
        text = chance.choice(texts)
        # The first line is only there to be answered by the second.
        first = text.index("\n") + 1
        for _ in range(chance.choice([1, 1, 2])):
            place = chance.randrange(first, len(text))
            text = text[:place] + chance.choice(INSERTED) + text[place + chance.choice([0, 0, 1]):]
        yield f"by chance {at}", text


def asked_twice():
    """How often sudo ran the command, and how often it asked."""
    COUNT.write_text("")
    command = "sudo -k; for i in 1 2; do sudo true </dev/null >/dev/null 2>&1 && echo ran; done"
    session = ["script", "-qec", f"bash -c '{command}'", "/dev/null"]
    end = subprocess.run([*as_user(USER), "env", f"HOME=/home/{USER}", "SHELL=/bin/bash", *session], text=True, capture_output=True, stdin=subprocess.DEVNULL, cwd="/", timeout=60)
    return end.stdout.count("ran"), len(COUNT.read_text())


def read_by_alohomora():
    """The seconds, and whether that is certain."""
    end = subprocess.run([FILES / "phone", "--ignored", "--exact", "--nocapture", READER], text=True, capture_output=True)
    assert "GRACE " in end.stdout, end
    seconds, certain = end.stdout.partition("GRACE ")[2].split()[:2]
    return int(seconds), certain == "certain"


def compare():
    # GitHub keeps no modes in what one job hands to the next.
    (FILES / "phone").chmod(0o755)
    before = {file: file.read_bytes() for file in (MAIN, PAM)}
    others = {file: file.read_bytes() for file in OTHERS.iterdir()}
    for file in others:
        file.unlink()
    counter = pathlib.Path("/usr/local/bin/count-asked")
    counter.write_text(f"#!/bin/sh\necho -n x >> {COUNT}\n")
    counter.chmod(0o755)
    PAM.write_text(f"auth required pam_exec.so quiet seteuid {counter}\nauth required pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\n")
    COUNT.write_text("")
    COUNT.chmod(0o666)
    MORE.write_text(SOME)
    MORE.chmod(0o440)
    directory = pathlib.Path(f"{MORE}.d")
    directory.mkdir()
    shutil.copy(MORE, directory / "one")
    wrong, for_nothing, unclear, dead = [], [], 0, 0
    cases = [*PLAIN.items(), *ODD.items(), *by_chance(int(sys.argv[2]) if len(sys.argv) > 2 else 400)]
    for name, case in cases:
        text, expected = case if isinstance(case, tuple) else (case, None)
        data = text if isinstance(text, bytes) else text.encode()
        MAIN.write_bytes(RULES.encode() + data)
        ran, asked = asked_twice()
        seconds, is_certain = read_by_alohomora()
        is_free = ran == 2 and asked < 2
        found = f"{name}: sudo ran it {ran} times and asked {asked} times, Alohomora says {seconds} s, {'certain' if is_certain else 'cannot tell'}"
        if "chance" not in name:
            print(f"    {found}")
        unclear += not is_certain
        dead += ran < 2
        if is_free and seconds == 0:
            wrong.append((found, text))
        elif not is_free and seconds and ran == 2:
            for_nothing.append(found)
        if expected is not None and (is_free, seconds > 0, is_certain) != (expected, expected, True):
            wrong.append((found, text))
    for file, data in {**before, **others}.items():
        file.write_bytes(data)
    print(f"    {len(cases)} files: Alohomora cannot tell for {unclear}, sudo does not run with {dead}, {len(for_nothing)} count although sudo asks")
    for found, text in wrong:
        print(f"    WRONG {found}\n          {text!r}")
    assert not wrong, f"{len(wrong)} grace periods are read wrongly"
    print("ok      sudoers")
