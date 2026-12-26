#!/usr/bin/python3
"""PROTOTYPE (AGT-362). Runs as root INSIDE the throwaway VM only: it rewrites PAM and sudoers.

Every case runs a real sudo as the user `tester`. `inspect` (pam_exec) writes what it read before
the approval, `probe` writes what sudo then really ran, and the two are compared.
"""
import json, os, pathlib, shutil, socket, statistics, subprocess, sys, time

if socket.gethostname() != "sudoproto":
    sys.exit("refusing to run outside the prototype VM")

CTL, PROBE = pathlib.Path("/run/proto"), pathlib.Path("/run/probe")
HOME = "/home/tester"
rows, failures = [], []


def configure(sudo="/usr/lib/cargo/bin/sudo", pam_auth="inspect", extra=""):
    subprocess.run(["update-alternatives", "--quiet", "--set", "sudo", sudo], check=True)
    auth = {
        "inspect": "auth [success=done default=die] pam_exec.so quiet /usr/local/bin/inspect",
        "none": "auth required pam_permit.so",
        "true": "auth [success=done default=die] pam_exec.so quiet /usr/bin/true",
        "pin": "auth [success=ok default=die] /usr/local/lib/pam_pin_stdin.so\n"
               "auth [success=done default=die] pam_exec.so quiet /usr/local/bin/inspect",
    }[pam_auth]
    text = f"{auth}\naccount required pam_permit.so\nsession required pam_permit.so\n"
    for name in ("sudo", "sudo-i"):
        pathlib.Path("/etc/pam.d", name).write_text(text)
    rule = pathlib.Path("/etc/sudoers.d/proto")
    rule.write_text(f"Defaults timestamp_timeout=0\n{extra}\ntester ALL=(ALL:ALL) CWD=* ALL\n")
    rule.chmod(0o440)


def clear():
    for d in (CTL, PROBE):
        for f in d.iterdir():
            f.unlink()


def start(shell, tty=False, env=None):
    cmd = ["setpriv", "--reuid=tester", "--regid=tester", "--init-groups"]
    cmd += ["script", "-qec", shell, "/dev/null"] if tty else ["bash", "-c", shell]
    base = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": HOME, "SHELL": "/bin/bash", "TERM": "xterm"}
    return subprocess.Popen(cmd, cwd=HOME, env={**base, **(env or {})}, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def finish(p, timeout=15):
    try:
        return p.communicate(timeout=timeout)[0].decode(errors="replace").strip()
    except subprocess.TimeoutExpired:
        p.kill()
        return "TIMEOUT"


def load(path):
    return json.loads(path.read_text()) if path.exists() else None


def wait_for(path, seconds=5):
    end = time.time() + seconds
    while not path.exists() and time.time() < end:
        time.sleep(0.005)
    return path.exists()


def note(group, name, ok, detail):
    rows.append((group, name, ok, detail))
    if not ok:
        failures.append(name)
    print(f"{'ok  ' if ok else 'FAIL'} [{group}] {name}: {detail[:1500]}", flush=True)


def compare(name, shell, kind, tty=False, env=None, cwd=None):
    """The report must equal what the probe saw."""
    clear()
    out = finish(start(shell, tty, env))
    got, ran = load(CTL / "report.json"), load(PROBE / "ran.json")
    if not got or not ran:
        return note("read", name, False, f"report={bool(got)} ran={bool(ran)} out={out!r}")
    r = got["report"]
    wrong = []
    if r["target_user"] != ran["user"]:
        wrong.append(f"user {r['target_user']} != {ran['user']}")
    if r["command_target"] != ran["exe"]:
        wrong.append(f"command {r["command_target"]} != {ran['exe']}")
    if (cwd or r["cwd"]) != ran["cwd"]:
        wrong.append(f"cwd {r['cwd']} != {ran['cwd']}")
    if [r["input"]["dev"], r["input"]["ino"]] != ran["stdin"] and not tty:
        wrong.append(f"stdin {r['input']} != {ran['stdin']}")
    if r["input"]["kind"] != kind:
        wrong.append(f"kind {r['input']['kind']} != {kind}")
    if r["parse_error"] is None and r["operation"] == "Run":
        n = len(ran["argv"])
        if r["argv"][-n:] != ran["argv"]:
            wrong.append(f"argv {r['argv']} != {ran['argv']}")
    note("read", name, not wrong, "; ".join(wrong) or
         f"{r['operation']} {r['argv']} -> {r['target_user']}:{r['resolved_command']} "
         f"stdin={kind} avail={r['input']['available']} pam_tty={got['pam'].get('PAM_TTY')} {got['micros']}us")
    return got, ran


def race(name, shell, change, recheck, expect_ran, expect=None, tty=False):
    """Hold the approval, let the unprivileged user change something, approve."""
    clear()
    (CTL / "hold").touch()
    if not recheck:
        (CTL / "norecheck").touch()
    p = start(shell, tty)
    if not wait_for(CTL / "report.json"):
        (CTL / "hold").unlink()
        return note("race", name, False, "no report: " + finish(p))
    shown = load(CTL / "report.json")["report"]
    changed = start(change.replace("SUDO_PID", str(shown["pid"])))
    changed_out = finish(changed)
    (CTL / "hold").unlink()
    out = finish(p)
    why = (CTL / "changed").read_text() if (CTL / "changed").exists() else None
    ran = "HOSTILE" in out
    ok = ran == expect_ran and (expect is None or why == expect)
    note("race", name + (" [recheck]" if recheck else " [no recheck]"), ok,
         f"hostile version ran={ran} recheck={why} peek={shown['input']['peek'][:60]!r} "
         f"out={out[-120:]!r} {changed_out[-100:]!r}")


def reads():
    compare("no terminal, /dev/null", "sudo probe a 'b c' '' < /dev/null", "Empty")
    compare("stdin closed", "sudo probe <&-", "Empty")
    compare("terminal", "sudo probe x", "Terminal", tty=True)
    compare("pipe", "echo id | sudo probe --read-stdin", "Pipe")
    compare("pipe at a terminal", "echo id | sudo probe", "Pipe", tty=True)
    compare("pipe with a slow writer", "(sleep 1; echo id) | sudo probe", "Pipe")
    compare("file", "sudo probe < /etc/hostname", "File")
    compare("small heredoc (bash)", "sudo probe --read-stdin <<EOF\nid\nEOF", "Pipe")
    compare("here-string", "sudo probe <<< id", "Pipe")
    big = "x" * 70000
    compare("70 kB heredoc (bash)", f"sudo probe --read-stdin <<EOF\n{big}\nEOF", "File")
    compare("heredoc (dash)", "exec dash -c 'sudo probe <<EOF\nid\nEOF'", "Pipe")
    compare("socket", "exec python3 -c 'import socket,subprocess;a,b=socket.socketpair();"
            "subprocess.run([\"sudo\",\"probe\"],stdin=a)'", "Other")
    compare("-u nobody", "sudo -u nobody probe < /dev/null", "Empty")
    compare("-u '#65534'", "sudo -u '#65534' probe < /dev/null", "Empty")
    compare("-g only", "sudo -g users probe < /dev/null", "Empty")
    compare("combined options", "sudo -ku nobody -- probe -u root < /dev/null", "Empty")
    compare("-D /tmp", "sudo -D /tmp probe < /dev/null", "Empty", cwd="/tmp")
    compare("VAR=value", "sudo LANG=C probe < /dev/null", "Empty")
    compare("relative command, own directory", "cp /usr/local/bin/probe own; sudo ./own < /dev/null", "Empty")
    compare("user's PATH is ignored", "mkdir -p b; cp /usr/bin/true b/probe; PATH=$HOME/b:$PATH sudo probe </dev/null", "Empty")
    compare("symlinked command", "ln -sf /usr/local/bin/probe link; sudo ./link < /dev/null; true", "Empty")
    compare("bytes that are not UTF-8", "sudo probe $'\\xff\\n\\e[31m' < /dev/null", "Empty")
    compare("argv[0] faked", "exec -a 'sudo apt' sudo probe < /dev/null", "Empty")
    compare("sudo -s", "sudo -s < /dev/null", "Empty", env={"SHELL": "/usr/local/bin/probe"})
    compare("sudo -s with arguments", "sudo -s 'a b' '$c' < /dev/null", "Empty", env={"SHELL": "/usr/local/bin/probe"})
    compare("sudo -i, probe as login shell", "sudo -iu probeuser < /dev/null", "Empty", cwd="/home/probeuser")
    compare("sudo -i with arguments", "sudo -iu probeuser 'a b' < /dev/null", "Empty", cwd="/home/probeuser")
    dup = ("exec python3 -c 'import ctypes;c=ctypes.CDLL(None);S=ctypes.c_char_p;"
           "a=(S*3)(b\"sudo\",b\"-s\",None);"
           "e=(S*4)(b\"SHELL=/usr/local/bin/probe\",b\"SHELL=/bin/bash\",b\"PATH=/usr/bin\",None);"
           "c.execve(b\"/usr/bin/sudo\",a,e)' < /dev/null")
    compare("SHELL twice in the environment", dup, "Empty")
    subprocess.run(["usermod", "-s", "/usr/local/bin/probe", "tester"], check=True)
    if "sudo.ws" not in os.path.realpath("/usr/bin/sudo"):  # sudo.ws tries the raw bytes and fails
        compare("SHELL not UTF-8", "exec python3 -c 'import os;os.execve(\"/usr/bin/sudo\",[\"sudo\",\"-s\"],"
                "{b\"SHELL\":b\"/x\\xff\"})' < /dev/null", "Empty")
    subprocess.run(["usermod", "-s", "/bin/bash", "tester"], check=True)
    compare("nested shells", "bash -c 'sh -c \"sudo probe deep < /dev/null; true\"; true'", "Empty")
    long = compare("100 kB argument", "sudo probe $(head -c 100000 /dev/zero | tr '\\0' a) < /dev/null", "Empty")
    if long:
        note("read", "100 kB argument is whole", len(long[0]["report"]["argv"][2]) == 100000, "100000 bytes")

    got = compare("named variable (--preserve-env=)", "sudo --preserve-env=DISPLAY probe < /dev/null", "Empty", env={"DISPLAY": "hidden:1"})
    if got:
        shown = got[0]["report"]["preserved_env"]
        note("read", "value of a named variable", shown == [["DISPLAY", "hidden:1"]] and
             got[1]["env"].get("DISPLAY") == "hidden:1", f"shown={shown}")
    clear()
    out = finish(start("sudo --preserve-env=LD_PRELOAD probe </dev/null; echo; sudo LD_PRELOAD=/x.so probe </dev/null", env={"EVIL": "1"}))
    note("info", "LD_PRELOAD through sudo", True, out)
    ran = load(PROBE / "ran.json")
    note("info", "its environment", True, str((ran or {}).get("env")))
    clear()
    out = finish(start("exec 3< <(echo id); sudo probe 3<&3 </dev/null"))
    note("info", "other descriptors reach the command", True, str((load(PROBE / "ran.json") or {}).get("fds")))
    clear()
    out = finish(start("sudo bash <(echo echo HOSTILE)"))
    note("info", "sudo bash <(...)", "HOSTILE" not in out, out)
    clear()
    out = finish(start("echo echo HOSTILE > evil; BASH_ENV=$HOME/evil sudo --preserve-env=BASH_ENV bash -c true </dev/null"))
    note("info", "BASH_ENV passed on by name runs a file as root", "HOSTILE" in out,
         f"{out} shown={load(CTL / 'report.json')['report']['preserved_env']}")
    for name, shell in {"sudo -n": "sudo -n probe </dev/null", "sudo -l": "sudo -l </dev/null", "sudo -v": "sudo -v </dev/null",
                        "sudoedit": "EDITOR=/usr/bin/true sudoedit /etc/hostname </dev/null",
                        "sudo sudoedit": "EDITOR=/usr/bin/true sudo sudoedit /etc/hostname </dev/null"}.items():
        clear()
        out = finish(start(shell))
        got = load(CTL / "report.json")
        note("ops", name, True, f"PAM asked={bool(got)} operation={got and got['report']['operation']} out={out[-160:]!r}")


def terminal_fake():
    clear()
    out = finish(start("printf 'echo HOSTILE; exit\\n' > in; "
                       "python3 -c 'import pty,os,time\n"
                       "p,f=pty.fork()\n"
                       "if p==0: os.execvp(\"sudo\",[\"sudo\",\"bash\"])\n"
                       "time.sleep(1); os.write(f,open(\"in\",\"rb\").read()); time.sleep(1)\n"
                       "print(os.read(f,9999))'"))
    kind = load(CTL / "report.json")["report"]["input"]["kind"]
    note("race", "a program types into its own terminal", kind == "Terminal" and "HOSTILE" in out,
         f"kind={kind} ran={'HOSTILE' in out}")


def races():
    script = "printf '#!/bin/sh\\necho good\\n' > s.sh; chmod +x s.sh; "
    evil = "printf '#!/bin/sh\\necho HOSTILE\\n' > s.sh"
    for recheck in (False, True):
        ran = not recheck
        race("own script rewritten", script + "sudo ./s.sh </dev/null", evil, recheck, ran, "command file" if recheck else None)
        race("own script as an argument", script + "sudo bash s.sh </dev/null", evil, recheck, ran, "argument file" if recheck else None)
        race("working directory swapped", "rm -rf d d2; mkdir d d2; echo 'echo good' > d/s; echo 'echo HOSTILE' > d2/s; "
             "sudo -D $HOME/d bash s </dev/null", "mv d d.old; mv d2 d; rm -rf d.old", recheck, ran, "argument file" if recheck else None)
        race("file as input rewritten", "echo 'echo good' > in; sudo bash < in", "echo 'echo HOSTILE' > in", recheck, ran,
             "standard input" if recheck else None)
        race("large heredoc rewritten through the shell's /proc entry",
             "{ sudo bash; } <<EOF\necho good #" + "x" * 70000 + "\nEOF",
             "p=$(ps -o ppid= -p SUDO_PID | tr -d ' '); chmod u+w /proc/$p/fd/0; printf 'echo HOSTILE #' | dd of=/proc/$p/fd/0 conv=notrunc status=none",
             recheck, ran, "standard input" if recheck else None)
        race("bytes added to a finished pipe", "{ sudo bash; } <<EOF\necho good\nEOF",
             "p=$(ps -o ppid= -p SUDO_PID | tr -d ' '); echo 'echo HOSTILE' > /proc/$p/fd/0", recheck, ran,
             "standard input" if recheck else None)
        race("pipe emptied and refilled", "{ sudo bash; } <<EOF\necho good\nEOF",
             "p=$(ps -o ppid= -p SUDO_PID | tr -d ' '); exec 5<>/proc/$p/fd/0; head -c 10 <&5 >/dev/null; echo 'echo HOSTILE' >&5",
             recheck, ran, "standard input" if recheck else None)
    race("writer waits until after approval", "(sleep 2; echo 'echo HOSTILE') | sudo bash", "true", True, True)
    race("PATH, environment and arguments of the running sudo", "sudo probe </dev/null",
         "(echo x > /proc/SUDO_PID/mem) 2>&1; (cat /proc/SUDO_PID/environ) 2>&1; gdb -p 1 2>&1 | head -1", True, False)


def spinning_attacker():
    """The recheck passes, and the file changes between it and the command."""
    code = ("import os,sys,time\n"
            "def helpers():\n"
            "    r=[]\n"
            "    for p in os.listdir('/proc'):\n"
            "        if p.isdigit():\n"
            "            try:\n"
            "                if open(f'/proc/{p}/comm').read()=='inspect\\n': r.append(p)\n"
            "            except OSError: pass\n"
            "    return r\n"
            "while not (h:=helpers()): pass\n"
            "f=open('s2','r+')\n"
            "while os.path.exists('/proc/'+h[0]):\n"
            "    if open(f'/proc/{h[0]}/stat').read().split()[2]=='Z': break\n"
            "f.write('echo HOSTILE #'); f.flush()\n")
    pathlib.Path("/tmp/spin.py").write_text(code)
    won = 0
    for _ in range(20):
        clear()
        (CTL / "hold").touch()
        p = start("echo 'echo good; # padding padding' > s2; python3 /tmp/spin.py & sudo bash s2 </dev/null; wait")
        wait_for(CTL / "report.json")
        time.sleep(0.2)
        (CTL / "hold").unlink()
        won += "HOSTILE" in finish(p)
    note("race", "attacker waits for the helper to exit, recheck on", won > 0, f"hostile version ran {won} of 20 times")


def pinned():
    """The module inside sudo freezes standard input before the report is made."""
    configure(pam_auth="pin")
    fill = "p=$(ps -o ppid= -p SUDO_PID | tr -d ' '); "
    for name, shell, change in [
        ("heredoc", "{ sudo bash; } <<EOF\necho good\nEOF", fill + "echo 'echo HOSTILE' > /proc/$p/fd/0"),
        ("file", "echo 'echo good' > in; sudo bash < in", "echo 'echo HOSTILE' > in"),
        ("pipe", "echo 'echo good' | sudo bash", "echo 'echo HOSTILE' > /proc/SUDO_PID/fd/0"),
    ]:
        race(f"frozen {name}", shell, change, False, False)
        got = load(CTL / "report.json")["report"]["input"]
        note("race", f"frozen {name} is whole", "good" in got["peek"] and "memfd" in got["path"], f"{got['path']} {got['peek']!r}")
    race("unfinished pipe stays unfrozen", "(sleep 2; echo 'echo HOSTILE') | sudo bash", "true", False, True)
    clear()
    out = finish(start("head -c 300000 /dev/zero | sudo wc -c"))
    note("race", "300 kB pipe passes untouched", out == "300000", out)
    configure()


def sudo_ws():
    """The same reads against the C sudo, and its approval plugin."""
    conf = pathlib.Path("/etc/sudo.conf")
    plugin = "Plugin alohomora_approval /usr/local/lib/approval_plugin.so\n"
    configure(sudo="/usr/bin/sudo.ws")
    reads()
    old = conf.read_text() if conf.exists() else None
    conf.write_text("Plugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\nPlugin sudoers_audit sudoers.so\n" + plugin)
    for name, shell in {"plugin: run": "echo id | sudo -u nobody -D /tmp FOO=1 probe 'a b'",
                        "plugin: -s": "sudo -s 'a b' </dev/null",
                        "plugin: sudoedit": "EDITOR=/usr/bin/true sudoedit /etc/hostname </dev/null",
                        "plugin: -l": "sudo -l </dev/null"}.items():
        clear()
        out = finish(start(shell, env={"SHELL": "/usr/local/bin/probe"}))
        f = CTL / "plugin.txt"
        note("plugin", name, True, (f.read_text().replace("\n", " | ") if f.exists() else "not called") + f" out={out!r}")
    clear()
    (CTL / "deny").touch()
    out = finish(start("sudo probe </dev/null"))
    note("plugin", "it can refuse", not (PROBE / "ran.json").exists(), out)
    conf.unlink() if old is None else conf.write_text(old)
    configure()


def recheck_window():
    gaps = []
    for _ in range(30):
        clear()
        finish(start("sudo probe </dev/null"))
        gaps.append((int(load(PROBE / "ran.json")["ns"]) - int((CTL / "approved_ns").read_text())) / 1e6)
    note("time", "from the last check to the command", True, f"median {statistics.median(gaps):.1f} ms, max {max(gaps):.1f} ms")


def interrupts():
    for sig in ("INT", "QUIT", "TERM", "KILL", "HUP"):
        clear()
        (CTL / "hold").touch()
        p = start("sudo probe </dev/null")
        wait_for(CTL / "report.json")
        pid = load(CTL / "report.json")["report"]["pid"]
        t = time.time()
        subprocess.run(["kill", f"-{sig}", str(pid)])
        gone = wait_for(CTL / "requester-gone", 2)
        took = (time.time() - t) * 1000
        left = subprocess.run(["pgrep", "-x", "inspect"], capture_output=True).stdout.decode().split()
        (CTL / "hold").unlink()
        out = finish(p)
        note("ctrl-c", f"SIG{sig} to sudo", gone and not left and not (PROBE / "ran.json").exists(), f"helper noticed={gone} after {took:.0f} ms, helpers left={len(left)}, command ran={(PROBE / 'ran.json').exists()} {out!r}")
    clear()
    (CTL / "hold").touch()
    code = ("import pty,os,time,sys\np,f=pty.fork()\n"
            "if p==0: os.execvp('sudo',['sudo','probe'])\n"
            "time.sleep(1.5); os.write(f,b'\\x03'); time.sleep(1)\n"
            "print('sudo ended' if os.waitpid(p,os.WNOHANG)[0] else 'sudo still waits')")
    pathlib.Path("/tmp/ctrlc.py").write_text(code)
    p = start("python3 /tmp/ctrlc.py")
    time.sleep(2.7)
    left = subprocess.run(["pgrep", "-x", "inspect"], capture_output=True).stdout.decode().split()
    (CTL / "hold").unlink()
    out = finish(p)
    note("ctrl-c", "Ctrl+C at a terminal", "ended" in out and not left and not (PROBE / "ran.json").exists(), f"{out}; helpers left={len(left)}; ran={(PROBE / 'ran.json').exists()}")


def policy():
    """When PAM, and so the phone, is asked at all."""
    def asked(name, shell, expected):
        clear()
        out = finish(start(shell))
        got = load(CTL / "report.json")
        note("policy", name, bool(got) == expected, f"phone asked={bool(got)} service={got and got['pam']['PAM_SERVICE']} out={out[-90:]!r}")
    configure(extra="Defaults noninteractive_auth")
    asked("sudo -n with noninteractive_auth", "sudo -n probe </dev/null", True)
    configure()
    pathlib.Path("/etc/pam.d/sudo-i").write_text("auth required pam_deny.so\n")
    asked("sudo -i when only /etc/pam.d/sudo is changed", "sudo -iu probeuser </dev/null", False)
    asked("sudo -s when only /etc/pam.d/sudo is changed", "SHELL=/usr/local/bin/probe sudo -s </dev/null", True)
    configure()
    pathlib.Path("/etc/sudoers.d/proto").write_text("tester ALL=(ALL:ALL) NOPASSWD: ALL\n")
    asked("NOPASSWD rule", "sudo probe </dev/null", False)
    configure()


def timing():
    def run(n=40):
        times = []
        for _ in range(n):
            t = time.perf_counter()
            finish(start("sudo true </dev/null"))
            times.append((time.perf_counter() - t) * 1000)
        return statistics.median(times)
    for auth in ("none", "true", "inspect"):
        configure(pam_auth=auth)
        clear()
        note("time", f"sudo true, PAM={auth}", True, f"median {run():.1f} ms")
    configure()
    for name, shell in {"/dev/null": "sudo true </dev/null", "pipe": "echo x | sudo true",
                        "64 kB in the pipe": "head -c 60000 /dev/zero | sudo true"}.items():
        micros = []
        for _ in range(20):
            clear()
            finish(start(shell))
            micros.append(load(CTL / "report.json")["micros"])
        note("time", f"reading, {name}", True, f"median {statistics.median(micros)} us, max {max(micros)} us")


def main():
    for d in (CTL, PROBE):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(mode=0o700)
    PROBE.chmod(0o1777)
    subprocess.run(["useradd", "-m", "-s", "/usr/local/bin/probe", "probeuser"], capture_output=True)
    pathlib.Path("/proc/sys/fs/protected_regular").write_text("2")
    which = sys.argv[1:] or ["reads", "terminal_fake", "races", "spinning_attacker", "pinned", "sudo_ws", "recheck_window", "interrupts", "policy", "timing"]
    configure()
    for name in which:
        globals()[name]()
    print(f"\n{len(rows)} results, {len(failures)} failed: {failures}")


main()
