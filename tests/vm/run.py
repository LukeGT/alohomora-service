#!/usr/bin/env -S uv run --script
"""Starts a throwaway virtual machine from a cloud image, runs one of the tests in it, and deletes it.

Usage: run.py IMAGE PACKAGE PHONE TEST [ARGUMENT...]
  IMAGE     a cloud image with cloud-init, of Ubuntu or Debian. It is not changed
  PACKAGE   the .deb
  PHONE     the library's test program: `cargo test --lib --no-run` says where it is
  TEST      test_sudo.py, test_install.py or test-units.sh, with its arguments

It needs qemu (QEMU: its program, QEMU_ARGUMENTS: more arguments) and ssh. **The machine has no network**, so
nothing in it can reach a real relay. With TPM=<socket of swtpm> it has a TPM.

MORE_FILES are files, or directories with files, that the test needs besides these: what `programs.sh` got.

A test that ends with exit code 75 has asked for a power cut, after which it is started again.
"""

import json
import os
import pathlib
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).parent
REPOSITORY = HERE.parent.parent
POWER_CUT = 75
REMOTE = "/root/alohomora-test"


class Machine:
    def __init__(self, image, scratch):
        self.scratch = scratch
        self.disk = scratch / "disk.qcow2"
        qemu = os.environ.get("QEMU", "qemu-system-x86_64")
        beside = pathlib.Path(qemu).with_name("qemu-img")
        create = [beside if beside.exists() else "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2"]
        subprocess.run([*create, "-b", pathlib.Path(image).resolve(), self.disk, "12G"], check=True)
        self.key = scratch / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key], check=True)
        seed = scratch / "seed"
        seed.mkdir()
        (seed / "meta-data").write_text("instance-id: throwaway\nlocal-hostname: alohomora-throwaway\n")
        network = {"match": {"name": "e*"}, "dhcp4": True, "dhcp6": False, "optional": True}
        (seed / "network-config").write_text(json.dumps({"version": 2, "ethernets": {"all": network}}))
        public = self.key.with_suffix(".pub").read_text().strip()
        # JSON is YAML. `default` is the user of the image, as a hoster gives it out.
        users = ["default", {"name": "tester", "shell": "/bin/bash", "groups": ["sudo"]}]
        data = {"disable_root": False, "ssh_authorized_keys": [public], "users": users, "ssh_pwauth": False}
        data["users"].append({"name": "root", "ssh_authorized_keys": [public]})
        (seed / "user-data").write_text("#cloud-config\n" + json.dumps(data))
        with socket.create_server(("127.0.0.1", 0)) as free:
            self.port = free.getsockname()[1]
        self.command = [
            qemu, "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "2048", "-display", "none",
            "-serial", f"file:{scratch}/serial.log",
            "-drive", f"file={self.disk},if=virtio",
            "-drive", f"file.driver=vvfat,file.dir={seed},file.label=cidata,if=virtio,format=raw,read-only=on",
            "-nic", f"user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:{self.port}-:22",
            *shlex.split(os.environ.get("QEMU_ARGUMENTS", "")),
        ]
        if tpm := os.environ.get("TPM"):
            self.command += [
                "-chardev", f"socket,id=tpm,path={tpm}", "-tpmdev", "emulator,id=tpm0,chardev=tpm",
                "-device", "tpm-tis,tpmdev=tpm0",
            ]
        self.process = None

    def start(self):
        self.process = subprocess.Popen(self.command)
        for _ in range(180):
            if self.process.poll() is not None:
                sys.exit("qemu ended")
            if self.ssh("true", quiet=True) == 0:
                # Until everything that starts with the machine has.
                self.ssh("systemctl is-system-running --wait; cloud-init status --wait", quiet=True)
                return
            time.sleep(1)
        sys.exit("the machine does not answer")

    def cut_the_power(self):
        self.process.kill()
        self.process.wait()

    def ssh(self, command, quiet=False):
        options = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                   "-o", "ConnectTimeout=3", "-o", "ServerAliveInterval=5", "-i", self.key]
        output = subprocess.DEVNULL if quiet else None
        ssh = ["ssh", *options, "-p", str(self.port), "root@127.0.0.1", command]
        return subprocess.run(ssh, stdin=subprocess.DEVNULL, stdout=output, stderr=output).returncode

    def copy(self, files):
        archive = subprocess.Popen(["tar", "-c", "-C", files, "."], stdout=subprocess.PIPE)
        ssh = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o",
               "LogLevel=ERROR", "-i", self.key, "-p", str(self.port), "root@127.0.0.1"]
        subprocess.run([*ssh, f"mkdir -p {REMOTE} && tar -x -C {REMOTE}"], stdin=archive.stdout, check=True)


def main():
    image, package, phone, test, *arguments = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="alohomora-vm-", dir=os.environ.get("SCRATCH")) as scratch:
        scratch = pathlib.Path(scratch)
        files = scratch / "files"
        shutil.copytree(HERE, files)
        shutil.copy(package, files / "alohomora.deb")
        shutil.copy(phone, files / "phone")
        shutil.copytree(REPOSITORY / "systemd/protocol-v2", files / "units")
        for more in os.environ.get("MORE_FILES", "").split():
            more = pathlib.Path(more)
            for one in more.iterdir() if more.is_dir() else [more]:
                shutil.copy(one, files)
        machine = Machine(image, scratch)
        try:
            machine.start()
            machine.copy(files)
            command = shlex.join([f"{REMOTE}/{test}", *arguments])
            while (status := machine.ssh(command)) == POWER_CUT:
                machine.cut_the_power()
                machine.start()
        finally:
            machine.cut_the_power()
    sys.exit(status)


main()
