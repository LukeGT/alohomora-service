#!/usr/bin/env bash
set -euo pipefail

# Installs the units of this directory as real system services with a dummy store, and checks what
# only a real system can show. ONLY FOR A THROWAWAY VIRTUAL MACHINE: it writes to /etc, /usr/local
# and /var/lib, and leaves everything there.
#
# Usage (as root): test-units.sh BIN_DIR
#   BIN_DIR   holds alohomora-core, alohomora-network, and the test program protocol_v2_processes

fail() { echo "FAILED: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

bin="${1:?}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ "$(id -u)" -eq 0 && "$(hostname)" == alohomora-throwaway ]] || fail "not the throwaway machine"
systemd-detect-virt --quiet --vm || fail "not a virtual machine"

lib=/usr/local/lib/alohomora
store=/var/lib/alohomora/current
network_user=alohomora-network
install -d -m 0755 "${lib}"
install -m 0755 "${bin}/alohomora-core" "${bin}/alohomora-network" "${lib}/"
install -d -m 0700 /var/lib/alohomora "${store}"
install -m 0644 "${here}"/alohomora-*.service "${here}"/alohomora-*.socket /etc/systemd/system/
install -D -m 0644 "${here}/alohomora.sysusers" /etc/sysusers.d/alohomora.conf
systemd-sysusers

DUMMY_STORE="${store}" "${bin}/protocol_v2_processes" --ignored --exact make_a_dummy_store >/dev/null
systemd-creds encrypt --with-key=host --name=local_key "${store}/dummy_local_key" "${store}/local_key.cred"
rm "${store}/dummy_local_key"

systemctl daemon-reload
systemctl start alohomora-core.socket alohomora-sudo.socket alohomora-core.service
pid() { systemctl show -P MainPID "alohomora-$1.service"; }
wait_active() {
    for _ in {1..40}; do
        ! systemctl is-active --quiet "alohomora-$1.service" || return 0
        sleep 0.5
    done
    journalctl -b -u 'alohomora-*' --no-pager | tail -40 >&2
    fail "$1 does not run"
}
wait_active core
wait_active network
core="$(pid core)" network="$(pid network)"
ok "both services run and are ready"

[[ "$(stat -c %U "/proc/${core}")" == root ]] || fail "the core is not root"
# The core cannot be dumped, so only root may even look at it.
[[ "$(ps -o user:32= -p "${network}")" == "${network_user}" ]] || fail "the network process has another user"
ok "each runs as its own user"

locked="$(awk '/^VmLck:/ { print $2 }' "/proc/${core}/status")"
[[ "${locked}" -gt 0 ]] || fail "the core has no locked memory"
[[ "$(awk '/^VmSwap:/ { print $2 }' "/proc/${core}/status")" -eq 0 ]] || fail "the core is in swap"
grep -Eq '^Max core file size +0 +0 ' "/proc/${core}/limits" || fail "the core can leave a core dump"
grep -q '^VmFlags:.* lo' "/proc/${core}/smaps" || fail "no mapping of the core is locked"
ok "the core's memory is locked (${locked} kB)"

[[ "$(awk '/^CapEff:/ { print $2 }' "/proc/${core}/status")" == 0000000000080004 ]] || fail "the core has other capabilities"
[[ "$(readlink "/proc/${core}/ns/net")" != "$(readlink /proc/1/ns/net)" ]] || fail "the core sees the network"
ok "the core has two capabilities and no network"

# What the network process's user may not do, without the sandbox and with it. Each `refused` has to
# fail, and `works` shows that it does not fail for want of the tool.
cat >/usr/local/lib/alohomora/probe <<'PROBE'
#!/usr/bin/bash
core="$1" status=0
refused() { if "${@:2}" >/dev/null 2>&1; then echo "NOT REFUSED: $1"; status=1; fi; }
works() { "$@" >/dev/null 2>&1 || { echo "DOES NOT WORK: $*"; status=1; }; }
reach() { timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2"; }
works cat /etc/hostname
works head -c 1 /proc/self/environ
works head -c 1 /proc/self/smaps
works ls /proc/self/fd/
works timeout 3 bash -c true
works unshare --version
refused "read the store" cat /var/lib/alohomora/current/store/host_key
refused "read the sealed key" cat /var/lib/alohomora/current/local_key.cred
refused "list the state directory" ls /var/lib/alohomora
refused "read the unsealed key" cat /run/credentials/alohomora-core.service/local_key
refused "list the credentials" ls /run/credentials/alohomora-core.service
for entry in environ mem maps smaps auxv stack syscall; do
    refused "read the core's ${entry}" head -c 1 "/proc/${core}/${entry}"
done
refused "list the core's files" ls "/proc/${core}/fd/"
refused "enter the core's root" ls "/proc/${core}/root/"
refused "signal the core" kill -0 "${core}"
if [[ "${2:-}" == sandboxed ]]; then
    refused "see the core at all" test -e "/proc/${core}"
    for address in 127.0.0.1 ::1 169.254.169.254; do refused "reach ${address}" reach "${address}" 22; done
    refused "see /tmp of the machine" test -e /tmp/of-the-machine
    works test -e /usr/lib/systemd/systemd-executor
    refused "run a program elsewhere" /usr/lib/systemd/systemd-executor --version
    refused "make a namespace" unshare -U true
    works reach 127.0.0.53 53
else
    for address in 127.0.0.1 ::1 169.254.169.254; do works reach "${address}" 22; done
fi
[[ "$(id -un)" == alohomora-network ]] || { echo "wrong user"; status=1; }
exit "${status}"
PROBE
chmod 0755 "${lib}/probe"
touch /tmp/of-the-machine
# So that something answers where a cloud's metadata service would.
ip address replace 169.254.169.254/32 dev lo
setpriv --reuid "${network_user}" --regid "${network_user}" --clear-groups \
    "${lib}/probe" "${core}" || fail "the user alone can do too much"
ok "the network process's user cannot read the store, the keys or the core"

# The same sandbox with another program in it, which needs a shell and its tools.
sed -e "s|^ExecStart=.*|ExecStart=${lib}/probe ${core} sandboxed|" -e '/^Type=/s/.*/Type=oneshot/' \
    -e '/^Restart/d' -e '/^WatchdogSec=/d' -e "s|^ExecPaths=/usr/local.*|ExecPaths=${lib}/probe /usr/bin -/usr/lib/cargo|" \
    "${here}/alohomora-network.service" >/etc/systemd/system/alohomora-probe.service
systemctl daemon-reload
systemctl start alohomora-probe.service || {
    journalctl -b -u alohomora-probe --no-pager | tail -20 >&2
    fail "the sandbox lets too much through"
}
ok "nor can it in the sandbox, nor reach localhost or a metadata service"

kill -KILL "${network}"
sleep 5
wait_active network
[[ "$(pid core)" == "${core}" ]] || fail "the core did not survive"
[[ "$(pid network)" != "${network}" ]] || fail "the network process is still the old one"
ok "the core survives when the network process is killed, and a new one connects"

network="$(pid network)"
kill -STOP "${network}"
for _ in {1..90}; do [[ "$(pid network)" == "${network}" ]] || break; sleep 1; done
sleep 5
wait_active network
[[ "$(pid core)" == "${core}" && "$(pid network)" != "${network}" ]] || fail "the watchdog did nothing"
ok "a network process that hangs is replaced"

kill -KILL "${core}"
sleep 8
wait_active core
wait_active network
[[ "$(pid core)" != "${core}" ]] || fail "the core is still the old one"
ok "both come back when the core is killed"

systemctl stop alohomora-core.service alohomora-core.socket alohomora-sudo.socket alohomora-network.service
[[ "$(systemctl show -P Result alohomora-core.service)" == success ]] || fail "the core did not stop cleanly"
ok "both stop cleanly"

# Without the limit it must not run.
mkdir -p /etc/systemd/system/alohomora-core.service.d
printf '[Service]\nLimitMEMLOCK=0\nRestart=no\n' >/etc/systemd/system/alohomora-core.service.d/limit.conf
systemctl daemon-reload
! systemctl start alohomora-core.service 2>/dev/null || fail "the core runs without locked memory"
journalctl -b -u alohomora-core --no-pager | grep -q 'Cannot keep memory off the disk' || fail "it failed for another reason"
ok "the core does not start if it cannot lock its memory"
echo "ALL PASSED"
