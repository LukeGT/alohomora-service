#!/usr/bin/env bash
set -euo pipefail

# Checks what only a real system can show of the units, from the package and with a store that no phone
# connects to. ONLY FOR A THROWAWAY VIRTUAL MACHINE, which `run.py` starts.
#
# MORE_FILES of `run.py` has to be what `programs.sh` got.

fail() { echo "FAILED: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ "$(id -u)" -eq 0 && "$(hostname)" == alohomora-throwaway ]] || fail "not the throwaway machine"
systemd-detect-virt --quiet --vm || fail "not a virtual machine"

lib=/usr/lib/alohomora
network_user=alohomora-network
apt-get install -y --no-install-recommends "${here}/alohomora.deb" >/dev/null
echo ALOHOMORA_RELAY=relay.invalid >/etc/alohomora.conf
mkdir "${here}/keyring"
tar -x -C "${here}/keyring" -f "${here}/keyring.tar"
DEBIAN_FRONTEND=noninteractive dpkg --install "${here}"/keyring/*.deb >/dev/null

# As `alohomora setup` makes it, but with a device that can approve.
store=/var/lib/alohomora/current
password="backup of the tests"
install -d -m 0700 /var/lib/alohomora "${store}"
chmod 0755 "${here}/phone"
ALOHOMORA_TEST_DIRECTORY="${store}" "${here}/phone" --ignored --exact \
    network::relay::tests::virtual_machine::make_a_store_with_a_phone >/dev/null
systemd-creds encrypt --with-key=host --name=local_key "${store}/dummy_local_key" "${store}/local_key.cred"
rm "${store}/dummy_local_key"
program_user=alohomora-program
useradd --create-home --shell /bin/bash "${program_user}"
uid="$(id -u "${program_user}")"
systemctl start alohomora-core.service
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

[[ "$(awk '/^CapEff:/ { print $2 }' "/proc/${core}/status")" == 0000000000000000 ]] || fail "the core has capabilities"
[[ "$(readlink "/proc/${core}/ns/net")" != "$(readlink /proc/1/ns/net)" ]] || fail "the core sees the network"
ok "the core has no capability and no network"

# What the network process's user may not do, without the sandbox and with it. Each `refused` has to
# fail, and `works` shows that it does not fail for want of the tool.
cat >/usr/lib/alohomora/probe <<'PROBE'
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
    -e '/^Restart/d' -e '/^WatchdogSec=/d' -e "s|^ExecPaths=/usr/lib/alohomora/.*|ExecPaths=${lib}/probe /usr/bin -/usr/lib/cargo|" \
    "${here}/units/alohomora-network.service" >/etc/systemd/system/alohomora-probe.service
systemctl daemon-reload
systemctl start alohomora-probe.service || {
    journalctl -b -u alohomora-probe --no-pager | tail -20 >&2
    fail "the sandbox lets too much through"
}
ok "nor can it in the sandbox, nor reach localhost or a metadata service"

# ---- Programs ----

# gnome-keyring is installed, but this user has no desktop.
alohomora programs on --user "${program_user}" --without-desktop
loginctl enable-linger "${program_user}"
wait_active "programs@${uid}"
go_between="$(pid "programs@${uid}")"
[[ "$(ps -o uid= -p "${go_between}" | tr -d ' ')" == "${uid}" ]] || fail "the go-between has another user"
as_user() {
    timeout 60 setpriv --reuid "${uid}" --regid "${uid}" --init-groups --reset-env env \
        PATH=/usr/bin:/bin DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${uid}/bus" "$@"
}
[[ "$(as_user busctl --user status org.freedesktop.secrets)" == *"PID=${go_between}"$'\n'* ]] || fail "it does not have the name"
ok "the go-between starts with the user's manager, and has the name on the user's bus"

[[ "$(awk '/^VmLck:/ { print $2 }' "/proc/${go_between}/status")" -gt 0 ]] || fail "the go-between has no locked memory"
for entry in environ mem maps auxv; do
    ! as_user head -c 1 "/proc/${go_between}/${entry}" >/dev/null 2>&1 || fail "its user can read its ${entry}"
done
! as_user ls "/proc/${go_between}/fd/" >/dev/null 2>&1 || fail "its user can see its files"
nsenter --target "${go_between}" --mount test ! -e "/home/${program_user}" || fail "it sees the home"
ok "its memory is locked, and its user's other programs cannot read it"

# Approves the one request that waits.
approve() {
    local id
    for _ in {1..100}; do
        id="$(alohomora approve | grep -oE '[0-9a-f]{8,}' | head -1)" || true
        [[ -z "${id}" ]] || break
        sleep 0.1
    done
    echo "${password}" | alohomora approve "${id}"
}
secret="a-secret-value-$RANDOM$RANDOM"
printf %s "${secret}" | as_user secret-tool store --label=Test service test &
approve >/dev/null
wait $! || fail "secret-tool stored nothing"
as_user secret-tool lookup service test >/tmp/looked-up &
lookup=$!
sleep 1
systemctl restart alohomora-core
wait_active core
approve >/dev/null
wait "${lookup}" || fail "the lookup did not survive a restart"
[[ "$(cat /tmp/looked-up)" == "${secret}" ]] || fail "it is another secret"
as_user secret-tool lookup service test >/tmp/looked-up &
lookup=$!
sleep 1
kill -KILL "$(pid core)"
sleep 4
wait_active core
approve >/dev/null
wait "${lookup}" || fail "the lookup did not survive a killed core"
[[ "$(cat /tmp/looked-up)" == "${secret}" ]] || fail "it is another secret"
[[ "$(pid "programs@${uid}")" == "${go_between}" ]] || fail "the go-between did not survive"
ok "a program that waits notices nothing when the core is restarted or killed"

# Every mapping that can be written to.
search_memory() {
    python3 -I - "$1" "$2" <<'PYTHON'
import sys
pid, text = sys.argv[1], sys.argv[2].encode()
found = 0
with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as memory:
    for line in maps:
        place, access = line.split()[:2]
        if not access.startswith("rw"):
            continue
        start, end = (int(one, 16) for one in place.split("-"))
        memory.seek(start)
        try:
            found += memory.read(end - start).count(text)
        except OSError:
            pass
print(found)
PYTHON
}
# It has to find what is there.
sleep 1000 &
[[ "$(search_memory $! 1000)" -gt 0 ]] || fail "the search finds nothing"
kill $!
sleep 1
[[ "$(search_memory "${go_between}" "${secret}")" -eq 0 ]] || fail "the secret is still in the go-between"
[[ "$(search_memory "$(pid core)" "${secret}")" -eq 0 ]] || fail "the secret is still in the core"
ok "no copy of the secret is left in either process"

! setpriv --reuid nobody --clear-groups python3 -I -c \
    'import socket; socket.socket(socket.AF_UNIX).connect("/run/alohomora-programs.sock")' 2>/dev/null ||
    fail "another user can reach the core"
systemctl stop "user@${uid}"
sleep 2
! systemctl is-active --quiet "alohomora-programs@${uid}" || fail "it runs without the user's bus"
systemctl start "user@${uid}"
wait_active "programs@${uid}"
ok "it goes and comes back with the user's manager"

# Stores that take longer than a call may, with this distribution's libsecret and Python libraries. They have a
# bus, a core and a phone of their own.
install -m 0755 "${here}/phone" /usr/local/bin/alohomora-tests
setpriv --reuid "${uid}" --regid "${uid}" --init-groups --reset-env env CI=true PATH=/usr/bin:/bin \
    /usr/local/bin/alohomora-tests --test-threads=4 \
    programs::with_a_stand_in::{a_store_waits_longer,a_longer_store,a_store_that_nobody_wants_unlocked} \
    programs::with_a_stand_in::{several_longer_stores,libsecret_stores_several,prompts_that_are_mixed_up} \
    programs::with_a_stand_in::keyring_stores >/tmp/longer-stores 2>&1 || {
    grep -v ' \.\.\. ok$' /tmp/longer-stores | cut -c1-2000 >&2
    fail "stores that take longer than a call may"
}
grep -q '^test result: ok. 10 passed' /tmp/longer-stores || fail "not all of these tests ran"
ok "a store waits as long as it takes, with this libsecret, and is asked for once"

core="$(pid core)" network="$(pid network)"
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

systemctl stop alohomora-core.service alohomora-{core,sudo,programs}.socket alohomora-network.service
[[ "$(systemctl show -P Result alohomora-core.service)" == success ]] || fail "the core did not stop cleanly"
ok "both stop cleanly"

# Without the limit it must not run.
mkdir -p /etc/systemd/system/alohomora-core.service.d
printf '[Service]\nLimitMEMLOCK=0\nRestart=no\n' >/etc/systemd/system/alohomora-core.service.d/limit.conf
systemctl daemon-reload
! systemctl start alohomora-core.service 2>/dev/null || fail "the core runs without locked memory"
grep -q 'Cannot keep memory off the disk' < <(journalctl -b -u alohomora-core --no-pager) || fail "it failed for another reason"
ok "the core does not start if it cannot lock its memory"
echo "ALL PASSED"
