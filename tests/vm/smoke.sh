#!/usr/bin/env bash
set -euo pipefail

# Installs the package, sets it up without a phone, and removes it. For the machine of a CI job, whose user has
# sudo without a password. It asks no relay: the name below does not exist.
#
# Usage: smoke.sh PACKAGE

package="$(realpath "${1:?}")"
[[ "${CI:-}" == true ]] || { echo "This is only for a machine of CI." >&2; exit 1; }
sums() { sudo sha256sum /etc/pam.d/sudo /etc/pam.d/sudo-i; sudo find /etc/sudoers.d -type f | sort; }

before="$(sums)"
echo ALOHOMORA_RELAY=relay.invalid | sudo tee /etc/alohomora.conf >/dev/null
sudo apt-get install -y -o Dpkg::Options::=--force-confold "${package}"
status=0
sudo alohomora doctor || status=$?
[[ "${status}" -eq 3 ]]

sudo alohomora setup | grep -F 'https://alohomora.lukegt.com/pair#' >/dev/null
systemctl is-active alohomora-core.service alohomora-network.service
sudo alohomora status || status=$?
[[ "${status}" -eq 2 ]]
# There is no phone, so sudo stays as it is.
! sudo alohomora sudo on || exit 1
[[ "$(sums)" == "${before}" ]]

sudo apt-get remove -y alohomora
[[ "$(sums)" == "${before}" ]]
sudo test -d /var/lib/alohomora/current/store
echo "ALL PASSED"
