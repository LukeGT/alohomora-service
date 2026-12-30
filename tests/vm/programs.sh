#!/usr/bin/env bash
set -euo pipefail

# Gets the packages that an image lacks for the tests with real programs: secret-tool, gnome-keyring and the
# session bus. The virtual machines have no network, so this looks into the image first, and then downloads for it.
#
# Usage: programs.sh IMAGE DIRECTORY [PACKAGE...]
#
# DIRECTORY is for MORE_FILES of `run.py`. It gets keyring.tar with everything, and the session bus by itself,
# because that has to be there before Alohomora. It needs apt, curl and what run.py needs.

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$#" -eq 0 ]]; then
    # In the virtual machine.
    exec tar -cz -C / var/lib/dpkg/status usr/lib/os-release usr/share/keyrings
fi

image="$1" directory="$2"
shift 2
scratch="$(mktemp -d)"
trap 'rm -rf "${scratch}"' EXIT
mkdir -p "${directory}" "${scratch}"/{lists,cache/archives}/partial
"${here}/run.py" "${image}" /dev/null /dev/null programs.sh | tar -xz -C "${scratch}"

distribution="$(. "${scratch}/usr/lib/os-release" && echo "${ID}")"
release="$(. "${scratch}/usr/lib/os-release" && echo "${VERSION_CODENAME}")"
case "${distribution}" in
ubuntu)
    archive=http://archive.ubuntu.com/ubuntu security=http://security.ubuntu.com/ubuntu parts="main universe" ;;
debian)
    archive=http://deb.debian.org/debian security=http://deb.debian.org/debian-security parts=main ;;
*)
    echo "Unknown distribution: ${distribution}" >&2
    exit 1 ;;
esac
# The keys are the image's own.
for suite in "${release}" "${release}-updates"; do
    echo "deb [signed-by=${scratch}/usr/share/keyrings/${distribution}-archive-keyring.gpg] ${archive} ${suite} ${parts}"
done >"${scratch}/sources.list"
echo "deb [signed-by=${scratch}/usr/share/keyrings/${distribution}-archive-keyring.gpg] ${security} ${release}-security ${parts}" \
    >>"${scratch}/sources.list"

apt=(
    apt-get -q -o Dir::State="${scratch}" -o Dir::State::lists="${scratch}/lists"
    -o Dir::State::status="${scratch}/var/lib/dpkg/status" -o Dir::Cache="${scratch}/cache"
    -o Dir::Etc::sourcelist="${scratch}/sources.list" -o Dir::Etc::sourceparts=/dev/null
    -o Dir::Etc::preferencesparts=/dev/null -o APT::Architecture=amd64 -o APT::Architectures=amd64
    -o Debug::NoLocking=1 -o APT::Update::Error-Mode=any -o Acquire::Retries=3
)
"${apt[@]}" update >&2
"${apt[@]}" install -y --no-install-recommends --download-only \
    libsecret-tools gnome-keyring dbus-user-session "$@" >&2
packages="${scratch}/cache/archives"
[[ -n "$(find "${packages}" -name 'libsecret-tools_*.deb')" ]]
[[ -n "$(find "${packages}" -name 'gnome-keyring_*.deb')" ]]
find "${packages}" -maxdepth 1 -name 'dbus-*.deb' -exec cp -t "${directory}" {} +
tar -cf "${directory}/keyring.tar" -C "${packages}" --exclude=partial --exclude=lock .
