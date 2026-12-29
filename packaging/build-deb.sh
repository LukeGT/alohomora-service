#!/usr/bin/env bash
set -euo pipefail

# Makes the package from binaries that are built already. Every unit in systemd/protocol-v2 goes into it
# with the program that it starts, and is enabled if it has an [Install] section, so a new unit needs no
# change here. A template is not: whoever makes an instance of it enables that.
#
# Usage: build-deb.sh BIN_DIR OUT_DIR
#   BIN_DIR   holds the programs below, for the architecture of this machine
#   OUT_DIR   gets alohomora_<architecture>.deb

bin="${1:?}" out="${2:?}"
repository="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
units="${repository}/systemd/protocol-v2"
architecture="$(dpkg --print-architecture)"
# Later commits get higher versions.
version="$(sed -n '0,/^version = "\(.*\)"$/s//\1/p' "${repository}/Cargo.toml")"
version+="+$(TZ=UTC git -C "${repository}" show -s --date=format-local:%Y%m%d%H%M%S --format=%cd.%h HEAD)"

root="$(mktemp -d)"
trap 'rm -rf "${root}"' EXIT
chmod 0755 "${root}"
umask 022
put() { install -D -m "$1" "$2" "${root}/$3"; }

put 0755 "${bin}/alohomora" usr/bin/alohomora
# What only the units and PAM start.
started="$(grep -ohE '/usr/lib/alohomora/[a-z-]+' "${units}"/*.service "${repository}/pam/protocol-v2/auth" | sort -u)"
for program in ${started}; do
    put 0755 "${bin}/$(basename "${program}")" "${program#/}"
done
enabled=()
for unit in "${units}"/*.{service,socket,timer,path}; do
    put 0644 "${unit}" "usr/lib/systemd/system/$(basename "${unit}")"
    [[ "${unit}" != *@.* ]] || continue
    ! grep -qx '\[Install\]' "${unit}" || enabled+=("$(basename "${unit}")")
done
put 0644 "${units}/alohomora.sysusers" usr/lib/sysusers.d/alohomora.conf
put 0644 "${repository}/packaging/alohomora.conf" etc/alohomora.conf
put 0644 "${repository}/packaging/copyright" usr/share/doc/alohomora/copyright

mkdir "${root}/DEBIAN"
echo /etc/alohomora.conf >"${root}/DEBIAN/conffiles"
# When a package brings them again: see alohomora-repair.path, which does the same but needs systemd.
printf 'interest-noawait %s\n' /etc/pam.d/sudo /etc/pam.d/sudo-i >"${root}/DEBIAN/triggers"
for script in postinst prerm postrm; do
    sed "s/@UNITS@/${enabled[*]}/" "${repository}/packaging/${script}" >"${root}/DEBIAN/${script}"
    chmod 0755 "${root}/DEBIAN/${script}"
done
# systemd 255 is the oldest that this is tested with, and glibc 2.39 the oldest that the binaries run with.
# systemd uses a TPM only with those libraries, and a server's image comes without all of them.
cat >"${root}/DEBIAN/control" <<END
Package: alohomora
Version: ${version}
Architecture: ${architecture}
Maintainer: Luke Tsekouras <LukeGT@users.noreply.github.com>
Homepage: https://github.com/LukeGT/alohomora-service
Installed-Size: $(du -k -s "${root}/usr" | cut -f1)
Depends: libc6 (>= 2.39), libgcc-s1, libpam-modules, systemd (>= 255), init-system-helpers
Recommends: sudo, dbus-user-session, libtss2-esys-3.0.2-0t64, libtss2-mu-4.0.1-0t64, libtss2-rc0t64, libtss2-tcti-device0t64
Section: admin
Priority: optional
Description: approve sudo with your phone
 Asks your phone each time that somebody uses sudo on this machine.
 Installing it changes nothing about sudo yet: see "alohomora setup" and
 "alohomora sudo on".
END

mkdir -p "${out}"
dpkg-deb --root-owner-group --build "${root}" "${out}/alohomora_${architecture}.deb"
