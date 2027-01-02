# Alohomora

Alohomora is a Linux [Secret Service](https://specifications.freedesktop.org/secret-service-spec/latest/) (`org.freedesktop.secrets`) daemon and `sudo` PAM authenticator that asks your paired Android phone to approve each request with a biometric check.

> **Modified version.**
> This is a fork of [grimsteel/pass-secret-service](https://github.com/grimsteel/pass-secret-service), modified by [LukeGT](https://github.com/LukeGT) since 30 May 2026.
> It is not the upstream project and is not endorsed by its authors.
> See [Fork and credits](#fork-and-credits).

> **Status.**
> Alohomora is under active development and has not had an independent security audit.
> Read [`SECURITY.md`](SECURITY.md) before relying on it.

## How it works

Alohomora splits the host into isolated processes and communicates with your phone over end-to-end encrypted, mutually pinned TLS 1.3 through an untrusted relay:

| Component | Privilege | Role |
| --- | --- | --- |
| `alohomora-core` | `root` (no network) | Holds the encrypted secret store, host keys, and pending request state |
| `alohomora-network` | Dedicated unprivileged user | Maintains the relay WebSocket and forwards TLS frames; has no access to the store or host keys |
| `alohomora-programs` | Desktop user (`alohomora-programs@<uid>.service`) | Owns `org.freedesktop.secrets` on the user's D-Bus session bus and bridges requests to `alohomora-core`; untrusted by the core |
| `alohomora-sudo` | Invoked by PAM | Reads the `sudo` invocation details and asks `alohomora-core` over `/run/alohomora/sudo.sock` |
| `alohomora` | `root` CLI | Administrative tool talking to `alohomora-core` over `/run/alohomora/core.sock` |

For stored secrets, the master key is double-wrapped under a host-local key (`local_key`, sealed by `systemd-creds` with TPM 2.0 when available) and each paired phone's hardware-backed RSA key.
The host does not store the unwrapped inner layer, so opening secrets requires a biometric approval on a paired phone or the compulsory backup password.

### Related repositories

- **[alohomora-app](https://github.com/LukeGT/alohomora-app)** (Apache-2.0) — Android approval app
- **[alohomora-web-service](https://github.com/LukeGT/alohomora-web-service)** (Apache-2.0) — Cloudflare Worker + Durable Object relay and push wake dispatcher
- **[alohomora-protocol](https://github.com/LukeGT/alohomora-protocol)** (Apache-2.0) — Shared Protobuf schema, strict loaders, and cryptographic test vectors

## Requirements

- Linux with systemd (including `systemd-creds`); tested on Ubuntu 24.04+ and Debian 13 (x86-64 and arm64)
- TPM 2.0 recommended for sealing `local_key` (Alohomora works without a TPM; see [`SECURITY.md`](SECURITY.md) for the difference)
- A D-Bus session bus for the target user (for Secret Service / `alohomora programs on`)
- To build from source: a stable Rust toolchain and a C compiler

**Containers are not supported.**
In most containers, `alohomora setup` cannot lock memory (`mlock`) and refuses to proceed.
Even with `CAP_IPC_LOCK`, systemd may omit parts of the daemon's sandbox.
Run Alohomora on a bare-metal host or a virtual machine.

## Install

### From a `.deb` release package

```sh
curl -fLO https://github.com/LukeGT/alohomora-service/releases/latest/download/alohomora_$(dpkg --print-architecture).deb
gh attestation verify alohomora_*.deb --repo LukeGT/alohomora-service
sudo apt install ./alohomora_*.deb
```

Verify the release attestation before installing, because package maintainer scripts run as root.
Installing the `.deb` does not change `sudo` or D-Bus until you explicitly enable them.

### Build from source

```sh
git clone --recurse-submodules https://github.com/LukeGT/alohomora-service.git
cd alohomora-service
cargo build --release
```

To build a `.deb` package locally, run `packaging/build-deb.sh`.
See [`systemd/protocol-v2/README.md`](systemd/protocol-v2/README.md) for unit details.

## Setup and usage

### 1. Initial setup and pairing

```sh
sudo alohomora setup            # creates the store, prints a QR code and pairing link
sudo alohomora code 123456      # enter the 6-digit code shown on your phone
```

During the first pairing, you choose a **backup password** on your phone (either six generated words or your own password meeting the strength floor).
The first phone and the backup password are saved together in one step.

To pair an additional phone (approved by an already-paired phone, or by `--backup-password` if no phone is available):

```sh
sudo alohomora pair [--name <label>] [--replaces <phone>] [--backup-password]
```

### 2. Enable `sudo` approval

```sh
sudo alohomora sudo on          # switches sudo on trial and asks your phone to approve a real sudo
sudo alohomora sudo off         # restores sudo to its previous state
```

- **Safe trial with automatic rollback.** If you do not approve the confirmation `sudo` within 10 minutes (or if anything interrupts the trial), systemd restores your original PAM and sudoers configuration automatically.
- **No grace period.** `sudo on` enforces `timestamp_timeout=0` so every `sudo` invocation is approved individually, and stops without changing anything if another sudoers rule would grant a grace period or is ambiguous between `sudo` and `sudo-rs`.
- **Terminal fallbacks.** Your Linux password still works at a terminal, as does the backup password. If your account has no usable Linux password, `sudo on` warns and refuses unless `--without-linux-password` is passed.
- **NOPASSWD accounts.** Running `sudo alohomora sudo on` overrides a `NOPASSWD` rule for that user via Alohomora's drop-in file without editing the existing file.
- **Hang protection and manual edits.** Ctrl+C cancels a waiting prompt, and after 20 seconds without the helper responding, `sudo` falls back to password authentication. Removing Alohomora's PAM lines by hand switches `sudo` approval off permanently; package upgrades that overwrite `/etc/pam.d/sudo` have Alohomora's lines restored automatically.

### 3. Enable Secret Service for programs

```sh
sudo alohomora programs on [--user <name>]
sudo alohomora programs off
```

The first `sudo alohomora setup` enables `alohomora-programs@<uid>.service` for the invoking user unless another keyring (such as `gnome-keyring`) would conflict on `org.freedesktop.secrets`.
Only one daemon may own `org.freedesktop.secrets` on a user's session bus.
Applications using libsecret (`secret-tool`, browsers, etc.) unlock items through the standard Secret Service prompt flow, with up to one hour to approve each request.

### 4. Backups, restore, and administration

```sh
sudo alohomora backup <file>    # writes an encrypted backup and prints a one-time recovery code
sudo alohomora restore <file> [--check] [--new-backup-password]
sudo alohomora devices          # list paired phones
sudo alohomora revoke <phone>   # remove a phone by name or ID prefix
sudo alohomora backup-password  # replace the backup password using a paired phone
sudo alohomora approve [id]     # list waiting requests or approve one with the backup password
sudo alohomora status           # pairing / trial status
sudo alohomora doctor           # end-to-end health check
```

Removing the package restores `sudo` and D-Bus integration while leaving `/var/lib/alohomora` intact.

### Headless, SSH, and automated setup

No `alohomora` subcommand requires an interactive terminal or blocks waiting for the phone (except `sudo` itself once `sudo on` is active):

- `sudo alohomora status` exit codes: `0` done, `1` failed, `2` waiting, `3` nothing started.
- `sudo alohomora doctor` exit codes: `0` everything works, `1` error, `2` sudo on trial or pairing waiting, `3` setup incomplete or sudo off.

**Machine clones:** Clone a VM or disk image *before* running `alohomora setup`.
A cloned machine with a different machine ID or TPM cannot open `/var/lib/alohomora` (move it aside and run `setup` again); a clone with the same machine ID shares the host identity so your phone cannot distinguish the two machines.

## Configuration

Settings live in `/etc/alohomora.conf`.
After editing, run `sudo systemctl restart alohomora-core`.

| Key | Default | Meaning |
| --- | --- | --- |
| `ALOHOMORA_RELAY` | `alohomora.lukegt.com` | Relay hostname used to reach paired phones. Phones remember the relay from pairing, so re-pair after changing this. |
| `ALOHOMORA_LINK_HOST` | `alohomora.lukegt.com` | Hostname embedded in `alohomora setup` / `pair` links. |
| `ALOHOMORA_APP_CERTIFICATE` | *(unset)* | Hex SHA-256 of the expected Android app signing certificate. When set, pairing warns if another app connects. |
| `ALOHOMORA_REQUESTS_PER_MINUTE` | `5` | Maximum new requests per user per minute (shared across `sudo` and Secret Service). |
| `ALOHOMORA_REQUEST_LIFETIME_SECONDS` | `3600` | How long a pending request waits for approval (at most `3600`). |

## Security

See [`SECURITY.md`](SECURITY.md) for the threat model, cryptographic design, limitations, and vulnerability reporting instructions.

## Fork and credits

Alohomora is a modified version of [pass-secret-service](https://github.com/grimsteel/pass-secret-service) by Siddhant Kameswar ([grimsteel](https://github.com/grimsteel)).
Jalil David Salamé Messina, Timothy Johnson, Kal42, Jaakko Sirén, and l5y also contributed to the upstream code included here.

The fork was made on 30 May 2026 from upstream commit [`c781717`](https://github.com/grimsteel/pass-secret-service/commit/c781717), shortly after upstream version 0.7.0.
Version tags up to `v0.7.0` are upstream's.
Test fixtures include certificate chains from Google's [android/keyattestation](https://github.com/android/keyattestation), under Apache-2.0.

Please report issues with this fork in [this repository](https://github.com/LukeGT/alohomora-service/issues), not to upstream.

## Licence

GNU General Public License, version 3 (`GPL-3.0-only`). See [`LICENSE`](LICENSE).

Copyright in the original code remains with the upstream authors named above.
Copyright in the modifications belongs to their authors, as recorded in the git history.

This program comes with no warranty, to the extent permitted by law.
