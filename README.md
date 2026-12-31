# Alohomora

Alohomora is a Linux [Secret Service](https://specifications.freedesktop.org/secret-service-spec/latest/) (`org.freedesktop.secrets`) daemon that asks your phone to approve each request before it releases a secret.
It can also ask your phone to approve `sudo`.

> **Modified version.**
> This is a fork of [grimsteel/pass-secret-service](https://github.com/grimsteel/pass-secret-service), modified by [LukeGT](https://github.com/LukeGT) since 30 May 2026.
> It is not the upstream project and is not endorsed by its authors.
> See [Fork and credits](#fork-and-credits).

> **Status.**
> This is a personal project, built for one machine and still changing.
> The security model is being reworked, and there has been no independent audit.
> Read [Known limitations](#known-limitations) before using it.

## Approve sudo with your phone

For Ubuntu 24.04 or newer and Debian 13, on x86-64 and arm64. It works over SSH, and an AI agent can do it for you.

> **Not ready yet.** There is no release of this version, and the app is not published.

```sh
curl -fLO https://github.com/LukeGT/alohomora-service/releases/latest/download/alohomora_$(dpkg --print-architecture).deb
gh attestation verify alohomora_*.deb --repo LukeGT/alohomora-service    # who built it, if you have gh
sudo apt install ./alohomora_*.deb
sudo alohomora setup                 # prints a link. Open it on your phone, which then shows a code
sudo alohomora code 123456           # that code. The phone then lets you choose a backup password
sudo alohomora sudo on               # asks your phone: if you approve, sudo asks it from now on
```

- **Installing changes nothing about sudo.** Only `sudo on` does, and `sudo alohomora sudo off` takes it back. So does removing the package.
- **You cannot lock yourself out by switching it on.** If you don't approve it on your phone within 10 minutes, or it is cut short in any way, sudo goes back to exactly how it was. Until then, `sudo alohomora status` says how long the trial still runs and how to end it now.
- **"Deny and block" on your phone** refuses all requests of that user for 10 minutes. To end that at once, run `sudo alohomora unblock`, with your Linux password or the backup password. It also cancels what still waits.
- **Your Linux password still works**, and so does the backup password. If Alohomora itself breaks, only the Linux password does. `sudo on` tells you if you have none.
- **On most hosted servers, the first user needs no password for sudo.** `sudo on` changes that: from then on sudo asks your phone.
- **Every sudo is approved by itself.** `sudo on` stops if another setting would let sudo skip approval for a while after each command, and names the file and line. It also stops if it cannot be sure how your sudo reads one of its files.
- **Check who built it before you install it**, because installing runs its scripts as root. If you have no `gh`, you trust the download from GitHub.
- **If another package replaces sudo's files**, Alohomora puts its lines back. If it does not understand the new files, sudo goes back to how it was.
- **If you take the lines out by hand**, that switches sudo approval off, and nothing puts them back. `alohomora status` says so.
- **If Alohomora hangs while sudo waits**, Ctrl+C works, and after 20 seconds sudo asks for your password.
- **To update**, download and install it again. A sudo that waits for your phone carries on.
- Settings are in `/etc/alohomora.conf`. Removing the package leaves your secrets in `/var/lib/alohomora`.

**For agents**

- No command waits for the user or needs a terminal. The exception is any `sudo` once your user's sudo asks the phone: it waits for up to an hour.
- Give the user the link from `setup`, and nobody else. Ask for the 6 digits that the phone shows.
- `sudo alohomora status` says how far the pairing is. Exit code 0: done, 1: failed, 2: waiting, 3: nothing started.
- After "Deny and block" on the phone, requests of that user are refused for 10 minutes. `sudo alohomora unblock` ends that at once. `sudo` asks for a password for it, so the user has to run it.
- `sudo alohomora doctor` says what works. Exit code 0: everything, 1: something is wrong, 2: sudo is on trial, 3: not finished.
- Don't choose `--without-linux-password` for the user. Say what it means, and ask.

**Copies of a machine.** Copy a server before `alohomora setup`, not after. A copy with another machine ID or TPM cannot open the store, and says so: move `/var/lib/alohomora` away there, and set it up again. A copy with the same machine ID has the same keys, and your phone cannot tell the two apart.

**Containers are not supported.** In most, `setup` says that it cannot lock its memory, and does nothing. With `CAP_IPC_LOCK` it can run, but systemd may leave out parts of the daemon's sandbox there. Use the host or a virtual machine.

**Without a TPM**, which most hosted servers lack, everything works. But whoever copies the disk can read the names of your secrets, though not the secrets, and can pose as this machine to your phone. `setup` says so.

## How it works

There are three parts:

- **The daemon** (this repository, in Rust) serves the Secret Service API on the user's D-Bus session bus, stores the secrets, and holds each request until it is approved or times out.
- **The Android app** shows what is asking and what for, and lets you approve it. It will be published separately as `alohomora-app`, under Apache-2.0.
- **The relay** passes requests and responses between the daemon and the app, and sends the push notifications. The default is `https://alohomora.app`. Its code will be published separately as `alohomora-web-service`, under Apache-2.0.

Applications such as Chrome and `secret-tool` use the standard Secret Service API and need no changes, apart from the cases in [Unlocking and prompts](#unlocking-and-prompts).

Secrets are encrypted with `gpg` (symmetric AES-256) and stored in `secret-service/` inside the password store directory.
The layout comes from [`pass`](https://www.passwordstore.org/), but the files are not encrypted to your `pass` GPG key, so `pass` cannot read them.
Secret labels and attributes are **not** encrypted.
The daemon's own key is stored encrypted by `systemd-creds`.

The repository builds these programs:

| Binary | Purpose |
| --- | --- |
| `pass-secret-service` | The daemon. It still has the upstream name. |
| `alohomora-setup` | Pairs a phone or other device. |
| `alohomora-local-device` | Registers a password-protected local device for emergencies. |
| `alohomora-unlock` | Approves a waiting request with that local device. |
| `alohomora-sudo-approve` | Used by the `sudo` PAM helper. Not run by hand. |
| `alohomora`, `alohomora-core`, `alohomora-network`, `alohomora-programs` | The next version, see [`systemd/protocol-v2`](systemd/protocol-v2/README.md). |

## Known limitations

- **The phone approves requests; it does not protect secrets from someone who controls the host.** Do not rely on Alohomora against an attacker with root access.
- **The relay can read request details.** An approval request names the requesting process, its command line and the secrets it asks for. These are not end-to-end encrypted.
- **The app and the relay are not published yet.** Until they are, the only approver you can set up from public code is the [local device](#local-device-for-emergencies).
- **The systemd unit assumes user `ubuntu` with uid 1000.** Edit `DBUS_SESSION_BUS_ADDRESS` in [`systemd/alohomora-service.service`](systemd/alohomora-service.service) for any other user before installing it. One daemon serves one user.
- **The `sudo` integration assumes Debian or Ubuntu, and user `ubuntu`.** The PAM file includes Debian's `common-auth` files, and the sudoers file names `ubuntu`. See the warning below.
- **The daemon runs as root**, on a system with systemd. It is not a normal per-user session service.
- `secret-tool clear` does not work.
- Error names on D-Bus still start with `me.grimsteel.PassSecretService`.

## Requirements

- Linux with systemd, including `systemd-creds`
- A D-Bus session bus for the user
- `gpg` (GnuPG 2). The `pass` program itself is not needed.
- To build: a stable Rust toolchain and a C compiler

CI tests on Ubuntu 24.04, on x86-64 and arm64.

## Build and test

```sh
git clone --recurse-submodules https://github.com/LukeGT/alohomora-service.git
cd alohomora-service
cargo build --release
```

The binaries are written to `target/release/`.

These are the checks CI runs:

```sh
cargo test --all-targets
cargo clippy --all-targets
cargo fmt --check
shellcheck pam/*.sh pam/sudo-alohomora-auth
```

The Secret Service tests need `dbus-daemon`, `gpg`, `gpgconf` and `secret-tool` on the `PATH`, and are skipped without them.
The tests of Protocol v2 against the real relay are ignored by default: see `src/network/relay/tests/mod.rs`.
Those with programs also need Python with `secretstorage`, and the one with a real browser is ignored: see `src/network/relay/tests/programs.rs`.

## Install

There are no prebuilt releases or distribution packages of Alohomora.
The `pass-secret-service` packages in the AUR install the upstream project, not this one.

1. Build it, and edit the systemd unit if your user is not `ubuntu` with uid 1000.
2. Follow [`systemd/README.md`](systemd/README.md) to let root connect to the user's session bus, install the service, pair a device and start it. This uses `pam/install.sh --service-only`, which leaves `sudo` alone.
3. Optionally, add `sudo` approval. Read the warning first.

Only one program can own `org.freedesktop.secrets`, so stop any other provider, such as GNOME Keyring or KWallet.

### Warning: `pam/install.sh` can lock you out of `sudo`

> [!WARNING]
> Without `--service-only`, `pam/install.sh` **replaces `/etc/pam.d/sudo` and `/etc/sudoers.d/90-cloud-init-users`**.
> The new sudoers file gives `sudo` to the user `ubuntu` only, and requires a password or a phone approval.
> You can lose `sudo` access if:
>
> - your user is not `ubuntu` and got its rights from that sudoers file
> - your user has no password and phone approval fails
> - your system has no `/etc/pam.d/common-auth` (anything not based on Debian)
>
> Before running it, read the script and the files it installs, edit them for your system, and set a password for your user.
> Keep a separate root shell open until you have tested `sudo` in a new terminal.

The script saves the original files with the suffix `.orig`, and `sudo ./pam/uninstall.sh` restores them.
See [`pam/README.md`](pam/README.md) for details.

## Configuration

Set these environment variables in the systemd unit.
Give `alohomora-setup` the same values.
A paired phone keeps the domain and port it was paired with, so pair it again after changing those.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ALOHOMORA_AUTH_TIMEOUT_SECS` | `60` | How long to wait for an approval, in seconds, from 1 to 3600. The supplied unit sets 3600. |
| `ALOHOMORA_KEY_DIR` | `/var/lib/alohomora-service` | Where keys and device registrations are kept. |
| `ALOHOMORA_WEB_SERVICE_URL` | `https://alohomora.app` | Base URL of the relay. |
| `ALOHOMORA_NOTIFICATION_URL` | `<ALOHOMORA_WEB_SERVICE_URL>/send-notification` | Where push notification requests are sent. |
| `ALOHOMORA_RELAY` | on if `ALOHOMORA_DOMAIN` is `alohomora.app`, otherwise off | `true` or `1` collects responses from the relay. Any other value turns that off, and the phone must then reach the daemon directly. |
| `ALOHOMORA_DOMAIN` | `alohomora.app` | Host name the phone sends responses to. |
| `ALOHOMORA_EXTERNAL_PORT` | `443` | Port the phone sends responses to. |
| `ALOHOMORA_INTERNAL_PORT` | `19969` | Port the daemon's HTTP server listens on. |
| `ALOHOMORA_BIND_ADDRESS` | `127.0.0.1` with the relay, otherwise `0.0.0.0` | IP address the daemon's HTTP server listens on. See [Listening address](#listening-address). |
| `ALOHOMORA_SERVICE_NAME` | asks during setup | Name shown on the phone for this host. Used only when the host's identity is first created; `alohomora-setup --name` overrides it. |

An invalid port, bind address or timeout stops the daemon from starting.

The daemon also reads `PASSWORD_STORE_DIR` (default `password-store` in `ALOHOMORA_KEY_DIR`; see [Secret store location](systemd/README.md#secret-store-location)), `PASSWORD_STORE_GPG_OPTS`, `PASSWORD_STORE_UMASK` and `RUST_LOG`.

If the daemon logs `The secret store is unavailable`, see [Repairing a refused store](systemd/README.md#repairing-a-refused-store).

### Listening address

The daemon's HTTP server is plain HTTP, so its default address depends on how phone responses arrive:

- **With the relay**, it listens on `127.0.0.1`. The daemon fetches responses from the relay itself, so only local tools such as `alohomora-unlock` connect.
- **Without the relay**, it listens on `0.0.0.0`, because the phone's HTTPS requests arrive through a TLS proxy that may be on another host. If the proxy runs on this host, set `ALOHOMORA_BIND_ADDRESS=127.0.0.1`. Otherwise, use your firewall to let only the proxy reach the port. `alohomora-setup` uses the same address in this mode, so set it there too.

The local tools connect to `127.0.0.1` by default. If you bind to an address that does not include it, pass them `--server`.

## Usage

```
Usage: pass-secret-service [-d <path>] [-f] [-n] [-V] [--log-level <log-level>] [<command>] [<args>]
```

| Option | Meaning |
| --- | --- |
| `-d`, `--path` | Location of the password store. Overrides `PASSWORD_STORE_DIR`. |
| `-n`, `--notify-on-access` | Send a desktop notification each time a secret is read, with its label and the program, PID and UID that read it. |
| `-f`, `--forget-password-on-lock` | Inherited from upstream. It clears cached `pass` GPG key passwords, which this fork does not use. |
| `--log-level` | Log level, in `env_logger` syntax. `RUST_LOG` overrides it. |
| `-V`, `--version` | Print the version. |

The command is `run-service` (the default) or `last-accessor`.

### Unlocking and prompts

Reading a secret needs a phone approval, which can take far longer than the 25 second timeout libsecret (GDBus) applies to a single D-Bus method call. Items and collections are therefore reported as locked and approval goes through the standard Secret Service prompt flow:

1. `SearchItems` lists matching items as locked.
2. `Unlock(objects)` returns a prompt object (`/org/freedesktop/secrets/prompt/<id>`) without waiting.
3. `Prompt.Prompt(window_id)` replies immediately; the approval request is sent once that reply is on the wire. Only the D-Bus connection that called `Unlock` may use the prompt, and each prompt can only be started once (one push per prompt). A prompt that is never started is removed after 60 seconds, and a client may have at most 8 outstanding prompts.
4. `Prompt.Completed(dismissed, ao)` is emitted when the request is approved (`dismissed = false`) or when it fails (`dismissed = true`, empty result): it times out after `ALOHOMORA_AUTH_TIMEOUT_SECS`, or immediately if no device could be notified. There is no explicit deny: declining on the phone just lets the request time out. `Prompt.Dismiss` cancels the pending request, and so does the client disconnecting (for example, pressing Enter in the sudo hook to use a password instead).
5. An approval becomes a **single-use grant** for that connection's unique name and the approved objects. A collection grant covers its items, so `Unlock(item)` after `Unlock(collection)` returns without another prompt. The first `GetSecrets`, `Item.GetSecret`, `CreateItem` or `SetSecret` covered by the grant consumes it; the next read needs a new approval. A grant that nobody claims is discarded after 10 seconds. Grants are also dropped when their client disconnects, and any `Lock` call (from any client) on an overlapping item or collection revokes them.

`Item.Locked` and `Collection.Locked` are `true` by default. They are `false` only while some connection holds an unclaimed grant for the object, because property getters cannot tell who is asking. `SearchItems` reports items as unlocked only for the caller holding the grant.

What this means for clients:

- libsecret (`secret-tool lookup`/`store`, Chrome) unlocks automatically, with no 25 second limit on approval.
- `secret-tool search` without `--unlock` lists only the attributes of locked items, not their secrets.
- Clients that check `Locked` themselves must call `Unlock` first. Python `secretstorage`, for example, raises `LockedException` from `Item.get_secret()` and `Collection.create_item()` unless the item or collection was unlocked (as the `keyring` package does) just before.
- Clients that skip `Unlock` and call `GetSecrets`/`GetSecret`/`CreateItem`/`SetSecret` directly still work: the call blocks until the phone approval arrives, so it is limited by the client's method-call timeout (25 seconds for libsecret). The pending request is cancelled if the client disconnects.
- Deleting an item or collection (`Item.Delete`, `Collection.Delete`) always needs its own phone approval, which an unlock grant never satisfies; a denied or timed-out approval fails with `AccessDenied` and nothing is removed. `secret-tool clear` does not work, because it deletes items found via `SearchItems`, which returns them locked and does not ask the phone.

### Last program to read a secret

The daemon remembers, in memory only, which program last read each secret.
Run this as the desktop user, with the secret's ID from `secret-tool search`:

```sh
/usr/local/lib/alohomora/pass-secret-service last-accessor <id> [-C <collection>] [-A <alias>]
```

Without `-C` or `-A` it looks in the `default` collection.

## Local device for emergencies

If your phone is unavailable, you can approve requests with a password-protected *local device*.
It uses the same protocol as the Android app, but runs on the host and is reached over loopback HTTP instead of a push notification.
`pam/install.sh` installs the commands below in `/usr/local/lib/alohomora`, and they must run as root to reach the key directory.

### Registering

An existing device must approve the registration, unless this is the first device.

1. Run `alohomora-setup`; once an existing device has approved, it prints the QR code and a ready-to-paste `alohomora-local-device register ...` command (terminal only, never logged; it contains the short-lived pairing token) and waits for a registration.
2. In another terminal on the same host (with access to the key directory), paste that command, i.e.:

   ```sh
   alohomora-local-device register --setup '<setup URL or token>' --server http://127.0.0.1:19969   # --setup can also be piped on stdin
   ```

   You are prompted twice for an unlock password (min. 12 characters). A key pair is generated, the public key is registered with the name "Local Terminal Unlock" via the normal `POST /alohomora/register` route on the setup server, and the encrypted private key is stored.

   In relay mode the setup server binds a random free loopback port (the command printed by `alohomora-setup` already carries it), so the running service can stay up and keep approving `sudo` while you register. Without the relay it uses the internal port so a phone can reach it.

### Approving a request

While a request is waiting, run:

```sh
alohomora-unlock
```

Enter the password.
Options: `--device-uuid`, `--server`, and `--wait <seconds>` (default 30), which is how long to wait for a request to appear.

### Storage and security

The device is stored under the key directory:

```
device-keys/local/<device uuid>/enc_device_registration.json   # used by the daemon
device-keys/local/<device uuid>/enc_secret_key.bin             # used by the daemon
device-keys/local/<device uuid>/private_key.enc.json           # used by alohomora-unlock, mode 0600
```

`private_key.enc.json` holds the device's private key, encrypted with AES-256-GCM using a key derived from the password with Argon2id (64 MiB, 3 passes, by default).

- Treat the password like a root credential. Anyone who can read the key directory and knows the password can approve requests, and a weak password can be guessed offline.
- Approvals from a local device are logged with the device, the requesting user and the process. No secrets are logged.

## Fork and credits

Alohomora is a modified version of [pass-secret-service](https://github.com/grimsteel/pass-secret-service) by Siddhant Kameswar ([grimsteel](https://github.com/grimsteel)), who wrote the original Secret Service implementation that this project is built on.
Jalil David Salamé Messina, Timothy Johnson, Kal42, Jaakko Sirén and l5y also contributed to the upstream code included here.

The fork was made on 30 May 2026 from upstream commit [`c781717`](https://github.com/grimsteel/pass-secret-service/commit/c781717), shortly after upstream version 0.7.0.
All changes since then are part of this fork, and the git history records the author and date of each one.
The main changes are:

- approval of secret reads, writes and deletions, and of `sudo`, from a paired device
- symmetric encryption in place of encryption to the user's `pass` GPG key
- running as a root system service instead of a user service
- the setup, local device and `sudo` programs

Version tags up to `v0.7.0` are upstream's.
The next version also contains certificate chains for tests, from Google's [android/keyattestation](https://github.com/android/keyattestation), under Apache-2.0.

Please report problems with this fork [here](https://github.com/LukeGT/alohomora-service/issues), not to upstream.

## Licence

GNU General Public License, version 3. See [`LICENSE`](LICENSE).

Copyright in the original code remains with the upstream authors named above.
Copyright in the modifications belongs to their authors, as recorded in the git history.

This program comes with no warranty, to the extent permitted by law.
