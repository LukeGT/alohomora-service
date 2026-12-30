# Units for Protocol v2

The package `alohomora` installs these (`packaging/build-deb.sh`). The older daemon has `../alohomora-service.service`.

**To add a unit**, put it here. The package takes every `.service`, `.socket`, `.timer` and `.path`, and enables those with an `[Install]` section. Give it `ConditionPathExists=/var/lib/alohomora/current/store`, so that it waits for `alohomora setup`. That starts the core, so whatever has to run then belongs in the core's `Wants=`. An upgrade restarts the core, the network process and the go-between, and nothing else: see `packaging/postinst`. The program that a unit starts belongs in `/usr/lib/alohomora`, and the package finds it there by itself. A template is not enabled: whoever makes an instance of it does that.

**Whose programs may ask** is chosen by `alohomora programs on [--user NAME]`. The first `alohomora setup` does it for whoever ran it with sudo, unless the bus would start another keyring. It writes the drop-in with `SocketUser=` and enables `alohomora-programs@UID.service`. It also keeps gnome-keyring from taking `org.freedesktop.secrets` while the go-between is away, for this user only: with files for the same names in `~/.local/share/dbus-1/services`, and with `ConditionUser=` drop-ins in `/etc/systemd/user`. `alohomora programs off` and the removal of the package take all of that back.

| File | What it is |
| --- | --- |
| `alohomora-core.service` | The root core: keys, store and requests. No network |
| `alohomora-core.socket` | The socket between the two. **`SocketUser=` decides who the core talks to** |
| `alohomora-sudo.socket` | Where sudo's helper asks the core. Only root can connect |
| `alohomora-programs.socket` | Where programs ask the core, through the go-between. **`SocketUser=` decides whose programs may ask.** It has to be set with a drop-in: root means nobody |
| `alohomora-programs@.service` | The go-between: it owns `org.freedesktop.secrets` on the session bus of the user with that number, and runs as that user |
| `alohomora-network.service` | The network process: its own user, no privileges, no access to the store |
| `alohomora.sysusers` | Creates that user |
| `alohomora-undo.service`, `alohomora-undo.timer` | Put sudo back after a trial that nobody confirmed, or that a power cut ended |
| `alohomora-check.path`, `alohomora-check.service` | When somebody changed sudo's PAM files by hand: put sudo back as it was before, and never Alohomora's lines. After a package, dpkg's trigger puts them back |

- systemd keeps the sockets open, so either process can restart without the other. The network process ends when the core does, and connects again.
- **A sudo that waits for a phone survives a restart of the core.** Its helper asks again through the same socket. Because that starts the core, stopping only `alohomora-core.service` does not keep it stopped: stop its sockets too.
- **So does a program that waits for a secret**, because the go-between stays on the bus and asks again. Restarting the go-between itself, as every upgrade does, ends the requests that are waiting, and the programs get an error. For that, it says that what they wanted to unlock is unlocked, because libsecret finds "nothing" if a prompt is dismissed. Nothing is approved by that: the next use fails or asks the phone. If it is killed, a program that uses libsecret may wait forever.
- Nothing else may own `org.freedesktop.secrets` on that user's bus, such as `gnome-keyring`. The session bus needs no policy for root any more.
- `../../pam/protocol-v2/` has the files for PAM and sudo.
- **The settings** are in `/etc/alohomora.conf`, which explains them. The defaults are in `alohomora-core.service`. The core tells the network process which relay to use.
- **The `alohomora` command** talks to the core through `/run/alohomora/core.sock`, which only root can reach. `sudo alohomora setup` pairs the first phone, on which the user chooses the backup password. `alohomora --help` lists the rest. No command waits or needs a terminal, so an agent can run them.
- `alohomora setup` makes the store and the local key, sealed with the name `local_key` (`src/tool/store.rs`).
- `tests/protocol_v2_processes.rs` checks both sandboxes with `systemd-analyze security --offline`, and `tests/vm/test-units.sh` in a virtual machine.
