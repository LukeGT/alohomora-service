# Units for Protocol v2

The package `alohomora` installs these (`packaging/build-deb.sh`). The older daemon has `../alohomora-service.service`.

**To add a unit**, put it here. The package takes every `.service`, `.socket` and `.timer`, and enables those with an `[Install]` section. Give it `ConditionPathExists=/var/lib/alohomora/current/store`, so that it waits for `alohomora setup`. That starts the core, so whatever has to run then belongs in the core's `Wants=`. An upgrade restarts the core and the network process and nothing else: see `packaging/postinst`.

| File | What it is |
| --- | --- |
| `alohomora-core.service` | The root core: keys, store and requests. No network |
| `alohomora-core.socket` | The socket between the two. **`SocketUser=` decides who the core talks to** |
| `alohomora-sudo.socket` | Where sudo's helper asks the core. Only root can connect |
| `alohomora-network.service` | The network process: its own user, no privileges, no access to the store |
| `alohomora.sysusers` | Creates that user |
| `alohomora-undo.service`, `alohomora-undo.timer` | Put sudo back after a trial that nobody confirmed, or that a power cut ended |

- systemd keeps the sockets open, so either process can restart without the other. The network process ends when the core does, and connects again.
- **A sudo that waits for a phone survives a restart of the core.** Its helper asks again through the same socket. Because that starts the core, stopping only `alohomora-core.service` does not keep it stopped: stop both sockets too.
- `../../pam/protocol-v2/` has the files for PAM and sudo.
- **The settings** are in `/etc/alohomora.conf`, which explains them. The defaults are in `alohomora-core.service`. The core tells the network process which relay to use.
- **The `alohomora` command** talks to the core through `/run/alohomora/core.sock`, which only root can reach. `sudo alohomora setup` pairs the first phone, on which the user chooses the backup password. `alohomora --help` lists the rest. No command waits or needs a terminal, so an agent can run them.
- `alohomora setup` makes the store and the local key, sealed with the name `local_key` (`src/tool/store.rs`).
- `tests/protocol_v2_processes.rs` checks both sandboxes with `systemd-analyze security --offline`., and `tests/vm/test-units.sh` in a virtual machine.
