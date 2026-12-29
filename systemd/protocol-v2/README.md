# Units for Protocol v2

**Not in use yet, and nothing installs them.** The running daemon is `../alohomora-service.service`.

| File | What it is |
| --- | --- |
| `alohomora-core.service` | The root core: keys, store and requests. No network |
| `alohomora-core.socket` | The socket between the two. **`SocketUser=` decides who the core talks to** |
| `alohomora-sudo.socket` | Where sudo's helper asks the core. Only root can connect |
| `alohomora-programs.socket` | Where programs ask the core, through the go-between. **`SocketUser=` decides whose programs may ask.** It has to be set with a drop-in: root means nobody |
| `alohomora-programs@.service` | The go-between: it owns `org.freedesktop.secrets` on the session bus of the user with that number, and runs as that user |
| `alohomora-network.service` | The network process: its own user, no privileges, no access to the store |
| `alohomora.sysusers` | Creates that user |
| `test-units.sh` | Installs all of this with a dummy store and tests it. **Only for a throwaway virtual machine** named `alohomora-throwaway` |

- systemd keeps the sockets open, so either process can restart without the other. The network process ends when the core does, and connects again.
- **A sudo that waits for a phone survives a restart of the core.** Its helper asks again through the same socket. Because that starts the core, stopping only `alohomora-core.service` does not keep it stopped: stop its sockets too.
- **So does a program that waits for a secret**, because the go-between stays on the bus and asks again. Restarting the go-between itself fails the requests that are waiting.
- **To let the programs of user 1000 ask**: a drop-in for `alohomora-programs.socket` with `SocketUser=1000`, and `systemctl enable --now alohomora-programs@1000.service`. Nothing else may own the name on that bus, such as `gnome-keyring`. The session bus needs no policy for root any more.
- `../../pam/protocol-v2/` has the files for PAM and sudo.
- `ALOHOMORA_RELAY` is the relay's host name. The core names it in its proof and tells the network process, which has no setting of its own.
- `ALOHOMORA_LINK_HOST` is the host name in the QR code's link, which opens the app.
- **The `alohomora` command** talks to the core through `/run/alohomora/core.sock`, which only root can reach. `sudo alohomora setup` pairs the first phone, on which the user chooses the backup password. `alohomora --help` lists the rest. No command waits or needs a terminal, so an agent can run them.
- **After a setup, `alohomora status` warns if the user who ran it can use sudo without a password** (`NOPASSWD` or `!authenticate`). It says nothing if it finds nothing, which proves nothing: it does not look at other users, at other ways to become root such as the group `docker`, or at whether PAM is set up to ask Alohomora.
- `ALOHOMORA_APP_CERTIFICATE` is optional: SHA-256 of the app's signing certificate. Without it, pairing does not check who signed the app.
- `ALOHOMORA_REQUESTS_PER_MINUTE` and `ALOHOMORA_REQUEST_LIFETIME_SECONDS` are optional; `src/bin/alohomora_core.rs` describes them.
- The local key must be sealed with the name `local_key` (`systemd-creds encrypt --name=local_key`), or it does not unseal.
- `tests/protocol_v2_processes.rs` checks both sandboxes with `systemd-analyze security --offline`.
