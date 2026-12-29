# Units for Protocol v2

**Not in use yet, and nothing installs them.** The running daemon is `../alohomora-service.service`.

| File | What it is |
| --- | --- |
| `alohomora-core.service` | The root core: keys, store and requests. No network |
| `alohomora-core.socket` | The socket between the two. **`SocketUser=` decides who the core talks to** |
| `alohomora-sudo.socket` | Where sudo's helper asks the core. Only root can connect |
| `alohomora-network.service` | The network process: its own user, no privileges, no access to the store |
| `alohomora.sysusers` | Creates that user |
| `test-units.sh` | Installs all of this with a dummy store and tests it. **Only for a throwaway virtual machine** named `alohomora-throwaway` |

- systemd keeps the sockets open, so either process can restart without the other. The network process ends when the core does, and connects again.
- **A sudo that waits for a phone survives a restart of the core.** Its helper asks again through the same socket. Because that starts the core, stopping only `alohomora-core.service` does not keep it stopped: stop both sockets too.
- `../../pam/protocol-v2/` has the files for PAM and sudo.
- `ALOHOMORA_RELAY` is the relay's host name. The core names it in its proof and tells the network process, which has no setting of its own.
- `ALOHOMORA_REQUESTS_PER_MINUTE` and `ALOHOMORA_REQUEST_LIFETIME_SECONDS` are optional; `src/bin/alohomora_core.rs` describes them.
- The local key must be sealed with the name `local_key` (`systemd-creds encrypt --name=local_key`), or it does not unseal.
- `tests/protocol_v2_processes.rs` checks both sandboxes with `systemd-analyze security --offline`.
