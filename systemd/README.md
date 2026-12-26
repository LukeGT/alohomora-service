# Systemd Service and D-Bus Configuration

Alohomora requires root privileges to access `/var/lib/alohomora-service` and decrypt `local_key.bin` using `systemd-creds`, while serving D-Bus requests on the logged-in desktop user's session bus.

## Files

1. **`alohomora-service.service`**:
   - System-wide systemd unit (`/etc/systemd/system/alohomora-service.service`).
   - Runs as `User=root`.
   - Points `DBUS_SESSION_BUS_ADDRESS` to the user session bus socket (`unix:path=/run/user/1000/bus`).
   - Points `PASSWORD_STORE_DIR` at a root-only store (see [Secret store location](#secret-store-location)). `GNUPGHOME` and `HOME` are root-only (`/var/lib/alohomora-service`), since `gpg` run as root obeys the config in its home.
   - Runs `/usr/local/lib/alohomora/pass-secret-service`, and holds the sudo approval socket in `/run/alohomora`.
   - Leaves `ALOHOMORA_DOMAIN` unset so the default `alohomora.app` relay is used (do not set it to a custom domain, or the daemon stops polling the relay and phone approvals fail with 404). Pushes go to the relay (`https://alohomora.app/send-notification`); the local `alohomora-web` service is deprecated, so `ALOHOMORA_NOTIFICATION_URL` is not set. Configures the internal port and `ALOHOMORA_AUTH_TIMEOUT_SECS` (how long to wait for a phone approval, in seconds; default 60, valid 1-3600; the unit sets 3600).

2. **`dbus-session-local.conf`**:
   - D-Bus session configuration drop-in (`/etc/dbus-1/session-local.conf`).
   - By default, user session buses reject connections from UID 0 (`root`).
   - This file allows root to authenticate to the user session bus so `pass-secret-service` can acquire `org.freedesktop.secrets`.

`pass-secret-service.service` and `org.freedesktop.secrets.service` are the upstream project's user-service files. Alohomora does not use them, so do not install them.

## Setup Instructions

The unit assumes user `ubuntu` with uid 1000. For any other user, edit `DBUS_SESSION_BUS_ADDRESS` and `PASSWORD_STORE_DIR` in it first.
Step 1 replaces any `/etc/dbus-1/session-local.conf` you already have, so merge the files by hand if there is one.

1. Install the D-Bus session override:
   ```sh
   sudo cp systemd/dbus-session-local.conf /etc/dbus-1/session-local.conf
   systemctl --user reload dbus
   ```

2. Install and enable the systemd service:
   ```sh
   cargo build --release
   sudo pam/install.sh --service-only   # root-owned copies of the binaries and this unit; see pam/README.md
   sudo systemctl enable alohomora-service
   ```

3. Pair with your mobile device first using `alohomora-setup` before starting the service:
   ```sh
   sudo env ALOHOMORA_INTERNAL_PORT=19969 \
            /usr/local/lib/alohomora/alohomora-setup
   ```

4. Start `alohomora-service`:
   ```sh
   sudo systemctl start alohomora-service
   ```

## Secret store location

The store is `/var/lib/alohomora-service/password-store/secret-service`. Every directory on the way to it must be a real directory owned by root and not group- or world-writable, or the service refuses to open the store.

Older installs kept it in the user's home. `ALOHOMORA_MIGRATE_STORE_FROM` names that password store directory. When the service starts and there is no store at the new location yet, it:

1. copies the old `secret-service` directory without following symlinks. Databases, collections and secrets must be regular files and directories that only root can write to, otherwise nothing is migrated. Entries that are not part of a store are left behind with a warning.
2. compares each copy with the original, then renames the finished copy into place. An interrupted migration starts again from scratch.
3. renames the old directory to `secret-service.migrated`. It is no longer used; delete it once you are happy with the result.

Once there is a store at the new location, the old one is ignored.

If the old store is missing, the service refuses to start with an empty one, since the user could have moved the old one away. `install.sh` creates an empty store on a host without a `local_key.bin`. After `alohomora-setup --clear`, run it again, or create the directory yourself:

```sh
sudo install -d -m 0700 /var/lib/alohomora-service/{password-store,password-store/secret-service}
```

If the store cannot be migrated or opened, the service logs `The secret store is unavailable` with the reason and does not claim `org.freedesktop.secrets`, but keeps answering sudo approvals. Fix the problem and restart it.
