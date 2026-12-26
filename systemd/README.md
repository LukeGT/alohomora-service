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

`alohomora-setup` creates the store when it pairs the first device. The service never starts with an empty store by itself: a client that finds its secret gone would create a new one. If the store is missing, incomplete or cannot be migrated, the service logs `The secret store is unavailable` with the reason and does not claim `org.freedesktop.secrets`, but keeps answering sudo approvals. Fix the problem and restart it.

### Moving an older store

Older installs kept the store in the user's home. `ALOHOMORA_MIGRATE_STORE_FROM` names that password store directory. If there is no store at the new location when the service starts, it copies the old one:

- It follows no symlinks. Databases, collections and secrets must be regular files and directories that only root can write to, the databases must open, every known collection must be there, and there must be at least one secret. Otherwise nothing is copied. Entries that are not part of a store are left out with a warning.
- The copy is renamed into place once it is complete, so an interrupted one starts again from scratch.
- The old store is left unchanged, and ignored from then on.

Check beforehand whether this will work, without changing anything:

```sh
sudo target/release/alohomora-setup --check-store-migration /home/ubuntu/.password-store
```

It prints the number of collections and secrets found, or the problem and exits with 1. While the old service is running the contents of the databases are not checked; stop it for a complete check.

Once the new version has proven itself, delete the old store: `sudo rm -r /home/ubuntu/.password-store/secret-service`.

To go back to an older version instead, stop the service, move the new `secret-service` directory aside, and restore the old binaries **and** the old unit. An older version creates an empty store wherever it finds none, so make sure the old store is still in place first. Secrets stored since the move are only in the new store.
