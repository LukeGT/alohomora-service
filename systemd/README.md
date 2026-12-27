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

`protocol-v2/` holds the units of the next version, which are not in use yet; see [its README](protocol-v2/README.md).

## Setup Instructions

The unit assumes user `ubuntu` with uid 1000. For any other user, edit `DBUS_SESSION_BUS_ADDRESS` in it first.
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

`alohomora-setup` creates the store when it pairs the first device. The service never starts with an empty store by itself: a client that finds its secret gone would create a new one. If the store is missing, incomplete or cannot be migrated, the service logs `The secret store is unavailable` with the reason and does not claim `org.freedesktop.secrets`, but keeps answering sudo approvals. See [Repairing a refused store](#repairing-a-refused-store).

### Moving an older store

Older installs kept the store in the user's home. `ALOHOMORA_MIGRATE_STORE_FROM` names that password store directory. If there is no store at the new location when the service starts, it copies the old one:

- It follows no symlinks. Databases, collections and secrets must be regular files and directories that only root can write to, the databases must open, every known collection must be there, and there must be at least one secret. Otherwise nothing is copied. Entries that are not part of a store are left out with a warning.
- The copy is renamed into place once it is complete, so an interrupted one starts again from scratch.
- The old store is left unchanged, and ignored from then on.

Check beforehand whether this will work, without changing anything:

```sh
sudo target/release/alohomora-setup --check-store-migration /home/ubuntu/.password-store
```

It prints the number of collections and secrets found, or the problem and exits with 1. While the old service is running the contents of the databases are not checked; stop it for a complete check. `--check-store DIR` checks the store in any password store directory by the same rules, whether or not there is already one at the new location.

Once the new version has proven itself, delete the old store: `sudo rm -r /home/ubuntu/.password-store/secret-service`.

To go back to an older version instead, stop the service, move the new `secret-service` directory aside, and restore the old binaries **and** the old unit. An older version creates an empty store wherever it finds none, so make sure the old store is still in place first. Secrets stored since the move are only in the new store.

### Repairing a refused store

A refused store is not damaged further: the service does not open it. Never delete any of it, and work on a copy. Changes that were interrupted by a crash do not cause a refusal; the service cleans them up and logs a warning.

1. Stop the service, set a copy aside and find the problem. `sudo` asks for the Linux password while the service is stopped.
   ```sh
   sudo systemctl stop alohomora-service
   sudo cp -a /var/lib/alohomora-service/password-store /var/lib/alohomora-service/password-store.damaged
   sudo /usr/local/lib/alohomora/alohomora-setup --check-store /var/lib/alohomora-service/password-store
   sudo ls -lR /var/lib/alohomora-service/password-store
   ```
2. Fix what the message names. Below, `<collection>` is a directory in `secret-service`.

   | Message | Meaning | Repair |
   | --- | --- | --- |
   | `it is owned by uid …`, `it is group- or world-writable` | Someone other than root could have changed it. | If you trust the contents, run the command in the message. For a directory above the store, correct only that directory. |
   | `it is not a real directory`, `it is not a regular file` | Something else, such as a symlink, is in its place. | Move it away and put the original back. |
   | `there is no store` | Nothing is at the new location, and no older store is configured. | Restore `secret-service` from a backup. |
   | `the collection … is missing` | The index names a collection whose directory is gone. | Restore that directory from a backup. Without one its secrets are lost: create the directory with mode 0700 and an empty index as below. |
   | `collections.redb: …` | The index of collections is missing or damaged. | Restore the file from a backup, or replace it as below. Collections then appear under their directory names, without aliases. |
   | `<collection>/attributes.redb: …` | The index of that collection is missing or damaged. The secrets themselves are in the `.gpg` files. | Restore the file from a backup, or replace it as below. |
   | `Resource temporarily unavailable` | Another process has the store open. | Stop it. |
   | `it has no secrets` | Only for an older store, or with `--check-store`: there is nothing in it. | Look for the real store. |

3. Run the check again, then `sudo systemctl start alohomora-service`.

Without a backup, a damaged index can be replaced by an empty one. This creates one in a scratch directory; press Ctrl-C when it shows the QR code:

```sh
sudo env ALOHOMORA_KEY_DIR=/root/alohomora-scratch /usr/local/lib/alohomora/alohomora-setup --name scratch
sudo install -m 0600 /root/alohomora-scratch/password-store/secret-service/collections.redb \
    /var/lib/alohomora-service/password-store/secret-service/<collection>/attributes.redb
```

The secrets keep their values but lose their labels and attributes, so programs no longer find them and may create new ones. Before starting such a program, give each secret its attributes back. The file name without `.gpg` is its id, which starts with the old label:

```sh
gdbus call --session --dest org.freedesktop.secrets \
    --object-path /org/freedesktop/secrets/collection/<collection>/<id> \
    --method org.freedesktop.DBus.Properties.Set \
    org.freedesktop.Secret.Item Attributes "<{'application': 'chrome'}>"
```
