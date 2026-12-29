# sudo and Protocol v2

**Not in use yet, and nothing installs these files.** The running set-up is one directory up.

| File | Where it goes |
| --- | --- |
| `sudo`, `sudo-i` | `/etc/pam.d/`. `sudo -i` has a file of its own, so both are needed |
| `sudoers` | `/etc/sudoers.d/`, mode 0440 |

Each sudo starts `/usr/local/lib/alohomora/alohomora-sudo`, which asks the root core through `/run/alohomora-sudo.sock`.

- **At a terminal**, one line says how it goes. Enter, a denial or any failure leads to the password.
- **Without a terminal**, sudo fails if no phone approves, and says why on its standard error.
- **`sudo -n`** waits like any other, for up to an hour, and never asks for a password.
- **Ctrl+C**, or the end of sudo for any other reason, cancels the request.
- **If Alohomora is restarted meanwhile**, the request goes on. If it is not back after 60 seconds, the request ends as if no phone had approved.

`test_sudo.py` tests all of this with the real sudo. **Only for a throwaway virtual machine** named `alohomora-throwaway`.
