# sudo and Protocol v2

**Not in use yet, and nothing installs these files.** The running set-up is one directory up.

| File | Where it goes |
| --- | --- |
| `sudo`, `sudo-i` | `/etc/pam.d/`. `sudo -i` has a file of its own, so both are needed |
| `sudoers` | `/etc/sudoers.d/`, mode 0440 |

Each sudo starts `/usr/local/lib/alohomora/alohomora-sudo`, which asks the root core through `/run/alohomora-sudo.sock`.

- **At a terminal**, one line says how it goes. Enter, a denial or any failure leads to a password prompt.
- **That prompt accepts the Linux password or the backup password** of Alohomora, so it also works for an account without a password, and if every phone is lost. The backup password needs the daemon. **It also opens the secrets, so type the Linux password if you have one.** After 5 wrong passwords in 10 minutes, only the Linux password works for that user.
- **Without a terminal**, sudo fails if no phone approves, and says why on its standard error.
- **`sudo -n`** waits like any other, for up to an hour, and never asks for a password.
- **Ctrl+C**, or the end of sudo for any other reason, cancels the request.
- **If Alohomora is restarted meanwhile**, the request goes on. If it is not back after 60 seconds, the request ends as if no phone had approved.

> [!WARNING]
> **Approving a program or script that a user can change means trusting that user**, and everything that runs as that user. The phone warns "can change after you approve". Alohomora looks again when the approval arrives, and refuses if a file that will run has changed. That catches accidents. It does not stop somebody who tries, who can stop sudo after that check, change the file, and let sudo go on.

**The phone shows the path of a command only if it is proven that nobody but root can change what is there**, or anything on the way to it. Otherwise it shows the name as it was typed, with the same warning. sudo has found its command before Alohomora is asked, and does not tell which file that is.

`test_sudo.py` tests all of this with the real sudo. **Only for a throwaway virtual machine** named `alohomora-throwaway`.
