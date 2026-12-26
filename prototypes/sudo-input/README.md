# PROTOTYPE: what can the phone show about a sudo call?

Throw-away code for [AGT-362](https://linear.app/lukegt/issue/AGT-362). Never install it. The service's build and CI do not include it.

It runs a real sudo-rs with a real `pam_exec` in a throwaway VM. A helper writes down what it reads while PAM waits, a probe writes down what sudo then ran, and the tests compare the two.

| File | Purpose |
| --- | --- |
| `src/inspect.rs`, `src/cli.rs` | Read a sudo process through `/proc`; repeat sudo-rs's option parsing |
| `src/bin/inspect.rs` | The `pam_exec` helper: report, wait, check again, answer |
| `src/bin/probe.rs` | The command that sudo runs in the tests |
| `native/pam_pin_stdin.c` | PAM module that freezes standard input inside sudo |
| `native/approval_plugin.c` | Approval plugin for sudo.ws, for comparison. sudo-rs has no plugins |
| `vm/run_tests.py` | All cases. Refuses to run outside the VM |

## Running it

Needs `/dev/kvm`, about 2 GB of disk and no root. Everything stays under `~/.cache/alohomora-oss/agt-362` (or `$PROTO_WORK`). QEMU is unpacked there, not installed. SSH listens on `127.0.0.1:2262`.

```bash
vm/vm.sh setup     # download QEMU and the Ubuntu 26.04 image
vm/vm.sh start
vm/deploy.sh       # build and copy into the VM
vm/vm.sh ssh root /root/proto/vm/run_tests.py          # everything, or name groups: reads races pinned ...
vm/vm.sh stop
```

`ok` on a `[race]` line means the result was as predicted. "hostile version ran=True" means that the attack **worked**. `[info]`, `[ops]` and `[time]` lines record observations and cannot fail.

The findings are in a comment on AGT-362.
