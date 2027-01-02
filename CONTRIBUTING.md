# Contributing to Alohomora (`alohomora-service`)

Thank you for your interest in contributing.

## Prerequisites

- Stable Rust toolchain (`rustfmt` and `clippy` components)
- C compiler
- `dbus-daemon`, `secret-tool`, and `shellcheck` for full local verification
- Git submodules initialized (`git submodule update --init --recursive`)

## Build and test

```sh
cargo build
cargo test --all-targets
cargo clippy --all-targets
cargo fmt --check
shellcheck pam/*.sh pam/sudo-alohomora-auth packaging/*.sh \
  packaging/postinst packaging/prerm packaging/postrm tests/vm/*.sh
```

To build the `.deb` package:

```sh
packaging/build-deb.sh
```

## Protocol changes

Wire messages shared between the host daemon and the Android app are defined in [`alohomora-protocol`](https://github.com/LukeGT/alohomora-protocol), included here as the `protocol/` git submodule.
The protocol has no version negotiation:

- Make schema changes in `alohomora-protocol` first and update its test vectors.
- Release readers before writers when adding new fields.

## Pull requests

- Keep PRs focused and well-tested; CI checks (`test`, `lint`, and `package`) must pass.
- Do not commit secrets, private keys, or personal host configuration.
- For security vulnerabilities, follow [`SECURITY.md`](SECURITY.md) instead of opening a public issue or PR.

## Licence

This repository is licensed under the **GNU General Public License, version 3** (`GPL-3.0-only`).
By contributing, you agree that your contributions will be licensed under GPL-3.0.
See [`LICENSE`](LICENSE).
