#!/bin/bash
# Builds the prototype and copies it into the running VM. Touches nothing on this host.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=${PROTO_WORK:-$HOME/.cache/alohomora-oss/agt-362}
export CARGO_TARGET_DIR=$work/target
cargo=$(command -v cargo || echo "$HOME/.cargo/bin/cargo")
"$cargo" build --release --manifest-path "$here/Cargo.toml"
cc -shared -fPIC -O2 -Wall -Wextra -o "$work/pam_pin_stdin.so" "$here/native/pam_pin_stdin.c"
cc -shared -fPIC -O2 -Wall -Wextra -o "$work/approval_plugin.so" "$here/native/approval_plugin.c"
tar -C "$work" -cf - pam_pin_stdin.so approval_plugin.so | "$here/vm/vm.sh" ssh root 'tar -C /usr/local/lib --no-same-owner -xf - && chmod 644 /usr/local/lib/*.so'
tar -C "$CARGO_TARGET_DIR/release" -cf - inspect probe | "$here/vm/vm.sh" ssh root 'tar -C /usr/local/bin --no-same-owner -xf - && chmod 755 /usr/local/bin/*'
tar -C "$here" -cf - vm/run_tests.py native | "$here/vm/vm.sh" ssh root 'mkdir -p /root/proto && tar -C /root/proto --no-same-owner -xf -'
