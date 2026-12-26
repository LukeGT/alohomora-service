#!/bin/bash
# The throwaway VM: vm.sh setup | start | ssh USER CMD... | stop. Needs no root, only /dev/kvm.
set -euo pipefail
work=${PROTO_WORK:-$HOME/.cache/alohomora-oss/agt-362}
qemu=$work/qemu
libs=$qemu/usr/lib/x86_64-linux-gnu
image=ubuntu-26.04-minimal-cloudimg-amd64.img
url=https://cloud-images.ubuntu.com/minimal/releases/resolute/release

setup() {
    mkdir -p "$work"/{debs,qemu,img,seed}
    chmod 700 "$work"
    # Unpacked, not installed.
    (cd "$work/debs" && apt-get download qemu-system-x86 qemu-system-common qemu-system-data qemu-utils \
        seabios ipxe-qemu libpmem1 libfdt1 librdmacm1t64 libslirp0 libndctl6 libdaxctl1 libibverbs1)
    for deb in "$work"/debs/*.deb; do dpkg-deb -x "$deb" "$qemu"; done
    curl -fsS -o "$work/img/$image" "$url/$image"
    curl -fsS "$url/SHA256SUMS" | grep -F "*$image" | (cd "$work/img" && sha256sum -c -)
    [ -f "$work/id" ] || ssh-keygen -q -t ed25519 -N '' -C prototype -f "$work/id"
    LD_LIBRARY_PATH=$libs "$qemu/usr/bin/qemu-img" create -q -f qcow2 -b "$work/img/$image" -F qcow2 "$work/img/vm.qcow2" 12G
    printf 'instance-id: sudoproto\nlocal-hostname: sudoproto\n' > "$work/seed/meta-data"
    cat > "$work/seed/user-data" <<EOF
#cloud-config
disable_root: false
ssh_authorized_keys: ["$(cat "$work/id.pub")"]
users:
  - name: tester
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$work/id.pub")"]
EOF
}

start() {
    LD_LIBRARY_PATH=$libs "$qemu/usr/bin/qemu-system-x86_64" -enable-kvm -cpu host -m 3072 -smp 4 \
        -display none -daemonize -pidfile "$work/vm.pid" -serial "file:$work/serial.log" \
        -L "$qemu/usr/share/seabios" -L "$qemu/usr/share/qemu" \
        -drive "file=$work/img/vm.qcow2,if=virtio,format=qcow2" \
        -drive "file.driver=vvfat,file.dir=$work/seed,file.label=CIDATA,format=raw,if=virtio,readonly=on" \
        -netdev user,id=n,hostfwd=tcp:127.0.0.1:2262-:22 -device virtio-net-pci,netdev=n,romfile=
    for _ in $(seq 60); do
        if vm_ssh root cloud-init status --wait; then return; fi
        sleep 2
    done
    echo "the VM did not come up, see $work/serial.log" >&2
    return 1
}

vm_ssh() {
    local user=$1
    shift
    ssh -q -F /dev/null -i "$work/id" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o IdentitiesOnly=yes -p 2262 "$user@127.0.0.1" "$@"
}

case "${1:-}" in
    setup) setup ;;
    start) start ;;
    ssh) shift && vm_ssh "$@" ;;
    stop) vm_ssh root poweroff ;;
    *) echo "usage: $0 setup | start | ssh USER CMD... | stop" >&2 && exit 2 ;;
esac
