#!/bin/bash
# boot the virtio test unikernel under QEMU/TCG; $1 = MB of RAM, $2 = host SOCKS port
exec qemu-system-x86_64 -pidfile "$PWD/qemu-$1.pid" -cpu Westmere -m "$1" -nodefaults -machine acpi=off -display none -serial stdio \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$2-:9050 -device virtio-net-pci,netdev=n0,addr=0x2 \
  -device isa-debug-exit -kernel "$(dirname "$(realpath "$0")")/../unikernel-virtio/dist/tor-socks.virtio" \
  -append "--ipv4=10.0.2.15/24 --ipv4-gateway=10.0.2.2"
