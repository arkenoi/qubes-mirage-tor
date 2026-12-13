#!/bin/bash
# lq-mirage-tor -- run in dom0. Swap liteqube's Tor gateway between the
# Debian core-tor and the qubes-mirage-tor unikernel, without touching core-tor.
#
#   lq-mirage-tor.sh install BUILD_QUBE PATH/TO/qubes-tor.xen
#   lq-mirage-tor.sh switch       # fw-tor -> core-tor-u
#   lq-mirage-tor.sh status       # qrexec liteqube.TorStatus
#   lq-mirage-tor.sh pin-guard    # persist the current guard via kernelopts
#   lq-mirage-tor.sh rollback     # fw-tor -> core-tor
#
# EXPERIMENTAL. Written in an AppVM; NOT YET RUN on a real dom0.
set -euo pipefail

KERNEL=mirage-tor
KDIR=/var/lib/qubes/vm-kernels/${KERNEL}
VM=${LQ_MIRAGE_TOR_VM:-core-tor-u}
OLD=${LQ_TOR_VM:-core-tor}
FW_TOR=${LQ_FW_TOR_VM:-fw-tor}
UPLINK=${LQ_FW_NET_VM:-fw-net}
MEM=${LQ_MIRAGE_TOR_MEM:-96}
LABEL=${LQ_LABEL:-gray}

die() { echo "lq-mirage-tor: $*" >&2; exit 1; }

cmd_install() {
    local src_vm=${1:?build qube} src_path=${2:?path to qubes-tor.xen}
    local tmp; tmp=$(mktemp)
    qvm-run --pass-io --no-gui "${src_vm}" "cat '${src_path}'" > "${tmp}"
    head -c 4 "${tmp}" | grep -q $'\x7fELF' || die "not an ELF image: ${src_path}"
    echo "image sha256: $(sha256sum < "${tmp}" | cut -d' ' -f1)  (compare with the build qube)"
    sudo mkdir -p "${KDIR}"
    sudo install -m 0644 "${tmp}" "${KDIR}/vmlinuz"
    gzip -n9 < /dev/null | sudo tee "${KDIR}/initramfs" > /dev/null
    sudo touch "${KDIR}/modules.img"
    rm -f "${tmp}"

    if ! qvm-check --quiet "${VM}" 2>/dev/null; then
        qvm-create --class StandaloneVM --label "${LABEL}" \
            --property kernel="${KERNEL}" --property kernelopts='' \
            --property memory="${MEM}" --property maxmem="${MEM}" \
            --property vcpus=1 --property virt_mode=pvh \
            --property provides_network=True --property netvm="${UPLINK}" \
            "${VM}"
    else
        qvm-prefs --quiet --set "${VM}" kernel "${KERNEL}"
    fi
    qvm-features "${VM}" no-default-kernelopts 1
    qvm-features "${VM}" skip-update 1
    # Not a qvm-firewall enforcer: do NOT set the qubes-firewall feature.
    qvm-prefs --quiet --set "${VM}" autostart False
    echo "installed ${KDIR}/vmlinuz; qube ${VM} (netvm ${UPLINK}, ${MEM} MB)"
    echo "next: $0 switch"
}

cmd_switch() {
    qvm-check --quiet "${VM}" || die "${VM} does not exist; run install first"
    qvm-shutdown --quiet --wait --force "${FW_TOR}" || true
    qvm-start --quiet --skip-if-running "${VM}"
    qvm-prefs --quiet --set "${FW_TOR}" netvm "${VM}"
    qvm-start --quiet --skip-if-running "${FW_TOR}"
    qvm-shutdown --quiet --wait "${OLD}" || true
    local ip; ip=$(qvm-prefs "${VM}" ip)
    cat <<EOT
fw-tor now uses ${VM} (${ip}). ${OLD} is shut down but kept for rollback.
Watch it boot:    sudo xl console ${VM}    (or /var/log/xen/console/guest-${VM}.log)
Still pointing at ${OLD}'s SOCKS port -- update by hand if you rely on them:
  dom0 /etc/dnf/dnf.conf        proxy=socks5h://<${OLD} ip>:9050  ->  ${ip}:9050
  clockvm (qubes-prefs clockvm) is ${OLD}; a unikernel cannot be clockvm.
EOT
}

cmd_status() {
    qvm-run --pass-io --no-gui --service "${VM}" liteqube.TorStatus; echo
}

cmd_pin_guard() {
    local fp
    fp=$(cmd_status | sed -n 's/.*guard=\([0-9A-F]\{40\}\).*/\1/p')
    [ -n "${fp}" ] || die "no guard reported yet (is ${VM} bootstrapped?)"
    qvm-prefs --quiet --set "${VM}" kernelopts "--guard=${fp}"
    echo "guard ${fp} pinned via kernelopts (takes effect on next start)"
}

cmd_rollback() {
    qvm-shutdown --quiet --wait --force "${FW_TOR}" || true
    qvm-start --quiet --skip-if-running "${OLD}"
    qvm-prefs --quiet --set "${FW_TOR}" netvm "${OLD}"
    qvm-start --quiet --skip-if-running "${FW_TOR}"
    qvm-shutdown --quiet --wait "${VM}" || true
    echo "fw-tor is back on ${OLD}"
}

case "${1:-}" in
    install)   shift; cmd_install "$@" ;;
    switch)    cmd_switch ;;
    status)    cmd_status ;;
    pin-guard) cmd_pin_guard ;;
    rollback)  cmd_rollback ;;
    *) sed -n '2,12p' "$0"; exit 2 ;;
esac
