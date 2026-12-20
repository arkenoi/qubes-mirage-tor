#!/bin/bash
# lq-mirage-tor -- run in dom0. Swap liteqube's Tor gateway between the
# Debian core-tor and the qubes-mirage-tor unikernel, without touching core-tor.
#
#   lq-mirage-tor.sh install BUILD_QUBE PATH/TO/qubes-tor.xen SHA256|--no-hash
#   lq-mirage-tor.sh switch       # fw-tor -> core-tor-u (only a liteqube with fw-tor:
#                                 #   without it, attach qubes to core-tor-u directly)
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

# switch and rollback move fw-tor. liteqube creates it only with USE_FW_TOR; without it,
# each torified qube is attached to a Tor qube itself.
need_fw_tor() {
    qvm-check --quiet "${FW_TOR}" 2>/dev/null ||
        die "there is no ${FW_TOR}: torified qubes are attached to the Tor qube directly; move one with: qvm-prefs <qube> netvm ${1}"
}

# The unikernel sends dom0 the Tor status notices core-tor sends
# (liteqube.SignalTor+N, shown by liteqube's dom0 handler and widget), and
# notices of its own about memory (liteqube.MirageTorMemory+CODE, shown by
# the handler below: liteqube's SignalTor handler would show any other
# code as "Tor connecting" and hand it to its Tor widget). Its own policy
# file, before liteqube's 40-config-liteqube.policy. LQ_POLICY_DIR and
# LQ_QUBES_RPC_DIR name other directories (for tests).
POLICY=${LQ_POLICY_DIR:-/etc/qubes/policy.d}/39-liteqube-mirage-tor.policy
MEMORY_HANDLER=${LQ_QUBES_RPC_DIR:-/etc/qubes-rpc}/liteqube.MirageTorMemory

install_policy() {
    local tmp; tmp=$(mktemp --suffix=.policy)
    printf '# lq-mirage-tor.sh: Tor status notices from %s, as from core-tor, and its memory notices\nliteqube.SignalTor\t*\t%s\tdom0\tallow\nliteqube.MirageTorMemory\t*\t%s\tdom0\tallow\n' "${VM}" "${VM}" "${VM}" > "${tmp}"
    if command -v qubes-policy-lint >/dev/null 2>&1; then
        qubes-policy-lint "${tmp}" || { rm -f -- "${tmp}"; die "qubes-policy-lint refused the policy line"; }
    fi
    sudo install -m 0644 "${tmp}" "${POLICY}"
    rm -f -- "${tmp}"
    install_memory_handler
}

# dom0's handler for the memory notices: the argument is the unikernel's,
# untrusted: only the codes below, with numbers of at most 6 digits, are
# shown; anything else is ignored. The calling qube's name comes from
# qrexec. The notice is shown as liteqube's handler shows its own.
install_memory_handler() {
    local tmp; tmp=$(mktemp)
    cat > "${tmp}" <<'EOH'
#!/bin/sh
# lq-mirage-tor.sh: memory notices from the qubes-mirage-tor unikernel
#   critical-P        memory is short (P% of its arena in use), an
#                     Out_of_memory was caught, or frames were dropped for
#                     memory: send the qube's console log
#   normal            the episode is over
#   reclaimed-B-A-K   a rare compaction gave memory back (B -> A MB in use,
#                     K MB the peak since boot): informational; if it
#                     repeats under normal use, send the log (sizing)
VM=$(printf '%s' "${QREXEC_REMOTE_DOMAIN:-}" | tr -cd 'A-Za-z0-9_.-')
[ -n "${VM}" ] || VM="the Tor qube"
LOG="/var/log/xen/console/guest-${VM}.log"
num() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ "${#1}" -le 6 ]; }
show() {
    sudo -u "#1000" /bin/sh -c 'DISPLAY=:0 notify-send -u "$1" -t "$2" -i dialog-warning "$3"' sh "$1" "$2" "$3" >/dev/null 2>&1
}
ARG=${1:-}
case "${ARG}" in
    critical-*)
        p=${ARG#critical-}
        num "${p}" || exit 0
        show critical 0 "${VM}: memory critical (${p}% in use). Please send its console log: ${LOG}"
        ;;
    normal)
        show normal 5000 "${VM}: memory back to normal"
        ;;
    reclaimed-*-*-*)
        rest=${ARG#reclaimed-}
        b=${rest%%-*}; rest=${rest#*-}
        a=${rest%%-*}; k=${rest#*-}
        num "${b}" && num "${a}" && num "${k}" || exit 0
        show normal 10000 "${VM}: memory reclaimed (${b} -> ${a} MB in use; peak ${k} MB since boot). Informational: if it repeats under normal use, send the console log (${LOG}) for sizing"
        ;;
esac
exit 0
EOH
    sudo install -m 0755 "${tmp}" "${MEMORY_HANDLER}"
    rm -f -- "${tmp}"
}

# dom0's own updates go through the Tor qube's SOCKS port (liteqube's
# installer writes the line): switch points it at ${VM}, rollback back at
# ${OLD}. Every proxy=socks5h:// line is rewritten where it stands (none:
# one is added at the end, as the installer adds it); nothing else in the
# file changes.
DNF_CONF=${LQ_DNF_CONF:-/etc/dnf/dnf.conf}

set_dnf_proxy() {
    local want="proxy=socks5h://${1}:9050" old tmp
    if [ ! -f "${DNF_CONF}" ]; then
        echo "${DNF_CONF}: not found; dom0 updates not changed"
        return 0
    fi
    old=$(grep -E '^proxy=socks5h://' "${DNF_CONF}" | tr '\n' ' ' || true)
    if [ "${old}" = "${want} " ]; then
        echo "${DNF_CONF}: ${want} (unchanged)"
        return 0
    fi
    tmp=$(mktemp)
    if [ -n "${old}" ]; then
        sed -E "s|^proxy=socks5h://.*\$|${want}|" "${DNF_CONF}" > "${tmp}"
    else
        { cat "${DNF_CONF}"; echo "${want}"; } > "${tmp}"
    fi
    # the file keeps its owner and mode (written through, not replaced)
    sudo tee "${DNF_CONF}" < "${tmp}" > /dev/null
    rm -f -- "${tmp}"
    echo "${DNF_CONF}: ${old:-no proxy=socks5h:// line }-> ${want}"
}

MAX_IMAGE=$((64 * 1024 * 1024))

cmd_install() {
    local src_vm=${1:?build qube} src_path=${2:?path to qubes-tor.xen}
    local want=${3:?the image sha256 (sha256sum in the build qube), or --no-hash to install unchecked}
    TMP_IMAGE=$(mktemp)
    trap 'rm -f -- "${TMP_IMAGE:-}"' EXIT
    local tmp=${TMP_IMAGE}
    # The path travels on stdin, never inside the command line the build
    # qube's shell parses; the copy into dom0 is capped.
    # (a pipeline cut short by head ends with SIGPIPE: under pipefail that
    # must not end the script before the size check says why)
    { printf '%s\n' "${src_path}" | qvm-run --pass-io --no-gui "${src_vm}" 'IFS= read -r p && cat -- "$p"' \
        | head -c $((MAX_IMAGE + 1)) > "${tmp}"; } || true
    [ "$(stat -c %s "${tmp}")" -le "${MAX_IMAGE}" ] || die "image larger than ${MAX_IMAGE} bytes: ${src_path}"
    # The same check as liteqube's installer and upgrade.sh: ELF, and a Solo5 unikernel.
    head -c 4 "${tmp}" | grep -q $'\x7fELF' || die "not an ELF image: ${src_path}"
    grep -q -a Solo5 "${tmp}" || die "not a Solo5/Xen unikernel: ${src_path}"
    local got; got=$(sha256sum < "${tmp}" | cut -d' ' -f1)
    if [ "${want}" = "--no-hash" ]; then
        echo "image sha256: ${got}  (NOT checked: compare with sha256sum in the build qube)"
    else
        [ "${got}" = "$(printf '%s' "${want}" | tr 'A-F' 'a-f')" ] || die "sha256 ${got} is not the expected ${want}"
        echo "image sha256 ${got} matches"
    fi
    sudo mkdir -p "${KDIR}"
    sudo install -m 0644 "${tmp}" "${KDIR}/vmlinuz"
    gzip -n9 < /dev/null | sudo tee "${KDIR}/initramfs" > /dev/null
    sudo touch "${KDIR}/modules.img"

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
    install_policy
    echo "installed ${KDIR}/vmlinuz; qube ${VM} (netvm ${UPLINK}, ${MEM} MB); dom0 policy ${POLICY}, memory notices ${MEMORY_HANDLER}"
    echo "next: $0 switch"
}

cmd_switch() {
    qvm-check --quiet "${VM}" || die "${VM} does not exist; run install first"
    need_fw_tor "${VM}"
    qvm-shutdown --quiet --wait --force "${FW_TOR}" || true
    qvm-start --quiet --skip-if-running "${VM}"
    qvm-prefs --quiet --set "${FW_TOR}" netvm "${VM}"
    qvm-start --quiet --skip-if-running "${FW_TOR}"
    qvm-shutdown --quiet --wait "${OLD}" || true
    local ip old_state; ip=$(qvm-prefs "${VM}" ip)
    # qubes attached to ${OLD} directly (Whonix workstations) keep it running
    if qvm-check --quiet --running "${OLD}" 2>/dev/null; then old_state="still runs: qubes attached to it directly need it"; else old_state="is shut down"; fi
    set_dnf_proxy "${ip}"
    cat <<EOT
fw-tor now uses ${VM} (${ip}). ${OLD} ${old_state}; it is kept for rollback.
Watch it boot:    sudo xl console ${VM}    (or /var/log/xen/console/guest-${VM}.log)
clockvm (qubes-prefs clockvm) is still ${OLD}; a unikernel cannot be clockvm.
EOT
}

cmd_status() {
    # untrusted output from the qube: escape characters filtered
    qvm-run --pass-io --no-gui --filter-escape-chars --service "${VM}" liteqube.TorStatus; echo
}

cmd_pin_guard() {
    local fp
    # only from a status that says ready, at its start, first line only: a
    # status of a failing bootstrap carries error text (RU5)
    fp=$(cmd_status | head -c 4096 | head -n 1 | sed -n 's/^ready guard=\([0-9A-F]\{40\}\) .*/\1/p')
    [ -n "${fp}" ] || die "${VM} is not ready (lq-mirage-tor.sh status): pin only a guard in use"
    # the test option --pow-min-effort=N stays if it is set (the last one;
    # every other option is replaced: there is none)
    local keep
    keep=$(qvm-prefs "${VM}" kernelopts | tr ' ' '\n' | grep -E '^--pow-min-effort=[0-9]+$' | tail -n 1 || true)
    # "--": a value that starts with "--" and has no space is otherwise
    # taken by qvm-prefs for an option of its own, and refused
    qvm-prefs --quiet --set "${VM}" kernelopts -- "--guard=${fp}${keep:+ ${keep}}"
    echo "guard ${fp} pinned via kernelopts${keep:+, ${keep} kept} (takes effect on next start)"
}

cmd_rollback() {
    need_fw_tor "${OLD}"
    qvm-shutdown --quiet --wait --force "${FW_TOR}" || true
    qvm-start --quiet --skip-if-running "${OLD}"
    qvm-prefs --quiet --set "${FW_TOR}" netvm "${OLD}"
    qvm-start --quiet --skip-if-running "${FW_TOR}"
    qvm-shutdown --quiet --wait "${VM}" || true
    set_dnf_proxy "$(qvm-prefs "${OLD}" ip)"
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
