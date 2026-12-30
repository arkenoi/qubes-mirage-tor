#!/bin/bash
# lq-mirage-tor -- run in dom0. Swap liteqube's Tor gateway between the
# Debian core-tor and the qubes-mirage-tor unikernel, without touching core-tor.
#
#   lq-mirage-tor.sh install BUILD_QUBE PATH/TO/qubes-tor.xen SHA256|--no-hash
#   lq-mirage-tor.sh switch       # fw-tor -> core-tor-u, once that is ready (only a liteqube
#                                 #   with fw-tor: without it, attach qubes to core-tor-u directly)
#   lq-mirage-tor.sh status       # qrexec liteqube.TorStatus
#   lq-mirage-tor.sh pin-guard [--yes]  # persist the current guard via kernelopts; asks first
#   lq-mirage-tor.sh rollback     # fw-tor -> core-tor
#   lq-mirage-tor.sh uninstall [--yes]  # after rollback: core-tor-u, its image and its dom0 policy go
#
# EXPERIMENTAL. Written in an AppVM; NOT YET RUN on a real dom0.
set -euo pipefail
CMD=${1:-}      # for the messages: "$0 ${CMD} again"

KERNEL=mirage-tor
KDIR=${LQ_MIRAGE_TOR_KDIR:-/var/lib/qubes/vm-kernels/${KERNEL}}   # (another one for tests)
VM=${LQ_MIRAGE_TOR_VM:-core-tor-u}
OLD=${LQ_TOR_VM:-core-tor}
FW_TOR=${LQ_FW_TOR_VM:-fw-tor}
UPLINK=${LQ_FW_NET_VM:-fw-net}
MEM=${LQ_MIRAGE_TOR_MEM:-96}
LABEL=${LQ_LABEL:-gray}
WAIT=${LQ_MIRAGE_TOR_WAIT:-300}   # seconds switch gives ${VM} to become ready
STATE=${LQ_MIRAGE_TOR_STATE:-/var/lib/qubes/lq-mirage-tor}
GUARDS=${STATE}/guards            # the guards ${VM} named, each on a line with its time

die() { echo "lq-mirage-tor: $*" >&2; exit 1; }
[[ "${WAIT}" =~ ^[0-9]{1,5}$ ]] || die "LQ_MIRAGE_TOR_WAIT=${WAIT}: seconds"

# Questions to qubesd. One that fails is no answer: qvm-check exits 1 for a
# "no" and for a qubesd that does not answer (restarted by a dom0 update,
# say) alike, and qvm-ls prints "-" for what it was not told, as for "none".
# So they are asked up to 3 times, a second apart, and what is not known
# then is told from a "no".

# What COMMAND... prints; 1 if it failed each time
ask() {
    local i out
    for i in 1 2 3; do
        [ "${i}" = 1 ] || sleep 1
        if out=$("$@" 2>/dev/null); then printf '%s\n' "${out}"; return 0; fi
    done
    return 1
}
# QUBE's state, in Q_NOW, from one answer: what qvm-ls calls it (Running,
# Halted, Halting, Paused, ...), "gone" (there is no such qube), "unknown"
# (qubesd lists it, but says no state), or "" (no answer)
Q_NOW=""
ask_state() {
    local i list
    for i in 1 2 3; do
        [ "${i}" = 1 ] || sleep 1
        Q_NOW=""
        list=$(qvm-ls --raw-data --fields NAME,STATE 2>/dev/null) && [ -n "${list}" ] || continue
        Q_NOW=$(awk -F'|' -v n="$1" '($1 "") == n {s = $2; f = 1} END {print (f ? s : "gone")}' <<<"${list}")
        case "${Q_NOW}" in ""|-|NA) Q_NOW=unknown ;; *) return 0 ;; esac
    done
    return 0
}
# Does QUBE run (a qube going down does)? Is there such a qube? 0 yes, 1 no, 2 not known
is_running() { ask_state "$1"; case "${Q_NOW}" in ""|unknown) return 2 ;; Halted|gone) return 1 ;; esac; }
is_there() { ask_state "$1"; case "${Q_NOW}" in "") return 2 ;; gone) return 1 ;; esac; }

# FILE's content into DEST in dom0: written beside it, then renamed, so that
# nothing reads a half-written file (a policy file cut short makes dom0 refuse
# every qrexec call). DEST keeps the owner and mode it had, else 0644.
put_file() {
    local file=$1 dest=$2
    if [ -e "${dest}" ]; then
        dest=$(readlink -f -- "${dest}") && sudo cp -p -- "${dest}" "${dest}.new"
    else
        sudo install -m 0644 /dev/null "${dest}.new"
    fi && sudo tee "${dest}.new" < "${file}" > /dev/null && sudo mv -f -- "${dest}.new" "${dest}" && return 0
    sudo rm -f -- "${dest}.new"
    echo "could not write ${dest}: it is as it was" >&2
    return 1
}

# ${1}'s address in Qubes. Checked: it goes into dom0's dnf.conf.
ip_of() {
    local ip; ip=$(ask qvm-prefs "$1" ip) || return 1
    [[ "${ip}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    echo "${ip}"
}

# switch and rollback move fw-tor. liteqube creates it only with USE_FW_TOR; without it,
# each torified qube is attached to a Tor qube itself.
need_fw_tor() {
    local r=0; is_there "${FW_TOR}" || r=$?
    [ "${r}" != 2 ] || die "qubesd does not say whether there is a ${FW_TOR}: nothing was changed; $0 ${CMD} again"
    [ "${r}" = 0 ] ||
        die "there is no ${FW_TOR}: torified qubes are attached to the Tor qube directly; move one with: qvm-prefs <qube> netvm ${1}"
}

# The unikernel sends dom0 the Tor status notices core-tor sends
# (liteqube.SignalTor+N, shown by liteqube's dom0 handler and widget), and
# its memory notices through liteqube's own notice services:
# liteqube.Error+TEXT (critical) and liteqube.Message+TEXT (informational),
# which liteqube's 1.Base installs in dom0 and allows only for the qubes it
# creates. Here: the policy lines for this qube, nothing else in dom0. Its
# own policy file, before liteqube's 40-config-liteqube.policy.
# LQ_POLICY_DIR names another directory (for tests).
POLICY=${LQ_POLICY_DIR:-/etc/qubes/policy.d}/39-liteqube-mirage-tor.policy

install_policy() {
    local tmp; tmp=$(mktemp --suffix=.policy)
    printf '# lq-mirage-tor.sh: Tor status notices from %s, as from core-tor, and its memory notices\nliteqube.SignalTor\t*\t%s\tdom0\tallow\nliteqube.Error\t*\t%s\tdom0\tallow\nliteqube.Message\t*\t%s\tdom0\tallow\n' "${VM}" "${VM}" "${VM}" "${VM}" > "${tmp}"
    if command -v qubes-policy-lint >/dev/null 2>&1; then
        qubes-policy-lint "${tmp}" || { rm -f -- "${tmp}"; die "qubes-policy-lint refused the policy line"; }
    fi
    put_file "${tmp}" "${POLICY}" || { rm -f -- "${tmp}"; die "no policy for ${VM}'s notices: install again"; }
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
    put_file "${tmp}" "${DNF_CONF}" || {
        rm -f -- "${tmp}"
        echo "dom0 updates go nowhere until ${DNF_CONF} says ${want}" >&2
        return 1
    }
    rm -f -- "${tmp}"
    echo "${DNF_CONF}: ${old:-no proxy=socks5h:// line }-> ${want}"
}

MAX_IMAGE=$((64 * 1024 * 1024))

cmd_install() {
    local src_vm=${1:?build qube} src_path=${2:?path to qubes-tor.xen}
    local want=${3:?the image sha256 (sha256sum in the build qube), or --no-hash to install unchecked}
    TMP_IMAGE=$(mktemp) COPY=""
    trap '[ -z "${COPY}" ] || kill "${COPY}" 2>/dev/null || true; rm -f -- "${TMP_IMAGE:-}"' EXIT
    local tmp=${TMP_IMAGE}
    # The path travels on stdin, never inside the command line the build
    # qube's shell parses; the copy into dom0 is capped.
    # (the build qube may be started for it) timeout ends its whole process
    # group: qvm-run alone would leave its qrexec-client, which holds the pipe
    # open for as long as the build qube sends nothing. A Ctrl-C does not reach
    # that group, so it is run in the background and waited for: install ends
    # at once, and its EXIT trap the copy.
    timeout 600 bash -c 'printf "%s\n" "$1" | qvm-run --pass-io --no-gui "$2" "$3" | head -c "$4"' - \
        "${src_path}" "${src_vm}" 'IFS= read -r p && cat -- "$p"' $((MAX_IMAGE + 1)) > "${tmp}" &
    COPY=$!
    wait "${COPY}" || die "the image was not copied within 10 minutes, or dom0's /tmp is full: ${src_path}"
    COPY=""
    [ "$(stat -c %s "${tmp}")" -le "${MAX_IMAGE}" ] || die "image larger than ${MAX_IMAGE} bytes: ${src_path}"
    # The same check as liteqube's installer and upgrade.sh: ELF, and a Solo5 unikernel.
    head -c 4 "${tmp}" | grep -q $'\x7fELF' || die "not an ELF image (missing?): ${src_path}"
    grep -q -a Solo5 "${tmp}" || die "not a Solo5/Xen unikernel: ${src_path}"
    local got; got=$(sha256sum < "${tmp}" | cut -d' ' -f1)
    if [ "${want}" = "--no-hash" ]; then
        echo "image sha256: ${got}  (NOT checked: compare with sha256sum in the build qube)"
    else
        [ "${got}" = "$(printf '%s' "${want}" | tr 'A-F' 'a-f')" ] || die "sha256 ${got} is not the expected ${want}"
        echo "image sha256 ${got} matches"
    fi
    sudo mkdir -p "${KDIR}"
    put_file "${tmp}" "${KDIR}/vmlinuz" || die "the image is not installed"
    gzip -n9 < /dev/null | sudo tee "${KDIR}/initramfs" > /dev/null
    sudo touch "${KDIR}/modules.img"

    local r=0; is_there "${VM}" || r=$?
    [ "${r}" != 2 ] || die "qubesd does not say whether ${VM} exists: the image is in place, the rest as it was; run the same install again"
    if [ "${r}" = 1 ]; then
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
    echo "installed ${KDIR}/vmlinuz; qube ${VM} (netvm ${UPLINK}, ${MEM} MB); dom0 policy ${POLICY}"
    echo "next: $0 switch"
}

# No answer (no terminal, end of input) is a no.
confirm() {
    local a=""
    printf '%s [y/N] ' "$1" >&2
    read -r a || echo >&2
    case "${a}" in [yY]|[yY][eE][sS]) return 0 ;; esac
    return 1
}

# The guard a status names. Only from one that says ready, at its start, first
# line only: a status of a failing bootstrap carries error text (RU5).
guard_of() { head -n 1 <<<"$1" | sed -n 's/^ready guard=\([0-9A-F]\{40\}\) .*/\1/p'; }

# Remember the guard of status $1, for pin-guard's warning: the last 20, a
# guard named again right away once. That it cannot be written stops nothing.
note_guard() {
    local fp; fp=$(guard_of "$1")
    [ -n "${fp}" ] || return 0
    [ "$(tail -n 1 "${GUARDS}" 2>/dev/null | cut -d' ' -f2)" != "${fp}" ] || return 0
    { sudo mkdir -p "${STATE}" &&
        { tail -n 19 "${GUARDS}" 2>/dev/null || true; date "+%Y-%m-%dT%H:%M:%S ${fp}"; } | sudo tee "${GUARDS}.new" > /dev/null &&
        sudo mv -f -- "${GUARDS}.new" "${GUARDS}"; } || echo "could not note the guard in ${GUARDS}" >&2
}

# Until ${VM} says it is ready (a Tor client that has a guard and circuits),
# at most ${WAIT} seconds; 1 at once if it stops running: if qubesd says so
# twice in a row (no answer says nothing, and the time ends the waiting).
wait_ready() {
    local deadline=$((SECONDS + WAIT)) s="" r down=0
    echo "waiting for ${VM} to be ready (up to ${WAIT} s)"
    while :; do
        s=$(tor_status | head -n 1)
        case "${s}" in "ready guard="*) echo "${VM}: ${s}"; note_guard "${s}"; return 0 ;; esac
        r=0; is_running "${VM}" || r=$?
        if [ "${r}" = 1 ]; then down=$((down + 1)); else down=0; fi
        [ "${down}" -lt 2 ] || { echo "${VM} is not running" >&2; return 1; }
        [ "${SECONDS}" -lt "${deadline}" ] || break
        sleep 3
    done
    echo "${VM}: not ready after ${WAIT} s; last status: ${s:-none}" >&2
    return 1
}

# ${FW_TOR} goes to netvm $1, halted meanwhile: its netvm must not change
# while it runs (a mirage firewall stops serving until it is restarted).
# When a step fails or is interrupted, it goes to netvm $2 and is started,
# so that the qubes behind it are not left without a network.
move_fw_tor() {
    local to=$1 back=$2 r=0
    trap 'fw_tor_back "interrupted"' INT TERM HUP PIPE
    FW_BACK=${back}
    qvm-shutdown --quiet --wait --force "${FW_TOR}" || true
    is_running "${FW_TOR}" || r=$?
    case "${r}" in
        0) fw_tor_back "${FW_TOR} did not halt" ;;
        2) fw_tor_back "qubesd does not say whether ${FW_TOR} halted" ;;
    esac
    qvm-prefs --quiet --set "${FW_TOR}" netvm "${to}" || fw_tor_back "${FW_TOR}'s netvm could not be set"
    qvm-start --quiet --skip-if-running "${FW_TOR}" || fw_tor_back "${FW_TOR} did not start"
    trap - INT TERM HUP PIPE
}

# A second Ctrl-C, or a terminal that is gone, must not stop this half-way.
fw_tor_back() {
    local r=0 now
    trap '' INT TERM HUP PIPE
    set +e
    echo "$1: ${FW_TOR} goes to ${FW_BACK:-no netvm}" >&2
    # it may still be going down, which qvm-start takes for running
    qvm-shutdown --quiet --wait --force "${FW_TOR}"
    is_running "${FW_TOR}" || r=$?
    [ "${r}" != 1 ] || qvm-prefs --quiet --set "${FW_TOR}" netvm "${FW_BACK}"
    # (one that cannot be read is not "no netvm")
    if now=$(ask qvm-prefs "${FW_TOR}" netvm) && [ "${now}" = "${FW_BACK}" ] && qvm-start --quiet --skip-if-running "${FW_TOR}"; then
        echo "${FW_TOR} runs on ${FW_BACK:-no netvm}" >&2
    else
        echo "${FW_TOR} is NOT running on ${FW_BACK:-no netvm}: the qubes behind it have no network. By hand:" \
             "qvm-shutdown --wait --force ${FW_TOR}; qvm-prefs ${FW_TOR} netvm '${FW_BACK}'; qvm-start ${FW_TOR}" >&2
    fi
    exit 1
}

cmd_switch() {
    local ip was old_state dnf=0 r=0
    is_there "${VM}" || r=$?
    [ "${r}" != 2 ] || die "qubesd does not say whether ${VM} exists: nothing was changed; $0 switch again"
    [ "${r}" = 0 ] || die "${VM} does not exist; run install first"
    need_fw_tor "${VM}"
    ip=$(ip_of "${VM}") || die "no address could be read for ${VM} (qvm-prefs ${VM} ip): nothing was changed; $0 switch again"
    was=$(ask qvm-prefs "${FW_TOR}" netvm) || die "could not read ${FW_TOR}'s netvm: nothing was changed; $0 switch again"
    # before ${FW_TOR} is touched: an image that does not boot, or a Tor
    # that does not get ready, costs no qube its network
    qvm-start --quiet --skip-if-running "${VM}" || die "${VM} did not start; ${FW_TOR} stays on ${was:-no netvm}"
    wait_ready || die "${FW_TOR} stays on ${was:-no netvm}. ${VM}'s console: /var/log/xen/console/guest-${VM}.log; to wait again: $0 switch"
    move_fw_tor "${VM}" "${was}"
    # before ${OLD} halts, which can take long: a Ctrl-C then must not leave
    # dom0's updates on a halted qube
    set_dnf_proxy "${ip}" || dnf=1
    qvm-shutdown --quiet --wait "${OLD}" || true
    # qubes attached to ${OLD} directly (Whonix workstations) keep it running
    r=0; is_running "${OLD}" || r=$?
    case "${r}" in
        0) old_state="still runs: qubes attached to it directly need it" ;;
        1) old_state="is shut down" ;;
        *) old_state="may still run (qubesd does not say)" ;;
    esac
    cat <<EOT
fw-tor now uses ${VM} (${ip}). ${OLD} ${old_state}; it is kept for rollback.
Watch it:         sudo xl console ${VM}    (or /var/log/xen/console/guest-${VM}.log)
clockvm (qubes-prefs clockvm) is still ${OLD}; a unikernel cannot be clockvm.
EOT
    return "${dnf}"
}

# The only way anything is read from ${VM}: text the qube chooses, so at most
# 4096 bytes, 10 seconds, no control characters. It must not start a halted
# qube, nor read this terminal (under timeout that would stop it).
tor_status() {
    { timeout 10 qvm-run --no-autostart --pass-io --no-gui --service "${VM}" liteqube.TorStatus < /dev/null 2>/dev/null \
        | head -c 4096 | LC_ALL=C tr -cd '[:print:]\n'; } || true
}

cmd_status() {
    local s r=0; is_running "${VM}" || r=$?
    [ "${r}" != 1 ] || die "${VM} is not running"
    s=$(tor_status)
    [ -n "${s}" ] || die "${VM} gave no status within 10 s$([ "${r}" = 0 ] || echo ", and qubesd does not say whether it runs")"
    # marked, so that no line can pass for one of this script's
    sed "s/^/${VM}: /" <<<"${s}"
    note_guard "${s}"
}

# The guard is what ${VM} says it is, and dom0 has nothing to check it
# against: it sees the user's address for as long as it is pinned, restarts
# included. So: shown first, with how to look at it, and asked.
cmd_pin_guard() {
    local fp yes="" status others old
    case "${1:-}" in "") ;; --yes) yes=1 ;; *) die "pin-guard [--yes]" ;; esac
    status=$(tor_status)
    fp=$(guard_of "${status}")
    [ -n "${fp}" ] || die "${VM} is not ready (lq-mirage-tor.sh status): pin only a guard in use"
    others=$(grep -E "^[0-9T:-]+ [0-9A-F]{40}\$" "${GUARDS}" 2>/dev/null | grep -v " ${fp}\$" || true)
    note_guard "${status}"
    # --uplink-tx-gso=on|off and the test option --pow-min-effort=N stay if
    # they are set (the last of each), spelled in any way the image takes: the
    # value after = or after a space, in quotes or not, on and off in any case.
    # Any other option goes, and is named.
    local raw opts opt gso="" pow="" gone="" keep
    raw=$(ask qvm-prefs "${VM}" kernelopts) ||
        die "could not read ${VM}'s kernelopts (does qubesd answer?): nothing was changed; $0 pin-guard again"
    opts=$(tr -d '"' <<<"${raw}" |
        sed -E 's/(^| )(--guard|--uplink-tx-gso|--pow-min-effort) +([^ -])/\1\2=\3/g' | tr ' ' '\n')
    old=$(sed -n 's/^--guard=//p' <<<"${opts}" | tail -n 1)
    while read -r opt; do
        case "${opt}" in
            ""|--guard=*) ;;
            --uplink-tx-gso=[Oo][Nn]) gso=" --uplink-tx-gso=on" ;;
            --uplink-tx-gso=[Oo][Ff][Ff]) gso=" --uplink-tx-gso=off" ;;
            --pow-min-effort=|--pow-min-effort=*[!0-9]*) gone="${gone} ${opt}" ;;
            --pow-min-effort=*) pow=" ${opt}" ;;
            *) gone="${gone} ${opt}" ;;
        esac
    done <<<"${opts}"
    keep=${gso}${pow}
    cat <<EOT
${VM} names this guard:
    ${fp}
Pinned, it is the one relay that sees your address, in every later run too.
Only ${VM} says so; dom0 cannot check it. Look it up from a qube that does not
use ${VM}:
    https://metrics.torproject.org/rs.html#details/${fp}
It should have the flags Guard, Running and Valid, and be some months old. The
best time to pin is soon after ${VM} was started.
EOT
    [ -z "${old}" ] || [ "${old}" = "${fp}" ] ||
        echo "WARNING: another guard is pinned now: ${old}" >&2
    [ -z "${others}" ] ||
        printf 'WARNING: %s named another guard before:\n%s\nWithout a pin it chooses one at each start; within one run it should not change.\n' \
            "${VM}" "$(tail -n 5 <<<"${others}" | sed 's/^/    /')" >&2
    if [ -z "${yes}" ]; then
        confirm "Pin ${fp}?" || die "nothing was changed (without a terminal: pin-guard --yes)"
        # the question may have stood for long, and ${raw} is written over
        opts=$(ask qvm-prefs "${VM}" kernelopts) && [ "${opts}" = "${raw}" ] ||
            die "${VM}'s kernelopts changed while the question stood, or cannot be read: nothing was changed; $0 pin-guard again"
    fi
    # "--": a value that starts with "--" and has no space is otherwise
    # taken by qvm-prefs for an option of its own, and refused
    qvm-prefs --quiet --set "${VM}" kernelopts -- "--guard=${fp}${keep}"
    [ -z "${gone}" ] || echo "dropped from kernelopts:${gone} (pin-guard keeps --uplink-tx-gso=on|off and --pow-min-effort=N)" >&2
    echo "guard ${fp} pinned via kernelopts${keep:+,${keep} kept} (takes effect on next start)"
}

cmd_rollback() {
    need_fw_tor "${OLD}"
    local ip dnf=0
    qvm-start --quiet --skip-if-running "${OLD}" || die "${OLD} did not start; ${FW_TOR} was not touched"
    move_fw_tor "${OLD}" "${OLD}"
    if ip=$(ip_of "${OLD}"); then
        set_dnf_proxy "${ip}" || dnf=1
    else
        dnf=1
        echo "could not read ${OLD}'s address: ${DNF_CONF} not changed; dom0 updates go nowhere until its proxy= line has it" >&2
    fi
    qvm-shutdown --quiet --wait "${VM}" || true   # last, as in switch
    echo "fw-tor is back on ${OLD}"
    echo "${VM}, its image and its dom0 policy (${POLICY}) stay; $0 uninstall removes them"
    return "${dnf}"
}

# For uninstall: every qube there is, in its ${list}, a line each:
# NAME|NETVM|KERNEL|STATE|PROVIDES_NETWORK|CLASS. None may be on ${VM}, nor
# may dom0's updates go through it. For a qube that qubesd says nothing about,
# qvm-ls prints "-" in every property's column, as for "none":
# PROVIDES_NETWORK tells the two apart, True or False in every answer (dom0
# and a RemoteVM have none).
list_unused() {
    local i q k ip unread=""
    for i in 1 2 3; do
        [ "${i}" = 1 ] || sleep 1
        unread=""
        list=$(qvm-ls --raw-data --fields NAME,NETVM,KERNEL,STATE,PROVIDES_NETWORK,CLASS 2>/dev/null) || list=""
        [ -n "${list}" ] || continue
        unread=$(awk -F'|' '$5 != "True" && $5 != "False" && $6 != "AdminVM" && $6 != "RemoteVM" {printf "%s ", $1}' <<<"${list}")
        [ -n "${unread}" ] || break
    done
    [ -n "${list}" ] || die "could not list the qubes (does qubesd answer?): nothing was removed; $0 uninstall again"
    [ -z "${unread}" ] ||
        die "qubesd gives no answer about ${unread% } (qvm-prefs ${unread%% *} tells more): nothing was removed; $0 uninstall again"
    # A netvm or a kernel can be missing alone. qubesd itself refuses to remove
    # the netvm of another qube; but nobody else keeps a kernel in use
    for q in $(awk -F'|' -v n="${VM}" '$3 == "-" && $5 != "-" && $1 != n {print $1}' <<<"${list}"); do
        k=$(ask qvm-prefs -- "${q}" kernel) ||
            die "qubesd does not say which kernel ${q} has: nothing was removed; $0 uninstall again"
        [ "${k}" != "${KERNEL}" ] || list=$(awk -F'|' -v OFS='|' -v n="${q}" -v k="${k}" '($1 "") == n {$3 = k} 1' <<<"${list}")
    done
    users=$(awk -F'|' -v n="${VM}" '$2 == n {print $1}' <<<"${list}" | tr '\n' ' ')
    [ -z "${users}" ] || die "still on ${VM}: ${users}- $0 rollback, or give them another netvm; nothing was removed"
    there || return 0
    ip=$(ip_of "${VM}") || die "could not read ${VM}'s address: nothing was removed; $0 uninstall again"
    ! grep -qxF "proxy=socks5h://${ip}:9050" "${DNF_CONF}" 2>/dev/null ||
        die "dom0's updates still go through ${VM} (${DNF_CONF}): $0 rollback first; nothing was removed"
}
there() { [[ $'\n'"${list}" == *$'\n'"${VM}|"* ]]; }   # quoted: the name as it is, no pattern

# What install made, and nothing a qube still needs. Can be run again if it
# stopped half-way.
cmd_uninstall() {
    local yes="" list users
    case "${1:-}" in "") ;; --yes) yes=1 ;; *) die "uninstall [--yes]" ;; esac
    # every "no" here is read from a list that was got: a tool that fails
    # (qubesd restarting) must not read as "no such qube" or "none"
    list_unused
    echo "to remove: qube ${VM} (its kernelopts too, a pinned guard among them), ${KDIR}, ${POLICY}, ${STATE}"
    if [ -z "${yes}" ]; then
        confirm "Remove them?" || die "nothing was removed (without a terminal: uninstall --yes)"
        list_unused   # all of it again: the question may have stood for long
    fi
    if there; then
        [ "$(awk -F'|' -v n="${VM}" '($1 "") == n {print $4}' <<<"${list}")" = Halted ] || qvm-shutdown --quiet --wait "${VM}" ||
            die "${VM} did not shut down; nothing was removed"
        qvm-remove --quiet --force "${VM}" || die "${VM} could not be removed; the rest was left as it is"
    fi
    sudo rm -f -- "${POLICY}" "${POLICY}.new" "${GUARDS}" "${GUARDS}.new"
    [ ! -d "${STATE}" ] || sudo rmdir -- "${STATE}" || true
    # another qube on this kernel would not start without it
    users=$(awk -F'|' -v n="${VM}" -v k="${KERNEL}" '$3 == k && $1 != n {print $1}' <<<"${list}" | tr '\n' ' ')
    if [ -n "${users}" ]; then
        echo "${KDIR} stays: it is the kernel of ${users}" >&2
    elif [ -d "${KDIR}" ]; then
        sudo rm -f -- "${KDIR}/vmlinuz" "${KDIR}/vmlinuz.new" "${KDIR}/initramfs" "${KDIR}/modules.img"
        sudo rmdir -- "${KDIR}" || echo "${KDIR} stays: it holds files install did not put there" >&2
    fi
    echo "${VM} is uninstalled"
}

case "${1:-}" in
    install)   shift; cmd_install "$@" ;;
    switch)    cmd_switch ;;
    status)    cmd_status ;;
    pin-guard) shift; cmd_pin_guard "$@" ;;
    rollback)  cmd_rollback ;;
    uninstall) shift; cmd_uninstall "$@" ;;
    *) sed -n '2,/^set -euo/{/^#/p}' "$0"; exit 2 ;;
esac
