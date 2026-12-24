#!/bin/bash
# lq-mirage-tor.sh against fake dom0 tools (./fake), in a scratch directory:
# what it does to fw-tor, dnf.conf and the policy when a step fails, without
# a dom0. One PASS/FAIL line per check; exit 1 if any failed.
# scripts/test-pin-guard.sh checks what pin-guard makes of kernelopts.
set -uo pipefail
T="$(dirname "$(realpath "$0")")"
S=${LQ_SCRIPT:-$T/../lq-mirage-tor.sh}   # LQ_SCRIPT: another version, for negative controls
W=${WORKDIR:-$(mktemp -d)}
mkdir -p "$W/bin"
for c in qvm-check qvm-prefs qvm-start qvm-shutdown qvm-create qvm-remove qvm-features qvm-run sudo qubes-policy-lint sleep timeout; do
    ln -sf "$T/fake" "$W/bin/$c"
done
export PATH="$W/bin:/usr/bin:/bin"
passes=0 fails=0
ok() {  # condition, name
    if eval "$1"; then echo "PASS $2"; passes=$((passes + 1)); else echo "FAIL $2 [$1]"; fails=$((fails + 1)); fi
}

FP=0123456789ABCDEF0123456789ABCDEF01234567
READY="ready guard=$FP circuits=3 streams=0"
# fw-tor running on core-tor, core-tor-u installed and halted; the status
# lines are what liteqube.TorStatus answers, one per call
fresh() {
    export SIM="$W/$1" v; shift
    rm -rf -- "${SIM:?}"; mkdir -p "$SIM/running" "$SIM/policy.d" "$SIM/kdir"
    for v in core-tor core-tor-u fw-tor fw-net; do mkdir -p "$SIM/prefs/$v"; done
    echo core-tor > "$SIM/prefs/fw-tor/netvm"; echo fw-net > "$SIM/prefs/core-tor/netvm"; echo fw-net > "$SIM/prefs/core-tor-u/netvm"
    echo 10.137.0.7 > "$SIM/prefs/core-tor/ip"; echo 10.137.0.9 > "$SIM/prefs/core-tor-u/ip"
    touch "$SIM/running/core-tor" "$SIM/running/fw-tor" "$SIM/running/fw-net" "$SIM/log"
    printf '[main]\ngpgcheck=1\nproxy=socks5h://10.137.0.7:9050\n' > "$SIM/dnf.conf"; chmod 640 "$SIM/dnf.conf"
    export LQ_DNF_CONF="$SIM/dnf.conf" LQ_POLICY_DIR="$SIM/policy.d" LQ_MIRAGE_TOR_KDIR="$SIM/kdir" LQ_MIRAGE_TOR_WAIT=5
    [ $# = 0 ] || printf '%s\n' "$@" > "$SIM/status"
}
# in a session of its own, so that the fake's Ctrl-C reaches its process group only
lq() { /usr/bin/timeout 60 setsid -w bash "$S" "$@" > "$SIM/out" 2>&1 < /dev/null; }
up() { [ -e "$SIM/running/$1" ]; }
on() { [ "$(cat "$SIM/prefs/fw-tor/netvm")" = "$1" ] && up fw-tor; }
proxy() { [ "$(sed -n 's/^proxy=//p' "$SIM/dnf.conf")" = "socks5h://$1:9050" ] && [ "$(stat -c %a "$SIM/dnf.conf")" = 640 ] && grep -q ^gpgcheck=1 "$SIM/dnf.conf"; }
touched() { grep -q "fw-tor" <(grep -v "^qvm-check" "$SIM/log"); }
before() { [ "$(grep -n -m1 -F -- "$1" "$SIM/log" | cut -d: -f1)" -lt "$(grep -n -m1 -F -- "$2" "$SIM/log" | cut -d: -f1)" ]; }

# install
printf '\x7fELF Solo5 image' > "$W/image"
sum=$(sha256sum < "$W/image" | cut -d' ' -f1)
fresh install
rm -rf -- "${SIM:?}/prefs/core-tor-u"
lq install build "$W/image" "$sum"; r=$?
ok '[ $r = 0 ] && cmp -s "$W/image" "$SIM/kdir/vmlinuz" && [ -e "$SIM/kdir/initramfs" ] && [ -e "$SIM/kdir/modules.img" ] && [ "$(cat "$SIM/prefs/core-tor-u/netvm")" = fw-net ]' \
   "install: image and qube there"
ok '[ "$(grep -c "core-tor-u.*dom0.*allow" "$SIM/policy.d/39-liteqube-mirage-tor.policy")" = 3 ] && [ "$(ls "$SIM/policy.d" | wc -l)" = 1 ]' "install: the policy, and nothing beside it"
lq install build "$W/image" "${sum/[0-9]/x}"; r=$?
ok '[ $r = 1 ] && grep -q "is not the expected" "$SIM/out"' "install: another sha256 refused"
cp "$SIM/policy.d/39-liteqube-mirage-tor.policy" "$SIM/policy.was"
for f in policy vmlinuz; do
    echo "$f" > "$SIM/fail_tee"
    [ $f = policy ] || printf '\x7fELF Solo5 image, newer' > "$W/image"
    lq install build "$W/image" "$(sha256sum < "$W/image" | cut -d' ' -f1)"; r=$?
    ok '[ $r = 1 ] && cmp -s "$SIM/policy.was" "$SIM/policy.d/39-liteqube-mirage-tor.policy" && [ "$(ls "$SIM/policy.d" | wc -l)" = 1 ] &&
        [ "$(cat "$SIM/kdir/vmlinuz" | tr -d "\177")" = "ELF Solo5 image" ] && [ ! -e "$SIM/kdir/vmlinuz.new" ]' \
       "install: a write that fails half-way ($f): the old files whole, no other left"
done
fresh copyhangs
touch "$SIM/copy_hangs"; t=$SECONDS
lq install build "$W/image" "$sum"; r=$?
ok '[ $r = 1 ] && [ $((SECONDS - t)) -lt 15 ] && grep -q "not copied within 10 minutes" "$SIM/out" && [ ! -e "$SIM/kdir/vmlinuz" ]' \
   "install: a build qube that sends nothing: given up after a time"

# switch
fresh switch "connecting" "NOT READY (no circuit yet)" "$READY"
lq switch; r=$?
ok '[ $r = 0 ] && on core-tor-u && up core-tor-u && ! up core-tor && proxy 10.137.0.9 && ! grep -q LIVE "$SIM/log" && [ ! -e "$SIM/dnf.conf.new" ]' \
   "switch: fw-tor on core-tor-u, core-tor halted, dom0's updates too"
ok '[ "$(cat "$SIM/status_n")" = 3 ] && before "qvm-start --quiet --skip-if-running core-tor-u" "--force fw-tor"' "switch: fw-tor halted only once core-tor-u is ready"
fresh nostart "$READY"
touch "$SIM/fail_start_core-tor-u"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! touched && proxy 10.137.0.7 && grep -q "core-tor-u did not start; fw-tor stays on core-tor" "$SIM/out"' \
   "switch: core-tor-u does not start: fw-tor not touched"
fresh notready "NOT READY (network down)"
LQ_MIRAGE_TOR_WAIT=1 lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! touched && up core-tor-u && grep -q "not ready after 1 s; last status: NOT READY (network down)" "$SIM/out"' \
   "switch: core-tor-u never ready: fw-tor not touched, its last status shown"
fresh crash "connecting"
touch "$SIM/halt_on_status"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! touched && ! up core-tor-u && grep -q "core-tor-u is not running" "$SIM/out"' "switch: core-tor-u stops while it boots: fw-tor not touched, not started again"
fresh nohalt "$READY"
touch "$SIM/fail_shutdown_fw-tor"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! grep -q LIVE "$SIM/log" && grep -q "fw-tor did not halt: fw-tor goes to core-tor" "$SIM/out"' "switch: fw-tor does not halt: its netvm not changed under it"
fresh nonetvm "$READY"
touch "$SIM/fail_netvm_fw-tor"
lq switch; r=$?
ok '[ $r = 1 ] && ! grep -q "NOT running" "$SIM/out" && on core-tor && up core-tor && proxy 10.137.0.7' "switch: fw-tor's netvm cannot be set: fw-tor runs on core-tor again"
fresh fwint "$READY"
touch "$SIM/interrupt_on_start_fw-tor"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && up core-tor && ! grep -q LIVE "$SIM/log" && proxy 10.137.0.7 && grep -q "interrupted: fw-tor goes to core-tor" "$SIM/out"' \
   "switch: Ctrl-C while fw-tor starts: it runs on core-tor again"
fresh fwdead "$READY"
touch "$SIM/fail_start_fw-tor"
lq switch; r=$?
ok '[ $r = 1 ] && [ "$(cat "$SIM/prefs/fw-tor/netvm")" = core-tor ] && grep -q "NOT running on core-tor.*By hand: qvm-shutdown --wait --force fw-tor; qvm-prefs fw-tor netvm .core-tor.; qvm-start fw-tor" "$SIM/out"' \
   "switch: fw-tor does not start at all: back on core-tor, and says what to do by hand"
fresh noip "$READY"
touch "$SIM/fail_ip_core-tor-u"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! touched && proxy 10.137.0.7' "switch: no address for core-tor-u: nothing changed"
fresh dnffull "$READY"
echo dnf.conf > "$SIM/fail_tee"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor-u && proxy 10.137.0.7 && [ ! -e "$SIM/dnf.conf.new" ] && grep -q "could not write .*dnf.conf: it is as it was" "$SIM/out" && grep -q "until .* says proxy=socks5h://10.137.0.9:9050" "$SIM/out"' \
   "switch: dnf.conf cannot be written: the old one whole, and exit 1"

# rollback
fresh back "$READY"
lq switch; lq rollback; r=$?
ok '[ $r = 0 ] && on core-tor && up core-tor && ! up core-tor-u && proxy 10.137.0.7 && ! grep -q LIVE "$SIM/log"' "rollback: fw-tor on core-tor, core-tor-u halted, dom0's updates too"
fresh backnostart "$READY"
lq switch; : > "$SIM/log"; touch "$SIM/fail_start_core-tor"
lq rollback; r=$?
ok '[ $r = 1 ] && on core-tor-u && ! touched && up core-tor-u && grep -q "core-tor did not start; fw-tor was not touched" "$SIM/out"' "rollback: core-tor does not start: fw-tor stays on core-tor-u"
fresh backnoip "$READY"
lq switch; touch "$SIM/fail_ip_core-tor"
lq rollback; r=$?
ok '[ $r = 1 ] && on core-tor && proxy 10.137.0.9 && grep -q "could not read core-tor.s address" "$SIM/out"' "rollback: no address for core-tor: dnf.conf not changed, and exit 1"
fresh backnetvm "$READY"
lq switch; touch "$SIM/fail_netvm_fw-tor"
lq rollback; r=$?
ok '[ $r = 1 ] && on core-tor && up core-tor' "rollback: setting fw-tor's netvm fails once: on core-tor all the same"

echo "SUMMARY ${passes} passed, ${fails} failed"
exit $((fails > 0))
