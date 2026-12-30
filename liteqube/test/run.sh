#!/bin/bash
# lq-mirage-tor.sh against fake dom0 tools (./fake), in a scratch directory:
# what it does to fw-tor, dnf.conf and the policy when a step fails, without
# a dom0. One PASS/FAIL line per check; exit 1 if any failed.
# scripts/test-pin-guard.sh checks what pin-guard makes of other kernelopts.
set -uo pipefail
T="$(dirname "$(realpath "$0")")"
S=${LQ_SCRIPT:-$T/../lq-mirage-tor.sh}   # LQ_SCRIPT: another version, for negative controls
W=${WORKDIR:-$(mktemp -d)}
mkdir -p "$W/bin"
for c in qvm-check qvm-ls qvm-prefs qvm-start qvm-shutdown qvm-create qvm-remove qvm-features qvm-run sudo qubes-policy-lint sleep timeout; do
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
    export LQ_DNF_CONF="$SIM/dnf.conf" LQ_POLICY_DIR="$SIM/policy.d" LQ_MIRAGE_TOR_KDIR="$SIM/kdir" LQ_MIRAGE_TOR_WAIT=5 LQ_MIRAGE_TOR_STATE="$SIM/state"
    [ $# = 0 ] || printf '%s\n' "$@" > "$SIM/status"
}
# in a session of its own, so that the fake's Ctrl-C reaches its process group only
IN=/dev/null     # what the user types
lq() { /usr/bin/timeout 60 setsid -w bash "$S" "$@" > "$SIM/out" 2>&1 < "$IN"; }
up() { [ -e "$SIM/running/$1" ]; }
on() { [ "$(cat "$SIM/prefs/fw-tor/netvm")" = "$1" ] && up fw-tor; }
proxy() { [ "$(sed -n 's/^proxy=//p' "$SIM/dnf.conf")" = "socks5h://$1:9050" ] && [ "$(stat -c %a "$SIM/dnf.conf")" = 640 ] && grep -q ^gpgcheck=1 "$SIM/dnf.conf"; }
# alive PID: still there a second later (what ends it has only just been sent)
alive() { local i; for i in {1..10}; do kill -0 "$1" 2>/dev/null || return 1; /usr/bin/sleep 0.1; done; }
# late QUESTION COMMAND...: a y to $W/late once QUESTION stands and COMMAND has run
late() { local q=$1 i; shift; : > "$SIM/out"; { exec 3> "$W/late"; for i in {1..50}; do ! grep -q "$q" "$SIM/out" 2>/dev/null || break; /usr/bin/sleep 0.1; done; "$@"; echo y >&3; } & }
mkfifo "$W/late"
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
ok '! alive "$(cat "$SIM/client")"' "and nothing of the copy is left running"
fresh copyint
touch "$SIM/interrupt_in_copy"; t=$SECONDS
lq install build "$W/image" "$sum"; r=$?
ok '[ $r != 0 ] && [ $((SECONDS - t)) -lt 10 ] && ! alive "$(cat "$SIM/client")" && [ ! -e "$SIM/kdir/vmlinuz" ]' \
   "install: Ctrl-C while the build qube sends nothing: ended at once, and the copy too"
fresh instblip; printf '\x7fELF Solo5 image' > "$W/image"
echo "0 1" > "$SIM/no_answers"
lq install build "$W/image" "$sum"; r=$?
ok '[ $r = 0 ] && ! grep -q qvm-create "$SIM/log" && [ "$(cat "$SIM/prefs/core-tor-u/kernel")" = mirage-tor ] && [ -e "$SIM/policy.d/39-liteqube-mirage-tor.policy" ]' \
   "install again, qubesd silent once: the qube that is there is not taken for a new one"
echo "0 3" > "$SIM/no_answers"
lq install build "$W/image" "$sum"; r=$?
ok '[ $r = 1 ] && ! grep -q qvm-create "$SIM/log" && grep -q "qubesd does not say whether core-tor-u exists: .*install again" "$SIM/out"' \
   "install again, qubesd silent: stops, and says what to type"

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
ok '[ $r = 1 ] && grep -q "fw-tor.s netvm could not be set: fw-tor goes to core-tor" "$SIM/out" && ! grep -q "NOT running" "$SIM/out" && on core-tor && up core-tor && proxy 10.137.0.7' \
   "switch: fw-tor's netvm cannot be set: fw-tor runs on core-tor again"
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
for a in "10.137.0.9 # as text" "$(printf '10.137.0.9\nproxy=')" 10.137.0 ""; do
    fresh badip "$READY"
    echo "$a" > "$SIM/prefs/core-tor-u/ip"
    lq switch; r=$?
    ok '[ $r = 1 ] && on core-tor && ! touched && proxy 10.137.0.7' "switch: '${a//$'\n'/|}' as core-tor-u's address: nothing changed"
done
fresh dnffull "$READY"
echo dnf.conf > "$SIM/fail_tee"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor-u && proxy 10.137.0.7 && [ ! -e "$SIM/dnf.conf.new" ] && grep -q "could not write .*dnf.conf: it is as it was" "$SIM/out" && grep -q "until .* says proxy=socks5h://10.137.0.9:9050" "$SIM/out"' \
   "switch: dnf.conf cannot be written: the old one whole, and exit 1"
fresh oldint "$READY"
touch "$SIM/interrupt_on_shutdown_core-tor"
lq switch; r=$?
ok '[ $r != 0 ] && on core-tor-u && proxy 10.137.0.9' "switch: Ctrl-C while core-tor halts, the last step: dom0's updates go through core-tor-u already"

# A question to qubesd that fails (while it restarts, say) is no "no": it is
# asked again, and without an answer nothing is done on a guess. switch asks
# with qvm-check or qvm-ls: is there core-tor-u, is there fw-tor, (does
# core-tor-u run, until it is ready), has fw-tor halted, has core-tor
for skip in 0 1 2 3; do
    fresh blip$skip "$READY"
    echo "$skip 1" > "$SIM/no_answers"
    lq switch; r=$?
    ok '[ $r = 0 ] && on core-tor-u && ! up core-tor && proxy 10.137.0.9 && ! grep -q LIVE "$SIM/log" && grep -q "core-tor is shut down" "$SIM/out" && [ "$(cat "$SIM/no_answers")" = "0 0" ]' \
       "switch, qubesd silent once (question $((skip + 1))): asked again, and switched"
done
fresh silent1 "$READY"
echo "0 3" > "$SIM/no_answers"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! touched && proxy 10.137.0.7 && ! grep -q "run install" "$SIM/out" && grep -q "qubesd does not say whether core-tor-u exists: nothing was changed; .* switch again" "$SIM/out"' \
   "switch, qubesd silent: nothing changed, and not \"does not exist; run install first\""
fresh silent2 "$READY"
echo "1 3" > "$SIM/no_answers"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! touched && proxy 10.137.0.7 && ! grep -q "there is no fw-tor" "$SIM/out" && grep -q "qubesd does not say whether there is a fw-tor: nothing was changed; .* switch again" "$SIM/out"' \
   "switch, qubesd silent about fw-tor: nothing changed, and not \"there is no fw-tor\""
fresh silentwait "connecting" "connecting" "connecting" "$READY"
echo "2 6" > "$SIM/no_answers"
lq switch; r=$?
ok '[ $r = 0 ] && on core-tor-u && ! grep -q "is not running" "$SIM/out" && [ "$(cat "$SIM/status_n")" = 4 ]' \
   "switch, qubesd silent while core-tor-u gets ready: not taken for stopped"
fresh nohalt1 "$READY"
touch "$SIM/fail_shutdown_fw-tor"; echo "2 1" > "$SIM/no_answers"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! grep -q LIVE "$SIM/log" && grep -q "fw-tor did not halt: fw-tor goes to core-tor" "$SIM/out"' \
   "switch: fw-tor does not halt, and qubesd is silent just then: its netvm not changed under it"
fresh nohalt3 "$READY"
touch "$SIM/fail_shutdown_fw-tor"; echo "2 3" > "$SIM/no_answers"
lq switch; r=$?
ok '[ $r = 1 ] && on core-tor && ! grep -q LIVE "$SIM/log" && grep -q "qubesd does not say whether fw-tor halted: fw-tor goes to core-tor" "$SIM/out"' \
   "the same, and no answer at all: it stays on core-tor"
fresh nonet "$READY"
: > "$SIM/prefs/fw-tor/netvm"; echo 4 > "$SIM/down_on_start_fw-tor"
lq switch; r=$?
ok '[ $r = 1 ] && [ "$(cat "$SIM/prefs/fw-tor/netvm")" = core-tor-u ] && ! grep -q "fw-tor runs on" "$SIM/out" && grep -q "NOT running on no netvm.*By hand: .* fw-tor netvm ..; qvm-start fw-tor" "$SIM/out"' \
   "switch of a fw-tor without a netvm, qubesd gone as it starts: a netvm that cannot be read is not taken for none"
fresh silentold "$READY"
echo "3 3" > "$SIM/no_answers"
lq switch; r=$?
ok '[ $r = 0 ] && on core-tor-u && grep -q "core-tor may still run (qubesd does not say)" "$SIM/out"' "switch, qubesd silent about core-tor at the end: not said to be shut down"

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
fresh backint "$READY"
lq switch; touch "$SIM/interrupt_on_shutdown_core-tor-u"
lq rollback; r=$?
ok '[ $r != 0 ] && on core-tor && proxy 10.137.0.7' "rollback: Ctrl-C while core-tor-u halts, the last step: dom0's updates go through core-tor already"
fresh backblip "$READY"
lq switch; echo "0 1" > "$SIM/no_answers"
lq rollback; r=$?
ok '[ $r = 0 ] && on core-tor && proxy 10.137.0.7' "rollback, qubesd silent once: asked again"
fresh backsilent "$READY"
lq switch; echo "0 3" > "$SIM/no_answers"; : > "$SIM/log"
lq rollback; r=$?
ok '[ $r = 1 ] && on core-tor-u && ! touched && grep -q "qubesd does not say whether there is a fw-tor: nothing was changed; .* rollback again" "$SIM/out"' \
   "rollback, qubesd silent: nothing changed, and not \"there is no fw-tor\""

# pin-guard
opts() { cat "$SIM/prefs/core-tor-u/kernelopts" 2>/dev/null; }
echo y > "$W/yes"; echo n > "$W/no"
fresh pin "$READY"; touch "$SIM/running/core-tor-u"
IN=$W/no lq pin-guard; r=$?
ok '[ $r = 1 ] && [ -z "$(opts)" ] && grep -q "rs.html#details/$FP" "$SIM/out" && grep -q "Pin $FP?.*nothing was changed" <(tr "\n" " " < "$SIM/out")' \
   "pin-guard: shows the guard and where to look it up; no: nothing changed"
lq pin-guard; r=$?
ok '[ $r = 1 ] && [ -z "$(opts)" ] && grep -q -e "--yes" "$SIM/out"' "pin-guard without an answer: nothing changed"
IN=$W/yes lq pin-guard; r=$?
ok '[ $r = 0 ] && [ "$(opts)" = "--guard=$FP" ] && ! grep -q WARNING "$SIM/out"' "pin-guard, yes: pinned; the same guard as before, no warning"
F2=${FP//0/F}; printf 'ready guard=%s circuits=3\n' "$F2" > "$SIM/status"
IN=$W/no lq pin-guard; r=$?
ok '[ $r = 1 ] && [ "$(opts)" = "--guard=$FP" ] && grep -q "WARNING: another guard is pinned now: $FP" "$SIM/out" && grep -q "WARNING: core-tor-u named another guard before" "$SIM/out"' \
   "pin-guard, another guard than before: warned"
lq pin-guard --yes; r=$?
ok '[ $r = 0 ] && [ "$(opts)" = "--guard=$F2" ] && grep -q WARNING "$SIM/out"' "pin-guard --yes: pinned without a question, the warning shown"
fresh pinnew "$READY"
lq switch; printf 'ready guard=%s circuits=3\n' "$F2" > "$SIM/status"; IN=$W/no lq pin-guard
ok 'grep -q "WARNING: core-tor-u named another guard before" "$SIM/out" && grep -q "[0-9] $FP" "$SIM/out"' "pin-guard: the guard seen by switch counts as seen before"
fresh pinhostile "ready guard=$FP circuits=3"; touch "$SIM/running/core-tor-u"; mkdir "$SIM/state"
for i in $(seq 100 130); do echo "2026-01-01T00:00:00 $(printf '%040d' $i)"; done > "$SIM/state/guards"
lq status
ok '[ "$(wc -l < "$SIM/state/guards")" = 20 ] && tail -n 1 "$SIM/state/guards" | grep -q " $FP$"' "status: the guard noted, the last 20 kept"
fresh lines "$READY\nlq-mirage-tor: all is well"; touch "$SIM/running/core-tor-u"
lq status; r=$?
ok '[ $r = 0 ] && [ "$(wc -l < "$SIM/out")" = 2 ] && ! grep -qv "^core-tor-u: " "$SIM/out"' "status: every line is marked as core-tor-u's"
touch "$SIM/status_flood"
lq status; r=$?
ok '[ $r = 0 ] && [ "$(wc -c < "$SIM/out")" -le 4200 ]' "status: a flood from core-tor-u is cut off"
rm "$SIM/status_flood"
for v in "failing: no route, last ready guard=$FP circuits=3" "failing: ready guard=$FP circuits=3" "failing\nready guard=$FP circuits=3"; do
    fresh pinfail "$v"; touch "$SIM/running/core-tor-u"
    lq pin-guard --yes; r=$?
    ok '[ $r = 1 ] && [ -z "$(opts)" ] && grep -q "is not ready" "$SIM/out"' "pin-guard --yes, a status that names a guard and does not begin with ready: refused"
done
fresh pinnot "NOT READY (guard=$FP)"; touch "$SIM/running/core-tor-u"
lq pin-guard --yes; r=$?
ok '[ $r = 1 ] && [ -z "$(opts)" ] && grep -q "is not ready" "$SIM/out"' "pin-guard --yes while core-tor-u is not ready: refused"
fresh pinlate "$READY"; touch "$SIM/running/core-tor-u"; echo "--uplink-tx-gso=on" > "$SIM/prefs/core-tor-u/kernelopts"
newopts() { echo "--uplink-tx-gso=off" > "$SIM/prefs/core-tor-u/kernelopts"; }
late "^Pin " newopts; IN=$W/late lq pin-guard; r=$?; wait
ok '[ $r = 1 ] && [ "$(opts)" = "--uplink-tx-gso=off" ] && grep -q "kernelopts changed while the question stood.*nothing was changed; .* pin-guard again" "$SIM/out"' \
   "pin-guard, kernelopts set to something else while the question stood: not written over"
touch "$SIM/fail_get_core-tor-u_kernelopts"
lq pin-guard --yes; r=$?
ok '[ $r = 1 ] && [ "$(opts)" = "--uplink-tx-gso=off" ] && grep -q "could not read core-tor-u.s kernelopts .*: nothing was changed; .* pin-guard again" "$SIM/out"' \
   "pin-guard, kernelopts cannot be read: nothing changed, and it says so"
for n in 1 3; do
    fresh statblip$n "$READY"; touch "$SIM/running/core-tor-u"; echo "0 $n" > "$SIM/no_answers"
    lq status; r=$?
    ok '[ $r = 0 ] && grep -q "^core-tor-u: ready guard=$FP" "$SIM/out"' "status, qubesd silent $n times: core-tor-u not taken for stopped"
done

# uninstall
P=policy.d/39-liteqube-mirage-tor.policy
installed() { fresh "$1" "$READY"; rm -rf -- "${SIM:?}/prefs/core-tor-u"; lq install build "$W/image" "$sum"; echo 10.137.0.9 > "$SIM/prefs/core-tor-u/ip"; }
whole() { [ -d "$SIM/prefs/core-tor-u" ] && [ -e "$SIM/$P" ] && [ -e "$SIM/kdir/vmlinuz" ]; }
gone() { [ ! -e "$SIM/prefs/core-tor-u" ] && [ ! -e "$SIM/$P" ] && [ ! -e "$SIM/state" ]; }
installed un; lq switch; lq uninstall --yes; r=$?
ok '[ $r = 1 ] && whole && up core-tor-u && grep -q "still on core-tor-u: fw-tor " "$SIM/out"' "uninstall while fw-tor uses core-tor-u: refused"
lq rollback
ok 'grep -q "policy.* stay; .* uninstall removes them" "$SIM/out" && [ -e "$SIM/$P" ]' "rollback: says that the policy stays"
IN=$W/no lq uninstall; r=$?
ok '[ $r = 1 ] && whole && grep -q "nothing was removed" "$SIM/out"' "uninstall, no: nothing removed"
touch "$SIM/fail_ls"; lq uninstall --yes; r=$?; rm "$SIM/fail_ls"
ok '[ $r = 1 ] && whole' "uninstall while qubesd does not answer: nothing removed"
sed -i 's/10.137.0.7/10.137.0.9/' "$SIM/dnf.conf"; lq uninstall --yes; r=$?; sed -i 's/10.137.0.9/10.137.0.7/' "$SIM/dnf.conf"
ok '[ $r = 1 ] && whole && grep -q "updates still go through" "$SIM/out"' "uninstall while dom0's updates go through core-tor-u: refused"
touch "$SIM/fail_ip_core-tor-u"; lq uninstall --yes; r=$?; rm -f "$SIM/fail_ip_core-tor-u"
ok '[ $r = 1 ] && whole' "uninstall, core-tor-u's address cannot be read: nothing removed"
# qubesd goes away while the question stands
late "Remove them" touch "$SIM/qubesd_down"; IN=$W/late lq uninstall; r=$?; wait; rm "$SIM/qubesd_down"
ok '[ $r = 1 ] && whole && grep -q "Remove them.*could not list the qubes (does qubesd answer?): nothing was removed; .* uninstall again" <(tr "\n" " " < "$SIM/out")' \
   "uninstall, qubesd gone while the question stood: nothing removed"
late "Remove them" sed -i 's/10.137.0.7/10.137.0.9/' "$SIM/dnf.conf"; IN=$W/late lq uninstall; r=$?; wait
ok '[ $r = 1 ] && whole && grep -q "updates still go through" "$SIM/out"' "uninstall, dom0's updates pointed at core-tor-u while the question stood: nothing removed"
sed -i 's/10.137.0.9/10.137.0.7/' "$SIM/dnf.conf"
touch "$SIM/running/core-tor-u"; IN=$W/yes lq uninstall; r=$?
ok '[ $r = 0 ] && gone && [ ! -e "$SIM/kdir" ] && on core-tor && proxy 10.137.0.7 && [ -d "$SIM/prefs/core-tor" ]' "uninstall, yes: the qube, the policy, the image and the guards gone, core-tor as it was"
lq uninstall --yes; r=$?
ok '[ $r = 0 ]' "uninstall again: nothing to do"
installed un2; mkdir "$SIM/prefs/other"; echo mirage-tor > "$SIM/prefs/other/kernel"; lq uninstall --yes; r=$?
ok '[ $r = 0 ] && gone && [ -e "$SIM/kdir/vmlinuz" ] && grep -q "kernel of other" "$SIM/out"' "uninstall, another qube on the image: it stays"
other() { installed "$1"; mkdir "$SIM/prefs/other"; echo mirage-tor > "$SIM/prefs/other/kernel"; }
other unmute; touch "$SIM/mute_other"; lq uninstall --yes; r=$?
ok '[ $r = 1 ] && whole && grep -q "qubesd gives no answer about other (qvm-prefs other tells more): nothing was removed; .* uninstall again" "$SIM/out"' \
   "the same, and qubesd says nothing about that qube: nothing removed, the qube named"
other unmute1; echo 1 > "$SIM/mute_other"; lq uninstall --yes; r=$?
ok '[ $r = 0 ] && gone && [ -e "$SIM/kdir/vmlinuz" ] && grep -q "kernel of other" "$SIM/out"' "once only: asked again, and the image stays"
other unkern; touch "$SIM/mute_kernel_other"; lq uninstall --yes; r=$?
ok '[ $r = 0 ] && gone && [ -e "$SIM/kdir/vmlinuz" ] && grep -q "kernel of other" "$SIM/out"' "or nothing about its kernel alone: asked for by itself, and the image stays"
other unkern2; touch "$SIM/mute_kernel_other" "$SIM/fail_get_other_kernel"; lq uninstall --yes; r=$?
ok '[ $r = 1 ] && whole && grep -q "does not say which kernel other has: nothing was removed" "$SIM/out"' "no answer to that either: nothing removed"
installed unhid; echo core-tor-u > "$SIM/prefs/fw-tor/netvm"; rm "$SIM/running/fw-tor"; touch "$SIM/mute_fw-tor"; lq uninstall --yes; r=$?
ok '[ $r = 1 ] && whole && ! grep -q "^qvm-remove" "$SIM/log" && grep -q "no answer about fw-tor " "$SIM/out"' "uninstall, qubesd says nothing about a fw-tor on core-tor-u: nothing removed, fw-tor named"
installed unmy; mv "$SIM/prefs/core-tor-u" "$SIM/prefs/my-core-tor-u"; lq uninstall --yes; r=$?
ok '[ $r = 0 ] && gone && [ -d "$SIM/prefs/my-core-tor-u" ] && grep -q "^core-tor-u is uninstalled$" "$SIM/out"' "uninstall of core-tor-u, which is not there: my-core-tor-u is not taken for it"
installed undot; LQ_MIRAGE_TOR_VM=core.tor-u lq uninstall --yes; r=$?
ok '[ $r = 0 ] && [ -d "$SIM/prefs/core-tor-u" ] && grep -q "^core.tor-u is uninstalled$" "$SIM/out"' "uninstall of core.tor-u, which is not there: core-tor-u is not taken for it"

echo "SUMMARY ${passes} passed, ${fails} failed"
exit $((fails > 0))
