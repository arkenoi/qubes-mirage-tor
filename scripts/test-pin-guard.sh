#!/bin/bash
# test-pin-guard.sh [SCRIPT]: what liteqube/lq-mirage-tor.sh pin-guard makes
# of a kernelopts string, and what it says it drops. Runs anywhere qubesadmin
# is installed (an AppVM has it): qvm-prefs, qvm-run and sudo are stand-ins on
# PATH, made here in a temporary directory, and nothing reaches dom0. The one for
# qvm-prefs reads its arguments with qubesadmin's own parser, which is what
# refused a lone "--guard=FP" (the value goes after "--").
set -u
script=${1:-$(cd "$(dirname "$0")/.." && pwd)/liteqube/lq-mirage-tor.sh}
/usr/bin/python3 -Ic 'import qubesadmin.tools.qvm_prefs' || { echo "test-pin-guard: needs qubesadmin (python3-qubesadmin)" >&2; exit 2; }
dir=$(mktemp -d)
trap 'rm -rf -- "${dir:?}"' EXIT
mkdir "${dir}/bin"

cat > "${dir}/bin/qvm-prefs" <<'PY'
#!/usr/bin/python3 -I
import argparse, os, sys
from qubesadmin.tools import qvm_prefs
ns = argparse.ArgumentParser.parse_args(qvm_prefs.get_parser(1), sys.argv[1:])
assert ns.VMNAME in ("core-tor-u", ["core-tor-u"]) and ns.property == "kernelopts", ns
if ns.value is None:
    print(open(os.environ["MOCK_OPTS"]).read())
else:
    open(os.environ["MOCK_OPTS"], "w").write(ns.value)
PY
cat > "${dir}/bin/qvm-run" <<'SH'
#!/bin/sh
printf '%s' "${MOCK_STATUS}"
SH
printf '#!/bin/sh\nexec "$@"\n' > "${dir}/bin/sudo"
chmod +x "${dir}/bin/qvm-prefs" "${dir}/bin/qvm-run" "${dir}/bin/sudo"
export LQ_MIRAGE_TOR_STATE="${dir}/state"

FP=0123456789ABCDEF0123456789ABCDEF01234567
OLD=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
pass=0; fail=0

# check NAME STATUS BEFORE AFTER DROPPED: kernelopts BEFORE and AFTER, and the
# words the script says it drops
check() {
    local out got said
    printf '%s' "$3" > "${dir}/opts"
    out=$(cd "${dir}" && PATH="${dir}/bin:/usr/bin:/bin" MOCK_OPTS="${dir}/opts" MOCK_STATUS="$2" bash "${script}" pin-guard --yes 2>&1 < /dev/null)
    got=$(cat "${dir}/opts")
    said=$(sed -n 's/^dropped from kernelopts: \(.*\) (pin-guard keeps .*/\1/p' <<<"${out}")
    if [ "${got}" = "$4" ] && [ "${said}" = "$5" ]; then
        pass=$((pass + 1)); echo "PASS $1: [$3] -> [${got}]${said:+, dropped: ${said}}"
    else
        fail=$((fail + 1)); echo "FAIL $1: [$3] -> [${got}], dropped: [${said}]; expected [$4], dropped: [$5]"
    fi
}
ready() { check "$1" "ready guard=${FP} circuits=3 streams=0" "$2" "--guard=${FP}$3" "${4:-}"; }
refused() { check "$1" "bootstrapping; ..." "$2" "$2" ""; }

ready "nothing set" "" ""
ready "a guard set" "--guard=${OLD}" ""
ready "a guard set, after a space" "--guard ${OLD}" ""
refused "not ready" "--pow-min-effort=50"
refused "not ready, sends on" "--uplink-tx-gso=on"

ready "effort" "--pow-min-effort=50" " --pow-min-effort=50"
ready "effort after a guard" "--guard=${OLD} --pow-min-effort=50" " --pow-min-effort=50"
ready "effort after a space" "--pow-min-effort 50" " --pow-min-effort=50"
ready "a large effort" "--pow-min-effort=99999999999" " --pow-min-effort=99999999999"
ready "efforts, good and bad" "--pow-min-effort=50 junk --pow-min-effort=7 --pow-min-effort=-1" " --pow-min-effort=7" "junk --pow-min-effort=-1"
ready "a bad effort" "--guard=${OLD} --pow-min-effort=abc" "" "--pow-min-effort=abc"
ready "an empty effort" "--pow-min-effort= --pow-min-effort" "" "--pow-min-effort= --pow-min-effort"

ready "sends on" "--uplink-tx-gso=on" " --uplink-tx-gso=on"
ready "sends off" "--guard=${OLD} --uplink-tx-gso=off" " --uplink-tx-gso=off"
ready "sends ON" "--uplink-tx-gso=ON" " --uplink-tx-gso=on"
ready "sends On" "--uplink-tx-gso=On" " --uplink-tx-gso=on"
ready "sends Off" "--uplink-tx-gso=Off" " --uplink-tx-gso=off"
ready "sends on, after a space" "--uplink-tx-gso on" " --uplink-tx-gso=on"
ready "sends on, after spaces" "--uplink-tx-gso   on --guard   ${OLD}" " --uplink-tx-gso=on"
ready "sends on, in quotes" '--uplink-tx-gso="on"' " --uplink-tx-gso=on"
ready "sends on, all in quotes" '"--uplink-tx-gso=on"' " --uplink-tx-gso=on"
ready "sends on, then off" "--uplink-tx-gso=on --uplink-tx-gso=off --uplink-tx-gso=junk" " --uplink-tx-gso=off" "--uplink-tx-gso=junk"
ready "not quite on" "--uplink-tx-gso=yes --uplink-tx-gso=on; --uplink-tx-gso=onx --UPLINK-TX-GSO=on" "" \
    "--uplink-tx-gso=yes --uplink-tx-gso=on; --uplink-tx-gso=onx --UPLINK-TX-GSO=on"

ready "both" "--pow-min-effort=50 --guard=${OLD} --uplink-tx-gso=on" " --uplink-tx-gso=on --pow-min-effort=50"
ready "both, after spaces" "--pow-min-effort 5 --uplink-tx-gso on" " --uplink-tx-gso=on --pow-min-effort=5"
ready "one without a value before the other" "--uplink-tx-gso --pow-min-effort=50" " --pow-min-effort=50" "--uplink-tx-gso"
ready "options pin-guard does not keep" "-l *:debug --uplink-tx-gso=on swiotlb=2048" " --uplink-tx-gso=on" "-l *:debug swiotlb=2048"

echo "${pass} passed, ${fail} failed"
[ "${fail}" = 0 ]
