#!/bin/bash
# What bootstrap-toolchain.sh and build-libseccomp.sh make of a download that is
# not the pinned file, with a wget, make and pkg-config that only pretend.
# Every case has a new, empty home directory. Nothing is fetched.
# SCRIPTS=DIR tests the scripts of another directory.
set -uo pipefail
SCRIPTS=$(cd "${SCRIPTS:-$(dirname "$0")}" && pwd) || exit 1
T=$(mktemp -d) && [ -d "$T" ] || exit 1
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
passes=0; fails=0; case=0
ok() {
    if eval "$1"; then passes=$((passes + 1)); echo "PASS $2"
    else fails=$((fails + 1)); echo "FAIL $2"; sed 's/^/     /' "$T/out"; fi
}
export SERVED="$T/served" RAN="$T/ran"
mkdir bin
# serves $SERVED under the name asked for, as wget would
cat > bin/wget <<'END'
#!/bin/bash
[ -e "$SERVED" ] || exit 4
out=
while [ $# -gt 0 ]; do case "$1" in -O) out="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done
echo "wget ${url##*/}" >> "$RAN"
cat "$SERVED" > "${out:-${url##*/}}"
END
for i in make pkg-config; do printf '#!/bin/sh\necho %s >> "$RAN"\n' $i > bin/$i; done
chmod 755 bin/*
PATH="$T/bin:$PATH"
[ "$(command -v wget)" = "$T/bin/wget" ] || { echo "the pretended wget is not in front" >&2; exit 1; }
fresh() { case=$((case + 1)); H="$T/home$case"; mkdir -p "$H/bin" "$H/.local/include" "$H/.local/bin"; : > ran; }
run() { HOME="$H" bash "$SCRIPTS/$1" > out 2>&1 < /dev/null; r=$?; }
program() { printf '#!/bin/sh\n%s\n' "$2" > "$1"; chmod 755 "$1"; }

# another program where opam should be: it says that it was run
program served 'echo "opam $1" >> "$RAN"'
fresh; touch "$H/.local/include/gmp.h"; run bootstrap-toolchain.sh
ok '[ $r != 0 ] && ! grep -q "^opam" ran' "another opam: the script stops before it runs it"
ok '[ ! -e "$H/bin/opam" ]' "and it is not installed, where a later run would take it"
ok '[ -d "$H/.local/src" ] && [ -z "$(ls "$H/.local/src")" ]' "nor left among the downloads"

# archives that would build, as gmp, gperf and libseccomp
for d in gmp-6.3.0 gperf-3.1 libseccomp-2.5.5; do
    mkdir -p a/$d; program a/$d/configure 'echo configure >> "$RAN"'
done
tar cJf served -C a gmp-6.3.0
fresh; program "$H/bin/opam" ''; run bootstrap-toolchain.sh
ok '[ $r != 0 ] && grep -q "^wget gmp" ran && ! grep -q "configure\|make" ran' "another gmp: not built"
tar czf served -C a gperf-3.1 libseccomp-2.5.5
fresh; program "$H/.local/bin/gperf" ''; run build-libseccomp.sh
ok '[ $r != 0 ] && grep -q "^wget libseccomp" ran && ! grep -q "configure\|make" ran' \
    "another libseccomp: not built"

# fetch itself, with a hash that fits
if [ -e "$SCRIPTS/fetch.sh" ]; then
    . "$SCRIPTS/fetch.sh"
    sum=$(sha256sum < served | cut -d' ' -f1)
    get() { fetch https://example.invalid/f "$sum" f > out 2>&1; r=$?; }
    get
    ok '[ $r = 0 ] && cmp -s served f && [ ! -e f.part ]' "the pinned file: kept under its name"
    : > ran; get
    ok '[ $r = 0 ] && [ ! -s ran ]' "again: not fetched again"
    echo changed > f; get
    ok '[ $r != 0 ] && grep -q "remove it" out' "a file from before that is not it: refused, with what to do"
    rm f served; get
    ok '[ $r != 0 ] && [ ! -e f ] && [ ! -e f.part ]' "no connection: nothing is left"
fi
echo "$passes passed, $fails failed"
[ $fails = 0 ]
