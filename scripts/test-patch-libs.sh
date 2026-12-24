#!/bin/bash
# scripts/apply-patch.sh through scripts/patch-ring.sh and patch-qubes.sh, on toy
# libraries and patches: what they take for a patched tree, and what they
# refuse. SCRIPTS=DIR tests the scripts of another directory.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
SCRIPTS=${SCRIPTS:-$here}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
passes=0; fails=0
ok() {
    if eval "$1"; then passes=$((passes + 1)); echo "PASS $2"
    else fails=$((fails + 1)); echo "FAIL $2"; sed 's/^/     /' "$T/out"; fi
}
mkdir -p "$T/scripts" "$T/patches"; cp "$SCRIPTS"/*patch*.sh "$T/scripts/"; cd "$T"
mkdir -p v0/lib; echo '(version v3.2.1)' > v0/dune-project
for i in {1..30}; do echo "line $i"; done > v0/lib/a.ml; echo "one" > v0/lib/b.ml
cp -r v0 v1; sed -i 's/^line 7$/line 7 fixed/' v1/lib/a.ml; echo new > v1/lib/c.ml; rm v1/lib/b.ml
diff -ruN v0 v1 | grep -v '^diff' > good.patch
sed 's/line 7 fixed/line 7 fixed better/' good.patch > better.patch
sed 's/^ line 9$/ line nine/; s/^ line 10$/ line ten/' good.patch > fuzz.patch   # patch would take it with fuzz
P=patches/shared-memory-ring-3.2.1.patch; stamp=.qubes-mirage-tor-patch
as() { diff -r -x $stamp "$1" d > /dev/null; }                    # as v0 or v1, nothing left behind
run() { bash scripts/patch-ring.sh d > out 2>&1; r=$?; }
fresh() { rm -rf d; cp -r "$1" d; }

cp good.patch $P; fresh v0; run
ok '[ $r = 0 ] && as v1 && ! grep -q warning out' "a library as released: patched"
run
ok '[ $r = 0 ] && as v1 && grep -q "already patched" out' "again: nothing to do"
sed -i 's/line 20/line twenty/' d/lib/a.ml; cp -r d before; run
ok '[ $r != 0 ] && grep -q "d/lib/a.ml is not as the patches left it" out && as before' \
    "a patched file changed since: refused by its name, the tree as it was"
cp v0/lib/a.ml v0/lib/b.ml d/lib/; rm d/lib/c.ml; run
ok '[ $r != 0 ] && grep -q "is not as the patches left it" out && as v0' "the released files put back, the stamp kept: refused"
fresh v0; run; cp better.patch $P; run
ok '[ $r != 0 ] && grep -q "another set of patches\|another version of the patch" out && as v1' "the patch corrected: refused"
cp good.patch $P; fresh v1; run
ok '[ $r = 0 ] && as v1 && grep -q "already patched" out && grep -q "warning: d has no $stamp" out' "patched, without a stamp: known, with a warning"
run
ok '[ $r = 0 ] && ! grep -q warning out' "again, now with its stamp: no warning"
# the stamp of earlier versions of the scripts: the hash of the patch and no more
fresh v1; sha256sum < $P | cut -d' ' -f1 > d/$stamp; run
ok '[ $r = 0 ] && as v1 && [ "$(wc -l < d/$stamp)" -gt 1 ]' "an earlier version's stamp on a patched tree: known, the stamp renewed"
fresh v0; sha256sum < $P | cut -d' ' -f1 > d/$stamp; run
ok '[ $r != 0 ] && grep -q "and it is not" out && as v0' "an earlier version's stamp on a tree that is not patched: refused"
cp fuzz.patch $P; fresh v0; run
ok '[ $r != 0 ] && as v0' "a patch that fits only with fuzz: refused, the tree left as it was"
fresh v0; sed 's/^line 9$/line nine/; s/^line 10$/line ten/' v1/lib/a.ml > d/lib/a.ml; cp v1/lib/c.ml d/lib/; rm d/lib/b.ml
cp good.patch $P; cp -r d before2; run
ok '[ $r != 0 ] && as before2 && [ ! -e d/$stamp ]' "a tree that the patch leaves only with fuzz: not taken for a patched one"

# a git pin: known by the hash of one file
echo '(name mirage-qubes)' > v0/dune-project; mv v0/lib/a.ml v0/lib/rExec.ml
cp -r v0 v2; sed -i 's/^line 7$/line 7 fixed/' v2/lib/rExec.ml
diff -ruN v0 v2 | grep -v '^diff' > patches/mirage-qubes-2.1.0.patch
fresh v0; bash scripts/patch-qubes.sh d > out 2>&1; r=$?
ok '[ $r != 0 ] && grep -q "lib/rExec.ml differs" out && as v0' "mirage-qubes at another commit than the pin: refused"
sed -i "s/909372db52542ef933c7f0677251ffd60d9a96bf5060c2a7dd88d77e3fc9f56e/$(sha256sum < v0/lib/rExec.ml | cut -d' ' -f1)/" scripts/patch-qubes.sh
bash scripts/patch-qubes.sh d > out 2>&1 && bash scripts/patch-qubes.sh d >> out 2>&1; r=$?
ok '[ $r = 0 ] && as v2 && grep -q "already patched" out' "mirage-qubes at the pin: patched, once"
echo "SUMMARY $passes passed, $fails failed"
[ "$fails" = 0 ]
