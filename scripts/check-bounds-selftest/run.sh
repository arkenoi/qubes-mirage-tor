#!/bin/sh
# The checker's self-test: each case's stdout, stderr and exit status, to be
# compared with expected.txt (dune runtest does; by hand:
#   sh scripts/check-bounds-selftest/run.sh | diff scripts/check-bounds-selftest/expected.txt -).
# a.ml: a "bound:" note on the line above counts; "bound: none" does not; a
#   "bounds:" note covers its whole definition, but "bounds: none" and
#   "bounds: TODO" cover nothing; an allocation of a literal size is
#   exempt; comments and strings are not code.
# b.ml with b.base, b2.base, b3.base, b4.base: the baseline is a multiset
#   (one line tolerates one copy); a line tolerating nothing fails (the
#   baseline only shrinks); a line without a reason fails.
here=$(cd "$(dirname "$0")" && pwd)
chk="$here/../check-bounds.sh"
run() {
  echo "== $*"
  out=$(sh "$chk" "$@" 2>"$tmp")
  st=$?
  [ -n "$out" ] && printf '%s\n' "$out"
  sed 's/^/stderr: /' "$tmp"
  echo "exit $st"
}
tmp=$(mktemp "${TMPDIR:-/tmp}/check-bounds-selftest.XXXXXX") || exit 2
trap 'rm -f "$tmp"' EXIT
cd "$here" || exit 2
run a.ml
run b.ml
run -baseline b.base b.ml
run -baseline b2.base b.ml
run -baseline b3.base b.ml
run -baseline b4.base b.ml
run -mkbaseline -baseline b.base b.ml
run -C . b.ml
run missing.ml
run
