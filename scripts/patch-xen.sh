#!/bin/bash
# Apply patches/mirage-xen-9.0.1.patch to a mirage-xen 9.0.1 source tree
# (the Xen build's unikernel/duniverse/mirage-xen). Idempotent: a tree
# patched with this version of the patch is left alone
# (.qubes-mirage-tor-patch in it holds the patch's sha256). A tree that
# carries another version of the patch is refused, never built half
# patched: start again from a pristine one (reverse the old
# version with patch -R -p1 and delete the stamp, or an opam monorepo pull
# from the lock, never make depend, or the release tarball the lock names).
#
# Why: mirage-xen 9.0.1's main loop moves the sleeps started since its last
# iteration into the timer heap only when it is about to block (no paused
# thread, no event channel pending). Under sustained traffic it rarely is:
# no timer started meanwhile fired (timeouts, the memory budget's checks),
# and every such sleep, cancelled or not, waited in a list until the loop
# idled. The patch moves them on every iteration.
#
# Then a cancelled sleeper (the timeout of every Lwt.pick that finished
# first) stayed in the timer heap until its own deadline, about 100 bytes
# for every timeout started: the patch rebuilds the heap without them once
# it has grown past twice what was live at the last rebuild plus 1024, and
# Xen_os.Time.stats gives its size for the memory line.
#
# And Export.get waited with no limit for a free grant reference, so once
# grants had leaked the next uplink hung with nothing logged: it now fails
# (Failure "Grant table full").
#
# And taking a grant back (gnttab.c) compared the grant's flags with the ones
# from before the first try, so a peer that began to use the page at that
# moment held the unikernel until it was done: it now answers "in use".
#
# And Memory gains two readings for the memory line and budget:
# footprint_words (dlmalloc's malloc_footprint) and ocaml_pool_words (the
# OCaml runtime's pools in use and their high-water mark), from
# lib/bindings/memstat.c. See the patch's PATCH comments and README
# "Memory".
set -euo pipefail
dir=${1:?usage: patch-xen.sh MIRAGE_XEN_DIR}
p=$(realpath "$(dirname "$0")/../patches/mirage-xen-9.0.1.patch")
stamp=$dir/.qubes-mirage-tor-patch
want=$(sha256sum < "$p" | cut -d' ' -f1)
grep -q '^(version v9.0.1)' "$dir/dune-project" || { echo "patch-xen: $dir is not mirage-xen 9.0.1" >&2; exit 1; }
pristine="start again from a pristine mirage-xen 9.0.1 (patch -R -p1 the old version and delete the stamp; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or the release tarball)"
if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
        echo "patch-xen: $dir already patched"
        exit 0
    fi
    echo "patch-xen: $dir carries another version of the patch: $pristine" >&2
    exit 1
fi
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    # patched with this version before the stamp existed
    echo "$want" > "$stamp"
    echo "patch-xen: $dir already patched"
elif patch -d "$dir" -p1 -N --dry-run -s -f < "$p" >/dev/null 2>&1; then
    patch -d "$dir" -p1 -N -s -f < "$p"
    echo "$want" > "$stamp"
    echo "patch-xen: patched $dir"
else
    echo "patch-xen: the patch does not apply to $dir (another version of it, or local changes): $pristine" >&2
    exit 1
fi
