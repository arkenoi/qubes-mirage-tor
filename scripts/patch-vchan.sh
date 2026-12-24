#!/bin/bash
# Apply patches/vchan-6.0.2.patch to a vchan 6.0.2 source tree
# (the Xen build's unikernel/duniverse/ocaml-vchan). Idempotent: a tree patched
# with this version of the patch is left alone (.qubes-mirage-tor-patch in
# it holds the patch's sha256). A tree that carries another version of the
# patch is refused, never built half patched: start again from a pristine
# one (reverse the old version with patch -R -p1 and delete the stamp, or
# an opam monorepo pull from the lock, never make depend, or the release
# tarball the lock names).
#
# Why: a vchan client read the server's ring orders from the shared page
# and allocated one array entry per page of ring (2^(order-12)) before
# anything checked them: an order of 33 to 40 took 16 MB to 2 GB at once.
# The patch refuses an order above 20 (1 MB rings, the most this library
# offers as a server and libxenvchan accepts), and grant references that
# would not fit in the page, before that allocation.
#
# And an end that we had closed was still read and written: a client's
# pages are unmapped by then, a page fault. It now says that it is closed.
# See the patch's PATCH comments.
set -euo pipefail
dir=${1:?usage: patch-vchan.sh OCAML_VCHAN_DIR}
p=$(realpath "$(dirname "$0")/../patches/vchan-6.0.2.patch")
stamp=$dir/.qubes-mirage-tor-patch
want=$(sha256sum < "$p" | cut -d' ' -f1)
grep -q '^(version v6.0.2)' "$dir/dune-project" || { echo "patch-vchan: $dir is not vchan 6.0.2" >&2; exit 1; }
pristine="start again from a pristine vchan 6.0.2 (patch -R -p1 the old version and delete the stamp; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or the release tarball)"
if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
        echo "patch-vchan: $dir already patched"
        exit 0
    fi
    echo "patch-vchan: $dir carries another version of the patch: $pristine" >&2
    exit 1
fi
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    # patched with this version before the stamp existed
    echo "$want" > "$stamp"
    echo "patch-vchan: $dir already patched"
elif patch -d "$dir" -p1 -N --dry-run -s -f < "$p" >/dev/null 2>&1; then
    patch -d "$dir" -p1 -N -s -f < "$p"
    echo "$want" > "$stamp"
    echo "patch-vchan: patched $dir"
else
    echo "patch-vchan: the patch does not apply to $dir (another version of it, or local changes): $pristine" >&2
    exit 1
fi
