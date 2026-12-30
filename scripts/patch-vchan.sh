#!/bin/bash
# Apply patches/vchan-6.0.2.patch to a vchan 6.0.2 source tree
# (the Xen build's unikernel/duniverse/ocaml-vchan). Idempotent: a tree patched
# with this version of the patch is left alone (.qubes-mirage-tor-patch in
# it holds its hash and the patched files'). A tree that carries another version of the
# patch is refused, never built half patched: start again from a pristine
# one (reverse the old version with patch -R -p1 and delete the stamp, or
# an opam monorepo pull from the lock, never make depend, or the release
# tarball the lock names).
#
# Why: a vchan client read the server's ring orders from the shared page
# and allocated one array entry per page of ring (2^(order-12)) before
# anything checked them: an order of 33 to 40 took 16 MB to 2 GB at once.
# The patch refuses an order above 16 (64 KB rings, the most Qubes' servers
# ask for; seven vchans of order 20 filled the window that all pages of
# other domains are mapped in), and grant references that would not fit in
# the page, before that allocation.
#
# And an end that we had closed was still read and written: a client's
# pages are unmapped by then, a page fault. It now says that it is closed.
#
# And what the peer wrote to the shared page after the set-up (a live byte
# that is none, another ring order, indices that cannot be) made reads and
# writes raise. The vchan is closed then, and the rings have the size they
# were set up with.
#
# And a client whose set-up failed half way (a bad event channel port or
# grant reference) kept what it had mapped and bound by then. It gives
# that back.
# See the patch's PATCH comments.
set -euo pipefail
dir=${1:?usage: patch-vchan.sh OCAML_VCHAN_DIR}
p=$(realpath "$(dirname "$0")/../patches/vchan-6.0.2.patch")
grep -q '^(version v6.0.2)' "$dir/dune-project" || { echo "patch-vchan: $dir is not vchan 6.0.2" >&2; exit 1; }
how="Start again from a pristine vchan 6.0.2 (patch -R -p1 the old version and delete $dir/.qubes-mirage-tor-patch; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or the release tarball)"
exec "$(dirname "$0")/apply-patch.sh" patch-vchan "$dir" "$p" "$how"
