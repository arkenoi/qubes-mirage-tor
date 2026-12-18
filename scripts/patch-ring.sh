#!/bin/bash
# Apply patches/shared-memory-ring-3.2.1.patch to a shared-memory-ring
# 3.2.1 source tree (the Xen build's unikernel/duniverse/shared-memory-ring).
# Idempotent: a tree patched with this version of the patch is left alone
# (.qubes-mirage-tor-patch in it holds the patch's sha256). A tree that
# carries another version of the patch is refused, never built half
# patched: start again from a pristine one (reverse the old
# version with patch -R -p1 and delete the stamp, or an opam monorepo pull
# from the lock, never make depend, or the release tarball the lock names).
#
# Why: the ring's producer indices are 32-bit counters its peer writes (a
# client qube's netfront for our netback, the netvm's netback for our
# uplink). 3.2.1 compared them with [!=] against private counters that
# grew past 2^32: one index set behind ours made the consumer loop run
# without end, one far ahead made it hand up to 2^32 slots to netif, which
# keeps each one; an honest ring would have done the same after 2^32
# slots. The patch keeps the counters modulo 2^32, compares masked
# distances, and refuses (Ring.Ring_overflow, nothing consumed) more
# requests unanswered than the ring has slots, a request producer moved
# back behind the requests already consumed (netback always holds requests
# it consumed and has not answered: without this one check the loop ran
# about 2^32 times), or more responses than requests; the net-xen patch
# then closes that vif or uplink. It also
# turns lwt_ring's printf on a response with an unknown id into a
# rate-limited warning. See the patch's PATCH comments.
set -euo pipefail
dir=${1:?usage: patch-ring.sh SHARED_MEMORY_RING_DIR}
p=$(realpath "$(dirname "$0")/../patches/shared-memory-ring-3.2.1.patch")
stamp=$dir/.qubes-mirage-tor-patch
want=$(sha256sum < "$p" | cut -d' ' -f1)
grep -q '^(version v3.2.1)' "$dir/dune-project" || { echo "patch-ring: $dir is not shared-memory-ring 3.2.1" >&2; exit 1; }
pristine="start again from a pristine shared-memory-ring 3.2.1 (patch -R -p1 the old version and delete the stamp; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or the release tarball)"
if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
        echo "patch-ring: $dir already patched"
        exit 0
    fi
    echo "patch-ring: $dir carries another version of the patch: $pristine" >&2
    exit 1
fi
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    # patched with this version before the stamp existed
    echo "$want" > "$stamp"
    echo "patch-ring: $dir already patched"
elif patch -d "$dir" -p1 -N --dry-run -s -f < "$p" >/dev/null 2>&1; then
    patch -d "$dir" -p1 -N -s -f < "$p"
    echo "$want" > "$stamp"
    echo "patch-ring: patched $dir"
else
    echo "patch-ring: the patch does not apply to $dir (another version of it, or local changes): $pristine" >&2
    exit 1
fi
