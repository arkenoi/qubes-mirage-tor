#!/bin/bash
# Apply patches/mirage-net-xen-2.1.9.patch to a mirage-net-xen 2.1.9 source
# tree (the Xen build's unikernel/duniverse/mirage-net-xen). Idempotent: a
# tree patched with this version of the patch is left alone
# (.qubes-mirage-tor-patch in it holds the patch's sha256). A tree that
# carries another version of the patch is refused, never built half
# patched: start again from a pristine one (reverse the old
# version with patch -R -p1 and delete the stamp, or an opam monorepo pull
# from the lock, never make depend, or the release tarball the lock names).
#
# Why: the 2.1.9 netfront reads a receive response's status unsigned, so
# an error status from the netvm (-1, or a failed grant copy) became a
# size of up to 65535; assembling that frame raised, and the frame's ring
# pages (up to 18 with GSO) never went back to the ring, which then ran
# dry with nothing noticing. The patch reads the status signed, rejects a
# slot whose data leaves its page (as xen-netfront does), and gives back
# every page and descriptor slot of a frame it drops.
#
# A received frame longer than any IPv4 packet (65,549 bytes with the
# Ethernet header; a netvm can chain the whole ring, 1 MB, into one) is
# dropped before it is assembled, its pages and descriptor slots given
# back (Netif.rx_oversize), as xen-netfront drops a frame of too many
# slots; 2.1.9 allocated and copied all of it first.
#
# It also closes a vif, or ends the uplink's listen, when the peer breaks
# the ring protocol (Ring.Ring_overflow: it needs the shared-memory-ring
# patch, scripts/patch-ring.sh). A device that is closed while its listen
# loop is in the middle of the client's frames is not touched any more: its
# rings are unmapped at once, and 2.1.9 looked only when it read them.
#
# A backend no longer waits, holding tx_mutex, for its client to post
# receive requests (a client that stopped posting held every later writer,
# and their frames, for good): with too few posted, the frame's bytes wait
# in the vif's backlog and go out, in order, as requests come, as Linux's
# netback queues them; at most 256 frames and 128 KB a vif and 256 KB for
# all (Netif.backlogged), past which the oldest are dropped and counted
# (Netif.rx_starved).
#
# And a frontend's disconnect gives back what it holds: every receive
# page's grant and both rings' (a grant the netvm still maps is retried in
# the background), the transmit pool and the event channel; both rings are
# shut down, so a writer waiting for a slot ends with Disconnected. Each
# netvm restart kept about 258 grant references and 1 MB, and the grant
# table has 2040. The pages behind grants the netvm still maps are counted
# (Netif.held_after_disconnect), and connect makes no new netfront while
# more than 256 KB are, naming the domains that keep them: a netvm that
# kept every page pinned about 1.5 MB per uplink rebuild. A disconnected
# netfront tells its backend through xenstore that it closed (2.1.9 never
# did, so a backend that stayed up kept even the rings mapped), and the
# next netfront for the vif waits until the backend has left Connected. A
# netfront that fails to connect, or whose caller gives up waiting for the
# backend (the uplink's rebuild has a deadline), gives back what it made.
# A grant that cannot be had (Export.get fails with the mirage-xen patch)
# drops a frame or fails the connect, never waits.
#
# A frame the netvm answers with an error is lost, and no more than that:
# it is counted (Netif.tx_answers) and logged at the first, 10th, 100th, ..
# (2.1.9 raised at the async hook for each one), and a response's status
# may have any value (one that has no name ended 2.1.9's listen). A backend
# closed in the middle of its client's frames is left alone at once, and a
# cancelled listen leaves what the netvm still maps to be freed later. See
# the patch's PATCH comments and README "GSO".
set -euo pipefail
dir=${1:?usage: patch-netxen.sh MIRAGE_NET_XEN_DIR}
p=$(realpath "$(dirname "$0")/../patches/mirage-net-xen-2.1.9.patch")
stamp=$dir/.qubes-mirage-tor-patch
want=$(sha256sum < "$p" | cut -d' ' -f1)
grep -q '^(version v2.1.9)' "$dir/dune-project" || { echo "patch-netxen: $dir is not mirage-net-xen 2.1.9" >&2; exit 1; }
pristine="start again from a pristine mirage-net-xen 2.1.9 (patch -R -p1 the old version and delete the stamp; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or the release tarball)"
if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
        echo "patch-netxen: $dir already patched"
        exit 0
    fi
    echo "patch-netxen: $dir carries another version of the patch: $pristine" >&2
    exit 1
fi
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    # patched with this version before the stamp existed
    echo "$want" > "$stamp"
    echo "patch-netxen: $dir already patched"
elif patch -d "$dir" -p1 -N --dry-run -s -f < "$p" >/dev/null 2>&1; then
    patch -d "$dir" -p1 -N -s -f < "$p"
    echo "$want" > "$stamp"
    echo "patch-netxen: patched $dir"
else
    echo "patch-netxen: the patch does not apply to $dir (another version of it, or local changes): $pristine" >&2
    exit 1
fi
