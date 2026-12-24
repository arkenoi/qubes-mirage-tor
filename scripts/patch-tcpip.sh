#!/bin/bash
# Apply patches/mirage-tcpip-9.0.1.patch to a mirage-tcpip 9.0.1 source tree
# (the Xen build's unikernel/duniverse/mirage-tcpip, or vendor/mirage-tcpip
# for the unix harness). Idempotent: a tree patched with this version of
# the patch is left alone (.qubes-mirage-tor-patch in it holds the patch's
# sha256). A tree that carries another version of the patch is refused,
# never built half patched: start again from a pristine one (reverse the
# old version with patch -R -p1 and delete the stamp, or in the Xen tree
# an opam monorepo pull from the lock, never make depend;
# scripts/vendor-tcpip.sh for vendor/).
#
# Why: mirage-tcpip 9.0.1 (and 9.0.2, the latest release) never wakes a
# read, write or close waiting on a connection that dies, has no way to
# abort a connection, keeps every out-of-order segment, and parks a thread
# per segment once an application stops reading; and it checks only the
# first byte of a segment against the window, which with aggregated (GSO)
# segments of up to 64 KB let one segment run far past it; and it shows no
# way to see what the peer has not acknowledged, which the control port
# needs to bound what a session holds (Flow.unacked); and every segment a
# connection received started a new keep-alive timer (the cancelled one
# stayed queued for 5 minutes), while with output stalled every segment's
# thread waited to hand its ACK over and every partial ACK in fast
# recovery started a retransmission that waited for ever; and a peer that
# advertised a tiny MSS (down to 88) got segments that small, so that what
# a connection may hold, counted in payload bytes, cost several times the
# memory (now at least 536 bytes a segment); and a reset that came while a
# connection was in SYN-RECEIVED closed it without its close hook, so its
# SYN-ACK went out again and its keep-alive (started with the pcb) held it
# for 5 minutes of probes (now the hook runs, and keep-alive starts once a
# connection is established); and a second SYN before the handshake was
# done made a second connection and left the first in the stack for 3
# minutes, counted nowhere, to take whatever connection then had the
# addresses and ports out of the table (now the same SYN gets the same
# SYN-ACK, and another one ends the old connection); and a connection the
# application closed was counted nowhere while it waited for the peer to
# acknowledge its FIN (about 3 minutes for a peer that acknowledges
# nothing), so the patch counts those and the bytes they hold
# (Flow.lingering) and resets the oldest on request
# (Flow.reset_oldest_lingering), for Term to cap; and nothing could end
# the connections with one peer, those in their handshake included, when
# it goes (Flow.drop_peer, for Term.drop_client); and our own connections
# were opened from ports that counted up by one (now drawn at random); and
# TCP could send nothing longer than the MSS, so a netvm that takes
# aggregated frames got none (Flow.set_tso and Static_ipv4.set_tso, which
# the uplink calls with --uplink-tx-gso=on; a connection for which they do
# nothing sends what it sent before them). See the patch's PATCH
# comments, README "Audit", README "GSO" and README "Memory".
set -euo pipefail
dir=${1:?usage: patch-tcpip.sh MIRAGE_TCPIP_DIR}
p=$(realpath "$(dirname "$0")/../patches/mirage-tcpip-9.0.1.patch")
stamp=$dir/.qubes-mirage-tor-patch
want=$(sha256sum < "$p" | cut -d' ' -f1)
grep -q '^(version v9.0.1)' "$dir/dune-project" || { echo "patch-tcpip: $dir is not mirage-tcpip 9.0.1" >&2; exit 1; }
pristine="start again from a pristine mirage-tcpip 9.0.1 (patch -R -p1 the old version and delete the stamp; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or scripts/vendor-tcpip.sh)"
if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
        echo "patch-tcpip: $dir already patched"
        exit 0
    fi
    echo "patch-tcpip: $dir carries another version of the patch: $pristine" >&2
    exit 1
fi
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    # patched with this version before the stamp existed
    echo "$want" > "$stamp"
    echo "patch-tcpip: $dir already patched"
elif patch -d "$dir" -p1 -N --dry-run -s -f < "$p" >/dev/null 2>&1; then
    patch -d "$dir" -p1 -N -s -f < "$p"
    echo "$want" > "$stamp"
    echo "patch-tcpip: patched $dir"
else
    echo "patch-tcpip: the patch does not apply to $dir (another version of it, or local changes): $pristine" >&2
    exit 1
fi
