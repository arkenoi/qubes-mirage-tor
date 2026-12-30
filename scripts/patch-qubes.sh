#!/bin/bash
# Apply patches/mirage-qubes-2.1.0.patch to the mirage-qubes source tree the
# lock pins (git 9196ab9, the Xen build's unikernel/duniverse/mirage-qubes).
# Idempotent: a tree patched with this version of the patch is left alone
# (.qubes-mirage-tor-patch in it holds its hash and the patched files'). A tree that
# carries another version of the patch is refused, never built half
# patched: start again from a pristine one (reverse the old version with
# patch -R -p1 and delete the stamp, or an opam monorepo pull from the
# lock, never make depend).
#
# A git pin has no (version) line in its dune-project, so the pristine tree
# is known by the sha256 of its lib/rExec.ml, which is checked after the
# stamp and after the patched-already test (a tree this script patched has
# another rExec.ml).
#
# Why: the qrexec agent's client calls (the unikernel's liteqube.SignalTor
# to dom0) had no way to close their vchan: each call kept a shared page,
# its grant reference and an event channel for good, on the grant table
# the uplink needs too. The patch adds RExec.Client_flow.close, which read
# calls once the call has ended. And a message's body length is the
# peer's word: read_exactly took up to 2 GB for one header. The patch
# refuses a length past the protocol's (64 KB and the exec parameters for
# qrexec, 3 KB for QubesDB) and closes that vchan. And closing a call to
# us never fails: what the caller made the last writes raise was an
# uncaught exception. And a call to us is given up when its caller does
# not connect, say hello or take the call's end in time (with a sleep from
# the unikernel), and there are at most 96 at a time, 48 of one domain. Its
# handler can ask for its domain id (Flow.domid). See the patch's PATCH
# comments.
set -euo pipefail
dir=${1:?usage: patch-qubes.sh MIRAGE_QUBES_DIR}
p=$(realpath "$(dirname "$0")/../patches/mirage-qubes-2.1.0.patch")
grep -q '^(name mirage-qubes)' "$dir/dune-project" && [ -f "$dir/lib/rExec.ml" ] || { echo "patch-qubes: $dir is not mirage-qubes" >&2; exit 1; }
how="Start again from a pristine mirage-qubes 9196ab9 (patch -R -p1 the old version and delete $dir/.qubes-mirage-tor-patch; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/)"
exec "$(dirname "$0")/apply-patch.sh" patch-qubes "$dir" "$p" "$how" \
    lib/rExec.ml 909372db52542ef933c7f0677251ffd60d9a96bf5060c2a7dd88d77e3fc9f56e
