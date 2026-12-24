#!/bin/bash
# Apply patches/xenstore-2.4.0.patch to a xenstore 2.4.0 source tree
# (the Xen build's unikernel/duniverse/ocaml-xenstore). Idempotent: a tree patched
# with this version of the patch is left alone (.qubes-mirage-tor-patch in
# it holds its hash and the patched files'). A tree that carries another version of the
# patch is refused, never built half patched: start again from a pristine
# one (reverse the old version with patch -R -p1 and delete the stamp, or
# an opam monorepo pull from the lock, never make depend, or the release
# tarball the lock names).
#
# Why: the client's dispatcher loop recursed twice for each watch event,
# once in the event's branch and once in the bind after it, so every
# event left a pending bind behind the loop for the life of the
# connection (about 230 bytes each). netback watches each client's
# frontend state for the life of its vif, and the client writes that
# state. The patch has only the outer bind loop. See the patch's PATCH
# comment.
set -euo pipefail
dir=${1:?usage: patch-xenstore.sh OCAML_XENSTORE_DIR}
p=$(realpath "$(dirname "$0")/../patches/xenstore-2.4.0.patch")
grep -q '^(version 2.4.0)' "$dir/dune-project" || { echo "patch-xenstore: $dir is not xenstore 2.4.0" >&2; exit 1; }
how="Start again from a pristine xenstore 2.4.0 (patch -R -p1 the old version and delete $dir/.qubes-mirage-tor-patch; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or the release tarball)"
exec "$(dirname "$0")/apply-patch.sh" patch-xenstore "$dir" "$p" "$how"
