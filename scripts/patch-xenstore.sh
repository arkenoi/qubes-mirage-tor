#!/bin/bash
# Apply patches/xenstore-2.4.0.patch to a xenstore 2.4.0 source tree
# (the Xen build's unikernel/duniverse/ocaml-xenstore). Idempotent: a tree patched
# with this version of the patch is left alone (.qubes-mirage-tor-patch in
# it holds the patch's sha256). A tree that carries another version of the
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
stamp=$dir/.qubes-mirage-tor-patch
want=$(sha256sum < "$p" | cut -d' ' -f1)
grep -q '^(version 2.4.0)' "$dir/dune-project" || { echo "patch-xenstore: $dir is not xenstore 2.4.0" >&2; exit 1; }
pristine="start again from a pristine xenstore 2.4.0 (patch -R -p1 the old version and delete the stamp; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or the release tarball)"
if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
        echo "patch-xenstore: $dir already patched"
        exit 0
    fi
    echo "patch-xenstore: $dir carries another version of the patch: $pristine" >&2
    exit 1
fi
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    # patched with this version before the stamp existed
    echo "$want" > "$stamp"
    echo "patch-xenstore: $dir already patched"
elif patch -d "$dir" -p1 -N --dry-run -s -f < "$p" >/dev/null 2>&1; then
    patch -d "$dir" -p1 -N -s -f < "$p"
    echo "$want" > "$stamp"
    echo "patch-xenstore: patched $dir"
else
    echo "patch-xenstore: the patch does not apply to $dir (another version of it, or local changes): $pristine" >&2
    exit 1
fi
