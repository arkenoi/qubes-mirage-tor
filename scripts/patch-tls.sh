#!/bin/bash
# Apply patches/tls-2.0.3.patch to an ocaml-tls 2.0.3 source tree (the Xen
# build's unikernel/duniverse/ocaml-tls, or vendor/ocaml-tls for the unix
# harness). Idempotent: a tree patched with this version of the patch is
# left alone (.qubes-mirage-tor-patch in it holds the patch's sha256). A
# tree that carries another version of the patch is refused, never built
# half patched: start again from a pristine one (reverse the old version
# with patch -R -p1 and delete the stamp, or in the Xen tree an opam
# monorepo pull from the lock, never make depend; scripts/vendor-tls.sh
# for vendor/).
#
# Why: the uplink's TLS connections are to relays, any of which may be
# hostile, and through the netvm. ocaml-tls 2.0.3 kept a handshake message
# of any announced length (up to 16.7 MB a connection), each record of it
# copying all those before; split a Certificate message by re-copying the
# rest of it per entry, with no limit on the entries (2 MB: 305 s, 115 MB);
# and kept one more session per TLS 1.3 KeyUpdate for the connection's
# life, going over to the server's state machine after the first (the
# second then failed). The patch caps a handshake message at 64 KB and
# joins its records once, finds a certificate list's entries by offset and
# takes at most 4 of 8 KB, replaces the session on a KeyUpdate and keeps
# the client a client, and has Tls_mirage close a connection whose peer
# sends more than 10 KeyUpdates a minute (on Mirage_mtime). Tls_mirage
# also kept any amount of data that came with the end of the handshake for
# the first read (its linger): now at most 64 KB. And one read was split
# into records by copying the rest of it once per record, the data of each
# record joined to that of the records after it: now by offset, the data
# joined once. And a peer's RSA key of any size was used to check its
# signature: now over 4096 bits is refused. And a TLS 1.2 server's
# finite-field DH modulus of any size was checked (a primality test, before
# the server's signature, 18 s of CPU for 5.6 KB): now over 8192 bits is
# refused first (the uplink offers no DHE suite either, see
# unikernel/relay_tls.ml). See the patch's PATCH comments and README "TLS
# and DER input".
set -euo pipefail
dir=${1:?usage: patch-tls.sh OCAML_TLS_DIR}
p=$(realpath "$(dirname "$0")/../patches/tls-2.0.3.patch")
stamp=$dir/.qubes-mirage-tor-patch
want=$(sha256sum < "$p" | cut -d' ' -f1)
grep -q '^(version v2.0.3)' "$dir/dune-project" || { echo "patch-tls: $dir is not ocaml-tls 2.0.3" >&2; exit 1; }
pristine="start again from a pristine ocaml-tls 2.0.3 (patch -R -p1 the old version and delete the stamp; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or scripts/vendor-tls.sh)"
if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
        echo "patch-tls: $dir already patched"
        exit 0
    fi
    echo "patch-tls: $dir carries another version of the patch: $pristine" >&2
    exit 1
fi
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    # patched with this version before the stamp existed
    echo "$want" > "$stamp"
    echo "patch-tls: $dir already patched"
elif patch -d "$dir" -p1 -N --dry-run -s -f < "$p" >/dev/null 2>&1; then
    patch -d "$dir" -p1 -N -s -f < "$p"
    echo "$want" > "$stamp"
    echo "patch-tls: patched $dir"
else
    echo "patch-tls: the patch does not apply to $dir (another version of it, or local changes): $pristine" >&2
    exit 1
fi
