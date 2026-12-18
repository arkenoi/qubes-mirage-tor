#!/bin/bash
# Apply patches/asn1-combinators-0.3.2.patch to an asn1-combinators 0.3.2
# source tree (the Xen build's unikernel/duniverse/ocaml-asn1-combinators,
# or vendor/ocaml-asn1-combinators for the unix harness). Idempotent: a tree
# patched with this version of the patch is left alone
# (.qubes-mirage-tor-patch in it holds the patch's sha256). A tree that
# carries another version of the patch is refused, never built half
# patched: start again from a pristine one (reverse the old version with
# patch -R -p1 and delete the stamp, or in the Xen tree an opam monorepo
# pull from the lock, never make depend; scripts/vendor-tls.sh for
# vendor/).
#
# Why: asn1-combinators 0.3.2 parses BER/DER into a tree first, copying the
# rest of each constructed value's contents at every level and recursing
# once a level, with no limit on the depth. x509 decodes every certificate
# a relay presents (the TLS handshake's, and the RSA identity certificate
# in its CERTS cell) with it, so a relay could send DER nested a thousand
# levels deep: 23,829 bytes of it cost 79.5 MB to decode. The patch refuses
# nesting deeper than 16 before anything below it is parsed. See the
# patch's PATCH comment and README "TLS and DER input".
set -euo pipefail
dir=${1:?usage: patch-asn1.sh ASN1_COMBINATORS_DIR}
p=$(realpath "$(dirname "$0")/../patches/asn1-combinators-0.3.2.patch")
stamp=$dir/.qubes-mirage-tor-patch
want=$(sha256sum < "$p" | cut -d' ' -f1)
grep -q '^(version v0.3.2)' "$dir/dune-project" || { echo "patch-asn1: $dir is not asn1-combinators 0.3.2" >&2; exit 1; }
pristine="start again from a pristine asn1-combinators 0.3.2 (patch -R -p1 the old version and delete the stamp; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or scripts/vendor-tls.sh)"
if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
        echo "patch-asn1: $dir already patched"
        exit 0
    fi
    echo "patch-asn1: $dir carries another version of the patch: $pristine" >&2
    exit 1
fi
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    # patched with this version before the stamp existed
    echo "$want" > "$stamp"
    echo "patch-asn1: $dir already patched"
elif patch -d "$dir" -p1 -N --dry-run -s -f < "$p" >/dev/null 2>&1; then
    patch -d "$dir" -p1 -N -s -f < "$p"
    echo "$want" > "$stamp"
    echo "patch-asn1: patched $dir"
else
    echo "patch-asn1: the patch does not apply to $dir (another version of it, or local changes): $pristine" >&2
    exit 1
fi
