#!/bin/bash
# Apply patches/asn1-combinators-0.3.2.patch to an asn1-combinators 0.3.2
# source tree (the Xen build's unikernel/duniverse/ocaml-asn1-combinators,
# or vendor/ocaml-asn1-combinators for the unix harness). Idempotent: a tree
# patched with this version of the patch is left alone
# (.qubes-mirage-tor-patch in it holds its hash and the patched files'). A tree that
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
grep -q '^(version v0.3.2)' "$dir/dune-project" || { echo "patch-asn1: $dir is not asn1-combinators 0.3.2" >&2; exit 1; }
how="Start again from a pristine asn1-combinators 0.3.2 (patch -R -p1 the old version and delete $dir/.qubes-mirage-tor-patch; or opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r . in unikernel/, or scripts/vendor-tls.sh)"
exec "$(dirname "$0")/apply-patch.sh" patch-asn1 "$dir" "$p" "$how"
