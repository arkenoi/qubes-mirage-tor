#!/bin/bash
# Make vendor/ocaml-tls, vendor/ocaml-x509 and vendor/ocaml-asn1-combinators
# for the unix harness: tls 2.0.4 (its tls, tls.unix, tls-lwt and
# tls-mirage libraries; examples, tests and the async, eio and miou ports
# left out), x509 1.0.6 and asn1-combinators 0.3.2 from the opam switch (or
# `opam source`), patched by scripts/patch-tls.sh and scripts/patch-asn1.sh.
# dune then builds them instead of the installed ones (the root dune file
# lists them as vendored), for every executable under unix/: x509 and tls
# have to come along with asn1-combinators, and tls-lwt and tls-mirage with
# tls, or the installed copies, built against the unpatched libraries,
# would not link with the patched ones. The Xen build patches its
# duniverse's ocaml-tls and ocaml-asn1-combinators with the same scripts.
#
#   scripts/vendor-tls.sh             the patched libraries
#   scripts/vendor-tls.sh --pristine  the same, unpatched: what
#                                     unix/libregress/tls's checks fail on
set -euo pipefail
cd "$(dirname "$0")/.."
pristine=false
case "${1:-}" in
    --pristine) pristine=true ;;
    "") ;;
    *) echo "usage: vendor-tls.sh [--pristine]" >&2; exit 1 ;;
esac
prefix=$(opam var prefix 2>/dev/null || true)
tmp=
cleanup() { if [ -n "$tmp" ]; then rm -rf "${tmp:?}"; fi; }
trap cleanup EXIT
# the source tree of opam package [name.version]
src() {
    local s=$prefix/.opam-switch/sources/$1
    if [ ! -d "$s" ]; then
        [ -n "$tmp" ] || tmp=$(mktemp -d)
        s=$tmp/$1
        opam source "$1" --dir "$s" >&2
    fi
    echo "$s"
}
# vendor/[dir] from the tree [from]: the files and directories named, then
# every examples/example* directory and every dune file outside them left
# as it is
take() {
    local from=$1 dir=$2; shift 2
    rm -rf "vendor/${dir:?}"
    mkdir -p "vendor/$dir"
    for f in "$@"; do cp -r "$from/$f" "vendor/$dir/"; done
    find "vendor/$dir" -depth -type d \( -name examples -o -name 'example*' \) -exec rm -rf {} +
    chmod -R u+w "vendor/$dir"
}
take "$(src tls.2.0.4)" ocaml-tls lib unix lwt mirage dune-project tls.opam tls-lwt.opam tls-mirage.opam LICENSE.md
take "$(src x509.1.0.6)" ocaml-x509 lib dune-project x509.opam LICENSE.md
take "$(src asn1-combinators.0.3.2)" ocaml-asn1-combinators src dune-project asn1-combinators.opam LICENSE.md
if $pristine; then
    echo "vendor-tls: vendor/ocaml-tls, ocaml-x509, ocaml-asn1-combinators unpatched (--pristine)"
    exit 0
fi
if [ -e patches/tls-2.0.4.patch ]; then scripts/patch-tls.sh vendor/ocaml-tls; fi
if [ -e patches/asn1-combinators-0.3.2.patch ]; then scripts/patch-asn1.sh vendor/ocaml-asn1-combinators; fi
# growth sites the patches add carry their bound notes (README "Bounded growth")
sh scripts/check-bounds.sh -lib tls vendor/ocaml-tls
sh scripts/check-bounds.sh -lib asn1 vendor/ocaml-asn1-combinators
