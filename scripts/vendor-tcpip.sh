#!/bin/bash
# Make vendor/mirage-tcpip for the unix harness: mirage-tcpip 9.0.1 from the
# opam switch (or `opam source`), tests and examples left out, patched by
# scripts/patch-tcpip.sh. dune then builds it instead of the installed
# tcpip (the root dune file lists vendor/ as vendored).
set -euo pipefail
cd "$(dirname "$0")/.."
src=$(opam var prefix 2>/dev/null || true)/.opam-switch/sources/tcpip.9.0.1
tmp=
if [ ! -d "$src" ]; then
    tmp=$(mktemp -d); src=$tmp/tcpip.9.0.1
    opam source tcpip.9.0.1 --dir "$src"
fi
rm -rf vendor/mirage-tcpip
mkdir -p vendor/mirage-tcpip
cp -r "$src"/{src,dune-project,tcpip.opam,LICENSE.md} vendor/mirage-tcpip/
chmod -R u+w vendor/mirage-tcpip
[ -z "$tmp" ] || rm -rf "$tmp"
scripts/patch-tcpip.sh vendor/mirage-tcpip
# growth sites the patch adds carry their bound notes (README "Bounded growth")
sh scripts/check-bounds.sh -lib tcpip vendor/mirage-tcpip
