#!/bin/bash
# Apply patches/mirage-tcpip-9.0.1.patch to a mirage-tcpip 9.0.1 source tree
# (the Xen build's unikernel/duniverse/mirage-tcpip, or vendor/mirage-tcpip
# for the unix harness). Idempotent: an already patched tree is left alone.
#
# Why: mirage-tcpip 9.0.1 (and 9.0.2, the latest release) never wakes a
# read, write or close waiting on a connection that dies, has no way to
# abort a connection, keeps every out-of-order segment, and parks a thread
# per segment once an application stops reading. See the patch's PATCH
# comments and README "Audit".
set -euo pipefail
dir=${1:?usage: patch-tcpip.sh MIRAGE_TCPIP_DIR}
p=$(realpath "$(dirname "$0")/../patches/mirage-tcpip-9.0.1.patch")
grep -q '^(version v9.0.1)' "$dir/dune-project" || { echo "patch-tcpip: $dir is not mirage-tcpip 9.0.1" >&2; exit 1; }
if patch -d "$dir" -p1 -R --dry-run -s -f < "$p" >/dev/null 2>&1; then
    echo "patch-tcpip: $dir already patched"
else
    patch -d "$dir" -p1 -N -s < "$p"
    echo "patch-tcpip: patched $dir"
fi
