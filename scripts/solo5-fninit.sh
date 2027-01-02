#!/bin/sh
# Does the image initialise the processor's x87 unit before it uses it? Xen
# starts a PVH or HVM qube with the unit as after a hardware reset: exceptions
# are not masked, and with a newer Xen (4.22 does it, 4.19 did not) all eight
# registers count as full. The first `fld` (in a printf with a number that has
# a fraction) is then a stack overflow, and Solo5 stops: "trap: type=#MF".
# Solo5 (0.9.3, 0.12.1) sets up SSE only.
#   solo5-fninit.sh IMAGE               fails if IMAGE starts without `fninit`
#   solo5-fninit.sh --fix-bindings DIR  builds DIR/solo5_xen.o again with the
#                                       patch below, if it lacks it. DIR is
#                                       $(opam var lib)/x86_64-solo5-none-static.
#                                       SOLO5_SRC: Solo5's sources, if not from opam
# The check is of the finished image, so it holds however that was built.
set -eu
# mov %rax,%cr4; fninit; ldmxcsr (the address is left out)
has_fninit() { LC_ALL=C grep -qaP '\x0f\x22\xe0\xdb\xe3\x0f\xae\x14\x25' "$1"; }

if [ "${1:-}" != --fix-bindings ]; then
    image=${1:?usage: solo5-fninit.sh IMAGE}
    has_fninit "$image" || { echo "$image: starts without fninit: with Xen 4.22 it stops at its first x87 instruction" >&2; exit 1; }
    echo "$image: starts with fninit"
    exit 0
fi

dir=${2:?the directory of solo5_xen.o}
[ -f "$dir/solo5_xen.o" ] || { echo "$dir: no solo5_xen.o" >&2; exit 1; }
if has_fninit "$dir/solo5_xen.o"; then exit 0; fi
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
if [ -n "${SOLO5_SRC:-}" ]; then
    cp -R "$SOLO5_SRC" "$w/solo5"
else
    opam source "solo5.$(opam show --field=installed-version solo5 | tr -d '"')" --dir="$w/solo5"
fi
cd "$w/solo5"
patch -p1 <<'PATCH'
--- a/bindings/xen/boot.S
+++ b/bindings/xen/boot.S
@@ -159,6 +159,12 @@ ENTRY(_start64)
     movq %cr4, %rax
     orq $(X86_CR4_OSXMMEXCPT | X86_CR4_OSFXSR), %rax
     movq %rax, %cr4
+    /*
+     * Xen gives a new vCPU the x87 state of a hardware reset: exceptions are
+     * not masked, and with a newer Xen (4.22) no register is empty, so that
+     * the first load would be a stack overflow (#MF).
+     */
+    fninit
     ldmxcsr (mxcsr_ptr)
 
     /* Read Xen hvm_start_info pointer */
PATCH
./configure.sh --prefix="$w/none" > "$w/log" 2>&1 &&
    make gen-version-h >> "$w/log" 2>&1 &&
    make -C toolchain TOPDIR="$PWD" all >> "$w/log" 2>&1 &&
    make -C bindings TOPDIR="$PWD" solo5_xen.o >> "$w/log" 2>&1 || { cat "$w/log" >&2; exit 1; }
has_fninit bindings/solo5_xen.o || { echo "the new solo5_xen.o has no fninit" >&2; exit 1; }
cp bindings/solo5_xen.o "$dir/solo5_xen.o.new"
mv "$dir/solo5_xen.o.new" "$dir/solo5_xen.o"
echo "$dir/solo5_xen.o: starts with fninit now"
