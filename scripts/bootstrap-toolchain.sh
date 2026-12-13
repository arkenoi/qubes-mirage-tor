#!/bin/bash
# Bootstrap an unprivileged OCaml/Mirage toolchain (no sudo) pinned like
# qubes-mirage-firewall v0.9.5's Dockerfile.
set -euxo pipefail
mkdir -p ~/bin ~/.local/src
if [ ! -x ~/bin/opam ]; then
  wget -q -O ~/bin/opam https://github.com/ocaml/opam/releases/download/2.4.1/opam-2.4.1-x86_64-linux
  chmod 755 ~/bin/opam
fi
# gmp for host-side zarith (mirage-crypto-pk); the xen target builds its own.
if [ ! -e ~/.local/include/gmp.h ]; then
  cd ~/.local/src
  wget -q https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz
  tar xf gmp-6.3.0.tar.xz && cd gmp-6.3.0
  CFLAGS="-O2 -std=gnu17" ./configure --prefix=$HOME/.local --enable-shared >/dev/null
  make -j3 >/dev/null && make install >/dev/null
fi
export OPAMCONFIRMLEVEL=unsafe-yes
export C_INCLUDE_PATH=$HOME/.local/include LIBRARY_PATH=$HOME/.local/lib LD_LIBRARY_PATH=$HOME/.local/lib PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig OPAMNODEPEXTS=1
if [ ! -d ~/.opam ]; then
  ~/bin/opam init --disable-sandboxing -a --bare https://github.com/ocaml/opam-repository.git#a20cf55ad5f40faa4817b7e80ec43b935dda1d5a
fi
~/bin/opam switch list | grep -q mtor || ~/bin/opam switch create mtor 5.3.0
~/bin/opam install --no-depexts --switch=mtor -y -j3 mirage opam-monorepo ocaml-solo5 \
   tls mirage-crypto mirage-crypto-ec mirage-crypto-pk mirage-crypto-rng digestif \
   x509 base64 lwt cstruct ptime alcotest dune tls-lwt eqaf zarith ipaddr logs fmt cmdliner dns
echo BOOTSTRAP-OK
