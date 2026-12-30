#!/bin/bash
# Bootstrap an unprivileged OCaml/Mirage toolchain (no sudo).
#
# What is pinned: the opam binary and gmp by the sha256 below, opam-repository by
# its commit, and with it the checksum of every source opam fetches.
# Where the two sha256 come from: they are those of the files the project's own
# toolchain was built from, fetched over TLS from the addresses below. They were
# not compared with a signature; they say that you get the same files, not more.
# What is not checked: the C compiler and the other programs of the system, an
# opam that is in ~/bin already, and a gmp that is in ~/.local already. opam runs
# the builds without its sandbox, and picks the versions of the packages below
# itself: the repository's commit is what limits them.
set -euxo pipefail
. "$(cd "$(dirname "$0")" && pwd)/fetch.sh"
mkdir -p ~/bin ~/.local/src
if [ ! -x ~/bin/opam ]; then
  fetch https://github.com/ocaml/opam/releases/download/2.4.1/opam-2.4.1-x86_64-linux \
    30da8eb20c8f4cfd3818db867d85f26df1ca5ca27cb25910c0235c5a02e12d3b ~/.local/src/opam-2.4.1-x86_64-linux
  install -m 755 ~/.local/src/opam-2.4.1-x86_64-linux ~/bin/opam
fi
# gmp for host-side zarith (mirage-crypto-pk); the xen target builds its own.
if [ ! -e ~/.local/include/gmp.h ]; then
  cd ~/.local/src
  fetch https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz \
    a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898 gmp-6.3.0.tar.xz
  tar xf gmp-6.3.0.tar.xz && cd gmp-6.3.0
  CFLAGS="-O2 -std=gnu17" ./configure --prefix=$HOME/.local --enable-shared >/dev/null
  make -j3 >/dev/null && make install >/dev/null
fi
export OPAMCONFIRMLEVEL=unsafe-yes
# git tidies up a repository in the background, and opam, which copies it
# meanwhile, stops at a file that has gone
export GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=gc.auto GIT_CONFIG_VALUE_0=0 GIT_CONFIG_KEY_1=maintenance.auto GIT_CONFIG_VALUE_1=false
export C_INCLUDE_PATH=$HOME/.local/include LIBRARY_PATH=$HOME/.local/lib LD_LIBRARY_PATH=$HOME/.local/lib PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig OPAMNODEPEXTS=1
if [ ! -d ~/.opam ]; then
  ~/bin/opam init --disable-sandboxing -a --bare https://github.com/ocaml/opam-repository.git#a20cf55ad5f40faa4817b7e80ec43b935dda1d5a
fi
[ -d ~/.opam/mtor ] || ~/bin/opam switch create mtor 5.3.0
~/bin/opam install --no-depexts --switch=mtor -y -j3 mirage opam-monorepo ocaml-solo5 \
   tls mirage-crypto mirage-crypto-ec mirage-crypto-pk mirage-crypto-rng digestif \
   x509 base64 lwt cstruct ptime alcotest dune tls-lwt eqaf zarith ipaddr logs fmt cmdliner dns
# The libraries that check signatures and hash and hold packets, as new as in
# unikernel/mirage/qubes-tor-xen.opam.locked: the commit above is older than
# they are. The rest stays as it was.
~/bin/opam repository set-url default --set-default https://github.com/ocaml/opam-repository.git#f948af8079f381218a75ceaafcf9dc62dbd87889
~/bin/opam install --no-depexts --switch=mtor -y -j3 arp.4.1.0 cstruct.6.3.0 cstruct-lwt.6.3.0 digestif.1.4.2 \
   mirage-crypto.2.4.1 mirage-crypto-ec.2.4.1 mirage-crypto-pk.2.4.1 mirage-crypto-rng.2.4.1 \
   tls.2.0.4 tls-lwt.2.0.4 tls-mirage.2.0.4 x509.1.0.6 asn1-combinators.0.3.2 tcpip.9.0.1
echo BOOTSTRAP-OK
