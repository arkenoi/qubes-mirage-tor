#!/bin/bash
# solo5 (via conf-libseccomp) wants libseccomp; build it unprivileged into ~/.local.
# The two sha256 are of the same kind as those in bootstrap-toolchain.sh.
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/fetch.sh"
mkdir -p ~/.local/src && cd ~/.local/src
if ! command -v gperf >/dev/null && [ ! -x ~/.local/bin/gperf ]; then
  fetch https://ftp.gnu.org/pub/gnu/gperf/gperf-3.1.tar.gz \
    588546b945bba4b70b6a3a616e80b4ab466e3f33024a352fc2198112cdbb3ae2 gperf-3.1.tar.gz
  tar xf gperf-3.1.tar.gz
  (cd gperf-3.1 && CXXFLAGS="-O2 -std=gnu++11" ./configure --prefix=$HOME/.local >/dev/null && make -j3 >/dev/null && make install >/dev/null)
fi
export PATH=$HOME/.local/bin:$PATH
if [ ! -e ~/.local/include/seccomp.h ]; then
  fetch https://github.com/seccomp/libseccomp/releases/download/v2.5.5/libseccomp-2.5.5.tar.gz \
    248a2c8a4d9b9858aa6baf52712c34afefcf9c9e94b76dce02c1c9aa25fb3375 libseccomp-2.5.5.tar.gz
  tar xf libseccomp-2.5.5.tar.gz
  (cd libseccomp-2.5.5 && CFLAGS="-O2 -std=gnu17" ./configure --prefix=$HOME/.local >/dev/null && make -j3 >/dev/null && make install >/dev/null)
fi
pkg-config --modversion libseccomp
