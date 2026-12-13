#!/bin/bash
# solo5 (via conf-libseccomp) wants libseccomp; build it unprivileged into ~/.local.
set -euo pipefail
mkdir -p ~/.local/src && cd ~/.local/src
if ! command -v gperf >/dev/null && [ ! -x ~/.local/bin/gperf ]; then
  wget -q https://ftp.gnu.org/pub/gnu/gperf/gperf-3.1.tar.gz && tar xf gperf-3.1.tar.gz
  (cd gperf-3.1 && CXXFLAGS="-O2 -std=gnu++11" ./configure --prefix=$HOME/.local >/dev/null && make -j3 >/dev/null && make install >/dev/null)
fi
export PATH=$HOME/.local/bin:$PATH
if [ ! -e ~/.local/include/seccomp.h ]; then
  wget -q https://github.com/seccomp/libseccomp/releases/download/v2.5.5/libseccomp-2.5.5.tar.gz
  tar xf libseccomp-2.5.5.tar.gz
  (cd libseccomp-2.5.5 && CFLAGS="-O2 -std=gnu17" ./configure --prefix=$HOME/.local >/dev/null && make -j3 >/dev/null && make install >/dev/null)
fi
pkg-config --modversion libseccomp
