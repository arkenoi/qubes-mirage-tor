# source me: OCaml switch + locally built gmp
eval "$(~/bin/opam env --switch=mtor)"
export C_INCLUDE_PATH=$HOME/.local/include LIBRARY_PATH=$HOME/.local/lib LD_LIBRARY_PATH=$HOME/.local/lib PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig
