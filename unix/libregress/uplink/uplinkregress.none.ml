let () =
  prerr_endline "uplinkregress: the library copies are missing, or older than --uplink-tx-gso; run scripts/vendor-xenlibs.sh DUNIVERSE_DIR first";
  exit 2
