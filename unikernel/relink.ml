(* The uplink's decisions that need no Xen, so that unix/regress can check
   them (unix/regress/relink.ml is a link to this file): how long to wait
   before rebuilding an uplink that went. *)

(* ---- rebuilding the uplink ---- *)

(* A netvm that keeps coming and going (a restart loop, or one that drops
   our vif as soon as it is up) made us rebuild the netfront once every
   10 s at most, each time with a full Tor reconnect behind it. An uplink
   that lasted under [short] seconds now waits [first] seconds before the
   next one, twice that after another short one, up to [longest]; one that
   lasted [short] or more resets it. While a netvm flaps that is 12
   rebuilds an hour once at [longest]. *)
let short = 60.
let first = 10.
let longest = 300.

type backoff = { mutable delay : float; mutable rebuilds : int }

let backoff () = { delay = 0.; rebuilds = 0 }

(* The wait before rebuilding an uplink that lasted [lasted] seconds; counts
   the rebuild. *)
let next_wait b ~lasted =
  b.rebuilds <- b.rebuilds + 1;
  if lasted >= short then begin
    b.delay <- 0.;
    0.
  end
  else begin
    b.delay <- (if b.delay <= 0. then first else Float.min longest (2. *. b.delay));
    b.delay
  end
