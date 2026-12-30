(* The [net] line, once a minute: frames a second, bytes a second and the
   average frame, received and sent, on the uplink and with the clients
   (all of them summed). From counters the drivers keep anyway
   (mirage-net-xen's per-vif stats: two additions a frame), read once a
   minute: what the forwarders' CPU goes to (Xen's cost is per frame, so
   many small frames cost more than few large ones for the same bytes).
   Xen-independent, so unix/regress can check it. *)

type count = { mutable rx_frames : int; mutable rx_bytes : int; mutable tx_frames : int; mutable tx_bytes : int }

let zero () = { rx_frames = 0; rx_bytes = 0; tx_frames = 0; tx_bytes = 0 }
let copy c = { c with rx_frames = c.rx_frames }

let add acc c =
  acc.rx_frames <- acc.rx_frames + c.rx_frames;
  acc.rx_bytes <- acc.rx_bytes + c.rx_bytes;
  acc.tx_frames <- acc.tx_frames + c.tx_frames;
  acc.tx_bytes <- acc.tx_bytes + c.tx_bytes

(* a driver's counters (frames in 32 bits, bytes in 64) *)
let of_driver ~rx_pkts ~rx_bytes ~tx_pkts ~tx_bytes =
  { rx_frames = Int32.to_int rx_pkts land 0xFFFF_FFFF; rx_bytes = Int64.to_int rx_bytes;
    tx_frames = Int32.to_int tx_pkts land 0xFFFF_FFFF; tx_bytes = Int64.to_int tx_bytes }

(* one direction over [secs]: frames/s, KB/s, the average frame (bytes) *)
let part name secs frames bytes =
  let frames = max 0 frames and bytes = max 0 bytes in
  Printf.sprintf "%s=%.0f/s %.1fKB/s avg %dB" name (float_of_int frames /. secs) (float_of_int bytes /. secs /. 1024.)
    (if frames = 0 then 0 else bytes / frames)

(* [prev] and [cur]: the totals a minute apart (since boot, those of
   uplinks and clients gone included, so they never fall; a fall, as
   after a wrap, counts as nothing) *)
let line ~secs ~uplink:(pu, cu) ~clients:(pc, cc) =
  let secs = Float.max 1. secs in
  Printf.sprintf "[net] %s, %s; %s, %s"
    (part "uplink-rx" secs (cu.rx_frames - pu.rx_frames) (cu.rx_bytes - pu.rx_bytes))
    (part "uplink-tx" secs (cu.tx_frames - pu.tx_frames) (cu.tx_bytes - pu.tx_bytes))
    (part "client-rx" secs (cc.rx_frames - pc.rx_frames) (cc.rx_bytes - pc.rx_bytes))
    (part "client-tx" secs (cc.tx_frames - pc.tx_frames) (cc.tx_bytes - pc.tx_bytes))
