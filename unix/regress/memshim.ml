(* What the memory checks (the mem_ checks of regress.ml) need from the memory budget
   (tor/membudget.ml), in one place: on a tree from before the budget, a
   version of this file that does what that tree did lets the same checks
   run there (and fail). *)

module T = Tor
module B = T.Membudget

(* the gate uplink.ml and clients.ml run each frame's thread through *)
let gate limit = B.Gate.create limit
let dispatch g n f = B.Gate.run g n f

(* the bounds the unikernel derives from its arena at boot *)
let queued_budget = B.queued_budget
let inflight_budget = B.inflight_budget
let client_inflight_budget = B.client_inflight_budget
let uplink_window = B.uplink_window
let configure ~arena = T.Circuit.max_queued := B.queued_budget arena

(* the memory policy, asked as the unikernel asks it (each second, every
   256 KB of frames, each new connection) *)
let policy ~arena ~used =
  let b = B.create ~arena ~used in
  fun () -> ignore (B.check b)

(* a channel on [flow] whose code runs with [net] *)
let chan ~net flow =
  { T.Channel.net; flow; name = "guard"; ident = { T.Certs.rsa_id = Printf.sprintf "%020d" 1; ed_id = T.Crypto.sha256 "1" };
    wlock = Lwt_mutex.create (); circs = Hashtbl.create 7; closed = None; writes = 0; writing = None; watched = false }
