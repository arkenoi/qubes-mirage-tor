(* Platform abstraction: the unix harness and the Xen unikernel each
   provide one of these. Records of closures keep the core free of functors. *)

type flow = {
  read : unit -> string option Lwt.t; (* None = EOF *)
  write : string -> unit Lwt.t;
  close : unit -> unit Lwt.t; (* graceful (TLS close_notify, FIN); may wait on the peer *)
  abort : unit -> unit; (* now, whatever the peer does: the connection is gone and every read, write and close returns *)
  peer_cert_der : string option; (* DER of the TLS certificate the peer presented *)
}

type net = {
  (* returns within its own deadline, and leaves nothing open when it fails *)
  connect_tls : Ipaddr.V4.t -> int -> (flow, string) result Lwt.t;
  now : unit -> float; (* wall clock, seconds since epoch *)
  sleep : float -> unit Lwt.t;
}

exception Timeout

let with_timeout net secs p =
  Lwt.pick [ p; Lwt.bind (net.sleep secs) (fun () -> Lwt.fail Timeout) ]

(* Close gracefully if the peer lets us within [secs], and abort in any
   case: nothing is left waiting on the peer. *)
let close_within net secs (f : flow) =
  Lwt.catch (fun () -> with_timeout net secs (f.close ())) (fun _ -> Lwt.return_unit) |> fun p ->
  Lwt.map (fun () -> f.abort ()) p

(* The deadline TLS connects get: TCP connect plus handshake. *)
let connect_deadline = 30.
