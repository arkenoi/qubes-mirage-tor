(* Platform abstraction: the unix harness and the Xen unikernel each
   provide one of these. Records of closures keep the core free of functors. *)

type flow = {
  read : unit -> string option Lwt.t; (* None = EOF *)
  write : string -> unit Lwt.t;
  close : unit -> unit Lwt.t;
  peer_cert_der : string option; (* DER of the TLS certificate the peer presented *)
}

type net = {
  connect_tls : Ipaddr.V4.t -> int -> (flow, string) result Lwt.t;
  now : unit -> float; (* wall clock, seconds since epoch *)
  sleep : float -> unit Lwt.t;
}

exception Timeout

let with_timeout net secs p =
  Lwt.pick [ p; Lwt.bind (net.sleep secs) (fun () -> Lwt.fail Timeout) ]
