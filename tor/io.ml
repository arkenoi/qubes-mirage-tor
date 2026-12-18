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

(* bound: one sleeper per call (this line and the next), cancelled when [p] ends first and then dropped by the mirage-xen patch's heap rebuild; each caller bounds its calls *)
let with_timeout net secs p =
  Lwt.pick [ p; Lwt.bind (net.sleep secs) (fun () -> Lwt.fail Timeout) ]

(* For a run of many reads, each of which may wait at most [idle] seconds:
   [guard p] fails with Timeout once no guarded read has completed for
   between [idle] and 4/3 [idle] seconds. One watchdog for the run, not a
   timer per read: on the Xen and solo5 runtimes a cancelled timer stays
   queued until it would have fired (a consensus is about 7,000 reads).
   [stop] ends the watchdog. *)
let idle_guard net idle =
  let reads = ref 0 and stopped = ref false in
  (* bound: one per run of reads (a directory reply), resolved by the watchdog or dropped with the run *)
  let fail_p, fail_u = Lwt.wait () in
  let tick = idle /. 3. in
  let rec watch seen n =
    (* bound: one sleep at a time per run ([idle] / 3), ending at the first tick after [stop] *)
    Lwt.bind (net.sleep tick) (fun () ->
        if !stopped then Lwt.return_unit
        else if !reads <> seen then watch !reads 0
        else if n + 1 >= 3 then (Lwt.wakeup_later_exn fail_u Timeout; Lwt.return_unit)
        else watch seen (n + 1))
  in
  (* bound: one watchdog per run, ending at the first tick after [stop] or at the timeout *)
  Lwt.async (fun () -> watch 0 0);
  (* bound: one pick per read under way, ending with the read or the watchdog; no timer of its own *)
  let guard p = Lwt.pick [ Lwt.map (fun x -> incr reads; x) p; fail_p ] in
  let stop () = stopped := true in
  (guard, stop)

(* Close gracefully if the peer lets us within [secs], and abort in any
   case: nothing is left waiting on the peer. *)
let close_within net secs (f : flow) =
  (* bound: one with_timeout of [secs] per close; a flow is closed once *)
  Lwt.catch (fun () -> with_timeout net secs (f.close ())) (fun _ -> Lwt.return_unit) |> fun p ->
  Lwt.map (fun () -> f.abort ()) p

(* The deadline TLS connects get: TCP connect plus handshake. *)
let connect_deadline = 30.
