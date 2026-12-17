(* Uplink: netfront to our netvm (e.g. liteqube fw-net), a regular
   TCP/IP stack on it, and TLS for Tor channels. Only Tor's own
   connections to relays ever leave through here.

   When the netvm restarts or is replaced, the stack is rebuilt on the new
   one (serve): mirage-net-xen's netfront never notices its backend going,
   so a restarted netvm used to leave the uplink dead until a reboot. *)

open Lwt.Syntax

let src = Logs.Src.create "uplink" ~doc:"Uplink to netvm"

module Log = (val Logs.src_log src : Logs.LOG)
module Eth = Ethernet.Make (Netif)
module A = Arp.Make (Eth)
module I = Static_ipv4.Make (Eth) (A)
module T = Tcp.Flow.Make (I)
module Tls_t = Tls_mirage.Make (T)

type t = {
  net : Netif.t;
  eth : Eth.t;
  arp : A.t;
  ip : I.t;
  tcp : T.t;
  backend : string; (* xenstore path of our vif's backend, in the netvm *)
  flows : (int, T.flow) Hashtbl.t; (* TCP connections of Tor's, aborted when the uplink goes *)
  mutable next_flow : int;
  mutable big_seen : bool; (* a frame longer than the link has come (logged once) *)
  dropped : (string, int) Hashtbl.t; (* frames Frames.check dropped, by reason *)
}

let vif = "device/vif/0" (* relative to our domain's xenstore home *)

let read_backend () =
  let* xs = Xen_os.Xs.make () in
  Xen_os.Xs.(immediate xs (fun h -> read h (vif ^ "/backend")))

(* What the two ends advertised, for one log line per uplink. Receiving
   aggregated frames needs our feature-gso-tcpv4 (mirage-net-xen 2.1.9
   always offers it, with feature-sg); the backend's own feature-gso-tcpv4
   is about what it accepts from us, which we never send (2.1.9's frontend
   does not aggregate). With no feature-no-csum-offload from us, a Linux
   backend may hand us TCP with a blank checksum (see frames.ml). *)
let negotiated net backend =
  let* xs = Xen_os.Xs.make () in
  Xen_os.Xs.(
    immediate xs (fun h ->
        let get path = Lwt.catch (fun () -> read h path) (fun _ -> Lwt.return "-") in
        let* our_sg = get (vif ^ "/feature-sg") in
        let* our_gso = get (vif ^ "/feature-gso-tcpv4") in
        let* our_nocsum = get (vif ^ "/feature-no-csum-offload") in
        let* be_sg = get (backend ^ "/feature-sg") in
        let* be_gso = get (backend ^ "/feature-gso-tcpv4") in
        Lwt.return
          (Printf.sprintf
             "uplink netfront: mtu %d; we offer feature-sg=%s feature-gso-tcpv4=%s feature-no-csum-offload=%s; backend feature-sg=%s feature-gso-tcpv4=%s; RX flags (csum_blank, data_validated, gso_size) are not passed up by mirage-net-xen 2.1.9: IPv4 header checksums verified here, TCP checksums not"
             (Netif.mtu net) our_sg our_gso our_nocsum be_sg be_gso)))

(* Set at boot (Unikernel.start, from Memory_pressure): the receive window
   offered to relays, and the gate on frames in flight (one for every
   uplink the VM has, so its counts go on across a rebuild). *)
let window = ref (256 * 1024)
let gate = Tor.Membudget.Gate.create (8 lsl 20)
let on_bytes = ref (fun (_ : int) -> ())

let connect (config : Dao.network_config) =
  let* net = Netif.connect "0" in
  let* eth = Eth.connect net in
  let* arp = A.connect eth in
  (* /32 + gateway: every destination is routed via the netvm *)
  let cidr = Ipaddr.V4.Prefix.make 32 config.our_ip in
  let* ip = I.connect ~cidr ~gateway:config.netvm_ip eth arp in
  let* tcp = T.connect ip in
  (* a fast guard link's bandwidth-delay product, where memory allows
     (Membudget.uplink_window): 256 KB was 21 Mbit/s at 100 ms *)
  T.set_rx_window tcp !window;
  (* and as much sent and unacknowledged, at most: the same product the
     other way (uploads), while a relay that stops acknowledging keeps no
     more than that in our retransmission queue *)
  T.set_tx_window tcp !window;
  let* backend = Lwt.catch read_backend (fun _ -> Lwt.return "") in
  Log.info (fun f -> f "uplink connected (backend %s)" backend);
  let* line = Lwt.catch (fun () -> negotiated net backend) (fun e -> Lwt.return ("uplink netfront: " ^ Printexc.to_string e)) in
  Log.info (fun f -> f "%s" line);
  Lwt.return
    { net; eth; arp; ip; tcp; backend; flows = Hashtbl.create 8; next_flow = 0; big_seen = false;
      dropped = Hashtbl.create 4 }

(* Resolves once the netvm behind our vif is gone or replaced: the vif's
   backend path changes (a restarted netvm is a new domain, so a new path,
   even with the same IP), or the backend is no longer Connected, or either
   is gone from xenstore. *)
let backend_gone t =
  let* xs = Xen_os.Xs.make () in
  Xen_os.Xs.wait xs (fun h ->
      Lwt.catch
        (fun () ->
          let* be = Xen_os.Xs.read h (vif ^ "/backend") in
          if be <> t.backend then Lwt.return_unit
          else
            let* st = Xen_os.Xs.read h (be ^ "/state") in
            match Xen_os.Device_state.of_string st with
            | Xen_os.Device_state.Connected -> Lwt.fail Xs_protocol.Eagain
            | _ -> Lwt.return_unit)
        (function Xs_protocol.Enoent _ -> Lwt.return_unit | e -> Lwt.fail e))

(* Resolves when QubesDB gives us another netvm (gateway) or our own
   address changes, or they are removed (netvm set to none): as
   qubes-mirage-firewall's uplink_wait_update. *)
let config_changed qubesDB (config : Dao.network_config) =
  let same db =
    let is key v = match Qubes.DB.KeyMap.find_opt key db with Some x -> x = Ipaddr.V4.to_string v | None -> false in
    is "/qubes-gateway" config.netvm_ip && is "/qubes-ip" config.our_ip
  in
  let rec aux db = let* db = Qubes.DB.after qubesDB db in if same db then aux db else Lwt.return_unit in
  aux (Qubes.DB.bindings qubesDB)

(* The uplink in use, if any: Tor's connections go through [current] at
   the time they are made. *)
type holder = { mutable current : t option }

let holder () = { current = None }

(* Tor's TCP connections on the uplink in use, for the memory line *)
let n_flows holder = match holder.current with Some t -> Hashtbl.length t.flows | None -> 0

(* Frames Frames.check dropped: the first of each reason is logged, the
   rest only counted (the count is logged when the uplink goes). *)
let drop t why =
  let n = Option.value ~default:0 (Hashtbl.find_opt t.dropped why) in
  Hashtbl.replace t.dropped why (n + 1);
  if n = 0 then Log.warn (fun f -> f "uplink frame dropped: %s (logged once; further ones are counted)" why)

let dropped t = Hashtbl.fold (fun why n acc -> Printf.sprintf "%d %s" n why :: acc) t.dropped [] |> String.concat ", "

(* Each frame gets a thread of its own, as mirage-net-xen 2.1.6 gave it:
   2.1.9's listen waits for the callback before it reads the next frame,
   and a segment for a connection whose reader is behind waits in the TCP
   stack, which would stall the whole uplink. Those threads hold their
   frames, so they pass the gate (Membudget.Gate): past its budget a frame
   is dropped, as a NIC drops what it has no buffer for, and TCP sends it
   again. While the stack keeps up, the gate holds about one ring batch. *)
let listen t =
  let noop ~src:_ ~dst:_ _ = Lwt.return_unit in
  let link = Netif.mtu t.net + Ethernet.Packet.sizeof_ethernet in
  let* r =
    Netif.listen t.net ~header_size:Ethernet.Packet.sizeof_ethernet (fun frame ->
        let n = Cstruct.length frame in
        !on_bytes n;
        (* one bad frame is logged, never fatal *)
        if not (Tor.Membudget.Gate.run gate n (fun () ->
        Lwt.catch
          (fun () ->
            match Frames.check frame with
            | Frames.Drop why -> drop t why; Lwt.return_unit
            | Frames.Pass frame ->
                if Cstruct.length frame > link && not t.big_seen then begin
                  t.big_seen <- true;
                  Log.info (fun f ->
                      f "first frame longer than the link (%d) from the netvm: %s" link
                        (Frames.describe ~mtu:(Netif.mtu t.net) frame))
                end;
                Eth.input t.eth ~arpv4:(A.input t.arp)
                  ~ipv4:(I.input t.ip ~tcp:(T.input t.tcp) ~udp:noop ~default:(fun ~proto:_ -> noop))
                  ~ipv6:(fun _ -> Lwt.return_unit)
                  frame)
          (fun e -> Log.warn (fun f -> f "uplink frame: %s" (Printexc.to_string e)); Lwt.return_unit)))
        then drop t "frames in flight past their budget (the stack is behind)";
        Lwt.return_unit)
  in
  match r with
  | Ok () -> Lwt.return_unit
  | Error e -> Log.err (fun f -> f "uplink listen: %a" Netif.pp_error e); Lwt.return_unit

let tls_config =
  (* Relay TLS certificates are self-signed and meaningless on their own;
     identity is established by the CERTS cell (Tor.Certs). *)
  match Tls.Config.client ~authenticator:(fun ?ip:_ ~host:_ _ -> Ok None) () with
  | Ok c -> c
  | Error (`Msg m) -> failwith m

(* A TLS connection to a relay within Io.connect_deadline. Whatever goes
   wrong (TCP connect or TLS handshake failing, the deadline passing, a
   connect that completes only after the deadline) the TCP connection is
   aborted, never left open with nobody to close it. *)
let connect_tls t ip port =
  let timed_out = ref false and tcp_flow = ref None in
  let id = t.next_flow in
  t.next_flow <- t.next_flow + 1;
  let forget () = Hashtbl.remove t.flows id in
  let give_up fl e = forget (); T.abort fl; Lwt.return (Error e) in
  let attempt =
    let* r = T.create_connection t.tcp (ip, port) in
    match r with
    | Error e -> Lwt.return (Error (Fmt.str "%a" T.pp_error e))
    | Ok fl when !timed_out -> give_up fl "timeout"
    | Ok fl -> (
        tcp_flow := Some fl;
        Hashtbl.replace t.flows id fl;
        let* r = Tls_t.client_of_flow tls_config fl in
        match r with
        | Error e -> give_up fl (Fmt.str "%a" Tls_t.pp_write_error e)
        | Ok _ when !timed_out -> give_up fl "timeout"
        | Ok tls ->
            let peer_cert_der =
              match Tls_t.epoch tls with
              | Ok e -> Option.map X509.Certificate.encode_der e.Tls.Core.peer_certificate
              | Error () -> None
            in
            let read () =
              let* r = Tls_t.read tls in
              match r with
              | Ok (`Data b) -> Lwt.return (Some (Cstruct.to_string b))
              | Ok `Eof | Error _ -> Lwt.return_none
            in
            let write s =
              let* r = Tls_t.write tls (Cstruct.of_string s) in
              match r with Ok () -> Lwt.return_unit | Error e -> Lwt.fail_with (Fmt.str "%a" Tls_t.pp_write_error e)
            in
            Lwt.return
              (Ok
                 { Tor.Io.read; write;
                   close = (fun () -> Lwt.finalize (fun () -> Tls_t.close tls) (fun () -> forget (); Lwt.return_unit));
                   abort = (fun () -> forget (); T.abort fl); peer_cert_der }))
  in
  (* the timer may outlive a successful attempt (if it cannot be
     cancelled): then it does nothing *)
  let finished = ref false in
  let attempt = Lwt.map (fun r -> finished := true; r) attempt in
  let deadline =
    let* () = Mirage_sleep.ns (Duration.of_f Tor.Io.connect_deadline) in
    if not !finished then begin
      timed_out := true;
      Option.iter T.abort !tcp_flow
    end;
    Lwt.return (Error "timeout")
  in
  let p = Lwt.pick [ attempt; deadline ] in
  (* A caller that gives up first (its own deadline cancels this) counts as
     the deadline passing. The attempt cannot be cancelled (TCP connect and
     reads wait on Lwt.wait), and the deadline's timer is cancelled with
     the pick: without this, a connection completed afterwards would go to
     nobody and stay open. *)
  Lwt.on_cancel p (fun () ->
      if not !finished then begin
        timed_out := true;
        Option.iter T.abort !tcp_flow
      end);
  p

(* Take an uplink down: every Tor connection on it aborted first (their
   timers stop; on a shut-down netfront they would raise), then the
   netfront, so that the next Netif.connect makes a new one. *)
let teardown t =
  Hashtbl.iter (fun _ fl -> T.abort fl) t.flows;
  Hashtbl.reset t.flows;
  (* top down, as qubes-mirage-firewall does on a netvm change: the layers'
     timers stop before the netfront is gone *)
  let quietly f = Lwt.catch f (fun _ -> Lwt.return_unit) in
  let* () = quietly (fun () -> T.disconnect t.tcp) in
  let* () = quietly (fun () -> I.disconnect t.ip) in
  let* () = quietly (fun () -> A.disconnect t.arp) in
  let* () = quietly (fun () -> Eth.disconnect t.eth) in
  quietly (fun () -> Netif.disconnect t.net)

(* Rebuilds since boot, and the wait before the next (Relink.next_wait) *)
let rebuilds = Relink.backoff ()

(* Serve [t] until its netvm goes or changes; then take it down, wait for
   the next netvm (QubesDB config, then a Connected backend) and serve
   that. [on_change] runs when the uplink goes and when a new one is up.
   Never returns. *)
let rec serve holder qubesDB ~on_change (config, t) =
  holder.current <- Some t;
  let since = Mirage_mtime.elapsed_ns () in
  let* why =
    Lwt.catch
      (fun () ->
        Lwt.pick
          [ Lwt.map (fun () -> "the netvm's network device went away") (backend_gone t);
            Lwt.map (fun () -> "the netvm changed") (config_changed qubesDB config);
            Lwt.map (fun () -> "the uplink listener ended") (listen t) ])
      (fun e -> Lwt.return (Printexc.to_string e))
  in
  (* an uplink that lasted under a minute: 10 s before the next, doubling
     to 5 minutes while they keep going as soon (Relink.next_wait) *)
  let lasted = Int64.to_float (Int64.sub (Mirage_mtime.elapsed_ns ()) since) /. 1e9 in
  let wait = Relink.next_wait rebuilds ~lasted in
  Log.warn (fun f ->
      f "uplink lost after %.0f s: %s; rebuild %d%s, waiting for the netvm%s" lasted why rebuilds.Relink.rebuilds
        (if wait > 0. then Printf.sprintf " in %.0f s" wait else "")
        (if Hashtbl.length t.dropped = 0 then "" else " (frames dropped on it: " ^ dropped t ^ ")"));
  holder.current <- None;
  on_change ();
  let* () = teardown t in
  (* bound: one timer, 5 minutes at most, while no uplink is up *)
  let* () = if wait > 0. then Mirage_sleep.ns (Duration.of_f wait) else Lwt.return_unit in
  let rec again n =
    Lwt.catch
      (fun () ->
        let* config = Dao.read_network_config qubesDB in
        let* t = connect config in
        Lwt.return (config, t))
      (fun e ->
        Log.warn (fun f -> f "uplink: %s; trying again" (Printexc.to_string e));
        let* () = Mirage_sleep.ns (Duration.of_sec (min 60 (5 * n))) in
        again (n + 1))
  in
  let* next = again 1 in
  Dao.print_network_config (fst next);
  holder.current <- Some (snd next);
  on_change ();
  serve holder qubesDB ~on_change next

let tor_net holder =
  { Tor.Io.connect_tls =
      (fun ip port ->
        match holder.current with
        | Some t -> connect_tls t ip port
        | None -> Lwt.return (Error "no uplink (the netvm is down or changing)"));
    now = (fun () -> Ptime.to_float_s (Mirage_ptime.now ()));
    sleep = (fun s -> Mirage_sleep.ns (Int64.of_float (s *. 1e9))) }
