(* Uplink: netfront to our netvm (e.g. liteqube fw-net), a regular
   TCP/IP stack on it, and TLS for Tor channels. Only Tor's own
   connections to relays ever leave through here. *)

open Lwt.Syntax

let src = Logs.Src.create "uplink" ~doc:"Uplink to netvm"

module Log = (val Logs.src_log src : Logs.LOG)
module Eth = Ethernet.Make (Netif)
module A = Arp.Make (Eth)
module I = Static_ipv4.Make (Eth) (A)
module T = Tcp.Flow.Make (I)
module Tls_t = Tls_mirage.Make (T)

type t = { net : Netif.t; eth : Eth.t; arp : A.t; ip : I.t; tcp : T.t }

let connect (config : Dao.network_config) =
  let* net = Netif.connect "0" in
  let* eth = Eth.connect net in
  let* arp = A.connect eth in
  (* /32 + gateway: every destination is routed via the netvm *)
  let cidr = Ipaddr.V4.Prefix.make 32 config.our_ip in
  let* ip = I.connect ~cidr ~gateway:config.netvm_ip eth arp in
  let* tcp = T.connect ip in
  Lwt.return { net; eth; arp; ip; tcp }

let listen t =
  let noop ~src:_ ~dst:_ _ = Lwt.return_unit in
  let* r =
    Netif.listen t.net ~header_size:Ethernet.Packet.sizeof_ethernet (fun frame ->
        (* one bad frame is logged, never fatal *)
        Lwt.catch
          (fun () ->
            Eth.input t.eth ~arpv4:(A.input t.arp)
              ~ipv4:(I.input t.ip ~tcp:(T.input t.tcp) ~udp:noop ~default:(fun ~proto:_ -> noop))
              ~ipv6:(fun _ -> Lwt.return_unit)
              frame)
          (fun e -> Log.warn (fun f -> f "uplink frame: %s" (Printexc.to_string e)); Lwt.return_unit))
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
  let give_up fl e = T.abort fl; Lwt.return (Error e) in
  let attempt =
    let* r = T.create_connection t.tcp (ip, port) in
    match r with
    | Error e -> Lwt.return (Error (Fmt.str "%a" T.pp_error e))
    | Ok fl when !timed_out -> give_up fl "timeout"
    | Ok fl -> (
        tcp_flow := Some fl;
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
              (Ok { Tor.Io.read; write; close = (fun () -> Tls_t.close tls); abort = (fun () -> T.abort fl); peer_cert_der }))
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
  Lwt.pick [ attempt; deadline ]

let tor_net t =
  { Tor.Io.connect_tls = connect_tls t;
    now = (fun () -> Ptime.to_float_s (Mirage_ptime.now ()));
    sleep = (fun s -> Mirage_sleep.ns (Int64.of_float (s *. 1e9))) }
