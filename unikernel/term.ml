(* Xen-independent pieces of the client side, tested on unix by
   unix/termtest.ml: a source-agnostic IP layer for terminating client TCP,
   the virtual address map, the DNS responder, SYN-driven listener
   registration, and the per-flow logic (transparent and SOCKS) that hands
   each terminated connection to a Tor stream. clients.ml adds only the Xen
   netback plumbing around this. *)

open Lwt.Syntax

let src = Logs.Src.create "term" ~doc:"TCP termination / DNS"

module Log = (val Logs.src_log src : Logs.LOG)

(* An IP "layer" that accepts any source address on output, so that the TCP
   stack can answer as whatever destination the client dialled. *)
module Term_ip = struct
  type error = Tcpip.Ip.error

  let pp_error = Tcpip.Ip.pp_error

  type ipaddr = Ipaddr.V4.t

  let pp_ipaddr = Ipaddr.V4.pp

  type prefix = Ipaddr.V4.Prefix.t

  let pp_prefix = Ipaddr.V4.Prefix.pp

  type t = { gw : Ipaddr.V4.t; mutable lookup : Ipaddr.V4.t -> ((Cstruct.t -> int) -> unit Lwt.t) option }
  type callback = src:ipaddr -> dst:ipaddr -> Cstruct.t -> unit Lwt.t

  let disconnect _ = Lwt.return_unit
  let input _ ~tcp:_ ~udp:_ ~default:_ _ = Lwt.return_unit (* we demultiplex ourselves *)
  let mtu _ ~dst:_ = 1500 - 20 (* IPv4 header, no options *)
  let src t ~dst:_ = t.gw
  let get_ip t = [ t.gw ]
  let configured_ips t = [ Ipaddr.V4.Prefix.make 32 t.gw ]

  let pseudoheader t ?src dst proto len =
    let src = Option.value src ~default:t.gw in
    Ipv4_packet.Marshal.pseudoheader ~src ~dst ~proto len

  let write t ?fragment:_ ?(ttl = 64) ?src dst proto ?(size = 0) headerf payload =
    match t.lookup dst with
    | None -> Lwt.return (Error (`No_route "not a client"))
    | Some send ->
        let src = Option.value src ~default:t.gw in
        let plen = Cstruct.lenv payload in
        let hlen = 20 (* IPv4 header, no options *) in
        let* () =
          send (fun buf ->
              let n = headerf (Cstruct.sub buf hlen size) in
              let o = ref (hlen + n) in
              List.iter (fun p -> Cstruct.blit p 0 buf !o (Cstruct.length p); o := !o + Cstruct.length p) payload;
              let hdr =
                { Ipv4_packet.src; dst; id = 0; off = 0x4000 (* DF *); ttl;
                  proto = Ipv4_packet.Marshal.protocol_to_int proto; options = Cstruct.empty }
              in
              (match Ipv4_packet.Marshal.into_cstruct ~payload_len:(n + plen) hdr buf with
               | Ok () -> ()
               | Error e -> Log.warn (fun f -> f "ip header: %s" e));
              hlen + n + plen)
        in
        Lwt.return (Ok ())
end

module TT = Tcp.Flow.Make (Term_ip)

(* ---- virtual address mapping for names (AutomapHostsOnResolve-style) ---- *)
module Automap = struct
  let base = Ipaddr.V4.of_string_exn "10.192.0.0"
  let size = 1 lsl 22 (* 10.192.0.0/10 *)
  let prefix = Ipaddr.V4.Prefix.make 10 base

  type t = { by_name : (string, Ipaddr.V4.t) Hashtbl.t; by_ip : (Ipaddr.V4.t, string) Hashtbl.t; mutable next : int }

  let create () = { by_name = Hashtbl.create 256; by_ip = Hashtbl.create 256; next = 1 + Tor.Wire.random_int (size - 2) }

  let ip_of_index i = Ipaddr.V4.of_int32 (Int32.add (Ipaddr.V4.to_int32 base) (Int32.of_int i))

  let map t name =
    match Hashtbl.find_opt t.by_name name with
    | Some ip -> ip
    | None ->
        let ip = ip_of_index t.next in
        t.next <- (if t.next + 1 >= size - 1 then 1 else t.next + 1);
        (match Hashtbl.find_opt t.by_ip ip with Some old -> Hashtbl.remove t.by_name old | None -> ());
        Hashtbl.replace t.by_name name ip;
        Hashtbl.replace t.by_ip ip name;
        ip

  let lookup t ip = Hashtbl.find_opt t.by_ip ip
end

(* ---- DNS ---- *)

let dns_answer automap query =
  match Dns.Packet.decode query with
  | Error _ -> None
  | Ok pkt -> (
      match pkt.data with
      | `Query ->
          let name, qtype = pkt.question in
          let flags = Dns.Packet.Flags.of_list [ `Recursion_desired; `Recursion_available ] in
          let reply data =
            let p = Dns.Packet.create (fst pkt.header, flags) pkt.question data in
            Some (fst (Dns.Packet.encode `Udp p))
          in
          let sname = String.lowercase_ascii (Domain_name.to_string name) in
          if sname = "onion" || String.ends_with ~suffix:".onion" sname then
            (* onion services are not implemented in this prototype *)
            reply (`Rcode_error (Dns.Rcode.NXDomain, Dns.Opcode.Query, None))
          else (
            match qtype with
            | `K (Dns.Rr_map.K Dns.Rr_map.A) ->
                let ip = Automap.map automap sname in
                let answer = Dns.Name_rr_map.singleton name Dns.Rr_map.A (60l, Ipaddr.V4.Set.singleton ip) in
                reply (`Answer (answer, Dns.Name_rr_map.empty))
            | _ -> reply (`Answer (Dns.Name_rr_map.empty, Dns.Name_rr_map.empty)) (* NODATA, e.g. AAAA *))
      | _ -> None)

(* The complete IPv4+UDP packet answering a client's DNS query [ip]/[udp],
   as a fill function for Ethernet write (returns the packet length). The
   reply comes from the address the client asked (ip.dst). *)
let dns_reply automap ~(ip : Ipv4_packet.t) ~(udp : Udp_packet.t) query =
  match dns_answer automap query with
  | None -> None
  | Some reply ->
      let payload = Cstruct.of_string reply in
      let src = ip.dst and dst = ip.src in
      let total = 8 + Cstruct.length payload in
      let pseudoheader = Ipv4_packet.Marshal.pseudoheader ~src ~dst ~proto:`UDP total in
      let uhdr = Udp_packet.Marshal.make_cstruct ~pseudoheader ~payload { Udp_packet.src_port = 53; dst_port = udp.src_port } in
      Some
        (fun buf ->
          let hdr = { Ipv4_packet.src; dst; id = 0; off = 0; ttl = 64; proto = 17; options = Cstruct.empty } in
          (match Ipv4_packet.Marshal.into_cstruct ~payload_len:total hdr buf with
           | Ok () -> ()
           | Error e -> Log.warn (fun f -> f "dns reply header: %s" e));
          Cstruct.blit uhdr 0 buf 20 8;
          Cstruct.blit payload 0 buf 28 (Cstruct.length payload);
          20 + total)

(* Register a listener the first time a SYN for a port shows up, then feed
   the segment to the terminating TCP stack. *)
let tcp_input tcp listening ~on_flow ~src ~dst seg =
  if Cstruct.length seg >= 14 then begin
    let port = Cstruct.BE.get_uint16 seg 2 in
    let syn = Cstruct.get_uint8 seg 13 land 0x02 <> 0 in
    if syn && not (Hashtbl.mem listening port) then begin
      Hashtbl.replace listening port ();
      TT.listen tcp ~port on_flow
    end;
    TT.input tcp ~src ~dst seg
  end
  else Lwt.return_unit

(* ---- TCP -> Tor: what clients.ml does with each terminated flow ---- *)

type ctx = {
  gw : Ipaddr.V4.t;             (* our own address: SOCKS lives on gw:9050 *)
  tor : Tor.Client.t Lwt.t;     (* resolved once bootstrap succeeds *)
  automap : Automap.t;
  mutable n_streams : int;
}

let ip_eq a b = Ipaddr.V4.compare a b = 0

(* Like C tor's default ClientRejectInternalAddresses: never ask an exit to
   connect to a private, loopback, link-local, CGNAT, multicast or reserved
   address. Our own virtual range (inside 10/8) is mapped before this check. *)
let internal_v4 =
  List.map Ipaddr.V4.Prefix.of_string_exn
    [ "0.0.0.0/8"; "10.0.0.0/8"; "100.64.0.0/10"; "127.0.0.0/8"; "169.254.0.0/16"; "172.16.0.0/12";
      "192.168.0.0/16"; "224.0.0.0/4"; "240.0.0.0/4" ]

let internal_host host =
  match Ipaddr.V4.of_string host with
  | Ok ip -> List.exists (Ipaddr.V4.Prefix.mem ip) internal_v4
  | Error _ -> (
      let n = String.length host in
      let bare = if n >= 2 && host.[0] = '[' && host.[n - 1] = ']' then String.sub host 1 (n - 2) else host in
      match Ipaddr.V6.of_string bare with
      | Ok ip -> not (Ipaddr.V6.is_global ip)
      | Error _ ->
          let h = String.lowercase_ascii host in
          h = "localhost" || String.ends_with ~suffix:".localhost" h)


(* Tor has no half-close: whichever side ends first ends both, as tor's own
   connection_edge_reached_eof does. Client EOF sends RELAY_END (which wakes
   [down]); the exit's END closes the client flow and stops [up] even if the
   client never answers our FIN. *)
let splice ctx flow s =
  let stop, stopper = Lwt.wait () in
  let stopped = Lwt.map (fun () -> `Stop) stop in
  let up =
    let rec go () =
      (* Lwt.choose removes its callback from [stopped] each round *)
      let* r = Lwt.choose [ Lwt.map (fun r -> `Read r) (TT.read flow); stopped ] in
      match r with
      | `Read (Ok (`Data b)) -> let* () = Tor.Circuit.write s (Cstruct.to_string b) in go ()
      | `Read (Ok `Eof | Error _) -> Tor.Circuit.close s
      | `Stop -> Lwt.return_unit
    in
    go ()
  in
  let down =
    let rec go () =
      let* d = Tor.Circuit.read s in
      match d with
      | Some d -> (
          let* r = TT.write flow (Cstruct.of_string d) in
          match r with Ok () -> go () | Error _ -> Tor.Circuit.close s)
      | None -> Lwt.return_unit
    in
    Lwt.finalize go (fun () -> Lwt.wakeup_later stopper (); TT.close flow)
  in
  ctx.n_streams <- ctx.n_streams + 1;
  Lwt.finalize
    (fun () -> Lwt.catch (fun () -> Lwt.join [ up; down ]) (fun _ -> Lwt.join [ Tor.Circuit.close s; TT.close flow ]))
    (fun () -> ctx.n_streams <- ctx.n_streams - 1; Lwt.return_unit)

let socks_flow ctx flow ~cli_ip =
  let read () =
    let* r = TT.read flow in
    match r with Ok (`Data b) -> Lwt.return_some b | _ -> Lwt.return_none
  in
  let write s =
    let* _ = TT.write flow (Cstruct.of_string s) in
    Lwt.return_unit
  in
  Lwt.catch
    (fun () ->
      let* auth, host, port, leftover = Socks.handshake ~read ~write in
      let host =
        (* allow SOCKS clients to use our virtual addresses too *)
        match Ipaddr.V4.of_string host with
        | Ok ip when Ipaddr.V4.Prefix.mem ip Automap.prefix ->
            Option.value ~default:host (Automap.lookup ctx.automap ip)
        | _ -> host
      in
      if internal_host host then begin
        Log.info (fun f -> f "socks %a -> %s:%d refused: internal address" Ipaddr.V4.pp cli_ip host port);
        let* () = write Socks.reply_fail in
        TT.close flow
      end else
      let* tor = ctx.tor in
      Lwt.catch
        (fun () ->
          let* s = Tor.Client.connect tor ~isolation:(Ipaddr.V4.to_string cli_ip ^ auth) ~host ~port () in
          let* () = write Socks.reply_ok in
          let* () = if leftover <> "" then Tor.Circuit.write s leftover else Lwt.return_unit in
          splice ctx flow s)
        (fun e ->
          Log.info (fun f -> f "socks %a -> %s:%d failed: %s" Ipaddr.V4.pp cli_ip host port (Printexc.to_string e));
          let* () = write Socks.reply_fail in
          TT.close flow))
    (fun e ->
      Log.info (fun f -> f "socks %a: %s" Ipaddr.V4.pp cli_ip (Printexc.to_string e));
      TT.close flow)

let on_flow ctx flow =
  let dst_ip, dst_port = TT.src flow in
  let cli_ip, _ = TT.dst flow in
  if ip_eq dst_ip ctx.gw && dst_port = Socks.port then socks_flow ctx flow ~cli_ip else
  let host =
    if Ipaddr.V4.Prefix.mem dst_ip Automap.prefix then Automap.lookup ctx.automap dst_ip
    else if internal_host (Ipaddr.V4.to_string dst_ip) then None
    else Some (Ipaddr.V4.to_string dst_ip)
  in
  match host with
  | None ->
      Log.info (fun f -> f "%a: unmapped virtual or internal address %a, closing" Ipaddr.V4.pp cli_ip Ipaddr.V4.pp dst_ip);
      TT.close flow
  | Some host ->
      Lwt.catch
        (fun () ->
          let* tor = ctx.tor in
          (* torrc parity: TransPort ... IsolateClientAddr IsolateDestPort *)
          let isolation = Printf.sprintf "%s/%d" (Ipaddr.V4.to_string cli_ip) dst_port in
          let* s = Tor.Client.connect tor ~isolation ~host ~port:dst_port () in
          Log.debug (fun f -> f "%a -> %s:%d" Ipaddr.V4.pp cli_ip host dst_port);
          splice ctx flow s)
        (fun e ->
          Log.info (fun f -> f "%a -> %s:%d failed: %s" Ipaddr.V4.pp cli_ip host dst_port (Printexc.to_string e));
          TT.close flow)
