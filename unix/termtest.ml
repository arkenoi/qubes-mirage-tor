(* Host test of the unikernel's client side (unikernel/term.ml, symlinked
   here) without Xen. A client qube is modelled by an ordinary mirage TCP
   stack; the tor qube by the same Term_ip/TT/tcp_input/on_flow code that
   clients.ml runs, with a point-to-point "wire" between them in place of
   the netback. Every packet on the wire is checked the way a Linux client
   would check it (IPv4 header and TCP checksums).

     termtest          offline tests: DNS automap, TCP termination, unknown
                       virtual address
     termtest live     also: transparent HTTP and TLS, and SOCKS5 on gw:9050,
                       through the live Tor network *)

open Lwt.Syntax

let gw = Ipaddr.V4.of_string_exn "10.137.0.99" (* the tor qube *)
let cli_ip = Ipaddr.V4.of_string_exn "10.137.0.50" (* a downstream qube *)
let pkts = ref 0
let bad = ref 0
let fail fmt = Printf.ksprintf failwith fmt
let pass name = Printf.printf "PASS %s\n%!" name
let pp_ip = Ipaddr.V4.to_string

(* ---- the wire ---- *)

let wire deliver fill =
  let buf = Cstruct.create 2048 in
  let n = fill buf in
  let pkt = Cstruct.sub buf 0 n in
  incr pkts;
  if Tcpip_checksum.ones_complement (Cstruct.sub pkt 0 20) <> 0 then (incr bad; prerr_endline "bad IPv4 header checksum");
  (match Ipv4_packet.Unmarshal.of_cstruct pkt with
   | Error e -> incr bad; prerr_endline ("unparseable packet: " ^ e)
   | Ok (ip, payload) ->
       if not (Ipv4_packet.Unmarshal.verify_transport_checksum ~proto:`TCP ~ipv4_header:ip ~transport_packet:payload)
       then (incr bad; prerr_endline "bad TCP checksum");
       Lwt.async (fun () ->
           let* () = Lwt.pause () in
           deliver ~src:ip.Ipv4_packet.src ~dst:ip.dst payload));
  Lwt.return_unit

(* Returns the client stack, wired to a fresh terminating stack. *)
let pair ~on_flow =
  let srv_ip = { Term.Term_ip.gw; lookup = (fun _ -> None) } in
  let cli = { Term.Term_ip.gw = cli_ip; lookup = (fun _ -> None) } in
  let* srv = Term.TT.connect srv_ip in
  let* c = Term.TT.connect cli in
  let listening = Hashtbl.create 4 in
  cli.lookup <- (fun _ -> Some (wire (fun ~src ~dst seg -> Term.tcp_input srv listening ~on_flow ~src ~dst seg)));
  srv_ip.lookup <-
    (fun dst -> if Term.ip_eq dst cli_ip then Some (wire (fun ~src ~dst seg -> Term.TT.input c ~src ~dst seg)) else None);
  Lwt.return c

(* ---- client-side helpers ---- *)

let timeout secs p = Lwt.pick [ p; (let* () = Lwt_unix.sleep secs in Lwt.fail_with "timeout") ]

let connect c ip port =
  let* r = Term.TT.create_connection c (ip, port) in
  match r with Ok f -> Lwt.return f | Error e -> fail "connect %s:%d: %s" (pp_ip ip) port (Fmt.str "%a" Term.TT.pp_error e)

let send f s =
  let* r = Term.TT.write f (Cstruct.of_string s) in
  match r with Ok () -> Lwt.return_unit | Error e -> fail "write: %s" (Fmt.str "%a" Term.TT.pp_write_error e)

(* read until [n] bytes (or EOF if n = max_int) *)
let recv ?(n = max_int) f =
  let b = Buffer.create 4096 in
  let rec go () =
    if Buffer.length b >= n then Lwt.return (Buffer.contents b)
    else
      let* r = Term.TT.read f in
      match r with
      | Ok (`Data d) -> Buffer.add_string b (Cstruct.to_string d); go ()
      | Ok `Eof -> Lwt.return (Buffer.contents b)
      | Error e -> fail "read: %s" (Fmt.str "%a" Term.TT.pp_error e)
  in
  go ()

let contains s sub =
  let n = String.length sub in
  let rec at i = i + n <= String.length s && (String.sub s i n = sub || at (i + 1)) in
  at 0

let dns automap q =
  let p = Dns.Packet.create (0x1234, Dns.Packet.Flags.singleton `Recursion_desired) q `Query in
  match Term.dns_answer automap (fst (Dns.Packet.encode `Udp p)) with
  | None -> fail "no DNS reply"
  | Some r -> ( match Dns.Packet.decode r with Ok p -> p | Error _ -> fail "undecodable DNS reply")

let resolve automap host =
  let name = Domain_name.of_string_exn host in
  match (dns automap (Dns.Packet.Question.create name Dns.Rr_map.A)).data with
  | `Answer (ans, _) -> (
      match Dns.Name_rr_map.find name Dns.Rr_map.A ans with
      | Some (_, s) when Ipaddr.V4.Set.cardinal s = 1 -> Ipaddr.V4.Set.choose s
      | _ -> fail "%s: no single A record" host)
  | _ -> fail "%s: not an answer" host

(* ---- offline tests ---- *)

let test_dns () =
  let am = Term.Automap.create () in
  let ip = resolve am "Example.COM" in
  if not (Ipaddr.V4.Prefix.mem ip Term.Automap.prefix) then fail "mapped outside 10.192/10: %s" (pp_ip ip);
  if Term.Automap.lookup am ip <> Some "example.com" then fail "reverse lookup";
  if resolve am "example.com" <> ip then fail "mapping not stable";
  if resolve am "example.org" = ip then fail "two names, one address";
  let aaaa = Domain_name.of_string_exn "example.com" in
  (match (dns am (Dns.Packet.Question.create aaaa Dns.Rr_map.Aaaa)).data with
   | `Answer (ans, _) when Dns.Name_rr_map.(equal ans empty) -> ()
   | _ -> fail "AAAA should be NODATA");
  let onion = Domain_name.of_string_exn "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion" in
  (match (dns am (Dns.Packet.Question.create onion Dns.Rr_map.A)).data with
   | `Rcode_error (Dns.Rcode.NXDomain, _, _) -> ()
   | _ -> fail ".onion should be NXDOMAIN");
  pass (Printf.sprintf "dns automap (example.com -> %s, AAAA NODATA, .onion NXDOMAIN)" (pp_ip ip));
  Lwt.return_unit

(* the full UDP reply packet, checked as the client's kernel would *)
let test_dns_packet () =
  let am = Term.Automap.create () in
  let dns_ip = Ipaddr.V4.of_string_exn "10.139.1.1" in
  let q =
    Dns.Packet.create (0x4242, Dns.Packet.Flags.singleton `Recursion_desired)
      (Dns.Packet.Question.create (Domain_name.of_string_exn "example.net") Dns.Rr_map.A) `Query
  in
  let ip = { Ipv4_packet.src = cli_ip; dst = dns_ip; id = 7; off = 0; ttl = 64; proto = 17; options = Cstruct.empty } in
  let udp = { Udp_packet.src_port = 40053; dst_port = 53 } in
  match Term.dns_reply am ~ip ~udp (fst (Dns.Packet.encode `Udp q)) with
  | None -> fail "no DNS reply packet"
  | Some fill -> (
      let buf = Cstruct.create 2048 in
      let pkt = Cstruct.sub buf 0 (fill buf) in
      if Tcpip_checksum.ones_complement (Cstruct.sub pkt 0 20) <> 0 then fail "DNS reply: bad IPv4 header checksum";
      match Ipv4_packet.Unmarshal.of_cstruct pkt with
      | Error e -> fail "DNS reply: %s" e
      | Ok (rip, seg) ->
          if not (Term.ip_eq rip.src dns_ip && Term.ip_eq rip.dst cli_ip && rip.proto = 17) then fail "DNS reply: wrong addresses";
          if Cstruct.BE.get_uint16 seg 6 = 0 then fail "DNS reply: UDP checksum not set";
          if not (Ipv4_packet.Unmarshal.verify_transport_checksum ~proto:`UDP ~ipv4_header:rip ~transport_packet:seg) then
            fail "DNS reply: bad UDP checksum";
          (match Udp_packet.Unmarshal.of_cstruct seg with
           | Ok (u, payload) when u.src_port = 53 && u.dst_port = 40053 -> (
               match Dns.Packet.decode (Cstruct.to_string payload) with
               | Ok { header = 0x4242, _; data = `Answer _; _ } -> ()
               | _ -> fail "DNS reply: payload is not the answer")
           | _ -> fail "DNS reply: bad UDP header");
          pass "dns reply packet (IPv4 + UDP checksums valid, from the queried address, id echoed)";
          Lwt.return_unit)

let test_termination () =
  let seen = ref [] in
  let on_flow flow =
    seen := (Term.TT.src flow, Term.TT.dst flow) :: !seen;
    let rec echo () =
      let* r = Term.TT.read flow in
      match r with
      | Ok (`Data b) -> let* _ = Term.TT.write flow b in echo ()
      | _ -> Term.TT.close flow
    in
    echo ()
  in
  let* c = pair ~on_flow in
  let one ip port size =
    let ip = Ipaddr.V4.of_string_exn ip in
    let* f = connect c ip port in
    let data = Mirage_crypto_rng.generate size in
    let* (), back = Lwt.both (send f data) (recv ~n:size f) in
    if back <> data then fail "echo via %s:%d corrupted (%d/%d bytes)" (pp_ip ip) port (String.length back) size;
    Term.TT.close f
  in
  let* () = timeout 60. (Lwt.join [ one "198.51.100.7" 8443 300_000; one "203.0.113.9" 25 50_000 ]) in
  let ok (dst_ip, dst_port) =
    List.exists (fun ((sip, sport), (cip, _)) -> Ipaddr.V4.compare sip (Ipaddr.V4.of_string_exn dst_ip) = 0 && sport = dst_port && Term.ip_eq cip cli_ip) !seen
  in
  if not (ok ("198.51.100.7", 8443) && ok ("203.0.113.9", 25)) then fail "flows did not see the dialled destination";
  pass "tcp termination (any dst ip:port answered as itself, 300 KB + 50 KB echoed intact)";
  Lwt.return_unit

let test_unknown_virtual () =
  let ctx = { Term.gw; tor = fst (Lwt.wait ()); automap = Term.Automap.create (); n_streams = 0 } in
  let* c = pair ~on_flow:(Term.on_flow ctx) in
  let closed ip port =
    let* f = connect c (Ipaddr.V4.of_string_exn ip) port in
    let* r = timeout 10. (recv f) in
    if r <> "" then fail "unexpected data from %s" ip;
    Lwt.return_unit
  in
  let* () = closed "10.192.0.1" 80 in
  let* () = Lwt_list.iter_s (fun ip -> closed ip 80) [ "192.168.1.1"; "127.0.0.1"; "172.16.5.5"; "169.254.169.254"; "100.64.0.1" ] in
  let* () = closed (Ipaddr.V4.to_string gw) 22 in
  (* SOCKS to internal destinations is refused before Tor is consulted *)
  let socks_refused host =
    let* f = connect c gw Socks.port in
    let* () = send f "\005\001\000" in
    let* _ = recv ~n:2 f in
    let req = Bytes.create 2 in
    Bytes.set_uint16_be req 0 80;
    let* () = send f (Printf.sprintf "\005\001\000\003%c%s%s" (Char.chr (String.length host)) host (Bytes.to_string req)) in
    let* rep = timeout 10. (recv ~n:10 f) in
    if String.length rep < 2 || rep.[1] = '\000' then fail "SOCKS to %s was not refused" host;
    Lwt.return_unit
  in
  let* () = Lwt_list.iter_s socks_refused [ "127.0.0.1"; "10.137.0.1"; "localhost"; "[::1]"; "[fe80::1]" ] in
  pass "unmapped virtual and internal addresses (RFC1918, loopback, link-local, CGNAT; SOCKS too) refused without touching Tor";
  Lwt.return_unit

(* ---- live tests ---- *)

module Tls_tt = Tls_mirage.Make (Term.TT)

let http_get c ip host =
  let* f = connect c ip 80 in
  let* () = send f (Printf.sprintf "GET / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" host) in
  let* r = recv f in
  let* () = Term.TT.close f in (* as a real client does after EOF *)
  Lwt.return r

let tls_get c ip host path =
  let* f = connect c ip 443 in
  let* r = Tls_tt.client_of_flow Hostnet.tls_config ~host:(Domain_name.host_exn (Domain_name.of_string_exn host)) f in
  match r with
  | Error e -> fail "tls: %s" (Fmt.str "%a" Tls_tt.pp_write_error e)
  | Ok t ->
      let* _ = Tls_tt.write t (Cstruct.of_string (Printf.sprintf "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n" path host)) in
      let b = Buffer.create 4096 in
      let rec go () =
        let* r = Tls_tt.read t in
        match r with Ok (`Data d) -> Buffer.add_string b (Cstruct.to_string d); go () | _ -> Lwt.return (Buffer.contents b)
      in
      let* r = go () in
      let* () = Tls_tt.close t in
      Lwt.return r

let socks_get c host port =
  let* f = connect c gw Socks.port in
  let* () = send f "\005\001\002" in
  let* m = recv ~n:2 f in
  if m <> "\005\002" then fail "socks: method reply %S" m;
  let* () = send f "\001\004test\004pass" in
  let* a = recv ~n:2 f in
  if a <> "\001\000" then fail "socks: auth reply %S" a;
  let req = Bytes.create 2 in
  Bytes.set_uint16_be req 0 port;
  let* () = send f (Printf.sprintf "\005\001\000\003%c%s%s" (Char.chr (String.length host)) host (Bytes.to_string req)) in
  let* rep = recv ~n:10 f in
  if String.sub rep 0 2 <> "\005\000" then fail "socks: CONNECT reply %S" (String.sub rep 0 2);
  let* () = send f (Printf.sprintf "GET / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" host) in
  let* body = recv f in
  (* deliberately never closed: a client that ignores our FIN *)
  Lwt.return (String.sub rep 10 (String.length rep - 10) ^ body)

let test_live () =
  let* tor = Hostnet.client () in
  let ctx = { Term.gw; tor = Lwt.return tor; automap = Term.Automap.create (); n_streams = 0 } in
  let* c = pair ~on_flow:(Term.on_flow ctx) in
  let ip = resolve ctx.automap "example.com" in
  let* r = timeout 120. (http_get c ip "example.com") in
  if not (contains r "200 OK" && contains r "Example Domain") then fail "transparent HTTP: %S" (String.sub r 0 (min 200 (String.length r)));
  pass (Printf.sprintf "transparent HTTP: client dials %s:80 -> Tor BEGIN example.com:80 (%d bytes)" (pp_ip ip) (String.length r));
  let ip = resolve ctx.automap "check.torproject.org" in
  let* r = timeout 120. (tls_get c ip "check.torproject.org" "/api/ip") in
  if not (contains r "\"IsTor\":true") then fail "transparent TLS: %S" r;
  pass "transparent TLS: check.torproject.org/api/ip says IsTor:true";
  let* r = timeout 120. (socks_get c "example.com" 80) in
  if not (contains r "200 OK" && contains r "Example Domain") then fail "SOCKS: %S" (String.sub r 0 (min 200 (String.length r)));
  pass "SOCKS5 on gw:9050 (user/pass auth, domain CONNECT)";
  (* client closes first, while the exit still waits for the end of the headers *)
  let ip = resolve ctx.automap "example.com" in
  let* f = connect c ip 80 in
  let* () = send f "GET / HTTP/1.1\r\nHost: example.com\r\n" in
  let rec opened () = if ctx.n_streams >= 1 then Lwt.return_unit else let* () = Lwt_unix.sleep 0.2 in opened () in
  let* () = timeout 120. (opened ()) in
  let* () = Lwt_unix.sleep 1. in
  let* () = Term.TT.close f in
  let t0 = Unix.gettimeofday () in
  let rec drain () =
    if ctx.n_streams = 0 || Unix.gettimeofday () -. t0 > 20. then Lwt.return_unit
    else let* () = Lwt_unix.sleep 0.5 in drain ()
  in
  let* () = drain () in
  if ctx.n_streams <> 0 then fail "%d streams still counted open 20 s after the exits closed" ctx.n_streams;
  pass (Printf.sprintf "all splices finished: a client that never closes, and one that closes first (%.1f s); %d circuits pooled"
          (Unix.gettimeofday () -. t0) (Tor.Client.n_circuits tor));
  Lwt.return_unit

let () =
  Mirage_crypto_rng_unix.use_default ();
  Fmt_tty.setup_std_outputs ();
  Logs.set_reporter (Logs_fmt.reporter ~dst:Fmt.stderr ());
  Logs.set_level (Some Logs.Warning);
  let live = Array.length Sys.argv > 1 && Sys.argv.(1) = "live" in
  let main =
    let* () = test_dns () in
    let* () = test_dns_packet () in
    let* () = test_termination () in
    let* () = test_unknown_virtual () in
    if live then test_live () else Lwt.return_unit
  in
  let code =
    try Lwt_main.run main; 0 with Failure m | Invalid_argument m -> Printf.printf "FAIL %s\n%!" m; 1
  in
  Printf.printf "%d packets on the wire, %d failed checksum/parse checks\n%!" !pkts !bad;
  exit (if code = 0 && !bad = 0 then 0 else 1)
