(* Host test of the unikernel's client side (unikernel/term.ml, symlinked
   here) without Xen. A client qube is modelled by an ordinary mirage TCP
   stack; the tor qube by the same Term_ip/TT/tcp_input/on_flow code that
   clients.ml runs, with a point-to-point "wire" between them in place of
   the netback. Every packet on the wire is checked the way a Linux client
   would check it (IPv4 header and TCP checksums).

     termtest          offline tests: DNS automap, TCP termination, unknown
                       virtual address, an HTTP request on the SOCKS port,
                       SOCKS RESOLVE / RESOLVE_PTR and error replies, the
                       control port
     termtest live     also: transparent HTTP and TLS, SOCKS5 on gw:9050
                       (CONNECT, RESOLVE, RESOLVE_PTR), through the live Tor
                       network
     termtest bridge PORT [N] [live] [HPORT=ADDR:DPORT ...]
                       no tests: 127.0.0.1:PORT on this host relayed to
                       gw:9050, for N connections (default 1, served at the
                       same time; 0: no limit), so a real client can be
                       pointed at the SOCKS code, e.g. Whonix uwt's probe:
                       curl --disable --noproxy '*' http://127.0.0.1:PORT/
                       Each HPORT=ADDR:DPORT adds 127.0.0.1:HPORT relayed to
                       ADDR:DPORT (gw is 10.137.0.99), from the same client
                       qube to the same terminating stack: e.g.
                       19051=10.152.152.10:9051 for the control port.
                       Tor is never ready, unless "live": then the live Tor
                       network; "bridge: ready" once it is bootstrapped.
                       The control port answers from the start (0, 551
                       until Tor is ready); SOCKS refuses until then.
                       With "live", the client's circuits (isolation key,
                       circuit id) are printed after each connection.
                       New connections are admitted as the unikernel
                       admits a client qube's (Term.admit_syn: 10 a
                       second for one client, a burst of 50). *)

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

(* Returns the client stack, wired to a fresh terminating stack. With
   [admit], every new connection attempt is admitted (or dropped) by
   Term.admit_syn with that context, as clients.ml does for a client qube;
   without, all are let in. *)
let pair ?admit ~on_flow () =
  let srv_ip = { Term.Term_ip.gw; lookup = (fun _ -> None) } in
  let cli = { Term.Term_ip.gw = cli_ip; lookup = (fun _ -> None) } in
  let* srv = Term.connect_stack srv_ip in
  let* c = Term.TT.connect cli in
  let listening = Hashtbl.create 4 in
  let admit ~src = match admit with Some ctx -> fun () -> Term.admit_syn ~tcp:srv ctx ~cli:src | None -> fun () -> true in
  cli.lookup <- (fun _ -> Some (wire (fun ~src ~dst seg -> Term.tcp_input ~admit:(admit ~src) srv listening ~on_flow ~src ~dst seg)));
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
  match Term.dns_answer automap ~client:cli_ip (fst (Dns.Packet.encode `Udp p)) with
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
  if Term.Automap.lookup am ~client:cli_ip ip <> Some "example.com" then fail "reverse lookup";
  if resolve am "example.com" <> ip then fail "mapping not stable";
  if resolve am "example.org" = ip then fail "two names, one address";
  let aaaa = Domain_name.of_string_exn "example.com" in
  (match (dns am (Dns.Packet.Question.create aaaa Dns.Rr_map.Aaaa)).data with
   | `Answer (ans, _) when Dns.Name_rr_map.(equal ans empty) -> ()
   | _ -> fail "AAAA should be NODATA");
  (* a v3 onion address is mapped like any name (the connection goes to the
     service); a malformed one, or a v2 one, gets NXDOMAIN *)
  let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion" in
  let oip = resolve am onion in
  if Term.Automap.lookup am ~client:cli_ip oip <> Some onion then fail "v3 .onion not mapped";
  List.iter
    (fun bad ->
      match (dns am (Dns.Packet.Question.create (Domain_name.of_string_exn bad) Dns.Rr_map.A)).data with
      | `Rcode_error (Dns.Rcode.NXDomain, _, _) -> ()
      | _ -> fail "%s should be NXDOMAIN" bad)
    [ "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczae.onion"; "expyuzz4wqqyqhjn.onion"; "onion" ];
  pass (Printf.sprintf "dns automap (example.com -> %s, AAAA NODATA, v3 .onion mapped, others NXDOMAIN)" (pp_ip ip));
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
  let* c = pair ~on_flow () in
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
  let ctx = Term.make_ctx ~gw ~tor:(fst (Lwt.wait ())) ~now:Unix.gettimeofday ~sleep:Lwt_unix.sleep () in
  let* c = pair ~on_flow:(Term.on_flow ctx) () in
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

(* An HTTP GET to gw:9050, as Whonix's uwt wrappers send to probe the
   gateway's SOCKS port: C tor's 501 page and its NUL (730 bytes, MD5 of
   the bytes in tor's proto_socks.c), then the server's FIN while the
   connection is still there (a reset would end it at once). *)
let test_socks_http () =
  let ctx = Term.make_ctx ~gw ~tor:(fst (Lwt.wait ())) ~now:Unix.gettimeofday ~sleep:Lwt_unix.sleep () in
  let* c = pair ~on_flow:(Term.on_flow ctx) () in
  let* f = connect c gw Socks.port in
  let* () = send f "GET / HTTP/1.1\r\nHost: 127.0.0.1:9050\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n" in
  let* r = timeout 10. (recv f) in
  let finned = Lwt.is_sleeping (Term.TT.gone f) in
  let* () = Term.TT.close f in
  if not (String.length r = 730 && Digest.to_hex (Digest.string r) = "5a6a5c47496931bccc9605af55a1263f") then
    fail "HTTP GET to the SOCKS port: %d bytes back, not C tor's 501 page and NUL: %S" (String.length r)
      (String.sub r 0 (min 60 (String.length r)));
  if not finned then fail "HTTP GET to the SOCKS port: the page, then a reset instead of a FIN";
  pass "HTTP GET to gw:9050: C tor's 501 page and its NUL (730 bytes), then a FIN";
  Lwt.return_unit

(* The control port at gw:9051 and 10.152.152.10:9051, Tor not ready:
   stem's handshake and a Whonix helper's question, Tor Browser 16's
   session, then QUIT and a FIN; the other end's bytes as Control makes
   them (checked byte for byte in controltest). *)
let test_control () =
  let ctx = Term.make_ctx ~gw ~tor:(fst (Lwt.wait ())) ~now:Unix.gettimeofday ~sleep:Lwt_unix.sleep () in
  let* c = pair ~on_flow:(Term.on_flow ctx) () in
  let stem =
    "PROTOCOLINFO 1\r\nAUTHENTICATE\r\nSETEVENTS \r\nGETCONF __OwningControllerProcess\r\nGETINFO version\r\n\
     SETEVENTS SIGNAL\r\nSETEVENTS SIGNAL CONF_CHANGED\r\nSETEVENTS SIGNAL CONF_CHANGED STATUS_SERVER\r\n\
     GETINFO status/circuit-established\r\nGETINFO consensus/valid-after\r\nQUIT\r\n"
  in
  let want =
    Control.protocolinfo Control.version ^ "250 OK\r\n250 OK\r\n250 __OwningControllerProcess\r\n"
    ^ Printf.sprintf "250-version=%s\r\n250 OK\r\n" Control.version
    ^ "250 OK\r\n250 OK\r\n250 OK\r\n250-status/circuit-established=0\r\n250 OK\r\n551 No consensus available\r\n\
       250 closing connection\r\n"
  in
  let tb = "AUTHENTICATE\r\nSETEVENTS CIRC STREAM\r\nGETINFO circuit-status\r\nSIGNAL NEWNYM\r\nQUIT\r\n" in
  let tb_want = "250 OK\r\n250 OK\r\n510 Command filtered\r\n250 OK\r\n250 closing connection\r\n" in
  let* () =
    Lwt_list.iter_s
      (fun (ip, input, want) ->
        let* f = connect c ip Control.port in
        let* () = send f input in
        let* r = timeout 10. (recv f) in
        let finned = Lwt.is_sleeping (Term.TT.gone f) in
        let* () = Term.TT.close f in
        if r <> want then fail "control port at %s: %S" (pp_ip ip) r;
        if not finned then fail "control port at %s: the replies, then a reset instead of a FIN" (pp_ip ip);
        Lwt.return_unit)
      [ (gw, stem, want); (Socks.whonix_gateway, stem, want); (Socks.whonix_gateway, tb, tb_want) ]
  in
  pass "control port at gw:9051 and 10.152.152.10:9051, Tor not ready: stem's handshake, circuit-established 0, C tor's 551, Tor Browser 16's session; QUIT, then a FIN";
  Lwt.return_unit

(* SOCKS RESOLVE (F0) and RESOLVE_PTR (F1) as torsocks sends them, and
   BIND / UDP ASSOCIATE, with Tor not ready: what C tor answers without an
   exit (an IP literal: itself; an onion name: a virtual address, here the
   client's own IPv4 one; BIND and UDP ASSOCIATE: 05 07) and its failure
   reply (05 04, ATYP 0) for what needs one; each whole, then a FIN. *)
let socks_req ?(port = 42) cmd atyp addr =
  let a = match atyp with 3 -> String.make 1 (Char.chr (String.length addr)) ^ addr | _ -> addr in
  Printf.sprintf "\005%c\000%c%s%c%c" (Char.chr cmd) (Char.chr atyp) a (Char.chr (port lsr 8)) (Char.chr (port land 255))

let v4b a = Ipaddr.V4.to_octets (Ipaddr.V4.of_string_exn a)
let v6b a = Ipaddr.V6.to_octets (Ipaddr.V6.of_string_exn a)
let unreachable = "\005\004\000\000\000\000\000\000\000\000"

(* method (no auth, or torsocks' user/pass), request; everything the
   server sends until its FIN (or reset), and whether it was a FIN *)
let socks_exchange ?auth c req =
  let* f = connect c gw Socks.port in
  let* () =
    match auth with
    | None ->
        let* () = send f "\005\001\000" in
        let* m = recv ~n:2 f in
        if m <> "\005\000" then fail "socks: method reply %S" m;
        Lwt.return_unit
    | Some (u, p) ->
        let* () = send f "\005\001\002" in
        let* m = recv ~n:2 f in
        if m <> "\005\002" then fail "socks: method reply %S" m;
        let* () = send f (Printf.sprintf "\001%c%s%c%s" (Char.chr (String.length u)) u (Char.chr (String.length p)) p) in
        let* a = recv ~n:2 f in
        if a <> "\001\000" then fail "socks: auth reply %S" a;
        Lwt.return_unit
  in
  let* () = send f req in
  let* r = recv f in
  let finned = Lwt.is_sleeping (Term.TT.gone f) in
  let* () = Term.TT.close f in
  Lwt.return (r, finned)

let test_socks_resolve () =
  let ctx = Term.make_ctx ~gw ~tor:(fst (Lwt.wait ())) ~now:Unix.gettimeofday ~sleep:Lwt_unix.sleep () in
  let* c = pair ~on_flow:(Term.on_flow ctx) () in
  let expect what req want =
    let* r, finned = timeout 10. (socks_exchange c req) in
    if r <> want then fail "%s: %S back, not %S" what r want;
    if not finned then fail "%s: the reply, then a reset instead of a FIN" what;
    Lwt.return_unit
  in
  let* () = expect "RESOLVE 127.0.0.1" (socks_req 0xF0 3 "127.0.0.1") ("\005\000\000\001\127\000\000\001\000\000") in
  let* () = expect "RESOLVE of an IPv6 literal" (socks_req 0xF0 4 (v6b "2001:db8::7")) ("\005\000\000\004" ^ v6b "2001:db8::7" ^ "\000\000") in
  let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion" in
  let* r, finned = timeout 10. (socks_exchange c (socks_req 0xF0 3 onion)) in
  (if String.length r <> 10 || String.sub r 0 4 <> "\005\000\000\001" || String.sub r 8 2 <> "\000\000" || not finned then
     fail "RESOLVE of an onion name: %S (FIN %b)" r finned);
  let oip = Ipaddr.V4.of_octets_exn (String.sub r 4 4) in
  if Term.Automap.lookup ctx.automap ~client:cli_ip oip <> Some onion then fail "RESOLVE of an onion name: %s is not its address" (pp_ip oip);
  let* () = expect "RESOLVE with Tor not ready" (socks_req 0xF0 3 "www.torproject.org") unreachable in
  let* () = expect "RESOLVE_PTR with Tor not ready" (socks_req 0xF1 1 (v4b "1.1.1.1")) unreachable in
  let* () = expect "RESOLVE_PTR of a private address" (socks_req 0xF1 1 (v4b "192.168.1.1")) unreachable in
  let* () = expect "RESOLVE of a .exit name" (socks_req 0xF0 3 "x.exit") unreachable in
  let c_error code = Printf.sprintf "\005%c\000\001\000\000\000\000\000\000" (Char.chr code) in
  let* () = expect "BIND" (socks_req 2 1 (v4b "1.2.3.4")) (c_error 7) in
  let* () = expect "UDP ASSOCIATE" (socks_req 3 1 (v4b "0.0.0.0") ~port:0) (c_error 7) in
  let* () = expect "RESOLVE_PTR of a name" (socks_req 0xF1 3 "example.com") (c_error 8) in
  let* () = expect "RESOLVE of a malformed name" (socks_req 0xF0 3 "has space.example") (c_error 1) in
  pass (Printf.sprintf "SOCKS RESOLVE/RESOLVE_PTR without an exit (literals, onion -> %s, C's 05 04 failure), BIND/UDP ASSOCIATE 05 07, 05 08, 05 01: each whole, then a FIN" (pp_ip oip));
  Lwt.return_unit

(* ---- a host socket in front of the SOCKS port ---- *)

(* termtest bridge PORT [N] [live] [HPORT=ADDR:DPORT ...]: each connection
   to 127.0.0.1:PORT is relayed to gw:9050 of a terminating stack, as a
   Whonix workstation's 127.0.0.1:9050 is forwarded to its gateway's (and
   each HPORT to its ADDR:DPORT, e.g. the control port). The server's FIN
   becomes a FIN to the host client, its reset a reset. Connections are
   served at the same time (torsocks resolves on one while a client holds
   another). *)
let bridge ?(live = false) ?(extra = []) port n =
  let tor, ready_u = Lwt.wait () in
  let* () =
    if live then begin
      (* log Term's lines (no host names at Info); Tor is bootstrapped in
         the background, and the stack sees it once it is ready *)
      Logs.set_level (Some Logs.Info);
      Lwt.async (fun () ->
          let* t = Hostnet.client () in
          (* as the unikernel after its bootstrap: the janitor fetches
             microdescriptors still missing (the guard's among them) *)
          Lwt.async (fun () -> Tor.Client.janitor t);
          let rec ready n =
            match Tor.Client.ready t with
            | Ok () -> Lwt.return_unit
            | Error why when n > 0 -> Printf.printf "bridge: Tor not ready yet: %s\n%!" why; let* () = Lwt_unix.sleep 2. in ready (n - 1)
            | Error why -> fail "Tor not ready: %s" why
          in
          let* () = ready 150 in
          Lwt.wakeup ready_u t;
          print_endline "bridge: ready";
          Lwt.return_unit);
      Lwt.return_unit
    end
    else Lwt.return_unit
  in
  let ctx = Term.make_ctx ~gw ~tor ~now:Unix.gettimeofday ~sleep:Lwt_unix.sleep () in
  (* new connections admitted as clients.ml admits a client qube's (the
     SYN rate, its share, half-open connections): measurements of load
     through the bridge are then the unikernel's *)
  let* c = pair ~admit:ctx ~on_flow:(Term.on_flow ctx) () in
  let maps = (port, (gw, Socks.port)) :: extra in
  let listen (hport, _) =
    let sock = Lwt_unix.socket Lwt_unix.PF_INET Lwt_unix.SOCK_STREAM 0 in
    Lwt_unix.setsockopt sock Unix.SO_REUSEADDR true;
    let* () = Lwt_unix.bind sock (Lwt_unix.ADDR_INET (Unix.inet_addr_loopback, hport)) in
    Lwt_unix.listen sock 8;
    Lwt.return sock
  in
  let* socks = Lwt_list.map_s listen maps in
  List.iter
    (fun (hport, (ip, dport)) -> Printf.printf "bridge: 127.0.0.1:%d -> %s:%d\n%!" hport (pp_ip ip) dport)
    maps;
  Printf.printf "bridge: %s connection(s), %s\n%!" (if n = 0 then "any number of" else string_of_int n)
    (if live then "the live Tor network" else "Tor never ready");
  print_endline "bridge: listening";
  if not live then print_endline "bridge: ready";
  (* the client's circuits: isolation key and circuit id, from Tor.Client's pool *)
  let circuits () =
    match Lwt.state tor with
    | Lwt.Return t ->
        let owner = Term.client_id ctx cli_ip in
        Hashtbl.fold
          (fun k ps acc ->
            List.fold_left
              (fun acc (p : Tor.Client.pooled) -> if p.owner = owner then Printf.sprintf "%S=circ:%ld" k p.circ.Tor.Circuit.id :: acc else acc)
              acc ps)
          t.Tor.Client.pool []
        |> List.sort compare |> String.concat " "
    | _ -> "-"
  in
  let relay i (ip, dport) fd =
    let* f = connect c ip dport in
    let buf = Bytes.create 4096 in
    let rec up () =
      let* k = Lwt.catch (fun () -> Lwt_unix.read fd buf 0 4096) (fun _ -> Lwt.return 0) in
      if k = 0 then Term.TT.close f
      else
        let* r = Term.TT.write f (Cstruct.of_bytes ~len:k buf) in
        match r with Ok () -> up () | Error _ -> Lwt.return_unit
    in
    let rec write_all s o =
      if o >= String.length s then Lwt.return_unit
      else let* k = Lwt_unix.write_string fd s o (String.length s - o) in write_all s (o + k)
    in
    let rec down total =
      let* r = Term.TT.read f in
      match r with
      | Ok (`Data d) -> let s = Cstruct.to_string d in let* () = write_all s 0 in down (total + String.length s)
      | Ok `Eof -> Lwt.return (total, if Lwt.is_sleeping (Term.TT.gone f) then "FIN" else "reset")
      | Error _ -> Lwt.return (total, "error")
    in
    let upper = up () in
    let* total, how = Lwt.catch (fun () -> down 0) (fun e -> Lwt.return (0, Printexc.to_string e)) in
    Printf.printf "bridge: connection %d to %s:%d: %d bytes from the server, then %s\n%!" i (pp_ip ip) dport total how;
    if live then Printf.printf "bridge: circuits of %s: %s\n%!" (Term.client_id ctx cli_ip) (circuits ());
    (* the host client may be gone already (torsocks closes as soon as it
       has read what it wants): nothing here may end the bridge *)
    let* () =
      Lwt.catch
        (fun () ->
          if how = "FIN" then begin
            Lwt_unix.shutdown fd Unix.SHUTDOWN_SEND;
            (* the host client closes once it has read to the end *)
            Lwt.pick [ upper; Lwt_unix.sleep 5. ]
          end
          else (Lwt_unix.setsockopt_optint fd Unix.SO_LINGER (Some 0); Lwt.return_unit))
        (fun _ -> Lwt.return_unit)
    in
    Lwt.catch (fun () -> Lwt_unix.close fd) (fun _ -> Lwt.return_unit)
  in
  let count = ref 0 in
  let finished, finish = Lwt.wait () in
  (* every listener stops once N connections came, then waits for its own *)
  let rec serve sock target running =
    if n > 0 && !count >= n then Lwt.join running
    else
      let* a = Lwt.pick [ Lwt.map Option.some (Lwt_unix.accept sock); Lwt.map (fun () -> None) finished ] in
      match a with
      | None -> Lwt.join running
      | Some (fd, _) ->
          incr count;
          let i = !count in
          if n > 0 && i >= n then Lwt.wakeup_later finish ();
          (* only the relays still running: with no limit (N = 0) the
             list kept every connection's for the bridge's life *)
          serve sock target (relay i target fd :: List.filter Lwt.is_sleeping running)
  in
  let* () = Lwt.join (List.map2 (fun sock (_, target) -> serve sock target []) socks maps) in
  Lwt_list.iter_s Lwt_unix.close socks

(* The host gate, the automap and the SOCKS key, without Tor. *)
let test_hosts () =
  let refused =
    [ "127.0.0.1"; "127.1"; "0x7f.0.0.1"; "2130706433"; "0177.0.0.1"; "localhost."; "x.localhost"; "192.0.2.1";
      "198.18.0.1"; "[::1]"; "[fd00::1]"; "[::ffff:127.0.0.1]"; "[64:ff9b::a00:1]"; "[2002:7f00:1::]"; "[fe80::1]";
      "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczae.onion" (* checksum *); "expyuzz4wqqyqhjn.onion" (* v2 *);
      "onion"; "evil.example:25"; "evil.example\000x";
      "has space.example"; String.make 254 'a';
      (* the recheck's RT6: mDNS/LAN names, .exit, local-use NAT64, SIIT, Teredo *)
      "printer.local"; "local"; "foo.exit"; "localhost.localdomain"; "[64:ff9b:1::7f00:1]"; "[::ffff:0:127.0.0.1]";
      "[2001:0:7f00:1::]";
      (* C tor's virtual names (addressmap.c address_is_in_virtual_range): none is mapped *)
      "x.virtual"; "Mail.Example.VIRTUAL." ]
  in
  List.iter (fun h -> if Result.is_ok (Term.acceptable_host h) then fail "host %S was accepted" h) refused;
  let accepted =
    [ ("Example.COM.", "example.com"); ("8.8.8.8", "8.8.8.8"); ("virtual", "virtual") (* not ".virtual": C sends it on *);
      ("virtual.example", "virtual.example"); ("[2001:4860:4860::8888]", "[2001:4860:4860::8888]"); ("a_b-c.example", "a_b-c.example");
      ("www.DuckDuckGoGG42XJOC72X3SJASOWOARFBGCMVFIMAFTT6TWAGSWZCZAD.onion", "www.duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion") ]
  in
  List.iter (fun (h, want) -> if Term.acceptable_host h <> Ok want then fail "host %S not accepted as %S" h want) accepted;
  (* automap: per client, random, bounded *)
  let clock = ref 0. in
  let am = Term.Automap.create ~cap:64 ~now:(fun () -> !clock) () in
  let other = Ipaddr.V4.of_string_exn "10.137.0.51" in
  let get = function Some ip -> ip | None -> fail "no mapping" in
  let a = get (Term.Automap.map am ~client:cli_ip "one.example") and b = get (Term.Automap.map am ~client:cli_ip "two.example") in
  if Term.Automap.lookup am ~client:other a <> None then fail "another client can use a mapping";
  if Term.Automap.map am ~client:other "one.example" = Some a then fail "two clients share an address";
  if Int32.(abs (sub (Ipaddr.V4.to_int32 b) (Ipaddr.V4.to_int32 a))) = 1l then fail "addresses look sequential";
  (* a name a second: the oldest are past the TTL when the table is full *)
  for i = 1 to 200 do clock := !clock +. 1.; ignore (Term.Automap.map am ~client:cli_ip (Printf.sprintf "n%d.example" i)) done;
  if Term.Automap.length am > 64 then fail "automap grew to %d past its cap" (Term.Automap.length am);
  let last = get (Term.Automap.map am ~client:cli_ip "n200.example") in
  if Term.Automap.lookup am ~client:cli_ip last <> Some "n200.example" then fail "the newest mapping was evicted";
  Term.Automap.forget_client am cli_ip;
  if Term.Automap.lookup am ~client:cli_ip last <> None then fail "forget_client left a mapping";
  (* DNS: a label with NUL and ':' gets no mapping *)
  (match Domain_name.of_strings [ "evil"; "example:25\000x" ] with
   | Ok name -> (
       match (dns am (Dns.Packet.Question.create name Dns.Rr_map.A)).data with
       | `Rcode_error (Dns.Rcode.NXDomain, _, _) -> ()
       | _ -> fail "a name with NUL and ':' was mapped")
   | Error _ -> ());
  (* SOCKS isolation key: ("a:b","c") and ("a","b:c") differ *)
  let key user pass =
    let bytes =
      Printf.sprintf "\005\001\002\001%c%s%c%s\005\001\000\003\011example.com\000\080" (Char.chr (String.length user)) user
        (Char.chr (String.length pass)) pass
    in
    let fed = ref false in
    let read () = if !fed then Lwt.return_none else (fed := true; Lwt.return_some (Cstruct.of_string bytes)) in
    let* r = Socks.handshake ~read ~write:(fun _ -> Lwt.return_unit) in
    Lwt.return r.Socks.auth
  in
  let* k1 = key "a:b" "c" in
  let* k2 = key "a" "b:c" in
  if k1 = k2 then fail "SOCKS keys collide";
  pass "host gate (numeric spellings, internal v4/v6 incl. embedded v4, v3 .onion only, NUL/':'), automap per client/random/bounded, SOCKS key";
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
  let ctx = Term.make_ctx ~gw ~tor:(Lwt.return tor) ~now:Unix.gettimeofday ~sleep:Lwt_unix.sleep () in
  let* c = pair ~on_flow:(Term.on_flow ctx) () in
  (* names that DNS maps but that point inside: refused when dialled, no stream *)
  let* () =
    Lwt_list.iter_s
      (fun name ->
        let ip = resolve ctx.automap name in
        let* f = connect c ip 80 in
        let* r = timeout 10. (recv f) in
        if r <> "" || ctx.n_streams <> 0 then fail "%s via DNS was not refused" name;
        Lwt.return_unit)
      [ "localhost"; "127.0.0.1"; "192.168.1.1" ]
  in
  pass "names mapped by DNS that point inside (localhost, 127.0.0.1, 192.168.1.1) refused when dialled";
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
  (* torsocks: RESOLVE with its IsolatePID credentials, then CONNECT to the
     address it got (TLS by name); RESOLVE_PTR *)
  let auth = ("torsocks-4242:1734430000", "0") in
  let* r, finned = timeout 120. (socks_exchange ~auth c (socks_req 0xF0 3 "check.torproject.org")) in
  if not (String.length r = 10 && String.sub r 0 4 = "\005\000\000\001" && String.sub r 8 2 = "\000\000" && finned) then
    fail "SOCKS RESOLVE check.torproject.org: %S (FIN %b)" r finned;
  let ip = Ipaddr.V4.of_octets_exn (String.sub r 4 4) in
  if Term.internal_ip4 ip then fail "SOCKS RESOLVE: internal address %s" (pp_ip ip);
  let* f = connect c gw Socks.port in
  let u, p = auth in
  let* () = send f "\005\001\002" in
  let* _ = recv ~n:2 f in
  let* () = send f (Printf.sprintf "\001%c%s%c%s" (Char.chr (String.length u)) u (Char.chr (String.length p)) p) in
  let* _ = recv ~n:2 f in
  let* () = send f (socks_req ~port:443 1 1 (Ipaddr.V4.to_octets ip)) in
  let* rep = timeout 120. (recv ~n:10 f) in
  if String.sub rep 0 2 <> "\005\000" then fail "SOCKS CONNECT %s:443: %S" (pp_ip ip) rep;
  let* body =
    let* tr = Tls_tt.client_of_flow Hostnet.tls_config ~host:(Domain_name.host_exn (Domain_name.of_string_exn "check.torproject.org")) f in
    match tr with
    | Error e -> fail "tls: %s" (Fmt.str "%a" Tls_tt.pp_write_error e)
    | Ok t ->
        let* _ = Tls_tt.write t (Cstruct.of_string "GET /api/ip HTTP/1.0\r\nHost: check.torproject.org\r\n\r\n") in
        let b = Buffer.create 1024 in
        let rec go () = let* r = Tls_tt.read t in match r with Ok (`Data d) -> Buffer.add_string b (Cstruct.to_string d); go () | _ -> Lwt.return (Buffer.contents b) in
        let* r = timeout 120. (go ()) in
        let* () = Tls_tt.close t in
        Lwt.return r
  in
  if not (contains body "\"IsTor\":true") then fail "SOCKS RESOLVE + CONNECT: %S" body;
  pass (Printf.sprintf "SOCKS RESOLVE check.torproject.org -> %s (then a FIN), CONNECT %s:443 with the same torsocks credentials: IsTor:true" (pp_ip ip) (pp_ip ip));
  let* r, finned = timeout 120. (socks_exchange ~auth c (socks_req 0xF0 3 "www.torproject.org")) in
  if not (String.length r = 10 && String.sub r 0 4 = "\005\000\000\001" && finned) then fail "SOCKS RESOLVE www.torproject.org: %S (FIN %b)" r finned;
  pass (Printf.sprintf "SOCKS RESOLVE www.torproject.org -> %s, then a FIN" (pp_ip (Ipaddr.V4.of_octets_exn (String.sub r 4 4))));
  let* r, finned = timeout 120. (socks_exchange ~auth c (socks_req 0xF1 1 (v4b "1.1.1.1"))) in
  let n = if String.length r >= 5 then Char.code r.[4] else 0 in
  if not (String.length r = 7 + n && n > 0 && String.sub r 0 4 = "\005\000\000\003" && finned) then fail "SOCKS RESOLVE_PTR 1.1.1.1: %S (FIN %b)" r finned;
  pass (Printf.sprintf "SOCKS RESOLVE_PTR 1.1.1.1 -> %S, then a FIN" (String.sub r 5 n));
  (* onion services: through the DNS mapping and through SOCKS; a second
     SOCKS connection with the same credentials reuses the joined circuit *)
  let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion" in
  let ip = resolve ctx.automap onion in
  let* r = timeout 180. (http_get c ip onion) in
  if not (contains r "200 OK") then fail "transparent onion: %S" (String.sub r 0 (min 200 (String.length r)));
  pass (Printf.sprintf "transparent onion: client dials %s:80 -> rendezvous with torproject.org's onion (%d bytes)" (pp_ip ip) (String.length r));
  let* r = timeout 180. (socks_get c onion 80) in
  if not (contains r "200 OK") then fail "SOCKS onion: %S" (String.sub r 0 (min 200 (String.length r)));
  let n_joined () = Hashtbl.fold (fun _ l a -> a + List.length l) tor.Tor.Client.hs_circs 0 in
  let joined = n_joined () in
  let* r = timeout 180. (socks_get c onion 80) in
  if not (contains r "200 OK") then fail "SOCKS onion again: %S" (String.sub r 0 (min 200 (String.length r)));
  if n_joined () <> joined then fail "a second SOCKS connection built another joined circuit";
  pass (Printf.sprintf "SOCKS onion twice, one joined circuit for the SOCKS key (%d joined in all)" joined);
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
    match Array.to_list Sys.argv with
    | _ :: "bridge" :: port :: rest ->
        let maps, rest = List.partition (fun a -> String.contains a '=') rest in
        let extra =
          List.map
            (fun m ->
              Scanf.sscanf m "%d=%[^:]:%d" (fun h a d ->
                  (h, ((if a = "gw" then gw else Ipaddr.V4.of_string_exn a), d))))
            maps
        in
        bridge ~live:(List.mem "live" rest) ~extra (int_of_string port)
          (match List.filter (( <> ) "live") rest with n :: _ -> int_of_string n | [] -> 1)
    | _ ->
        let* () = test_dns () in
        let* () = test_dns_packet () in
        let* () = test_termination () in
        let* () = test_unknown_virtual () in
        let* () = test_socks_http () in
        let* () = test_socks_resolve () in
        let* () = test_control () in
        let* () = test_hosts () in
        if live then test_live () else Lwt.return_unit
  in
  let code =
    try Lwt_main.run main; 0 with Failure m | Invalid_argument m -> Printf.printf "FAIL %s\n%!" m; 1
  in
  Printf.printf "%d packets on the wire, %d failed checksum/parse checks\n%!" !pkts !bad;
  exit (if code = 0 && !bad = 0 then 0 else 1)
