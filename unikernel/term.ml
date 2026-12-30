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

(* One entry per (client, name). Addresses are drawn at random from
   10.192.0.0/10, as C tor does, so an address says nothing about other
   mappings, and a client can use only its own. (Every qube behind fw-tor
   arrives with fw-tor's address, so those still share one table.)

   At most [cap] entries. A full table makes room for a new name by
   evicting its least recently used entry, one per new name, and only an
   entry not used for longer than the answers' TTL: a flood of new names
   cannot unmap a name another qube has just resolved (RT4), and the table
   size no longer moves in steps of an eighth that a qube could count
   (RT8). New names are limited to [rate] a second per client address. An
   evicted address is not handed out again for [quarantine] seconds, so a
   client that still has it cached is refused, not sent to another name. *)
module Automap = struct
  let base = Ipaddr.V4.of_string_exn "10.192.0.0"
  let size = 1 lsl 22 (* 10.192.0.0/10 *)
  let prefix = Ipaddr.V4.Prefix.make 10 base
  let ttl = 60. (* the TTL of our DNS answers *)
  let quarantine = 600.
  let rate = 20. (* new names a second per client address *)
  let burst = 300.

  type entry = { client : Ipaddr.V4.t; name : string; ip : Ipaddr.V4.t; mutable used : float; mutable tick : int }

  type t = {
    by_name : (string, entry) Hashtbl.t;
    by_ip : (Ipaddr.V4.t, entry) Hashtbl.t;
    cap : int;
    now : unit -> float; (* a monotonic clock *)
    mutable tick : int;
    lru : (int * entry) Queue.t; (* uses in order; a pair counts while its tick is the entry's latest *)
    cooling : (Ipaddr.V4.t, unit) Hashtbl.t; (* evicted addresses not handed out again yet *)
    cooling_q : (float * Ipaddr.V4.t) Queue.t;
    buckets : (Ipaddr.V4.t, float * float) Hashtbl.t; (* per client address: tokens, when *)
  }

  let create ?(cap = 8192) ?(now = fun () -> 0.) () =
    { by_name = Hashtbl.create 256; by_ip = Hashtbl.create 256; cap; now; tick = 0; lru = Queue.create ();
      cooling = Hashtbl.create 64; cooling_q = Queue.create (); buckets = Hashtbl.create 4 }

  let length t = Hashtbl.length t.by_ip
  let key client name = Ipaddr.V4.to_string client ^ "/" ^ name
  let ip_of_index i = Ipaddr.V4.of_int32 (Int32.add (Ipaddr.V4.to_int32 base) (Int32.of_int i))
  let current (t : t) (e : entry) = match Hashtbl.find_opt t.by_ip e.ip with Some x -> x == e | None -> false

  (* the queue of uses is rebuilt when it grows past a few times the table *)
  let compact (t : t) =
    let live = Queue.fold (fun acc (tk, (e : entry)) -> if e.tick = tk && current t e then (tk, e) :: acc else acc) [] t.lru in
    Queue.clear t.lru;
    (* bound: the live entries only, at most cap (the table's size); transient rebuild of the queue *)
    List.iter (fun x -> Queue.push x t.lru) (List.rev live)

  let touch (t : t) (e : entry) =
    t.tick <- t.tick + 1;
    e.tick <- t.tick;
    e.used <- t.now ();
    (* bound: one use per lookup; past 4 x cap + 64 the queue is compacted to the live entries (next line) *)
    Queue.push (t.tick, e) t.lru;
    if Queue.length t.lru > (4 * t.cap) + 64 then compact t

  let remove (t : t) (e : entry) =
    if current t e then begin
      Hashtbl.remove t.by_ip e.ip;
      Hashtbl.remove t.by_name (key e.client e.name);
      (* bound: one per name removed (this line and the next), names made at most rate x quarantine (20 a second a client, 600 s); purge drops them at their time *)
      Hashtbl.replace t.cooling e.ip ();
      Queue.push (t.now () +. quarantine, e.ip) t.cooling_q
    end

  let rec purge t =
    match Queue.peek_opt t.cooling_q with
    | Some (until, ip) when until <= t.now () -> ignore (Queue.pop t.cooling_q); Hashtbl.remove t.cooling ip; purge t
    | _ -> ()

  (* the least recently used entry goes, if it was last used more than
     [ttl] ago; false if there is none *)
  let rec evict_one t =
    match Queue.peek_opt t.lru with
    | None -> false
    | Some (tk, (e : entry)) ->
        if e.tick <> tk || not (current t e) then (ignore (Queue.pop t.lru); evict_one t)
        else if t.now () -. e.used < ttl then false
        else (ignore (Queue.pop t.lru); remove t e; true)

  (* bound: one bucket per client address attached (clients.ml's vifs,
     each a single address); removed by forget_client when its qube goes *)
  let rate_ok t client =
    let now = t.now () in
    let tokens, last = Option.value ~default:(burst, now) (Hashtbl.find_opt t.buckets client) in
    let tokens = Float.min burst (tokens +. (Float.max 0. (now -. last) *. rate)) in
    (* bound: one bucket per attached client (this line and the next), as rate_ok's note above says; removed by forget_client *)
    if tokens >= 1. then (Hashtbl.replace t.buckets client (tokens -. 1., now); true)
    else (Hashtbl.replace t.buckets client (tokens, now); false)

  let rec fresh_ip t n =
    let ip = ip_of_index (1 + Tor.Wire.random_int (size - 2)) in
    if (Hashtbl.mem t.by_ip ip || Hashtbl.mem t.cooling ip) && n > 0 then fresh_ip t (n - 1) else ip

  (* The address for [name], or None: too many new names from this client
     just now, or the table is full of names in use. A name asked for again
     is always answered, but keeps its place in the table (counts as used)
     only within the client's rate: otherwise a client asking for its own
     names over and over keeps the whole table in use, and everyone else's
     new names get SERVFAIL. Within the rate, one client keeps at most
     about rate x ttl (+ burst) names in use, a fraction of the table. *)
  let map t ~client name =
    match Hashtbl.find_opt t.by_name (key client name) with
    | Some e -> if rate_ok t client then touch t e; Some e.ip
    | None ->
        purge t;
        if not (rate_ok t client) then None
        else if Hashtbl.length t.by_ip >= t.cap && not (evict_one t) then None
        else begin
          let ip = fresh_ip t 64 in
          (match Hashtbl.find_opt t.by_ip ip with Some old -> remove t old | None -> ());
          let e = { client; name; ip; used = 0.; tick = 0 } in
          (* bound: cap entries (this line and the next): checked above, the least recently used evicted first; removed by remove and forget_client *)
          Hashtbl.replace t.by_name (key client name) e;
          Hashtbl.replace t.by_ip ip e;
          touch t e;
          Some ip
        end

  let quarantined t ip = purge t; Hashtbl.mem t.cooling ip

  let lookup t ~client ip =
    match Hashtbl.find_opt t.by_ip ip with
    | Some e when Ipaddr.V4.compare e.client client = 0 -> touch t e; Some e.name
    | _ -> None

  (* a client that is gone (Term.drop_client): its names, and its rate
     bucket (kept for every address ever seen before) *)
  let forget_client t client =
    Hashtbl.fold (fun _ e acc -> if Ipaddr.V4.compare e.client client = 0 then e :: acc else acc) t.by_ip []
    |> List.iter (remove t);
    Hashtbl.remove t.buckets client
end

(* ---- hosts a client may ask for ---- *)

(* Like C tor's default ClientRejectInternalAddresses: never ask an exit to
   connect to a private, loopback, link-local, CGNAT, multicast, reserved or
   documentation address. Our own virtual range (inside 10/8) is mapped
   before this check. *)
let internal_v4 =
  List.map Ipaddr.V4.Prefix.of_string_exn
    [ "0.0.0.0/8"; "10.0.0.0/8"; "100.64.0.0/10"; "127.0.0.0/8"; "169.254.0.0/16"; "172.16.0.0/12";
      "192.0.0.0/24"; "192.0.2.0/24"; "192.168.0.0/16"; "198.18.0.0/15"; "198.51.100.0/24"; "203.0.113.0/24";
      "224.0.0.0/4"; "240.0.0.0/4" ]

let internal_ip4 ip = List.exists (Ipaddr.V4.Prefix.mem ip) internal_v4

(* local-use NAT64 (RFC 8215) and Teredo are refused outright: there is
   no reason for an exit to connect to either *)
let internal_v6 =
  List.map Ipaddr.V6.Prefix.of_string_exn
    [ "::/128"; "::1/128"; "100::/64"; "2001:db8::/32"; "fc00::/7"; "fe80::/10"; "fec0::/10"; "ff00::/8";
      "64:ff9b:1::/48"; "2001::/32" ]

(* IPv4 inside an IPv6 address: mapped, compatible, SIIT, NAT64, 6to4 *)
let embedded_v4 ip =
  let o = Ipaddr.V6.to_octets ip in
  let v4 at = Ipaddr.V4.of_octets_exn (String.sub o at 4) in
  let starts p = Ipaddr.V6.Prefix.mem ip (Ipaddr.V6.Prefix.of_string_exn p) in
  if starts "::ffff:0:0/96" || starts "::/96" || starts "::ffff:0:0:0/96" || starts "64:ff9b::/96" then Some (v4 12)
  else if starts "2002::/16" then Some (v4 2)
  else None

let internal_ip6 ip =
  List.exists (Ipaddr.V6.Prefix.mem ip) internal_v6
  || match embedded_v4 ip with Some v4 -> internal_ip4 v4 | None -> false

(* A host name: lowercase, no trailing dot, labels of 1-63 letters, digits,
   '-' or '_', at most 253 bytes. Anything else (NUL, ':', spaces, ...) is
   refused, so the exit connects to exactly the host and port we mean. *)
let clean_name s =
  let s = String.lowercase_ascii s in
  let n = String.length s in
  let s = if n > 1 && s.[n - 1] = '.' then String.sub s 0 (n - 1) else s in
  let label_ok l =
    let k = String.length l in
    k >= 1 && k <= 63 && String.for_all (fun c -> (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c = '-' || c = '_') l
  in
  (* bound: the labels of one name of at most 253 bytes (checked first); transient *)
  if String.length s >= 1 && String.length s <= 253 && List.for_all label_ok (String.split_on_char '.' s) then Some s
  else None

(* 127.1, 0x7f.0.0.1, 2130706433: IP spellings that are not a plain dotted
   quad. No real name looks like this (top-level domains are not numeric). *)
let numeric_spelling name =
  let hexdigit c = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') in
  List.for_all
    (fun l ->
      String.for_all (fun c -> c >= '0' && c <= '9') l
      || (String.length l >= 2 && String.sub l 0 2 = "0x" && String.for_all hexdigit (String.sub l 2 (String.length l - 2))))
    (* bound: the labels of one name already checked (at most 253 bytes); transient *)
    (String.split_on_char '.' name)

(* The one check every host passes before it goes to an exit, after any
   virtual address was mapped back to its name: Ok host to use, or why not. *)
let acceptable_host host =
  let n = String.length host in
  if n >= 2 && host.[0] = '[' && host.[n - 1] = ']' then
    match Ipaddr.V6.of_string (String.sub host 1 (n - 2)) with
    | Ok ip -> if internal_ip6 ip then Error "internal address" else Ok ("[" ^ Ipaddr.V6.to_string ip ^ "]")
    | Error _ -> Error "not an IPv6 address"
  else
    match clean_name host with
    | None -> Error "not a valid host name"
    | Some name -> (
        match Ipaddr.V4.of_string name with
        | Ok ip when Ipaddr.V4.to_string ip = name -> if internal_ip4 ip then Error "internal address" else Ok name
        | _ ->
            if numeric_spelling name then Error "unusual spelling of an address"
            else if name = "localhost" || String.ends_with ~suffix:".localhost" name || name = "localhost.localdomain" then
              Error "internal address"
            else if name = "local" || String.ends_with ~suffix:".local" name then
              (* mDNS and LAN names, refused as C tor does: they would tell an exit about the local network *)
              Error "local name"
            else if name = "exit" || String.ends_with ~suffix:".exit" name then Error ".exit names are not supported"
            else if String.ends_with ~suffix:".virtual" name then
              (* C tor's own virtual names (addressmap.c
                 address_is_in_virtual_range), never sent to an exit; it
                 refuses one it has no mapping for, and we map none. With a
                 trailing dot (dropped above) C would send the name on *)
              Error "unmapped virtual address"
            else if Tor.Hs.is_onion name then
              (* a v3 onion address goes to its service (Tor.Client.connect),
                 never to an exit; anything else ending in .onion is refused *)
              (* its key is checked there too, if nothing refuses the connection before *)
              match Tor.Hs.parse_spelling name with Ok _ -> Ok name | Error why -> Error why
            else Ok name)

(* For callers that only need the yes/no. *)
let internal_host host = Result.is_error (acceptable_host host)

(* ---- logs ---- *)

(* At most [per_minute] lines a minute from each log source, the rest
   counted and reported once a minute: the console is read in dom0, and
   solo5's console write blocks the unikernel until xenconsoled has taken
   the line. Our own per-connection lines are limited by [note] too, but the
   libraries' (a dns warning per truncated query, a tcpip line per timed-out
   connection) were not (RT7). [now] is monotonic. *)
let rate_limited ?(per_minute = 30) ~now (r : Logs.reporter) =
  let tbl : (string, float * int * int) Hashtbl.t = Hashtbl.create 16 in
  let report src level ~over k msgf =
    let name = Logs.Src.name src in
    let t = now () in
    let w, n, sup =
      match Hashtbl.find_opt tbl name with
      | Some (w, n, sup) when t -. w <= 60. && t >= w -> (w, n, sup)
      | Some (_, _, sup) ->
          if sup > 0 then r.Logs.report src Logs.Warning ~over:ignore (fun () -> ()) (fun m -> m "%d more lines suppressed" sup);
          (t, 0, 0)
      | None -> (t, 0, 0)
    in
    (* bound: one entry per log source (this line and the next): the libraries' and ours, a fixed set *)
    if n < per_minute then (Hashtbl.replace tbl name (w, n + 1, sup); r.Logs.report src level ~over k msgf)
    else (Hashtbl.replace tbl name (w, n, sup + 1); over (); k ())
  in
  { Logs.report }

(* ---- DNS ---- *)

(* A client's DNS query: where its question ends, and the name and type it
   asks for. Read here, not by the dns library, whose work grows with the
   square of a name's labels and with every record behind the question: a
   name of 127 labels, or one full packet, took 3 ms of the only thread,
   ahead of every limit. What follows the question (EDNS) is not looked at. *)
let dns_question q =
  let u16 at = String.get_uint16_be q at in
  let rec labels at acc =
    let l = Char.code q.[at] in
    if l = 0 then Some (at + 1, String.concat "." (List.rev acc))
    (* no compression (nothing comes before it), and at most 255 bytes *)
    else if l > 63 || at - 12 + l > 253 then None
    (* bound: the labels of one name of at most 255 bytes (the line above); transient *)
    else labels (at + 1 + l) (String.sub q (at + 1) l :: acc)
  in
  (* a query, opcode QUERY, not truncated, no error; one question alone *)
  if String.length q < 12 || u16 2 land 0xfa0f <> 0 || u16 4 <> 1 || u16 6 <> 0 || u16 8 <> 0 then None
  else
    match labels 12 [] with
    | Some (at, name) when String.length q >= at + 4 && u16 (at + 2) = 1 (* class IN *) -> Some (at + 4, name, u16 at)
    | _ -> None
    | exception Invalid_argument _ -> None (* cut short *)

(* A name spelled as a v3 onion address: 56 base32 characters with the right
   version and checksum. Whether its key is one (Tor.Hs.check_key: over
   1 ms) is left to the connection to it, where it is checked once, before
   a new join with the service: those are limited (Tor.Client.join_allowed),
   questions are not. *)
let onion_spelling name =
  (* bound: the labels of one name of at most 253 bytes (clean_name); transient *)
  match List.rev (String.split_on_char '.' name) with
  | "onion" :: label :: _ when String.length label = 56 -> (
      match Tor.Hs.base32_decode label with
      | Some raw ->
          raw.[34] = '\003'
          && String.sub raw 32 2 = String.sub (Tor.Hs.sha3 (".onion checksum" ^ String.sub raw 0 32 ^ "\003")) 0 2
      | None -> false)
  | _ -> false

let dns_answer automap ~client query =
  match dns_question query with
  | None -> None
  | Some (ends, name, qtype) -> (
      (* the question as it was asked, and the address, if there is one *)
      let reply ?ip rcode =
        (* bound: 287 bytes: the header, a name of at most 255 and one address; transient *)
        let r = Bytes.make (ends + if ip = None then 0 else 16) '\000' in
        Bytes.blit_string query 0 r 0 ends;
        Bytes.set_uint16_be r 2 (0x8180 lor rcode) (* a response, recursion desired and available *);
        Bytes.set_uint16_be r 10 0;
        Option.iter
          (fun ip ->
            Bytes.set_uint16_be r 6 1;
            Bytes.set_uint16_be r ends 0xc00c (* the name of the question *);
            Bytes.set_uint16_be r (ends + 2) 1 (* A *);
            Bytes.set_uint16_be r (ends + 4) 1 (* IN *);
            Bytes.set_int32_be r (ends + 6) (Int32.of_float Automap.ttl);
            Bytes.set_uint16_be r (ends + 10) 4;
            Bytes.set_int32_be r (ends + 12) (Ipaddr.V4.to_int32 ip))
          ip;
        Some (Bytes.unsafe_to_string r)
      in
      let nxdomain () = reply 3 in
      match clean_name name with
      | None -> nxdomain () (* NUL, ':' and the like: no mapping *)
      | Some name when Tor.Hs.is_onion name && not (onion_spelling name) ->
          (* not a v3 onion address: no mapping. Any other is mapped like
             any name; the connection to it goes to the service. *)
          nxdomain ()
      | Some name when qtype = 1 (* A *) -> (
          match Automap.map automap ~client name with
          | Some ip -> reply ~ip 0
          | None -> reply 2 (* SERVFAIL: too many new names just now, the client retries *))
      | Some _ -> reply 0 (* NODATA, e.g. AAAA *))

(* The complete IPv4+UDP packet answering a client's DNS query [ip]/[udp],
   as a fill function for Ethernet write (returns the packet length). The
   reply comes from the address the client asked (ip.dst). *)
let dns_reply automap ~(ip : Ipv4_packet.t) ~(udp : Udp_packet.t) query =
  match dns_answer automap ~client:ip.src query with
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

(* TCP keep-alive for client connections: a client that has been silent
   for 5 minutes is probed (mirage-tcpip sends the first probe a minute
   later, at 6 minutes), and one that does not answer 5 probes a minute
   apart is gone (a killed qube, a restarted fw-tor; at 11 minutes): its
   connection and Tor stream are dropped. A live client that just reads
   slowly answers. One timer per connection, not one per segment it sends
   (patches/mirage-tcpip-9.0.1.patch, Keepalive.refresh; regress
   ack_flood, tcp_keepalive). *)
let keepalive = { Tcpip.Tcp.Keepalive.after = Duration.of_sec 300; interval = Duration.of_sec 60; probes = 5 }

(* Receive window offered to clients: a client's unread data costs at most
   this much (plus mirage-tcpip's slack) per connection. Uploads go through
   Tor at a few MB/s at best, and a vif's round trip is well under a
   millisecond, so 16 KB is no limit. *)
let rx_window = 16384

(* What a client connection may keep sent and not yet acknowledged. The
   client chooses its window (up to 1 GB with scaling) and, by how it
   acknowledges, how far mirage-tcpip's congestion window grows: without a
   cap of our own, a client that then stops acknowledging (hung, paused,
   or hostile) kept all of it in our retransmission queue, out of reach of
   the queued-data budget (measured: 70 MB with four connections). With
   the cap the splice's writes wait instead, the stream's data stays in
   Tor's queue, where the budget counts it and can drop it, and the
   stream's SENDMEs stop. 128 KB is far above what a vif needs: its round
   trip is tens of microseconds, and one Tor stream moves a few MB/s at
   best; measured (regress bulk term with a delay on the link), 128 KB
   did not slow a download through Term at up to 4 ms of round trip (64
   KB did at 4 ms). What all connections hold together has its own budget
   (shed_stack). *)
let tx_window = 131072

let connect_stack term =
  let* tcp = TT.connect term in
  TT.set_rx_window tcp rx_window;
  TT.set_tx_window tcp tx_window;
  Lwt.return tcp

(* Register a listener the first time an admitted SYN for a port shows up,
   then feed the segment to the terminating TCP stack. [admit] is asked for
   every new connection attempt (a SYN without ACK); a refused one is
   dropped, so the client retries later. *)
(* Every segment the stack keeps (out of order, or not read yet) is a view
   of the buffer it arrived in, and netback hands each frame over in one
   buffer of the frame's size, which a client can pad up to 64 KB
   (feature-sg) around a one-byte segment. So the segment gets a buffer of
   its own size first: what the stack holds is then what it charges
   (payload + 256 bytes).
   A segment longer than the link (Term_ip.mtu) is dropped: our netback
   never offers GSO, so no honest client sends one, but feature-sg lets
   any client put up to 64 KB in a frame. *)
let max_segment = Term_ip.mtu () ~dst:Ipaddr.V4.any

(* A listener is registered for each destination port a client dials (a
   transparent proxy listens on every port), and was never removed: a
   client dialling all 65535 ports left that many entries. Past
   [max_listeners] they are all removed and registered again as SYNs come;
   connections in the table and half-open ones keep their callback, so
   nothing is lost. *)
let max_listeners = 256

(* mirage-tcpip hands a new connection to its listener inside the thread of
   the segment that completed the handshake, and that segment's processing
   waits until the callback returns (process_ack). Our callback lives as
   long as the connection (a splice, a SOCKS handshake, a control session),
   so the frame that brought that ACK stayed in flight for as long, holding
   its charge (about 1.08 KB) of its client's gate: with 10 clients
   attached, about 240 open connections filled a client's share and every
   further frame of it (data, ACKs, FINs, resets) was dropped
   (regress gate_latch). So the callback runs in a thread of its own and the
   frame's thread ends with the handshake. What it does up to its first wait
   still runs before the next segment is handled. An exception outside
   Term.tracked (which catches its own) resets the connection.
   bounds: one thread per connection, ended by the connection's end (every
   wait in on_flow ends on TT.abort or TT.gone); connections are bounded by
   max_flows (make_room) *)
let run_flow on_flow flow =
  Lwt.async (fun () ->
      Lwt.catch (fun () -> on_flow flow)
        (fun e ->
          Log.warn (fun f -> f "connection callback: %s" (Printexc.to_string e));
          TT.abort flow;
          Lwt.return_unit));
  Lwt.return_unit

let tcp_input ?(admit = fun () -> true) tcp listening ~on_flow ~src ~dst seg =
  if Cstruct.length seg >= 14 && Cstruct.length seg <= max_segment then begin
    (* bound: one segment of at most max_segment (checked above); replaces the frame's view *)
    let seg = Cstruct.sub_copy seg 0 (Cstruct.length seg) in
    let port = Cstruct.BE.get_uint16 seg 2 in
    let flags = Cstruct.get_uint8 seg 13 in
    let syn = flags land 0x02 <> 0 and ack = flags land 0x10 <> 0 in
    if syn && not ack then begin
      if not (admit ()) then Lwt.return_unit
      else begin
        if not (Hashtbl.mem listening port) then begin
          if Hashtbl.length listening >= max_listeners then begin
            Hashtbl.iter (fun p () -> TT.unlisten tcp ~port:p) listening;
            Hashtbl.reset listening
          end;
          (* bound: max_listeners (256): past it every port is unlistened and the table reset (above) *)
          Hashtbl.replace listening port ();
          TT.listen tcp ~port ~keepalive (run_flow on_flow)
        end;
        TT.input tcp ~src ~dst seg
      end
    end
    else TT.input tcp ~src ~dst seg
  end
  else Lwt.return_unit

(* ---- a client's connections -> Tor ---- *)

(* Who a connection is from: an attached qube ([qube_client]), or one call
   of qtb.SocksMux ([serve_call]). *)
type client = {
  id : string; (* in isolation keys, and whose circuits Browserctl shows *)
  owner : string; (* whose share of every limit it counts against *)
  label : string; (* in the log *)
  ip : Ipaddr.V4.t option; (* an attached qube's address; None for a call *)
}

let is_call c = c.ip = None

(* Limits for a 96 MB unikernel, totals over all clients. Each half-open
   connection costs about 6 KB in the TCP stack until it times out, so new
   ones are rate limited; established ones are counted here, and every one
   ends: a SOCKS handshake within [socks_timeout], a refusal at once
   (reset), a client that is gone through TCP itself (retransmission
   timeout, keep-alive), and a stream that is over within [drain_timeout]
   of its client's last progress.

   A client (a qube attached to us, by its address; qubes behind a firewall
   arrive with the firewall's address and are one client) gets at most a
   [client_share]th of each: of the connections, of the rate of new ones,
   and, in Tor.Client, of the streams and circuits. So one qube cannot take
   them all from the others. *)
let max_flows = 512
let syn_rate = 20. (* new connections per second *)
let syn_burst = 100.
let client_share = Tor.Client.client_share
let socks_timeout = 10. (* the whole SOCKS handshake; an honest client needs milliseconds *)
let reply_timeout = 10. (* a SOCKS reply, and a graceful close after a refusal *)
let resolve_timeout = 120. (* a RESOLVE's answer: C tor's SocksTimeout *)
let ready_timeout = 120. (* a call's connections wait this long for Tor to be ready: C tor's SocksTimeout *)

(* What remains of a stream once it is over (the exit's END, or the
   client's EOF: Tor has no half-close) may take this long without any
   progress to reach the client, which then gets a reset. C tor closes such
   a connection after 15 s. While the stream is open a client may pause as
   long as it likes. *)
let drain_timeout = 60.
let drain_check = 10.

(* A stream that has had no data from Tor for this long while it is open
   gets a debug line (splice): its windows, its circuit's, the channel's
   write state and its client connection's, so that the next unexplained
   stall (one download in 84 under QEMU, right after a consensus refresh
   answered 304) says where it was. Once per quiet spell of a stream, at
   most [stall_notes] lines a minute in all; looked at by splice's
   watchdog, no timer of its own. A paused download (its client reads
   nothing) shows here too. *)
let stall_after = 30.
let stall_notes = 10
let stall_window = ref 0.
let stall_count = ref 0


type bucket = { rate : float; burst : float; mutable tokens : float; mutable last : float }

(* [now] is monotonic; a step back still never takes tokens away *)
let refill b now =
  b.tokens <- Float.min b.burst (b.tokens +. (Float.max 0. (now -. b.last) *. b.rate));
  b.last <- now

(* a token from each of [a] and [b], or from neither *)
let take2 a b now =
  refill a now;
  refill b now;
  if a.tokens >= 1. && b.tokens >= 1. then (a.tokens <- a.tokens -. 1.; b.tokens <- b.tokens -. 1.; true) else false

(* A terminated connection we keep track of, until it is gone. *)
type flow_rec = {
  fid : int;
  cli : string; (* the client's [owner] *)
  cli_ip : Ipaddr.V4.t option; (* an attached qube's address *)
  abort : unit -> unit;
  held : unit -> int; (* what its connection holds in the TCP stack, bytes *)
  unacked : unit -> int; (* of that, what we wrote and the client has not acknowledged *)
  mutable kept : int; (* what was read from it and is kept here until its stream is open (watch_client), bytes *)
  since : float;
  mutable socks_pending : bool; (* still in the SOCKS handshake *)
  mutable closing : bool; (* its body is over; the connection is not gone yet (linger) *)
}

(* A control-port session (see control_flow): its client, when it last
   answered a line, how to end it, and its line machine. *)
type control_session = { sid : int; owner_ip : Ipaddr.V4.t; mutable used : float; kill : unit -> unit; machine : Control.t }

(* A client's NEWNYMs: its epoch, and the timer of the one deferred *)
type epoch = { nym : Control.Newnym.t; mutable timer : unit Lwt.t option }

type control = {
  sessions : (int, control_session) Hashtbl.t; (* by sid: at most Control.max_sessions *)
  mutable next_sid : int;
  epochs : (Ipaddr.V4.t, epoch) Hashtbl.t; (* clients that sent a NEWNYM, until drop_client *)
  mutable timers : int; (* deferred NEWNYMs armed, Browserctl's too: at most one per client *)
}

type ctx = {
  gw : Ipaddr.V4.t; (* our own address: SOCKS lives on gw:9050 *)
  tor : Tor.Client.t Lwt.t; (* resolved once bootstrap succeeds *)
  automap : Automap.t;
  now : unit -> float; (* wall clock *)
  mono : unit -> float; (* monotonic: rate limits, timeouts, ages *)
  sleep : float -> unit Lwt.t;
  mutable n_streams : int; (* flows spliced into a Tor stream right now *)
  mutable n_flows : int; (* = Hashtbl.length flows *)
  max_flows : int;
  max_half_open : int; (* connections whose handshake has not completed, all clients *)
  mutable stack_budget : int; (* what all client connections may hold in the TCP stack (see [shed_stack]) *)
  mutable stack_written : int; (* bytes handed to the stack since the last look at it *)
  mutable stack_shed : int; (* connections reset to bring the stack under its budget *)
  memory : unit -> [ `Ok | `Critical ]; (* the VM's memory (unikernel/memory_pressure.ml) *)
  flows : (int, flow_rec) Hashtbl.t;
  client_flows : (string, int) Hashtbl.t; (* flows per [owner] *)
  mutable next_flow : int;
  syn : bucket;
  client_syn : (Ipaddr.V4.t, bucket) Hashtbl.t; (* each client's share of [syn] *)
  client_gen : (Ipaddr.V4.t, int) Hashtbl.t; (* which attachment of a qube this address is now: see [client_id] *)
  mutable next_gen : int;
  mutable log_window : float;
  mutable log_count : int;
  mutable suppressed : int;
  control : control; (* the control port (control_flow) *)
  pool : Mux.pool; (* what all of them hold beside their streams *)
  calls : (string, Mux.share) Hashtbl.t; (* qtb.SocksMux calls that are open, per [owner] *)
  live_calls : (string, unit) Hashtbl.t; (* the same, by client [id] *)
  mutable next_call : int;
  nyms : (string, epoch) Hashtbl.t; (* by client [id]: its NEWNYMs through Browserctl, see [nym] *)
  hub : Browserctl.hub;
  browser_control : bool; (* port 9051 of attached qubes is Browserctl's (--control-port), not Control's *)
  mutable stack : TT.t option; (* the clients' TCP stack, from the first SYN it was asked for (admit_syn), for drop_client *)
  mutable lingering : (Ipaddr.V4.t -> bool) option -> [ `Count | `Reset_older_than of int64 ] -> int * int;
  (* the stack's connections closed and not let go (TT.lingering_stack, from the first close: lingering_room) *)
}

(* until the first close (close_with_room) *)
let no_lingering _ _ = (0, 0)

(* Defaults for a 96 MB VM; the unikernel derives them from its arena
   (Tor.Membudget). *)
let max_half_open = 256
let stack_budget = 5632 * 1024

(* A client's name, by its address and attachment: see [client_id] *)
let owner_name ip gen = Printf.sprintf "%s#%d" (Ipaddr.V4.to_string ip) gen

(* The [owner] of a qube's calls, and what their [id]s begin with: no
   attached qube's name does (they begin with an address) *)
let call_prefix = "qube "

let make_ctx ?(max_flows = max_flows) ?(max_half_open = max_half_open) ?(stack_budget = stack_budget) ?automap_cap
    ?(memory = fun () -> `Ok) ?(control_port = false) ?mono ~gw ~tor ~now ~sleep () =
  let mono = match mono with Some m -> m | None -> now in
  let ctx =
  { gw; tor; automap = Automap.create ?cap:automap_cap ~now:mono (); now; mono; sleep; n_streams = 0; n_flows = 0; max_flows;
    max_half_open; stack_budget; stack_written = 0; stack_shed = 0; memory;
    flows = Hashtbl.create 64; client_flows = Hashtbl.create 7; next_flow = 0;
    syn = { rate = syn_rate; burst = syn_burst; tokens = syn_burst; last = mono () }; client_syn = Hashtbl.create 7;
    client_gen = Hashtbl.create 7; next_gen = 1;
    log_window = mono (); log_count = 0; suppressed = 0;
    control = { sessions = Hashtbl.create 8; next_sid = 0; epochs = Hashtbl.create 4; timers = 0 };
    pool = Mux.new_pool (); calls = Hashtbl.create 7; live_calls = Hashtbl.create 7; next_call = 1; nyms = Hashtbl.create 7;
    hub = Browserctl.create_hub (); browser_control = control_port;
    stack = None; lingering = no_lingering }
  in
  (* Tor.Client keeps a reserve of its streams and circuit waits for each
     client attached (Tor.Client.reserved), and for each qube with calls *)
  Lwt.on_success tor (fun (c : Tor.Client.t) ->
      Tor.Client.set_attached c (fun () ->
          Hashtbl.fold (fun ip gen acc -> owner_name ip gen :: acc) ctx.client_gen []
          |> Hashtbl.fold (fun owner _ acc -> owner :: acc) ctx.calls);
      c.on_circuit <-
        (fun what p ->
          Browserctl.publish ctx.hub ~id:p.user "CIRC" (fun () -> Browserctl.circuit_line p what);
          (* built for a call that has ended meanwhile: nobody comes back for it *)
          if what = `Built && String.starts_with ~prefix:call_prefix p.user && not (Hashtbl.mem ctx.live_calls p.user) then
            Tor.Client.retire_circuits c ~user:p.user));
  ctx

let max_flows_per_client ctx = ctx.max_flows / client_share

(* A client's share of the half-open connections, as the gate shares
   frames in flight (Membudget.Gate.share): [max_half_open] / (clients
   attached + 1), so that however many clients fill theirs, room is left
   for one more. A fixed half each let two clients that never complete
   their handshakes lock every other out (regress half_open_three). One
   client (or none attached: the unix harness) gets half, as before; at
   least one each. *)
let half_open_share ctx = max 1 (ctx.max_half_open / (max 1 (Hashtbl.length ctx.client_gen) + 1))

(* A new connection attempt (a SYN without ACK) from [cli] gets in if the
   rate allows, the total and the client's share, and memory is not short.
   Short of memory, the Tor streams whose readers have waited longest give
   up their queued data too. Packets of connections that exist always get
   through: dropping their ACKs, FINs and resets would keep the memory held
   (the old policy dropped every client packet, which latched). [cli] is
   the client's own address: clients.ml drops anything else. *)
let admit_syn ?tcp ctx ~cli =
  match ctx.memory () with
  | `Critical ->
      (* the memory budget has already cut max_queued for the level
         (unikernel.ml): hold the streams to it *)
      Tor.Circuit.shed_to !Tor.Circuit.max_queued;
      false
  | `Ok ->
      let now = ctx.mono () in
      let mine =
        match Hashtbl.find_opt ctx.client_syn cli with
        | Some b -> b
        | None ->
            let share = float_of_int client_share in
            let b = { rate = syn_rate /. share; burst = syn_burst /. share; tokens = syn_burst /. share; last = now } in
            (* bound: one bucket per attached client ([cli] is the vif's own address: clients.ml drops spoofed sources); removed by drop_client *)
            Hashtbl.replace ctx.client_syn cli b;
            b
      in
      take2 mine ctx.syn now
      &&
      (* half-open connections cost the stack a connection each until the
         handshake times out (about 3 minutes of SYN-ACK retries): at most
         [max_half_open], a client its share. An honest client completes
         the handshake in microseconds. (After the rate: a flood is cut
         before the count is looked at.) *)
      match tcp with
      | None -> true
      | Some tcp ->
          if Option.is_none ctx.stack then ctx.stack <- Some tcp;
          TT.half_open tcp < ctx.max_half_open
          && TT.half_open ~from:(fun ip -> Ipaddr.V4.compare ip cli = 0) tcp < half_open_share ctx

let ip_eq a b = Ipaddr.V4.compare a b = 0

(* Per-connection log lines: at most 20 a minute, client-chosen strings
   escaped (%S), since the console is read in dom0. *)
let note ctx msgf =
  let now = ctx.mono () in
  if now -. ctx.log_window > 60. || now < ctx.log_window then begin
    if ctx.suppressed > 0 then Log.info (fun f -> f "%d more connection messages suppressed" ctx.suppressed);
    ctx.log_window <- now;
    ctx.log_count <- 0;
    ctx.suppressed <- 0
  end;
  if ctx.log_count < 20 then (ctx.log_count <- ctx.log_count + 1; Log.info msgf)
  else ctx.suppressed <- ctx.suppressed + 1

exception Deadline

(* bound: one sleeper per call, cancelled when [p] ends first; each caller has one deadline per flow *)
let with_deadline ctx secs p = Lwt.pick [ p; (let* () = ctx.sleep secs in Lwt.fail Deadline) ]

let flows_of ctx owner = Option.value ~default:0 (Hashtbl.find_opt ctx.client_flows owner)

let count_flow ctx owner d =
  let n = flows_of ctx owner + d in
  (* bound: one counter per attached client with flows, removed at 0; the flows are max_flows *)
  if n <= 0 then Hashtbl.remove ctx.client_flows owner else Hashtbl.replace ctx.client_flows owner n

(* the flow leaves the table, if it is still there *)
let untrack ctx r =
  if Hashtbl.mem ctx.flows r.fid then begin
    Hashtbl.remove ctx.flows r.fid;
    ctx.n_flows <- ctx.n_flows - 1;
    count_flow ctx r.cli (-1)
  end

(* A connection whose body is over (a reply and a FIN after a refusal or a
   RESOLVE, a stream's last data and a FIN, a control session's end) stays
   in the stack until the client has acknowledged what we sent and our FIN,
   and for TCP's own short timers after that (FIN_WAIT_2 10 s, TIME_WAIT
   2 s). A client that never acknowledges (or stops reading) kept it there
   while the stack retransmitted, about 170 s, out of every count of ours:
   at the SYN rate, 3,500 connections and 26 MB (regress refuse_flood),
   and a stream's last 128 KB unacknowledged (tx_window) each. So the flow
   stays tracked (its slot, the stack budget) until the connection is gone,
   and is reset once what it holds unacknowledged has not shrunk for
   [drain_timeout], as splice's watchdog does while the data is flushed.
   (Once all is acknowledged, FIN included, TCP's timers end it within
   12 s; a connection still there [drain_timeout] later is reset too.)
   bounds: one sleep (drain_check) at a time per closing flow, each a
   tracked flow (max_flows); a cancelled one stays queued 10 s at most *)
let rec linger ctx (conn : Conn.t) ~unacked ~since =
  if not (Lwt.is_sleeping (conn.gone)) then Lwt.return_unit
  else
    let* () = Lwt.pick [ Lwt.protected (conn.gone); ctx.sleep drain_check ] in
    let u = conn.unacked () and now = ctx.mono () in
    if not (Lwt.is_sleeping (conn.gone)) then Lwt.return_unit
    else if u < unacked then linger ctx conn ~unacked:u ~since:now
    else if now -. since >= drain_timeout then (conn.abort (); Lwt.return_unit)
    else linger ctx conn ~unacked:u ~since

(* Every flow is registered under its client until it is gone: through
   [body], then while it closes ([linger]). Whatever [body] does, the flow
   is aborted when it fails, and the slot is given back exactly once. *)
let tracked ?(socks = false) ctx c (conn : Conn.t) body =
  let fid = ctx.next_flow in
  ctx.next_flow <- ctx.next_flow + 1;
  let r =
    { fid; cli = c.owner; cli_ip = c.ip; abort = conn.abort; held = conn.held; unacked = conn.unacked; kept = 0;
      since = ctx.mono ();
      socks_pending = socks; closing = false }
  in
  (* bound: max_flows (make_room in on_flow, before every tracked flow); removed once by untrack *)
  Hashtbl.replace ctx.flows fid r;
  ctx.n_flows <- ctx.n_flows + 1;
  count_flow ctx c.owner 1;
  Lwt.finalize
    (fun () ->
      let* () = Lwt.catch (fun () -> body r) (fun e -> Tor.Membudget.saw_exn e; conn.abort (); Lwt.return_unit) in
      r.closing <- true;
      r.socks_pending <- false;
      linger ctx conn ~unacked:(conn.unacked ()) ~since:(ctx.mono ()))
    (fun () -> untrack ctx r; Lwt.return_unit)

(* Connections closed here whose FIN the client has not acknowledged stay
   in the stack holding what they sent: about 3 minutes and 7.6 KB each
   for a client that acknowledges nothing, and up to the tx window
   (128 KB) for one that stopped acknowledging a download, which at a
   client's SYN rate was 1,300 connections and 10 MB from one client in 2
   minutes (regress closing_cap). Each is also a tracked flow while it
   closes ([linger]: its slot, reset after [drain_timeout] without
   progress), but what it sent and is not acknowledged is counted here,
   not in [holds]: each byte once. [lingering_room] keeps them to
   [max_lingering] and [lingering_budget] bytes, each attached client to
   [lingering_share] of both (as half-open connections: limit / (clients
   + 1)): past one, the client's oldest is reset, past the totals anyone's
   oldest. Never one closed within [lingering_grace]: an honest client
   acknowledges a FIN at once (a retransmission or two included), even
   with many closed at once, so it keeps none past that; only one that
   stops acknowledging loses its oldest. It runs before each close (room
   for one more; never the one being closed) and from [shed_stack] (every
   second in the unikernel), so that those closed together, or closed
   while nothing else closes, are brought down too once the grace is over.
   Their bytes have [lingering_budget] of the stack's budget to themselves
   ([shed_stack] keeps the rest of the tracked flows' bytes to the rest),
   and past the whole budget [shed_stack] resets them before any flow
   still open, the young ones too.
   bound: max_lingering (a quarter of max_half_open: 64 at 96 MB) and
   lingering_budget (an eighth of stack_budget) once lingering_grace and
   the next shed_stack have passed, an attached client its share of each;
   in bytes, with the tracked flows, stack_budget at every shed_stack;
   those closed within the grace were tracked flows; ended by the client's
   ACK, the retransmissions running out or the reset here *)
let max_lingering ctx = max 1 (ctx.max_half_open / 4)
let lingering_budget ctx = ctx.stack_budget / 8
let lingering_share ctx n = max 1 (n / (max 1 (Hashtbl.length ctx.client_gen) + 1))
let lingering_grace = 5_000_000_000L (* ns *)

(* [extra]: 1 before a close (room for it), 0 otherwise *)
let lingering_room ?cli ~extra ctx =
  let l = ctx.lingering in
  let over from cap budget =
    let n, held = l from `Count in
    n + extra > cap || held + extra > budget
  in
  let reset from = fst (l from (`Reset_older_than lingering_grace)) > 0 in
  let rec fit from cap budget = if over from cap budget && reset from then fit from cap budget in
  let client c = fit (Some (ip_eq c)) (lingering_share ctx (max_lingering ctx)) (lingering_share ctx (lingering_budget ctx)) in
  (match cli with Some c -> client c | None -> Hashtbl.iter (fun c _ -> client c) ctx.client_gen);
  fit None (max_lingering ctx) (lingering_budget ctx)

(* What client connections hold in the TCP stack: sent and not yet
   acknowledged (at most [tx_window] each), written and not yet sent (16 KB
   each), received and not yet read (the [rx_window]). Each is bounded, but
   [max_flows] of them are not small, so all of them together get a
   budget: past it, the connections of the client holding the most go
   first, the one holding the most first, until they are under seven
   eighths of it (a reset each, as C tor's OOM handler closes the
   connections with the oldest data). A client that reads keeps almost
   nothing there; one that stopped reading keeps its window. What
   watch_client has read from a connection whose stream is not open yet
   (up to [watch_cap] and a read) counts as the connection's too: it came
   out of the stack's receive window, which the client then fills again.
   Looked at every 256 KB handed to the stack or kept (Tor's rate bounds
   how fast it grows) and every second (unikernel.ml). A closing flow's
   (see [linger]) sent and unacknowledged bytes are the lingering
   connections' ([lingering_room] counts them): not counted here again,
   or the stack's budget would be reached at half of it. *)
let holds r = r.held () - (if r.closing then r.unacked () else 0) + r.kept

let stack_held ctx = Hashtbl.fold (fun _ r n -> n + holds r) ctx.flows 0

let shed_stack ctx =
  ctx.stack_written <- 0;
  (* the connections closed and not yet let go first (lingering_room); and
     past the whole budget with the tracked flows, those closed within the
     grace too (whose bytes are bounded by nothing else meanwhile), oldest
     first, before any tracked flow; the tracked ones have the budget but
     the lingering eighth *)
  lingering_room ~extra:0 ctx;
  (* what calls and Browserctl's connections have on their way comes off the
     same budget; at most half of it, or calls that take nothing could get
     every other connection reset *)
  let beside = min (ctx.pool.beside + ctx.hub.out) (ctx.stack_budget / 2) in
  let tracked = stack_held ctx + beside in
  let rec trim () =
    if tracked + snd (ctx.lingering None `Count) > ctx.stack_budget
       && fst (ctx.lingering None (`Reset_older_than (-1L))) > 0
    then trim ()
  in
  trim ();
  let budget = ctx.stack_budget - lingering_budget ctx in
  let total = stack_held ctx + beside in
  if total > budget then begin
    let per = Hashtbl.create 7 in
    let held = Hashtbl.fold (fun _ r acc -> (r, holds r) :: acc) ctx.flows [] in
    (* bound: one entry per client with a flow; the table is dropped on return *)
    List.iter (fun (r, h) -> Hashtbl.replace per r.cli (h + Option.value ~default:0 (Hashtbl.find_opt per r.cli))) held;
    let target = budget / 8 * 7 in
    let rec go total held =
      if total > target then
        let hog = Hashtbl.fold (fun c n acc -> match acc with Some (_, m) when m >= n -> acc | _ -> Some (c, n)) per None in
        match hog with
        | None -> ()
        | Some (c, n) -> (
            let big =
              List.fold_left
                (fun acc (r, h) -> if r.cli <> c then acc else match acc with Some (_, m) when m >= h -> acc | _ -> Some (r, h))
                None held
            in
            match big with
            | Some (r, h) when h > 0 ->
                Log.warn (fun f ->
                    f "%s: connection reset: it held %d KB in the TCP stack, unread or unacknowledged (all clients' connections %d KB, budget %d KB)"
                      c (h / 1024) (total / 1024) (budget / 1024));
                untrack ctx r;
                r.abort ();
                ctx.stack_shed <- ctx.stack_shed + 1;
                (* bound: a client already in [per] *)
                Hashtbl.replace per c (n - h);
                go (total - h) (List.filter (fun (x, _) -> x != r) held)
            | _ -> Hashtbl.remove per c; go total held)
    in
    go total held
  end

let wrote ctx n =
  ctx.stack_written <- ctx.stack_written + n;
  if ctx.stack_written >= 256 * 1024 then shed_stack ctx

(* [n] bytes more (or, negative, fewer) kept for the flow [fid] (see
   [holds]); nothing once it is untracked *)
let charge_kept ctx fid n =
  match Hashtbl.find_opt ctx.flows fid with
  | Some r ->
      r.kept <- r.kept + n;
      if n > 0 then wrote ctx n
  | None -> ()

(* A client is a qube attached here, by its address, and by which
   attachment it is: a qube that comes later with the same address (Qubes
   hands out a deleted qube's address again) is another client, so it never
   gets the circuits or the shares of the one before. [new_client], below,
   is called when a client's vif comes; until then (and in tests) an
   address is attachment 0.
   The client's name in isolation keys and as Tor.Client's owner *)
let client_id ctx ip = owner_name ip (Option.value ~default:0 (Hashtbl.find_opt ctx.client_gen ip))

(* The client's name in its isolation keys: [client_id], and after a
   NEWNYM on the control port the epoch it moved to (nothing before the
   first: the keys are as they were), so that none of its new streams
   joins a circuit of its old ones. Tor.Client's owner stays [client_id],
   and with it the client's shares. Qubes behind one firewall arrive with
   its address: one client, one epoch. *)
let isolation_id ctx ip =
  match Hashtbl.find_opt ctx.control.epochs ip with
  | Some e when e.nym.epoch > 0 -> Printf.sprintf "%s~%d" (client_id ctx ip) e.nym.epoch
  | _ -> client_id ctx ip

let qube_client ctx ip =
  let id = client_id ctx ip in
  { id; owner = id; label = Ipaddr.V4.to_string ip; ip = Some ip }

(* the name DNS gave [c] for a virtual address *)
let virt ctx c v = Option.bind c.ip (fun ip -> Automap.lookup ctx.automap ~client:ip v)

(* The client's part of an isolation key: [isolation_id] for an attached
   qube, a call's id. It changes with each NEWNYM through Browserctl too
   ([renew]), so what comes after shares no circuit with what was before,
   not even one that is still being built then. *)
let nym ctx c =
  let base = match c.ip with Some ip -> isolation_id ctx ip | None -> c.id in
  match Hashtbl.find_opt ctx.nyms c.id with
  | Some e when e.nym.epoch > 0 -> Printf.sprintf "%s~b%d" base e.nym.epoch
  | _ -> base

let tor_now ctx = match Lwt.state ctx.tor with Lwt.Return t -> Some t | Lwt.Sleep | Lwt.Fail _ -> None

(* The deferred NEWNYM of [key], whose [e] in [tbl] it is: after [d]
   seconds its epoch moves and [act] is called *)
let newnym_later ctx tbl key (e : epoch) d act =
  let c = ctx.control in
  c.timers <- c.timers + 1;
  (* bound: one per client: armed only when no NEWNYM of its is pending (Control.Newnym.request); cancelled by forget_epoch *)
  let p = ctx.sleep d in
  e.timer <- Some p;
  Lwt.async (fun () ->
      Lwt.finalize
        (fun () ->
          Lwt.catch
            (fun () ->
              let* () = p in
              (* only if the client is still the one it was for *)
              (match Hashtbl.find_opt tbl key with
               | Some e' when e' == e -> Control.Newnym.fire e.nym ~now:(ctx.mono ()); act ()
               | _ -> ());
              Lwt.return_unit)
            (fun _ -> Lwt.return_unit))
        (fun () ->
          c.timers <- c.timers - 1;
          e.timer <- None;
          Lwt.return_unit))

(* Browserctl's NEWNYM: no new stream goes on a circuit [c] has now, and
   what is remembered of its onion services goes; at once, or as [newnym]
   once 10 s since its last one have passed *)
let renew ctx c =
  let e =
    match Hashtbl.find_opt ctx.nyms c.id with
    | Some e -> e
    | None ->
        let e = { nym = Control.Newnym.create (); timer = None } in
        (* bound: one per client (an attached qube or an open call); removed in drop_client and at the end of serve_call *)
        Hashtbl.replace ctx.nyms c.id e;
        e
  in
  let act () =
    Option.iter
      (fun tor ->
        Tor.Client.forget_user tor c.id;
        Tor.Client.retire_circuits tor ~user:c.id)
      (tor_now ctx)
  in
  match Control.Newnym.request e.nym ~now:(ctx.mono ()) with
  | `Applied -> act ()
  | `Pending -> ()
  | `Defer d -> newnym_later ctx ctx.nyms c.id e d act

(* a client's epoch in [tbl] (control.epochs, or nyms), and a deferred
   NEWNYM's timer, go with the client *)
let forget_epoch tbl key =
  Option.iter (fun (e : epoch) -> Option.iter Lwt.cancel e.timer) (Hashtbl.find_opt tbl key);
  Hashtbl.remove tbl key

(* what is remembered of its onion services *)
let forget_onions ctx ip =
  match Lwt.state ctx.tor with Lwt.Return tor -> Tor.Client.forget_user tor (client_id ctx ip) | _ -> ()

(* A client that is gone takes its connections with it, half open or open:
   nothing more is sent to its address, which may be another qube's soon.
   Each flow is aborted, which ends its splice and so its Tor stream
   (RELAY_END). Its control sessions leave the table now, so none of them
   acts for it later (a NEWNYM whose reply is still being written:
   control_flow). *)
let drop_client ctx ip =
  forget_epoch ctx.control.epochs ip;
  Hashtbl.filter_map_inplace (fun _ s -> if ip_eq s.owner_ip ip then None else Some s) ctx.control.sessions;
  Hashtbl.remove ctx.client_syn ip;
  (* by the name it has until client_gen forgets it *)
  forget_onions ctx ip;
  forget_epoch ctx.nyms (client_id ctx ip);
  Hashtbl.remove ctx.client_gen ip;
  Automap.forget_client ctx.automap ip;
  Option.iter (TT.drop_peer ~from:(ip_eq ip)) ctx.stack;
  Hashtbl.fold (fun _ r acc -> match r.cli_ip with Some i when ip_eq i ip -> r :: acc | _ -> acc) ctx.flows []
  |> List.iter (fun r -> r.abort ());
  Lwt.return_unit

(* A client's vif has come. One with the same address may be there still
   (a qube started again before its old vif was seen to go: Clients then
   keeps the new one, and does not call [drop_client] for the old): it
   ends here, or its connections would go on writing to the new one, and
   its names answer it. *)
let new_client ctx ip =
  if Hashtbl.mem ctx.client_gen ip then ignore (drop_client ctx ip : unit Lwt.t) (* done at once: it waits for nothing *);
  (* bound: one entry per attached client address (its vif); removed by drop_client *)
  Hashtbl.replace ctx.client_gen ip ctx.next_gen;
  ctx.next_gen <- ctx.next_gen + 1

let close_with_room ctx flow =
  if ctx.lingering == no_lingering then ctx.lingering <- TT.lingering_stack flow;
  let cli, _ = TT.dst flow in
  lingering_room ~cli ~extra:1 ctx;
  TT.close flow

let of_tcp ctx flow =
  { Conn.read =
      (fun () ->
        let* r = TT.read flow in
        match r with Ok (`Data b) -> Lwt.return_some (Cstruct.to_string b) | Ok `Eof | Error _ -> Lwt.return_none);
    write =
      (fun s ->
        let* r = TT.write flow (Cstruct.of_string s) in
        match r with Ok () -> Lwt.return_unit | Error _ -> Lwt.fail Conn.Gone);
    (* a FIN once everything is flushed, room made among the lingering ones *)
    close = (fun () -> close_with_room ctx flow);
    abort = (fun () -> TT.abort flow);
    gone = TT.gone flow;
    held = (fun () -> TT.held flow);
    unacked = (fun () -> TT.unacked flow) }

(* A graceful close if the client lets us within [secs], else a reset. *)
let close_within ctx secs (conn : Conn.t) =
  Lwt.catch (fun () -> with_deadline ctx secs (conn.close ())) (fun _ -> conn.abort (); Lwt.return_unit)

(* One debug line for a stream with no data from Tor for [stall_after]
   seconds (splice's watchdog calls it once per quiet spell), at most
   [stall_notes] a minute: its windows and its circuit's, the channel's
   write state, and what its client connection holds in the stack. *)
let stall_note ctx (conn : Conn.t) s ~quiet ~up_quiet =
  match Logs.Src.level src with
  | Some Logs.Debug ->
      let now = ctx.mono () in
      if now -. !stall_window > 60. || now < !stall_window then (stall_window := now; stall_count := 0);
      if !stall_count < stall_notes then begin
        incr stall_count;
        Log.debug (fun f ->
            f "stream quiet: no data from Tor for %.0f s (from the client for %.0f s); %s; client connection: %d bytes in the stack, %d unacknowledged"
              quiet up_quiet (Tor.Circuit.flow_state s) (conn.held ()) (conn.unacked ()))
      end
  | _ -> ()

(* Tor has no half-close: whichever side ends first ends the stream, as
   tor's own connection_edge_reached_eof does. A client EOF sends RELAY_END
   at once; what the exit sent before still goes to the client. The exit's
   END lets the queue drain, then the client gets a FIN. A circuit that dies,
   or a client that is gone (reset, timeout, keep-alive), ends the other
   side with a reset. While the stream is open nothing times out (a paused
   download is fine); once it is over, [drain_timeout] without progress
   ends it. [leftover] (what a SOCKS client sent along with its request)
   goes first, as client data under the same watch: with the circuit's
   window used up, its write waits like any other; then what [next] (the
   reads watch_client started, then the flow's) brings. *)
let splice ?(leftover = "") ?next ctx (conn : Conn.t) s =
  let next = Option.value next ~default:conn.read in
  let finished = ref false and last = ref (ctx.mono ()) and client_eof = ref false in
  (* data from Tor, data from the client; whether this quiet spell was noted *)
  let last_down = ref (ctx.mono ()) and last_up = ref (ctx.mono ()) and noted = ref false in
  let over () = !client_eof || (match s.Tor.Circuit.state with `Eof _ | `Failed _ -> true | `Open | `Opening -> false) in
  let rec watchdog () =
    (* bound: one watchdog per spliced flow (max_flows), drain_check seconds at a time; it ends when the flow is finished *)
    let* () = ctx.sleep drain_check in
    if !finished then Lwt.return_unit
    else if over () && ctx.mono () -. !last > drain_timeout then (conn.abort (); Lwt.return_unit)
    else begin
      let now = ctx.mono () in
      if (not !noted) && (not (over ())) && now -. !last_down >= stall_after then begin
        noted := true;
        stall_note ctx conn s ~quiet:(now -. !last_down) ~up_quiet:(now -. !last_up)
      end;
      watchdog ()
    end
  in
  (* bound: one watchdog per spliced flow (max_flows); it ends with the flow (finished) *)
  Lwt.async watchdog;
  (* the connection going, for whatever reason, ends the stream *)
  (* bound: one per spliced flow (max_flows); it ends when the connection goes *)
  Lwt.async (fun () -> let* () = conn.gone in Tor.Circuit.close s);
  let rec up () =
    let* r = next () in
    match r with
    | Some d -> last := ctx.mono (); last_up := !last; let* () = Tor.Circuit.write s d in up ()
    | None -> client_eof := true; Tor.Circuit.close s
  in
  let start () = if leftover = "" then up () else let* () = Tor.Circuit.write s leftover in up () in
  (* bound: one per spliced flow (n_streams, at most max_flows); ends with
     the client's EOF or error, or when the stream's writes fail *)
  Lwt.async (fun () -> Lwt.catch start (fun _ -> Tor.Circuit.close s));
  let rec down () =
    let* d = Tor.Circuit.read s in
    match d with
    | None -> Lwt.return_unit
    | Some d ->
        last_down := ctx.mono ();
        noted := false;
        wrote ctx (String.length d);
        let* () = conn.write d in
        last := ctx.mono ();
        down ()
  in
  ctx.n_streams <- ctx.n_streams + 1;
  Lwt.finalize
    (fun () ->
      Lwt.catch
        (fun () ->
          let* () = down () in
          (* over and handed on: closed once it is flushed (the watchdog
             bounds the wait) *)
          conn.close ())
        (fun _ -> conn.abort (); Lwt.return_unit))
    (fun () ->
      finished := true;
      ctx.n_streams <- ctx.n_streams - 1;
      (* the stream's slot is free only now that nothing waits in it *)
      Tor.Circuit.finish s)

(* At most [n] bytes of a client-chosen string, for a debug line (%S
   escapes it) *)
let clip ?(n = 64) s = if String.length s > n then String.sub s 0 n ^ "..." else s

(* A client's connection that was refused or failed: whose, to which port
   and why. Where it was to go is its own business and printed at Debug
   only, for dom0 keeps the console's log and its lines go into reports.
   An onion service's failure has in brackets what each directory or
   introduction point asked for it said: these, and the request with the
   blinded key, follow from the service's address, so whoever knows the
   address finds it by them. At Debug only, too. *)
let note_failed ?(socks = false) ctx ~label ~host ~port how why =
  let who = (if socks then "socks " else "") ^ label in
  Log.debug (fun f -> f "%s -> %S:%d %s: %s" who (clip host) port how why);
  let why =
    match if Tor.Hs.is_onion host then Tor.Netdoc.find_after why ~from:0 " (" else None with
    | Some i -> String.sub why 0 (i - 2)
    | None -> why
  in
  note ctx (fun f -> f "%s: a connection to port %d %s: %s" who port how why)

(* The answer to a RESOLVE or RESOLVE_PTR, as C tor's client gives it
   (connection_ap_handshake_rewrite and _rewrite_and_attach, then the exit's
   RESOLVED): Ok reply, or Error why for [Socks.resolve_failed]. Answered
   here without Tor: an IP literal (itself, internal ones too), a ".onion"
   name (a virtual address: C hands out one from its IPv6 range, we the
   client's own IPv4 one from the map the DNS responder uses, which a SOCKS
   CONNECT maps back), and every refusal. Everything else goes to an exit
   in RELAY_RESOLVE on a circuit of the CONNECT key the same request would
   have (the port's isolation, with DST.PORT and the address as sent),
   holding a stream slot, within [resolve_timeout], or until [gone]
   resolves (the client went away: its end of file or its connection
   going, as watch_client tells; C tor's connection_edge_reached_eof
   closes a connection still waiting for its answer), which gives the
   slot back at once. *)
exception Client_gone

(* bound: [gone]'s default is one promise per call that never resolves (callers without a client to watch); unreferenced once it returns *)
let resolve_answer ?(gone = fst (Lwt.wait ())) ctx c ~listener (req : Socks.request) =
  let refuse why = Lwt.return (Error why) in
  let lookup ~key_host name =
    match Lwt.state ctx.tor with
    | Lwt.Sleep | Lwt.Fail _ -> refuse "Tor is not ready yet"
    | Lwt.Return tor ->
        Lwt.catch
          (fun () ->
            let* r =
              (* bound: one deadline timer per RESOLVE flow (Client.lookup's waits are its own, per try); no timer for [gone] *)
              with_deadline ctx resolve_timeout
                (Lwt.pick
                   [ Tor.Client.lookup tor ~owner:c.owner ~user:c.id ~deadline:resolve_timeout
                       ~keepalive:(listener.Socks.keep_alive && Socks.has_credentials req.auth)
                       ~isolation:(Socks.isolation listener ~client:(nym ctx c) ~auth:req.auth ~host:key_host ~dport:req.port)
                       name;
                     (let* () = Lwt.protected gone in
                      Lwt.fail Client_gone) ])
            in
            Lwt.return
              (Socks.resolved_reply ~ptr:(req.command = Socks.Resolve_ptr) ~prefer_ipv6:listener.Socks.prefer_ipv6 r))
          (fun e ->
            refuse (match e with Deadline -> "no answer in time" | Client_gone -> "the client went away" | e -> Printexc.to_string e))
  in
  match req.command with
  | Socks.Connect -> refuse "not a resolve"
  | Socks.Resolve_ptr -> (
      match Socks.addr_parse req.host with
      | None -> refuse "not an IP address"
      | Some ip when Socks.dns_internal ip -> refuse "reverse lookup of an internal address"
      | Some ip -> lookup ~key_host:(String.lowercase_ascii req.host) (Socks.ptr_name ip))
  | Socks.Resolve -> (
      let name = String.lowercase_ascii req.host in
      let literal = Socks.addr_parse name in
      if String.ends_with ~suffix:".exit" name then refuse ".exit names are not supported"
      else if literal = None && String.ends_with ~suffix:".onion" name then
        (* AutomapHostsOnResolve with the default AutomapHostsSuffixes:
           mapped before the name is checked, as C does *)
        match Option.bind c.ip (fun ip -> Option.bind (clean_name name) (Automap.map ctx.automap ~client:ip)) with
        | Some ip -> Lwt.return (Ok (Socks.resolved_ipv4 ip))
        | None -> refuse "no virtual address for this name now"
      else
        let target =
          match literal with
          | Some (Ipaddr.V4 ip) when Ipaddr.V4.Prefix.mem ip Automap.prefix -> (
              (* the client's own virtual address stands for its name *)
              match virt ctx c ip with
              | Some n -> Ok (`Name n)
              | None -> Error "unmapped virtual address")
          | Some (Ipaddr.V6 ip) when Ipaddr.V6.Prefix.mem ip (Ipaddr.V6.Prefix.of_string_exn "fe80::/10") ->
              (* C tor's IPv6 virtual range: nothing is mapped there *)
              Error "unmapped virtual address"
          | Some ip -> Ok (`Ip ip)
          | None -> Ok (`Name name)
        in
        match target with
        | Error why -> refuse why
        | Ok (`Ip ip) -> Lwt.return (Ok (Socks.resolved_ip ip))
        | Ok (`Name n) -> (
            match acceptable_host n with
            | Error why -> refuse why
            | Ok host when Tor.Hs.is_onion host -> refuse "onion names are not resolved"
            | Ok host -> lookup ~key_host:host host))

(* What a client sends while its connection is set up is read, up to this
   much, and kept for splice; past it the client is not read until then,
   and only its TCP connection going is noticed *)
let watch_cap = 16384

(* The client read while its connection is being set up: an end of file or
   an error before then means that the client went away (C tor's
   connection_edge_reached_eof closes an application connection that
   reaches end of file before it is open, whatever it sent before), and so
   does the connection going. Data is kept, in order, for splice. Returns
   the reader splice takes over (the data kept, then the flow) and the
   "gone" signal for Tor.Client.connect, which stops an onion connection's
   wait (and its proof of work). What is kept is [charge]d to the flow
   (charge_kept) while it is kept, so the client stack's budget sees it.
   bounds: one reader thread per connection being set up, ending at
   [watch_cap] or the client's end of file; one wait (eof) per connection. *)
let watch_client ?(charge = ignore) (conn : Conn.t) =
  let kept = Queue.create () and size = ref 0 and handed = ref false and ended = ref false in
  let eof, eof_u = Lwt.wait () in
  let rec loop () =
    let* r = conn.read () in
    match r with
    | Some d ->
        (* bound: watch_cap bytes and one read (at most the rx_window, or Mux.max_payload); charged to the flow until splice takes it *)
        Queue.push d kept;
        charge (String.length d);
        size := !size + String.length d;
        if !size < watch_cap && not !handed then loop () else Lwt.return_unit
    | None ->
        ended := true;
        Lwt.return_unit
  in
  let reader = loop () in
  Lwt.on_any reader (fun () -> if !ended then Lwt.wakeup_later eof_u ()) (fun _ -> Lwt.wakeup_later eof_u ());
  (* what was kept first, without waiting for the read under way; then
     that read's result, then the connection *)
  let rec next () =
    handed := true;
    match Queue.take_opt kept with
    | Some d -> charge (- String.length d); Lwt.return_some d
    | None when Lwt.is_sleeping reader -> let* () = reader in next ()
    | None -> if !ended then Lwt.return_none else conn.read ()
  in
  (next, Lwt.choose [ Lwt.protected conn.gone; eof ])

(* A Tor stream for [c]; what listens to Browserctl hears of it. The streams
   of a call are limited as connections only ([max_flows] and
   Mux.max_streams): Tor.Client's limit is for those that hold TCP buffers
   too. *)
let tor_stream ctx c tor ?keepalive ?flags ?credentials ~gone ~isolation ~host ~port () =
  let sid = Tor.Client.random_id () and circ = ref None in
  let tell state =
    Browserctl.publish ctx.hub ~id:c.id "STREAM" (fun () ->
        Browserctl.stream_line ~sid ~circ:!circ ~host ~port ~credentials state)
  in
  Lwt.catch
    (fun () ->
      let* s =
        Tor.Client.connect tor ~owner:c.owner ~user:c.id ~counted:(not (is_call c))
          ~joins:Tor.Client.(if is_call c then call_joins else qube_joins) ?keepalive ?flags ~isolation ~gone ~host ~port
          ~on_attach:(fun p -> circ := Some p; tell "SENTCONNECT") ()
      in
      tell "SUCCEEDED";
      let release = s.Tor.Circuit.on_done in
      s.on_done <- Some (fun () -> Option.iter (fun f -> f ()) release; tell "CLOSED");
      Lwt.return (Ok s))
    (fun e -> tell "FAILED"; Lwt.return (Error e))

(* A browser may come before Tor is ready (its call can be what starts this
   qube), so a call's connections wait for it, as with C tor; those of
   attached qubes are refused, and tried again by them.
   bounds: one timer and one wait per call's connection (max_flows), ready_timeout at most *)
let tor_for ctx c (conn : Conn.t) =
  match tor_now ctx with
  | None when is_call c ->
      Lwt.catch
        (fun () ->
          Lwt.pick
            [ Lwt.map Option.some (Lwt.protected ctx.tor); Lwt.map (fun () -> None) (Lwt.protected conn.gone);
              Lwt.map (fun () -> None) (ctx.sleep ready_timeout) ])
        (fun _ -> Lwt.return_none)
  | t -> Lwt.return t

let socks_flow ?(on_handshake = ignore) ?charge ?(listener = Option.get (Socks.listener Socks.port)) ctx c (conn : Conn.t) =
  let read () = Lwt.map (Option.map Cstruct.of_string) (conn.read ()) in
  (* a reply and a graceful close, each bounded; then a reset *)
  let reply_and_close s =
    let* () = Lwt.catch (fun () -> with_deadline ctx reply_timeout (conn.write s)) (fun _ -> Lwt.return_unit) in
    close_within ctx reply_timeout conn
  in
  let refuse host port why =
    note_failed ~socks:true ctx ~label:c.label ~host ~port "refused" why;
    reply_and_close Socks.reply_fail
  in
  let* hs =
    Lwt.catch
      (fun () -> Lwt.map Result.ok (with_deadline ctx socks_timeout (Socks.handshake ~read ~write:conn.write)))
      (fun e -> Lwt.return (Error e))
  in
  match hs with
  | Error (Socks.Http_request octet) ->
      (* C tor's "not an HTTP proxy" page has been written: it goes out,
         then a FIN (a reset would discard it) *)
      note ctx (fun f -> f "socks %s: SOCKS version %d not recognized (this port is not an HTTP proxy): sent C tor's 501 reply" c.label octet);
      close_within ctx reply_timeout conn
  | Error (Socks.Error_reply why) ->
      (* C tor's error reply (05 01, 05 07, 05 08, 05 FF) has been written:
         it goes out, then a FIN *)
      note ctx (fun f -> f "socks %s: %s" c.label why);
      close_within ctx reply_timeout conn
  | Error e ->
      note ctx (fun f -> f "socks %s: %s" c.label (match e with Deadline -> "handshake timed out" | e -> Printexc.to_string e));
      conn.abort ();
      Lwt.return_unit
  | Ok ({ Socks.command = Socks.Resolve | Socks.Resolve_ptr; _ } as req) ->
      on_handshake ();
      let* _ = tor_for ctx c conn in
      (* the answer, then a FIN, as C tor (connection_mark_unattached_ap);
         no host names at Info: what a qube looks up is its own business *)
      (* the client watched as for a CONNECT: its end of file or its
         connection going ends the lookup; what it sends meanwhile is kept
         (charged to the flow, as there) and never read *)
      let _, gone = watch_client ?charge conn in
      let* r = resolve_answer ~gone ctx c ~listener req in
      let what = if req.command = Socks.Resolve then "RESOLVE" else "RESOLVE_PTR" in
      (match r with
       | Ok _ -> Log.debug (fun f -> f "socks %s: %s %S answered" c.label what (clip req.host))
       | Error why ->
           Log.debug (fun f -> f "socks %s: %s %S failed: %s" c.label what (clip req.host) why);
           note ctx (fun f -> f "socks %s: %s failed: %s" c.label what why));
      reply_and_close (match r with Ok reply -> reply | Error _ -> Socks.resolve_failed)
  | Ok { Socks.auth; host; port; leftover; _ } -> (
      on_handshake ();
      let host =
        (* allow SOCKS clients to use their own virtual addresses too *)
        match Ipaddr.V4.of_string host with
        | Ok ip when Ipaddr.V4.Prefix.mem ip Automap.prefix -> Option.value ~default:host (virt ctx c ip)
        | _ -> host
      in
      match acceptable_host host with
      | Error why -> refuse host port why
      | Ok host -> (
          let* tor = tor_for ctx c conn in
          match tor with
          | None -> refuse host port "Tor is not ready yet"
          | Some tor -> (
              let next, gone = watch_client ?charge conn in
              let* r =
                tor_stream ctx c tor ~gone
                  ~keepalive:(listener.Socks.keep_alive && Socks.has_credentials auth)
                  ~flags:(Socks.begin_flags listener) ?credentials:(Socks.credentials auth)
                  ~isolation:(Socks.isolation listener ~client:(nym ctx c) ~auth ~host ~dport:port)
                  ~host ~port ()
              in
              match r with
              | Error e -> refuse host port (Tor.Client.reason e)
              | Ok s ->
                  (* after the success reply, a failure ends the stream and the flow, nothing more is written *)
                  let* ok =
                    Lwt.catch (fun () -> let* () = with_deadline ctx reply_timeout (conn.write Socks.reply_ok) in Lwt.return_true)
                      (fun _ -> Lwt.return_false)
                  in
                  if not ok then (conn.abort (); Tor.Circuit.finish s)
                  else Lwt.catch (fun () -> splice ~leftover ~next ctx conn s) (fun _ -> conn.abort (); Tor.Circuit.finish s))))

(* The flow to give up for a new one, of [cli] if given: the oldest that
   is closing (its body is over: see [linger]), else the oldest SOCKS
   handshake that has taken more than a second (an honest one takes
   milliseconds). *)
let stale_handshake ?cli ctx now =
  let oldest p =
    Hashtbl.fold
      (fun _ r acc ->
        if p r && match cli with None -> true | Some c -> c = r.cli then
          match acc with Some o when o.since <= r.since -> acc | _ -> Some r
        else acc)
      ctx.flows None
  in
  match oldest (fun r -> r.closing) with
  | Some r -> Some r
  | None -> oldest (fun r -> r.socks_pending && now -. r.since > 1.)

(* Room for a new connection of [cli]. With the client at its share, one of
   its own closing flows or stale SOCKS handshakes makes room; with the
   table full, anyone's. Under the SYN rate the table does not fill
   otherwise: open streams are capped (Tor.Client.max_streams) and every
   other phase ends on its own. *)
let make_room ctx ~cli =
  let now = ctx.mono () in
  let room ?cli full =
    (not full)
    ||
    match stale_handshake ?cli ctx now with
    | Some old ->
        (* gone from the table now; its body ends on the abort *)
        untrack ctx old;
        old.abort ();
        true
    | None -> false
  in
  room ~cli (flows_of ctx cli >= max_flows_per_client ctx) && room (ctx.n_flows >= ctx.max_flows)

(* ---- the control port (Control): Whonix workstations' sdwdate, systemcheck, Tor Browser ---- *)

(* What the control port says now: the same for every client. Ready as
   the SOCKS and transparent paths see it. *)
let control_answers ctx =
  let ready, consensus =
    match Lwt.state ctx.tor with
    | Lwt.Return t ->
        let c = t.Tor.Client.consensus in
        (Result.is_ok (Tor.Client.ready t), Some (c.valid_after, c.fresh_until, c.valid_until))
    | Lwt.Sleep | Lwt.Fail _ -> (false, None)
  in
  { Control.version = Control.version; circuit_established = ready; consensus; socks = Control.socks_listeners; now = ctx.mono () }

(* SIGNAL NEWNYM from [ip], answered already: its epoch moves now, or
   once C tor's 10 s since its last one have passed (one deferred NEWNYM
   at a time, so one timer per client). What is remembered of its onion
   services goes then, as in C tor. Its old circuits are not closed: new
   streams never join them, and they leave the pool when idle past
   Tor.Client's max_dirtiness, or as the client's share needs room (joined
   onion-service circuits too: Tor.Client.hs_circuit_for). *)
let newnym ctx ip =
  let c = ctx.control in
  let e =
    match Hashtbl.find_opt c.epochs ip with
    | Some e -> e
    | None ->
        let e = { nym = Control.Newnym.create (); timer = None } in
        (* bound: one per client (an attached qube's address); removed in drop_client *)
        Hashtbl.replace c.epochs ip e;
        e
  in
  match Control.Newnym.request e.nym ~now:(ctx.mono ()) with
  | `Applied ->
      forget_onions ctx ip;
      note ctx (fun f -> f "control %a: NEWNYM: new circuits for new streams" Ipaddr.V4.pp ip)
  | `Pending -> ()
  | `Defer d ->
      note ctx (fun f -> f "control %a: NEWNYM rate limited: delaying by %.0f s" Ipaddr.V4.pp ip d);
      newnym_later ctx c.epochs ip e d (fun () -> forget_onions ctx ip)

(* Every reply that is the same for every session, as one buffer that
   every write of it shares: the stack holds views of these, not a buffer
   each. Only the consensus times, three replies that change hourly, are
   made per write. *)
let control_fixed =
  List.map
    (fun r -> (r, Cstruct.of_string r))
    (Control.
       [ ok; filtered; closing; no_consensus; owning; protocolinfo version; info "version" version;
         info "net/listeners/socks" socks_listeners; info "status/circuit-established" "0";
         info "status/circuit-established" "1" ])

let control_wire r =
  match List.assoc_opt r control_fixed with
  | Some b -> b
  | None ->
      (* bound: one reply's bytes, at most Control.max_unacked plus one reply held per session (control_flow) *)
      Cstruct.of_string r

(* A session's watchdog looks this often while a line is partial or a
   reply waits to be taken: the session is reset within a tick of the
   deadline. *)
let control_tick = 1.

(* How often a session whose client is behind with its ACKs looks again
   (Control.max_unacked): only a client that sends lines without taking
   the replies ever waits. *)
let control_ack_poll = 0.05

(* A session at gw:9051 or 10.152.152.10:9051, answered whether Tor is
   ready or not. It is a tracked flow (counted in its client's share,
   never taken for a stale SOCKS handshake), within Control's caps: a
   refused one gets a FIN, an evicted one a reset. One line is read and
   answered at a time: the next is read only once the reply is with the
   TCP stack and the client has acknowledged all but Control.max_unacked
   bytes of what it was sent, so a session holds at most that plus one
   reply in the stack, whatever window its client advertises. Nothing but
   its watchdog times it out: one thread, alive while a line is partial
   (Control.line_timeout from its first byte) or a reply is being written
   and acknowledged (Control.write_timeout), that resets the connection
   once either has passed; an idle session is never timed out
   (TCP keep-alive and drop_client end a gone one). One note line when it
   ends: counts, never what the client sent. A NEWNYM acts once its 250
   OK is with the TCP stack, as C tor's comes before it acts. *)
let control_flow ctx flow ~cli_ip =
  let c = ctx.control and conn = of_tcp ctx flow and who = qube_client ctx cli_ip in
  let held = Hashtbl.fold (fun _ s acc -> (s.owner_ip, s.used, s) :: acc) c.sessions [] in
  match Control.admit ~sessions:held ~client:cli_ip () with
  | Control.Refuse why ->
      note ctx (fun f -> f "control %a: refused: %s" Ipaddr.V4.pp cli_ip why);
      tracked ctx who conn (fun _ -> close_within ctx reply_timeout conn)
  | (Control.Admit | Control.Evict _) as admitted ->
      (match admitted with
       | Control.Evict old ->
           note ctx (fun f -> f "control %a: sessions full: an idle one of %a closed" Ipaddr.V4.pp cli_ip Ipaddr.V4.pp old.owner_ip);
           Hashtbl.remove c.sessions old.sid;
           old.kill ()
       | _ -> ());
      let sid = c.next_sid and since = ctx.mono () in
      c.next_sid <- sid + 1;
      let m = Control.create () in
      let s = { sid; owner_ip = cli_ip; used = since; kill = (fun () -> TT.abort flow); machine = m } in
      (* bound: Control.max_sessions (Control.admit above); removed when the session ends, or evicted *)
      Hashtbl.replace c.sessions sid s;
      let deadline = ref Float.infinity and ticking = ref false in
      let rec watchdog () =
        (* bound: one sleep of control_tick at a time, per session *)
        let* () = ctx.sleep control_tick in
        if !deadline = Float.infinity then (ticking := false; Lwt.return_unit)
        else if ctx.mono () >= !deadline then (ticking := false; TT.abort flow; Lwt.return_unit)
        else watchdog ()
      in
      let until d =
        deadline := d;
        if d < Float.infinity && not !ticking then begin
          ticking := true;
          (* bound: one per session (ticking): it ends at its first tick with no deadline *)
          Lwt.async watchdog
        end
      in
      (* the client is near enough with its ACKs, or the connection is gone *)
      let rec taken () =
        if TT.unacked flow <= Control.max_unacked || not (Lwt.is_sleeping (TT.gone flow)) then Lwt.return_unit
        else
          (* bound: one sleep of control_ack_poll at a time, per session, until the write deadline resets it *)
          let* () = ctx.sleep control_ack_poll in
          taken ()
      in
      let rec session chunk pos =
        match Control.step m (control_answers ctx) chunk pos with
        | _, Control.Close -> close_within ctx reply_timeout conn
        | _, Control.Input -> (
            until (match Control.partial_since m with Some t -> t +. Control.line_timeout | None -> Float.infinity);
            let* r = TT.read flow in
            match r with
            | Ok (`Data b) -> session (Cstruct.to_string b) 0
            | Ok `Eof | Error _ -> close_within ctx reply_timeout conn)
        | pos, Control.Reply (reply, next) -> (
            s.used <- ctx.mono ();
            until (s.used +. Control.write_timeout);
            let* w = TT.write flow (control_wire reply) in
            match w, next with
            | Error _, _ -> until Float.infinity; TT.abort flow; Lwt.return_unit
            | Ok (), Control.Quit -> until Float.infinity; close_within ctx reply_timeout conn
            | Ok (), (Control.Newnym | Control.Nothing) ->
                (* only while the session is still its client's: not once
                   drop_client (or an eviction) took it out of the table *)
                if next = Control.Newnym && (match Hashtbl.find_opt c.sessions sid with Some s' -> s' == s | None -> false) then
                  newnym ctx cli_ip;
                let* () = taken () in
                until Float.infinity;
                session chunk pos)
      in
      (* the session leaves the table when it ends; its connection stays
         tracked while it closes (linger) *)
      tracked ctx who conn (fun _ ->
          Lwt.finalize
            (fun () -> session "" 0)
            (fun () ->
              (match Hashtbl.find_opt c.sessions sid with Some s' when s' == s -> Hashtbl.remove c.sessions sid | _ -> ());
              until Float.infinity;
              note ctx (fun f ->
                  f "control %a: closed after %.0f s, %d commands, %d filtered" Ipaddr.V4.pp cli_ip (ctx.mono () -. since)
                    (Control.commands m) (Control.filtered_count m));
              Lwt.return_unit))

let browser_control ctx c conn =
  (* bound: one auth_timeout timer per connection, a tracked flow *)
  Browserctl.serve ctx.hub ~sleep:ctx.sleep conn
    { Browserctl.id = c.id; tor = (fun () -> tor_now ctx); newnym = (fun () -> renew ctx c) }

let refuse_full ctx c (conn : Conn.t) =
  note ctx (fun f -> f "%s: too many open connections, refusing one" c.label);
  conn.abort ();
  Lwt.return_unit

(* torrc parity: TransPort ... IsolateClientAddr IsolateDestPort *)
let transparent ctx c (conn : Conn.t) ~dst_ip ~dst_port =
  match tor_now ctx with
  | None ->
      (* not parked until Tor is ready: refused now (a reset), the client retries *)
      conn.abort ();
      Lwt.return_unit
  | Some tor ->
      tracked ctx c conn (fun r ->
          let host =
            if Ipaddr.V4.Prefix.mem dst_ip Automap.prefix then
              match virt ctx c dst_ip with
              | Some name -> acceptable_host name
              | None -> Error "unmapped virtual address"
            else if internal_ip4 dst_ip then Error "internal address"
            else Ok (Ipaddr.V4.to_string dst_ip)
          in
          match host with
          | Error why ->
              note_failed ctx ~label:c.label ~host:(Ipaddr.V4.to_string dst_ip) ~port:dst_port "refused" why;
              conn.abort ();
              Lwt.return_unit
          | Ok host -> (
              let isolation = Printf.sprintf "%s/%d" (nym ctx c) dst_port in
              let next, gone = watch_client ~charge:(charge_kept ctx r.fid) conn in
              let* r = tor_stream ctx c tor ~gone ~isolation ~host ~port:dst_port () in
              match r with
              | Error e ->
                  note_failed ctx ~label:c.label ~host ~port:dst_port "failed" (Tor.Client.reason e);
                  conn.abort ();
                  Lwt.return_unit
              | Ok s ->
                  Log.debug (fun f -> f "%s -> %S:%d" c.label host dst_port);
                  splice ~next ctx conn s))

(* What clients.ml does with each TCP connection of an attached qube. *)
let on_flow ctx flow =
  let dst_ip, dst_port = TT.src flow in
  let cli_ip, _ = TT.dst flow in
  let c = qube_client ctx cli_ip and conn = of_tcp ctx flow in
  let ours = ip_eq dst_ip ctx.gw || ip_eq dst_ip Socks.whonix_gateway in
  if not (make_room ctx ~cli:c.owner) then refuse_full ctx c conn
  else if ours && dst_port = Control.port then
    if ctx.browser_control then tracked ctx c conn (fun _ -> browser_control ctx c conn) else control_flow ctx flow ~cli_ip
  else
    match if ours then Socks.listener dst_port else None with
    | Some listener ->
        tracked ~socks:true ctx c conn (fun r ->
            socks_flow ctx c conn ~listener ~charge:(charge_kept ctx r.fid) ~on_handshake:(fun () -> r.socks_pending <- false))
    | None -> transparent ctx c conn ~dst_ip ~dst_port

(* ---- qtb.SocksMux ---- *)

(* A browser in a qube that has no network: one qrexec call carries all its
   connections (mux.ml). Each call is a client of its own, so two browsers
   of one qube never share a circuit, nor what is remembered of the onion
   services they visit. For the limits, all calls of a qube are one client,
   like the qubes behind a firewall, but each has a rate of new onion-service
   joins of its own (Tor.Client.join_allowed). *)
let max_calls = 64
let max_calls_per_qube = max_calls / client_share

(* A stream of a call is a SOCKS connection, or, if it begins with a
   letter, one to the control port: nothing has to be agreed on with the
   browser's side, and what the control port tells is about this call. *)
let call_stream ctx c (conn : Conn.t) =
  (* short of memory, no new connection, as admit_syn has it for attached qubes *)
  if ctx.memory () = `Critical || not (make_room ctx ~cli:c.owner) then refuse_full ctx c conn
  else
    tracked ~socks:true ctx c conn (fun r ->
        let* first = with_deadline ctx socks_timeout (conn.read ()) in
        match first with
        | None | Some "" -> conn.abort (); Lwt.return_unit
        | Some d -> (
            let conn = Conn.unread d conn and on_handshake () = r.socks_pending <- false in
            match d.[0] with
            | 'A' .. 'Z' | 'a' .. 'z' -> on_handshake (); browser_control ctx c conn
            | _ -> socks_flow ctx c conn ~listener:Socks.mux ~charge:(charge_kept ctx r.fid) ~on_handshake))

(* One call of [qube], until it ends. *)
let serve_call ctx ~qube ~read ~write =
  (* the pool is Mux's, its budget is ours: the same two for every call *)
  ctx.pool.out_total <- (fun () -> ctx.stack_budget / 8);
  ctx.pool.took <- wrote ctx;
  let owner = call_prefix ^ qube in
  let share = match Hashtbl.find_opt ctx.calls owner with Some s -> s | None -> Mux.new_share ctx.pool in
  let all = Hashtbl.length ctx.live_calls in
  if share.calls >= max_calls_per_qube || all >= max_calls then Lwt.return (Error "too many calls")
  else begin
    let n = ctx.next_call in
    ctx.next_call <- n + 1;
    share.calls <- share.calls + 1;
    let id = Printf.sprintf "%s/%d" owner n in
    (* bound: one of each per open call (max_calls, checked above); removed below when it ends *)
    Hashtbl.replace ctx.calls owner share;
    Hashtbl.replace ctx.live_calls id ();
    let c = { id; owner; label = Printf.sprintf "%s (call %d)" qube n; ip = None } in
    Lwt.finalize
      (* bound: one call's timers, max_calls of them (checked above) *)
      (fun () -> Mux.serve ~share ~sleep:ctx.sleep ~read ~write (call_stream ctx c))
      (fun () ->
        Hashtbl.remove ctx.live_calls id;
        share.calls <- share.calls - 1;
        if share.calls = 0 then Hashtbl.remove ctx.calls owner;
        (* once its streams have ended *)
        let* () = Lwt.pause () in
        Option.iter
          (fun tor ->
            Tor.Client.retire_circuits tor ~user:id;
            Tor.Client.forget_user tor id)
          (tor_now ctx);
        forget_epoch ctx.nyms id;
        Lwt.return_unit)
  end
