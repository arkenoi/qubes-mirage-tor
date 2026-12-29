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
    List.iter (fun x -> Queue.push x t.lru) (List.rev live)

  let touch (t : t) (e : entry) =
    t.tick <- t.tick + 1;
    e.tick <- t.tick;
    e.used <- t.now ();
    Queue.push (t.tick, e) t.lru;
    if Queue.length t.lru > (4 * t.cap) + 64 then compact t

  let remove (t : t) (e : entry) =
    if current t e then begin
      Hashtbl.remove t.by_ip e.ip;
      Hashtbl.remove t.by_name (key e.client e.name);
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

  let rate_ok t client =
    let now = t.now () in
    let tokens, last = Option.value ~default:(burst, now) (Hashtbl.find_opt t.buckets client) in
    let tokens = Float.min burst (tokens +. (Float.max 0. (now -. last) *. rate)) in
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

  let forget_client t client =
    Hashtbl.fold (fun _ e acc -> if Ipaddr.V4.compare e.client client = 0 then e :: acc else acc) t.by_ip []
    |> List.iter (remove t)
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
            else if name = "onion" || String.ends_with ~suffix:".onion" name then
              Error "onion services are not supported (not sent to an exit)"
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
    if n < per_minute then (Hashtbl.replace tbl name (w, n + 1, sup); r.Logs.report src level ~over k msgf)
    else (Hashtbl.replace tbl name (w, n, sup + 1); over (); k ())
  in
  { Logs.report }

(* ---- DNS ---- *)

let dns_answer automap ~client query =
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
          let nxdomain () = reply (`Rcode_error (Dns.Rcode.NXDomain, Dns.Opcode.Query, None)) in
          (match clean_name (Domain_name.to_string name) with
          | None -> nxdomain () (* NUL, ':' and the like: no mapping *)
          | Some sname when sname = "onion" || String.ends_with ~suffix:".onion" sname ->
              (* onion services are not implemented in this prototype *)
              nxdomain ()
          | Some sname -> (
              match qtype with
              | `K (Dns.Rr_map.K Dns.Rr_map.A) -> (
                  match Automap.map automap ~client sname with
                  | Some ip ->
                      let answer = Dns.Name_rr_map.singleton name Dns.Rr_map.A (60l, Ipaddr.V4.Set.singleton ip) in
                      reply (`Answer (answer, Dns.Name_rr_map.empty))
                  | None ->
                      (* too many new names just now: the client retries *)
                      reply (`Rcode_error (Dns.Rcode.ServFail, Dns.Opcode.Query, None)))
              | _ -> reply (`Answer (Dns.Name_rr_map.empty, Dns.Name_rr_map.empty)) (* NODATA, e.g. AAAA *)))
      | _ -> None)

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

let of_tcp flow =
  { Conn.read =
      (fun () ->
        let* r = TT.read flow in
        match r with Ok (`Data b) -> Lwt.return_some (Cstruct.to_string b) | Ok `Eof | Error _ -> Lwt.return_none);
    write =
      (fun s ->
        let* r = TT.write flow (Cstruct.of_string s) in
        match r with Ok () -> Lwt.return_unit | Error _ -> Lwt.fail Conn.Gone);
    (* a FIN once everything is flushed *)
    close = (fun () -> TT.close flow);
    abort = (fun () -> TT.abort flow);
    gone = TT.gone flow }

(* TCP keep-alive for client connections: a client that has been silent
   for 5 minutes is probed, and one that does not answer 5 probes a minute
   apart is gone (a killed qube, a restarted fw-tor): its connection and
   Tor stream are dropped. A live client that just reads slowly answers. *)
let keepalive = { Tcpip.Tcp.Keepalive.after = Duration.of_sec 300; interval = Duration.of_sec 60; probes = 5 }

(* Receive window offered to clients: a client's unread data costs at most
   this much (plus mirage-tcpip's slack) per connection. Uploads go through
   Tor at a few MB/s at best, and a vif's round trip is well under a
   millisecond, so 16 KB is no limit. *)
let rx_window = 16384

let connect_stack term =
  let* tcp = TT.connect term in
  TT.set_rx_window tcp rx_window;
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
   (payload + 256 bytes). *)
let tcp_input ?(admit = fun () -> true) tcp listening ~on_flow ~src ~dst seg =
  if Cstruct.length seg >= 14 then begin
    let seg = Cstruct.sub_copy seg 0 (Cstruct.length seg) in
    let port = Cstruct.BE.get_uint16 seg 2 in
    let flags = Cstruct.get_uint8 seg 13 in
    let syn = flags land 0x02 <> 0 and ack = flags land 0x10 <> 0 in
    if syn && not ack then begin
      if not (admit ()) then Lwt.return_unit
      else begin
        if not (Hashtbl.mem listening port) then begin
          Hashtbl.replace listening port ();
          TT.listen tcp ~port ~keepalive on_flow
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
  id : string; (* in isolation keys, and whose circuits the control port shows *)
  owner : string; (* whose share of every limit it counts against *)
  label : string; (* in the log *)
  virt : Ipaddr.V4.t -> string option; (* the name DNS gave it for a virtual address *)
  call : bool; (* its connections are streams of a call, which cost little: see [socks_flow] and [tor_stream] *)
  mutable over : bool; (* the call has ended: nobody comes back for a circuit *)
}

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
let ready_timeout = 120. (* a call's connections wait this long for Tor to be ready: C tor's SocksTimeout *)

(* What remains of a stream once it is over (the exit's END, or the
   client's EOF: Tor has no half-close) may take this long without any
   progress to reach the client, which then gets a reset. C tor closes such
   a connection after 15 s. While the stream is open a client may pause as
   long as it likes. *)
let drain_timeout = 60.
let drain_check = 10.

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
  abort : unit -> unit;
  since : float;
  mutable socks_pending : bool; (* still in the SOCKS handshake *)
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
  memory : unit -> [ `Ok | `Critical ]; (* the VM's memory (unikernel/memory_pressure.ml) *)
  flows : (int, flow_rec) Hashtbl.t;
  client_flows : (string, int) Hashtbl.t; (* flows per [owner] *)
  mutable next_flow : int;
  syn : bucket;
  client_syn : (Ipaddr.V4.t, bucket) Hashtbl.t; (* each client's share of [syn] *)
  client_gen : (Ipaddr.V4.t, int) Hashtbl.t; (* which attachment of a qube this address is now: see [client_id] *)
  mutable next_gen : int;
  calls : (string, Mux.share) Hashtbl.t; (* qtb.SocksMux calls that are open, per [owner] *)
  mutable next_call : int;
  nyms : (string, int) Hashtbl.t; (* by client [id]: how often it asked for new circuits, see [nym] *)
  control : Control.hub;
  control_port : bool; (* attached qubes may use it too, on port 9051 *)
  mutable log_window : float;
  mutable log_count : int;
  mutable suppressed : int;
}

let make_ctx ?(max_flows = max_flows) ?(memory = fun () -> `Ok) ?(control_port = false) ?mono ~gw ~tor ~now ~sleep () =
  let mono = match mono with Some m -> m | None -> now in
  let control = Control.create_hub () in
  Lwt.on_success tor (fun (t : Tor.Client.t) ->
      t.on_circuit <- (fun what p -> Control.publish control ~id:p.user "CIRC" (fun () -> Control.circuit_line p what)));
  { gw; tor; automap = Automap.create ~now:mono (); now; mono; sleep; n_streams = 0; n_flows = 0; max_flows; memory;
    flows = Hashtbl.create 64; client_flows = Hashtbl.create 7; next_flow = 0;
    syn = { rate = syn_rate; burst = syn_burst; tokens = syn_burst; last = mono () }; client_syn = Hashtbl.create 7;
    client_gen = Hashtbl.create 7; next_gen = 1; calls = Hashtbl.create 7; next_call = 1; nyms = Hashtbl.create 7;
    control; control_port;
    log_window = mono (); log_count = 0; suppressed = 0 }

let max_flows_per_client ctx = ctx.max_flows / client_share

(* A new connection attempt (a SYN without ACK) from [cli] gets in if the
   rate allows, the total and the client's share, and memory is not short.
   Short of memory, the Tor streams whose readers have waited longest give
   up their queued data too. Packets of connections that exist always get
   through: dropping their ACKs, FINs and resets would keep the memory held
   (the old policy dropped every client packet, which latched). [cli] is
   the client's own address: clients.ml drops anything else. *)
let admit_syn ctx ~cli =
  match ctx.memory () with
  | `Critical ->
      Tor.Circuit.shed_to (!Tor.Circuit.max_queued / 4);
      false
  | `Ok ->
      let now = ctx.mono () in
      let mine =
        match Hashtbl.find_opt ctx.client_syn cli with
        | Some b -> b
        | None ->
            let share = float_of_int client_share in
            let b = { rate = syn_rate /. share; burst = syn_burst /. share; tokens = syn_burst /. share; last = now } in
            Hashtbl.replace ctx.client_syn cli b;
            b
      in
      take2 mine ctx.syn now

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

let with_deadline ctx secs p = Lwt.pick [ p; (let* () = ctx.sleep secs in Lwt.fail Deadline) ]

let flows_of ctx owner = Option.value ~default:0 (Hashtbl.find_opt ctx.client_flows owner)

let count_flow ctx owner d =
  let n = flows_of ctx owner + d in
  if n <= 0 then Hashtbl.remove ctx.client_flows owner else Hashtbl.replace ctx.client_flows owner n

(* the flow leaves the table, if it is still there *)
let untrack ctx r =
  if Hashtbl.mem ctx.flows r.fid then begin
    Hashtbl.remove ctx.flows r.fid;
    ctx.n_flows <- ctx.n_flows - 1;
    count_flow ctx r.cli (-1)
  end

(* Every flow is registered under its client until it is gone. Whatever
   [body] does, the flow is aborted when it fails, and the slot is given
   back exactly once. *)
let tracked ?(socks = false) ctx c (conn : Conn.t) body =
  let fid = ctx.next_flow in
  ctx.next_flow <- ctx.next_flow + 1;
  let r = { fid; cli = c.owner; abort = conn.abort; since = ctx.mono (); socks_pending = socks } in
  Hashtbl.replace ctx.flows fid r;
  ctx.n_flows <- ctx.n_flows + 1;
  count_flow ctx c.owner 1;
  Lwt.finalize
    (fun () -> Lwt.catch (fun () -> body r) (fun _ -> conn.abort (); Lwt.return_unit))
    (fun () -> untrack ctx r; Lwt.return_unit)

(* A client is a qube attached here, by its address, and by which
   attachment it is: a qube that comes later with the same address (Qubes
   hands out a deleted qube's address again) is another client, so it never
   gets the circuits or the shares of the one before. [new_client] is
   called when a client's vif comes; until then (and in tests) an address
   is attachment 0. *)
let new_client ctx ip =
  Hashtbl.replace ctx.client_gen ip ctx.next_gen;
  ctx.next_gen <- ctx.next_gen + 1

(* The client's name in isolation keys and as Tor.Client's owner *)
let client_id ctx ip =
  Printf.sprintf "%s#%d" (Ipaddr.V4.to_string ip) (Option.value ~default:0 (Hashtbl.find_opt ctx.client_gen ip))

let qube_client ctx ip =
  let id = client_id ctx ip in
  { id; owner = id; label = Ipaddr.V4.to_string ip; virt = (fun v -> Automap.lookup ctx.automap ~client:ip v); call = false; over = false }

(* A client that is gone takes its flows with it: each is aborted, which
   ends its splice and so its Tor stream (RELAY_END). *)
let drop_client ctx ip =
  let id = client_id ctx ip in
  Hashtbl.remove ctx.client_syn ip;
  Hashtbl.remove ctx.client_gen ip;
  Hashtbl.remove ctx.nyms id;
  Automap.forget_client ctx.automap ip;
  Hashtbl.fold (fun _ r acc -> if r.cli = id then r :: acc else acc) ctx.flows []
  |> List.iter (fun r -> r.abort ());
  Lwt.return_unit

let tor_now ctx = match Lwt.state ctx.tor with Lwt.Return t -> Some t | Lwt.Sleep | Lwt.Fail _ -> None

(* The client's part of an isolation key. It changes when the client asks
   for new circuits (the control port's SIGNAL NEWNYM), so what comes after
   shares no circuit with what was before, not even one that is still being
   built then. *)
let nym ctx c = match Hashtbl.find_opt ctx.nyms c.id with None -> c.id | Some n -> Printf.sprintf "%s~%d" c.id n

let newnym ctx c =
  Hashtbl.replace ctx.nyms c.id (1 + Option.value ~default:0 (Hashtbl.find_opt ctx.nyms c.id));
  Option.iter (fun tor -> Tor.Client.retire_circuits tor ~user:c.id) (tor_now ctx)

(* A Tor stream for [c]; its control connections hear of it. The streams of
   a call are limited as connections only ([max_flows] and Mux.max_streams):
   Tor.Client's limit is for those that hold TCP buffers too. *)
let tor_stream ctx c tor ?keepalive ?flags ?credentials ~(conn : Conn.t) ~isolation ~host ~port () =
  let sid = Tor.Client.random_id () and circ = ref None in
  let tell state =
    Control.publish ctx.control ~id:c.id "STREAM" (fun () ->
        Control.stream_line ~sid ~circ:!circ ~host ~port ~credentials state)
  in
  Lwt.catch
    (fun () ->
      let* s =
        Tor.Client.connect tor ~owner:c.owner ~user:c.id ~counted:(not c.call) ?keepalive ?flags ~isolation ~host ~port
          ~on_attach:(fun p ->
            (* nobody waits for it any more: no further try on another circuit,
               and no use for the one built meanwhile *)
            if Lwt.state conn.gone <> Lwt.Sleep then begin
              if c.over then Tor.Client.retire_circuits tor ~user:c.id;
              raise Conn.Gone
            end;
            circ := Some p;
            tell "SENTCONNECT") ()
      in
      tell "SUCCEEDED";
      let release = s.Tor.Circuit.on_done in
      s.on_done <- Some (fun () -> Option.iter (fun f -> f ()) release; tell "CLOSED");
      Lwt.return (Ok s))
    (fun e -> tell "FAILED"; Lwt.return (Error e))

(* A graceful close if the client lets us within [secs], else a reset. *)
let close_within ctx secs (conn : Conn.t) =
  Lwt.catch (fun () -> with_deadline ctx secs (conn.close ())) (fun _ -> conn.abort (); Lwt.return_unit)

(* Tor has no half-close: whichever side ends first ends the stream, as
   tor's own connection_edge_reached_eof does. A client EOF sends RELAY_END
   at once; what the exit sent before still goes to the client. The exit's
   END lets the queue drain, then the client gets a FIN. A circuit that dies,
   or a client that is gone (reset, timeout, keep-alive), ends the other
   side with a reset. While the stream is open nothing times out (a paused
   download is fine); once it is over, [drain_timeout] without progress
   ends it. [leftover] (what a SOCKS client sent along with its request)
   goes first, as client data under the same watch: with the circuit's
   window used up, its write waits like any other. *)
let splice ?(leftover = "") ctx (conn : Conn.t) s =
  let finished = ref false and last = ref (ctx.mono ()) and client_eof = ref false in
  let over () = !client_eof || (match s.Tor.Circuit.state with `Eof _ | `Failed _ -> true | `Open | `Opening -> false) in
  let rec watchdog () =
    let* () = ctx.sleep drain_check in
    if !finished then Lwt.return_unit
    else if over () && ctx.mono () -. !last > drain_timeout then (conn.abort (); Lwt.return_unit)
    else watchdog ()
  in
  Lwt.async watchdog;
  (* the connection going, for whatever reason, ends the stream *)
  Lwt.async (fun () -> let* () = conn.gone in Tor.Circuit.close s);
  let rec up () =
    let* r = conn.read () in
    match r with
    | Some d -> last := ctx.mono (); let* () = Tor.Circuit.write s d in up ()
    | None -> client_eof := true; Tor.Circuit.close s
  in
  let first () = if leftover = "" then up () else let* () = Tor.Circuit.write s leftover in up () in
  Lwt.async (fun () -> Lwt.catch first (fun _ -> Tor.Circuit.close s));
  let rec down () =
    let* d = Tor.Circuit.read s in
    match d with
    | None -> Lwt.return_unit
    | Some d -> let* () = conn.write d in last := ctx.mono (); down ()
  in
  ctx.n_streams <- ctx.n_streams + 1;
  Lwt.finalize
    (fun () ->
      Lwt.catch
        (fun () ->
          let* () = down () in
          (* over and handed on; the watchdog bounds the wait until it is flushed *)
          conn.close ())
        (fun _ -> conn.abort (); Lwt.return_unit))
    (fun () ->
      finished := true;
      ctx.n_streams <- ctx.n_streams - 1;
      (* the stream's slot is free only now that nothing waits in it *)
      Tor.Circuit.finish s)

let socks_flow ctx c (conn : Conn.t) ~(listener : Socks.listener) ~on_handshake =
  let read () = Lwt.map (Option.map Cstruct.of_string) (conn.read ()) in
  (* the failure reply and a graceful close, each bounded; then a reset *)
  let refuse host port why =
    note ctx (fun f -> f "socks %s -> %S:%d refused: %s" c.label host port why);
    let* () = Lwt.catch (fun () -> with_deadline ctx reply_timeout (conn.write Socks.reply_fail)) (fun _ -> Lwt.return_unit) in
    close_within ctx reply_timeout conn
  in
  let* hs =
    Lwt.catch
      (fun () -> Lwt.map Result.ok (with_deadline ctx socks_timeout (Socks.handshake ~read ~write:conn.write)))
      (fun e -> Lwt.return (Error e))
  in
  match hs with
  | Error e ->
      note ctx (fun f -> f "socks %s: %s" c.label (match e with Deadline -> "handshake timed out" | e -> Printexc.to_string e));
      conn.abort ();
      Lwt.return_unit
  | Ok (auth, host, port, leftover) -> (
      on_handshake ();
      let host =
        (* allow SOCKS clients to use their own virtual addresses too *)
        match Ipaddr.V4.of_string host with
        | Ok ip when Ipaddr.V4.Prefix.mem ip Automap.prefix -> Option.value ~default:host (c.virt ip)
        | _ -> host
      in
      let target = acceptable_host host in
      (* a browser may come before Tor is ready (its call can be what starts
         this qube), so a call's connections wait for it, as with C tor; those
         of attached qubes are refused, and tried again by them *)
      let* tor =
        match tor_now ctx with
        | None when c.call && Result.is_ok target ->
            Lwt.pick
              [ Lwt.map Option.some (Lwt.protected ctx.tor); Lwt.map (fun () -> None) (Lwt.protected conn.gone);
                Lwt.map (fun () -> None) (ctx.sleep ready_timeout) ]
        | t -> Lwt.return t
      in
      match target, tor with
      | Error why, _ -> refuse host port why
      | Ok _, None -> refuse host port "Tor is not ready yet"
      | Ok host, Some tor -> (
          let* r =
            tor_stream ctx c tor ~conn
              ~keepalive:(listener.keep_alive && Socks.has_credentials auth)
              ~flags:(Socks.begin_flags listener) ?credentials:(Socks.credentials auth)
              ~isolation:(Socks.isolation listener ~client:(nym ctx c) ~auth ~host ~dport:port)
              ~host ~port ()
          in
          match r with
          | Error e -> refuse host port (Printexc.to_string e)
          | Ok s ->
              (* after the success reply, a failure ends the stream and the flow, nothing more is written *)
              let* ok =
                Lwt.catch
                  (fun () -> let* () = with_deadline ctx reply_timeout (conn.write Socks.reply_ok) in Lwt.return_true)
                  (fun _ -> Lwt.return_false)
              in
              if not ok then (conn.abort (); Tor.Circuit.finish s)
              else Lwt.catch (fun () -> splice ~leftover ctx conn s) (fun _ -> conn.abort (); Tor.Circuit.finish s)))

let control_flow ctx c conn =
  Control.serve ctx.control ~sleep:ctx.sleep conn
    { Control.id = c.id; tor = (fun () -> tor_now ctx); newnym = (fun () -> newnym ctx c) }

(* The oldest SOCKS handshake that has taken more than a second (an honest
   one takes milliseconds), of [cli] if given. *)
let stale_handshake ?cli ctx now =
  Hashtbl.fold
    (fun _ r acc ->
      if r.socks_pending && now -. r.since > 1. && match cli with None -> true | Some c -> c = r.cli then
        match acc with Some o when o.since <= r.since -> acc | _ -> Some r
      else acc)
    ctx.flows None

(* Room for a new connection of [cli]. With the client at its share, one of
   its own stale SOCKS handshakes makes room; with the table full, anyone's.
   Under the SYN rate the table does not fill otherwise: open streams are
   capped (Tor.Client.max_streams) and every other phase ends on its own. *)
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

let refuse_full ctx c (conn : Conn.t) =
  note ctx (fun f -> f "%s: too many open connections, refusing one" c.label);
  conn.abort ();
  Lwt.return_unit

let socks_service ctx c conn ~listener =
  tracked ~socks:true ctx c conn (fun r ->
      socks_flow ctx c conn ~listener ~on_handshake:(fun () -> r.socks_pending <- false))

(* torrc parity: TransPort ... IsolateClientAddr IsolateDestPort *)
let transparent ctx c conn ~dst_ip ~dst_port =
  match tor_now ctx with
  | None ->
      (* not parked until Tor is ready: refused now (a reset), the client retries *)
      conn.Conn.abort ();
      Lwt.return_unit
  | Some tor ->
      tracked ctx c conn (fun _ ->
          let host =
            if Ipaddr.V4.Prefix.mem dst_ip Automap.prefix then
              match c.virt dst_ip with Some name -> acceptable_host name | None -> Error "unmapped virtual address"
            else if internal_ip4 dst_ip then Error "internal address"
            else Ok (Ipaddr.V4.to_string dst_ip)
          in
          match host with
          | Error why ->
              note ctx (fun f -> f "%s -> %a:%d refused: %s" c.label Ipaddr.V4.pp dst_ip dst_port why);
              conn.abort ();
              Lwt.return_unit
          | Ok host -> (
              let isolation = Printf.sprintf "%s/%d" (nym ctx c) dst_port in
              let* r = tor_stream ctx c tor ~conn ~isolation ~host ~port:dst_port () in
              match r with
              | Error e ->
                  note ctx (fun f -> f "%s -> %S:%d failed: %s" c.label host dst_port (Printexc.to_string e));
                  conn.abort ();
                  Lwt.return_unit
              | Ok s ->
                  Log.debug (fun f -> f "%s -> %S:%d" c.label host dst_port);
                  splice ctx conn s))

(* What clients.ml does with each TCP connection of an attached qube. *)
let on_flow ctx flow =
  let dst_ip, dst_port = TT.src flow in
  let cli_ip, _ = TT.dst flow in
  let c = qube_client ctx cli_ip and conn = of_tcp flow in
  let ours = ip_eq dst_ip ctx.gw || ip_eq dst_ip Socks.whonix_gateway in
  if not (make_room ctx ~cli:c.owner) then refuse_full ctx c conn
  else if ours && ctx.control_port && dst_port = Control.port then tracked ctx c conn (fun _ -> control_flow ctx c conn)
  else
    match if ours then Socks.listener dst_port else None with
    | Some listener -> socks_service ctx c conn ~listener
    | None -> transparent ctx c conn ~dst_ip ~dst_port

(* ---- qtb.SocksMux ---- *)

(* A browser in a qube that has no network: one qrexec call carries all its
   connections (mux.ml). Each call is a client of its own, so two browsers
   of one qube never share a circuit. For the limits, all calls of a qube
   are one client, like the qubes behind a firewall. *)
let max_calls = 64
let max_calls_per_qube = max_calls / client_share

(* A stream of a call is a SOCKS connection, or, if it begins with a
   letter, one to the control port: nothing has to be agreed on with the
   browser's side, and what the control port tells is about this call. *)
let call_stream ctx c conn =
  if not (make_room ctx ~cli:c.owner) then refuse_full ctx c conn
  else
    tracked ~socks:true ctx c conn (fun r ->
        let* first = with_deadline ctx socks_timeout (conn.Conn.read ()) in
        match first with
        | None -> conn.abort (); Lwt.return_unit
        | Some d -> (
            let conn = Conn.unread d conn and on_handshake () = r.socks_pending <- false in
            match d.[0] with
            | 'A' .. 'Z' | 'a' .. 'z' -> on_handshake (); control_flow ctx c conn
            | _ -> socks_flow ctx c conn ~listener:Socks.mux ~on_handshake))

(* One call of [qube], until it ends. *)
let serve_call ctx ~qube ~read ~write =
  let owner = "qube " ^ qube in
  let share = match Hashtbl.find_opt ctx.calls owner with Some s -> s | None -> Mux.new_share () in
  let all = Hashtbl.fold (fun _ (s : Mux.share) n -> n + s.calls) ctx.calls 0 in
  if share.calls >= max_calls_per_qube || all >= max_calls then Lwt.return (Error "too many calls")
  else begin
    let n = ctx.next_call in
    ctx.next_call <- n + 1;
    share.calls <- share.calls + 1;
    Hashtbl.replace ctx.calls owner share;
    let id = Printf.sprintf "%s/%d" owner n in
    let c = { id; owner; label = Printf.sprintf "%s (call %d)" qube n; virt = (fun _ -> None); call = true; over = false } in
    Lwt.finalize
      (fun () -> Mux.serve ~share ~sleep:ctx.sleep ~read ~write (call_stream ctx c))
      (fun () ->
        share.calls <- share.calls - 1;
        if share.calls = 0 then Hashtbl.remove ctx.calls owner;
        c.over <- true;
        (* once its streams have ended *)
        let* () = Lwt.pause () in
        Option.iter (fun tor -> Tor.Client.retire_circuits tor ~user:id) (tor_now ctx);
        Hashtbl.remove ctx.nyms id;
        Lwt.return_unit)
  end
