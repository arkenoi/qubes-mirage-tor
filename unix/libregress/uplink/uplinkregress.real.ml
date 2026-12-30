(* The uplink's code of the image (unikernel/uplink.ml: its Ethernet layer
   Eth, connect, listen, teardown), run on unix. Below it is the patched
   mirage-net-xen's netfront, above it the patched tcpip's ARP, IPv4 and TCP,
   as in the image; at the other end of the netfront's rings a netvm played
   here (Xr_netvm), which reads what the uplink sends as Linux's netback
   does, sends it on to a relay, a second MirageOS stack, cutting an
   aggregated frame where its descriptor says, and merges what comes back.
   Sending aggregated frames is turned on by this code (--uplink-tx-gso: the
   netfront told before it connects, the two set_tso, the way past the
   Ethernet layer's limit); the libraries' own checks (../xen, ../../regress)
   make those calls themselves.

   The uplinks are made one after another in one process, as when the netvm
   is replaced, and the option can differ, which it cannot in the image.

   What the uplink asks of xenstore it asks of one in memory, where the
   netvm's backend is played as Linux's netback behaves (Xr_dom0). The cases
   after those run serve, which makes a new uplink when the netvm goes; its
   time runs 60 times as fast there (Xr_clock). The last cases run the
   client side (clients.ml, dao.ml) over the netback, dom0 and the client
   qubes played the same way.

   Not run here: TLS (connect_tls).

     uplinkregress.exe [CASE...]     all of them, or those named *)

open Lwt.Syntax
open Xr_netvm
module Uplink = Uplink_unix.Uplink

(* what went wrong in the case that runs: how much, and the first of it *)
let n_wrong = ref 0
let wrong = ref []
let bad fmt = Printf.ksprintf (fun m -> incr n_wrong; if !n_wrong <= 4 then wrong := m :: !wrong) fmt

(* ---------- frames ---------- *)

let link = 1514 (* a frame of the link's 1,500-byte MTU *)
let mss = 1460
let max_frame = 65535 (* the longest aggregated one (max_tx_aggregated in the net-xen patch) *)
let our_mac = Macaddr.of_string_exn "00:16:3e:00:00:01" (* Xr_dom0's *)
let netvm_mac = Macaddr.of_string_exn "fe:ff:ff:ff:ff:ff"
let relay_mac = Macaddr.of_string_exn "00:16:3e:00:00:77"
let ip = Ipaddr.V4.of_string_exn
let our_ip = ip "10.137.0.10" and netvm_ip = ip "10.137.0.1"
let relay_ip = ip "192.0.2.7" and relay_gateway = ip "192.0.2.1"
let port = 9001

let ethernet ~src ~dst ty payload =
  let b = Buffer.create (14 + String.length payload) in
  Buffer.add_string b (Macaddr.to_octets dst);
  Buffer.add_string b (Macaddr.to_octets src);
  Buffer.add_uint16_be b ty;
  Buffer.add_string b payload;
  Buffer.contents b

(* The answer to an ARP request: whatever it asks for is at the netvm. None
   for an announcement, which asks for the asker's own address. *)
let arp_reply f =
  let mac = String.sub f 22 6 and from = String.sub f 28 4 and asked = String.sub f 38 4 in
  if be16 f 20 <> 1 || from = asked then None
  else
    Some
      (ethernet ~src:netvm_mac ~dst:(Macaddr.of_octets_exn mac) 0x0806
         (String.sub f 14 6 ^ "\000\002" ^ Macaddr.to_octets netvm_mac ^ asked ^ mac ^ from))

(* where a TCPv4 frame's TCP header starts, and its data *)
let tcp_at f = 14 + ((Char.code f.[14] land 15) * 4)
let data_at f = tcp_at f + ((Char.code f.[tcp_at f + 12] lsr 4) * 4)
let data f = String.length f - data_at f
let flags f = Char.code f.[tcp_at f + 13]
let fin = 1 and psh = 8 and ack = 16

(* a TCPv4 frame's IPv4 length and its two checksums, as the frame now is *)
let seal b =
  let n = Bytes.length b and tcp = tcp_at (Bytes.to_string b) in
  let put o v = Bytes.set_uint16_be b o (v land 0xffff) in
  put 16 (n - 14); put 24 0; put (tcp + 16) 0;
  let s = Bytes.to_string b in
  put 24 (lnot (sum16 s 14 (tcp - 14)));
  put (tcp + 16) (lnot (sum16 ~init:(sum16 s 26 8 + 6 + (n - tcp)) s tcp (n - tcp)));
  Bytes.to_string b

(* [f] as TSO cuts it (net/ipv4/tcp_offload.c, tcp_gso_segment): segments of
   [size] bytes, each with its sequence number and IPv4 id; FIN and PSH stay
   on the last *)
let cut f size =
  let tcp = tcp_at f and d = data_at f and n = data f in
  if n <= size then [ f ]
  else
    List.init ((n + size - 1) / size) (fun k ->
        let off = k * size in
        let len = min size (n - off) in
        let b = Bytes.of_string (String.sub f 0 d ^ String.sub f (d + off) len) in
        Bytes.set_uint16_be b 18 ((be16 f 18 + k) land 0xffff);
        Bytes.set_int32_be b (tcp + 4) (Int32.add (String.get_int32_be f (tcp + 4)) (Int32.of_int off));
        if off + len < n then Bytes.set_uint8 b (tcp + 13) (flags f land lnot (fin lor psh));
        seal b)

(* Frames to the uplink as the netvm's GRO leaves them, each with the size
   of its segments: a run of data merged while each goes on where the last
   ended, with the same acknowledgement and window, up to a segment shorter
   than the first. PSH does not end a run, as it does in GRO: the relay's
   stack marks it on every segment. *)
let rec merge = function
  | [] -> []
  | f :: rest when be16 f 12 <> 0x0800 || data f = 0 || flags f land lnot psh <> ack -> (f, mss) :: merge rest
  | f :: rest ->
      let tcp = tcp_at f and d = data_at f and size = data f in
      let seq g = String.get_int32_be g (tcp + 4) in
      let same g o n = String.sub g o n = String.sub f o n in
      let rec take got len = function
        | g :: rest
          when be16 g 12 = 0x0800 && tcp_at g = tcp && data_at g = d && same g 26 (tcp + 4 - 26) && same g (tcp + 8) 4
               && same g (tcp + 14) 2
               && flags g land lnot psh = ack
               && data g > 0 && data g <= size
               && Int32.equal (seq g) (Int32.add (seq f) (Int32.of_int len))
               && d + len + data g <= 65535 + 14 ->
            let len = len + data g in
            if data g < size then (g :: got, rest) else take (g :: got) len rest
        | rest -> (got, rest)
      in
      let got, rest = take [ f ] size rest in
      (match got with
       | [ _ ] -> (f, size)
       | last :: _ ->
           let b = Bytes.of_string (String.concat "" (String.sub f 0 d :: List.rev_map (fun g -> String.sub g d (data g)) got)) in
           Bytes.set_uint8 b (tcp + 13) (flags last);
           (seal b, size)
       | [] -> assert false)
      :: merge rest

(* a TCPv4 packet, without its Ethernet header, of [size] bytes in all *)
let packet size =
  let b = Bytes.init (14 + size) (fun i -> Char.unsafe_chr (i * 7 land 255)) in
  Bytes.blit_string "\x08\x00\x45\x00\x00\x00\x12\x34\x40\x00\x26\x06\x00\x00" 0 b 12 14;
  Bytes.blit_string (Ipaddr.V4.to_octets our_ip ^ Ipaddr.V4.to_octets relay_ip) 0 b 26 8;
  Bytes.set_uint16_be b 46 0x5010;
  let s = seal b in
  String.sub s 14 size

(* ---------- the relay ---------- *)

(* a wire to the netvm, of [mtu] bytes a packet *)
module Wire = struct
  type error = Mirage_net.Net.error

  let pp_error = Mirage_net.Net.pp_error

  type t = { mtu : int; out : string -> unit; mutable rx : Cstruct.t -> unit Lwt.t; stats : Mirage_net.stats }

  let connect mtu out = { mtu; out; rx = (fun _ -> Lwt.return_unit); stats = Mirage_net.Stats.create () }
  let disconnect _ = Lwt.return_unit

  let write t ~size fill =
    let b = Cstruct.create size in
    let n = fill b in
    t.out (Cstruct.to_string b ~len:n);
    Lwt.return (Ok ())

  let listen t ~header_size:_ f = t.rx <- f; fst (Lwt.wait ())
  let mac _ = relay_mac
  let mtu t = t.mtu
  let get_stats_counters t = t.stats
  let reset_stats_counters t = Mirage_net.Stats.reset t.stats
end

module RE = Ethernet.Make (Wire)
module RA = Arp.Make (RE)
module RI = Static_ipv4.Make (RE) (RA)
module RT = Tcp.Flow.Make (RI)

let relay wire on_connection =
  let* eth = RE.connect wire in
  let* arp = RA.connect eth in
  let* ip = RI.connect ~cidr:(Ipaddr.V4.Prefix.make 24 relay_ip) ~gateway:relay_gateway eth arp in
  let* tcp = RT.connect ip in
  RT.listen tcp ~port on_connection;
  let noop ~src:_ ~dst:_ _ = Lwt.return_unit in
  Lwt.async (fun () ->
      Wire.listen wire ~header_size:14
        (RE.input eth ~arpv4:(RA.input arp)
           ~ipv4:(RI.input ip ~tcp:(RT.input tcp) ~udp:noop ~default:(fun ~proto:_ -> noop))
           ~ipv6:(fun _ -> Lwt.return_unit)));
  Lwt.return tcp

(* ---------- the netvm between them ---------- *)

type between = {
  rx : netvm;
  tx : linuxtx;
  wire : Wire.t;
  up : (string * int) Queue.t; (* frames for the uplink, and their segments' size, not written yet *)
  from_relay : string Queue.t;
  mutable sent : int; (* TCP frames the uplink sent *)
  mutable long : int; (* of them longer than the link *)
  mutable longest : int;
  mutable got : int; (* TCP frames written to the uplink *)
  mutable got_long : int;
  mutable stop : bool;
}

let to_relay v f = Lwt.async (fun () -> v.wire.Wire.rx (Cstruct.of_string f))

(* A frame the uplink sent: from its address, a TCP packet's lengths and
   checksums right; longer than the link only with a descriptor, whose size
   is the link's MSS, and don't-fragment set. Sent on to the relay, cut. *)
let from_uplink v (frame, gso, _) =
  let f = Cstruct.to_string frame in
  let n = String.length f in
  if String.sub f 6 6 <> Macaddr.to_octets our_mac then bad "a frame of %d bytes not from the uplink's MAC" n;
  match be16 f 12 with
  | 0x0806 -> Option.iter (fun r -> Queue.push (r, mss) v.up) (arp_reply f)
  | 0x0800 ->
      v.sent <- v.sent + 1;
      if n > link then v.long <- v.long + 1;
      v.longest <- max v.longest n;
      if String.sub f 0 6 <> Macaddr.to_octets netvm_mac then bad "a frame of %d bytes not to the netvm's MAC" n;
      if n > link && be16 f 20 <> 0x4000 then bad "a frame of %d bytes that may be fragmented" n;
      (match gso with
       | None when n <= link -> ()
       | Some size when n > link && size = mss -> ()
       | _ -> bad "a frame of %d bytes with %s" n (match gso with None -> "no descriptor" | Some s -> Printf.sprintf "a descriptor of %d" s));
      if not (ipv4_tcp_ok f) then bad "a frame of %d bytes with a wrong IPv4 or TCP length or checksum" n
      else
        List.iter
          (fun s ->
            let n = String.length s - 14 in
            if n > v.wire.Wire.mtu then bad "a packet of %d bytes for the relay's link of %d" n v.wire.Wire.mtu
            else to_relay v (ethernet ~src:netvm_mac ~dst:relay_mac 0x0800 (String.sub s 14 n)))
          (match gso with Some size -> cut f size | None -> [ f ])
  | ty -> bad "a frame of type %04x" ty

let drain q = let l = List.of_seq (Queue.to_seq q) in Queue.clear q; l

(* A turn of the netvm a millisecond: what the relay sent since the last,
   merged and written to the uplink as its requests allow; what the uplink
   published since, read, answered and sent on. What the uplink writes
   between two turns waits for the congestion window: TCP makes aggregated
   segments of what waits. *)
let rec turns v =
  if v.stop then Lwt.return_unit
  else begin
    let arp, ipv4 = List.partition (fun f -> be16 f 12 = 0x0806) (drain v.from_relay) in
    List.iter (fun f -> Option.iter (to_relay v) (arp_reply f)) arp;
    let ours = List.map (fun f -> ethernet ~src:netvm_mac ~dst:our_mac 0x0800 (String.sub f 14 (String.length f - 14))) ipv4 in
    List.iter (fun f -> Queue.push f v.up) (merge ours);
    let rec write wrote =
      match Queue.peek_opt v.up with
      | Some (f, mss) when send ~push_it:false ~mss v.rx (Cstruct.of_string f) ->
          ignore (Queue.pop v.up);
          if be16 f 12 = 0x0800 then v.got <- v.got + 1;
          if String.length f > link then v.got_long <- v.got_long + 1;
          write true
      | _ -> if wrote then push v.rx
    in
    write false;
    linux_tx_poll v.tx;
    let frames = List.rev v.tx.frames in
    v.tx.frames <- [];
    List.iter (from_uplink v) frames;
    let* () = Lwt_unix.sleep 0.001 in
    turns v
  end

(* ---------- the cases ---------- *)

let byte seed i = Char.unsafe_chr (((i * 7) + (i lsr 9) + seed) land 0xff)

let write_all what seed total write =
  let rec go off =
    if off >= total then Lwt.return_unit
    else
      let n = min 30_000 (total - off) in
      let* r = write (Cstruct.of_string (String.init n (fun i -> byte seed (off + i)))) in
      match r with Ok () -> go (off + n) | Error _ -> bad "%s: a write failed at %d" what off; Lwt.return_unit
  in
  go 0

(* [total] bytes read, each what [seed] says *)
let read_all what seed total read =
  let rec go off =
    if off >= total then Lwt.return_unit
    else
      let* r = read () in
      match r with
      | Ok (`Data b) ->
          let wrong_at = ref (-1) in
          for i = Cstruct.length b - 1 downto 0 do if Cstruct.get_char b i <> byte seed (off + i) then wrong_at := off + i done;
          if !wrong_at >= 0 then bad "%s: byte %d wrong" what !wrong_at;
          go (off + Cstruct.length b)
      | Ok `Eof -> bad "%s: ended at %d of %d" what off total; Lwt.return_unit
      | Error _ -> bad "%s: failed at %d of %d" what off total; Lwt.return_unit
  in
  go 0

let up_bytes = 2_000_000
let down_bytes = 1_000_000

(* What the uplink's Ethernet layer takes: a TCPv4 packet as long as the
   netfront takes, whole on the ring behind the header asked for, and not a
   byte more. Before anything else is sent: the rings are read here. *)
let ethernet_limit (t : Uplink.t) tx ~longest =
  let src = Macaddr.of_string_exn "02:00:00:00:00:05" in
  let write size =
    let p = packet size in
    let* r = Uplink.Eth.write t.eth ~src netvm_mac `IPv4 ~size (fun b -> Cstruct.blit_from_string p 0 b 0 size; size) in
    let* () = Lwt_unix.sleep 0.001 in
    linux_tx_poll tx;
    let got = List.filter (fun (f, _, _) -> Cstruct.BE.get_uint16 f 12 = 0x0800) tx.frames in
    tx.frames <- [];
    Lwt.return (p, r, got)
  in
  let* p, r, got = write (longest - 14) in
  (match (r, got) with
   | Ok (), [ (f, gso, _) ]
     when Cstruct.to_string f = ethernet ~src ~dst:netvm_mac 0x0800 p && gso = (if longest > link then Some mss else None) ->
       ()
   | Ok (), _ -> bad "Eth.write: a packet of %d bytes Ok, but not what the netvm got (%d frames)" (longest - 14) (List.length got)
   | Error e, _ -> bad "Eth.write: a packet of %d bytes refused: %s" (longest - 14) (Fmt.str "%a" Uplink.Eth.pp_error e));
  let* _, r, got = write (longest - 13) in
  (match (r, got) with
   | Error `Exceeds_mtu, [] -> ()
   | Error e, _ -> bad "Eth.write: a packet of %d bytes: %s, not Exceeds_mtu" (longest - 13) (Fmt.str "%a" Uplink.Eth.pp_error e)
   | Ok (), _ -> bad "Eth.write: a packet of %d bytes Ok" (longest - 13));
  Lwt.return_unit

(* A connection to the relay, made as connect_tls makes one, but for the
   TLS; 2 MB up on it, then 1 MB down, both ends' bytes checked; the relay
   taken down after *)
let transfers (t : Uplink.t) wire =
  let relay_flow = ref None and relay_end, relay_ended = Lwt.wait () in
  let* rtcp =
    relay wire (fun flow ->
        relay_flow := Some flow;
        let* () = read_all "upload" 1 up_bytes (fun () -> RT.read flow) in
        let* () = write_all "download" 2 down_bytes (RT.write flow) in
        let* () = RT.close flow in
        Lwt.wakeup_later relay_ended ();
        Lwt.return_unit)
  in
  let run () =
    let* c =
      Uplink_unix.Relink.connect t.flows
        ~deadline:(fun () -> Lwt_unix.sleep 10.)
        ~tcp_connect:(fun () -> Lwt.map (Result.map_error (Fmt.str "%a" Uplink.T.pp_error)) (Uplink.T.create_connection t.tcp (relay_ip, port)))
        ~tls:(fun flow -> Lwt.return (Ok flow))
        ~abort:Uplink.T.abort
        ~ready:(fun ~forget flow _ -> (flow, forget))
    in
    match c with
    | Error e -> bad "no connection: %s" e; Lwt.return_unit
    | Ok (flow, forget) ->
        let* () = write_all "upload" 1 up_bytes (Uplink.T.write flow) in
        let* () = read_all "download" 2 down_bytes (fun () -> Uplink.T.read flow) in
        let* () = Uplink.T.close flow in
        forget ();
        let* () = relay_end in
        (* the last acknowledgements *)
        Lwt_unix.sleep 0.05
  in
  let late () =
    let* () = Lwt_unix.sleep 30. in
    bad "not done after 30 s";
    Option.iter RT.abort !relay_flow;
    Lwt.return_unit
  in
  let* () = Lwt.pick [ run (); late () ] in
  RT.disconnect rtcp

let network = { Uplink_unix.Dao.from_cmdline = false; netvm_ip; our_ip; dns = netvm_ip; dns2 = netvm_ip }

(* An uplink made with the option [on] or not, to a netvm whose backend
   [takes] aggregated frames or not: the Ethernet layer's limit; the two
   transfers, with a relay whose link carries [relay_mtu] bytes; the uplink
   taken down. Aggregated frames go out only with the option on, to a netvm
   that takes them, on a connection whose MSS is the link's; each is checked
   (from_uplink). No warning, no exception, nothing netback calls fatal or
   drops, no frame the uplink drops; every page back after. *)
let uplink name ~on ~takes ~relay_mtu () =
  let u = Xr_dom0.attach ~gso:takes 1 in
  Xr_dom0.start u;
  Uplink.tx_gso := on;
  let told0 = Mirage_net_xen.Netif.tx_aggregated () in
  let* t = Uplink.connect (0, u.back) network in
  let conf = Option.get u.conf in
  let longest = if on && takes then max_frame else link in
  let from_relay = Queue.create () in
  let wire = Wire.connect relay_mtu (fun f -> Queue.push f from_relay) in
  let v =
    { rx = netvm conf; tx = linuxtx (txvm conf); wire; up = Queue.create (); from_relay;
      sent = 0; long = 0; longest = 0; got = 0; got_long = 0; stop = false }
  in
  let listening = ref Lwt.return_unit in
  let t0 = Unix.gettimeofday () in
  let* () =
    Lwt.finalize
      (fun () ->
        let* () = ethernet_limit t v.tx ~longest in
        listening := Uplink.listen t;
        Lwt.async (fun () -> turns v);
        let* () = transfers t wire in
        if Lwt.state !listening <> Lwt.Sleep then bad "listen ended";
        Lwt.return_unit)
      (fun () ->
        v.stop <- true;
        Lwt.cancel !listening;
        Uplink.teardown t)
  in
  let took = Unix.gettimeofday () -. t0 in
  (* the turn under way *)
  let* () = Lwt_unix.sleep 0.01 in
  let told = Mirage_net_xen.Netif.tx_aggregated () - told0 and long = v.long + if longest > link then 1 (* ethernet_limit's *) else 0 in
  if told <> long then bad "the netfront counts %d aggregated frames, the netvm got %d" told long;
  (match (on && takes && relay_mtu = 1500, v.long) with
   | true, n when n < 20 -> bad "%d frames longer than the link, of %d" n v.sent
   | false, n when n > 0 -> bad "%d frames longer than the link, where there must be none" n
   | _ -> ());
  if v.got_long < 20 || not t.big_seen then
    bad "%d of %d frames to the uplink aggregated, %sseen by it" v.got_long v.got (if t.big_seen then "" else "not ");
  if v.tx.fatal <> [] || v.tx.dropped > 0 || v.tx.over_mtu > 0 || v.tx.most_slots > 17 then
    bad "netback: %s, %d dropped, %d longer than the link without a descriptor, %d slots at most" (verdict v.tx) v.tx.dropped v.tx.over_mtu
      v.tx.most_slots;
  if Uplink.dropped t <> "" then bad "frames the uplink dropped: %s" (Uplink.dropped t);
  if Uplink.gate.held <> 0 then bad "%d bytes of frames still in flight" Uplink.gate.held;
  let left = Hashtbl.length Xg.Export.granted in
  if left > 0 then bad "%d pages still granted" left;
  Xr_dom0.detach u;
  Lwt.return
    (Printf.sprintf
       "%s: Ethernet takes %d bytes; %d KB up: %d frames, %d of them aggregated, the longest %d bytes; %d KB down: %d frames, %d aggregated; %.1f s"
       name (longest - 14) (up_bytes / 1000) v.sent v.long v.longest (down_bytes / 1000) v.got v.got_long took)

(* ---------- serve ---------- *)

(* the warnings of a case that expects some; None: a warning is a fault *)
let expected : string list option ref = ref None

let has part s =
  let n = String.length part in
  let rec at i = i + n <= String.length s && (String.sub s i n = part || at (i + 1)) in
  at 0

let until ?(for_ = 10.) what p =
  let stop = Unix.gettimeofday () +. for_ in
  let rec look () =
    if p () then Lwt.return_unit
    else if Unix.gettimeofday () > stop then (bad "after %.0f s still not: %s" for_ what; Lwt.return_unit)
    else Lwt.bind (Lwt_unix.sleep 0.005) look
  in
  look ()

let db () =
  Uplink_unix.Qubes.DB.make
    (("/qubes-ip", Ipaddr.V4.to_string our_ip)
     :: List.map (fun k -> (k, Ipaddr.V4.to_string netvm_ip)) [ "/qubes-gateway"; "/qubes-primary-dns"; "/qubes-secondary-dns" ])

(* the warnings [f ()] logs *)
let warned f =
  expected := Some [];
  let* () = f () in
  let lines = List.rev (Option.get !expected) in
  expected := None;
  Lwt.return lines

(* The uplink made and served as the image does it, its clock 60 times as
   fast, while [f holder] runs; taken down after it. The warnings logged. *)
let served ?(tx_gso = false) f =
  Xr_clock.set_speed 60.;
  expected := Some [];
  Uplink.tx_gso := tx_gso;
  let holder = Uplink.holder () in
  let db = db () in
  let serving = Lwt.bind (Uplink.attach db) (Uplink.serve holder db ~on_change:ignore) in
  let* () = f holder in
  let lines = List.rev (Option.get !expected) in
  if Lwt.state serving <> Lwt.Sleep then bad "serve ended";
  (* serve takes a cancel for the end of that uplink, or of that attempt;
     it ends itself with one that comes while it waits for the next *)
  let rec stop () =
    if Lwt.state serving <> Lwt.Sleep then Lwt.return_unit
    else begin
      Lwt.cancel serving;
      Lwt.bind (Lwt_unix.sleep 0.002) stop
    end
  in
  let* () = stop () in
  let left = Hashtbl.length Xg.Export.granted in
  if left > 0 then bad "%d pages still granted" left;
  Xr_clock.set_speed 1.;
  expected := None;
  Lwt.return lines

(* A netvm that answers every transmit request with an error, or, with
   [but], takes one in [but]. Something is sent all the time (the ARP
   requests of connections to a relay that never come about). *)
let answered_with_errors ?but what () =
  let u = Xr_dom0.attach 1 in
  Xr_dom0.start u;
  let answered = ref 0 and stop = ref false in
  let rec netvm conf v =
    if !stop then Lwt.return_unit
    else
      let conf, v =
        match u.Xr_dom0.conf with
        | Some c when Some c <> conf || v = None -> (Some c, Some (txvm c))
        | _ -> (conf, v)
      in
      (match v with
       | Some v when Hashtbl.length Xg.Export.granted > 0 && Uplink_unix.Netif.held_after_disconnect () = 0 ->
           take_tx v;
           Queue.iter
             (fun ((r : Mirage_net_xen.TX.Request.t), _) ->
               incr answered;
               let ok = match but with Some n -> !answered mod n = 0 | None -> false in
               tx_answer v ~id:r.id (if ok then Mirage_net_xen.TX.Response.OKAY else ERROR))
             v.treqs;
           Queue.clear v.treqs;
           tx_push v
       | _ -> ());
      let* () = Lwt_unix.sleep 0.002 in
      netvm conf v
  in
  Lwt.async (fun () -> netvm None None);
  let minutes = ref 0. and rebuilt = ref 0 in
  let* lines =
    served (fun holder ->
        let t0 = Xr_clock.now () in
        let rec talk () =
          if !stop then Lwt.return_unit
          else begin
            (match holder.current with
             | Some t ->
                 Lwt.async (fun () ->
                     Lwt.catch
                       (fun () -> Lwt.map ignore (Uplink.Eth.write t.eth netvm_mac `IPv4 ~size:100 (fun b -> Cstruct.memset b 0; 100)))
                       (fun _ -> Lwt.return_unit))
             | None -> ());
            let* () = Lwt_unix.sleep 0.02 in
            talk ()
          end
        in
        Lwt.async talk;
        let* () = Lwt_unix.sleep 5.5 in
        stop := true;
        minutes := (Xr_clock.now () -. t0) /. 60.;
        rebuilt := u.Xr_dom0.connects - 1;
        Lwt.return_unit)
  in
  Xr_dom0.detach u;
  let minutes = !minutes and rebuilt = !rebuilt in
  let lost = List.length (List.filter (has "the netvm refused every frame") lines) in
  let others = List.filter (fun l -> not (has "the netvm refused every frame" l || has "refused a frame" l)) lines in
  let most = int_of_float minutes in
  (match but with
   | None -> if rebuilt < 3 || rebuilt > most || lost <> rebuilt then bad "rebuilt %d times in %.1f minutes, %d lines that say so" rebuilt minutes lost
   | Some _ -> if rebuilt <> 0 || lost <> 0 then bad "rebuilt %d times, though the netvm takes frames: %s" rebuilt (String.concat " | " lines));
  if others <> [] then bad "other warnings: %s" (String.concat " | " others);
  Lwt.return (Printf.sprintf "%s: %d requests answered in %.1f minutes, the uplink rebuilt %d times, %d warnings" what !answered minutes rebuilt (List.length lines))

(* The netvm is started again: its domain gone, and after 30 s another in
   its place, whose backend is ready at once. *)
let restarted what () =
  let u1 = Xr_dom0.attach ~gso:true 1 in
  Xr_dom0.start u1;
  let on = ref None in
  let u2 = ref None in
  let* lines =
    served ~tx_gso:true (fun holder ->
        let longest () = match holder.current with Some t -> Uplink_unix.Netif.max_frame_size t.net | None -> 0 in
        let* () = Lwt_unix.sleep 1.1 in
        if longest () <> max_frame then bad "the first uplink's longest frame: %d bytes" (longest ());
        Xr_dom0.netvm_gone u1;
        let* () = until "the uplink given up" (fun () -> holder.current = None) in
        let* () = Lwt_unix.sleep 0.5 in
        Xr_dom0.detach u1;
        let u = Xr_dom0.attach ~gso:true 2 in
        u2 := Some u;
        Xr_dom0.start u;
        let t0 = Xr_clock.now () in
        let* () = until "an uplink on the new netvm" (fun () -> holder.current <> None) in
        on := Some (Xr_clock.now () -. t0, longest ());
        Lwt.return_unit)
  in
  Option.iter Xr_dom0.detach !u2;
  let after, longest = Option.value ~default:(-1., 0) !on in
  if longest <> max_frame then bad "the new uplink's longest frame: %d bytes" longest;
  Lwt.return (Printf.sprintf "%s: the uplink up %.0f s after the new netvm, frames of up to %d bytes; warnings: %s" what after longest (String.concat " | " lines))

let sleep s = Lwt_unix.sleep (s /. 60.) (* seconds of the uplink's clock *)

(* The uplink on the vif [u] within [for_] seconds of its clock, and it has
   read what the netvm can do *)
let up_on what (holder : Uplink.holder) (u : Xr_dom0.uplink) ~for_ =
  let t0 = Xr_clock.now () in
  let on () = match holder.current with Some t -> t.backend = u.back | None -> false in
  let* () = until ("an uplink on " ^ what) (fun () -> on () || Xr_clock.now () -. t0 > 4. *. for_) in
  let took = Xr_clock.now () -. t0 in
  if not (on ()) || took > for_ then bad "%s: no uplink %.0f s after the netvm was ready" what took;
  (match holder.current with
   | Some t when Uplink_unix.Netif.max_frame_size t.net <> max_frame ->
       bad "%s: takes aggregated frames, but the uplink's longest is %d bytes" what (Uplink_unix.Netif.max_frame_size t.net)
   | _ -> ());
  Lwt.return_unit

(* As dom0 and Linux do it: the vif is made first, and the netvm's backend
   writes what it can do some time after, both as we start and as the netvm
   is started again. One that does not come that far is waited for with a
   line in the log. *)
let late_netvm what () =
  let last = ref None in
  let vif netvm = let u = Xr_dom0.attach ~gso:true netvm in last := Some u; u in
  let u1 = vif 1 in
  let* lines =
    served ~tx_gso:true (fun holder ->
        let* () = sleep 5. in
        if holder.Uplink.current <> None then bad "an uplink on a netvm that has not come up";
        Xr_dom0.start u1;
        let* () = up_on "the first netvm" holder u1 ~for_:20. in
        let* () = sleep 70. in
        Xr_dom0.netvm_gone u1;
        let* () = until "the uplink given up" (fun () -> holder.current = None) in
        Xr_dom0.detach u1;
        let u2 = vif 2 in
        let* () = sleep 40. in
        Xr_dom0.start u2;
        up_on "the second netvm" holder u2 ~for_:20.)
  in
  Option.iter Xr_dom0.detach !last;
  if List.length (List.filter (has "still no uplink") lines) <> 1 then bad "not one line about the wait for the netvm";
  Lwt.return (Printf.sprintf "%s: warnings: %s" what (String.concat " | " lines))

(* The netvm is changed while we run: the vif to the new one has another
   number. It says it is ready, and then goes away as we connect, twice: once
   whole, once with the netvm's end still there, which a netvm that hangs
   does not remove; the next vif is taken, long before that attempt's
   deadline. *)
let new_number what () =
  let u1 = Xr_dom0.attach ~gso:true 1 in
  Xr_dom0.start u1;
  let last = ref u1 in
  let* lines =
    served ~tx_gso:true (fun holder ->
        let* () = up_on "the first netvm" holder u1 ~for_:20. in
        let* () = sleep 70. in
        let u2 = Xr_dom0.attach ~dev:1 ~gso:true 2 in
        Xr_dom0.start u2;
        u2.Xr_dom0.answers <- false;
        Xr_dom0.detach u1;
        let connecting (u : Xr_dom0.uplink) = until (u.front ^ " connecting") (fun () -> Xr_dom0.state u.front = Xr_dom0.connected) in
        let* () = connecting u2 in
        let* () = sleep 5. in
        Xr_dom0.detach u2;
        let u3 = Xr_dom0.attach ~dev:2 ~gso:true 2 in
        Xr_dom0.start u3;
        u3.Xr_dom0.answers <- false;
        let* () = connecting u3 in
        let* () = sleep 5. in
        Xr_store.rm u3.front;
        let u4 = Xr_dom0.attach ~dev:3 ~gso:true 2 in
        last := u4;
        Xr_dom0.start u4;
        let* () = up_on "vif 3" holder u4 ~for_:20. in
        Xr_dom0.detach u3;
        Lwt.return_unit)
  in
  Xr_dom0.detach !last;
  Lwt.return (Printf.sprintf "%s: warnings: %s" what (String.concat " | " lines))

(* Two vifs, the one with the lower number of a netvm that does not answer:
   dom0 is taking it away (online 0), or it is an old one, not as new as the
   other, whose netvm waits for us (InitWait). The other is taken at once,
   not after an attempt's deadline. *)
let which_vif what () =
  let round name ~online ~other =
    let vif dev netvm st =
      let u = Xr_dom0.attach ~dev ~gso:true netvm in
      Xr_dom0.start u;
      Xr_store.write (u.back ^ "/state") st;
      u
    in
    let old = vif 0 1 Xr_dom0.closed in
    old.answers <- false;
    Xr_store.write (old.back ^ "/online") online;
    let good = vif 1 2 other in
    let+ lines = served ~tx_gso:true (fun holder -> up_on name holder good ~for_:20.) in
    if lines <> [] then bad "%s: %s" name (String.concat " | " lines);
    Xr_dom0.detach old;
    Xr_dom0.detach good
  in
  let* () = round "the vif beside one that is taken away" ~online:"0" ~other:Xr_dom0.closed in
  let+ () = round "the vif whose netvm waits for us" ~online:"1" ~other:Xr_dom0.init_wait in
  what

(* xenstore refuses the watch on the vif while we connect to it: the attempt
   goes on with its timer alone, and with a line in the log *)
let attempt_unwatched what () =
  let u = Xr_dom0.attach ~gso:true 1 in
  Xr_dom0.start u;
  u.answers <- false;
  let refused = ref false in
  (Xr_store.refuse :=
     function
     | Xs_protocol.Request.Watch ("device/vif/0/backend", _) ->
         (* the attempt's: the look for a vif finds one that is ready, and
            watches nothing *)
         if !refused then None else (refused := true; Some "EIO")
     | _ -> None);
  let* lines =
    served ~tx_gso:true (fun holder ->
        let* () = until "the attempt" (fun () -> Xr_dom0.state u.front = Xr_dom0.connected) in
        let* () = sleep 10. in
        u.answers <- true;
        Xr_dom0.answer u;
        up_on "the netvm" holder u ~for_:5.)
  in
  (Xr_store.refuse := fun _ -> None);
  Xr_dom0.detach u;
  (match lines with
   | [ l ] when has "the attempt keeps its timer" l -> ()
   | l -> bad "logged: %s" (String.concat " | " l));
  Lwt.return what

(* The netvm hangs, its state still Connected, as the uplink on it ends, and
   for longer than an attempt at the next one. It has not seen us close, and
   Linux's netback takes no new rings while it is Connected: a frontend that
   says Connected before that has rings the netvm never looks at. *)
let netvm_hangs what () =
  let u = Xr_dom0.attach ~gso:true 1 in
  Xr_dom0.start u;
  let* lines =
    served ~tx_gso:true (fun holder ->
        let* () = up_on "the netvm" holder u ~for_:5. in
        let* () = sleep 70. in
        u.answers <- false;
        (* a wrong index on the receive ring: the listener ends *)
        let conf = Option.get u.conf in
        let ring = Hashtbl.find Xg.Export.granted (Int32.to_int conf.rx_ring_ref) in
        Cstruct.LE.set_uint32 (Io_page.to_cstruct ring) 8 100_000l;
        Xen_os.Activations.fire (int_of_string conf.event_channel);
        let* () = until "the uplink given up" (fun () -> holder.current = None) in
        let* () = sleep 200. in
        if holder.current <> None then bad "an uplink on a netvm that hangs";
        u.answers <- true;
        Xr_dom0.answer u;
        let* () = up_on "the netvm that goes on" holder u ~for_:70. in
        if u.connects <> 2 then bad "the netvm has connected %d times" u.connects;
        match holder.current with
        | None -> Lwt.return_unit
        | Some t ->
            let v = txvm (Option.get u.conf) in
            take_tx v;
            let before = Queue.length v.treqs in
            let+ () = Uplink.Eth.write t.eth netvm_mac `IPv4 ~size:100 (fun b -> Cstruct.memset b 0; 100) |> Lwt.map ignore in
            take_tx v;
            if Queue.length v.treqs <= before then bad "a frame we sent is not on the netvm's ring")
  in
  Xr_dom0.detach u;
  Lwt.return (Printf.sprintf "%s: warnings: %s" what (String.concat " | " lines))

(* ---------- clients ---------- *)

module Clients = Uplink_unix.Clients
module St = Xr_store

let address k = Printf.sprintf "10.137.0.%d" k
let addresses l = String.concat " " (List.map address l)

let attached = ref [] (* the clients of this case *)
let client k = let c = Xr_dom0.attach_client k (address k) in attached := c :: !attached; Xr_dom0.start_client c; c

(* The client side as the image runs it, its watch the main thread's, its
   clock 60 times as fast, while [f clients watch] runs; every page of a
   client's unmapped after its vif is gone. The warnings logged. *)
let with_clients f =
  Xr_clock.set_speed 60.;
  let mapped = !Xg.Import.mapped in
  let* clients = Clients.create ~gw:our_ip ~dns_ips:[] ~control_port:false ~tor:(fst (Lwt.wait ())) in
  let watch = Clients.watch clients in
  let* lines =
    warned (fun () ->
        let* () = f clients watch in
        if Lwt.state watch <> Lwt.Sleep then
          bad "the watch ended%s" (match Lwt.state watch with Lwt.Fail e -> " (" ^ Printexc.to_string e ^ ")" | _ -> "");
        List.iter Xr_dom0.detach_client !attached;
        attached := [];
        let* () = until "no client left" (fun () -> Ipaddr.V4.Map.is_empty clients.Clients.clients) in
        let* () = until "their pages unmapped" (fun () -> !Xg.Import.mapped = mapped) in
        (* a vif's end looks once more, a second after, whether dom0 has made
           another there: the next case's is not for these clients *)
        let* () = sleep 3. in
        Lwt.cancel watch;
        Lwt_unix.sleep 0.01)
  in
  Xr_clock.set_speed 1.;
  Lwt.return lines

let up clients = String.concat " " (List.map (fun (ip, _) -> Ipaddr.V4.to_string ip) (Ipaddr.V4.Map.bindings clients.Clients.clients))

(* dom0 takes a client's directory away after we have listed it and before
   we read it, and a vif's the same way: only that client goes *)
let client_vanishes what () =
  let* lines =
    with_clients (fun clients watch ->
        let c5 = client 5 and c7 = client 7 and c9 = client 9 in
        let* () = until "three clients" (fun () -> up clients = addresses [ 5; 7; 9 ]) in
        let vanish c request =
          St.before :=
            fun r ->
              if r = request then begin
                (St.before := ignore);
                Xr_dom0.detach_client ~dies:true c
              end
        in
        vanish c7 (Xs_protocol.Request.PathOp ("backend/vif/7", Directory));
        let _c11 = client 11 in
        let* () = until "the first gone, a new one there" (fun () -> up clients = addresses [ 5; 9; 11 ] || Lwt.state watch <> Lwt.Sleep) in
        vanish c9 (Xs_protocol.Request.PathOp ("backend/vif/9/0/ip", Read));
        let _c13 = client 13 in
        let* () = until "the second gone, a new one there" (fun () -> up clients = addresses [ 5; 11; 13 ] || Lwt.state watch <> Lwt.Sleep) in
        ignore c5;
        Lwt.return_unit)
  in
  if lines <> [] then bad "warnings: %s" (String.concat " | " lines);
  Lwt.return what

(* xenstore answers with an error, about one client or to the watch: said,
   nobody taken away for it, and asked again, up to 30 s later *)
let watch_fails what () =
  let refusals = ref [] in
  let after_good = ref [] in
  let* lines =
    with_clients (fun clients watch ->
        let _c5 = client 5 and c7 = client 7 in
        let there l = fun () -> up clients = addresses l || Lwt.state watch <> Lwt.Sleep in
        let* () = until "two clients" (there [ 5; 7 ]) in
        let refuse request =
          refusals := [];
          St.refuse := fun r -> if request r then (refusals := Xr_clock.now () :: !refusals; Some "EIO") else None
        in
        refuse (fun r -> r = Xs_protocol.Request.PathOp ("backend/vif/7/0/ip", Read));
        let _c9 = client 9 in
        let* () = until "a new client, while another's address is not to be read" (there [ 5; 7; 9 ]) in
        (* and the watch itself: xenstored's limit of watches *)
        refuse (function Xs_protocol.Request.Watch _ -> true | _ -> false);
        let* () = until "the watch refused ten times" ~for_:6. (fun () -> List.length !refusals >= 10 || Lwt.state watch <> Lwt.Sleep) in
        if up clients <> addresses [ 5; 7; 9 ] then bad "clients there: %s" (up clients);
        Xr_dom0.detach_client c7;
        let _c11 = client 11 in
        (St.refuse := fun _ -> None);
        let* () = until "what changed meanwhile" (there [ 5; 9; 11 ]) in
        (* all is well again, and then not: the pauses begin anew *)
        let first = !refusals in
        refuse (fun r -> r = Xs_protocol.Request.PathOp ("backend/vif/9/0/ip", Read));
        let _c13 = client 13 in
        let* () = until "asked again" (fun () -> List.length !refusals >= 2) in
        after_good := !refusals;
        refusals := first;
        (St.refuse := fun _ -> None);
        until "the last client" (there [ 5; 9; 11; 13 ]))
  in
  let pauses =
    match !refusals with
    | [] -> []
    | last :: rest -> List.rev (snd (List.fold_left (fun (later, l) t -> (t, (later -. t) :: l)) (last, []) rest)) |> List.rev
  in
  let longest = List.fold_left max 0. pauses in
  if longest < 25. || longest > 40. then bad "the longest pause: %.0f s" longest;
  let anew = match !after_good with later :: first :: _ -> later -. first | _ -> infinity in
  if anew > 5. then bad "the first pause after a good spell: %.0f s" anew;
  if lines = [] then bad "nothing logged";
  Lwt.return
    (Printf.sprintf "%s: asked again after %s s, and after a good spell %.0f s; %d lines, the first: %s" what
       (String.concat ", " (List.map (Printf.sprintf "%.0f") pauses)) anew (List.length lines) (match lines with l :: _ -> l | [] -> ""))

(* A client's connection, from its frontend's InitWait on: that it is
   served, seen by the frame it sends, and as a client that is new to us *)
let last_frames = ref 0
let last_attachment = ref 0
let frames clients = (Clients.net_count clients).Uplink_unix.Netstat.rx_frames
let attachment clients (c : Xr_dom0.client) =
  Option.value ~default:0 (Hashtbl.find_opt clients.Clients.ctx.client_gen (Ipaddr.V4.of_string_exn (address c.dom)))

let connected what clients (c : Xr_dom0.client) =
  let served () =
    Xr_dom0.state c.cback = Xr_dom0.connected && Xr_dom0.state c.cfront = Xr_dom0.connected
    && attachment clients c > !last_attachment
  in
  let* () = until (what ^ ": the client served") served in
  if not (served ()) then Lwt.return_unit
  else begin
    if attachment clients c <> !last_attachment + 1 then bad "%s: attachment %d after %d" what (attachment clients c) !last_attachment;
    last_attachment := attachment clients c;
    Xr_dom0.send_frame c;
    let+ () = until (what ^ ": its frame read") (fun () -> frames clients > !last_frames) in
    incr last_frames;
    if frames clients <> !last_frames then bad "%s: %d frames counted since boot, not %d" what (frames clients) !last_frames
  end

(* what a client's connection holds *)
let held () =
  Printf.sprintf "%d pages mapped, %d event channels, %d watches" !Xg.Import.mapped (Hashtbl.length Xen_os.Eventchn.bound)
    (List.length !St.watches)

(* The case's own part of [with_clients], from a client that is connected:
   what it holds then, and what is held with no client *)
let from_one f =
  with_clients (fun clients _ ->
      let* () = until "the watch there" (fun () -> !St.watches <> []) in
      let none = held () in
      last_frames := frames clients;
      last_attachment := clients.Clients.ctx.next_gen - 1;
      let c = client 5 in
      let* () = connected "at first" clients c in
      f clients c ~one:(held ()) ~none)

(* when our end of a vif became Closed, the last time *)
let closed_at = ref 0.
let () =
  St.changed :=
    (fun p -> if has "/backend/vif/" p && Filename.basename p = "state" && St.read_opt p = Some Xr_dom0.closed then closed_at := Xr_clock.now ())
    :: !St.changed

let same what was = if held () <> was then bad "%s: %s; before: %s" what (held ()) was

(* Our end's directory goes, a second or so after [since]; libxl gives up
   after ten *)
let directory_removed what (c : Xr_dom0.client) since =
  let+ () = until (what ^ ": our end's directory removed") (fun () -> St.read_opt c.cback = None) in
  let took = Xr_clock.now () -. since in
  if took < 1. || took > 9. then bad "%s: our end's directory removed after %.1f s" what took

(* A client's driver is loaded again: its frontend closes and comes back,
   and dom0 does nothing. Served each time, each time as a new client, and
   what the last connection held is given back: at once the first five
   times, then after pauses; a connection of a minute starts the count
   again. Then it is shut down. *)
let client_returns what () =
  let* lines =
    from_one (fun clients c ~one ~none ->
        (* the seconds until it is served again, each time *)
        let rec again n l =
          if n = 0 || !n_wrong > 0 then Lwt.return (List.rev l)
          else
            let* () = if n mod 2 = 0 then sleep 1.2 else Lwt.return_unit in
            let since = Xr_clock.now () in
            Xr_dom0.reload_client c;
            let* () = until ~for_:3. "offered again" (fun () -> Xr_dom0.state c.cback = Xr_dom0.connected && not c.again) in
            let* () = connected (Printf.sprintf "%d times more" n) clients c in
            same "connected again" one;
            again (n - 1) ((Xr_clock.now () -. since) :: l)
        in
        let pauses what n =
          let* l = again n [] in
          let want = List.filteri (fun i _ -> i < n) [ 0.; 0.; 0.; 0.; 0.; 1.; 2.; 4.; 8.; 16.; 32.; 60.; 60. ] in
          if List.length l < n || not (List.for_all2 (fun p want -> p >= want && p < want +. 5.) l want) then
            bad "%s: served again after %s s" what (String.concat " " (List.map (Printf.sprintf "%.1f") l));
          Lwt.return_unit
        in
        let* () = pauses "closed one time after the other" 13 in
        let* () = sleep 61. in
        let* () = pauses "after a connection of a minute" 7 in
        (* one that closes before it has connected, each time: it counts too *)
        let* () = sleep 61. in
        c.runs <- false;
        let rec early n l =
          if n = 0 || !n_wrong > 0 then Lwt.return (List.rev l)
          else
            let state what theirs ours =
              St.write (c.cfront ^ "/state") theirs;
              until ~for_:3. (what ^ " before it connects") (fun () -> Xr_dom0.state c.cback = ours)
            in
            let* () = state "closing" Xr_dom0.closing Xr_dom0.closing in
            let* () = state "closed" Xr_dom0.closed Xr_dom0.closed in
            let* () = state "back" Xr_dom0.initialising Xr_dom0.init_wait in
            early (n - 1) ((Xr_clock.now () -. !closed_at) :: l)
        in
        let* l = early 8 [] in
        if List.length l < 8 || List.nth l 4 > 0.9 || List.nth l 6 < 1.5 || List.nth l 7 < 3.5 then
          bad "closes before it connects: offered again after %s s" (String.concat " " (List.map (Printf.sprintf "%.1f") l));
        c.runs <- true;
        Xr_dom0.answer_back c;
        let* () = connected "connects at last" clients c in
        St.write (c.cfront ^ "/state") Xr_dom0.closing;
        let* () = until "closed for good" (fun () -> Xr_dom0.state c.cback = Xr_dom0.closed && up clients = "") in
        let* () = sleep 5. in
        if Xr_dom0.state c.cback <> Xr_dom0.closed then bad "our end's state is %S, the client's still Closed" (Xr_dom0.state c.cback);
        let since = Xr_clock.now () in
        Xr_dom0.destroy_client c;
        let* () = directory_removed "a client shut down" c since in
        same "a client shut down" none;
        Lwt.return_unit)
  in
  if lines <> [] then bad "warnings: %s" (String.concat " | " lines);
  Lwt.return what

(* dom0 takes the vif away: from a client that goes on, whose domain is
   destroyed, that has not connected yet, or closes before it has. dom0 has
   ten seconds for our Closed, the directory is there when it comes, and
   then is removed. The vif attached again is served. *)
let client_goes what () =
  let* lines =
    from_one (fun clients c ~one ~none ->
        let gone what c =
          let* () = until (what ^ ": Closed") (fun () -> Xr_dom0.state c.Xr_dom0.cback = Xr_dom0.closed) in
          let* () = directory_removed what c !closed_at in
          same what none;
          Lwt.return_unit
        in
        Xr_dom0.take_away c;
        let* () = gone "detached" c in
        Xr_dom0.detach_client c;
        let c = client 5 in
        let* () = connected "attached again" clients c in
        same "attached again" one;
        (* made again before we have removed the last one's directory *)
        Xr_dom0.take_away c;
        let* () = until "Closed" (fun () -> Xr_dom0.state c.cback = Xr_dom0.closed) in
        Xr_dom0.detach_client c;
        let c = client 5 in
        let* () = connected "attached again at once" clients c in
        let* () = sleep 3. in
        if Xr_dom0.state c.cback <> Xr_dom0.connected then bad "attached again at once, its state is %S 3 s later" (Xr_dom0.state c.cback);
        same "attached again at once" one;
        Xr_dom0.destroy_client c;
        let* () = gone "destroyed" c in
        let ready dom =
          let c = Xr_dom0.attach_client dom (address dom) in
          let+ () = until "InitWait" (fun () -> Xr_dom0.state c.cback = Xr_dom0.init_wait) in
          c
        in
        let* c = ready 6 in
        Xr_dom0.destroy_client c;
        let* () = gone "destroyed before it connects" c in
        let* c = ready 5 in
        Xr_dom0.detach_client ~dies:true c;
        let* () = until "gone, without asking us: all given back" (fun () -> held () = none) in
        let* c = ready 5 in
        St.write (c.cfront ^ "/state") Xr_dom0.closing;
        let* () = until "closed before it connects" (fun () -> Xr_dom0.state c.cback = Xr_dom0.closing) in
        St.write (c.cfront ^ "/state") Xr_dom0.closed;
        let* () = until "closed before it connects" (fun () -> Xr_dom0.state c.cback = Xr_dom0.closed) in
        attached := c :: !attached;
        St.write (c.cfront ^ "/state") Xr_dom0.initialising;
        Xr_dom0.start_client c;
        connected "connects at last" clients c)
  in
  if lines <> [] then bad "warnings: %s" (String.concat " | " lines);
  Lwt.return what

(* Frontends that do not go through Linux's steps. One that stays connected
   when we close, as Windows' does, is served again over the rings it has,
   which go on where they stopped. One that begins anew without closing is
   served with its new rings. One that does not close when dom0 takes its
   vif away does not hold that up. *)
let client_stays what () =
  let* lines =
    from_one (fun clients c ~one ~none ->
        let send n =
          for _ = 1 to n do Xr_dom0.send_frame c done;
          let+ () = until (Printf.sprintf "%d frames read" n) (fun () -> frames clients >= !last_frames + n) in
          last_frames := frames clients
        in
        let* () = send 200 in
        let* () = send 200 in
        c.Xr_dom0.runs <- false;
        (* what breaks its ring is gone once we are Closed (its page is
           unmapped then, for this frontend too) *)
        let page = fst (Option.get c.tx) in
        let sent = Cstruct.LE.get_uint32 (Io_page.to_cstruct page) 0 in
        let mend p =
          if p = c.cback ^ "/state" && St.read_opt p = Some Xr_dom0.closed then begin
            Xg.Import.page_mapped page true;
            Cstruct.LE.set_uint32 (Io_page.to_cstruct page) 0 sent;
            Xg.Import.page_mapped page false
          end
        in
        let hooks = !St.changed in
        St.changed := mend :: hooks;
        Xr_dom0.break_ring c;
        let* () = connected "over the rings it has" clients c in
        St.changed := hooks;
        same "over the rings it has" one;
        c.runs <- true;
        St.write (c.cfront ^ "/state") Xr_dom0.initialising;
        let* () = connected "begun anew" clients c in
        same "begun anew" one;
        c.runs <- false;
        let since = Xr_clock.now () in
        Xr_dom0.take_away c;
        let* () = until "taken away: Closed" (fun () -> Xr_dom0.state c.cback = Xr_dom0.closed) in
        if !closed_at -. since > 1. then bad "taken away: Closed after %.1f s" (!closed_at -. since);
        let* () = directory_removed "taken away" c !closed_at in
        same "taken away" none;
        Lwt.return_unit)
  in
  if List.length lines <> 2 then bad "%d lines logged: %s" (List.length lines) (String.concat " | " lines);
  Lwt.return what

(* A client whose connections fail, or that breaks its ring each time: all
   given back, and a pause before each next one, longer each time, while
   the other clients are served; after a connection of a minute, a short
   pause again. *)
let client_breaks what () =
  let show l = String.concat " " (List.map (Printf.sprintf "%.0f") l) in
  let paused = ref [] in
  let* lines =
    from_one (fun clients c ~one ~none:_ ->
        let c7 = client 7 in
        let* () = until "another client" (fun () -> up clients = addresses [ 5; 7 ]) in
        (* the seconds from the client's return to our InitWait *)
        let offered what =
          let t0 = Xr_clock.now () in
          let times = c.Xr_dom0.times in
          Xr_dom0.reload_client c;
          let+ () = until ~for_:3. what (fun () -> c.times > times) in
          Xr_clock.now () -. t0
        in
        let break_it () =
          if Xr_dom0.state c.cback = Xr_dom0.connected then Xr_dom0.break_ring c;
          until "given up" (fun () -> Xr_dom0.state c.cback = Xr_dom0.closed && attachment clients c = 0)
        in
        let rec rounds n l =
          if n = 0 || !n_wrong > 0 then Lwt.return (List.rev l)
          else begin
            (* its rings not to be mapped, every other time *)
            c.grants <- n mod 2 = 0;
            let* p = offered (Printf.sprintf "%d rounds more: InitWait" n) in
            let* () = until "connected or given up" (fun () -> List.mem (Xr_dom0.state c.cback) Xr_dom0.[ connected; closed ]) in
            let* () = break_it () in
            rounds (n - 1) (p :: l)
          end
        in
        let* () = break_it () in
        let* l = rounds 8 [] in
        paused := l;
        if List.length l < 8 || not (List.for_all2 (fun p want -> p > want -. 0.5 && p < want +. 6.) l [ 1.; 2.; 4.; 8.; 16.; 32.; 60.; 60. ]) then
          bad "pauses of %s s" (show l);
        c.grants <- true;
        let* _ = offered "InitWait after the last" in
        let* () = until "served again" (fun () -> up clients = addresses [ 5; 7 ]) in
        let* () = sleep 65. in
        let* () = break_it () in
        let* p = offered "InitWait after a minute that it worked" in
        if p < 0.5 || p > 7. then bad "a pause of %.0f s after a minute that it worked" p;
        let* () = until "served at last" (fun () -> up clients = addresses [ 5; 7 ]) in
        Xr_dom0.detach_client ~dies:true c7;
        let* () = until "the other gone" (fun () -> up clients = address 5) in
        same "at the end" one;
        let* () = break_it () in
        (* and it goes during a pause *)
        Lwt.return_unit)
  in
  if List.length lines <> 18 then bad "%d lines logged: %s" (List.length lines) (String.concat " | " lines);
  Lwt.return (Printf.sprintf "%s: served again after %s s; the first line: %s" what (show !paused) (match lines with l :: _ -> l | [] -> ""))

(* [n] connections one after the other that end with a broken ring; then a
   pause of 2 ^ (n - 1) seconds has begun *)
let rec fail_in_a_row (c : Xr_dom0.client) n =
  let* () = until "connected, to fail" ~for_:3. (fun () -> Xr_dom0.state c.cback = Xr_dom0.connected) in
  Xr_dom0.break_ring c;
  let* () = until "given up" (fun () -> Xr_dom0.state c.cback = Xr_dom0.closed) in
  Xr_dom0.reload_client c;
  if n > 1 && !n_wrong = 0 then fail_in_a_row c (n - 1) else Lwt.return_unit

(* The pause after connections that failed ends early when dom0 takes the
   vif away in it, and for nothing else: not for an error of xenstore's, nor
   for a client that makes its own state anew. *)
let client_paused what () =
  let* lines =
    from_one (fun clients c ~one ~none ->
        let* () = fail_in_a_row c 6 in
        let* () = sleep 1. in
        let since = Xr_clock.now () in
        Xr_dom0.take_away c;
        let* () = directory_removed "detached in a pause of 32 s" c since in
        same "detached in a pause" none;
        Xr_dom0.detach_client c;
        let c = client 5 in
        let since = Xr_clock.now () in
        let* () = until "attached again" (fun () -> up clients = address 5) in
        if Xr_clock.now () -. since > 5. then bad "attached again, served after %.1f s" (Xr_clock.now () -. since);
        same "attached again" one;
        let* () = fail_in_a_row c 5 in
        let since = Xr_clock.now () and times = c.times in
        let refused = ref 0 in
        (St.refuse :=
           function
           | Xs_protocol.Request.PathOp ("backend/vif/5/0/online", Read) when !refused = 0 -> incr refused; Some "EIO"
           | _ -> None);
        St.write (c.cback ^ "/online") "1";
        let* () = until "offered again" (fun () -> c.times > times) in
        (St.refuse := fun _ -> None);
        let took = Xr_clock.now () -. since in
        if !refused <> 1 || took < 15. || took > 22. then bad "%d reads refused, offered again after %.1f s, not 16" !refused took;
        let* () = fail_in_a_row c 1 in
        let times = c.times in
        St.rm (c.cfront ^ "/state");
        St.write (c.cfront ^ "/state") Xr_dom0.initialising;
        let* () = sleep 20. in
        if c.times > times then bad "its state made anew, it is offered a connection in the pause";
        Lwt.return_unit)
  in
  if List.length lines <> 24 then bad "%d lines logged: %s" (List.length lines) (String.concat " | " lines);
  Lwt.return what

(* A client can have its vif in the pause for as long as it likes: what one
   leaves behind would stay until the vif goes *)
let pauses_leave_nothing what () =
  let module V = Uplink_unix.Client_vif in
  let live () = Gc.compact (); (Gc.stat ()).live_words in
  let left = ref 0 in
  let* _ =
    from_one (fun _ _ ~one:_ ~none:_ ->
        let gone, take_away = Lwt.wait () in
        let t = { V.vif = { Uplink_unix.Dao.ClientVif.domid = 5; device_id = 0 }; gone; take_away } in
        let rec pauses n =
          if n = 0 then Lwt.return_unit
          else
            let* ended = V.wait_pause t 60_000_000L (* a millisecond of ours *) in
            if ended <> `Over then bad "a pause ended by itself";
            pauses (n - 1)
        in
        let* () = pauses 500 in
        let* () = sleep 1. in
        let before = live () in
        let* () = pauses 2000 in
        let* () = sleep 1. in
        left := live () - before;
        V.stop t;
        Lwt.return_unit)
  in
  if !left > 4000 then bad "2000 pauses leave %d words" !left;
  Lwt.return what

(* a connection's first segment, as the client [k] sends it from [sport] *)
let syn k sport =
  let b = Bytes.make 54 '\000' in
  Bytes.set_uint8 b 14 0x45; Bytes.set_uint8 b 22 64; Bytes.set_uint8 b 23 6;
  Bytes.blit_string (Ipaddr.V4.to_octets (ip (address k)) ^ Ipaddr.V4.to_octets relay_ip) 0 b 26 8;
  Bytes.set_uint16_be b 34 sport; Bytes.set_uint16_be b 36 80; Bytes.set_uint8 b 46 0x50; Bytes.set_uint8 b 47 2;
  Bytes.set_uint16_be b 48 8192;
  ethernet ~src:(Macaddr.of_string_exn "00:16:3e:5e:6c:01") ~dst:netvm_mac 0x0800 (String.sub (seal b) 14 40)

(* Two vifs with one address, as of a qube that is started again before its
   old vif is gone. The one that came last has it: it is the client there,
   and nothing the other sends is taken. When it goes, the other has the
   address again, as a new client. One that connects again takes the address
   from no newer one. *)
let two_vifs what () =
  let* lines =
    from_one (fun clients c ~one ~none:_ ->
        let owner () =
          match Ipaddr.V4.Map.find_opt (ip (address 5)) clients.Clients.clients with
          | Some o -> List.hd (String.split_on_char ':' o.Clients.name)
          | None -> "nobody"
        in
        let half () = Uplink_unix.Term.TT.half_open clients.Clients.tcp and port = ref 1000 in
        (* [n] of its connections begun: those taken *)
        let take c n =
          let was = half () in
          for _ = 1 to n do incr port; Xr_dom0.send_frame ~frame:(syn 5 !port) c done;
          let+ () = sleep 1. in
          half () - was
        in
        let is what want ~takes =
          let* () = until (what ^ ": the address with " ^ want) (fun () -> owner () = want) in
          let* () = sleep 0.5 in
          let last = attachment clients c in
          Lwt_list.iter_s
            (fun (c, n) ->
              let+ took = take c 3 in
              if took <> n then bad "%s: %d of dom%d's 3 connections taken" what took c.Xr_dom0.dom)
            takes
          |> Lwt.map (fun () -> last)
        in
        let* first = is "alone" "dom5" ~takes:[ (c, 3) ] in
        let newer () = let d = Xr_dom0.attach_client 6 (address 5) in attached := d :: !attached; Xr_dom0.start_client d; d in
        let d = newer () in
        let* second = is "a newer one" "dom6" ~takes:[ (c, 0); (d, 3) ] in
        Xr_dom0.reload_client c;
        let* () = until "the older one served again" (fun () -> (not c.again) && Xr_dom0.state c.cback = Xr_dom0.connected) in
        let* _ = is "the older one closes and connects" "dom6" ~takes:[ (c, 0); (d, 3) ] in
        Xr_dom0.detach_client d;
        attached := [ c ];
        let* third = is "the newer one gone" "dom5" ~takes:[ (c, 3) ] in
        same "one left" one;
        let d = newer () in
        let* _ = is "a newer one again" "dom6" ~takes:[ (c, 0); (d, 3) ] in
        Xr_dom0.detach_client ~dies:true c;
        attached := [ d ];
        let* () = sleep 3. in
        let* _ = is "the older one gone" "dom6" ~takes:[ (d, 3) ] in
        if not (first < second && second < third) then bad "attachments %d %d %d" first second third;
        Lwt.return_unit)
  in
  (* the stack says once in a program that keep-alives cost memory *)
  let lines = List.filter (fun l -> not (has "keep-alives" l)) lines in
  if lines <> [] then bad "%d warnings, the first: %s" (List.length lines) (List.hd lines);
  Lwt.return what

(* dom0 takes the vif away, removes our directory itself [after] seconds
   after our Closed, and at once makes the vif again with another address *)
let made_again what () =
  let* lines =
    from_one (fun clients c ~one ~none:_ ->
        let once c (after, address') =
          let what = Printf.sprintf "%.1f s after Closed, %s" after address' in
          Xr_dom0.take_away c;
          let* () = until (what ^ ": closed") (fun () -> Xr_dom0.state c.cback = Xr_dom0.closed) in
          let* () = sleep after in
          Xr_dom0.detach_client c;
          let c = Xr_dom0.attach_client 5 address' in
          attached := [ c ];
          Xr_dom0.start_client c;
          let* () = until (what ^ ": connected") (fun () -> Xr_dom0.state c.cback = Xr_dom0.connected) in
          let* () = sleep 0.5 in
          let has = List.map (fun (a, _) -> Ipaddr.V4.to_string a) (Ipaddr.V4.Map.bindings clients.Clients.clients) in
          if has <> [ address' ] then bad "%s: the clients are %s" what (String.concat " " has);
          same what one;
          Lwt.return c
        in
        let* _ = Lwt_list.fold_left_s once c [ (0., address 55); (0.5, address 56); (0.9, address 57); (0.5, address 5) ] in
        Lwt.return_unit)
  in
  if lines <> [] then bad "%d warnings, the first: %s" (List.length lines) (List.hd lines);
  Lwt.return what

(* Something happens at one of our requests to xenstore while a client is
   attached, at each of them in turn: it is refused, or dom0 destroys the
   client just before it is answered. No transaction is left open, a client
   that is there is connected in the end, and of one that is not nothing is
   left: no directory made again by a write of ours. *)
let each_request act what () =
  let* _ =
    from_one (fun _ c ~one ~none ->
        Xr_dom0.detach_client c;
        attached := [];
        let* () = until "the first client gone" (fun () -> held () = none) in
        let rec go k =
          let n = ref 0 and at = ref "" in
          let c = Xr_dom0.attach_client 5 (address 5) in
          attached := [ c ];
          let now r =
            incr n;
            !n = k && begin
              at := Printf.sprintf "request %d (%s)" k
                      (match r with
                       | Xs_protocol.Request.PathOp (p, _) | Watch (p, _) | Unwatch (p, _) -> p
                       | _ -> "a transaction's start or end");
              true
            end
          in
          (match act with
           | `Refuse -> St.refuse := fun r -> if now r then Some "EIO" else None
           | `Destroy -> St.before := fun r -> if now r then Xr_dom0.detach_client ~dies:true c);
          c.again <- true; (* a connection that failed closes it: its driver is loaded again then *)
          Xr_dom0.start_client c;
          let connected () = Xr_dom0.state c.cback = Xr_dom0.connected in
          let* () = until (Printf.sprintf "request %d, or connected" k) (fun () -> !at <> "" || (connected () && held () = one)) in
          let* () = if act = `Destroy && !at <> "" then sleep 3. else until (!at ^ ": connected") connected in
          St.refuse := (fun _ -> None);
          St.before := ignore;
          if act = `Destroy && !at <> "" && St.read_opt c.cback <> None then
            bad "%s: our directory is there again: %s" !at (String.concat " " (St.children c.cback));
          Xr_dom0.detach_client c;
          attached := [];
          let* () = until (!at ^ ": nothing held") (fun () -> held () = none) in
          let left = Hashtbl.length St.open_transactions in
          Hashtbl.reset St.open_transactions;
          if left > 0 then bad "%s: %d transactions left open" !at left;
          if !at = "" then Lwt.return k else go (k + 1)
        in
        let+ n = go 1 in
        if n < 40 then bad "only %d requests" (n - 1))
  in
  Lwt.return what

(* whether [p ()] within [s] seconds of the clock *)
let within s p =
  let stop = Xr_clock.now () +. s in
  let rec look () =
    if p () then Lwt.return_true
    else if Xr_clock.now () > stop then Lwt.return_false
    else Lwt.bind (Lwt_unix.sleep 0.002) look
  in
  look ()

(* The same for a client whose driver waits for each of our states, as
   Windows' does (Xr_dom0.windows): if one of them never comes, it has no
   network until dom0 attaches its vif anew. xenstore refuses one of our
   requests, or two in a row, each in turn, while the client starts, and
   closes once before it connects; while it closes and comes back; or while
   dom0 takes its vif away, as libxl does. It is served within a few
   seconds; or our end is Closed and then its directory gone before libxl
   gives up, after ten seconds each. Nothing is left behind. *)
let each_answer story what () =
  let kinds =
    let open Xs_protocol.Request in
    [ ("read", function PathOp (_, (Read | Directory)) -> true | _ -> false);
      ("write", function PathOp (_, (Write _ | Mkdir | Rm)) -> true | _ -> false);
      ("transaction", function Transaction_start | Transaction_end _ -> true | _ -> false) ]
  in
  let counts = ref [] and longest = ref 0. and requests = ref 0 in
  let failed = ref [] in (* what went wrong, each with the requests that were refused then *)
  let* _ =
    from_one (fun clients c ~one:_ ~none ->
        Xr_dom0.detach_client c;
        attached := [];
        let* () = until "the first client gone" (fun () -> held () = none) in
        let* () = sleep 3. in
        let all_held () =
          Printf.sprintf "%s, %d transactions, %d sleeps, clients %S" (held ()) (Hashtbl.length St.open_transactions)
            !Xr_clock.sleeping (up clients)
        in
        let nothing = all_held () in
        (St.before := fun _ -> incr requests);
        (* The story with a vif of its own, [n] requests that are [such]
           refused from the [k]th on. Whether there were as many. *)
        let refused_at ~late (kind, such) n k =
          let hooks = !St.changed in
          let c = Xr_dom0.attach_client 5 (address 5) in
          attached := [ c ];
          let left = ref k in
          let refuse r =
            if such r then decr left;
            if such r && !left <= 0 && !left > -n then Some "EIO" else None
          in
          if story = `Starts then St.refuse := refuse;
          let w = Xr_dom0.start_windows ~late ~closes:(if story = `Starts then 1 else 0) c in
          (* connected, all our requests about it made, and its frame read *)
          let seen = ref (-1) in
          let quiet () = let was = !seen in seen := !requests; was = !requests in
          let served () =
            let* connected =
              within 60. (fun () ->
                  quiet () && w.step = `Work && Xr_dom0.state c.cback = Xr_dom0.connected
                  && Xr_dom0.state c.cfront = Xr_dom0.connected)
            in
            let before = frames clients in
            if connected then Xr_dom0.send_frame c;
            if connected then within 60. (fun () -> frames clients > before) else Lwt.return_false
          in
          let* at_first = if story = `Starts then Lwt.return_true else served () in
          if not at_first then bad "not connected at first";
          St.refuse := refuse;
          let since = Xr_clock.now () in
          let* took =
            match story with
            | `Starts | `Returns ->
                if story = `Returns then Xr_dom0.close_windows ~back:true w;
                let+ served = served () in
                if served then [ Xr_clock.now () -. since ] else [ infinity ]
            | `Goes ->
                Xr_dom0.take_away c;
                Xr_dom0.close_windows ~back:false w;
                let* gone = within 60. (fun () -> St.read_opt c.cback = None) in
                let now = Xr_clock.now () in
                let+ _ = within 5. (fun () -> all_held () = nothing) in
                if gone && !closed_at > since then [ !closed_at -. since; now -. !closed_at ] else [ infinity ]
          in
          St.refuse := (fun _ -> None);
          let slowest = List.fold_left max 0. took in
          let say fmt =
            Printf.ksprintf
              (fun m ->
                let at = Printf.sprintf "%s%s %d%s" (if late then "late " else "") kind k (if n = 1 then "" else Printf.sprintf "+%d" (k + 1)) in
                failed := (m, at :: Option.value ~default:[] (List.assoc_opt m !failed)) :: List.remove_assoc m !failed)
              fmt
          in
          if slowest = infinity then
            say "stuck, our end at %S, the client's at %S" (Xr_dom0.state c.cback) (Xr_dom0.state c.cfront)
          else if slowest > 10. then say "%.1f s" slowest
          else longest := max !longest slowest;
          Xr_dom0.detach_client c;
          attached := [];
          let+ clean = within 60. (fun () -> all_held () = nothing) in
          if not clean then say "left behind: %s; before: %s" (all_held ()) nothing;
          Hashtbl.reset St.open_transactions;
          St.changed := hooks;
          !left <= 0
        in
        let rec each ~late kind n k =
          let* there = refused_at ~late kind n k in
          if there && k < 200 then each ~late kind n (k + 1)
          else begin
            if not late && n = 1 then counts := Printf.sprintf "%d %ss" (k - 1) (fst kind) :: !counts;
            Lwt.return_unit
          end
        in
        let* () =
          Lwt_list.iter_s
            (fun late -> Lwt_list.iter_s (fun kind -> Lwt_list.iter_s (fun n -> each ~late kind n 1) [ 1; 2 ]) kinds)
            [ false; true ]
        in
        St.before := ignore;
        Lwt.return_unit)
  in
  List.iter (fun (m, at) -> bad "%s, with %d refusals: %s" m (List.length at) (String.concat ", " (List.rev at))) (List.rev !failed);
  Lwt.return (Printf.sprintf "%s: %s, %.1f s at most" what (String.concat ", " (List.rev !counts)) !longest)

(* A client that goes no further in its close, for good: at Closing, also if
   xenstore refused our answer; at Closed; at Closed before it was connected.
   It costs us a wait and no request, until dom0 takes its vif away. *)
let client_halts what () =
  let* _ =
    from_one (fun clients c ~one:_ ~none ->
        let requests = ref 0 in
        (St.before := fun _ -> incr requests);
        let halts at (c : Xr_dom0.client) ~ours =
          let* () = until (at ^ ": our end's state") (fun () -> Xr_dom0.state c.cback = ours) in
          let* () = sleep 5. in
          let before = !requests in
          let* () = sleep 100. in
          if !requests > before then bad "%s: %d requests of ours in 100 s" at (!requests - before);
          Xr_dom0.take_away c;
          let* () = until (at ^ ", taken away: Closed") (fun () -> Xr_dom0.state c.cback = Xr_dom0.closed) in
          let+ () = directory_removed at c !closed_at in
          same at none;
          Xr_dom0.detach_client c
        in
        let own (c : Xr_dom0.client) s = c.runs <- false; St.write (c.cfront ^ "/state") s in
        own c Xr_dom0.closing;
        let* () = halts "at Closing" c ~ours:Xr_dom0.closing in
        let c = client 5 in
        let* () = connected "the second" clients c in
        let refused = ref 0 in
        (St.refuse :=
           function
           | Xs_protocol.Request.PathOp ("backend/vif/5/0/state", Write s) when s = Xr_dom0.closing -> incr refused; Some "EIO"
           | _ -> None);
        own c Xr_dom0.closing;
        let* () = until "our Closing refused" (fun () -> !refused > 0 && Xr_dom0.state c.cback = Xr_dom0.closed) in
        (St.refuse := fun _ -> None);
        let* () = halts "at Closing, our answer refused" c ~ours:Xr_dom0.closed in
        let c = client 5 in
        let* () = connected "the third" clients c in
        own c Xr_dom0.closing;
        let* () = until "Closing" (fun () -> Xr_dom0.state c.cback = Xr_dom0.closing) in
        own c Xr_dom0.closed;
        let* () = halts "at Closed" c ~ours:Xr_dom0.closed in
        let c = Xr_dom0.attach_client 5 (address 5) in
        let* () = until "InitWait" (fun () -> Xr_dom0.state c.cback = Xr_dom0.init_wait) in
        own c Xr_dom0.closed;
        let* () = halts "at Closed before it was connected" c ~ours:Xr_dom0.closed in
        St.before := ignore;
        Lwt.return_unit)
  in
  Lwt.return what

let cases =
  [ ("on", "the option on, a netvm that takes aggregated frames", uplink ~on:true ~takes:true ~relay_mtu:1500);
    ("no_feature", "the option on, a netvm that does not take them", uplink ~on:true ~takes:false ~relay_mtu:1500);
    ("off", "the option off, a netvm that takes them", uplink ~on:false ~takes:true ~relay_mtu:1500);
    ("small_mss", "the option on, a relay behind a link of 1,420 bytes", uplink ~on:true ~takes:true ~relay_mtu:1420);
    ("on_again", "the option on, and a netvm that takes them again", uplink ~on:true ~takes:true ~relay_mtu:1500);
    ("refused", "a netvm that answers every frame with an error", answered_with_errors ?but:None);
    ("refused_some", "a netvm that answers nine frames of ten with an error", answered_with_errors ~but:10);
    ("restarted", "the netvm started again", restarted);
    ("late_netvm", "a netvm that says what it can do some time after its vif is there", late_netvm);
    ("new_number", "a netvm set while we run, whose vif has another number", new_number);
    ("which_vif", "two vifs, one of them not to be taken", which_vif);
    ("attempt_unwatched", "the watch on the vif refused as we connect", attempt_unwatched);
    ("netvm_hangs", "the netvm hangs as the uplink ends", netvm_hangs);
    ("client_vanishes", "a client's directory gone between two reads", client_vanishes);
    ("watch_fails", "xenstore answers with an error", watch_fails);
    ("client_returns", "a client's driver loaded again, 20 times", client_returns);
    ("client_goes", "a client's vif taken away and attached again", client_goes);
    ("client_stays", "a client that does not close when we do", client_stays);
    ("client_breaks", "a client that breaks its ring each time", client_breaks);
    ("client_paused", "a client's vif in the pause after connections that failed", client_paused);
    ("pauses_leave_nothing", "2000 pauses of one vif", pauses_leave_nothing);
    ("two_vifs", "two vifs with one address", two_vifs);
    ("made_again", "a vif made again with another address", made_again);
    ("each_refused", "each request of an attach refused once", each_request `Refuse);
    ("each_destroyed", "a client destroyed at each request of an attach", each_request `Destroy);
    ("waits_starts", "a client that waits for each answer closes before it connects, our requests refused", each_answer `Starts);
    ("waits_returns", "a client that waits for each answer closes and comes back, our requests refused", each_answer `Returns);
    ("waits_goes", "dom0 takes the vif of a client that waits for each answer away, our requests refused", each_answer `Goes);
    ("client_halts", "a client that goes no further in its close", client_halts) ]

let () =
  Mirage_crypto_rng_unix.use_default ();
  Lwt.async_exception_hook := (fun e -> bad "an exception at Lwt's async hook: %s" (Printexc.to_string e));
  Logs.set_level ~all:true (Some Logs.Warning);
  Logs.set_reporter
    { Logs.report =
        (fun src _ ~over k msgf ->
          msgf (fun ?header:_ ?tags:_ fmt ->
              Format.kasprintf
                (fun m ->
                  (match !expected with
                   | Some l -> expected := Some (m :: l)
                   | None -> bad "logged by %s: %s" (Logs.Src.name src) m);
                  over ();
                  k ())
                fmt)) };
  let args = List.tl (Array.to_list Sys.argv) in
  List.iter (fun a -> if not (List.exists (fun (n, _, _) -> n = a) cases) then (prerr_endline ("no case " ^ a); exit 2)) args;
  let run = if args = [] then cases else List.filter (fun (n, _, _) -> List.mem n args) cases in
  let failed =
    List.filter
      (fun (name, what, f) ->
        n_wrong := 0;
        wrong := [];
        let line = try Lwt_main.run (f what ()) with e -> bad "exception %s" (Printexc.to_string e); what in
        Printf.printf "%s %s: %s%s\n%!" (if !n_wrong = 0 then "ok  " else "FAIL") name line
          (if !n_wrong = 0 then "" else Printf.sprintf "; wrong %d times: %s" !n_wrong (String.concat "; " (List.rev !wrong)));
        !n_wrong > 0)
      run
  in
  Printf.printf "%d of %d checks failed%s\n" (List.length failed) (List.length run)
    (if failed = [] then "" else ": " ^ String.concat " " (List.map (fun (n, _, _) -> n) failed));
  exit (if failed = [] then 0 else 1)
