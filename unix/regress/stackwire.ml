(* What the uplink's TCP and IPv4 layers (Tcp.Flow over Static_ipv4, with
   the uplink's windows) write for one scripted connection to a relay
   played here, when nothing told them to aggregate (no set_tso): every
   packet whole, headers and payload, in order. The transcript is the same
   at every run, so its digest can be compared with the one an older
   library gave (regress stack_off_wire): what the stack draws at random
   is taken out ([plain]), the relay's segments are handed in at once, and
   each step waits for what it expects, not for a time (only the
   retransmission timeouts take their 667 ms).

   The script: writes of one Tor cell's record and of many MSS; whole
   flights acknowledged; a retransmission timeout; duplicate ACKs, a fast
   retransmission and the ones that follow the ACK of each; a FIN with its
   data, retransmitted. Every ACK is of whole segments: what is sent again
   after one that falls inside a segment is what this patch changed for
   every connection ([inside_recovery], and regress tcp_partial_ack).

   Nothing is used here that mirage-tcpip got later than the uplink's
   windows, so that it compiles against the library as it was before
   set_tso. *)

open Lwt.Syntax

let us = Ipaddr.V4.of_string_exn "10.137.0.10"
let relay = Ipaddr.V4.of_string_exn "10.137.0.1"

module Eth = struct
  type error = [ `Exceeds_mtu ]

  let pp_error ppf (_ : error) = Format.pp_print_string ppf "exceeds MTU"

  type t = { mutable on_packet : Cstruct.t -> unit }

  let disconnect _ = Lwt.return_unit
  let mac _ = Macaddr.of_string_exn "00:16:3e:5e:6c:00"
  let mtu _ = 1500
  let input ~arpv4:_ ~ipv4:_ ~ipv6:_ _ _ = Lwt.return_unit

  let write t ?src:_ _dst _proto ?(size = 1500) fill =
    if size > 1500 then Lwt.return (Error `Exceeds_mtu)
    else begin
      let b = Cstruct.create size in
      let n = fill b in
      t.on_packet (Cstruct.sub b 0 n);
      Lwt.return (Ok ())
    end
end

module Arp = struct
  type t = unit
  type error = [ `Timeout ]

  let disconnect () = Lwt.return_unit
  let pp_error ppf (_ : error) = Format.pp_print_string ppf "timeout"
  let pp ppf () = Format.pp_print_string ppf "arp"
  let get_ips () = []
  let set_ips () _ = Lwt.return_unit
  let remove_ip () _ = Lwt.return_unit
  let add_ip () _ = Lwt.return_unit
  let query () _ = Lwt.return (Ok (Macaddr.of_string_exn "00:16:3e:00:00:01"))
  let input () _ = Lwt.return_unit
end

module I = Static_ipv4.Make (Eth) (Arp)
module T = Tcp.Flow.Make (I)

type seg = { off : int; len : int; flags : int; data : string }

type run = {
  log : Buffer.t; (* every packet written *)
  mutable packets : int;
  mutable segs : seg list; (* our segments since the last [take], newest first; offsets from our ISN *)
  mutable top : int; (* the end of what was sent *)
  mutable our_isn : int32;
  mutable our_port : int;
}

let fin = 0x01
and syn = 0x02
and ack_flag = 0x10

let byte off = Char.chr (off * 7 mod 251)

(* A packet of ours without what was drawn at random: the source port as
   0, the sequence number counted from the connection's first, and the
   checksum over both as 0 if it is right (left as it is if not) *)
let plain p ~isn =
  let q = Cstruct.of_string (Cstruct.to_string p) in
  let s = Cstruct.shift q 20 in
  let pseudo = Cstruct.create 12 in
  Cstruct.blit q 12 pseudo 0 8;
  Cstruct.BE.set_uint16 pseudo 8 6;
  Cstruct.BE.set_uint16 pseudo 10 (Cstruct.length s);
  if Tcpip_checksum.ones_complement_list [ pseudo; s ] = 0 then Cstruct.BE.set_uint16 s 16 0;
  Cstruct.BE.set_uint16 s 0 0;
  Cstruct.BE.set_uint32 s 4 (Int32.sub (Cstruct.BE.get_uint32 s 4) isn);
  Cstruct.to_string q

(* A connection to a relay whose MSS is [mss], and what [script] does with it *)
let with_connection ~mss script =
  let r = { log = Buffer.create 65536; packets = 0; segs = []; top = 0; our_isn = 0l; our_port = 0 } in
  let eth = { Eth.on_packet = ignore } in
  let isn = 7000l in
  Lwt_main.run
    (let* ip = I.connect ~no_init:true ~cidr:(Ipaddr.V4.Prefix.make 24 us) eth () in
     let* tcp = T.connect ip in
     T.set_rx_window tcp 131072;
     T.set_tx_window tcp 131072;
     let to_us ?(opts = "") flags ack =
       let hl = 20 + String.length opts in
       let s = Cstruct.create hl in
       Cstruct.BE.set_uint16 s 0 9001;
       Cstruct.BE.set_uint16 s 2 r.our_port;
       Cstruct.BE.set_uint32 s 4 (if flags land syn <> 0 then isn else Int32.succ isn);
       Cstruct.BE.set_uint32 s 8 (Int32.add r.our_isn (Int32.of_int (1 + ack)));
       Cstruct.set_uint8 s 12 ((hl / 4) lsl 4);
       Cstruct.set_uint8 s 13 flags;
       Cstruct.BE.set_uint16 s 14 65535;
       Cstruct.blit_from_string opts 0 s 20 (String.length opts);
       Lwt.async (fun () -> T.input tcp ~src:relay ~dst:us s)
     in
     eth.on_packet <-
       (fun p ->
         let s = Cstruct.shift p 20 in
         let hl = (Cstruct.get_uint8 s 12 lsr 4) * 4 and flags = Cstruct.get_uint8 s 13 in
         if flags land syn <> 0 then r.our_isn <- Cstruct.BE.get_uint32 s 4;
         Buffer.add_string r.log (plain p ~isn:r.our_isn);
         r.packets <- r.packets + 1;
         if flags land syn <> 0 then begin
           r.our_port <- Cstruct.BE.get_uint16 s 0;
           (* the relay's MSS, window scale 7 *)
           to_us ~opts:(Printf.sprintf "\002\004%c%c\001\003\003\007" (Char.chr (mss lsr 8)) (Char.chr (mss land 0xff))) (syn lor ack_flag) 0
         end
         else begin
           let len = Cstruct.length s - hl in
           let off = Int32.to_int (Int32.sub (Cstruct.BE.get_uint32 s 4) (Int32.succ r.our_isn)) in
           r.segs <- { off; len; flags; data = Cstruct.to_string (Cstruct.shift s hl) } :: r.segs;
           r.top <- max r.top (off + len + if flags land fin <> 0 then 1 else 0)
         end);
     let* flow = T.create_connection tcp (relay, 9001) in
     match flow with
     | Error _ -> Lwt.fail_with "stackwire: no connection"
     | Ok flow ->
         (* nothing written for 20 ms: what a step brings is there at once *)
         let rec quiet () =
           let n = r.packets in
           let* () = Lwt_unix.sleep 0.02 in
           if r.packets = n then Lwt.return_unit else quiet ()
         in
         let* () = quiet () in
         script r ~ack:(fun n -> to_us ack_flag n; quiet ()) ~quiet flow)
  |> fun () -> r

let take r =
  let l = List.rev r.segs in
  r.segs <- [];
  l

(* the next packet, whenever its timer writes it *)
let next r ~quiet =
  let n = r.packets in
  let rec go left =
    if r.packets > n then quiet ()
    else if left = 0 then Lwt.fail_with "stackwire: nothing was retransmitted"
    else
      let* () = Lwt_unix.sleep 0.001 in
      go (left - 1)
  in
  go 30_000

let script ~mss r ~ack ~quiet flow =
  let written = ref 0 in
  let write n =
    let b = Cstruct.create n in
    for i = 0 to n - 1 do Cstruct.set_char b i (byte (!written + i)) done;
    written := !written + n;
    let* w = T.write flow b in
    match w with Ok () -> Lwt.return_unit | Error _ -> Lwt.fail_with "stackwire: a write failed"
  in
  let rec drain () = let* () = ack r.top in if r.top < !written then drain () else Lwt.return_unit in
  (* records of one cell each, as the channel writes them *)
  let cells = Lwt_list.iter_s write (List.init 40 (fun i -> if i mod 10 = 9 then 1057 else 543)) in
  let* () = quiet () in
  let* () = drain () in
  let* () = cells in
  (* many MSS at once: the buffer is never empty, the window opens *)
  let big = write 200_000 in
  let* () = quiet () in
  let* () = drain () in
  let* () = big in
  (* a flight and then silence: the timeout, and what the ACK of what it
     sent again brings, and the next *)
  let base = r.top in
  let part = write 40_000 in
  let* () = quiet () in
  let* () = next r ~quiet in
  let* () = ack (base + mss) in
  let* () = ack (base + (2 * mss)) in
  let* () = drain () in
  let* () = part in
  (* the first segment of a flight lost: three duplicates of the ACK
     before it, the fast retransmission, two more segments lost, all there *)
  let base = r.top in
  let lost = write 60_000 in
  let* () = quiet () in
  let rec dup k = if k = 0 then Lwt.return_unit else let* () = ack base in dup (k - 1) in
  let* () = dup 5 in
  let seg = match List.find_opt (fun s -> s.off = base) r.segs with Some s -> s.len | None -> 0 in
  let* () = ack (base + seg) in
  let* () = ack (base + (2 * seg)) in
  let* () = drain () in
  let* () = lost in
  (* the last bytes and the FIN, sent again by the timer *)
  let last = write 1000 in
  let closed = T.close flow in
  let* () = last in
  let* () = quiet () in
  let* () = next r ~quiet in
  let* () = ack r.top in
  closed

let transcript ~mss = with_connection ~mss (script ~mss)

(* An ACK of [inside] bytes of the segment a fast retransmission just
   sent, then silence: what the stack sends of that flight at once, and
   what it sends when its timer goes off, and of each segment whether the
   bytes are the stream's at the sequence number they carry *)
let inside_recovery ~inside =
  let at_once = ref [] and later = ref [] in
  let script r ~ack ~quiet flow =
    let b = Cstruct.create 20_000 in
    for i = 0 to 19_999 do Cstruct.set_char b i (byte i) done;
    let w = T.write flow b in
    let* () = quiet () in
    let* () = ack r.top in
    let base = r.top in
    ignore (take r);
    let* () = ack base in
    let* () = ack base in
    let* () = ack base in
    let* () = ack base in
    ignore (take r);
    (* offsets from the flight's start *)
    let seen () = List.map (fun s -> (s.off - base, s.len, String.equal s.data (String.init s.len (fun i -> byte (s.off + i))))) (take r) in
    let* () = ack (base + inside) in
    at_once := seen ();
    let* () = next r ~quiet in
    later := seen ();
    let* () = ack r.top in
    Lwt.map ignore w
  in
  let _ : run = with_connection ~mss:1460 script in
  (!at_once, !later)

(* The source ports of [n] connections opened one after the other to a
   relay that does not answer; None for one that got no port *)
let dialled n =
  let eth = { Eth.on_packet = ignore } in
  Lwt_main.run
    (let* ip = I.connect ~no_init:true ~cidr:(Ipaddr.V4.Prefix.make 24 us) eth () in
     let* tcp = T.connect ip in
     Lwt.return
       (List.init n (fun _ ->
            let port = ref None in
            eth.on_packet <- (fun p -> port := Some (Cstruct.BE.get_uint16 p 20));
            Lwt.async (fun () -> Lwt.map ignore (T.create_connection tcp (relay, 9001)));
            !port)))
