(* regress bulk upload: our stack sends to a relay over a simulated link,
   as the uplink does when a client uploads through Tor (a stack with the
   uplink's windows, Membudget.uplink_window at 96 MB). The link carries
   [rate] Mbit/s each way with a one-way delay of half the [rtt]; the relay
   keeps what comes out of order, offers 8 MB (scale 7), and acknowledges every
   second segment, or 5 ms after an odd one (a delayed ACK). Printed: what
   the relay had acknowledged 0.25, 0.5, 1 and 2 s after the connection
   was made (the ramp of slow start), and the rate over the rest. The
   writer writes [record] bytes at a time (4,096; a relay's channel writes
   one TLS record for a cell, 536 or 543 bytes).

   With [tso] the stack sends aggregated segments (Term.TT.set_tso: up to
   64,240 bytes, a whole number of MSS) and the link cuts each at the
   MSS, as a netvm does with the GSO frames of a netfront it takes them
   from; [relay_mss] is the MSS the relay's SYN-ACK offers (1460). A
   frame longer than the link (1,514 bytes) is cut only if the netfront
   marks it as aggregated: one of up to [unmarked] bytes is not, and a
   netvm that forwards it drops it, as Linux does (DF set, longer than
   the MTU). The net-xen patch's netfront marks every one ([unmarked]
   1,514, the default).

   Losses. [loss] (MB): the first sending of the segment holding that
   offset is lost, after the cut; [lose] of them in a row (1). With
   [whole], the frame our stack wrote with that offset in it is lost
   before the cut, all of its segments at once ([lose] such frames in a
   row). The time until the relay has all of what was lost is printed
   too (a fast retransmission takes about a round trip; a retransmission
   timeout at least 667 ms). [queue] (KB): the link holds that much
   waiting for its turn, and drops a segment for which there is no room
   (a router's queue); without it, any amount.

   The relay checks every byte it is given (offset mod 251). Returned:
   what our stack wrote and what the relay saw (see [stats]); the
   connection is reset at the end, so that a run that follows in the same
   process has the machine for itself. *)

open Lwt.Syntax

type stats = {
  mutable ours : int; (* segments with data our stack wrote *)
  mutable ours_bytes : int;
  mutable longest : int; (* their longest payload *)
  mutable over_mss : int; (* those longer than the MSS *)
  mutable not_whole : int; (* of those, not a whole number of MSS *)
  mutable rexmits : int; (* segments resending data sent before *)
  mutable longest_rexmit : int;
  mutable half_page : int; (* frames longer than the link, 1,514 bytes, and no longer than half a page, 2,048 *)
  mutable unmarked_dropped : int; (* frames longer than the link the netfront would not have marked *)
  mutable queue_dropped : int; (* segments the link had no room for *)
  mutable wire : int; (* segments the relay got (after the link's cutting) *)
  mutable wire_longest : int;
  mutable wire_bytes : int; (* their payload *)
  mutable bad_bytes : int; (* bytes the relay got wrong *)
  mutable acked : int; (* bytes the relay had in order at the end *)
  mutable steady_bps : float;
  mutable recovered_s : float option;
}

let run ?loss ?(lose = 1) ?(whole = false) ?queue ?(unmarked = 1514) ?(record = 4096) ?(tso = false) ?(relay_mss = 1460) ?(quiet = false)
    ~rate ~rtt ~secs () =
  let st = { ours = 0; ours_bytes = 0; longest = 0; over_mss = 0; not_whole = 0; rexmits = 0; longest_rexmit = 0;
             half_page = 0; unmarked_dropped = 0; queue_dropped = 0;
             wire = 0; wire_longest = 0; wire_bytes = 0; bad_bytes = 0; acked = 0; steady_bps = 0.; recovered_s = None } in
  let d = rtt /. 2. and bps = rate *. 1e6 /. 8. in
  let term = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let tcp = Lwt_main.run (Term.connect_stack term) in
  let window = Memshim.uplink_window (88 lsl 20) in
  Term.TT.set_rx_window tcp window;
  Term.TT.set_tx_window tcp window;
  if tso then Term.TT.set_tso tcp (65535 - 54);
  let relay_port = 9001 and isn = 5000l in
  let our_isn = ref 0l and our_port = ref 0 and scale = ref 0 in
  let rcv = ref 0 (* bytes the relay has in order *) and unacked_segs = ref 0 and ack_timer = ref false in
  (* the first sending of what holds [lose_at] is lost, [to_lose] times
     in a row; [lost]: when the first was, and where the last one ended *)
  let lose_at = ref (match loss with Some mb -> int_of_float (mb *. 1048576.) | None -> max_int) and to_lose = ref lose in
  let lost = ref None and recovered = ref None in
  let is_lost seq n =
    if n > 0 && !to_lose > 0 && seq <= !lose_at && !lose_at < seq + n then begin
      decr to_lose;
      lose_at := seq + n;
      let t0 = match !lost with Some (t0, _) -> t0 | None -> Unix.gettimeofday () in
      lost := Some (t0, seq + n);
      true
    end
    else false
  in
  let ooo = Hashtbl.create 64 in
  (* the stream's byte at [off] *)
  let byte off = off mod 251 in
  let check_bytes seg hl seq =
    for i = 0 to Cstruct.length seg - hl - 1 do
      if Cstruct.get_uint8 seg (hl + i) <> byte (seq + i) then st.bad_bytes <- st.bad_bytes + 1
    done
  in
  let frame ~flags ?(opts = "") () =
    let hl = 20 + String.length opts in
    let seg = Cstruct.create hl in
    Cstruct.BE.set_uint16 seg 0 relay_port;
    Cstruct.BE.set_uint16 seg 2 !our_port;
    Cstruct.BE.set_uint32 seg 4 (if flags land Raw.syn <> 0 then isn else Int32.succ isn);
    Cstruct.BE.set_uint32 seg 8 (Int32.add !our_isn (Int32.of_int (1 + !rcv)));
    Cstruct.set_uint8 seg 12 ((hl / 4) lsl 4);
    Cstruct.set_uint8 seg 13 flags;
    Cstruct.BE.set_uint16 seg 14 65535;
    Cstruct.blit_from_string opts 0 seg 20 (String.length opts);
    seg
  in
  (* each direction in order: a queue of (when, segment) and one thread *)
  let pipe handle =
    let q = Queue.create () and cond = Lwt_condition.create () in
    let rec loop () =
      match Queue.peek_opt q with
      | None -> let* () = Lwt_condition.wait cond in loop ()
      | Some (at, seg) ->
          let now = Unix.gettimeofday () in
          let* () = if at > now then Lwt_unix.sleep (at -. now) else Lwt.return_unit in
          ignore (Queue.pop q);
          let* () = handle seg in
          loop ()
    in
    Lwt.async loop;
    fun at seg -> Queue.push (at, seg) q; Lwt_condition.signal cond ()
  in
  (* the relay's segments reach our stack a one-way delay later, as the
     uplink's netfront hands them over: what arrived since its last look,
     every millisecond, one after another in one batch *)
  let inbound = Queue.create () and over = ref false in
  let rec ring () =
    let* () = Lwt_unix.sleep 0.001 in
    if !over then Lwt.return_unit else
    let now = Unix.gettimeofday () in
    let rec batch () =
      match Queue.peek_opt inbound with
      | Some (at, seg) when at <= now ->
          ignore (Queue.pop inbound);
          Lwt.async (fun () -> Term.TT.input tcp ~src:Raw.cli_ip ~dst:Raw.gw seg);
          batch ()
      | _ -> ()
    in
    batch ();
    ring ()
  in
  Lwt.async ring;
  let to_us seg = Queue.push (Unix.gettimeofday () +. d, seg) inbound in
  let ack_now () = unacked_segs := 0; to_us (frame ~flags:Raw.ack ()) in
  let scale_of opts =
    let rec go i = if i + 2 >= String.length opts then 0 else match Char.code opts.[i] with
      | 0 -> 0 | 1 -> go (i + 1) | 3 -> Char.code opts.[i + 2] | _ -> go (i + max 2 (Char.code opts.[i + 1])) in
    go 0
  in
  ignore scale;
  let at_relay seg =
    let flags = Cstruct.get_uint8 seg 13 and hl = (Cstruct.get_uint8 seg 12 lsr 4) * 4 in
    if flags land Raw.syn <> 0 then begin
      our_isn := Cstruct.BE.get_uint32 seg 4;
      our_port := Cstruct.BE.get_uint16 seg 0;
      scale := scale_of (Cstruct.to_string (Cstruct.sub seg 20 (hl - 20)));
      (* SYN-ACK: MSS [relay_mss] (1460), window scale 7 *)
      let mss = Printf.sprintf "\002\004%c%c" (Char.chr (relay_mss lsr 8)) (Char.chr (relay_mss land 0xff)) in
      to_us (frame ~flags:(Raw.syn lor Raw.ack) ~opts:(mss ^ "\001\003\003\007") ())
    end
    else begin
      let n = Cstruct.length seg - hl in
      let seq = Int32.to_int (Int32.sub (Cstruct.BE.get_uint32 seg 4) (Int32.succ !our_isn)) in
      if n > 0 then begin st.wire <- st.wire + 1; st.wire_bytes <- st.wire_bytes + n; st.wire_longest <- max st.wire_longest n end;
      if (not whole) && is_lost seq n then ()
      else if n > 0 then begin
        check_bytes seg hl seq;
        (* in order, or kept for later, as a relay's stack does; what
           was sent again may be cut elsewhere than it was at first *)
        let had = !rcv in
        if seq <= !rcv then begin
          rcv := max !rcv (seq + n);
          let rec fill () =
            let to_ = Hashtbl.fold (fun s k a -> if s <= a then max a (s + k) else a) ooo !rcv in
            if to_ > !rcv then begin rcv := to_; fill () end
          in
          if Hashtbl.length ooo > 0 then begin
            fill ();
            Hashtbl.filter_map_inplace (fun s k -> if s + k <= !rcv then None else Some k) ooo
          end
        end
        else Hashtbl.replace ooo seq (max n (Option.value ~default:0 (Hashtbl.find_opt ooo seq)));
        (match !lost, !recovered with
         | Some (t0, end_), None when !rcv >= end_ && !to_lose = 0 -> recovered := Some (Unix.gettimeofday () -. t0)
         | _ -> ());
        incr unacked_segs;
        if !unacked_segs >= 2 || seq <> had || !rcv <> seq + n then ack_now ()
        else if not !ack_timer then begin
          ack_timer := true;
          Lwt.async (fun () -> let* () = Lwt_unix.sleep 0.005 in ack_timer := false; if !unacked_segs > 0 then ack_now (); Lwt.return_unit)
        end
      end
    end
  in
  (* our segments go out at the link's rate, then a one-way delay *)
  let to_relay = pipe (fun seg -> at_relay seg; Lwt.return_unit) in
  let link_free = ref 0. in
  let sent_to = ref 0 (* the highest offset sent so far *) in
  let wire seg =
    let n = Cstruct.length seg + 20 in
    let now = Unix.gettimeofday () in
    let waiting = (!link_free -. now) *. bps in
    match queue with
    | Some kb when waiting +. float_of_int n > float_of_int (kb * 1024) -> st.queue_dropped <- st.queue_dropped + 1
    | _ ->
        link_free := Float.max now !link_free +. (float_of_int n /. bps);
        to_relay (!link_free +. d) seg
  in
  term.lookup <- (fun _ -> if !over then None else Some (fun fill ->
      let buf = Cstruct.create (if tso then 65536 else 2048) in
      let n = fill buf in
      let seg = Cstruct.sub_copy buf 20 (n - 20) in
      let hl = (Cstruct.get_uint8 seg 12 lsr 4) * 4 in
      let len = Cstruct.length seg - hl in
      let seq = Int32.to_int (Int32.sub (Cstruct.BE.get_uint32 seg 4) (Int32.succ !our_isn)) in
      let data = len > 0 && Cstruct.get_uint8 seg 13 land Raw.syn = 0 in
      if data then begin
        st.ours <- st.ours + 1;
        st.ours_bytes <- st.ours_bytes + len;
        st.longest <- max st.longest len;
        if len > relay_mss then begin
          st.over_mss <- st.over_mss + 1;
          if len mod relay_mss <> 0 then st.not_whole <- st.not_whole + 1
        end;
        if seq < !sent_to then begin
          st.rexmits <- st.rexmits + 1;
          st.longest_rexmit <- max st.longest_rexmit len
        end;
        sent_to := max !sent_to (seq + len)
      end;
      let frame = 14 + n in
      if frame > 1514 && frame <= 2048 then st.half_page <- st.half_page + 1;
      if frame > 1514 && frame <= unmarked then st.unmarked_dropped <- st.unmarked_dropped + 1
      else if whole && data && is_lost seq len then ()
      (* the netvm cuts an aggregated segment at the MSS (Linux's GSO:
         the header repeated, the sequence number advanced) *)
      else if len <= relay_mss then wire seg
      else begin
        let off = ref 0 in
        while !off < len do
          let k = min relay_mss (len - !off) in
          let piece = Cstruct.create (hl + k) in
          Cstruct.blit seg 0 piece 0 hl;
          Cstruct.blit seg (hl + !off) piece hl k;
          Cstruct.BE.set_uint32 piece 4 (Int32.add (Cstruct.BE.get_uint32 seg 4) (Int32.of_int !off));
          wire piece;
          off := !off + k
        done
      end;
      Lwt.return_unit));
  let marks = [ 0.25; 0.5; 1.; 2. ] in
  let go =
    let* r = Term.TT.create_connection tcp (Raw.cli_ip, relay_port) in
    match r with
    | Error _ -> Lwt.fail_with "connect"
    | Ok flow ->
        let t0 = Unix.gettimeofday () in
        let written = ref 0 in
        let rec writer () =
          let cell = Cstruct.create record in
          for i = 0 to record - 1 do Cstruct.set_uint8 cell i (byte (!written + i)) done;
          written := !written + record;
          let* r = Term.TT.write flow cell in match r with Ok () -> writer () | Error _ -> Lwt.return_unit in
        Lwt.async writer;
        let* at = Lwt_list.map_s (fun m -> let* () = Lwt_unix.sleep (t0 +. m -. Unix.gettimeofday ()) in Lwt.return !rcv) marks in
        let r2 = !rcv and t2 = Unix.gettimeofday () in
        let* () = Lwt_unix.sleep (t0 +. secs -. Unix.gettimeofday ()) in
        let steady = float_of_int (!rcv - r2) /. (Unix.gettimeofday () -. t2) in
        over := true;
        Term.TT.abort flow;
        Lwt.return (at, steady)
  in
  let c0 = Sys.time () and w0 = Gc.minor_words () +. (Gc.quick_stat ()).Gc.major_words -. (Gc.quick_stat ()).Gc.promoted_words in
  let at, steady = Lwt_main.run go in
  let cpu = Sys.time () -. c0 and words = Gc.minor_words () +. (Gc.quick_stat ()).Gc.major_words -. (Gc.quick_stat ()).Gc.promoted_words -. w0 in
  st.acked <- !rcv;
  st.steady_bps <- steady;
  st.recovered_s <- !recovered;
  if not quiet then begin
  Printf.printf "bulk upload: %.0f Mbit/s link, %.0f ms RTT, window %d KB: acknowledged %s; then %.1f Mbit/s%s\n%!" rate (rtt *. 1000.)
    (window / 1024)
    (String.concat ", " (List.map2 (fun m b -> Printf.sprintf "%.2f MB at %.2f s" (float_of_int b /. 1048576.) m) marks at))
    (steady *. 8. /. 1e6)
    (match loss, !recovered with
     | None, _ -> ""
     | Some mb, dt ->
         let what = (if whole then "a whole frame" else "a segment") ^ if lose > 1 then Printf.sprintf " (%d in a row)" lose else "" in
         let bytes = match !lost with Some (_, end_) -> end_ - int_of_float (mb *. 1048576.) | None -> 0 in
         Printf.sprintf "; %s lost at %.1f MB (%d bytes from there), %s (%.2f MB acknowledged in all)" what mb bytes
           (match dt with Some dt -> Printf.sprintf "the relay had it %.3f s later" dt | None -> "not recovered")
           (float_of_int !rcv /. 1048576.))
  ;
  let mb = float_of_int (max 1 st.ours_bytes) /. 1048576. in
  Printf.printf "bulk upload%s per MB sent: CPU %.2f ms, %.0f words allocated (the simulated relay and link included)\n%!"
    (if tso then " (TSO)" else "") (cpu *. 1000. /. mb) (words /. mb);
  Printf.printf "bulk upload%s: our segments %d (%.1f a MB), the longest %d bytes, %d longer than the MSS (%d of them not a whole number of MSS, %d in a frame of half a page or less), %d retransmissions (the longest %d bytes); the relay got %d segments (%.1f a MB of what it got, the longest %d bytes); %d bytes wrong\n%!"
    (if tso then " (TSO)" else "") st.ours (float_of_int st.ours /. (float_of_int (max 1 st.ours_bytes) /. 1048576.)) st.longest st.over_mss st.not_whole st.half_page st.rexmits st.longest_rexmit
    st.wire (float_of_int st.wire /. (float_of_int (max 1 st.wire_bytes) /. 1048576.)) st.wire_longest st.bad_bytes;
  if unmarked > 1514 then
    Printf.printf "bulk upload: %d frames longer than the link and not marked, dropped by the netvm\n%!" st.unmarked_dropped;
  (match queue with
   | Some kb -> Printf.printf "bulk upload: %d segments dropped for want of room in the link's queue of %d KB\n%!" st.queue_dropped kb
   | None -> ())
  end;
  st
