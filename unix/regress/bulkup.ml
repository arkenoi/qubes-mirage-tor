(* regress bulk upload: our stack sends to a relay over a simulated link,
   as the uplink does when a client uploads through Tor (a stack with the
   uplink's windows, Membudget.uplink_window at 96 MB). The link carries
   [rate] Mbit/s each way with a one-way delay of half the [rtt]; the relay
   takes everything in order, offers 8 MB (scale 7), and acknowledges every
   second segment, or 5 ms after an odd one (a delayed ACK). Printed: what
   the relay had acknowledged 0.25, 0.5, 1 and 2 s after the connection
   was made (the ramp of slow start), and the rate over the rest. *)

open Lwt.Syntax

let run ~rate ~rtt ~secs =
  let d = rtt /. 2. and bps = rate *. 1e6 /. 8. in
  let term = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let tcp = Lwt_main.run (Term.connect_stack term) in
  let window = Memshim.uplink_window (88 lsl 20) in
  Term.TT.set_rx_window tcp window;
  Term.TT.set_tx_window tcp window;
  let relay_port = 9001 and isn = 5000l in
  let our_isn = ref 0l and our_port = ref 0 and scale = ref 0 in
  let rcv = ref 0 (* bytes the relay has in order *) and unacked_segs = ref 0 and ack_timer = ref false in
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
  (* the relay's segments reach our stack a one-way delay later *)
  let to_us_pipe = pipe (fun seg -> Lwt.async (fun () -> Term.TT.input tcp ~src:Raw.cli_ip ~dst:Raw.gw seg); Lwt.return_unit) in
  let to_us seg = to_us_pipe (Unix.gettimeofday () +. d) seg in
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
      (* SYN-ACK: MSS 1460, window scale 7 *)
      to_us (frame ~flags:(Raw.syn lor Raw.ack) ~opts:"\002\004\005\180\001\003\003\007" ())
    end
    else begin
      let n = Cstruct.length seg - hl in
      let seq = Int32.to_int (Int32.sub (Cstruct.BE.get_uint32 seg 4) (Int32.succ !our_isn)) in
      if n > 0 then begin
        if seq = !rcv then rcv := !rcv + n;
        incr unacked_segs;
        if !unacked_segs >= 2 || seq <> !rcv - n then ack_now ()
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
  term.lookup <- (fun _ -> Some (fun fill ->
      let buf = Cstruct.create 2048 in
      let n = fill buf in
      let seg = Cstruct.sub_copy buf 20 (n - 20) in
      let now = Unix.gettimeofday () in
      link_free := Float.max now !link_free +. (float_of_int n /. bps);
      to_relay (!link_free +. d) seg;
      Lwt.return_unit));
  let marks = [ 0.25; 0.5; 1.; 2. ] in
  let go =
    let* r = Term.TT.create_connection tcp (Raw.cli_ip, relay_port) in
    match r with
    | Error _ -> Lwt.fail_with "connect"
    | Ok flow ->
        let t0 = Unix.gettimeofday () in
        let cell = Cstruct.create 4096 in
        let rec writer () = let* r = Term.TT.write flow cell in match r with Ok () -> writer () | Error _ -> Lwt.return_unit in
        Lwt.async writer;
        let* at = Lwt_list.map_s (fun m -> let* () = Lwt_unix.sleep (t0 +. m -. Unix.gettimeofday ()) in Lwt.return !rcv) marks in
        let r2 = !rcv and t2 = Unix.gettimeofday () in
        let* () = Lwt_unix.sleep (t0 +. secs -. Unix.gettimeofday ()) in
        let steady = float_of_int (!rcv - r2) /. (Unix.gettimeofday () -. t2) in
        Lwt.return (at, steady)
  in
  let at, steady = Lwt_main.run go in
  Printf.printf "bulk upload: %.0f Mbit/s link, %.0f ms RTT, window %d KB: acknowledged %s; then %.1f Mbit/s\n%!" rate (rtt *. 1000.)
    (window / 1024)
    (String.concat ", " (List.map2 (fun m b -> Printf.sprintf "%.2f MB at %.2f s" (float_of_int b /. 1048576.) m) marks at))
    (steady *. 8. /. 1e6)
