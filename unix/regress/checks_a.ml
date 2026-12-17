(* Checks of the Xen-side glue's decisions that need no Xen (torsignal.ml,
   relink.ml, links to ../../unikernel/): each returns (ok, what it saw),
   and regress.ml reports it. *)

let settle () =
  let rec go n = if n = 0 then Lwt.return_unit else Lwt.bind (Lwt.pause ()) (fun () -> go (n - 1)) in
  Lwt_main.run (go 20)

(* UK21: 100 changes of the Tor state while dom0 takes its time with the
   first notice: one call in progress at a time, and the latest state sent
   when it ends *)
let signal_single_flight () =
  let in_progress = ref 0 and peak = ref 0 and started = ref [] and ends = Queue.create () in
  let call n =
    incr in_progress;
    peak := max !peak !in_progress;
    started := n :: !started;
    let p, u = Lwt.wait () in
    Queue.push u ends;
    Lwt.finalize (fun () -> p) (fun () -> decr in_progress; Lwt.return_unit)
  in
  let f = Torsignal.flight call in
  for i = 1 to 100 do Torsignal.send f (if i mod 2 = 0 then 100 else 200) done;
  settle ();
  let during = !peak in
  (* dom0 answers, one call after the other *)
  let rec answer () = match Queue.take_opt ends with Some u -> Lwt.wakeup u (); settle (); answer () | None -> () in
  answer ();
  let sent = List.rev !started in
  let ok = during = 1 && !peak = 1 && sent = [ 200; 100 ] && !in_progress = 0 && not (Torsignal.in_flight f) in
  ( ok,
    Printf.sprintf "100 state changes while the first call waits: at most %d call(s) in progress; calls made %s; none left %b" !peak
      (String.concat "," (List.map string_of_int sent)) (!in_progress = 0) )

(* UK04: an uplink that keeps going within a minute is rebuilt after 10 s,
   then 20, 40, ... up to 5 minutes; one that lasted longer resets it *)
let uplink_backoff () =
  let b = Relink.backoff () in
  let waits = List.map (fun lasted -> Relink.next_wait b ~lasted) [ 5.; 5.; 30.; 5.; 5.; 5.; 5.; 5.; 59.; 3600.; 5. ] in
  let ok = waits = [ 10.; 20.; 40.; 80.; 160.; 300.; 300.; 300.; 300.; 0.; 10. ] && b.Relink.rebuilds = 11 in
  ( ok,
    Printf.sprintf "uplinks lasting 5,5,30,5,5,5,5,5,59,3600,5 s: waits %s s; rebuilds counted %d"
      (String.concat "," (List.map (fun w -> Printf.sprintf "%.0f" w) waits)) b.Relink.rebuilds )
