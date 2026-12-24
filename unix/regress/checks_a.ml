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

(* When an uplink is given up because its netvm refuses the frames sent
   (Relink.refuses_all): what the netvm accepted and refused so far, as
   each look of a minute finds it, and at which look it is given up *)
let uplink_refused () =
  let run looks =
    let left = ref looks and n = ref 0 and slept = ref [] in
    let sleep s =
      slept := s :: !slept;
      if !left = [] then fst (Lwt.wait ()) else Lwt.return_unit
    in
    let answers () = let a = List.hd !left in left := List.tl !left; incr n; a in
    let p = Relink.refuses_all ~sleep ~answers in
    ((if Lwt.is_sleeping p then 0 else !n), List.for_all (( = ) 60) !slept)
  in
  let cases =
    [ ("all refused", [ (0, 12); (0, 24) ], 1);
      ("a trickle, all refused", [ (0, 4); (0, 8); (0, 12) ], 3);
      ("nothing sent", [ (0, 0); (0, 0); (0, 0) ], 0);
      ("one in a thousand taken", [ (1, 999); (2, 1998); (3, 2997) ], 0);
      ("refused from the third minute on", [ (50, 0); (90, 0); (90, 30) ], 3);
      ("refused for a while", [ (50, 0); (50, 9); (80, 40); (80, 49) ], 0) ]
  in
  let bad = List.filter (fun (_, looks, want) -> run looks <> (want, true)) cases in
  ( bad = [],
    Printf.sprintf "%d netvms that refuse frames, looked at once a minute; wrong: %s" (List.length cases)
      (if bad = [] then "none" else String.concat ", " (List.map (fun (n, looks, _) -> Printf.sprintf "%s (look %d)" n (fst (run looks))) bad)) )

(* UK17/CR-S3: a TLS handshake that raises leaves no flow behind, and no
   more than 32 relay connections are in progress or open at once *)
let uplink_flows_raise () =
  let aborted = ref 0 in
  let forever () = fst (Lwt.wait ()) in
  let f = Relink.flows () in
  let raising =
    Lwt_main.run
      (Lwt.catch
         (fun () ->
           Lwt.map
             (function Ok () -> "connected" | Error e -> "error: " ^ e)
             (Relink.connect f ~deadline:forever
                ~tcp_connect:(fun () -> Lwt.return (Ok "tcp"))
                ~tls:(fun _ -> failwith "handshake raised")
                ~abort:(fun _ -> incr aborted)
                ~ready:(fun ~forget:_ _ _ -> ())))
         (fun e -> Lwt.return ("raised " ^ Printexc.to_string e)))
  in
  let left = Relink.n_flows f and admitted = Relink.n_admitted f in
  (* 40 connects whose TCP connect never completes *)
  let g = Relink.flows () in
  let ps =
    List.init 40 (fun _ ->
        Relink.connect g ~deadline:forever ~tcp_connect:forever ~tls:(fun _ -> forever ()) ~abort:ignore
          ~ready:(fun ~forget:_ _ _ -> ()))
  in
  settle ();
  let refused = List.length (List.filter (fun p -> match Lwt.state p with Lwt.Return (Error _) -> true | _ -> false) ps) in
  let ok = String.starts_with ~prefix:"error" raising && left = 0 && admitted = 0 && !aborted = 1 && refused = 8 && Relink.n_admitted g = 32 in
  ( ok,
    Printf.sprintf "a TLS handshake that raises: %s, flows left %d, admitted %d, TCP aborted %d; 40 connects that hang: %d refused, %d admitted"
      raising left admitted !aborted refused (Relink.n_admitted g) )

(* An uplink rebuild (Relink.rebuild, as Uplink.serve calls it) whose first
   attempt never ends: Netif.connect waiting for a backend that never
   becomes Connected (the vif still naming the netvm that went). Before,
   the rebuild waited with it for good, the uplink down and nothing in the
   log. Now the attempt is cancelled at its deadline and a line says so.
   The second cannot be cancelled and makes an uplink only after its
   deadline: that one is handed to [late] (taken down), never used. The
   third fails; the fourth makes the uplink. [deadline] here is a promise
   the check resolves itself. *)
let uplink_rebuild_deadline ?(deadline_off = false) () =
  let deadlines = ref [] in
  let deadline () =
    let p, u = Lwt.task () in
    if not deadline_off then deadlines := u :: !deadlines;
    p
  in
  let fire () = match !deadlines with u :: _ -> (try Lwt.wakeup u () with Invalid_argument _ -> ()) | [] -> () in
  let warns = ref [] and sleeps = ref [] and late = ref [] in
  let attempts = ref 0 and cancelled = ref 0 and late_u = ref None in
  let connect c =
    incr attempts;
    match !attempts with
    | 1 ->
        let p, _ = Lwt.task () in
        Lwt.on_cancel p (fun () -> incr cancelled);
        p
    | 2 ->
        let p, u = Lwt.wait () in
        late_u := Some u;
        p
    | 3 -> Lwt.fail (Failure "no grant reference free")
    | _ -> Lwt.return ("uplink on " ^ c)
  in
  let r =
    Relink.rebuild
      ~config:(fun () -> Lwt.return "netvm")
      ~connect
      ~deadline:(fun _ -> deadline ())
      ~late:(fun t -> late := t :: !late)
      ~sleep:(fun s -> sleeps := s :: !sleeps; Lwt.return_unit)
      ~warn:(fun w -> warns := w :: !warns)
  in
  settle ();
  fire ();
  settle ();
  fire ();
  settle ();
  Option.iter (fun u -> Lwt.wakeup u "the late one") !late_u;
  settle ();
  let got = match Lwt.state r with Lwt.Return (c, t) -> c ^ ": " ^ t | Lwt.Sleep -> "still waiting" | Lwt.Fail e -> Printexc.to_string e in
  let warns = List.rev !warns and sleeps = List.rev !sleeps in
  (* a deadline that fails (its xenstore watch did) still ends the attempt *)
  let gave_up = ref false in
  let w =
    Relink.within
      ~deadline:(fun () -> if deadline_off then fst (Lwt.task ()) else Lwt.fail (Failure "the watch failed"))
      ~late:ignore
      (fun () ->
        let p, _ = Lwt.task () in
        Lwt.on_cancel p (fun () -> gave_up := true);
        p)
  in
  settle ();
  let failed_deadline = match Lwt.state w with Lwt.Return (Error `Timeout) -> "given up" | Lwt.Return (Ok ()) -> "made" | Lwt.Sleep -> "still waiting" | Lwt.Fail e -> Printexc.to_string e in
  let ok =
    got = "netvm: uplink on netvm" && !attempts = 4 && !cancelled = 1 && !late = [ "the late one" ]
    && List.length warns = 3 && sleeps = [ 5; 10; 15 ] && failed_deadline = "given up" && !gave_up
  in
  ( ok,
    Printf.sprintf "a first attempt that never ends, a second that ends after its deadline, a third that fails: the rebuild %s after %d attempts (%d cancelled at its deadline), late uplinks taken down: [%s]; lines: %s; waits %s s; an attempt whose deadline fails: %s (cancelled %b)"
      got !attempts !cancelled (String.concat "; " !late) (String.concat " | " warns)
      (String.concat "," (List.map string_of_int sleeps)) failed_deadline !gave_up )
