(* Checks of the patches to the Xen-side libraries (patches/), on unix:
   copies of shared-memory-ring, mirage-xen's timer heap and grant table,
   mirage-net-xen, ocaml-xenstore's client, ocaml-vchan and mirage-qubes'
   qrexec agent, made by scripts/vendor-xenlibs.sh, with glue/ standing in
   for Xen. Each check runs in a process of its own, as unix/regress's do.

     xenregress.exe              every check
     xenregress.exe NAME ...     those
     xenregress.exe list
     xenregress.exe bench ring|netback N   throughput of the patched paths

   Each check fails on the libraries without the patches (vendor-xenlibs.sh
   on a tree without them), and passes with them. *)

let failed = ref 0

let check name ok fmt =
  Printf.ksprintf
    (fun msg ->
      if not ok then incr failed;
      Printf.printf "%s %s: %s\n%!" (if ok then "ok  " else "FAIL") name msg)
    fmt

(* warnings from the libraries, on stderr, and counted *)
let warnings = ref 0

let () =
  Logs.set_level (Some Logs.Warning);
  Logs.set_reporter
    { Logs.report =
        (fun src level ~over k msgf ->
          incr warnings;
          msgf (fun ?header:_ ?tags:_ fmt ->
              Format.kfprintf
                (fun _ -> over (); k ())
                Format.err_formatter
                ("[%s %s] " ^^ fmt ^^ "@.")
                (Logs.level_to_string (Some level))
                (Logs.Src.name src))) }

(* let what the threads started can do run *)
let settle () =
  let rec go n = if n = 0 then Lwt.return_unit else Lwt.bind (Lwt.pause ()) (fun () -> go (n - 1)) in
  Lwt_main.run (go 50)

let state p = match Lwt.state p with Lwt.Return _ -> "resolved" | Lwt.Fail e -> "failed (" ^ Printexc.to_string e ^ ")" | Lwt.Sleep -> "pending"

let mask = 0xFFFF_FFFF

(* the checks and benchmarks, each section adding its own *)
let tests : (string * (unit -> unit)) list ref = ref []
let benches : (string * (int -> unit)) list ref = ref []
let add l = tests := !tests @ l

let time f = let t0 = Unix.gettimeofday () in f (); Unix.gettimeofday () -. t0

(* ==== ring ==== *)

(* ---------- shared-memory-ring (F1) ---------- *)

exception Stop

(* [ack f] with a callback that counts, cut off at [cap] *)
let count_acks ?(cap = 1000) ack =
  let n = ref 0 in
  let outcome =
    try
      ack (fun _ -> incr n; if !n >= cap then raise Stop);
      "returned"
    with
    | Stop -> Printf.sprintf "cut off at %d (the loop does not end)" cap
    | e -> "raised " ^ Printexc.to_string e
  in
  (!n, outcome)

let contains s sub =
  let n = String.length s and m = String.length sub in
  let rec at i = i + m <= n && (String.sub s i m = sub || at (i + 1)) in
  at 0

let raised_overflow outcome = String.starts_with ~prefix:"raised " outcome && contains outcome "Ring_overflow"

(* a netif-sized ring: 12-byte slots, 256 of them; req_prod at 0, rsp_prod at 8 *)
let mk_ring () =
  let buf = Cstruct.create 4096 in
  (buf, Ring.Rpc.of_buf ~buf ~idx_size:12 ~name:"check")

(* the private counters are the first two fields of Front.t
   (req_prod_pvt, rsp_cons) and Back.t (rsp_prod_pvt, req_cons), with or
   without the patch: start them near 2^32 without 2^32 slots of traffic *)
let set_counters r a b =
  Obj.set_field (Obj.repr r) 0 (Obj.repr (a : int));
  Obj.set_field (Obj.repr r) 1 (Obj.repr (b : int))

let ring_index () =
  (* Back: a producer index 10M past ours *)
  let buf, sring = mk_ring () in
  let back = Ring.Rpc.Back.init ~sring in
  Ring.unsafe_save_uint32 buf 0 10_000_000;
  let n1, o1 = count_acks (Ring.Rpc.Back.ack_requests back) in
  (* Back: an index set behind ours *)
  let buf, sring = mk_ring () in
  let back = Ring.Rpc.Back.init ~sring in
  set_counters back 100 100;
  Ring.unsafe_save_uint32 buf 0 50;
  let n2, o2 = count_acks (Ring.Rpc.Back.ack_requests back) in
  (* Back: 256 more each round and never an answer: rx_grants would grow *)
  let buf, sring = mk_ring () in
  let back = Ring.Rpc.Back.init ~sring in
  Ring.unsafe_save_uint32 buf 0 256;
  let n3, o3 = count_acks (Ring.Rpc.Back.ack_requests back) in
  Ring.unsafe_save_uint32 buf 0 512;
  let n4, o4 = count_acks (Ring.Rpc.Back.ack_requests back) in
  (* Front: responses where no request was made *)
  let buf, sring = mk_ring () in
  let front = Ring.Rpc.Front.init ~sring in
  Ring.unsafe_save_uint32 buf 8 10_000_000;
  let n5, o5 = count_acks (Ring.Rpc.Front.ack_responses front) in
  (* Front: 4 requests, 5 responses; then an honest 4 *)
  let buf, sring = mk_ring () in
  let front = Ring.Rpc.Front.init ~sring in
  for _ = 1 to 4 do ignore (Ring.Rpc.Front.next_req_id front) done;
  ignore (Ring.Rpc.Front.push_requests_and_check_notify front);
  Ring.unsafe_save_uint32 buf 8 5;
  let n6, o6 = count_acks (Ring.Rpc.Front.ack_responses front) in
  let buf, sring = mk_ring () in
  let front = Ring.Rpc.Front.init ~sring in
  for _ = 1 to 4 do ignore (Ring.Rpc.Front.next_req_id front) done;
  Ring.unsafe_save_uint32 buf 8 4;
  let n7, o7 = count_acks (Ring.Rpc.Front.ack_responses front) in
  (* Back, as netback always is: 10 requests consumed and none answered yet
     (they wait for frames), then req_prod moved back to 5, behind what we
     consumed but not behind what we answered *)
  let buf, sring = mk_ring () in
  let back = Ring.Rpc.Back.init ~sring in
  Ring.unsafe_save_uint32 buf 0 10;
  let n8a, o8a = count_acks (Ring.Rpc.Back.ack_requests back) in
  Ring.unsafe_save_uint32 buf 0 5;
  let n8, o8 = count_acks (Ring.Rpc.Back.ack_requests back) in
  let ok =
    n1 = 0 && raised_overflow o1 && n2 = 0 && raised_overflow o2 && n3 = 256 && o3 = "returned" && n4 = 0
    && raised_overflow o4 && n5 = 0 && raised_overflow o5 && n6 = 0 && raised_overflow o6 && n7 = 4 && o7 = "returned"
    && n8a = 10 && o8a = "returned" && n8 = 0 && raised_overflow o8
  in
  check "ring_index" ok
    "Back, req_prod 10M ahead: %d callbacks, %s; set behind ours: %d, %s; 256 then 256 more unanswered: %d, %s then %d, %s; Front, 10M responses to no request: %d, %s; 5 responses to 4 requests: %d, %s; 4 to 4: %d, %s; Back, 10 consumed (%d, %s) and none answered, req_prod moved back to 5: %d callbacks, %s"
    n1 o1 n2 o2 n3 o3 n4 o4 n5 o5 n6 o6 n7 o7 n8a o8a n8 o8

let ring_wrap () =
  (* Back: both counters at 2^32 - 5, then 10 requests: req_prod wraps to 5 *)
  let start = mask - 4 in
  let buf, sring = mk_ring () in
  let back = Ring.Rpc.Back.init ~sring in
  set_counters back start start;
  Ring.unsafe_save_uint32 buf 0 start;
  Ring.unsafe_save_uint32 buf 8 start;
  Ring.unsafe_save_uint32 buf 0 ((start + 10) land mask);
  let n1, o1 = count_acks (Ring.Rpc.Back.ack_requests back) in
  (* answer them, the peer asking to be told after the first *)
  Ring.unsafe_save_uint32 buf 12 ((start + 1) land mask);
  let ids = List.init 10 (fun _ -> Ring.Rpc.Back.next_res_id back) in
  let notify = Ring.Rpc.Back.push_responses_and_check_notify back in
  let rsp_prod = Ring.unsafe_load_uint32 buf 8 in
  let slots_ok = List.for_all (fun i -> i >= 0 && i <= mask) ids in
  (* Front: 10 requests from 2^32 - 5, 10 responses wrapping to 5 *)
  let buf, sring = mk_ring () in
  let front = Ring.Rpc.Front.init ~sring in
  set_counters front start start;
  Ring.unsafe_save_uint32 buf 0 start;
  Ring.unsafe_save_uint32 buf 4 ((start + 1) land mask);
  for _ = 1 to 10 do ignore (Ring.Rpc.Front.next_req_id front) done;
  let fnotify = Ring.Rpc.Front.push_requests_and_check_notify front in
  let req_prod = Ring.unsafe_load_uint32 buf 0 in
  let free_before = Ring.Rpc.Front.get_free_requests front in
  Ring.unsafe_save_uint32 buf 8 ((start + 10) land mask);
  let n2, o2 = count_acks (Ring.Rpc.Front.ack_responses front) in
  let free_after = Ring.Rpc.Front.get_free_requests front in
  let ok =
    n1 = 10 && o1 = "returned" && notify && rsp_prod = 5 && slots_ok && fnotify && req_prod = 5 && free_before = 246
    && n2 = 10 && o2 = "returned" && free_after = 256
  in
  check "ring_wrap" ok
    "Back from 2^32-5, 10 requests: %d callbacks, %s; 10 answers: rsp_prod %d, notify %b; Front from 2^32-5, 10 requests: req_prod %d, notify %b, %d slots free; 10 responses: %d callbacks, %s, then %d free"
    n1 o1 rsp_prod notify req_prod fnotify free_before n2 o2 free_after

(* A backend that takes over a ring in use, its frontend having stayed
   connected: ten requests, six of them answered by the last backend. It
   takes the other four, and answers them where that one stopped; then the
   next three. From 0, further on, and over 2^32. *)
let ring_taken_over () =
  let from start =
    let at n = (start + n) land mask in
    let buf, sring = mk_ring () in
    Ring.unsafe_save_uint32 buf 0 (at 10);
    Ring.unsafe_save_uint32 buf 8 (at 6);
    let back = Ring.Rpc.Back.init ~sring in
    let n, o = count_acks (Ring.Rpc.Back.ack_requests back) in
    let first = Ring.Rpc.Back.next_res_id back in
    Ring.Rpc.Back.push_responses back;
    let rsp_prod = Ring.unsafe_load_uint32 buf 8 in
    Ring.unsafe_save_uint32 buf 0 (at 13);
    let n', o' = count_acks (Ring.Rpc.Back.ack_requests back) in
    ( n = 4 && o = "returned" && first = at 6 && rsp_prod = at 7 && n' = 3 && o' = "returned",
      Printf.sprintf "from %d: %d callbacks, %s; an answer in slot %d, rsp_prod %d; 3 more requests: %d, %s" start n o first rsp_prod n' o' )
  in
  let l = List.map from [ 0; 1000; mask - 7 ] in
  check "ring_taken_over" (List.for_all fst l) "Back, 10 requests, 6 of them answered before it: %s" (String.concat "; " (List.map snd l))

(* both ends of one 256-slot ring in this process: requests posted as fast
   as there are free slots, consumed, answered, the answers consumed *)
let bench_ring slots =
  let buf, sring = mk_ring () in
  ignore buf;
  let front = Ring.Rpc.Front.init ~sring and back = Ring.Rpc.Back.init ~sring in
  let done_ = ref 0 and taken = ref 0 in
  let dt =
    time (fun () ->
        while !done_ < slots do
          for _ = 1 to Ring.Rpc.Front.get_free_requests front do ignore (Ring.Rpc.Front.next_req_id front) done;
          ignore (Ring.Rpc.Front.push_requests_and_check_notify front);
          let n = ref 0 in
          Ring.Rpc.Back.ack_requests back (fun _ -> incr n);
          for _ = 1 to !n do ignore (Ring.Rpc.Back.next_res_id back) done;
          ignore (Ring.Rpc.Back.push_responses_and_check_notify back);
          Ring.Rpc.Front.ack_responses front (fun _ -> incr taken);
          done_ := !done_ + !n
        done)
  in
  Printf.printf "bench ring: %d slots in %.3f s: %.1f M slots/s (%d answers taken)\n%!" !done_ dt (float !done_ /. dt /. 1e6) !taken

let () = add [ ("ring_index", ring_index); ("ring_wrap", ring_wrap); ("ring_taken_over", ring_taken_over) ]; benches := ("ring", bench_ring) :: !benches

(* ==== netif ==== *)

(* ---------- mirage-net-xen's netif over glue/xen_os (F1, F4, F7) ---------- *)

(* the netvm the checks play, glue/netvm *)
open Xr_netvm

let page () =
  let p = Io_page.get 1 in
  Cstruct.memset (Io_page.to_cstruct p) 0;
  p

(* A client qube's frontend, played here: its two ring pages (granted as
   1 and 2), our netback on them. *)
type client = { tx_buf : Cstruct.t; rx_buf : Cstruct.t; rx_front : (unit, int) Ring.Rpc.Front.t; tx_front : (unit, int) Ring.Rpc.Front.t; dev : N.t; evtchn : int }

let client () =
  let tx = page () and rx = page () in
  Hashtbl.replace Xg.Import.pages 1 tx;
  Hashtbl.replace Xg.Import.pages 2 rx;
  let tx_buf = Io_page.to_cstruct tx and rx_buf = Io_page.to_cstruct rx in
  let tx_front = Ring.Rpc.Front.init ~sring:(Ring.Rpc.of_buf ~buf:tx_buf ~idx_size:Nx.TX.total_size ~name:"client TX") in
  let rx_front = Ring.Rpc.Front.init ~sring:(Ring.Rpc.of_buf ~buf:rx_buf ~idx_size:Nx.RX.total_size ~name:"client RX") in
  let evtchn = !Xen_os.Eventchn.next in
  let dev = Lwt_main.run (N.make_backend ~domid:7 ~device_id:0) in
  { tx_buf; rx_buf; rx_front; tx_front; dev; evtchn }

let frame n b = Cstruct.memset (Cstruct.sub b 0 n) 0; Cstruct.BE.set_uint16 b 12 0x0800; n

(* the same, numbered [k] (16 bits, after the Ethernet header) *)
let frame_k k n b = ignore (frame n b); Cstruct.BE.set_uint16 b 14 (k land 0xffff); n

(* the uplink's netfront, its backend (the netvm) played here *)
let frontend ?(cb = fun _ -> Lwt.return_unit) () =
  Xg.Export.reset ~size:2040;
  let dev = Lwt_main.run (N.connect "0") in
  let listener = N.listen dev ~header_size:14 cb in
  settle ();
  let conf = Option.get !frontend_conf in
  (dev, listener, conf)

(* ==== netif-overflow ==== *)

let netback_overflow () =
  let c = client () in
  let closed0 = !backend_closed in
  let l = N.listen c.dev ~header_size:14 (fun _ -> Lwt.return_unit) in
  settle ();
  (* the client says it posted 300 transmit requests on a ring of 256 *)
  Ring.unsafe_save_uint32 c.tx_buf 0 300;
  Xen_os.Activations.fire c.evtchn;
  settle ();
  let w = N.write c.dev ~size:60 (frame 60) in
  settle ();
  let ended = match Lwt.state l with Lwt.Return (Ok ()) -> true | _ -> false in
  let closed = !backend_closed - closed0 in
  check "netback_overflow" (ended && closed = 1 && (match Lwt.state w with Lwt.Return (Error `Disconnected) -> true | _ -> false))
    "a client's transmit producer 300 ahead on a 256-slot ring: listen %s, the vif's backend torn down %d time(s), a write %s"
    (state l) closed (state w)

let netfront_overflow () =
  let _dev, listener, conf = frontend () in
  let was_listening = Lwt.state listener = Lwt.Sleep in
  (* the netvm answers 300 of the 256 receive requests posted *)
  let rx = Io_page.to_cstruct (Hashtbl.find Xg.Export.granted (Int32.to_int conf.Nx.S.rx_ring_ref)) in
  let posted = Ring.unsafe_load_uint32 rx 0 in
  Ring.unsafe_save_uint32 rx 8 300;
  Xen_os.Activations.fire (int_of_string conf.Nx.S.event_channel);
  settle ();
  let ended = match Lwt.state listener with Lwt.Return (Error _) -> true | _ -> false in
  check "netfront_overflow" (was_listening && posted = 256 && ended)
    "the netvm answers 300 of %d receive requests: the uplink's listen %s (its user then tears the uplink down)" posted
    (state listener)

let () = add [ ("netback_overflow", netback_overflow); ("netfront_overflow", netfront_overflow) ]

(* ==== heap ==== *)

(* ---------- mirage-xen's timer heap (F3b-ii) ---------- *)

let iteration () =
  (* what the patched main.ml does on every iteration *)
  ignore (Time.select_next ());
  Time.restart_threads Time.time

let heap_compact () =
  Xr_fakeclock.set 0L;
  (* a live timer earlier than every timeout below, as the unikernel always
     has one (the 1 s budget check, the TCP timers) *)
  let live = Mirage_sleep.ns 1_000_000_000L in
  let peak = ref 0 in
  for _ = 1 to 100_000 do
    (* Io.with_timeout around work that ends soon after: the timeout's
       sleeper reaches the heap, then the pick cancels it *)
    let work, finish = Lwt.wait () in
    let p = Lwt.pick [ Lwt.map (fun () -> `Timeout) (Mirage_sleep.ns 60_000_000_000L); Lwt.map (fun () -> `Done) work ] in
    iteration ();
    Lwt.wakeup finish ();
    assert (Lwt.state p = Lwt.Return `Done);
    peak := max !peak (Time.SleepQueue.length Time.sleep_queue)
  done;
  iteration ();
  let after = Time.SleepQueue.length Time.sleep_queue in
  let stats = match Api_time.stats with Some f -> let e, c = f () in Printf.sprintf "Time.stats %d entries, %d cancelled" e c | None -> "no Time.stats" in
  let stats_ok = match Api_time.stats with Some f -> fst (f ()) = after | None -> false in
  Xr_fakeclock.set 1_100_000_000L;
  iteration ();
  let fired = Lwt.state live = Lwt.Return () in
  check "heap_compact" (!peak <= 2048 && fired && stats_ok)
    "100,000 timeouts cancelled after reaching the heap, a live 1 s timer under them: at most %d heap entries (%d at the end; %s); the live timer fired at 1.1 s %b"
    !peak after stats fired

let () = add [ ("heap_compact", heap_compact) ]

(* ==== netback-norx ==== *)

(* the client posts [n] receive buffers (one page per ring slot, reused) *)
let post_rx c n =
  for _ = 1 to n do
    let id = Ring.Rpc.Front.next_req_id c.rx_front in
    let gref = 100 + (id land 255) in
    if not (Hashtbl.mem Xg.Import.pages gref) then Hashtbl.replace Xg.Import.pages gref (page ());
    Nx.RX.Request.write { Nx.RX.Request.id = id land 0xffff; gref = Int32.of_int gref } (Ring.Rpc.Front.slot c.rx_front id)
  done;
  ignore (Ring.Rpc.Front.push_requests_and_check_notify c.rx_front)

(* and takes the responses back *)
let take_rx c = let n = ref 0 in Ring.Rpc.Front.ack_responses c.rx_front (fun _ -> incr n); !n

let backlogged () = match Api_backlog.backlogged with Some f -> f () | None -> -1

(* the numbers of the frames the client has been answered with, in order,
   read from its pages (post_rx's) *)
let take_rx_marks c =
  let got = ref [] in
  Ring.Rpc.Front.ack_responses c.rx_front (fun slot ->
      match Nx.RX.Response.read slot with
      | Ok r ->
          let page = Hashtbl.find Xg.Import.pages (100 + (r.Nx.RX.Response.id land 255)) in
          got := Cstruct.BE.get_uint16 (Io_page.to_cstruct page) 14 :: !got
      | Error _ -> got := -1 :: !got);
  List.rev !got

(* A client that has posted no receive buffer yet: a write never waits
   (2.1.9 waited, holding tx_mutex, so the one behind it waited too), and
   its frame waits in the vif's backlog until the client posts; the first
   version of the patch dropped it. *)
let netback_norx () =
  let c = client () in
  let starved0 = match Api_netif.rx_starved with Some f -> f () | None -> 0 in
  let w1 = N.write c.dev ~size:60 (frame_k 1 60) in
  let w2 = N.write c.dev ~size:60 (frame_k 2 60) in
  settle ();
  let s1 = state w1 and s2 = state w2 in
  let done_ok p = match Lwt.state p with Lwt.Return (Ok ()) -> true | _ -> false in
  let queued = backlogged () in
  (* then the client posts buffers: the two go first, then a third *)
  post_rx c 4;
  let w3 = N.write c.dev ~size:60 (frame_k 3 60) in
  settle ();
  let got = take_rx_marks c in
  let dropped = match Api_netif.rx_starved with Some f -> f () - starved0 | None -> -1 in
  check "netback_norx"
    (done_ok w1 && done_ok w2 && queued = 2 * (60 + 64) && done_ok w3 && got = [ 1; 2; 3 ] && dropped = 0 && backlogged () = 0)
    "a client that posts no receive buffer: a write %s, the next one (behind tx_mutex) %s, %d bytes queued (2 frames of 60, 64 more each); after it posts 4, a write %s and the client has frames %s (1, 2, 3), %d dropped, %d bytes still queued"
    s1 s2 queued (state w3) (String.concat "," (List.map string_of_int got)) dropped (backlogged ())

(* A client with a full ring of receive buffers posted (256) whose vCPU is
   not running while 270 frames of 1514 bytes come (three bulk TCP flows'
   windows reopening at once): Linux's netback queues the 14 the ring has
   no room for; the first version of the patch dropped them. Then the
   client runs: it takes the responses and posts its ring again. *)
let netback_burst () =
  let c = client () in
  let starved0 = match Api_netif.rx_starved with Some f -> f () | None -> 0 in
  let l = N.listen c.dev ~header_size:14 (fun _ -> Lwt.return_unit) in
  settle ();
  post_rx c 256;
  Xen_os.Activations.fire c.evtchn;
  settle ();
  let n = 270 in
  let ws = List.init n (fun k -> N.write c.dev ~size:1514 (frame_k k 1514)) in
  settle ();
  let all_ok = List.for_all (fun p -> match Lwt.state p with Lwt.Return (Ok ()) -> true | _ -> false) ws in
  let queued = backlogged () in
  let first = take_rx_marks c in
  post_rx c 256;
  Xen_os.Activations.fire c.evtchn;
  settle ();
  let rest = take_rx_marks c in
  let got = first @ rest in
  let dropped = match Api_netif.rx_starved with Some f -> f () - starved0 | None -> -1 in
  check "netback_burst"
    (all_ok && List.length first = 256 && got = List.init n Fun.id && dropped = 0 && backlogged () = 0 && Lwt.state l = Lwt.Sleep)
    "256 receive buffers posted, then %d frames of 1514 bytes before the client runs: every write done at once %b, %d bytes queued; the client takes %d, posts 256 again and takes %d more: all %d in order %b, %d dropped, %d bytes still queued"
    n all_ok queued (List.length first) (List.length rest) n (got = List.init n Fun.id) dropped (backlogged ())

(* Clients whose vCPU is not running (paused, or never posting), 1,000
   frames of 1514 bytes each: what waits for them stays within the bounds
   (128 KB a vif, 256 KB for all), the rest dropped and counted. Two fill
   the 256 KB; the third's frames still queue (the vif that holds most
   gives its oldest), and once it runs it gets its newest, in order. A vif
   that goes takes its frames with it. *)
let netback_backlog_bound () =
  let starved0 = match Api_netif.rx_starved with Some f -> f () | None -> 0 in
  let write_all c = List.init 1000 (fun k -> N.write c.dev ~size:1514 (frame_k k 1514)) in
  let c1 = client () in
  let l1 = N.listen c1.dev ~header_size:14 (fun _ -> Lwt.return_unit) in
  settle ();
  let ws1 = write_all c1 in
  settle ();
  let one = backlogged () in
  let c2 = client () in
  let ws2 = write_all c2 in
  settle ();
  let two = backlogged () in
  let c3 = client () in
  let _l3 = N.listen c3.dev ~header_size:14 (fun _ -> Lwt.return_unit) in
  settle ();
  let ws3 = write_all c3 in
  settle ();
  let three = backlogged () in
  let all_ok = List.for_all (fun p -> match Lwt.state p with Lwt.Return (Ok ()) -> true | _ -> false) (ws1 @ ws2 @ ws3) in
  let dropped = match Api_netif.rx_starved with Some f -> f () - starved0 | None -> -1 in
  (* the third runs *)
  post_rx c3 256;
  Xen_os.Activations.fire c3.evtchn;
  settle ();
  let got3 = take_rx_marks c3 in
  let drained = backlogged () in
  (* the first breaks its ring: its vif is closed *)
  Ring.unsafe_save_uint32 c1.tx_buf 0 300;
  Xen_os.Activations.fire c1.evtchn;
  settle ();
  let closed = match Lwt.state l1 with Lwt.Return _ -> true | _ -> false in
  let after = backlogged () in
  let per = 1514 + 64 in
  let vif_cap = 128 * 1024 / per * per in
  let n3 = List.length got3 in
  let rec rising = function a :: (b :: _ as r) -> b = a + 1 && rising r | _ -> true in
  check "netback_backlog_bound"
    (all_ok && one = vif_cap && two = 2 * vif_cap && three <= 256 * 1024 && three >= (256 * 1024) - per
     && dropped = 3000 - (three / per) && n3 >= 40 && rising got3 && List.rev got3 <> [] && List.hd (List.rev got3) = 999
     && drained = three - (n3 * per) && closed && after < drained && after > 0)
    "clients that never post, 1,000 frames of 1514 bytes each: one client's queue %d bytes (%d frames), two clients' %d, three clients' %d (at most 256 KB), every write done at once %b, %d dropped; the third runs: it gets %d frames (%s), %d bytes still queued; the first vif closed %b: %d bytes queued"
    one (one / per) two three all_ok dropped n3
    (match got3 with [] -> "none" | a :: _ -> Printf.sprintf "%d to %d" a (List.hd (List.rev got3)))
    drained closed after

(* the client sends frames: a transmit request each, from a page of its own *)
let post_tx ?(flags = Nx.Flags.empty) ?(offset = 0) c n =
  for _ = 1 to n do
    let id = Ring.Rpc.Front.next_req_id c.tx_front in
    let gref = 400 + (id land 255) in
    if not (Hashtbl.mem Xg.Import.pages gref) then Hashtbl.replace Xg.Import.pages gref (page ());
    ignore (frame_k id 60 (Io_page.to_cstruct (Hashtbl.find Xg.Import.pages gref)));
    Nx.TX.Request.write
      { Nx.TX.Request.id = id land 0xffff; gref = Int32.of_int gref; offset; flags; size = 60; extras = [] }
      (Ring.Rpc.Front.slot c.tx_front id)
  done;
  ignore (Ring.Rpc.Front.push_requests_and_check_notify c.tx_front)

(* A client whose receive ring's producer index is wild sends a frame that
   is answered while it is handled, as an ARP request is: the write finds
   the ring broken and the device is closed, its rings unmapped, with the
   listen loop still in the middle of the client's frames. Whatever the
   loop touches of the rings then is a page fault: on Xen the whole
   unikernel's, here this check's process'. *)
let netback_closed name ~what ~wait frames () =
  let c = client () in
  let closed0 = !backend_closed in
  let got = ref 0 and answers = ref [] in
  let answer () = Lwt.map (fun r -> answers := r :: !answers) (N.write c.dev ~size:60 (frame 60)) in
  let go, wakeup = Lwt.wait () in
  let l = N.listen c.dev ~header_size:14 (fun _ -> incr got; if wait then go else answer ()) in
  settle ();
  Ring.unsafe_save_uint32 c.rx_buf 0 0x8000_0000;
  frames c;
  Xen_os.Activations.fire c.evtchn;
  settle ();
  if wait then begin Lwt_main.run (answer ()); Lwt.wakeup wakeup (); settle () end;
  check name
    (!got = 1 && !answers = [ Error `Disconnected ] && Lwt.state l = Lwt.Return (Ok ()) && !backend_closed - closed0 = 1
     && !Xen_os.Eventchn.notified_unbound = 0 && !Xg.Import.mapped = 0)
    "a client's frame whose answer finds its receive ring broken, %s: %d handed up, listen %s, torn down %d time(s), %d ring pages mapped, %d notifications on its closed event channel"
    what !got (state l) (!backend_closed - closed0) !Xg.Import.mapped !Xen_os.Eventchn.notified_unbound

let () =
  add
    (List.map
       (fun (name, what, wait, frames) -> (name, netback_closed name ~what ~wait frames))
       [ ("netback_closed_alone", "no other behind it", false, fun c -> post_tx c 1);
         ("netback_closed_more", "two more behind it", false, fun c -> post_tx c 3);
         ("netback_closed_cut", "a chain cut short behind it", false, fun c -> post_tx c 1; post_tx ~flags:Nx.Flags.more_data c 1);
         ("netback_closed_wait", "while its handler waits, two more behind it", true, fun c -> post_tx c 3) ])

(* The last step but one of a vif's teardown fails, as when xenstore refuses
   the write of its state: that is logged, and the vif is given back all the
   same (N.closed, on which the end of the vif waits). *)
let netback_teardown () =
  let c = client () in
  let warnings0 = !warnings in
  backend_close := (fun () -> Lwt.fail (Xs_protocol.Error "EIO"));
  ignore (N.disconnect c.dev);
  settle ();
  let given_back = N.closed c.dev in
  check "netback_teardown"
    (Lwt.state given_back = Lwt.Return () && !Xg.Import.mapped = 0 && !warnings - warnings0 = 1)
    "a vif disconnected whose state cannot be written: given back %s, %d ring pages mapped, %d lines logged" (state given_back)
    !Xg.Import.mapped (!warnings - warnings0)

let () = add [ ("netback_teardown", netback_teardown); ("netback_norx", netback_norx); ("netback_burst", netback_burst); ("netback_backlog_bound", netback_backlog_bound) ]

(* What a client writes into its transmit requests is its own affair, the
   slots are not: each is answered, once and in its place, also one that
   makes no sense, or its sender never has it back (2.1.9 skipped a request
   that begins past the end of its page, and took what was left of its frame
   for the frame). The next frame is read, and a client that does nothing
   else does not fill the log. Then pushes at random, their answers and
   frames worked out here as well. *)
let netback_answers () =
  let c = client () in
  let got = ref [] in
  let l = N.listen c.dev ~header_size:14 (fun f -> got := Cstruct.to_string f :: !got; Lwt.return_unit) in
  settle ();
  let refused = 420 in (* a grant that cannot be copied; 400 to 407 can *)
  for g = 400 to 407 do
    let p = page () in
    let b = Io_page.to_cstruct p in
    for i = 0 to 4095 do Cstruct.set_uint8 b i (((g * 31) + (i * 7) + (i lsr 8)) land 0xff) done;
    Hashtbl.replace Xg.Import.pages g p
  done;
  let sent = ref 0 and answers = ref 0 in
  let more = Nx.Flags.more_data in
  let one ?(flags = Nx.Flags.empty) ?(size = 100) ?(gref = 400) offset = (gref, offset, size, flags) in
  (* the slots pushed at once; the ids and statuses answered *)
  let push slots =
    let ids = List.map (fun (gref, offset, size, flags) ->
        let id = Ring.Rpc.Front.next_req_id c.tx_front in
        Nx.TX.Request.write
          { Nx.TX.Request.id = id land 0xffff; gref = Int32.of_int gref; offset; flags; size; extras = [] }
          (Ring.Rpc.Front.slot c.tx_front id);
        id land 0xffff) slots in
    ignore (Ring.Rpc.Front.push_requests_and_check_notify c.tx_front);
    sent := !sent + List.length slots;
    Xen_os.Activations.fire c.evtchn;
    settle ();
    let r = ref [] in
    Ring.Rpc.Front.ack_responses c.tx_front (fun slot ->
        let a = Nx.TX.Response.read slot in
        r := (a.Nx.TX.Response.id, a.Nx.TX.Response.status = Nx.TX.Response.OKAY) :: !r);
    answers := !answers + List.length !r;
    (ids, List.rev !r)
  in
  let bad = ref [] in
  let expect name slots ok frames =
    got := [];
    let ids, r = push slots in
    if not (r = List.map2 (fun id ok -> (id, ok)) ids ok && List.length !got = frames) then bad := name :: !bad;
    got := [];
    let ids, r = push [ one 0 ] in
    if not (r = List.map (fun id -> (id, true)) ids && List.length !got = 1) then bad := (name ^ ", the frame behind it") :: !bad
  in
  expect "a request at 4097" [ one 4097 ] [ false ] 0;
  expect "one at 65535" [ one 65535 ] [ false ] 0;
  expect "a first piece" [ one 4097 ~size:300 ~flags:more; one 0 ~flags:more; one 0 ] [ false; false; false ] 0;
  expect "a middle piece" [ one 0 ~size:300 ~flags:more; one 5000 ~flags:more; one 0 ] [ false; false; false ] 0;
  expect "a last piece" [ one 0 ~size:200 ~flags:more; one 4097 ] [ false; false ] 0;
  (* a page's very end holds no bytes, and none are asked for *)
  expect "no bytes at 4096" [ one 0 ~flags:more; one 4096 ~size:0 ] [ true; true ] 1;
  let lost = !sent - !answers in
  let lines = ref 0 and rx_lines = ref 0 and pushes = 3000 in
  let wrong = ref 0 and taken = ref 0 and dropped = ref 0 and past = ref 0 in
  if lost = 0 then begin (* a ring that lost slots would only be found broken *)
    let w0 = !warnings in
    for _ = 1 to 500 do ignore (push [ one 4097 ]) done;
    for _ = 1 to 500 do ignore (push [ one 0 ~gref:refused ]) done;
    for _ = 1 to 500 do ignore (push [ one 0 ~flags:more ]) done;
    lines := !warnings - w0;
    expect "1500 bad frames" [ one 0 ] [ true ] 1;
    (* and the other way: receive requests whose page cannot be copied to *)
    let w0 = !warnings in
    for _ = 1 to 500 do
      let id = Ring.Rpc.Front.next_req_id c.rx_front in
      Nx.RX.Request.write { Nx.RX.Request.id = id land 0xffff; gref = Int32.of_int refused } (Ring.Rpc.Front.slot c.rx_front id);
      ignore (Ring.Rpc.Front.push_requests_and_check_notify c.rx_front);
      ignore (Lwt_main.run (N.write c.dev ~size:60 (frame 60)));
      ignore (take_rx c)
    done;
    rx_lines := !warnings - w0;
    let rnd = Random.State.make [| 0x0ff5 |] in
    let int n = Random.State.int rnd n in
    let content (gref, offset, _, _) len = Cstruct.to_string (Cstruct.sub (Io_page.to_cstruct (Hashtbl.find Xg.Import.pages gref)) offset len) in
    for _ = 1 to pushes do
      let slots = List.init (1 + int 30) (fun _ ->
          one ~gref:(if int 12 = 0 then refused else 400 + int 8)
            ~size:(match int 6 with 0 -> 0 | 1 -> int 65536 | 2 -> 3000 + int 1600 | _ -> 1 + int 1600)
            ~flags:(if int 3 = 0 then more else Nx.Flags.empty)
            (match int 16 with 0 -> 4097 + int 61439 | 1 -> 4096 | 2 -> 4000 + int 96 | _ -> int 2048)) in
      let rec frames acc = function (* the slots of each, and whether its last one came *)
        | [] -> if acc = [] then [] else [ (List.rev acc, false) ]
        | ((_, _, _, flags) as s) :: rest when flags = more -> frames (s :: acc) rest
        | s :: rest -> (List.rev (s :: acc), true) :: frames [] rest in
      let want = List.map (fun (slots, whole) ->
          let sizes = List.map (fun (_, _, size, _) -> size) slots in
          let first = (2 * List.hd sizes) - List.fold_left ( + ) 0 sizes in
          let sizes = first :: List.tl sizes in
          if List.exists (fun (_, offset, _, _) -> offset > 4096) slots then incr past;
          if (not whole) || first < 0 || List.exists (fun (_, offset, _, _) -> offset > 4096) slots then (List.map (fun _ -> false) slots, None)
          else begin
            (* the first copy that fails ends the frame *)
            let failed = ref false in
            let ok = List.map2 (fun (gref, offset, _, _) size ->
                if gref = refused || offset + size > 4096 then failed := true;
                not !failed) slots sizes in
            (ok, if !failed then None else Some (String.concat "" (List.map2 content slots sizes)))
          end) (frames [] slots) in
      got := [];
      let ids, r = push slots in
      let passed = List.filter_map snd want in
      if r <> List.combine ids (List.concat_map fst want) || List.rev !got <> passed then incr wrong;
      taken := !taken + List.length passed;
      dropped := !dropped + List.length want - List.length passed
    done
  end;
  check "netback_answers"
    (!bad = [] && !answers = !sent && !lines <= 4 && !rx_lines <= 3 && !wrong = 0 && !taken > 1000 && !past > 1000
     && Lwt.state l = Lwt.Sleep)
    "transmit requests that begin past their page, alone and as a frame's first, middle and last piece: %s, %d slots never answered; 1500 bad frames one after another %d log line(s), 500 frames into pages that cannot be copied to %d; %d pushes at random: %d frames handed up, %d dropped (%d for a piece past its page), %d pushes read or answered otherwise than they should; %d slots sent, %d answered; listen %s"
    (match !bad with [] -> "each slot answered, the next frame read" | l -> "WRONG: " ^ String.concat "; " (List.rev l))
    lost !lines !rx_lines pushes !taken !dropped !past !wrong !sent !answers (state l)

let () = add [ ("netback_answers", netback_answers) ]

(* netback's transmit path to an honest client that refills: 256 receive
   buffers posted, 256 frames of 1514 bytes written, the responses taken *)
let bench_netback frames =
  let c = client () in
  let sent = ref 0 in
  let dt =
    time (fun () ->
        while !sent < frames do
          post_rx c 256;
          let ws = List.init 256 (fun _ -> N.write c.dev ~size:1514 (frame 1514)) in
          Lwt_main.run (Lwt.join (List.map (fun w -> Lwt.map ignore w) ws));
          sent := !sent + take_rx c
        done)
  in
  let dropped = match Api_netif.rx_starved with Some f -> string_of_int (f ()) | None -> "-" in
  Printf.printf "bench netback: %d frames in %.3f s: %.0f frames/s, %.1f MB/s (dropped %s)\n%!" !sent dt (float !sent /. dt)
    (float (!sent * 1514) /. dt /. 1e6) dropped

let () = benches := ("netback", bench_netback) :: !benches

(* A check that runs without end on a library without the fix, allocating
   all the while (each turn of the loop keeps what it took), fails here once
   the heap passes 64 MB, instead of taking the machine's memory. *)
let heap_guard name =
  ignore
    (Gc.create_alarm (fun () ->
         let b = (Gc.quick_stat ()).Gc.heap_words * (Sys.word_size / 8) in
         if b > 64 lsl 20 then begin
           check name false "the heap passed 64 MB (%d MB): the loop does not end" (b lsr 20);
           exit 1
         end))

(* netback banks the receive requests a client posts (rx_grants) until
   frames come for it, so it has always consumed requests it has not yet
   answered. The client moves its receive producer back, behind what we
   consumed but not behind what we answered. *)
let netback_rx_rewind () =
  heap_guard "netback_rx_rewind";
  let c = client () in
  let closed0 = !backend_closed in
  let l = N.listen c.dev ~header_size:14 (fun _ -> Lwt.return_unit) in
  settle ();
  post_rx c 4;
  Xen_os.Activations.fire c.evtchn;
  settle ();
  let banked = Lwt.state l = Lwt.Sleep in
  Ring.unsafe_save_uint32 c.rx_buf 0 2;
  Xen_os.Activations.fire c.evtchn;
  settle ();
  let ended = match Lwt.state l with Lwt.Return (Ok ()) -> true | _ -> false in
  let closed = !backend_closed - closed0 in
  let w = N.write c.dev ~size:60 (frame 60) in
  settle ();
  let heap_mb = (Gc.quick_stat ()).Gc.heap_words * (Sys.word_size / 8) lsr 20 in
  check "netback_rx_rewind"
    (banked && ended && closed = 1 && (match Lwt.state w with Lwt.Return (Error `Disconnected) -> true | _ -> false))
    "4 receive requests banked (listen still on: %b), then the client's receive producer moved back to 2: listen %s, the vif's backend torn down %d time(s), a write %s; heap %d MB"
    banked (state l) closed (state w) heap_mb

let () = add [ ("netback_rx_rewind", netback_rx_rewind) ]

(* ==== export ==== *)

(* ---------- mirage-xen's grant table (F7, LB33) ---------- *)

let export_exhausted () =
  let module E = Xr_xen.Xen.Export in
  let free0 = E.num_free_grants () in
  let got = List.init free0 (fun _ -> E.get ()) in
  let all_got = List.for_all (fun p -> match Lwt.state p with Lwt.Return _ -> true | _ -> false) got in
  let ninth = E.get () in
  let many = E.get_n 2 in
  settle ();
  let s9 = state ninth and sn = state many in
  let failed p = match Lwt.state p with Lwt.Fail _ -> true | _ -> false in
  (* one back: a new get has it at once *)
  (match got with p :: _ -> (match Lwt.state p with Lwt.Return r -> E.put r | _ -> ()) | [] -> ());
  let again = E.get () in
  let again_ok = match Lwt.state again with Lwt.Return _ -> true | _ -> false in
  check "export_exhausted" (free0 = 8 && all_got && failed ninth && failed many && again_ok)
    "a table with %d free: all taken %b; one more get %s; get_n 2 %s; one put back, a get has it %b" free0 all_got s9 sn
    again_ok

let () = add [ ("export_exhausted", export_exhausted) ]

(* A grant is taken back without waiting for its peer (gnttab.c itself, its
   peer in glue/end_access): one that begins to use the page between the
   look and the exchange is an answer, "still in use", as one that uses it
   already. *)
let grant_end_race () =
  let module A = Xr_end_access in
  let granted = 1 and readonly = 4 and reading = 8 and writing = 16 in
  let bad = ref [] and most = ref 0 in
  let ask what peer flags ~ended ~left ~at_most =
    let e, f, n = A.run peer flags in
    most := max !most n;
    if not (e = ended && f land left = left && (f = 0) = ended && n <= at_most) then
      bad := Printf.sprintf "%s: %s, flags %d, %d exchanges" what (if e then "ended" else "still in use") f n :: !bad
  in
  ask "nobody uses it" A.Idle (granted + readonly) ~ended:true ~left:0 ~at_most:1;
  ask "it is read" A.Idle (granted + reading) ~ended:false ~left:(granted + reading) ~at_most:0;
  ask "it is written" A.Idle (granted + writing) ~ended:false ~left:(granted + writing) ~at_most:0;
  ask "read from that moment on" A.Reads granted ~ended:false ~left:(granted + reading) ~at_most:1;
  ask "written from that moment on" A.Writes granted ~ended:false ~left:(granted + writing) ~at_most:1;
  ask "other flags at each look" A.Flickers granted ~ended:false ~left:granted ~at_most:16;
  check "grant_end_race" (!bad = [])
    "a grant taken back while its page is free, in use, taken into use just then, and with flags that change at each look: %s; at most %d exchanges"
    (if !bad = [] then "each answered at once, as it is" else "WRONG: " ^ String.concat "; " (List.rev !bad))
    !most

let () = add [ ("grant_end_race", grant_end_race) ]

(* ==== netfront-teardown ==== *)

let netfront_teardown () =
  let n_granted0 = !Xg.Export.n_granted and n_ended0 = !Xg.Export.n_ended in
  let dev, listener, _conf = frontend () in
  let bound_before = Hashtbl.length Xen_os.Eventchn.bound in
  (* nobody answers: 256 frames fill the transmit ring, the 257th waits for
     a slot, holding tx_mutex, and the 258th waits for the mutex *)
  let writes = List.init 256 (fun _ -> N.write dev ~size:60 (frame 60)) in
  let blocked = N.write dev ~size:60 (frame 60) in
  let queued = N.write dev ~size:60 (frame 60) in
  settle ();
  let first_ok = List.for_all (fun p -> match Lwt.state p with Lwt.Return (Ok ()) -> true | _ -> false) writes in
  let was_blocked = Lwt.state blocked = Lwt.Sleep in
  (* the netvm still maps one receive page *)
  let busy = ref (-1) in
  Hashtbl.iter (fun r _ -> if !busy < 0 && r > 9 then busy := r) Xg.Export.granted;
  Hashtbl.replace Xg.Export.busy !busy ();
  let granted = !Xg.Export.n_granted - n_granted0 in
  let d = N.disconnect dev in
  settle ();
  let ended = !Xg.Export.n_ended - n_ended0 in
  let disconnected p = match Lwt.state p with Lwt.Return (Error `Disconnected) -> true | _ -> false in
  let after = N.write dev ~size:60 (frame 60) in
  settle ();
  let bound_after = Hashtbl.length Xen_os.Eventchn.bound in
  let ok =
    first_ok && was_blocked && Lwt.state d = Lwt.Return () && disconnected blocked && disconnected queued
    && disconnected after && granted = 386 && ended = granted - 1 && bound_after = bound_before - 1
  in
  check "netfront_teardown" ok
    "256 writes %b, the 257th waiting for a slot %b; disconnect %s with one page still mapped by the netvm; the waiting writer %s, the one behind it %s, a later one %s; grants given %d, ended %d; event channels bound %d -> %d; listener %s"
    first_ok was_blocked (state d) (state blocked) (state queued) (state after) granted ended bound_before bound_after
    (state listener)

let () = add [ ("netfront_teardown", netfront_teardown) ]

(* The netvm maps every page of each netfront we give it and keeps them
   mapped after we disconnect: each such page stays ours (Export holds it
   until its access ends), and the receive pages' 1 MB block with any of
   them. The uplink is rebuilt (Uplink.serve tries again and again) 5
   times meanwhile, each new netfront posting its receive pages. *)
let netfront_held () =
  let held () = match Api_held.held with Some f -> f () | None -> -1 in
  let map_all () = Hashtbl.iter (fun r _ -> Hashtbl.replace Xg.Export.busy r ()) Xg.Export.granted in
  let dev, _listener, _conf = frontend () in
  let ws = List.init 8 (fun _ -> N.write dev ~size:60 (frame 60)) in
  settle ();
  ignore ws;
  map_all ();
  ignore (N.disconnect dev);
  settle ();
  let held1 = held () in
  let made = ref 0 and refused = ref 0 and why = ref "-" in
  for _ = 1 to 5 do
    let p = N.connect "0" in
    settle ();
    match Lwt.state p with
    | Lwt.Return d ->
        incr made;
        ignore (N.listen d ~header_size:14 (fun _ -> Lwt.return_unit));
        settle ();
        map_all ();
        ignore (N.disconnect d);
        settle ()
    | Lwt.Fail e -> incr refused; why := Printexc.to_string e
    | Lwt.Sleep -> ()
  done;
  let mapped = Hashtbl.length Xg.Export.busy and held5 = held () in
  (* the netvm lets go: the pages are ours to free, and a netfront is made *)
  Xg.Export.unmap_all ();
  settle ();
  let held0 = held () in
  let p = N.connect "0" in
  settle ();
  let made_after = match Lwt.state p with Lwt.Return _ -> true | _ -> false in
  (* an honest netvm still mapping the two rings for a moment: 8 KB, a new
     netfront is made at once *)
  let rings_only =
    match Lwt.state p with
    | Lwt.Return d ->
        let c = Option.get !frontend_conf in
        Hashtbl.replace Xg.Export.busy (Int32.to_int c.Nx.S.tx_ring_ref) ();
        Hashtbl.replace Xg.Export.busy (Int32.to_int c.Nx.S.rx_ring_ref) ();
        ignore (N.disconnect d);
        settle ();
        let h = held () in
        let q = N.connect "0" in
        settle ();
        let st = state q in
        (match Lwt.state q with Lwt.Return d -> ignore (N.disconnect d); settle () | _ -> ());
        Printf.sprintf "%d KB held, a new netfront %s" (h / 1024) st
    | _ -> "-"
  in
  (* the netvm answers one receive request and keeps that page mapped, and
     nothing else: the page has left rx_map (the receive path is ending its
     grant) when we disconnect, and still keeps the 1 MB block *)
  Xg.Export.unmap_all ();
  settle ();
  let answered =
    let dev, _listener, conf = frontend () in
    let rx = Io_page.to_cstruct (Hashtbl.find Xg.Export.granted (Int32.to_int conf.Nx.S.rx_ring_ref)) in
    let back = Ring.Rpc.Back.init ~sring:(Ring.Rpc.of_buf_no_init ~buf:rx ~idx_size:Nx.RX.total_size ~name:"netvm RX") in
    let first = ref None in
    Ring.Rpc.Back.ack_requests back (fun slot -> if !first = None then first := Some (Nx.RX.Request.read slot));
    let r = Option.get !first in
    Hashtbl.replace Xg.Export.busy (Int32.to_int r.Nx.RX.Request.gref) ();
    Nx.RX.Response.write
      { Nx.RX.Response.id = r.Nx.RX.Request.id; offset = 0; flags = Nx.Flags.empty; size = Ok 60; extras = [] }
      (Ring.Rpc.Back.slot back (Ring.Rpc.Back.next_res_id back));
    ignore (Ring.Rpc.Back.push_responses_and_check_notify back);
    Xen_os.Activations.fire (int_of_string conf.Nx.S.event_channel);
    settle ();
    ignore (N.disconnect dev);
    settle ();
    let h = held () in
    let q = N.connect "0" in
    settle ();
    let refused = match Lwt.state q with Lwt.Fail _ -> true | _ -> false in
    Xg.Export.unmap_all ();
    settle ();
    let h0 = held () in
    let q2 = N.connect "0" in
    settle ();
    Printf.sprintf "%d KB held, a new netfront refused %b; unmapped: %d KB, a netfront %s" (h / 1024) refused (h0 / 1024)
      (state q2)
  in
  let expected = (256 * 4096) + (4 * 4096) + (2 * 4096) in
  check "netfront_held"
    (held1 = expected && !made = 0 && !refused = 5 && held5 = expected && held0 = 0 && made_after
     && rings_only = "8 KB held, a new netfront resolved"
     && answered = "1024 KB held, a new netfront refused true; unmapped: 0 KB, a netfront resolved")
    "the netvm keeps every page of a netfront mapped after we disconnect: %d KB held (the receive block, 4 transmit pages, 2 rings); 5 rebuilds meanwhile: %d netfronts made, %d refused (%s); grants still mapped %d, %d KB held; the netvm unmaps them: %d KB held, a netfront made %b; only the two rings still mapped: %s; only the page of one receive request it answered: %s"
    (held1 / 1024) !made !refused !why mapped (held5 / 1024) (held0 / 1024) made_after rings_only answered

(* The netvm writes a frame of 9,014 bytes and keeps its first page mapped:
   the receive path waits for that page. Then the uplink is torn down as
   Uplink.serve does it when the backend goes, the listen cancelled and the
   netfront disconnected, and later the netvm lets the page go (or is gone
   itself): what the page held is given back and a new netfront made, and
   the listen ends, the frame's other pages not taken for a broken frame. *)
let netfront_held_cancel () =
  let held () = match Api_held.held with Some f -> f () | None -> -1 in
  let dev, listener, conf = frontend () in
  let v = netvm conf in
  take_reqs v;
  let _, first = Queue.peek v.reqs in
  Hashtbl.replace Xg.Export.busy first ();
  let sent = send v (Cstruct.create 9014) in
  settle ();
  let warnings0 = !warnings in
  Lwt.cancel listener;
  settle ();
  ignore (N.disconnect dev);
  settle ();
  let held1 = held () in
  let waiting = Hashtbl.mem Xg.Export.granted first in
  Xg.Export.unmap_all ();
  settle ();
  let held0 = held () in
  let granted = Hashtbl.length Xg.Export.granted in
  let p = N.connect "0" in
  settle ();
  check "netfront_held_cancel"
    (sent && waiting && held1 = 1024 * 1024 && held0 = 0 && granted = 0
     && (match Lwt.state p with Lwt.Return _ -> true | _ -> false)
     && Lwt.state listener = Lwt.Return (Ok ()) && !warnings = warnings0)
    "a received frame's first page still mapped by the netvm, the listen cancelled and the netfront disconnected: %d KB held; once the netvm lets it go %d KB held and %d pages granted, a new netfront %s, the listen %s, %d warnings"
    (held1 / 1024) (held0 / 1024) granted (state p) (state listener) (!warnings - warnings0)

(* The listen cancelled while a frame's handler waits: it ends, with
   nothing logged, instead of taking that for a handler that failed and
   going on with the next frame. *)
let netfront_listen_cancel () =
  let got = ref 0 in
  let dev, listener, conf = frontend ~cb:(fun _ -> incr got; fst (Lwt.task ())) () in
  let v = netvm conf in
  let sent = send v (Cstruct.create 60) && send v (Cstruct.create 60) in
  settle ();
  let warnings0 = !warnings in
  Lwt.cancel listener;
  settle ();
  check "netfront_listen_cancel"
    (sent && !got = 1 && Lwt.state listener = Lwt.Fail Lwt.Canceled && !warnings = warnings0)
    "two frames, the listen cancelled while the first one's handler waits: %d handed up, the listen %s, %d warnings" !got (state listener)
    (!warnings - warnings0);
  ignore (N.disconnect dev)

let () =
  add
    [ ("netfront_held", netfront_held); ("netfront_held_cancel", netfront_held_cancel);
      ("netfront_listen_cancel", netfront_listen_cancel) ]

(* The netvm maps both rings of each netfront while connected, and keeps
   them mapped after we disconnect until it is told that the frontend
   closed (frontend state Closed in xenstore), as Linux's netback does.
   Before, nothing told it: each rebuild left the 8 KB of rings held, and
   from the 34th the gate refused every new netfront (the uplink stayed
   down). 40 rebuilds here. Then a netvm that keeps the rings anyway: the
   gate's bound holds, and the refusal names the domain that keeps them. *)
let netfront_close () =
  let held () = match Api_held.held with Some f -> f () | None -> -1 in
  let run n =
    let made = ref 0 and first_refused = ref 0 and peak = ref 0 and why = ref "-" in
    let closed0 = !frontends_closed in
    for i = 1 to n do
      let p = N.connect "0" in
      settle ();
      match Lwt.state p with
      | Lwt.Return d ->
          incr made;
          ignore (N.listen d ~header_size:14 (fun _ -> Lwt.return_unit));
          settle ();
          let c = Option.get !frontend_conf in
          Hashtbl.replace Xg.Export.busy (Int32.to_int c.Nx.S.tx_ring_ref) ();
          Hashtbl.replace Xg.Export.busy (Int32.to_int c.Nx.S.rx_ring_ref) ();
          ignore (N.disconnect d);
          settle ();
          peak := max !peak (held ())
      | Lwt.Fail e -> if !first_refused = 0 then (first_refused := i; why := Printexc.to_string e)
      | Lwt.Sleep -> ()
    done;
    (!made, !first_refused, !peak, !frontends_closed - closed0, !why)
  in
  Xg.Export.reset ~size:2040;
  honest_close := true;
  let m1, r1, p1, c1, _ = run 40 in
  honest_close := false;
  backend_domid := 5;
  let m2, r2, _, _, why2 = run 40 in
  Xg.Export.unmap_all ();
  settle ();
  let h0 = held () in
  let q = N.connect "0" in
  settle ();
  check "netfront_close"
    (m1 = 40 && r1 = 0 && p1 = 0 && c1 = 40 && m2 = 33 && r2 = 34 && contains why2 "dom5 264 KB" && h0 = 0
     && (match Lwt.state q with Lwt.Return _ -> true | _ -> false))
    "40 rebuilds, the netvm unmapping the rings once told the frontend closed: %d netfronts made, first refused at %d, at most %d KB held, told %d times; a netvm that keeps them anyway: %d made, the first refused at %d (%s); it unmaps: %d KB held, a netfront %s"
    m1 r1 (p1 / 1024) c1 m2 r2 why2 (h0 / 1024) (state q)

let () = add [ ("netfront_close", netfront_close) ]

(* At a netvm's restart the old backend is gone, and xenstore answers
   EACCES for its nodes (a dead domain's permission entries are dropped):
   telling it the netfront closed, and connecting to it, fail so. Those
   are lines at info; any other failure stays a warning (before, both were
   warnings on every rebuild) *)
let netfront_gone () =
  let lines = ref [] in
  let saved = Logs.reporter () and level = Logs.level () in
  Logs.set_level (Some Logs.Info);
  Logs.set_reporter
    { Logs.report =
        (fun _ lvl ~over k msgf ->
          msgf (fun ?header:_ ?tags:_ fmt ->
              Format.kasprintf (fun m -> lines := (lvl, m) :: !lines; over (); k ()) fmt)) };
  let level_of sub =
    match List.find_opt (fun (_, m) -> contains m sub) !lines with
    | Some (Logs.Warning, _) -> "warning" | Some (Logs.Info, _) -> "info" | Some _ -> "other" | None -> "none"
  in
  let close_with e =
    lines := [];
    close_wait := (fun () -> Lwt.fail e);
    let p = N.connect "0" in
    settle ();
    (match Lwt.state p with Lwt.Return d -> ignore (N.disconnect d) | _ -> ());
    settle ();
    close_wait := (fun () -> Lwt.return_unit);
    level_of "netfront 0"
  in
  let connect_with e =
    lines := [];
    backend_wait := (fun () -> Lwt.fail e);
    let p = N.connect "0" in
    settle ();
    backend_wait := (fun () -> Lwt.return_unit);
    ignore p;
    level_of "[Frontend] vif 0"
  in
  Xg.Export.reset ~size:2040;
  let gone = Xs_protocol.Error "EACCES" and other = Xs_protocol.Error "EIO" in
  let c_gone = close_with gone and c_other = close_with other in
  let n_gone = connect_with gone and n_other = connect_with other in
  Logs.set_reporter saved;
  Logs.set_level level;
  check "netfront_gone" (c_gone = "info" && c_other = "warning" && n_gone = "info" && n_other = "warning")
    "telling a gone backend it closed (EACCES): %s, another failure (EIO): %s; connecting to a gone one: %s, another failure: %s"
    c_gone c_other n_gone n_other

let () = add [ ("netfront_gone", netfront_gone) ]

(* A netfront whose backend never reaches Connected (its vif is gone with
   the old netvm, and the wait has no end of its own): the uplink's rebuild
   gives up (Uplink: a deadline, which cancels Netif.connect), or the wait
   fails. Each time the half-made netfront gives back its grants and its
   event channel, and the backend is told it closed; before, they stayed
   taken. Then the backend connects: a new netfront is made. *)
let netfront_cancel () =
  Xg.Export.reset ~size:2040;
  let free0 = Xg.Export.num_free_grants () and bound0 = Hashtbl.length Xen_os.Eventchn.bound in
  let closed0 = !frontends_closed in
  backend_wait := (fun () -> fst (Lwt.task ()));
  let p = N.connect "0" in
  settle ();
  let pending = Lwt.state p = Lwt.Sleep in
  let taken = free0 - Xg.Export.num_free_grants () and bound1 = Hashtbl.length Xen_os.Eventchn.bound - bound0 in
  Lwt.cancel p;
  settle ();
  let cancelled = match Lwt.state p with Lwt.Fail Lwt.Canceled -> true | _ -> false in
  let left1 = free0 - Xg.Export.num_free_grants () and bound_left1 = Hashtbl.length Xen_os.Eventchn.bound - bound0 in
  backend_wait := (fun () -> Lwt.fail (Failure "the backend's directory is gone"));
  let q = N.connect "0" in
  settle ();
  let failed = match Lwt.state q with Lwt.Fail (Failure _) -> true | _ -> false in
  let left2 = free0 - Xg.Export.num_free_grants () and bound_left2 = Hashtbl.length Xen_os.Eventchn.bound - bound0 in
  let told = !frontends_closed - closed0 in
  backend_wait := (fun () -> Lwt.return_unit);
  let r = N.connect "0" in
  settle ();
  let made = match Lwt.state r with Lwt.Return _ -> true | _ -> false in
  (* a backend that never leaves Connected after our Closed: the next
     netfront waits for it, and an attempt given up cancels that wait too,
     so the one after goes on *)
  close_wait := (fun () -> close_wait := (fun () -> Lwt.return_unit); fst (Lwt.task ()));
  (match Lwt.state r with Lwt.Return d -> ignore (N.disconnect d) | _ -> ());
  settle ();
  let q2 = N.connect "0" in
  settle ();
  let waited = Lwt.state q2 = Lwt.Sleep in
  Lwt.cancel q2;
  settle ();
  let r2 = N.connect "0" in
  settle ();
  let made2 = match Lwt.state r2 with Lwt.Return _ -> true | _ -> false in
  check "netfront_cancel"
    (pending && taken = 2 && bound1 = 1 && cancelled && left1 = 0 && bound_left1 = 0 && failed && left2 = 0 && bound_left2 = 0
     && told = 2 && made && waited && made2)
    "a backend that never connects: connect %s, %d grants and %d event channel taken; cancelled: %s, %d grants and %d event channels still taken; a wait that fails: connect %s, %d grants and %d event channels still taken; the backend told %d times; then it connects: a netfront %s; a backend that never leaves Connected after our Closed: the next connect waits %b, cancelled, the one after %s"
    (if pending then "waiting" else "not waiting") taken bound1 (state p) left1 bound_left1 (state q) left2 bound_left2 told
    (state r) waited (state r2)

let () = add [ ("netfront_cancel", netfront_cancel) ]

(* ==== qubes ==== *)

(* ---------- mirage-qubes over glue/vchan_xen (F7 LB17, F16 LB18) ---------- *)

module V = Vchan_xen

let le32 n = let b = Bytes.create 4 in Bytes.set_int32_le b 0 (Int32.of_int n); Bytes.to_string b
let qmsg ty body = le32 ty ^ le32 (String.length body) ^ body
let hello = qmsg 0x300 (le32 4)

(* ==== rexec ==== *)

let rexec_close () =
  let conn = Qubes.RExec.connect ~domid:0 () in
  settle ();
  let base = Option.get (V.find ~port:"512") in
  V.peer_write base hello;
  settle ();
  let t = match Lwt.state conn with Lwt.Return t -> t | _ -> failwith ("connect " ^ state conn) in
  let _listener = Qubes.RExec.listen t () in
  let ended = ref 0 in
  (* as the unikernel's signal_tor: end stdin, read until the exit code *)
  let client = function
    | `Ok flow ->
        Lwt.bind (Qubes.RExec.Client_flow.write flow "") (fun _ ->
            let rec drain () =
              Lwt.bind (Qubes.RExec.Client_flow.read flow) (function
                | `Stdout _ | `Stderr _ -> drain ()
                | `Eof | `Exit_code _ -> incr ended; Lwt.return_unit)
            in
            drain ())
    | _ -> Lwt.return_unit
  in
  let calls = 3 in
  for i = 0 to calls - 1 do
    ignore (Qubes.RExec.qrexec t ~vm:"dom0" ~service:"liteqube.SignalTor+100" client);
    settle ();
    (* dom0 connects the call on its own port, says hello, takes the
       empty stdin and answers with an exit code *)
    let port = string_of_int (513 + i) in
    V.peer_write base (qmsg 0x202 (le32 0 ^ le32 (513 + i) ^ Printf.sprintf "MIRAGE%025u\000" i));
    settle ();
    let data = Option.get (V.find ~port) in
    V.peer_write data hello;
    settle ();
    V.peer_write data (qmsg 0x193 (le32 0));
    settle ()
  done;
  let open_now = V.open_now () in
  check "rexec_close" (!ended = calls && open_now = 1)
    "%d qrexec calls to dom0, each ended with its exit code (%d ended): %d vchans opened, %d still open (the agent's own is 1)" calls
    !ended !V.opened open_now

(* dom0 still maps a finished call's page: our close (the server end's)
   waits for it to unmap, every 10 s on Xen; neither the caller's answer
   nor the next call may wait for that *)
let rexec_close_slow () =
  let gate, release = Lwt.wait () in
  V.close_gate := Some gate;
  let conn = Qubes.RExec.connect ~domid:0 () in
  settle ();
  let base = Option.get (V.find ~port:"512") in
  V.peer_write base hello;
  settle ();
  let t = match Lwt.state conn with Lwt.Return t -> t | _ -> failwith ("connect " ^ state conn) in
  let _listener = Qubes.RExec.listen t () in
  let answered = ref 0 in
  let client = function
    | `Ok flow ->
        Lwt.bind (Qubes.RExec.Client_flow.write flow "") (fun _ ->
            let rec drain () =
              Lwt.bind (Qubes.RExec.Client_flow.read flow) (function
                | `Stdout _ | `Stderr _ -> drain ()
                | `Eof | `Exit_code _ -> incr answered; Lwt.return_unit)
            in
            drain ())
    | _ -> Lwt.return_unit
  in
  let calls = 3 in
  for i = 0 to calls - 1 do
    ignore (Qubes.RExec.qrexec t ~vm:"dom0" ~service:"liteqube.SignalTor+100" client);
    settle ();
    V.peer_write base (qmsg 0x202 (le32 0 ^ le32 (513 + i) ^ Printf.sprintf "MIRAGE%025u\000" i));
    settle ();
    let data = Option.get (V.find ~port:(string_of_int (513 + i))) in
    V.peer_write data hello;
    settle ();
    V.peer_write data (qmsg 0x193 (le32 0));
    settle ()
  done;
  let while_mapped = V.open_now () and answered_while = !answered in
  Lwt.wakeup release ();
  settle ();
  let after = V.open_now () in
  check "rexec_close_slow" (answered_while = calls && while_mapped = calls + 1 && after = 1)
    "%d calls, dom0 still mapping each one's page: %d answered (exit code read) meanwhile; %d vchans open while dom0 maps, %d once it unmaps"
    calls answered_while while_mapped after

let () = add [ ("rexec_close", rexec_close); ("rexec_close_slow", rexec_close_slow) ]

(* The other direction: calls of other qubes to us, which [handler]
   answers. dom0's vchan. [sleep] is for the calls' deadlines, where the
   library has them. *)
let answering ?(sleep = fun (_ : int) -> fst (Lwt.task ())) handler =
  let conn = Qubes.RExec.connect ~domid:0 () in
  settle ();
  let base = Option.get (V.find ~port:"512") in
  V.peer_write base hello;
  settle ();
  let t = match Lwt.state conn with Lwt.Return t -> t | _ -> failwith ("connect " ^ state conn) in
  (match Api_rexec.listen with
  | Some listen -> listen t ~handler ~sleep
  | None -> ignore (Qubes.RExec.listen t ~handler () : unit Lwt.t));
  base

(* dom0 announces a call from [domid] on [port] *)
let call_from base ~domid ~port =
  V.peer_write base (qmsg 0x200 (le32 domid ^ le32 port ^ "user:QUBESRPC qtb.SocksMux browser\000"));
  settle ()

(* how many messages of type [ty] are in what we sent *)
let messages ty s =
  let rec go o n =
    if o + 8 > String.length s then n
    else
      let t = Int32.to_int (String.get_int32_le s o) and len = Int32.to_int (String.get_int32_le s (o + 4)) in
      go (o + 8 + len) (if t = ty then n + 1 else n)
  in
  go 0 0

(* A caller whose shared page makes every write of ours raise by the time
   its call is over: the call ends as any other does, and nothing of it is
   an uncaught exception, 100 of which in a minute stop the unikernel. *)
let rexec_close_raises () =
  let uncaught = ref 0 in
  Lwt.async_exception_hook := (fun _ -> incr uncaught);
  let over, finish = Lwt.wait () in
  let base = answering (fun ~user:_ _ _ -> Lwt.map (fun () -> 0) over) in
  let calls = 3 in
  for i = 0 to calls - 1 do
    call_from base ~domid:7 ~port:(513 + i);
    let data = Option.get (V.find ~port:(string_of_int (513 + i))) in
    V.peer_write data hello;
    settle ();
    data.V.on_write <- (fun () -> raise (Invalid_argument "srv_live"))
  done;
  let during = V.open_now () in
  Lwt.wakeup finish ();
  settle ();
  let terminated = messages 0x211 (V.peer_read base) and after = V.open_now () in
  check "rexec_close_raises" (!uncaught = 0 && during = calls + 1 && after = 1 && terminated = calls)
    "%d calls whose vchan raises at the last writes: %d uncaught exceptions; %d vchans open during them, %d after (the agent's own is 1); %d reported to dom0 as ended"
    calls !uncaught during after terminated

let () = add [ ("rexec_close_raises", rexec_close_raises) ]

(* Three callers that leave us waiting: one that never writes its vchan's
   nodes (and then does, when it is too late), one that never says hello,
   and one that takes nothing any more when its call ends. Each call is
   given up at its deadline and not before, and leaves nothing open. *)
let rexec_deadline () =
  let timers = ref [] in
  let sleep s =
    let p, u = Lwt.task () in
    timers := (s, p, u) :: !timers;
    p
  in
  (* [s] seconds pass for every sleep there is *)
  let pass s =
    List.iter (fun (d, p, u) -> if d <= s && Lwt.is_sleeping p then Lwt.wakeup u ()) !timers;
    settle ()
  in
  let over, finish = Lwt.wait () in
  let base = answering ~sleep (fun ~user:_ _ _ -> Lwt.map (fun () -> 0) over) in
  let ended = ref 0 in
  (* the calls ended just before the deadline, at it, and the vchans open then *)
  let at_deadline s =
    let count () = ended := !ended + messages 0x211 (V.peer_read base); !ended in
    pass (s - 1);
    let before = count () in
    pass s;
    let after = count () in
    (before, after, V.open_now ())
  in
  let gate, connects = Lwt.wait () in
  V.connect_gate := Some gate;
  call_from base ~domid:7 ~port:513;
  let b1, a1, _ = at_deadline 120 in
  Lwt.wakeup connects ();
  settle ();
  V.connect_gate := None;
  let late = V.open_now () in
  call_from base ~domid:7 ~port:514;
  let b2, a2, o2 = at_deadline 10 in
  call_from base ~domid:7 ~port:515;
  let data = Option.get (V.find ~port:"515") in
  V.peer_write data hello;
  settle ();
  data.V.on_write <- (fun () -> fst (Lwt.task ()));
  Lwt.wakeup finish ();
  settle ();
  let b3, a3, o3 = at_deadline 10 in
  check "rexec_deadline"
    ((b1, a1, late) = (0, 1, 1) && (b2, a2, o2) = (1, 2, 1) && (b3, a3, o3) = (2, 3, 1))
    "calls ended before and at the deadline, and vchans open then (the agent's own is 1): no vchan in 120 s: %d, %d (%d once it connects after all); no hello in 10 s: %d, %d (%d); the end not taken in 10 s: %d, %d (%d)"
    b1 a1 late b2 a2 o2 b3 a3 o3

(* Calls that never get as far as their handler are counted: at most 48 of
   one domain and 96 in all, the next ones refused at once; dom0's always
   go through, and a call that is over makes room. *)
let rexec_call_cap () =
  let base = answering (fun ~user:_ _ _ -> Lwt.return 0) in
  let port = ref 512 in
  let refused ~domid n =
    for _ = 1 to n do
      incr port;
      call_from base ~domid ~port:!port
    done;
    messages 0x211 (V.peer_read base)
  in
  let r7 = refused ~domid:7 60 in
  let r8 = refused ~domid:8 60 in
  let r9 = refused ~domid:9 1 in
  let r0 = refused ~domid:0 1 in
  let most = V.open_now () in
  List.iter (fun f -> if f != base then V.peer_eof f) !V.all;
  settle ();
  ignore (V.peer_read base : string);
  let left = V.open_now () in
  let again = refused ~domid:9 1 in
  check "rexec_call_cap"
    (r7 = 12 && r8 = 12 && r9 = 1 && r0 = 0 && most = 98 && left = 1 && again = 0)
    "calls that never say hello: %d refused of one domain's 60, %d of another's 60, %d of a third's 1, %d of dom0's 1; %d vchans open (the agent's own is 1), %d once they are over, and then %d of 1 refused"
    r7 r8 r9 r0 most left again

let () = add [ ("rexec_deadline", rexec_deadline); ("rexec_call_cap", rexec_call_cap) ]

(* The handler can tell a qube's domains apart: the id is the one that
   dom0 gave with the call. *)
let rexec_domid () =
  let seen = ref [] in
  let base =
    answering (fun ~user:_ _ flow ->
        (match Api_rexec.domid with Some domid -> seen := domid flow :: !seen | None -> ());
        Lwt.return 0)
  in
  List.iteri
    (fun i domid ->
      call_from base ~domid ~port:(513 + i);
      V.peer_write (Option.get (V.find ~port:(string_of_int (513 + i)))) hello;
      settle ())
    [ 7; 0; 31000 ];
  let seen = List.rev !seen in
  check "rexec_domid" (seen = [ 7; 0; 31000 ]) "calls from the domains 7, 0 and 31000: their handler saw [%s]"
    (String.concat "; " (List.map string_of_int seen))

let () = add [ ("rexec_domid", rexec_domid) ]

(* ==== msgchan ==== *)

let vport n = match Vchan.Port.of_string n with Ok p -> p | Error (`Msg m) -> failwith m

let recv_state r =
  match Lwt.state r with
  | Lwt.Return `Eof -> "refused (end of file)"
  | Lwt.Return (`Ok _) -> "read"
  | Lwt.Sleep -> "still reading"
  | Lwt.Fail e -> "failed with " ^ Printexc.to_string e

let msg_chan_body () =
  let module QV = Qubes.Msg_chan.Make (Qubes.Formats.Qrexec.Framing) in
  let c = Lwt_main.run (QV.server ~domid:0 ~port:(vport "600") ()) in
  let flow = Option.get (V.find ~port:"600") in
  let r = QV.recv c in
  (* a header announcing a 1 GB body, then 1 MB of it *)
  V.peer_write flow (le32 0x191 ^ le32 (1 lsl 30));
  let chunk = String.make 65536 'x' in
  for _ = 1 to 16 do V.peer_write flow chunk done;
  settle ();
  let refused = match Lwt.state r with Lwt.Return `Eof -> true | _ -> false in
  let closed = flow.V.closed in
  (* a length that reads as negative *)
  let c2 = Lwt_main.run (QV.server ~domid:0 ~port:(vport "601") ()) in
  let flow2 = Option.get (V.find ~port:"601") in
  let r2 = QV.recv c2 in
  V.peer_write flow2 (le32 0x191 ^ "\xff\xff\xff\xff");
  settle ();
  let refused2 = match Lwt.state r2 with Lwt.Return `Eof -> true | _ -> false in
  (* the largest honest message still goes through *)
  let c3 = Lwt_main.run (QV.server ~domid:0 ~port:(vport "602") ()) in
  let flow3 = Option.get (V.find ~port:"602") in
  let r3 = QV.recv c3 in
  V.peer_write flow3 (le32 0x191 ^ le32 65536 ^ String.make 65536 'y');
  settle ();
  let honest = match Lwt.state r3 with Lwt.Return (`Ok (_, b)) -> String.length b = 65536 | _ -> false in
  (* QubesDB: 3 KB at most *)
  let module DB = Qubes.Msg_chan.Make (Qubes.Formats.QubesDB.Framing) in
  let c4 = Lwt_main.run (DB.server ~domid:0 ~port:(vport "603") ()) in
  let flow4 = Option.get (V.find ~port:"603") in
  let r4 = DB.recv c4 in
  V.peer_write flow4 (String.make 68 '\000' ^ le32 4096 ^ String.make 4096 'z');
  settle ();
  let db_refused = match Lwt.state r4 with Lwt.Return `Eof -> true | _ -> false in
  check "msg_chan_body" (refused && closed && refused2 && honest && db_refused)
    "qrexec header announcing 1 GB, then 1 MB of body: recv %s, vchan closed %b; a negative length: %s; a 64 KB body: read %b; a QubesDB body of 4 KB: %s"
    (recv_state r) closed (recv_state r2) honest (recv_state r4)

let () = add [ ("msg_chan_body", msg_chan_body) ]

(* ==== xenstore ==== *)

(* ---------- ocaml-xenstore's client (F9) ---------- *)

module P = Xs_protocol

(* a xenstored in memory, answering what netback's wait asks *)
module Xs_io = struct
  type 'a t = 'a Lwt.t

  let return = Lwt.return
  let ( >>= ) = Lwt.bind

  type backend = [ `xen | `unix ]

  let backend = `unix

  type channel = { inbuf : Buffer.t; mutable inpos : int; cond : unit Lwt_condition.t; mutable parser : P.Parser.parse; mutable watches : (string * string) list;
    mutable last : int32; mutable transactions : int32 list (* the open ones *); mutable ends : bool list (* carried out, or not *) }

  let the = { inbuf = Buffer.create 4096; inpos = 0; cond = Lwt_condition.create (); parser = P.Parser.start (); watches = []; last = 0l; transactions = []; ends = [] }
  let create () = Lwt.return the
  let destroy _ = Lwt.return ()

  let push pkt =
    Buffer.add_bytes the.inbuf (P.to_bytes pkt);
    Lwt_condition.broadcast the.cond ()

  let rec read c buf ofs len =
    let avail = Buffer.length c.inbuf - c.inpos in
    if avail = 0 then Lwt.bind (Lwt_condition.wait c.cond) (fun () -> read c buf ofs len)
    else begin
      let n = min avail len in
      Buffer.blit c.inbuf c.inpos buf ofs n;
      c.inpos <- c.inpos + n;
      if c.inpos = Buffer.length c.inbuf then (Buffer.clear c.inbuf; c.inpos <- 0);
      Lwt.return n
    end

  let handle pkt =
    let tid = P.get_tid pkt and rid = P.get_rid pkt in
    let reply p = push (P.Response.print p tid rid) in
    match P.Request.parse pkt with
    | Some (P.Request.PathOp (_, P.Request.Read)) -> reply (P.Response.Read "4")
    | Some (P.Request.Watch (path, token)) ->
        the.watches <- (path, token) :: the.watches;
        reply P.Response.Watch;
        push (P.Response.print (P.Response.Watchevent (path, token)) 0l 0l)
    | Some (P.Request.Unwatch (path, token)) ->
        the.watches <- List.filter (fun w -> w <> (path, token)) the.watches;
        reply P.Response.Unwatch
    | Some P.Request.Transaction_start ->
        the.last <- Int32.succ the.last;
        the.transactions <- the.last :: the.transactions;
        reply (P.Response.Transaction_start the.last)
    | Some (P.Request.Transaction_end commit) ->
        the.transactions <- List.filter (( <> ) tid) the.transactions;
        the.ends <- commit :: the.ends;
        reply P.Response.Transaction_end
    | _ -> reply (P.Response.Error "EINVAL")

  let write c buf ofs len =
    let rec feed s =
      if s <> "" then
        match P.Parser.state c.parser with
        | P.Parser.Need_more_data n ->
            let k = min n (String.length s) in
            c.parser <- P.Parser.input c.parser (String.sub s 0 k);
            (match P.Parser.state c.parser with P.Parser.Packet p -> c.parser <- P.Parser.start (); handle p | _ -> ());
            feed (String.sub s k (String.length s - k))
        | P.Parser.Packet p -> c.parser <- P.Parser.start (); handle p; feed s
        | _ -> failwith "parser"
    in
    feed (Bytes.sub_string buf ofs len);
    Lwt.return ()
end

module Xc = Xs_client_lwt.Client (Xs_io)

let xs_watch_leak () =
  let path = "/local/domain/7/device/vif/0/state" in
  let live () = Gc.full_major (); Gc.full_major (); (Gc.stat ()).Gc.live_words * (Sys.word_size / 8) in
  let c = Lwt_main.run (Xc.make ()) in
  (* netback's wait for a client's frontend to close: every state but 6 is
     Eagain, and the wait goes on *)
  let _w = Xc.wait c (fun h -> Lwt.bind (Xc.read h path) (fun st -> if st = "6" then Lwt.return () else Lwt.fail P.Eagain)) in
  settle ();
  let token = match Xs_io.the.watches with (_, t) :: _ -> t | [] -> failwith "no watch" in
  let base = live () in
  let n = 100_000 in
  for _ = 1 to n do
    Xs_io.push (P.Response.print (P.Response.Watchevent (path, token)) 0l 0l);
    Xs_io.push (P.Response.print (P.Response.Watchevent (path, "999:stale")) 0l 0l);
    settle ()
  done;
  let kept = live () - base in
  check "xs_watch_leak" (kept < 65536) "%d watch events and as many stale ones: %d bytes kept (%.1f per event)" n kept
    (float kept /. float n)

(* xenstored keeps a transaction open until it is told of its end, and refuses
   a domain that has ten of them the next: one whose body fails, raises or is
   given up is ended, not carried out. *)
let xs_transaction () =
  let c = Lwt_main.run (Xc.make ()) in
  let run body =
    Xs_io.the.ends <- [];
    let t = Lwt.catch (fun () -> Xc.transaction c body) Lwt.fail in
    settle ();
    Lwt.cancel t; (* nothing to one that has ended *)
    settle ();
    let left = List.length Xs_io.the.transactions in
    Xs_io.the.transactions <- [];
    (Lwt.state t, Xs_io.the.ends, left)
  in
  let read h = Xc.read h "/local/domain/7/device/vif/0/state" in
  let show (_, ends, left) =
    Printf.sprintf "%s, %d open" (match ends with [ true ] -> "carried out" | [ false ] -> "ended" | _ -> "not ended") left in
  let good = run read in
  let fails = run (fun h -> Lwt.bind (read h) (fun _ -> Lwt.fail Exit)) in
  let raises = run (fun _ -> raise Exit) in
  let given_up = run (fun h -> Lwt.bind (read h) (fun _ -> fst (Lwt.task ()))) in
  check "xs_transaction"
    (good = (Lwt.Return "4", [ true ], 0) && fails = (Lwt.Fail Exit, [ false ], 0) && raises = (Lwt.Fail Exit, [ false ], 0)
     && given_up = (Lwt.Fail Lwt.Canceled, [ false ], 0))
    "a good one: %s; whose body fails: %s; raises: %s; given up: %s" (show good) (show fails) (show raises) (show given_up)

let () = add [ ("xs_watch_leak", xs_watch_leak); ("xs_transaction", xs_transaction) ]

(* ==== vchan ==== *)

(* ---------- ocaml-vchan (F16 LB40) ---------- *)

(* a server whose shared page announces the ring orders the check sets *)
let hostile_order = ref 34
let shared = lazy (let p = page () in p)

module Hostile_memory = struct
  type grant = int32

  let grant_of_int32 x = x
  let int32_of_grant x = x

  type share = unit

  let grants_of_share () = []
  let buf_of_share () = Lazy.force shared
  let share ~domid:_ ~npages:_ ~rw:_ = ()
  let unshare () = Lwt.return_unit

  type mapping = Io_page.t

  let buf_of_mapping m = m
  let mapped = ref 0

  let map ~domid:_ ~grant:_ ~rw:_ =
    incr mapped;
    let v = Io_page.to_cstruct (Lazy.force shared) in
    Cstruct.LE.set_uint16 v 16 !hostile_order;
    Cstruct.LE.set_uint16 v 18 10;
    Lazy.force shared

  let mapv ~grants:_ ~rw:_ = failwith "mapv"
  let unmap _ = decr mapped
end

let evport = lazy (fst (Vchan.In_memory_events.listen 0))

module Hostile_config = struct
  type t = { ring_ref : string; event_channel : string }

  let write ~client_domid:_ ~port:_ _ = Lwt.return_unit
  let read ~server_domid:_ ~port:_ = Lwt.return { ring_ref = "1"; event_channel = Vchan.In_memory_events.string_of_port (Lazy.force evport) }
  let delete ~client_domid:_ ~port:_ = Lwt.return_unit
end

module Hostile = Vchan.Endpoint.Make (Vchan.In_memory_events) (Hostile_memory) (Hostile_config)

let vchan_order () =
  let attempt order =
    hostile_order := order;
    Gc.full_major ();
    let w0 = (Gc.quick_stat ()).Gc.major_words in
    let r = Lwt_main.run (Lwt.catch (fun () -> Lwt.map (fun _ -> "connected") (Hostile.client ~domid:0 ~port:(vport "700") ())) (fun e -> Lwt.return (Printexc.to_string e))) in
    let words = int_of_float ((Gc.quick_stat ()).Gc.major_words -. w0) in
    (r, words)
  in
  let r34, w34 = attempt 34 in
  let r21, w21 = attempt 21 in
  let r17, _ = attempt 17 in
  let unmapped = !Hostile_memory.mapped = 0 in
  (* refused for its order, before anything else is looked at *)
  let refused17 = r17 = Printexc.to_string (Failure "Invalid ring order: 17") in
  (* an honest pair, 64 KB rings (order 16) as Qubes' own, still connects *)
  let honest =
    Lwt_main.run
      (Lwt.catch
         (fun () ->
           let s = Vchan.In_memory.server ~domid:0 ~port:(vport "701") ~read_size:(1 lsl 16) ~write_size:(1 lsl 16) () in
           Lwt.bind (Vchan.In_memory.client ~domid:0 ~port:(vport "701") ()) (fun c ->
               Lwt.bind s (fun s -> Lwt.bind (Vchan.In_memory.close c) (fun () -> Lwt.map (fun () -> true) (Vchan.In_memory.close s)))))
         (fun _ -> Lwt.return false))
  in
  check "vchan_order" (w34 < 100_000 && w21 < 100_000 && r34 <> "connected" && r21 <> "connected" && refused17 && unmapped && honest)
    "a server announcing ring order 34: %s, %d words allocated; order 21: %s, %d words; order 17: %s; its page unmapped %b; an honest pair with 64 KB rings connects %b"
    r34 w34 r21 w21 r17 unmapped honest

let () = add [ ("vchan_order", vchan_order) ]

(* A vchan whose client end unmaps its pages when it closes, as on Xen: to
   touch them after that is a page fault, of which the check dies. The two
   ends are never used at once there, so they share one mapping. *)
module Unmapping_memory = struct
  type grant = int32

  let grant_of_int32 x = x
  let int32_of_grant x = x

  type share = { refs : int32 list; pages : Io_page.t }

  let grants_of_share s = s.refs
  let buf_of_share s = s.pages
  let shared : (int32, Io_page.t) Hashtbl.t = Hashtbl.create 16 (* by the first page's *)

  let share ~domid:_ ~npages ~rw:_ =
    let pages = Io_page.get npages in
    let first = 100 * (1 + Hashtbl.length shared) in
    let refs = List.init npages (fun i -> Int32.of_int (first + i)) in
    Hashtbl.replace shared (List.hd refs) pages;
    { refs; pages }

  let unshare _ = Lwt.return_unit

  type mapping = Io_page.t

  let buf_of_mapping m = m
  let map ~domid:_ ~grant ~rw:_ = Hashtbl.find shared grant
  let mapv ~grants ~rw:_ = Hashtbl.find shared (snd (List.hd grants))
  let unmap m = List.iter (fun p -> Xen_os.Xen.Import.page_mapped p false) (Io_page.to_pages m)
end

(* one bell for every event channel *)
module Bell = struct
  type port = int
  type channel = int
  type event = int

  let port_of_string s = Ok (int_of_string s)
  let string_of_port = string_of_int
  let initial = 0
  let bell = Lwt_condition.create ()
  let recv _ e = Lwt.map (fun () -> e + 1) (Lwt_condition.wait bell)
  let after_close = ref 0 and closed = ref []
  let send c = if List.mem c !closed then incr after_close; Lwt_condition.broadcast bell ()
  let next = ref 0
  let listen _ = incr next; (!next, !next)
  let connect _ _ = incr next; !next
  let close c = closed := c :: !closed
end

module Kept_config = struct
  type t = { ring_ref : string; event_channel : string }

  let kept : (Vchan.Port.t, t) Hashtbl.t = Hashtbl.create 4
  let write ~client_domid:_ ~port t = Hashtbl.replace kept port t; Lwt.return_unit
  let read ~server_domid:_ ~port = Lwt.return (Hashtbl.find kept port)
  let delete ~client_domid:_ ~port:_ = Lwt.return_unit
end

module Unmapping = Vchan.Endpoint.Make (Bell) (Unmapping_memory) (Kept_config)

(* An end that was closed answers that it is, to whoever reads or writes, or
   was waiting to, and leaves the pages and the event channel alone: on
   those of a client it would be a page fault. *)
let vchan_closed_end () =
  let module U = Unmapping in
  let bad = ref [] in
  let want what ok = if not ok then bad := what :: !bad in
  let told whose =
    check "vchan_closed_end" (!bad = [])
      "the %s end of a vchan closed with a reader and a writer waiting, then read and written: %s" whose
      (if !bad = [] then "each told that it is closed, no page and no event channel touched"
       else "WRONG: " ^ String.concat "; " (List.rev !bad));
    bad := []
  in
  let shut = function Lwt.Return (Error `Closed) -> true | _ -> false in
  let ended = function Lwt.Return (Ok `Eof) -> true | _ -> false in
  let buf n = Cstruct.create n in
  let pair port size =
    let port = vport port in
    let server = U.server ~domid:0 ~port ~read_size:size ~write_size:size () in
    let client = Lwt_main.run (U.client ~domid:0 ~port ()) in
    settle ();
    match Lwt.state server with Lwt.Return s -> (s, client) | _ -> failwith "no pair"
  in
  let use (us, peer) size =
    let name = Printf.sprintf "%d-byte rings" size in
    (* one message taken, one more waited for, and more to send than fits
       (one of the two rings in the shared page has twice the size) *)
    want (name ^ ": sends") (Lwt.state (U.write peer (buf 5)) = Lwt.Return (Ok ()));
    want (name ^ ": receives") (match Lwt.state (U.read us) with Lwt.Return (Ok (`Data d)) -> Cstruct.length d = 5 | _ -> false);
    let r = U.read us and w = U.write us (buf ((2 * size) + 1)) in
    want (name ^ ": waits") (Lwt.is_sleeping r && Lwt.is_sleeping w);
    let c = U.close us in
    settle ();
    want (name ^ ": closes") (Lwt.state c = Lwt.Return ());
    Lwt_condition.broadcast Bell.bell ();
    settle ();
    want (name ^ ": the reader that waited") (ended (Lwt.state r));
    want (name ^ ": the writer that waited") (shut (Lwt.state w));
    want (name ^ ": a write") (shut (Lwt.state (U.write us (buf 5))));
    want (name ^ ": writev") (shut (Lwt.state (U.writev us [ buf 5; buf 5 ])));
    want (name ^ ": a read") (ended (Lwt.state (U.read us)));
    want (name ^ ": closing twice") (Lwt.state (U.close us) = Lwt.Return ())
  in
  let sizes = [ (1024, "710", "711"); (4096, "712", "713") ] in
  List.iter (fun (size, port, _) -> use (pair port size) size) sizes;
  want (Printf.sprintf "%d events on closed channels" !Bell.after_close) (!Bell.after_close = 0);
  told "server's";
  Bell.after_close := 0;
  List.iter (fun (size, _, port) -> let s, c = pair port size in use (c, s) size) sizes;
  want (Printf.sprintf "%d events on closed channels" !Bell.after_close) (!Bell.after_close = 0);
  told "client's"

let () = add [ ("vchan_closed_end", vchan_closed_end) ]

(* A server that writes to its shared page what no honest one does, once
   its client has connected: the client's reads and writes find the vchan
   closed (or go on, where the ring as it was set up allows it), and raise
   nothing. *)
let vchan_peer_page () =
  let module U = Unmapping in
  let size = 4096 in
  (* a client, and the page its server shares with it *)
  let client port =
    let port = vport port in
    let _server = U.server ~domid:0 ~port ~read_size:size ~write_size:size () in
    let c = Lwt_main.run (U.client ~domid:0 ~port ()) in
    settle ();
    let { Kept_config.ring_ref; _ } = Hashtbl.find Kept_config.kept port in
    (c, Io_page.to_cstruct (Hashtbl.find Unmapping_memory.shared (Int32.of_string ring_ref)))
  in
  let write n c = Lwt.map (function Ok () -> "sent" | Error _ -> "closed") (U.write c (Cstruct.create n)) in
  let read c =
    Lwt.map (function Ok (`Data d) -> Printf.sprintf "%d bytes" (Cstruct.length d) | Ok `Eof -> "closed" | Error _ -> "an error") (U.read c)
  in
  let live v = Cstruct.set_uint8 v 21 3 in
  let orders v = Cstruct.LE.set_uint16 v 16 20; Cstruct.LE.set_uint16 v 18 20 in
  let cases =
    [ ("720", "srv_live 3, then a read", live, read, "closed");
      ("721", "srv_live 3, then a write", live, write 5, "closed");
      ("722", "ring orders of 20 where 12 was agreed, then a write of 5000", orders, write 5000, "waits");
      ("723", "more taken than we sent, then a write of 5000", (fun v -> Cstruct.LE.set_uint32 v 0 100l), write 5000, "closed");
      ("724", "less sent than we took, then a read", (fun v -> Cstruct.LE.set_uint32 v 12 (-1l)), read, "closed");
      ("725", "more sent than the ring holds, then a read", (fun v -> Cstruct.LE.set_uint32 v 12 5000l), read, "closed") ]
  in
  let bad =
    List.filter_map
      (fun (port, what, hostile, act, want) ->
        let c, page = client port in
        hostile page;
        let got =
          match Lwt.state (Lwt.catch (fun () -> act c) Lwt.fail) with
          | Lwt.Return s -> s
          | Lwt.Sleep -> "waits"
          | Lwt.Fail e -> "raised " ^ Printexc.to_string e
        in
        if got = want then None else Some (Printf.sprintf "%s: %s, not %s" what got want))
      cases
  in
  check "vchan_peer_page" (bad = []) "a client whose server rewrites the shared page, %d ways: %s" (List.length cases)
    (if bad = [] then "closed, or as agreed when the vchan was set up" else "WRONG: " ^ String.concat "; " bad)

let () = add [ ("vchan_peer_page", vchan_peer_page) ]

(* A server whose event channel port, or one of whose rings' grant
   references, is bad: [refuse] is the step of the client's set-up that
   raises (0 the event channel, 1 the first ring, 2 the second). What the
   client maps and binds is counted. *)
module Refusing = struct
  let refuse = ref (-1)
  let step = ref 0
  let next () =
    let s = !step in
    incr step;
    if s = !refuse then failwith "refused"
end

module Refusing_memory = struct
  include Hostile_memory

  let mapped = ref 0

  let map ~domid:_ ~grant:_ ~rw:_ =
    let v = Io_page.to_cstruct (Lazy.force shared) in
    Cstruct.LE.set_uint16 v 16 12;
    Cstruct.LE.set_uint16 v 18 13;
    incr mapped;
    Lazy.force shared

  let mapv ~grants ~rw:_ = Refusing.next (); incr mapped; Io_page.get (List.length grants)
  let unmap _ = decr mapped
end

module Refusing_events = struct
  include Bell

  let bound = ref 0
  let connect domid port = Refusing.next (); incr bound; Bell.connect domid port
  let close c = decr bound; Bell.close c
end

module Refused = Vchan.Endpoint.Make (Refusing_events) (Refusing_memory) (Hostile_config)

let vchan_client_undo () =
  let attempt what refuse =
    Refusing.refuse := refuse;
    Refusing.step := 0;
    Refusing_memory.mapped := 0;
    Refusing_events.bound := 0;
    let r =
      Lwt_main.run
        (Lwt.catch
           (fun () -> Lwt.bind (Refused.client ~domid:0 ~port:(vport "730") ()) (fun c -> Lwt.map (fun () -> "connected, and closed") (Refused.close c)))
           (fun e -> Lwt.return (Printexc.to_string e)))
    in
    (what, r, !Refusing_memory.mapped, !Refusing_events.bound)
  in
  let refused = [ attempt "a bad event channel port" 0; attempt "a bad first ring" 1; attempt "a bad second ring" 2 ] in
  let honest = attempt "a good server" (-1) in
  let why = Printexc.to_string (Failure "refused") in
  let kept (_, _, m, b) = m <> 0 || b <> 0 in
  check "vchan_client_undo"
    (List.for_all (fun ((_, r, _, _) as a) -> r = why && not (kept a)) refused
    && (let _, r, _, _ = honest in r = "connected, and closed") && not (kept honest))
    "what a client still has mapped and bound after its set-up: %s"
    (String.concat "; " (List.map (fun (what, r, m, b) -> Printf.sprintf "%s (%s): %d mappings, %d event channels" what r m b) (refused @ [ honest ])))

let () = add [ ("vchan_client_undo", vchan_client_undo) ]

(* ==== netfront-gso ==== *)

(* ---------- the uplink's netfront receiving aggregated frames ---------- *)

(* a frame of [size] bytes, its bytes from [k] *)
let pattern k size =
  let b = Cstruct.create size in
  for i = 0 to size - 1 do Cstruct.set_uint8 b i ((k + i + (i lsr 8)) land 0xff) done;
  Cstruct.BE.set_uint16 b 12 0x0800;
  b

(* Frames the netfront hands up, against those the netvm sent, in order. *)
type seen = { expect : Cstruct.t Queue.t; mutable got : int; mutable wrong : int; mutable longest : int; mutable bytes : int }

let seen () = { expect = Queue.create (); got = 0; wrong = 0; longest = 0; bytes = 0 }

let on_frame s frame =
  s.got <- s.got + 1;
  s.bytes <- s.bytes + Cstruct.length frame;
  s.longest <- max s.longest (Cstruct.length frame);
  (match Queue.take_opt s.expect with
   | Some e when Cstruct.equal e frame -> ()
   | _ -> s.wrong <- s.wrong + 1);
  Lwt.return_unit

(* send, letting the netfront run (take responses, post again) until the
   requests are there; false if they never come *)
let send_when ?linux ?err ?cut v data =
  let rec go n = send ?linux ?err ?cut v data || (n > 0 && (settle (); go (n - 1))) in
  go 3

let grants_out () = !Xg.Export.n_granted - !Xg.Export.n_ended

let oversize_n () = match Api_oversize.rx_oversize with Some f -> Some (f ()) | None -> None

(* Frames as fw-net and Linux write them, at 60 and 1514 bytes and longer
   than the link (9,014 bytes in 3 pages, and 65,549 in 17: the longest
   IPv4 packet): each handed up whole and intact, in order, and every page
   (the descriptor slot's included) posted again, its grant ended once. *)
let netfront_gso_rx () =
  let s = seen () in
  let _dev, listener, conf = frontend ~cb:(on_frame s) () in
  let v = netvm conf in
  let posted0 = outstanding v and out0 = grants_out () in
  let w0 = !warnings in
  let sizes = [ 60; 1514; 65549; 9014; 65549; 1514; 4096; 4097; 32768 ] in
  let sent = ref 0 and refused = ref 0 in
  for round = 0 to 199 do
    List.iteri
      (fun i size ->
        let d = pattern (round + i) size in
        Queue.push d s.expect;
        if send_when ~linux:(i mod 2 = 1) v d then incr sent else incr refused)
      sizes
  done;
  settle ();
  let posted = outstanding v and out = grants_out () in
  check "netfront_gso_rx"
    (!refused = 0 && s.got = !sent && s.wrong = 0 && s.longest = 65549 && posted = posted0 && posted0 = 256
     && out = out0 && !warnings = w0 && Lwt.state listener = Lwt.Sleep)
    "%d frames of 60 to 65,549 bytes as fw-net and Linux write them (%d slots): %d handed up, %d wrong, the longest %d bytes, %d never sent for want of requests; receive requests posted %d before, %d after; grants out %d before, %d after; %d warnings; listen %s"
    !sent v.slots s.got s.wrong s.longest !refused posted0 posted out0 out (!warnings - w0) (state listener)

(* A frame the netvm could not fill: an error status in a data slot (fw-net
   writes NETIF_RSP_ERROR when its copy fails, Linux a negative GNTST_ code)
   or in the first one, and a chain the netvm never ends: each dropped,
   with every page back in the ring; the frames after them handed up. *)
let netfront_gso_errors () =
  let s = seen () in
  let _dev, listener, conf = frontend ~cb:(on_frame s) () in
  let v = netvm conf in
  let posted0 = outstanding v and out0 = grants_out () in
  let good k = let d = pattern k 65549 in Queue.push d s.expect; send_when v d in
  let ok1 = good 1 in
  let e1 = send_when ~err:5 v (pattern 2 65549) in
  let ok2 = good 3 in
  let e2 = send_when ~err:0 ~linux:true v (pattern 4 65549) in
  let ok3 = good 5 in
  let e3 = send_when ~cut:4 v (pattern 6 65549) in
  settle ();
  let ok4 = good 7 in
  let e4 = send_when ~err:1 v (pattern 8 9014) in
  let ok5 = good 9 in
  settle ();
  let posted = outstanding v and out = grants_out () in
  let all = ok1 && ok2 && ok3 && ok4 && ok5 && e1 && e2 && e3 && e4 in
  check "netfront_gso_errors"
    (all && s.got = 5 && s.wrong = 0 && posted = posted0 && out = out0 && Lwt.state listener = Lwt.Sleep)
    "65,549-byte frames with an error in data slot 5, in the first slot, a chain cut after 4 slots, a 9,014-byte one with an error in slot 1, each between good ones: %d of 5 good handed up (%d wrong); receive requests posted %d before, %d after; grants out %d before, %d after; listen %s"
    s.got s.wrong posted0 posted out0 out (state listener)

(* A netvm that chains more pages into one frame than any IPv4 packet
   needs: 64 (256 KB), then the whole ring (255 data slots and the
   descriptor, 1 MB). xen-netfront drops such a frame ("Too many slots");
   2.1.9 allocated a buffer of its size, copied it in and handed it up
   (the uplink's own check then dropped it). Now it is dropped before it is
   assembled, every page back; the honest frames around it handed up. What
   the netfront allocates is counted (glue/alloc: its Cstruct.create), so
   a netfront that still assembled the long frames and dropped them after
   fails too: the largest buffer it made must be an honest frame's, and
   the counter (where the library has it) must count the two. *)
let netfront_rx_oversize () =
  let s = seen () in
  let _dev, listener, conf = frontend ~cb:(on_frame s) () in
  let v = netvm conf in
  let posted0 = outstanding v and out0 = grants_out () in
  let good k = let d = pattern k 65549 in Queue.push d s.expect; send_when v d in
  let ok1 = good 1 in
  let n0 = oversize_n () in
  Xr_alloc.Cstruct.reset ();
  let big1 = send_when v (pattern 2 (64 * 4096)) in
  let ok2 = good 3 in
  settle ();
  let big2 = send_when v (pattern 4 (255 * 4096)) in
  settle ();
  let ok3 = good 5 in
  settle ();
  let largest = !Xr_alloc.Cstruct.largest and allocs = !Xr_alloc.Cstruct.count and abytes = !Xr_alloc.Cstruct.bytes in
  let dropped = match n0, oversize_n () with Some a, Some b -> Some (b - a) | _ -> None in
  let posted = outstanding v and out = grants_out () in
  check "netfront_rx_oversize"
    (ok1 && ok2 && ok3 && big1 && big2 && s.longest <= 65549 && s.got = 3 && s.wrong = 0 && posted = posted0
     && out = out0 && Lwt.state listener = Lwt.Sleep && largest <= 65549
     && (match dropped with Some d -> d = 2 | None -> true))
    "a 262,144-byte frame in 64 slots and a 1,044,480-byte one in 255, between three honest 65,549-byte ones: %d frames handed up (%d wrong), the longest %d bytes (an IPv4 packet is at most 65,549 with its Ethernet header); %s dropped before assembly (Netif.rx_oversize, 2 wanted); from the first long frame on, the netfront made %d buffers of %d bytes, the largest %d (at most 65,549 wanted); receive requests posted %d before, %d after; grants out %d before, %d after; listen %s"
    s.got s.wrong s.longest (match dropped with Some d -> string_of_int d | None -> "-") allocs abytes largest posted0 posted out0 out (state listener)

(* A frame there is no buffer for: a heap full of holes may not have 64 KB in
   one piece. It is lost, and nothing with it: a client has its slots back, the
   uplink posts its pages again, and the frame behind it is read. Before, the
   slots were left behind: a client's transmit ring was full after 85 frames of
   three slots, and the netvm had no receive request left to answer. The log
   does not grow with them. *)
let no_buffer () =
  let w0 = !warnings in
  let refuse yes = Xr_alloc.Cstruct.refuse := if yes then fun n -> n > 1514 else fun _ -> false in
  (* a client's *)
  let c = client () in
  let got = ref [] in
  let l = N.listen c.dev ~header_size:14 (fun f -> got := Cstruct.length f :: !got; Lwt.return_unit) in
  settle ();
  for g = 400 to 402 do Hashtbl.replace Xg.Import.pages g (page ()) done;
  let more = Nx.Flags.more_data and last = Nx.Flags.empty in
  let small = [ (400, 1514, last) ] and big = [ (400, 9014, more); (401, 4096, more); (402, 822, last) ] in
  let okay = ref 0 and error = ref 0 and unsent = ref 0 in
  let push slots =
    if Ring.Rpc.Front.get_free_requests c.tx_front < List.length slots then incr unsent
    else begin
      List.iter (fun (gref, size, flags) ->
          let id = Ring.Rpc.Front.next_req_id c.tx_front in
          Nx.TX.Request.write
            { Nx.TX.Request.id = id land 0xffff; gref = Int32.of_int gref; offset = 0; flags; size; extras = [] }
            (Ring.Rpc.Front.slot c.tx_front id)) slots;
      ignore (Ring.Rpc.Front.push_requests_and_check_notify c.tx_front);
      Xen_os.Activations.fire c.evtchn;
      settle ();
      Ring.Rpc.Front.ack_responses c.tx_front (fun slot ->
          match (Nx.TX.Response.read slot).Nx.TX.Response.status with
          | Nx.TX.Response.OKAY -> incr okay
          | _ -> incr error)
    end
  in
  refuse true;
  for _ = 1 to 100 do push big; push small done;
  let okay1 = !okay and error1 = !error and got1 = List.length !got and longest1 = List.fold_left max 0 !got in
  refuse false;
  push big;
  let longest = List.fold_left max 0 !got in
  let client_ok =
    !unsent = 0 && okay1 = 100 && error1 = 300 && got1 = 100 && longest1 = 1514 && !okay = 103 && longest = 9014
    && Lwt.state l = Lwt.Sleep
  in
  (* the netvm's *)
  let s = seen () in
  let _dev, listener, conf = frontend ~cb:(on_frame s) () in
  let v = netvm conf in
  let posted0 = outstanding v and out0 = grants_out () in
  let kept = ref 0 in
  let good d = Queue.push d s.expect; if not (send_when v d) then incr kept in
  refuse true;
  for k = 1 to 300 do
    if not (send_when v (pattern k 9014)) then incr kept;
    good (pattern k 1514)
  done;
  settle ();
  refuse false;
  let got2 = s.got in
  good (pattern 301 65549);
  settle ();
  let posted = outstanding v and out = grants_out () in
  let lines = !warnings - w0 in
  check "no_buffer"
    (client_ok && !kept = 0 && got2 = 300 && s.got = 301 && s.wrong = 0 && posted = posted0 && out = out0
     && Lwt.state listener = Lwt.Sleep && lines <= 3)
    "no memory for a buffer of more than 1514 bytes. A client's 100 frames of three slots, one of 1514 bytes behind each: %d never sent for want of slots, %d slots answered as refused (300 wanted), %d small ones handed up; with memory again one of %d bytes; listen %s. 300 of 9,014 bytes from the netvm, one of 1514 behind each: %d never sent for want of requests, %d handed up, %d wrong; with memory again %d; receive requests posted %d before, %d after; grants out %d before, %d after; listen %s; %d warnings (at most 3 wanted)"
    !unsent error1 got1 longest (state l) !kept got2 s.wrong s.got posted0 posted out0 out (state listener) lines

(* The ids a netfront gives its receive requests are 16 bits, and the
   descriptor slot's page is found by position, the id after the first
   response's: 7,000 aggregated frames, each followed by a single-page or
   a 3-page one, take the ids past 0xffff twice; every frame intact and
   every page back. *)
let netfront_gso_wrap () =
  let s = seen () in
  let _dev, listener, conf = frontend ~cb:(on_frame s) () in
  let v = netvm conf in
  let posted0 = outstanding v and out0 = grants_out () in
  let w0 = !warnings in
  let big = pattern 1 65549 and mid = pattern 2 9014 and small = pattern 3 1514 in
  let sent = ref 0 and refused = ref 0 in
  for k = 0 to 6999 do
    List.iter
      (fun d -> Queue.push d s.expect; if send_when ~linux:(k land 1 = 0) v d then incr sent else incr refused)
      (if k mod 3 = 0 then [ big; small ] else [ big; mid ])
  done;
  settle ();
  let posted = outstanding v and out = grants_out () in
  check "netfront_gso_wrap"
    (!refused = 0 && s.got = !sent && s.wrong = 0 && posted = posted0 && out = out0 && !warnings = w0
     && Lwt.state listener = Lwt.Sleep)
    "%d frames in %d slots (ids past 0xffff %d times): %d handed up, %d wrong, %d never sent; receive requests posted %d before, %d after; grants out %d before, %d after; %d warnings; listen %s"
    !sent v.slots (v.slots / 65536) s.got s.wrong !refused posted0 posted out0 out (!warnings - w0) (state listener)

(* What fw-net's netback writes, replayed. data/fwnet-gro.cap holds the
   receive slots qubes-mirage-firewall's netback wrote to a client that
   takes GSO frames, in its packet-path test (test/unit/gro_replay.ml, with
   -out FILE), the frames being those qubes-mirage-net's software GRO wrote
   to the firewall's uplink (each slot's 8 bytes as written, the GSO
   descriptor slots included, and the bytes each data slot's response
   names in its page). They are written into this netfront's receive ring
   as they are, only a data slot's id becoming the id of the request it
   answers (the netfront chose it), frame by frame while the posted
   requests take them, the bytes into the request pages. Each frame must be
   handed up whole and in order, its bytes the slots', and every page and
   grant come back; and, as mirage-tcpip checks no TCP checksum on
   receive, each frame's IPv4 and TCP checksums and IPv4 total length are
   checked here, and every connection's payload must run on, in sequence,
   from the first frame of each case. Nor does this netfront look into a
   GSO descriptor, so what each says is checked here too. *)

(* the cases, each a list of frames, each frame its slots *)
let read_capture path =
  let ic = open_in_bin path in
  let s = really_input_string ic (in_channel_length ic) in
  close_in ic;
  if String.length s < 8 || String.sub s 0 8 <> "GROCAP1\n" then failwith (path ^ ": not a GROCAP1 capture");
  let pos = ref 8 in
  let take n = let r = String.sub s !pos n in pos := !pos + n; r in
  let cases = ref [] and cur = ref None in
  let close () = match !cur with Some (n, fs) -> cases := (n, List.rev fs) :: !cases | None -> () in
  while !pos < String.length s do
    match take 1 with
    | "C" -> close (); let n = Char.code (take 1).[0] in cur := Some (take n, [])
    | "B" -> () (* the end of a batch of the netvm's uplink frames *)
    | "F" ->
        let ns = le16 (take 2) 0 in
        let slots = List.init ns (fun _ ->
            let raw = take 8 in
            let l = take 4 in
            let len = le16 l 0 lor (le16 l 2 lsl 16) in
            (raw, take len)) in
        (match !cur with Some (n, fs) -> cur := Some (n, slots :: fs) | None -> failwith "a frame before a case")
    | k -> failwith (Printf.sprintf "%s: bad record %S" path k)
  done;
  close ();
  List.rev !cases

(* a frame's bytes: its data slots' (not the descriptors': the slots after
   a first flagged extra_info, while XEN_NETIF_EXTRA_FLAG_MORE says) *)
let raw_bytes slots =
  let rec go extras acc = function
    | [] -> String.concat "" (List.rev acc)
    | (raw, data) :: rest ->
        if extras then go (le16 raw 0 land 0x100 <> 0) acc rest
        else go (le16 raw 4 land 8 <> 0) (data :: acc) rest
  in
  go false [] slots

(* write [slots] as recorded; false, writing nothing, if too few requests
   are posted *)
let send_raw v slots =
  take_reqs v;
  if Queue.length v.reqs < List.length slots then false
  else begin
    ignore
      (List.fold_left
         (fun extras (raw, data) ->
           let id, gref = Queue.pop v.reqs in
           let slot = Ring.Rpc.Back.(slot v.back (next_res_id v.back)) in
           Cstruct.blit_from_string raw 0 slot 0 8;
           v.slots <- v.slots + 1;
           if extras then le16 raw 0 land 0x100 <> 0
           else begin
             Cstruct.LE.set_uint16 slot 0 id;
             let page = Hashtbl.find Xg.Export.granted gref in
             Cstruct.blit_from_string data 0 (Io_page.to_cstruct page) (le16 raw 2) (String.length data);
             le16 raw 4 land 8 <> 0
           end)
         false slots);
    push v;
    true
  end

(* What the slots of frame [d], its IPv4 and TCP headers [headers] bytes, say
   of it: on a frame longer than the link, and on no other, one GSO
   descriptor, after the first data slot, of the frame's protocol, TCPv4 (1),
   and of a segment size that fits the link and cuts the frame. Linux's
   netfront takes TCPv6's number (2) as well, for any frame; a client that
   sends the frame on then has it refused by its stack (tcp4_gso_segment). *)
let descriptor_ok slots d ~headers =
  match slots with
  | (first, _) :: (x, _) :: _ when le16 first 4 land 8 <> 0 ->
      let size = le16 x 2 in
      String.length d > 1514 && le16 x 0 = 1 && x.[4] = '\001' && size > 0 && size <= 1500 - headers
      && size < String.length d - 14 - headers
  | (first, _) :: _ -> le16 first 4 land 8 = 0 && String.length d <= 1514
  | [] -> false

let capture_path () =
  let here = Filename.dirname Sys.executable_name in
  let candidates =
    (match Sys.getenv_opt "XENREGRESS_GRO_CAPTURE" with Some p -> [ p ] | None -> [])
    @ [ Filename.concat here "data/fwnet-gro.cap";
        List.fold_left Filename.concat here [ ".."; ".."; ".."; ".."; ".."; "unix"; "libregress"; "xen"; "data"; "fwnet-gro.cap" ] ]
  in
  List.find_opt Sys.file_exists candidates

let netfront_gro_replay () =
  match capture_path () with
  | None -> check "netfront_gro_replay" false "no capture (data/fwnet-gro.cap)"
  | Some path ->
      let cases = read_capture path in
      let s = seen () in
      let _dev, listener, conf = frontend ~cb:(on_frame s) () in
      let v = netvm conf in
      let posted0 = outstanding v and out0 = grants_out () in
      let w0 = !warnings in
      let frames = ref 0 and refused = ref 0 and bad_sums = ref 0 and gso_frames = ref 0 and nslots = ref 0 in
      let bad_descriptors = ref 0 in
      let stream_bad = ref [] in
      List.iter
        (fun (name, fs) ->
          (* each connection's payload by sequence number, from the case's
             first frame of it: the netvm's order kept (a retransmission,
             a segment out of order), so at the end the pieces must cover
             it without a gap and agree where they overlap *)
          let pieces = Hashtbl.create 4 in
          List.iter
            (fun slots ->
              let d = raw_bytes slots in
              Queue.push (Cstruct.of_string d) s.expect;
              incr frames;
              nslots := !nslots + List.length slots;
              (match slots with (r0, _) :: _ when le16 r0 4 land 8 <> 0 -> incr gso_frames | _ -> ());
              if not (ipv4_tcp_ok d) then incr bad_sums
              else begin
                let ihl = (Char.code d.[14] land 0xf) * 4 in
                let thl = (Char.code d.[14 + ihl + 12] lsr 4) * 4 in
                let port = be16 d (14 + ihl + 2) in
                let seq = (be16 d (14 + ihl + 4) lsl 16) lor be16 d (14 + ihl + 6) in
                let p = String.sub d (14 + ihl + thl) (String.length d - 14 - ihl - thl) in
                if not (descriptor_ok slots d ~headers:(ihl + thl)) then incr bad_descriptors;
                let base, l = match Hashtbl.find_opt pieces port with Some x -> x | None -> (seq, []) in
                (* a segment before the first, by less than 2^31, counts from it *)
                let off = (seq - base) land 0xffff_ffff in
                let off = if off >= 0x8000_0000 then off - 0x1_0000_0000 else off in
                Hashtbl.replace pieces port (base, (off, p) :: l)
              end;
              if not (send_raw v slots || (settle (); send_raw v slots)) then incr refused)
            fs;
          Hashtbl.iter
            (fun _ (_, l) ->
              let l = List.sort compare (List.filter (fun (_, p) -> p <> "") l) in
              let b = Buffer.create 65536 in
              let ok =
                List.for_all
                  (fun (off, p) ->
                    let have = Buffer.length b and n = String.length p in
                    if off < 0 then false
                    else if off = have then (Buffer.add_string b p; true)
                    else if off < have then
                      let k = min n (have - off) in
                      Buffer.sub b off k = String.sub p 0 k
                      && (Buffer.add_string b (String.sub p k (n - k)); true)
                    else false)
                  l
              in
              if not ok then stream_bad := name :: !stream_bad)
            pieces;
          settle ())
        cases;
      settle ();
      let posted = outstanding v and out = grants_out () in
      check "netfront_gro_replay"
        (!frames > 0 && !refused = 0 && s.got = !frames && s.wrong = 0 && !bad_sums = 0 && !bad_descriptors = 0 && !stream_bad = []
         && posted = posted0 && out = out0 && !warnings = w0 && Lwt.state listener = Lwt.Sleep)
        "%d cases, %d frames (%d GSO) in %d slots as fw-net's netback wrote them: %d handed up, %d wrong, %d never sent for want of requests; %d with a wrong IPv4 or TCP checksum or length; %d whose slots say something else of them (a TCPv4 descriptor on each frame longer than the link, on no other); connections whose bytes do not run on: %s; receive requests posted %d before, %d after; grants out %d before, %d after; %d warnings; listen %s"
        (List.length cases) !frames !gso_frames !nslots s.got s.wrong !refused !bad_sums !bad_descriptors
        (match !stream_bad with [] -> "none" | l -> String.concat ", " (List.sort_uniq compare l))
        posted0 posted out0 out (!warnings - w0) (state listener)

(* The forms of a frame that the ring allows and nothing above reaches. The
   netvms we know fill each page from its first byte and write one
   descriptor, after the first data slot; the reader goes by any response's
   offset, and takes descriptors after any data slot and in chains (Linux's
   netback writes a hash after the GSO one, to a frontend that asks for
   hashes), each in a slot that has spent a posted page. The longest frame
   taken, to the byte: 65,549 bytes handed up, 65,550 in as many slots
   dropped before it is assembled. And data said to run past its page, an
   error. Each form goes with an ordinary frame behind it, which a reader
   that lost its place in the ring loses too, and then all go in one batch. *)

(* a data slot as send_raw takes it (its id is the request's), its bytes *)
let data_slot ?size ~offset ~flags bytes =
  let b = Bytes.make 8 '\000' in
  Bytes.set_uint16_le b 2 offset;
  Bytes.set_uint16_le b 4 flags;
  Bytes.set_uint16_le b 6 (Option.value ~default:(String.length bytes) size);
  (Bytes.to_string b, bytes)

let gso_descriptor = "\001\000\168\005\001\000\000\000" (* 1,448 bytes a segment, TCPv4 *)
let hash_descriptor = "\004\000\002\001\001\002\003\004" (* of an IPv4 TCP flow, Toeplitz *)

(* [data] in the data slots [cuts] (from which byte of the page, how many);
   [extras]: the descriptors after the data slots of those numbers, each but
   a chain's last with XEN_NETIF_EXTRA_FLAG_MORE *)
let form ?(extras = []) cuts data =
  let last = List.length cuts - 1 and at = ref 0 in
  List.concat
    (List.mapi
       (fun k (offset, len) ->
         let bytes = String.sub data !at len in
         at := !at + len;
         let chain = Option.value ~default:[] (List.assoc_opt k extras) in
         let flags = 1 lor (if k < last then 4 else 0) lor if chain = [] then 0 else 8 in
         let more j d = if j = List.length chain - 1 then d else String.mapi (fun i c -> if i = 1 then '\001' else c) d in
         data_slot ~offset ~flags bytes :: List.mapi (fun j d -> (more j d, "")) chain)
       cuts)

let netfront_rx_forms () =
  let s = seen () in
  let _dev, listener, conf = frontend ~cb:(on_frame s) () in
  let v = netvm conf in
  let posted0 = outstanding v and out0 = grants_out () in
  let data n = Cstruct.to_string (pattern n n) in
  let pages n = List.init ((n + 4095) / 4096) (fun k -> (0, min 4096 (n - (k * 4096)))) in
  let long ?(cuts = pages 9014) extras = form ~extras cuts (data 9014) in
  let longest n = form ~extras:[ (0, [ gso_descriptor ]) ] (pages n) (data n) in
  let forms =
    [ ("1,514 bytes from byte 2 of the page", form [ (2, 1514) ] (data 1514), `Up);
      ("each slot's bytes from another byte of its page",
       long ~cuts:[ (2, 4094); (1000, 3096); (96, 1824) ] [ (0, [ gso_descriptor ]) ], `Up);
      ("a descriptor after the second data slot", long [ (1, [ gso_descriptor ]) ], `Up);
      ("one after the first and one after the last", long [ (0, [ gso_descriptor ]); (2, [ hash_descriptor ]) ], `Up);
      ("two chained after the first", long [ (0, [ gso_descriptor; hash_descriptor ]) ], `Up);
      ("65,549 bytes", longest 65549, `Up);
      ("65,550 bytes", longest 65550, `Too_long);
      ("data past the end of its page", [ data_slot ~size:200 ~offset:4000 ~flags:1 (String.make 96 'x') ], `Bad) ]
  in
  let count o l = List.length (List.filter (fun (_, _, o') -> o' = o) l) in
  let bad = ref [] in
  Xr_alloc.Cstruct.reset ();
  let run name l =
    let got = s.got and wrong = s.wrong and posted = outstanding v and out = grants_out () and long = oversize_n () in
    let sent =
      List.for_all
        (fun (_, slots, outcome) ->
          let next = pattern 7 1514 in
          if outcome = `Up then Queue.push (Cstruct.of_string (raw_bytes slots)) s.expect;
          Queue.push next s.expect;
          send_raw v slots && send v next)
        l
    in
    settle ();
    if
      not
        (sent && s.got = got + List.length l + count `Up l && s.wrong = wrong && outstanding v = posted && grants_out () = out
         && (match long, oversize_n () with Some a, Some b -> b - a = count `Too_long l | _ -> true))
    then bad := name :: !bad;
    Queue.clear s.expect
  in
  List.iter (fun ((name, _, _) as f) -> run name [ f ]) forms;
  run "all in one batch" forms;
  let largest = !Xr_alloc.Cstruct.largest in
  let posted = outstanding v and out = grants_out () in
  check "netfront_rx_forms"
    (!bad = [] && largest <= 65549 && posted = posted0 && out = out0 && Lwt.state listener = Lwt.Sleep)
    "%d forms of a frame, each followed by an ordinary one, then all in one batch: %d frames handed up, %d wrong; forms that went wrong: %s; the largest buffer the netfront made %d bytes (at most 65,549 wanted); receive requests posted %d before, %d after; grants out %d before, %d after; listen %s"
    (List.length forms) s.got s.wrong
    (match !bad with [] -> "none" | l -> String.concat ", " (List.rev l))
    largest posted0 posted out0 out (state listener)

let () =
  add
    [ ("netfront_gso_rx", netfront_gso_rx); ("netfront_gso_errors", netfront_gso_errors);
      ("netfront_rx_oversize", netfront_rx_oversize); ("no_buffer", no_buffer); ("netfront_gso_wrap", netfront_gso_wrap);
      ("netfront_gro_replay", netfront_gro_replay); ("netfront_rx_forms", netfront_rx_forms) ]

(* ==== netfront-tx ==== *)

(* ---------- the uplink's netfront transmitting ---------- *)

(* exceptions that reached Lwt's async hook (an Lwt.async or on_failure
   that raised), counted instead of ending the process *)
let async_exns = ref []
let count_async () = Lwt.async_exception_hook := (fun e -> async_exns := Printexc.to_string e :: !async_exns)

(* A netvm answers the slot of an extra-info request (a GSO descriptor)
   with NETIF_RSP_NULL, its id the descriptor's first bytes (Linux's
   netback: 1 for a TCPv4 descriptor): no frame's answer. Four frames in
   flight, answered OKAY, NULL with the second's id, OKAY for the second
   and the third: the NULL wakes nobody (2.1.9 took it for the second
   frame's answer: that write failed with "NULL response", the exception
   reached Lwt's async hook, its block went back to the pool unanswered,
   and the real answer then had nobody waiting). The NULL took a request
   slot, as a descriptor's does: two more frames, the fourth and fifth
   answered: nothing raised, no warning, the ring in step. *)
let netfront_tx_null () =
  count_async ();
  let dev, listener, conf = frontend () in
  let v = txvm conf in
  let w0 = !warnings in
  let wr () = Lwt_main.run (N.write dev ~size:60 (frame 60)) in
  let r1 = List.init 4 (fun _ -> wr ()) in
  take_tx v;
  let ids = Queue.fold (fun acc (r, _) -> acc @ [ r.Nx.TX.Request.id ]) [] v.treqs in
  Queue.clear v.treqs;
  let a, b, c = match ids with [ a; b; c; _ ] -> (a, b, c) | _ -> (-1, -1, -1) in
  tx_answer v ~id:a Nx.TX.Response.OKAY;
  tx_answer v ~id:b Nx.TX.Response.NULL;
  tx_answer v ~id:b Nx.TX.Response.OKAY;
  tx_answer v ~id:c Nx.TX.Response.OKAY;
  tx_push v;
  settle ();
  let exns1 = List.length !async_exns and w1 = !warnings - w0 in
  let r2 = wr () in
  let r3 = wr () in
  take_tx v;
  let ids2 = Queue.fold (fun acc (r, _) -> acc @ [ r.Nx.TX.Request.id ]) [] v.treqs in
  Queue.clear v.treqs;
  let d = List.nth ids 3 in
  tx_answer v ~id:d Nx.TX.Response.OKAY;
  tx_answer v ~id:(List.hd ids2) Nx.TX.Response.OKAY;
  tx_push v;
  settle ();
  let ok = List.for_all (fun r -> r = Ok ()) (r2 :: r3 :: r1) in
  check "netfront_tx_null"
    (ok && List.length ids = 4 && List.length ids2 = 2 && !async_exns = [] && !warnings = w0
     && Lwt.state listener = Lwt.Sleep)
    "frames with ids %s answered OKAY, NULL id %d, OKAY %d, OKAY %d, then two more, the fourth and fifth answered: writes %s; after the NULL %d exceptions at Lwt's async hook and %d warnings; at the end %d exceptions%s, %d warnings; listen %s"
    (String.concat "," (List.map string_of_int ids)) b b c
    (if ok then "all Ok" else "not all Ok") exns1 w1 (List.length !async_exns)
    (match !async_exns with [] -> "" | e :: _ -> " (" ^ e ^ ")") (!warnings - w0) (state listener)

let () = add [ ("netfront_tx_null", netfront_tx_null) ]

(* The netvm answers a frame with a status other than OKAY (Linux's netback:
   an error, when it has no memory for the frame or its copy fails), any of
   the 65,536 there are but NULL (above): the frame is lost, as on a wire,
   and counted, and that is all. 65,534 of them, then the frames after them
   answered OKAY: nothing at Lwt's async hook (which ends the unikernel at
   more than 100 a minute), a warning at 1, 10, 100, ... frames, the listen
   goes on, every page back in the pool. *)
let netfront_tx_error () =
  count_async ();
  let dev, listener, conf = frontend () in
  let v = txvm conf in
  let w0 = !warnings in
  let grants0 = ref 0 in
  let bad_writes = ref 0 and unanswered = ref 0 in
  (* a frame, answered with the status [st] *)
  let one st =
    if Lwt_main.run (N.write dev ~size:60 (frame 60)) <> Ok () then incr bad_writes;
    take_tx v;
    match Queue.take_opt v.treqs with
    | None -> incr unanswered
    | Some (r, _) ->
        let slot = Ring.Rpc.Back.slot v.tback (Ring.Rpc.Back.next_res_id v.tback) in
        Nx.TX.Response.write { Nx.TX.Response.id = r.Nx.TX.Request.id; status = Nx.TX.Response.OKAY } slot;
        Cstruct.LE.set_uint16 slot 2 st;
        tx_push v;
        settle ()
  in
  let frames sts =
    try List.iter (fun st -> if Lwt.state listener = Lwt.Sleep then one st else incr unanswered) sts; ""
    with e -> Printexc.to_string e
  in
  let ended = frames [ 0 ] in
  grants0 := Hashtbl.length Xg.Export.granted;
  let ended = ended ^ frames (List.filter (fun st -> st > 1) (List.init 0x10000 (fun i -> 0xffff - i))) in
  let warned = !warnings - w0 in
  let refused = Api_answers.answers dev in
  let ended = ended ^ frames [ 0; 0 ] in
  let answers = Api_answers.answers dev in
  let grants = Hashtbl.length Xg.Export.granted in
  check "netfront_tx_error"
    (ended = "" && !bad_writes = 0 && !unanswered = 0 && !async_exns = [] && warned = 5
     && refused = (1, 65534) && answers = (3, 65534) && grants = !grants0 && Lwt.state listener = Lwt.Sleep)
    "a frame for each status but OKAY and NULL, and one before and two after them answered OKAY: %d exceptions at Lwt's async hook%s, %d warnings, %d writes failed, %d frames not sent; %d answered OKAY and %d refused counted; %d pages granted, %d at the first; listen %s%s"
    (List.length !async_exns) (match !async_exns with [] -> "" | e :: _ -> " (" ^ e ^ ")") warned !bad_writes !unanswered
    (fst answers) (snd answers) grants !grants0 (state listener) (if ended = "" then "" else "; ended by " ^ ended)

let () = add [ ("netfront_tx_error", netfront_tx_error) ]

(* A TCP/IPv4 frame of [size] bytes (Ethernet, IPv4 and TCP headers of 20
   bytes each, DF set, both checksums complete, then a payload from [k]),
   as the uplink's stack writes one. [proto]: another protocol's number in
   the IPv4 header. *)
let tcp_frame ?(proto = 6) k size =
  let b = pattern k size in
  let u8 = Cstruct.set_uint8 b and u16 = Cstruct.BE.set_uint16 b and u32 = Cstruct.BE.set_uint32 b in
  u16 12 0x0800;
  u8 14 0x45; u8 15 0; u16 16 (size - 14); u16 18 (k land 0xffff); u16 20 0x4000;
  u8 22 64; u8 23 proto; u16 24 0; u32 26 0x0a890002l; u32 30 0xc6336401l;
  u16 34 40000; u16 36 9001; u32 38 (Int32.of_int (k * 1460)); u32 42 1l;
  u8 46 0x50; u8 47 0x10; u16 48 512; u16 50 0; u16 52 0;
  u16 24 (lnot (sum16 (Cstruct.to_string b) 14 20) land 0xffff);
  let s = Cstruct.to_string b in
  let pseudo = sum16 ~init:(proto + size - 34) s 26 8 in
  u16 50 (lnot (sum16 ~init:pseudo s 34 (size - 34)) land 0xffff);
  b

let tx_aggregated () = match Api_txgso.tx_aggregated with Some f -> string_of_int (f ()) | None -> "-"

(* The netfront's switch for aggregated frames (Netif.set_frontend_tx_gso),
   off unless turned on before the netfront connects. A library without it
   aggregates, or does not, by itself. *)
let set_tx_gso on = match Api_txgso_switch.set with Some f -> f on | None -> ()

(* the uplink's netfront with the switch on, to a netvm whose backend
   writes feature-gso-tcpv4 *)
let gso_frontend () =
  backend_gso := true;
  set_tx_gso true;
  frontend ()

let write_frame dev f =
  let size = Cstruct.length f in
  N.write dev ~size (fun b -> Cstruct.blit f 0 b 0 size; size)

(* a write of frame [f], given time to finish: never waits for good (a
   netvm that answers nothing leaves a writer waiting for a slot) *)
let try_write ?(service = fun () -> ()) dev f =
  let p = write_frame dev f in
  settle ();
  (* a writer waiting for pages or slots the netvm gives back *)
  let rec again n = if n > 0 && Lwt.state p = Lwt.Sleep then (service (); settle (); again (n - 1)) in
  again 3;
  match Lwt.state p with
  | Lwt.Return (Ok ()) -> `Ok
  | Lwt.Return (Error `Invalid_length) -> `Invalid_length
  | Lwt.Return (Error _) | Lwt.Fail _ -> `Error
  | Lwt.Sleep -> `Stuck

(* What arrived against what was sent, in order: the frames, those that
   are none of those sent since the last (altered, or out of place; one
   that did not arrive is passed over: its count tells), and those not
   marked as they should be: longer than the link
   with a TCPv4 descriptor of the MTU less the frame's headers (1,460), no
   other with one, and each data_validated and not csum_blank (its TCP
   checksum is complete). *)
let arrived l sent =
  let n = ref 0 and wrong = ref 0 and unmarked = ref 0 in
  List.iter
    (fun (f, gso, fl) ->
      incr n;
      (match Seq.find_index (Cstruct.equal f) (Queue.to_seq sent) with
       | Some lost -> for _ = 0 to lost do ignore (Queue.take sent) done
       | None -> incr wrong);
      let want = if Cstruct.length f > 1514 then Some 1460 else None in
      if gso <> want || not Nx.Flags.(mem tx_data_validated fl) || Nx.Flags.(mem tx_checksum_blank fl) then incr unmarked)
    (List.rev l.frames);
  (!n, !wrong, !unmarked)

(* the sizes of a burst: up to the link, up to a half-page block, a page
   and more, as long as a frame can be *)
let gso_sizes = [ 60; 1514; 1515; 1683; 2048; 2049; 9014; 64294; 65535 ]

(* The uplink's netfront to a Linux netvm, whose backend writes
   feature-gso-tcpv4, the switch on: TCP frames of 60 to 65,535 bytes, in
   bursts of nine, 250 times; each read by the netvm as Linux's netback
   reads the ring, answered as it answers. Every frame must arrive intact
   and in order, one longer than the link with a TCPv4 descriptor (without
   one the netvm cannot forward it), in at most 17 slots, with nothing
   netback takes as fatal and nothing it drops; every write Ok; the pages
   reused (grants made bounded by the pools), and not written again before
   their answer; nothing raised, no warning. A frame longer than the link
   that is not TCPv4 is refused, nothing on the ring: only TCPv4 is
   segmented. [how]: how the netvm answers. *)
let gso_bursts name ~how service_of =
  count_async ();
  let dev, listener, conf = gso_frontend () in
  let l = linuxtx (txvm conf) in
  let w0 = !warnings in
  let g0 = !Xg.Export.n_granted in
  let service = service_of l in
  let sent = Queue.create () and bad_writes = ref 0 and stuck = ref false in
  for round = 0 to 249 do
    if l.fatal = [] && not !stuck then begin
      List.iteri
        (fun i size ->
          let f = tcp_frame (round + i) size in
          if not !stuck then begin
            Queue.push f sent;
            match try_write ~service dev f with
            | `Ok -> ()
            | `Stuck -> stuck := true
            | `Invalid_length | `Error -> incr bad_writes
          end)
        gso_sizes;
      service ();
      settle ()
    end
  done;
  service ();
  service ();
  settle ();
  let n, wrong, unmarked = arrived l sent in
  let slots_before = l.slots_seen in
  let udp size =
    let r = if l.fatal = [] && not !stuck then try_write ~service dev (tcp_frame ~proto:17 7 size) else `Error in
    service ();
    settle ();
    r = `Invalid_length
  in
  let udp_mid = udp 1683 in
  let udp_long = udp 9014 in
  let udp_ok = udp_mid && udp_long && l.slots_seen = slots_before in
  let grants = !Xg.Export.n_granted - g0 in
  let total = 250 * List.length gso_sizes in
  check name
    (l.fatal = [] && l.dropped = 0 && l.over_mtu = 0 && n = total && wrong = 0 && unmarked = 0 && l.most_slots <= 17
     && l.rewritten = 0 && !bad_writes = 0 && (not !stuck) && udp_ok && grants <= 128 + 32 && !async_exns = [] && !warnings = w0
     && Lwt.state listener = Lwt.Sleep)
    "%d TCP frames of 60 to 65,535 bytes to a netback that takes GSO, answered %s: %d received as Linux's netback reads them (%d wrong, %d not marked right), %d longer than the link without a descriptor (lost in the netvm), %d slots, at most %d a frame (17 allowed); netback would have %s, dropped %d; pages written again before their answer %d times; %d writes not Ok%s; UDP frames of 1,683 and 9,014 bytes %s; aggregated frames sent %s; %d grants made (pools of 128 and 32 pages); %d exceptions at Lwt's async hook, %d warnings; listen %s"
    total how n wrong unmarked l.over_mtu l.slots_seen l.most_slots (verdict l) l.dropped l.rewritten !bad_writes
    (if !stuck then ", a write waiting for good" else "")
    (if udp_ok then "refused, nothing on the ring" else "NOT refused") (tx_aggregated ()) grants (List.length !async_exns)
    (!warnings - w0) (state listener)

let netfront_tx_gso () = gso_bursts "netfront_tx_gso" ~how:"at once, in order" (fun l () -> linux_tx_poll l)

(* The same frames to a netvm that answers late and out of order, as
   netback does (a request is answered when the last copy of its page is
   freed): the answers of three frames held back, then given for the newest
   frame first, a frame's data slots from the last to the second in one
   push, its first slot (and the NULL after it) in the next. *)
let netfront_tx_gso_ooo () =
  gso_bursts "netfront_tx_gso_ooo" ~how:"three frames late, the newest first, a frame's first slot last" (fun l ->
      let held = ref [] in
      fun () ->
        let fresh = linux_tx_read l in
        held := List.rev_append fresh !held;
        if l.fatal = [] && (fresh = [] || List.length !held >= 3) && !held <> [] then begin
          let now = !held in
          held := [];
          List.iter (answer_rest ~order:List.rev l) now;
          tx_push l.lv;
          settle ();
          List.iter (answer_first l) now;
          tx_push l.lv
        end)

(* An aggregated frame the netvm refuses (NETIF_RSP_ERROR for each of its
   requests, NETIF_RSP_NULL for its descriptor's slot, as netback answers a
   grant copy that failed): one frame refused, whatever its slots, and its
   pages used again by the next. Then the netvm goes with two frames of
   64,294 bytes in flight and a third waiting for their pages: the third
   fails (disconnected), the pages stay until the netvm unmaps them, and
   none after. *)
let netfront_tx_gso_error () =
  count_async ();
  let dev, listener, conf = gso_frontend () in
  let l = linuxtx (txvm conf) in
  let first = try_write dev (tcp_frame 3 64294) in
  let refused = List.map (fun a -> { a with st = Nx.TX.Response.ERROR }) (linux_tx_read l) in
  List.iter (fun a -> answer_first l a; answer_rest l a) refused;
  tx_push l.lv;
  settle ();
  let refused_frames = snd (Api_answers.answers dev) in
  let sent = Queue.create () in
  l.frames <- [];
  let after = List.map (fun k -> let f = tcp_frame k 64294 in Queue.push f sent; try_write dev f) [ 4; 5 ] in
  let waiting = write_frame dev (tcp_frame 6 64294) in
  settle ();
  let was_waiting = Lwt.state waiting = Lwt.Sleep in
  let _unanswered = linux_tx_read l in
  let n, wrong, unmarked = arrived l sent in
  let held = Option.value ~default:(fun () -> -1) Api_held.held in
  Hashtbl.iter (fun r _ -> Hashtbl.replace Xg.Export.busy r ()) Xg.Export.granted;
  Lwt_main.run (N.disconnect dev);
  settle ();
  let given_up = match Lwt.state waiting with Lwt.Return (Error _) -> true | _ -> false in
  let held_gone = held () in
  let later = try_write dev (tcp_frame 7 60) in
  Xg.Export.unmap_all ();
  settle (); settle (); settle ();
  let held_end = held () in
  check "netfront_tx_gso_error"
    (first = `Ok && List.length refused = 1 && refused_frames = 1 && after = [ `Ok; `Ok ] && n = 2 && wrong = 0 && unmarked = 0 && was_waiting
     && given_up && later = `Error && held_gone >= 32 * 4096 && held_end = 0 && !async_exns = [])
    "a 64,294-byte frame answered ERROR in every slot: %d frame counted as refused (1 wanted); two more: %d received, %d wrong; a third %s; the netvm gone: it %s, a write after it %s, %d bytes held until the netvm unmaps them, %d after; %d exceptions at Lwt's async hook; listen %s"
    refused_frames n wrong
    (if was_waiting then "waiting for their pages" else "NOT waiting")
    (if given_up then "fails" else "is " ^ state (Lwt.map ignore waiting))
    (if later = `Error then "fails" else "does NOT fail") held_gone held_end (List.length !async_exns) (state listener)

(* Two frames of 64,294 bytes hold the 32 pages of the aggregated frames'
   pool, unanswered. What the uplink sends then must not wait for them: a
   16,438-byte frame (the longest its stack makes: 16,384 bytes a segment)
   goes at once, with its descriptor, in half-page blocks, and so do frames
   of 60 bytes (acknowledgements, and every other connection's frames),
   before and after a third frame of 64,294 bytes, which waits, alone, for
   the pages. All are sent once the netvm answers. With one queue for every
   frame, each write behind the first that waited stood still, its own
   blocks and slots free. *)
let netfront_tx_gso_hol () =
  count_async ();
  let dev, listener, conf = gso_frontend () in
  let l = linuxtx (txvm conf) in
  let w0 = !warnings in
  let frames = List.map (fun (k, size) -> tcp_frame k size) [ (1, 64294); (2, 64294); (3, 16438); (4, 60); (5, 64294); (6, 60) ] in
  let writes = List.map (fun f -> let p = write_frame dev f in settle (); p) frames in
  let pending () = List.filteri (fun i _ -> Lwt.state (List.nth writes i) = Lwt.Sleep) (List.map Cstruct.length frames) in
  let before = pending () in
  let answers = linux_tx_read l in
  let sizes = List.rev_map (fun (f, _, _) -> Cstruct.length f) l.frames in
  List.iter (fun a -> answer_first l a; answer_rest l a) answers;
  tx_push l.lv;
  for _ = 1 to 6 do settle (); linux_tx_poll l done;
  settle ();
  let after = pending () in
  let sent = Queue.create () in
  List.iter (fun i -> Queue.push (List.nth frames i) sent) [ 0; 1; 2; 3; 5; 4 ];
  let n, wrong, unmarked = arrived l sent in
  let show s = String.concat ", " (List.map string_of_int s) in
  check "netfront_tx_gso_hol"
    (before = [ 64294 ] && sizes = [ 64294; 64294; 16438; 60; 60 ] && after = [] && n = 6 && wrong = 0 && unmarked = 0
     && l.fatal = [] && l.dropped = 0 && l.over_mtu = 0 && l.most_slots <= 17 && !async_exns = [] && !warnings = w0
     && Lwt.state listener = Lwt.Sleep)
    "frames of 64,294, 64,294, 16,438, 60, 64,294 and 60 bytes, nothing answered yet: on the ring %s; waiting %s (the third of 64,294 alone wanted); once answered, waiting %s, %d received (6 wanted), %d wrong or out of place, %d not marked right, at most %d slots a frame; netback would have %s; %d exceptions, %d warnings; listen %s"
    (show sizes) (if before = [] then "none" else show before) (if after = [] then "none" else show after) n wrong unmarked l.most_slots
    (verdict l) (List.length !async_exns) (!warnings - w0) (state listener)

(* A netfront that sends no aggregated frames: nothing longer than the link
   reaches the ring (the write is refused, Invalid_length), frames up to it
   go as before, one slot each, no descriptor. *)
let link_frames_only name ~what dev l =
  let w0 = !warnings in
  let results =
    List.map
      (fun size ->
        let f = tcp_frame size size in
        let r = if l.fatal = [] then try_write dev f else `Error in
        linux_tx_poll l;
        settle ();
        (size, r))
      [ 60; 1514; 1515; 1683; 9014; 65535 ]
  in
  let refused = List.filter_map (fun (s, r) -> match r with `Invalid_length -> Some s | _ -> None) results in
  let longest = List.fold_left (fun a (f, _, _) -> max a (Cstruct.length f)) 0 l.frames in
  let marked = List.length (List.filter (fun (_, gso, _) -> gso <> None) l.frames) in
  let n = List.length l.frames in
  l.frames <- [];
  check name
    (refused = [ 1515; 1683; 9014; 65535 ] && n = 2 && longest = 1514 && marked = 0 && l.most_slots = 1 && l.over_mtu = 0
     && l.fatal = [] && !async_exns = [] && !warnings = w0)
    "frames of 60, 1,514, 1,515, 1,683, 9,014 and 65,535 bytes %s: refused %s (every one longer than the link wanted); %d on the ring, the longest %d bytes, %d with a descriptor, at most %d slots a frame, %d longer than the link without one; netback would have %s; %d exceptions, %d warnings"
    what (String.concat ", " (List.map string_of_int refused)) n longest marked l.most_slots l.over_mtu (verdict l)
    (List.length !async_exns) (!warnings - w0)

(* to a netvm whose backend does not write feature-gso-tcpv4, the switch on *)
let netfront_tx_nogso () =
  count_async ();
  backend_gso := false;
  set_tx_gso true;
  let dev, _listener, conf = frontend () in
  link_frames_only "netfront_tx_nogso" ~what:"to a netback without GSO, the switch on" dev (linuxtx (txvm conf))

(* to a netvm whose backend writes it (every Linux netvm's does), the
   switch as it is unless a boot option turns it on; and turned on once the
   netfront is connected, which changes nothing for it: what its stack was
   told and what it sends stay the same *)
let netfront_tx_gso_off () =
  count_async ();
  backend_gso := true;
  let dev, _listener, conf = frontend () in
  let l = linuxtx (txvm conf) in
  link_frames_only "netfront_tx_gso_off" ~what:"to a netback that takes GSO, the switch untouched" dev l;
  set_tx_gso true;
  link_frames_only "netfront_tx_gso_off" ~what:"once more, the switch turned on with the netfront up" dev l

(* What a netvm whose backend takes GSO finds on the transmit ring with the
   switch off, byte for byte: each request's 12 bytes and each frame's, of
   2,010 TCP frames of 60 to 1,514 bytes, the netvm answering now some, now
   all, in order or the newest first. The digest is that of the same frames
   with this repository's mirage-net-xen patch as it was before frontends
   sent aggregated frames (commit 39f880a). *)
let before_gso = "fd37b8f199074e1125f62cacfb9ead0c"

let netfront_tx_gso_off_wire () =
  count_async ();
  backend_gso := true;
  let dev, _listener, conf = frontend () in
  let v = txvm conf in
  let wire = Buffer.create 4_000_000 in
  let rand = let s = ref 20251223 in fun n -> s := (!s * 1103515245 + 12345) land 0x3fffffff; (!s lsr 8) mod n in
  let unanswered = ref [] and n = ref 0 and writes = ref 0 and slots = ref 0 in
  let read () =
    take_tx v;
    Queue.iter
      (fun ((r : Nx.TX.Request.t), raw) ->
        incr slots;
        let page = Io_page.to_cstruct (Hashtbl.find Xg.Export.granted (Int32.to_int r.Nx.TX.Request.gref)) in
        Buffer.add_string wire (Cstruct.to_string raw);
        Buffer.add_string wire (Cstruct.to_string (Cstruct.sub page r.Nx.TX.Request.offset r.Nx.TX.Request.size));
        unanswered := r.Nx.TX.Request.id :: !unanswered)
      v.treqs;
    Queue.clear v.treqs
  in
  let answer keep =
    let newest_first = rand 2 = 0 in
    let ids = if newest_first then !unanswered else List.rev !unanswered in
    let now = List.filteri (fun i _ -> i >= keep) ids and later = List.filteri (fun i _ -> i < keep) ids in
    List.iter (fun id -> tx_answer v ~id Nx.TX.Response.OKAY) now;
    unanswered := (if newest_first then later else List.rev later);
    tx_push v;
    settle ()
  in
  while !n < 2000 do
    let burst = 1 + rand 60 in
    for _ = 1 to burst do
      let size = match rand 3 with 0 -> 60 | 1 -> 1514 | _ -> 60 + rand 1455 in
      let p = write_frame dev (tcp_frame !n size) in
      incr n;
      if Lwt.state p <> Lwt.Return (Ok ()) then incr writes
    done;
    settle ();
    read ();
    answer (if List.length !unanswered > 150 then 0 else rand (1 + List.length !unanswered))
  done;
  let digest = Digest.to_hex (Digest.string (Buffer.contents wire)) in
  check "netfront_tx_gso_off_wire"
    (digest = before_gso && !slots = !n && !writes = 0 && !async_exns = [])
    "%d TCP frames of 60 to 1,514 bytes with the switch off, the netback taking GSO: %d slots, %d bytes of requests and frames, digest %s, %s; %d writes that waited or failed; %d exceptions"
    !n !slots (Buffer.length wire) digest
    (if digest = before_gso then "as before the netfront could send aggregated frames" else "NOT as before (" ^ before_gso ^ ")") !writes
    (List.length !async_exns)

let () =
  add
    [ ("netfront_tx_gso", netfront_tx_gso); ("netfront_tx_gso_ooo", netfront_tx_gso_ooo);
      ("netfront_tx_gso_error", netfront_tx_gso_error); ("netfront_tx_gso_hol", netfront_tx_gso_hol);
      ("netfront_tx_nogso", netfront_tx_nogso); ("netfront_tx_gso_off", netfront_tx_gso_off);
      ("netfront_tx_gso_off_wire", netfront_tx_gso_off_wire) ]

(* What the netfront spends on each MB sent, in TCP frames of [size]
   bytes, to a netvm that takes GSO and answers every request at once (one
   push and one event a batch, reading no data): frames, ring slots,
   grants made, events (ours to the netvm), the OCaml words allocated (the
   netvm's answering counted apart) and the time. With NETFRONT_TX_GSO=off
   the switch for aggregated frames stays off (frames up to the link). *)
let bench_netfront_tx_size ~mb size =
  let dev, _listener, conf =
    if Sys.getenv_opt "NETFRONT_TX_GSO" = Some "off" then (backend_gso := true; frontend ()) else gso_frontend ()
  in
  let v = txvm conf in
  let f = tcp_frame 0 size in
  let total = mb * 1048576 in
  let slots = ref 0 and player = ref 0. in
  let answer () =
    let w = Gc.minor_words () in
    let extra_next = ref false in
    Ring.Rpc.Back.ack_requests v.tback (fun slot ->
        incr slots;
        let rslot = slot in
        if !extra_next then begin
          extra_next := false;
          Cstruct.LE.set_uint16 rslot 2 1
        end else begin
          let id = Cstruct.LE.get_uint16 slot 8 and fl = Cstruct.LE.get_uint16 slot 6 in
          extra_next := fl land 8 <> 0;
          Cstruct.LE.set_uint16 rslot 0 id;
          Cstruct.LE.set_uint16 rslot 2 0
        end;
        ignore (Ring.Rpc.Back.next_res_id v.tback));
    tx_push v;
    player := !player +. (Gc.minor_words () -. w)
  in
  let g0 = !Xg.Export.n_granted and n0 = !Xen_os.Eventchn.notified in
  let a0 = Gc.minor_words () and st0 = Gc.quick_stat () in
  let t0 = Unix.gettimeofday () in
  let sent = ref 0 and bytes = ref 0 in
  let fill b = Cstruct.blit f 0 b 0 size; size in
  while !bytes < total do
    let p = N.write dev ~size fill in
    (match Lwt.state p with
     | Lwt.Sleep -> answer (); Lwt_main.run (Lwt.map ignore p)
     | _ -> ());
    incr sent; bytes := !bytes + size;
    if !sent mod 8 = 0 then (answer (); Lwt_main.run (Lwt.pause ()))
  done;
  answer ();
  settle ();
  let dt = Unix.gettimeofday () -. t0 in
  let st1 = Gc.quick_stat () in
  let words = Gc.minor_words () -. a0 +. (st1.Gc.major_words -. st0.Gc.major_words) -. (st1.Gc.promoted_words -. st0.Gc.promoted_words) -. !player in
  let mbf = float !bytes /. 1048576. in
  let per x = float x /. mbf in
  Printf.printf
    "bench netfront_tx %d-byte frames: %.0f MB in %d frames (%s aggregated): per MB %.1f frames, %.1f slots, %.1f grants made, %.1f events to the netvm, %.0f words allocated (%.1f a frame), %.2f ms (%.0f MB/s)\n%!"
    size mbf !sent (tx_aggregated ()) (per !sent) (per !slots) (per (!Xg.Export.n_granted - g0))
    (per (!Xen_os.Eventchn.notified - n0)) (words /. mbf) (words /. float !sent) (dt *. 1000. /. mbf) (mbf /. dt)

let bench_netfront_tx mb =
  match Sys.getenv_opt "NETFRONT_SIZE" with
  | Some n -> bench_netfront_tx_size ~mb (int_of_string n)
  | None ->
      List.iter
        (fun size ->
          Unix.putenv "NETFRONT_SIZE" (string_of_int size);
          let pid =
            Unix.create_process Sys.executable_name [| Sys.executable_name; "bench"; "netfront_tx"; string_of_int mb |] Unix.stdin Unix.stdout Unix.stderr
          in
          ignore (Unix.waitpid [] pid))
        (if Sys.getenv_opt "NETFRONT_TX_GSO" = Some "off" then [ 60; 1514 ] else [ 1514; 1683; 9014; 16438; 32768; 64294 ])

let () = benches := ("netfront_tx", bench_netfront_tx) :: !benches

(* What the netfront spends on each MB received, in frames of [size] bytes
   from the netvm as above (one push and one event a frame, as fw-net's
   direct write does; Linux batches more): frames, ring slots, grants made
   and ended, events (ours to the netvm), the OCaml words allocated, and
   the time (the netvm's writing included; its own allocation is counted
   apart). *)
let bench_netfront_size ~mb size =
  let s = seen () in
  let cb frame = s.got <- s.got + 1; s.bytes <- s.bytes + Cstruct.length frame; Lwt.return_unit in
  let _dev, _listener, conf = frontend ~cb () in
  let v = netvm conf in
  let d = pattern 0 size in
  let total = mb * 1048576 in
  let g0 = !Xg.Export.n_granted and e0 = !Xg.Export.n_ended and n0 = !Xen_os.Eventchn.notified in
  let a0 = Gc.minor_words () in
  let st0 = Gc.quick_stat () in
  let t0 = Unix.gettimeofday () in
  let sent = ref 0 and player = ref 0. in
  while s.bytes < total do
    let w = Gc.minor_words () in
    let ok = send ~push_it:false v d in
    player := !player +. (Gc.minor_words () -. w);
    if ok then (incr sent; push v) else settle ()
  done;
  let dt = Unix.gettimeofday () -. t0 in
  let st1 = Gc.quick_stat () in
  let words = Gc.minor_words () -. a0 +. (st1.Gc.major_words -. st0.Gc.major_words) -. (st1.Gc.promoted_words -. st0.Gc.promoted_words) in
  let mbf = float s.bytes /. 1048576. in
  let per x = float x /. mbf in
  Printf.printf
    "bench netfront %d-byte frames: %.0f MB in %d frames: per MB %.1f frames, %.1f slots, %.1f grants made, %.1f ended, %.1f events to the netvm, %.1f from it, %.0f words allocated (%.1f a frame; of them the netvm's writing %.1f a frame), %.2f ms (%.0f MB/s)\n%!"
    size mbf s.got (per s.got) (per v.slots) (per (!Xg.Export.n_granted - g0)) (per (!Xg.Export.n_ended - e0))
    (per (!Xen_os.Eventchn.notified - n0)) (per v.fires) (words /. mbf) (words /. float s.got) (!player /. float s.got)
    (dt *. 1000. /. mbf) (mbf /. dt)

let bench_netfront mb =
  (* each size in a process of its own: the device is made once a process *)
  match Sys.getenv_opt "NETFRONT_SIZE" with
  | Some n -> bench_netfront_size ~mb (int_of_string n)
  | None ->
      List.iter
        (fun size ->
          Unix.putenv "NETFRONT_SIZE" (string_of_int size);
          let pid =
            Unix.create_process Sys.executable_name [| Sys.executable_name; "bench"; "netfront"; string_of_int mb |] Unix.stdin Unix.stdout Unix.stderr
          in
          ignore (Unix.waitpid [] pid))
        [ 1514; 9014; 32768; 65549 ]

let () = benches := ("netfront", bench_netfront) :: !benches

(* ==== driver ==== *)

let main () =
  match Array.to_list Sys.argv with
  | [ _; "list" ] -> List.iter (fun (n, _) -> print_endline n) !tests
  | [ _; "bench"; what; n ] when List.mem_assoc what !benches -> (List.assoc what !benches) (int_of_string n)
  | _ :: "bench" :: _ -> prerr_endline ("bench: " ^ String.concat "|" (List.map fst !benches) ^ " N"); exit 2
  | [ _; name ] when Sys.getenv_opt "XENREGRESS_CHILD" = Some "1" ->
      let f = try List.assoc name !tests with Not_found -> (fun () -> check name false "no such check") in
      (try f () with e -> check name false "exception %s" (Printexc.to_string e));
      exit (if !failed > 0 then 1 else 0)
  | _ :: names ->
      let names = if names = [] then List.map fst !tests else names in
      Unix.putenv "XENREGRESS_CHILD" "1";
      let bad =
        List.filter
          (fun n ->
            let pid = Unix.create_process Sys.executable_name [| Sys.executable_name; n |] Unix.stdin Unix.stdout Unix.stderr in
            match snd (Unix.waitpid [] pid) with
            | Unix.WEXITED 0 -> false
            | Unix.WSIGNALED s when s = Sys.sigsegv || s = Sys.sigbus ->
                Printf.printf "FAIL %s: died of a page fault: memory that is not mapped any more was used\n%!" n;
                true
            | _ -> true)
          names
      in
      Printf.printf "%d of %d checks failed%s\n%!" (List.length bad) (List.length names)
        (if bad = [] then "" else ": " ^ String.concat " " bad);
      exit (if bad = [] then 0 else 1)
  | [] -> ()

let () = main ()
