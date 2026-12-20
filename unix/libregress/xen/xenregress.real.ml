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

(* warnings from the libraries, on stderr *)
let () =
  Logs.set_level (Some Logs.Warning);
  Logs.set_reporter
    { Logs.report =
        (fun src level ~over k msgf ->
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

let () = add [ ("ring_index", ring_index); ("ring_wrap", ring_wrap) ]; benches := ("ring", bench_ring) :: !benches

(* ==== netif ==== *)

(* ---------- mirage-net-xen's netif over glue/xen_os (F1, F4, F7) ---------- *)

module Nx = Mirage_net_xen
module Xg = Xen_os.Xen

let page () =
  let p = Io_page.get 1 in
  Cstruct.memset (Io_page.to_cstruct p) 0;
  p

(* What netif asks of xenstore, answered here. [backend_closed] counts the
   backend directories deleted (a vif's switch turned off). The uplink's
   netvm as the checks play it: [frontends_closed] counts the times it was
   told a netfront closed (close_frontend: frontend state Closed); with
   [honest_close] it then unmaps that netfront's two rings, as Linux's
   netback does;
   [backend_wait] is its wait to be Connected, [backend_domid] its domain. *)
let backend_closed = ref 0
let frontend_conf = ref None
let frontends_closed = ref 0
let honest_close = ref false
let backend_wait : (unit -> unit Lwt.t) ref = ref (fun () -> Lwt.return_unit)
let backend_domid = ref 1
let close_wait : (unit -> unit Lwt.t) ref = ref (fun () -> Lwt.return_unit)

module Conf = struct
  open Nx.S

  let mac = Macaddr.of_string_exn "00:16:3e:00:00:01"
  let read_frontend_mac _ = Lwt.return mac
  let read_backend_mac _ = Lwt.return mac
  let read_mtu _ = Lwt.return 1500
  let features = { Nx.Features.supported with gso_tcpv4 = false }

  (* the frontend's grants for its rings, and its event channel *)
  let peer = ref { tx_ring_ref = 1l; rx_ring_ref = 2l; event_channel = "5"; feature_requests = features }
  let read_frontend_configuration _ = Lwt.return !peer
  let write_frontend_configuration _ c = frontend_conf := Some c; Lwt.return_unit
  let enumerate () = Lwt.return [ "0" ]
  let connect _ = Lwt.return_unit
  let disconnect_frontend _ = Lwt.return_unit
  let close_frontend _ ~backend:_ =
    incr frontends_closed;
    (if !honest_close then
       match !frontend_conf with
       | Some c -> Xg.Export.unmap (Int32.to_int c.tx_ring_ref); Xg.Export.unmap (Int32.to_int c.rx_ring_ref)
       | None -> ());
    !close_wait ()
  let disconnect_backend _ = incr backend_closed; Lwt.return_unit
  let wait_until_backend_connected _ = !backend_wait ()
  let read_backend _ = Lwt.return { frontend_id = 0; backend_id = !backend_domid; backend = "backend/vif/0/0"; features_available = features }
  let init_backend _ _ = read_backend ()
  let description = "the library checks"
  let wait_for_frontend_closing _ = fst (Lwt.wait ())
  let wait_for_backend_closing _ = fst (Lwt.wait ())
end

module N = Nx.Netif.Make (Conf)

(* a library without the patch has no close_frontend to call *)
let _ = Conf.close_frontend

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
let frontend () =
  Xg.Export.reset ~size:2040;
  let dev = Lwt_main.run (N.connect "0") in
  let listener = N.listen dev ~header_size:14 (fun _ -> Lwt.return_unit) in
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

let () = add [ ("netback_norx", netback_norx); ("netback_burst", netback_burst); ("netback_backlog_bound", netback_backlog_bound) ]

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

let () = add [ ("netfront_held", netfront_held) ]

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

  type channel = { inbuf : Buffer.t; mutable inpos : int; cond : unit Lwt_condition.t; mutable parser : P.Parser.parse; mutable watches : (string * string) list }

  let the = { inbuf = Buffer.create 4096; inpos = 0; cond = Lwt_condition.create (); parser = P.Parser.start (); watches = [] }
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

let () = add [ ("xs_watch_leak", xs_watch_leak) ]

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
  let unmapped = !Hostile_memory.mapped = 0 in
  (* an honest pair, 1 MB rings (order 20), still connects *)
  let honest =
    Lwt_main.run
      (Lwt.catch
         (fun () ->
           let s = Vchan.In_memory.server ~domid:0 ~port:(vport "701") ~read_size:(1 lsl 20) ~write_size:(1 lsl 20) () in
           Lwt.bind (Vchan.In_memory.client ~domid:0 ~port:(vport "701") ()) (fun c ->
               Lwt.bind s (fun s -> Lwt.bind (Vchan.In_memory.close c) (fun () -> Lwt.map (fun () -> true) (Vchan.In_memory.close s)))))
         (fun _ -> Lwt.return false))
  in
  check "vchan_order" (w34 < 100_000 && w21 < 100_000 && r34 <> "connected" && r21 <> "connected" && unmapped && honest)
    "a server announcing ring order 34: %s, %d words allocated; order 21: %s, %d words; its page unmapped %b; an honest pair with 1 MB rings connects %b"
    r34 w34 r21 w21 unmapped honest

let () = add [ ("vchan_order", vchan_order) ]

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
            match snd (Unix.waitpid [] pid) with Unix.WEXITED 0 -> false | _ -> true)
          names
      in
      Printf.printf "%d of %d checks failed%s\n%!" (List.length bad) (List.length names)
        (if bad = [] then "" else ": " ^ String.concat " " bad);
      exit (if bad = [] then 0 else 1)
  | [] -> ()

let () = main ()
