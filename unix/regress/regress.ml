(* Regression checks for the findings of the recheck of
   fix/mythos-audit (2026-12-14), built from the recheck's proofs of concept.
   Each check runs in its own process with its own time scale (the TCP
   stack's timers run TIME_SCALE times faster, see fastclock/).

     regress            every check
     regress NAME ...   only these
     regress list       the names *)

open Lwt.Syntax
module T = Tor
module R = T.Cell.Relay

let failed = ref 0

let check name ok fmt =
  Printf.ksprintf
    (fun s ->
      Printf.printf "%s %s: %s\n%!" (if ok then "PASS" else "FAIL") name s;
      if not ok then incr failed)
    fmt

let outcome p = Lwt.catch (fun () -> let* _ = p in Lwt.return "ok") (fun e -> Lwt.return (Printexc.to_string e))

let tally l =
  let h = Hashtbl.create 7 in
  List.iter (fun s -> Hashtbl.replace h s (1 + Option.value ~default:0 (Hashtbl.find_opt h s))) l;
  String.concat "; " (Hashtbl.fold (fun k v acc -> Printf.sprintf "%d x %s" v k :: acc) h [])

let count p l = List.length (List.filter p l)
let state p = match Lwt.state p with Lwt.Return s -> s | Lwt.Fail e -> Printexc.to_string e | Lwt.Sleep -> "STILL PENDING"

(* wait [secs] of the code's time *)
let wait secs = Lwt_unix.sleep (secs /. Mock.scale ())
let run_wait secs = Lwt_main.run (wait secs)

let contains s sub =
  let ls = String.length sub and n = String.length s in
  let rec go i = i + ls <= n && (String.sub s i ls = sub || go (i + 1)) in
  go 0

(* ---------- the terminating TCP stack, raw segments ---------- *)

let hello = "\005\001\000"
let req = "\005\001\000\003\009localhost\000\080"

(* RTV1 (and T2): SOCKS clients that advertise a zero window, or never
   acknowledge what we send. Tor is not ready, so no Tor is involved. *)
let socks_stuck () =
  let t = Raw.create () in
  let a = List.init 20 (fun i -> 30000 + i) and b = List.init 20 (fun i -> 31000 + i) in
  List.iter (fun p -> ignore (Raw.handshake t ~sport:p)) (a @ b);
  Raw.settle 0.2;
  (* A: one segment: ACK, window 0, the 3-byte greeting *)
  List.iter (fun p -> Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) ~win:0 hello) a;
  (* B: greeting and request, never acknowledging the method reply *)
  List.iter (fun p -> Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) hello) b;
  Raw.settle 0.2;
  List.iter (fun p -> Raw.seg t ~sport:p ~seq:(Int32.add Raw.c0 4l) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) req) b;
  Raw.settle 0.2;
  let held = t.ctx.n_flows in
  run_wait (Term.socks_timeout +. 90.);
  check "socks_stuck" (t.ctx.n_flows = 0 && Raw.channels t = 0)
    "40 stuck SOCKS clients held %d flow slots; %.0f s later: %d flow slots, %d connections in the TCP stack" held
    (Term.socks_timeout +. 90.) t.ctx.n_flows (Raw.channels t)

(* A ready Tor client for paths that refuse before reaching it: a mock
   one, since Term now hands every client it is given the attached
   clients (Tor.Client.set_attached), which a fake one could not take *)
let fake_ready () : T.Client.t Lwt.t = let flow, _ = Mock.mk_link () in Lwt.return (Compat.mk_client ~chan:(Compat.mk_chan flow) ())

(* RT1: a refused connection must be reset and gone, not FIN-and-forget *)
let refused () =
  let t = Raw.create ~tor:(fake_ready ()) ~dst:(Ipaddr.V4.of_string_exn "10.0.0.1") ~dport:80 () in
  ignore (Raw.handshake t ~sport:20001);
  Raw.settle 0.3;
  let reset = Raw.any t 20001 (fun o -> o.flags land Raw.rst <> 0) in
  let finned = Raw.any t 20001 (fun o -> o.flags land Raw.fin <> 0) in
  (* the client keeps the connection: data and ACKs *)
  for i = 0 to 9 do
    Raw.seg t ~sport:20001 ~seq:(Int32.add (Int32.succ Raw.c0) (Int32.of_int (i * 100))) ~ack:(Int32.add (Raw.isn t 20001) 2l)
      ~flags:Raw.ack (String.make 100 'A')
  done;
  Raw.settle 0.3;
  let gate = Raw.channels t in
  (* not ready yet: the other refusal *)
  let t2 = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  ignore (Raw.handshake t2 ~sport:20002);
  Raw.settle 0.3;
  let reset2 = Raw.any t2 20002 (fun o -> o.flags land Raw.rst <> 0) in
  check "refused" (reset && reset2 && gate = 0 && Raw.channels t2 = 0)
    "internal address: RST %b FIN %b, connections left in the stack %d; Tor not ready: RST %b, left %d" reset finned gate reset2
    (Raw.channels t2)

let never_reads _flow = fst (Lwt.wait ())

let est ?(dport = 80) () =
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport () in
  if not (Raw.handshake ~on_flow:never_reads t ~sport:40000) then failwith "handshake";
  Raw.settle 0.1;
  t

let acked ?(isn = Raw.c0) t port = match Raw.last t port with Some o -> Int32.to_int (Int32.sub o.ack (Int32.succ isn)) | None -> 0

(* RT1: 1-byte segments to a flow nobody reads: what the stack accepts *)
let rx_tiny () =
  let t = est () in
  let n = 20000 in
  for i = 0 to n - 1 do
    Raw.seg ~on_flow:never_reads t ~sport:40000 ~seq:(Int32.add (Int32.succ Raw.c0) (Int32.of_int i)) ~ack:(Int32.succ (Raw.isn t 40000))
      ~flags:Raw.ack "x";
    if i mod 500 = 499 then Raw.settle 0.01
  done;
  Raw.settle 0.5;
  let a = acked t 40000 in
  check "rx_tiny" (a <= 1000) "%d one-byte segments to an unread flow: %d accepted (each costs ~190 bytes of memory)" n a

(* RU1: out-of-order segments the stack keeps for one flow *)
let ooo () =
  let t = est () in
  let k = 1000 in
  for i = 0 to k - 1 do
    Raw.seg ~on_flow:never_reads t ~sport:40000 ~seq:(Int32.add (Int32.add Raw.c0 2l) (Int32.of_int (10 * i)))
      ~ack:(Int32.succ (Raw.isn t 40000)) ~flags:Raw.ack (String.make 10 'o');
    if i mod 200 = 199 then Raw.settle 0.01
  done;
  Raw.settle 0.3;
  (* fill the hole: the cumulative ACK shows how many were kept *)
  Raw.seg ~on_flow:never_reads t ~sport:40000 ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t 40000)) ~flags:Raw.ack "h";
  Raw.settle 0.3;
  let kept = (acked t 40000 - 1) / 10 in
  check "ooo" (kept <= 32) "%d out-of-order segments, then the missing byte: %d of them had been kept" k kept

(* found while reading: once a flow's receive buffer is full, every further
   valid segment (even a duplicate) parks a thread that holds its frame *)
let rx_parked () =
  let t = est () in
  (* fill the receive buffer *)
  for i = 0 to 299 do
    Raw.seg ~on_flow:never_reads t ~sport:40000 ~seq:(Int32.add (Int32.succ Raw.c0) (Int32.of_int (i * 1400)))
      ~ack:(Int32.succ (Raw.isn t 40000)) ~flags:Raw.ack (String.make 1400 'f')
  done;
  Raw.settle 0.5;
  let a = acked t 40000 in
  Gc.full_major ();
  let w0 = (Gc.stat ()).live_words in
  (* 20000 copies of the last acknowledged 1400 bytes (inside the window) *)
  let last = Int32.add (Int32.succ Raw.c0) (Int32.of_int (a - 1400)) in
  for i = 0 to 19999 do
    Raw.seg ~track:true ~on_flow:never_reads t ~sport:40000 ~seq:last ~ack:(Int32.succ (Raw.isn t 40000)) ~flags:Raw.ack
      (String.make 1400 'd');
    if i mod 500 = 499 then Raw.settle 0.01
  done;
  Raw.settle 0.5;
  Gc.full_major ();
  let grown = ((Gc.stat ()).live_words - w0) * 8 / 1024 in
  let parked = count (fun p -> Lwt.state p = Lwt.Sleep) !Raw.pending in
  check "rx_parked" (parked < 100) "receive buffer full (%d bytes accepted), then 20000 duplicate segments: %d input threads parked, live heap +%d KB (frames are outside the heap)" a parked grown

(* ---------- client qube <-> terminating stack, Tor through the mock ---------- *)

let cut = ref false

(* one-way delay of the link between a client qube and the terminating
   stack (regress bulk term only: WIRE_DELAY_US) *)
let wire_delay = ref 0.

let wire deliver fill =
  let buf = Cstruct.create 2048 in
  let n = fill buf in
  let pkt = Cstruct.sub buf 0 n in
  if not !cut then (
    match Ipv4_packet.Unmarshal.of_cstruct pkt with
    | Error _ -> ()
    | Ok (ip, payload) ->
        Lwt.async (fun () ->
            let* () = if !wire_delay > 0. then Lwt_unix.sleep !wire_delay else Lwt.pause () in
            deliver ~src:ip.Ipv4_packet.src ~dst:ip.dst payload));
  Lwt.return_unit

(* a client qube's stack wired to a terminating stack with [ctx] *)
let pair ctx =
  let srv_ip = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let cli = { Term.Term_ip.gw = Raw.cli_ip; lookup = (fun _ -> None) } in
  let* srv = Term.connect_stack srv_ip in
  (* regress bulk term: another cap on what a client connection keeps
     unacknowledged (TERM_TX_KB; 0: none) *)
  (match Sys.getenv_opt "TERM_TX_KB" with
   | Some k -> Term.TT.set_tx_window srv (match int_of_string k with 0 -> max_int | k -> k * 1024)
   | None -> ());
  let* c = Term.TT.connect cli in
  let listening = Hashtbl.create 4 in
  cli.lookup <-
    (fun _ -> Some (wire (fun ~src ~dst seg -> Term.tcp_input ~admit:(fun () -> Term.admit_syn ctx ~cli:src) srv listening ~on_flow:(Term.on_flow ctx) ~src ~dst seg)));
  srv_ip.lookup <- (fun dst -> if Term.ip_eq dst Raw.cli_ip then Some (wire (fun ~src ~dst seg -> Term.TT.input c ~src ~dst seg)) else None);
  Lwt.return (c, srv)

(* a Tor client on the mock network and a terminating stack in front of it *)
let tor_setup () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(Lwt.return tor) ~now:Mock.now ~sleep:Mock.sleep () in
  let c, _ = Lwt_main.run (pair ctx) in
  (r, tor, ctx, c)

let dial c port =
  let* r = Term.TT.create_connection c (Ipaddr.V4.of_string_exn "93.184.216.34", port) in
  match r with Ok f -> Lwt.return f | Error _ -> Lwt.fail_with "connect"

let rec read_n f n got =
  if got >= n then Lwt.return got
  else
    let* r = Term.TT.read f in
    match r with Ok (`Data d) -> read_n f n (got + Cstruct.length d) | _ -> Lwt.return got

(* RT2: the client qube vanishes in the middle of a download *)
let vanish () =
  let r, _, ctx, c = tor_setup () in
  r.fill <- 500;
  let got =
    Lwt_main.run
      (let* f = dial c 80 in
       let* _ = Term.TT.write f (Cstruct.of_string "GET / HTTP/1.0\r\n\r\n") in
       read_n f 100_000 0)
  in
  cut := true;
  let held = ctx.n_flows in
  run_wait 400.;
  check "vanish" (ctx.n_flows = 0 && r.ends_from_client >= 1)
    "client read %d bytes then vanished (%d flow held); 400 s later: %d flows, RELAY_END sent to the exit: %b" got held ctx.n_flows
    (r.ends_from_client >= 1)

(* A raw client behind the terminating stack, Tor through the mock: it
   sends a request, takes one segment of the answer and then advertises a
   zero window (a client that stopped reading, alive and answering). *)
let zero_window_client ~fill_end =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 500;
  r.fill_end <- fill_end;
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let p = 41000 in
  (* no window scaling, a 1000-byte window *)
  Raw.seg t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~win:1000 ~opts:"\002\004\005\180" "";
  Raw.settle 0.05;
  let isn = Raw.isn t p in
  let req = "GET / HTTP/1.0\r\n\r\n" in
  Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) ~win:1000 req;
  Raw.settle 1.;
  (* acknowledge what came, with a zero window *)
  let top () =
    List.fold_left (fun a (o : Raw.out) -> let e = Int32.add o.seq (Int32.of_int (String.length o.data)) in if Int32.compare e a > 0 then e else a)
      (Int32.succ isn) (Raw.outs t p)
  in
  let cseq = Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length req)) in
  Raw.seg t ~sport:p ~seq:cseq ~ack:(top ()) ~flags:Raw.ack ~win:0 "";
  (t, r, p, cseq, top)

(* T11 part 3 / RT2: the exit sends 250 KB and ENDs; the live client
   stopped reading: once over, the rest has drain_timeout to get through *)
let end_unread () =
  let t, r, _, _, _ = zero_window_client ~fill_end:true in
  let held = t.ctx.n_flows in
  run_wait (Term.drain_timeout +. 60.);
  check "end_unread" (t.ctx.n_flows = 0 && Raw.channels t = 0)
    "exit sent 250 KB and END, the client advertises a zero window (%d flow): %.0f s later %d flows, %d connections in the stack (ENDs from us: %d)"
    held (Term.drain_timeout +. 60.) t.ctx.n_flows (Raw.channels t) r.ends_from_client

(* the same while the stream is open: a paused download is left alone,
   and resumes when the client reads again *)
let paused_download () =
  let t, r, p, cseq, top = zero_window_client ~fill_end:false in
  run_wait 600.;
  let still = t.ctx.n_flows = 1 && r.ends_from_client = 0 in
  let before = top () in
  Raw.seg t ~sport:p ~seq:cseq ~ack:before ~flags:Raw.ack ~win:65535 "";
  Raw.settle 0.5;
  let resumed = Int32.compare (top ()) before > 0 in
  check "paused_download" (still && resumed)
    "a client with a zero window for 600 s while the stream is open: flow kept %b, END sent %d; window opened: data flows again %b"
    still r.ends_from_client resumed

(* RT5: the client's vif goes away while it has an idle connection *)
let drop_client () =
  let r, _, ctx, c = tor_setup () in
  Lwt_main.run
    (let* f = dial c 22 in
     let* _ = Term.TT.write f (Cstruct.of_string "SSH-2.0-x\r\n") in
     wait 2.);
  let before = ctx.n_flows in
  cut := true;
  Lwt_main.run (Term.drop_client ctx Raw.cli_ip);
  run_wait 10.;
  check "drop_client" (ctx.n_flows = 0 && r.ends_from_client >= 1)
    "%d flow before; 10 s after drop_client: %d flows, RELAY_END sent: %b" before ctx.n_flows (r.ends_from_client >= 1)

(* ---------- the TCP stack alone ---------- *)

(* RP1 at the TCP level: writes blocked when the network goes away must
   return once the stack gives the connection up, and the reader see EOF *)
let tcp_outage () =
  let drop = ref false in
  let wire deliver fill =
    let buf = Cstruct.create 2048 in
    let n = fill buf in
    if not !drop then (
      match Ipv4_packet.Unmarshal.of_cstruct (Cstruct.sub buf 0 n) with
      | Error _ -> ()
      | Ok (ip, p) -> Lwt.async (fun () -> let* () = Lwt.pause () in deliver ~src:ip.Ipv4_packet.src ~dst:ip.dst p));
    Lwt.return_unit
  in
  let srv_ip = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let cli = { Term.Term_ip.gw = Raw.cli_ip; lookup = (fun _ -> None) } in
  let srv = Lwt_main.run (Term.connect_stack srv_ip) and c = Lwt_main.run (Term.TT.connect cli) in
  let listening = Hashtbl.create 4 in
  let on_flow f = let rec go () = let* r = Term.TT.read f in match r with Ok (`Data _) -> go () | _ -> Lwt.return_unit in go () in
  cli.lookup <- (fun _ -> Some (wire (fun ~src ~dst seg -> Term.tcp_input srv listening ~on_flow ~src ~dst seg)));
  srv_ip.lookup <- (fun dst -> if Term.ip_eq dst Raw.cli_ip then Some (wire (fun ~src ~dst seg -> Term.TT.input c ~src ~dst seg)) else None);
  let f =
    Lwt_main.run
      (let* r = Term.TT.create_connection c (Ipaddr.V4.of_string_exn "1.2.3.4", 443) in
       match r with Ok f -> Lwt.return f | Error _ -> Lwt.fail_with "connect")
  in
  ignore (Lwt_main.run (Term.TT.write f (Cstruct.of_string (String.make 5000 'a'))));
  Raw.settle 0.2;
  drop := true;
  let reader = Term.TT.read f in
  let writes = List.init 200 (fun _ -> Term.TT.write f (Cstruct.of_string (String.make 514 'c'))) in
  run_wait 400.;
  let returned = count (fun w -> Lwt.state w <> Lwt.Sleep) writes in
  check "tcp_outage" (returned = 200 && Lwt.state reader <> Lwt.Sleep)
    "network gone during an upload; 400 s later: %d of 200 writes returned, reader %s" returned
    (if Lwt.state reader = Lwt.Sleep then "still blocked" else "woken")

(* ---------- the circuit pool (client.ml) on the mock network ---------- *)

let connect ?(iso = "10.137.0.5/443") ?(port = 443) t = T.Client.connect t ~isolation:iso ~host:"example.com" ~port ()
let connect_k t i = connect ~iso:(Printf.sprintf "k/%d" i) ~port:(100 + i) t

(* RP1: a guard-link write that never returns *)
let stall_write () =
  let stall = ref false in
  let flow, _ = Mock.mk_link ~stall () in
  let chan = Compat.mk_chan flow in
  let t = Compat.mk_client ~chan () in
  let first = Lwt_main.run (outcome (connect ~iso:"x/1" ~port:1 t)) in
  stall := true;
  let ps = List.init 40 (fun i -> outcome (connect ~iso:(Printf.sprintf "k/%d" i) ~port:(100 + i) t)) in
  run_wait 600.;
  (* the link is replaced by a healthy one *)
  if T.Channel.alive chan then T.Channel.close chan "replaced";
  let flow2, _ = Mock.mk_link () in
  t.guard_chan <- Some (Compat.mk_chan flow2);
  run_wait 120.;
  (* the janitor's probe finds the guard answering again *)
  Lwt_main.run (T.Client.check_guard t);
  let one = Lwt_main.run (Lwt.pick [ outcome (connect ~iso:"y/2" ~port:2 t); (let* () = wait 300. in Lwt.return "STILL PENDING") ]) in
  check "stall_write" (one = "ok" && t.building = 0 && t.waiting = 0)
    "before: %s; 40 connects during the stall: %s; after a healthy link: building=%d waiting=%d, a new connect: %s" first
    (tally (List.map state ps)) t.building t.waiting one

(* RP2: link handshakes that time out, and whose close never returns *)
let close_hang () =
  let net =
    { Mock.net with
      T.Io.connect_tls =
        (fun _ _ ->
          Lwt.return
            (Ok { T.Io.read = (fun () -> fst (Lwt.wait ())); write = (fun _ -> Lwt.return_unit);
                  close = (fun () -> fst (Lwt.wait ())); abort = ignore; peer_cert_der = Some "x" })) }
  in
  let t = Compat.mk_client ~net () in
  let ps = List.init 10 (fun i -> outcome (connect ~iso:(Printf.sprintf "k/%d" i) ~port:(100 + i) t)) in
  let all = Lwt.join (List.map (fun p -> Lwt.map ignore p) ps) in
  Lwt_main.run (Lwt.pick [ all; wait 3600. ]);
  let resolved = count (fun p -> Lwt.state p <> Lwt.Sleep) ps in
  (* then a healthy guard link *)
  let flow, _ = Mock.mk_link () in
  t.guard_chan <- Some (Compat.mk_chan flow);
  (* the janitor's probe finds the guard answering again *)
  Lwt_main.run (T.Client.check_guard t);
  let one = Lwt_main.run (Lwt.pick [ outcome (connect ~iso:"y/2" ~port:2 t); (let* () = wait 300. in Lwt.return "STILL PENDING") ]) in
  check "close_hang" (resolved = 10 && (not (Lwt_mutex.is_locked t.chan_lock)) && t.building = 0 && t.waiting = 0 && one = "ok")
    "10 connects while every link handshake hangs and its close never returns: %d resolved (%s); then chan_lock held=%b building=%d waiting=%d; with a healthy link, a new connect: %s"
    resolved (tally (List.map state ps)) (Lwt_mutex.is_locked t.chan_lock) t.building t.waiting one

(* RP3: streams the exit has ENDed, with 250 KB queued, never read *)
let ended_uncounted () =
  let flow, r = Mock.mk_link () in
  r.fill <- 500;
  r.fill_end <- true;
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let held = ref [] in
  let rs =
    Lwt_main.run
      (Lwt_list.map_s
         (fun _ ->
           Lwt.catch
             (fun () -> let* s = connect t in let* () = Lwt.pause () in held := s :: !held; Lwt.return "ok")
             (fun e -> Lwt.return (Printexc.to_string e)))
         (List.init 512 Fun.id))
  in
  Raw.settle 0.5;
  let queued = List.fold_left (fun a (s : T.Circuit.stream) -> a + Queue.fold (fun n d -> n + String.length d) 0 s.data) 0 !held in
  check "ended_uncounted" (queued <= 16 lsl 20)
    "512 connections, each answered with 250 KB and END, none read: %s; %d MB queued" (tally rs) (queued lsr 20)

(* RP4/RT3: connections that arrive while their circuit is being built *)
let cap_during_build () =
  let flow, _ = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let rs = Lwt_main.run (Lwt.all (List.init 400 (fun _ -> outcome (connect t)))) in
  check "cap_during_build" (count (( = ) "ok") rs <= T.Client.max_streams)
    "400 concurrent connects on an empty pool: %s (max_streams %d)" (tally rs) T.Client.max_streams

(* RP5: the guard link dies; the streams' holders notice; new connects work *)
let dead_streams () =
  let flow, _ = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let t = Compat.mk_client ~chan () in
  let holders =
    Lwt_main.run
      (Lwt_list.map_s
         (fun _ ->
           let* s = connect t in
           (* like a splice: read until the stream fails, then let go *)
           let rec rd () = let* d = T.Circuit.read s in match d with Some _ -> rd () | None -> Lwt.return_unit in
           Lwt.return (Lwt.catch rd (fun _ -> T.Circuit.close s)))
         (List.init T.Client.max_streams Fun.id))
  in
  T.Channel.close chan "link lost";
  let flow2, _ = Mock.mk_link () in
  t.guard_chan <- Some (Compat.mk_chan flow2);
  Raw.settle 0.2;
  let one = Lwt_main.run (outcome (connect ~iso:"b/80" ~port:80 t)) in
  check "dead_streams" (one = "ok") "%d streams held by readers, the link dies (holders done: %d), a new connect: %s"
    T.Client.max_streams (count (fun p -> Lwt.state p <> Lwt.Sleep) holders) one

(* T6/P5: with every circuit carrying a stream, a new key must be refused
   before a circuit is built for it *)
let room_before_build () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let held = Lwt_main.run (Lwt_list.map_s (fun i -> outcome (connect ~iso:(Printf.sprintf "10.137.0.5:1:%d:0:" i) t)) (List.init T.Client.max_circuits Fun.id)) in
  let c0 = r.creates in
  let v = Lwt_main.run (outcome (connect ~iso:"victim/80" ~port:80 t)) in
  check "room_before_build" (r.creates = c0)
    "%d keys held (%s); a new key: %s; circuits built for it and thrown away: %d" T.Client.max_circuits (tally held) v (r.creates - c0)

(* RP6: a DATA writer cancelled while queued on the channel lock *)
let cancelled_writer () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  r.serve <- (fun ~hop:_ _ -> Some "");
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  let s = Lwt_main.run (T.Circuit.begin_dir c) in
  Lwt_main.run (Lwt_mutex.lock chan.wlock);
  let w = T.Circuit.write s "hello" in
  Lwt.cancel w;
  Lwt_mutex.unlock chan.wlock;
  Raw.settle 0.1;
  check "cancelled_writer" (s.package = T.Circuit.stream_window && c.cpackage = T.Circuit.circ_window)
    "write cancelled on the lock: stream window %d/%d, circuit window %d/%d" s.package T.Circuit.stream_window c.cpackage
    T.Circuit.circ_window

(* D-P12: END reasons C tor retries on another circuit *)
let end_reasons () =
  let results =
    List.map
      (fun (reason, name) ->
        let flow, r = Mock.mk_link () in
        let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
        (* the first circuit's exit refuses; the next one connects *)
        let first = ref None in
        r.on_begin <- (fun ~circ ~n:_ -> if !first = None || !first = Some circ then (first := Some circ; `End reason) else `Connected);
        (name, Lwt_main.run (outcome (connect ~port:443 t))))
      [ (1, "MISC"); (2, "RESOLVEFAILED"); (4, "EXITPOLICY"); (7, "TIMEOUT"); (8, "NOROUTE"); (9, "HIBERNATING"); (11, "RESOURCELIMIT") ]
  in
  check "end_reasons" (List.for_all (fun (_, o) -> o = "ok") results) "%s"
    (String.concat ", " (List.map (fun (n, o) -> n ^ ": " ^ o) results))

(* ---------- directory documents ---------- *)

let top_heap_mb () = float_of_int ((Gc.quick_stat ()).top_heap_words * 8) /. 1048576.

let heap_growth f =
  Gc.full_major ();
  Gc.compact ();
  let h0 = top_heap_mb () in
  let r = try ignore (f ()); "returned" with Failure m -> "Failure: " ^ m | e -> Printexc.to_string e in
  (top_heap_mb () -. h0, r)

(* RU2/RD2: replies of newlines from the guard, through what the client
   does with them before anything is authenticated *)
let dir_newlines () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let doc = "network-status-version 3 microdesc\n" ^ String.make (2 lsl 20) '\n' ^ "\ndirectory-signature " in
  r.serve <- (fun ~hop:_ _ -> Some doc);
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  let grown, res =
    heap_growth (fun () ->
        Lwt_main.run
          (Lwt.catch (fun () -> let* _ = T.Client.get_consensus_from c ~certs:[] in Lwt.return "accepted")
             (fun e -> Lwt.return (Printexc.to_string e))))
  in
  check "dir_newlines" (grown < 16.) "2 MB of newlines served as the consensus: heap +%.0f MB (%s)" grown res

(* The consensus is parsed as it arrives, before its signatures are
   checked: what the parse keeps must stay within the reply's own size,
   whatever an unauthenticated cache serves. Relays whose "s" lines each
   list 400 one-character flags of their own (1.2 KB a line, 4,500 of
   them: under the 6 MB reply cap) were kept as 400 strings and list cells
   each, about 20 KB a relay: 90 MB before any signature was looked at
   (the text alone, held at c1fb1a3, was 6 MB) *)
let dir_flags () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let b = Buffer.create (6 lsl 20) in
  Buffer.add_string b "network-status-version 3 microdesc\nvalid-after 2026-12-18 10:00:00\n";
  for i = 0 to 4499 do
    Printf.bprintf b "r n%d AAAAAAAAAAAAAAAAAAAAAAAAAAA 2026-12-18 09:00:00 1.2.3.4 9001 0\ns" i;
    for k = 0 to 399 do Printf.bprintf b " %c" (Char.chr (97 + ((i + k) mod 26))) done;
    Printf.bprintf b " x%d\n" i
  done;
  Buffer.add_string b "directory-footer\n";
  let doc = Buffer.contents b in
  r.serve <- (fun ~hop:_ _ -> Some doc);
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  let res = ref "" in
  let grown, _ =
    heap_growth (fun () ->
        res :=
          Lwt_main.run
            (Lwt.catch (fun () -> let* _ = T.Client.get_consensus_from c ~certs:[] in Lwt.return "accepted")
               (fun e -> Lwt.return (Printexc.to_string e))))
  in
  check "dir_flags" (grown < 16. && !res <> "accepted")
    "4,500 relays of 400 flags each served as the consensus (%.1f MB): heap +%.1f MB (%s)"
    (float_of_int (String.length doc) /. 1048576.) grown !res

let dir_md_newlines () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let doc = "onion-key\n" ^ String.make ((2 lsl 20) - 100) '\n' in
  r.serve <- (fun ~hop:_ _ -> Some doc);
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  let tbl = Hashtbl.create 1 in
  let grown, res =
    heap_growth (fun () ->
        Lwt_main.run
          (Lwt.catch (fun () -> let* () = T.Client.fetch_mds_into tbl c [ String.make 32 'd' ] in Lwt.return "done")
             (fun e -> Lwt.return (Printexc.to_string e))))
  in
  check "dir_md_newlines" (grown < 16. && Hashtbl.length tbl = 0) "2 MB of newlines served as microdescriptors: heap +%.0f MB (%s, %d kept)" grown res
    (Hashtbl.length tbl)

(* RD3: certificate replies are parsed in quadratic time *)
let dir_certs_time () =
  let k = "dir-key-certificate-version" in
  let n = 100_000 in
  let doc = String.concat "" (List.init (n / 2 / String.length k) (fun _ -> k)) ^ String.make (n / 2) '\n' ^ "\ndir-key-certification\n" in
  let t0 = Unix.gettimeofday () in
  ignore (try T.Netdoc.parse_authority_certs doc with _ -> []);
  let dt = Unix.gettimeofday () -. t0 in
  check "dir_certs_time" (dt < 0.5) "a crafted 100 KB certificate reply took %.2f s to parse" dt

(* RD6: a directory's error reply must not reach our status text *)
let dir_error_text () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  let evil = "guard=" ^ String.make 40 'A' in
  r.serve <- (fun ~hop:_ _ -> None);
  r.error_status <- "HTTP/1.0 503 " ^ evil;
  let msg =
    Lwt_main.run
      (Lwt.catch
         (fun () -> let* _ = T.Client.http_get c "/tor/status-vote/current/consensus-microdesc" in Lwt.return "no error")
         (fun e -> Lwt.return (Printexc.to_string e)))
  in
  check "dir_error_text" (not (contains msg "guard=")) "a 503 reply whose reason phrase is %S becomes the error %S" evil msg

(* The consensus is parsed before its signatures are checked: a failure
   there must not carry the directory's text into the error, which reaches
   the log and dom0's status line. A marker in each field the parse reads. *)
let dir_unverified_text () =
  let mark = "EVILMARK" in
  let head t = "network-status-version 3 microdesc\nvalid-after " ^ t ^ "\nfresh-until 2026-12-18 11:00:00\nvalid-until 2026-12-18 13:00:00\n" in
  let good_t = "2026-12-18 10:00:00" in
  let r ?(id = "AAAAAAAAAAAAAAAAAAAAAAAAAAA") ?(ip = "1.2.3.4") ?(orp = "9001") ?(dirp = "0") () =
    Printf.sprintf "r n %s 2026-12-18 09:00:00 %s %s %s\n" id ip orp dirp
  in
  let sigs obj =
    "directory-footer\ndirectory-signature sha256 " ^ String.make 40 'A' ^ " " ^ String.make 40 'B'
    ^ "\n-----BEGIN SIGNATURE-----\n" ^ obj ^ "\n-----END SIGNATURE-----\n"
  in
  let ok_obj = Base64.encode_string (String.make 256 's') in
  let cases =
    [ ("address", head good_t ^ r ~ip:(mark ^ "-" ^ String.make 2000 'Z') () ^ sigs ok_obj);
      ("OR port", head good_t ^ r ~orp:mark () ^ sigs ok_obj);
      ("dir port", head good_t ^ r ~dirp:mark () ^ sigs ok_obj);
      ("time", head ("2026-12-18 1" ^ mark) ^ r () ^ sigs ok_obj);
      ("short time", head "2026-12-18 10" ^ r () ^ sigs ok_obj);
      ("identity", head good_t ^ r ~id:(mark ^ "*") () ^ sigs ok_obj);
      ("digest", head good_t ^ r () ^ "m " ^ mark ^ "*\n" ^ sigs ok_obj);
      ("signature object", head good_t ^ r () ^ sigs (mark ^ "*")) ]
  in
  let leaks =
    List.filter_map
      (fun (what, doc) ->
        let flow, rr = Mock.mk_link () in
        let chan = Compat.mk_chan flow in
        rr.serve <- (fun ~hop:_ _ -> Some doc);
        let c = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
        let msg =
          Lwt_main.run
            (Lwt.catch (fun () -> let* _ = T.Client.get_consensus_from c ~certs:[] in Lwt.return "accepted")
               (fun e -> Lwt.return (Printexc.to_string e)))
        in
        if contains msg mark || contains msg "ZZZZ" || String.length msg > 200 then Some (what ^ ": " ^ String.sub msg 0 (min 120 (String.length msg)))
        else None)
      cases
  in
  check "dir_unverified_text" (leaks = []) "unsigned consensus fields whose text reached the error: %s"
    (if leaks = [] then "none" else String.concat "; " leaks)

(* Flag lines are read before the signatures are checked. Kept in a table
   keyed by the line (Hashtbl.hash, unseeded: anyone can find colliding
   lines), a reply of 4,095 colliding lines and then the first of them
   again, about 3 MB, walked a 4,095-long chain each line: 26 s of CPU
   against 0.15 s for lines that do not collide (8a0189e). The same reply
   must cost about what lines that do not collide cost. *)
let dir_flag_collide () =
  let n_keys = 4095 and size = 3_000_000 in
  let key i = Printf.sprintf "s %07d" i in
  let collide =
    let want = Hashtbl.hash (key 0) land 2047 in
    let acc = ref [] and n = ref 0 and i = ref 0 in
    while !n < n_keys do
      let k = key !i in
      if Hashtbl.hash k land 2047 = want then (acc := k :: !acc; incr n);
      incr i
    done;
    List.rev !acc
  in
  let plain = List.init n_keys key in
  let doc keys =
    let b = Buffer.create (size + 65536) in
    Buffer.add_string b "network-status-version 3 microdesc\nvalid-after 2026-12-18 10:00:00\n";
    Buffer.add_string b "r n AAAAAAAAAAAAAAAAAAAAAAAAAAA 2026-12-18 09:00:00 1.2.3.4 9001 0\n";
    List.iter (fun k -> Buffer.add_string b k; Buffer.add_char b '\n') keys;
    let first = List.hd keys in
    while Buffer.length b + String.length first + 1 < size do Buffer.add_string b first; Buffer.add_char b '\n' done;
    Buffer.contents b
  in
  let cpu d =
    let r = T.Netdoc.consensus_reader () in
    let n = String.length d in
    let c0 = Sys.time () in
    (try
       let rec go o = if o < n then (let l = min 498 (n - o) in r.feed d o l; go (o + l)) in
       go 0; ignore (r.finish ())
     with Failure _ -> ());
    Sys.time () -. c0
  in
  let p = cpu (doc plain) and c = cpu (doc collide) in
  check "dir_flag_collide" (c < 0.2 +. (4. *. p))
    "3 MB of colliding flag lines read in %.2f s of CPU, against %.2f s for lines that do not collide" c p

(* The reader hashes the signed span in runs, lines of 4 KB and more
   directly: the digests must be those of the span's bytes, whatever the
   line lengths around the run's size and however the reply is cut. *)
let dir_digest_runs () =
  let sig_kw = "directory-signature " in
  let sigs =
    sig_kw ^ "sha256 " ^ String.make 40 'A' ^ " " ^ String.make 40 'B' ^ "\n-----BEGIN SIGNATURE-----\n"
    ^ Base64.encode_string (String.make 256 's') ^ "\n-----END SIGNATURE-----\n"
  in
  let doc lens =
    "network-status-version 3 microdesc\n"
    ^ String.concat "" (List.map (fun n -> if n = 0 then "\n" else "x" ^ String.make (n - 1) 'y' ^ "\n") lens)
    ^ sigs
  in
  let docs =
    [ doc [ 4094; 4095; 4096; 4097; 1; 0; 8191; 3; 5000 ]; doc (List.init 3000 (fun i -> i mod 7));
      doc [ 4095 ]; doc [ 4096 ]; doc [ 2047; 2048; 1 ]; doc [] ]
  in
  let bad = ref [] in
  List.iteri
    (fun di d ->
      let span = String.sub d 0 (Option.get (T.Netdoc.find_after d ~from:0 ("\n" ^ sig_kw))) in
      let want = Digestif.SHA256.(to_raw_string (digest_string span)) and want1 = Digestif.SHA1.(to_raw_string (digest_string span)) in
      List.iter
        (fun piece ->
          let r = T.Netdoc.consensus_reader () in
          let n = String.length d in
          let rec go o = if o < n then (let l = min piece (n - o) in r.feed d o l; go (o + l)) in
          go 0;
          let c = r.finish () in
          if c.digest_sha256 <> want || c.digest_sha1 <> want1 then bad := Printf.sprintf "doc %d in %d-byte pieces" di piece :: !bad)
        [ 1; 7; 498; 4096; 65536 ])
    docs;
  check "dir_digest_runs" (!bad = []) "digests of the signed span, lines around 4 KB, in pieces of 1 to 65,536 bytes: %s"
    (if !bad = [] then "all as the bytes'" else String.concat ", " !bad)

(* RDV1: a guard that trickles every microdescriptor batch *)
let dir_trickle () =
  let flow, r = Mock.mk_link () in
  let relays = Mock.relays ~middles:1200 () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) ~relays ~have:(fun _ -> false) () in
  r.serve <- (fun ~hop:_ p -> Mock.serve_mds p);
  r.trickle <- Some 29.;
  let t0 = Mock.now () in
  Lwt_main.run (T.Client.update_mds t);
  let took = Mock.now () -. t0 in
  check "dir_trickle" (took < 200.) "3 batches, each trickled one byte every 29 s: the round took %.0f s" took

(* RD5: ready without the guard's own microdescriptor *)
let guard_md () =
  let flow, _ = Mock.mk_link () in
  let relays = Mock.relays ~guards:4 () in
  let g = relays.(0) in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) ~relays ~have:(fun r -> r.rsa_id <> g.rsa_id) () in
  let st = T.Client.status t in
  check "guard_md" (not (String.starts_with ~prefix:"ready" st)) "the guard's microdescriptor is missing; status: %s" st

(* RD1: an unreachable guard *)
let guard_down () =
  let t = Compat.mk_client () in
  let rs = Lwt_main.run (Lwt_list.map_s (fun i -> outcome (connect ~iso:(Printf.sprintf "k/%d" i) ~port:(100 + i) t)) [ 1; 2; 3 ]) in
  let st = T.Client.status t in
  check "guard_down" (not (String.starts_with ~prefix:"ready" st)) "three connects fail (%s); status: %s" (tally rs) st


(* RD1: an unpinned guard unreachable for 10 minutes is replaced, and the
   first guard taken back once it answers again; a pinned one is kept *)
let guard_replaced ?(network = true) ~pinned () =
  let relays = Mock.relays ~guards:4 () in
  let primary_up = ref false in
  let links = ref [] in
  let connect ~addr ~port:_ ~rsa_id ~ed_id:_ =
    match Array.find_opt (fun (r : T.Netdoc.relay) -> Ipaddr.V4.compare r.ip addr = 0) relays with
    | _ when not network -> Lwt.return (Error "network unreachable")
    | Some r when r.rsa_id = relays.(0).rsa_id && not !primary_up -> Lwt.return (Error "unreachable")
    | Some r ->
        let flow, _ = Mock.mk_link () in
        let ed = (Mock.md_of_relay r).ed_id in
        links := r.nickname :: !links;
        Lwt.return (Ok (Compat.mk_chan ~rsa_id ?ed_id:ed flow))
    | None ->
        (* a fallback directory: it answers while the network works *)
        let flow, _ = Mock.mk_link () in
        Lwt.return (Ok (Compat.mk_chan ~rsa_id flow))
  in
  let t = Compat.mk_client ~relays ~connect ?pin:(if pinned then Some (T.Wire.hex relays.(0).rsa_id) else None) () in
  let first = Lwt_main.run (Lwt_list.map_s (fun i -> outcome (connect_k t i)) [ 1; 2; 3 ]) in
  let st1 = T.Client.status t in
  (* the janitor's guard step, every minute for 15 minutes *)
  let rec janitor n = if n = 0 then Lwt.return_unit else let* () = wait 60. in let* () = T.Client.check_guard t in janitor (n - 1) in
  Lwt_main.run (janitor 15);
  let switched = not (T.Crypto.ct_equal t.guard.rsa_id relays.(0).rsa_id) in
  let after = Lwt_main.run (outcome (connect_k t 4)) in
  primary_up := true;
  Lwt_main.run (janitor 40);
  let back = T.Crypto.ct_equal t.guard.rsa_id relays.(0).rsa_id in
  let name = if not network then "network_down" else if pinned then "pinned_guard_kept" else "guard_replaced" in
  if not network then
    check name ((not switched) && String.starts_with ~prefix:"NOT READY (network down" (T.Client.status t))
      "nothing answers, not even a fallback: after 15 min still the first guard: %b; status %S" (not switched)
      (let st = T.Client.status t in String.sub st 0 (min 70 (String.length st)))
  else if pinned then
    check name ((not switched) && not (String.starts_with ~prefix:"ready" st1))
      "pinned guard unreachable: connects %s; status %S; after 15 min still that guard: %b; a connect: %s" (tally first)
      (String.sub st1 0 (min 60 (String.length st1))) (not switched) after
  else
    check name (switched && after = "ok" && back && not (String.starts_with ~prefix:"ready" st1))
      "guard unreachable: connects %s, status %S; 15 min later another guard: %b, a connect: %s; the first guard answers again, 40 min later back to it: %b"
      (tally first) (String.sub st1 0 (min 60 (String.length st1))) switched after back

(* RD4/D-P2: the guard withholds two exits' microdescriptors *)
let md_withheld () =
  let flow, r = Mock.mk_link () in
  let relays = Mock.relays ~middles:20 () in
  let hidden (x : T.Netdoc.relay) = x.nickname = "r1004" in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) ~relays ~have:(fun x -> not (hidden x)) () in
  (* the guard (hop 0) withholds them; other directory caches serve them *)
  r.serve <-
    (fun ~hop p -> if hop = 0 then Mock.serve_mds ~withhold:(fun d -> Array.exists (fun x -> hidden x && x.T.Netdoc.md_digest = d) relays) p else Mock.serve_mds p);
  let st0 = T.Client.status t in
  Lwt_main.run (T.Client.ensure_mds t);
  Raw.settle 0.3;
  let have = Array.for_all (fun (x : T.Netdoc.relay) -> Hashtbl.mem t.mds x.md_digest) relays in
  check "md_withheld" have "one of five exits withheld by the guard (status before: %s); after the janitor's fetch, all held: %b"
    (String.sub st0 0 (min 40 (String.length st0))) have


(* The guard's own microdescriptor, left out by the first sources asked
   (the bootstrap's live failure: one fallback asked once, its failure
   dropped, then a minute, 2, 4 ... up to 30 between single tries). The
   janitor's step asks one source after another (the guard, fallbacks, a
   directory cache, an authority) until one sends it; while none does,
   the status says so, and a round comes 30 s, 1, 2, 4 minutes later, then
   every 5 minutes, never given up. *)
let guard_md_sources () =
  let relays = Mock.relays ~guards:4 ~middles:20 () in
  let g = relays.(0) in
  let gd = g.md_digest in
  let omit d = d = gd in
  let flow, r = Mock.mk_link () in
  (* the guard leaves its own out *)
  r.serve <- (fun ~hop:_ p -> Mock.serve_mds ~withhold:omit p);
  (* every other source: a link of its own; the first [honest_from - 1] leave it out too *)
  let sources = ref 0 and honest_from = ref 2 in
  let dial ~addr:_ ~port:_ ~rsa_id ~ed_id =
    incr sources;
    let n = !sources in
    let flow, r = Mock.mk_link () in
    r.serve <- (fun ~hop:_ p -> if n >= !honest_from then Mock.serve_mds p else Mock.serve_mds ~withhold:omit p);
    let ed = match ed_id with Some e -> e | None -> T.Crypto.sha256 "a fallback" in
    Lwt.return (Ok (Compat.mk_chan ~rsa_id ~ed_id:ed flow))
  in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) ~relays ~connect:dial ~have:(fun x -> x.rsa_id <> g.rsa_id) () in
  let st0 = T.Client.status t in
  Lwt_main.run (T.Client.ensure_mds t);
  let got = Hashtbl.mem t.mds gd and st1 = T.Client.status t and asked1 = !sources in
  (* every source leaves it out now *)
  Hashtbl.remove t.mds gd;
  t.paths <- T.Client.path_fraction t;
  honest_from := max_int;
  let s0 = !sources in
  Lwt_main.run (T.Client.ensure_mds t);
  let st2 = T.Client.status t in
  (* the janitor, every minute for 20 minutes *)
  let rounds = ref 1 in
  let rec janitor n =
    if n = 0 then Lwt.return_unit
    else
      let* () = wait 60. in
      let before = !sources in
      let* () = T.Client.ensure_mds t in
      if !sources <> before then incr rounds;
      janitor (n - 1)
  in
  Lwt_main.run (janitor 20);
  let asked20 = !sources - s0 and st3 = T.Client.status t in
  (* the sources serve it again: within the next round *)
  honest_from := !sources + 1;
  let rec until n = if n = 0 || Hashtbl.mem t.mds gd then Lwt.return n else let* () = wait 60. in let* () = T.Client.ensure_mds t in until (n - 1) in
  let left = Lwt_main.run (until 6) in
  let st4 = T.Client.status t in
  let short s = String.sub s 0 (min 110 (String.length s)) in
  check "guard_md_sources"
    (got && String.starts_with ~prefix:"ready" st1
    && contains st2 "waiting for the guard's microdescriptor (3 sources asked, none sent it; next round in 30 s)"
    && !rounds >= 6 && !rounds <= 8 && asked20 <= 3 * 8 && contains st3 "none sent it"
    && Hashtbl.mem t.mds gd && String.starts_with ~prefix:"ready" st4)
    "status before: %S; the guard and the first other source leave it out: after one janitor step held %b (%d other sources connected), status %S; every source leaves it out: %S; 20 minutes of janitor steps: %d rounds, %d sources connected, %S; served again: held after %d min, %S"
    (short st0) got asked1 (short st1) (short st2) !rounds asked20 (short st3) (6 - left) (short st4)

(* C tor uses its guard as a directory guard before it has the guard's
   descriptor (entrynodes.c: need_descriptor only for traffic). Here too:
   with no microdescriptor for the guard, the guard link opens by RSA
   identity for directory requests, and every microdescriptor (the
   guard's first) comes through it. A circuit then uses that link only if
   the Ed25519 identity it proved is the microdescriptor's; an impostor
   with the guard's RSA key and another Ed25519 key may serve documents
   (checked against the consensus), but carries no circuit. *)
let guard_dir_link () =
  let relays = Mock.relays ~middles:20 () in
  let g = relays.(0) in
  let ged = Option.get (Mock.md_of_relay g).ed_id in
  let proves = ref ged and links = ref [] and asked = ref [] in
  let dial ~addr ~port:_ ~rsa_id ~ed_id =
    if Ipaddr.V4.compare addr g.ip <> 0 then Lwt.return (Error "only the guard answers in this test")
    else begin
      (* bound: a few links in one check *)
      asked := ed_id :: !asked;
      match ed_id with
      | Some e when not (T.Crypto.ct_equal e !proves) -> Lwt.return (Error "Ed25519 identity mismatch")
      | _ ->
          let flow, r = Mock.mk_link () in
          r.serve <- (fun ~hop:_ p -> Mock.serve_mds p);
          let c = Compat.mk_chan ~rsa_id ~ed_id:!proves flow in
          (* bound: as [asked] *)
          links := c :: !links;
          Lwt.return (Ok c)
    end
  in
  let all_held t = Array.for_all (fun (x : T.Netdoc.relay) -> Hashtbl.mem t.T.Client.mds x.md_digest) relays in
  (* the real guard *)
  let t = Compat.mk_client ~relays ~connect:dial ~have:(fun _ -> false) () in
  Lwt_main.run (T.Client.update_mds t);
  let held_a = all_held t and st_a = T.Client.status t in
  let r_a = Lwt_main.run (outcome (connect t)) in
  let links_a = List.length !links and asked_a = List.rev !asked in
  (* an impostor *)
  proves := T.Crypto.sha256 "impostor";
  links := [];
  asked := [];
  let t = Compat.mk_client ~relays ~connect:dial ~have:(fun _ -> false) () in
  Lwt_main.run (T.Client.update_mds t);
  let held_b = all_held t in
  let r_b = Lwt_main.run (outcome (connect t)) in
  let first_closed = match !links with [ c ] -> not (T.Channel.alive c) | _ -> false in
  let asked_b = List.rev !asked in
  let show l = String.concat "," (List.map (function None -> "RSA only" | Some e -> if T.Crypto.ct_equal e ged then "its Ed25519" else "other") l) in
  check "guard_dir_link"
    (held_a && String.starts_with ~prefix:"ready" st_a && r_a = "ok" && links_a = 1 && asked_a = [ None ]
    && held_b && r_b <> "ok" && first_closed && t.guard_chan = None
    && (match asked_b with None :: (_ :: _ as rest) -> List.for_all (( = ) (Some ged)) rest | _ -> false))
    "no microdescriptor for the guard: all fetched through it %b, status %S, a connect %s over %d link(s) (asked: %s); an impostor with another Ed25519 key: all fetched %b, a connect %s, its link closed %b (asked: %s)"
    held_a (String.sub st_a 0 (min 40 (String.length st_a))) r_a links_a (show asked_a) held_b r_b first_closed (show asked_b)

(* RT10/RTV1 at the table: with every slot taken by SOCKS handshakes that
   do not finish, a new connection still gets in. Each qube holds at most
   its share of the table, so two qubes fill it here. *)
let polite t ~cli ~sport =
  let ok = Raw.handshake ~cli t ~sport in
  Raw.settle 0.1;
  Raw.seg ~cli t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t sport)) ~flags:(Raw.ack lor Raw.psh) hello;
  Raw.settle 0.3;
  ok && Raw.any t sport (fun o -> o.data = "\005\000")

let qube n = Ipaddr.V4.of_string_exn (Printf.sprintf "10.137.0.%d" n)

let flow_table_full () =
  let t = Raw.create ~max_flows:8 () in
  List.iter (fun i -> ignore (Raw.handshake t ~sport:(32000 + i))) (List.init 4 Fun.id);
  List.iter (fun i -> ignore (Raw.handshake ~cli:(qube 51) t ~sport:(32100 + i))) (List.init 4 Fun.id);
  Raw.settle 0.2;
  let full = t.ctx.n_flows in
  run_wait 2.;
  (* polite SOCKS clients now: from one of the stalling qubes, and from a third *)
  let own = polite t ~cli:Raw.cli_ip ~sport:33000 in
  let third = polite t ~cli:(qube 52) ~sport:33001 in
  check "flow_table_full" (full = 8 && own && third && t.ctx.n_flows <= 8)
    "8 of 8 slots held by two qubes' stalled SOCKS handshakes; a new SOCKS client from one of them: answered %b; from a third qube: answered %b; slots %d"
    own third t.ctx.n_flows

(* per-qube shares: a qube that tries to take the whole table keeps only
   its share, and another qube gets in at once (no handshake is stale yet,
   so nothing else would make room) *)
let client_share_flows () =
  let t = Raw.create ~max_flows:8 () in
  List.iter (fun i -> ignore (Raw.handshake t ~sport:(37000 + i))) (List.init 10 Fun.id);
  Raw.settle 0.2;
  let held = Term.flows_of t.ctx (Term.client_id t.ctx Raw.cli_ip) in
  let other = polite t ~cli:(qube 51) ~sport:38000 in
  check "client_share_flows" (held = 8 / Term.client_share && other)
    "one qube opened 10 SOCKS connections and stalled: it holds %d of 8 slots; another qube at once: answered %b" held other

(* per-qube shares of the rate of new connections *)
let syn_share () =
  let mono = ref 0. in
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(fst (Lwt.wait ())) ~now:(fun () -> !mono) ~mono:(fun () -> !mono) ~sleep:Mock.sleep () in
  let a = count Fun.id (List.init 200 (fun _ -> Term.admit_syn ctx ~cli:Raw.cli_ip)) in
  let b = Term.admit_syn ctx ~cli:(qube 51) in
  let share = int_of_float (Term.syn_burst /. float_of_int Term.client_share) in
  check "syn_share" (a = share && b) "200 SYNs at once from one qube: %d admitted (its share of the burst: %d); another qube's SYN then: admitted %b" a share b

(* per-qube shares of the streams, the circuits and the builds *)
let stream_share () =
  let flow, _ = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let conn owner = T.Client.connect t ~owner ~isolation:(owner ^ "/443") ~host:"example.com" ~port:443 () in
  let a = Lwt_main.run (Lwt_list.map_s (fun _ -> outcome (conn "a")) (List.init (T.Client.max_streams_per_client + 5) Fun.id)) in
  let b = Lwt_main.run (outcome (conn "b")) in
  check "stream_share" (count (( = ) "ok") a = T.Client.max_streams_per_client && b = "ok")
    "one qube asks for %d streams and keeps them: %s; another qube then: %s" (T.Client.max_streams_per_client + 5) (tally a) b

let circuit_share () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let conn owner i = T.Client.connect t ~owner ~isolation:(Printf.sprintf "%s/%d" owner i) ~host:"example.com" ~port:443 () in
  let held = Lwt_main.run (Lwt_list.map_s (fun i -> outcome (conn "a" i)) (List.init T.Client.max_circuits_per_client Fun.id)) in
  let c0 = r.creates in
  let a = Lwt_main.run (outcome (conn "a" 999)) in
  let built = r.creates - c0 in
  let b = Lwt_main.run (outcome (conn "b" 0)) in
  check "circuit_share" (count (( = ) "ok") held = T.Client.max_circuits_per_client && contains a "for this client" && built = 0 && b = "ok")
    "one qube holds %d keys, each with a stream (%s); a new key of its own: %s (circuits built for it: %d); another qube's key: %s"
    T.Client.max_circuits_per_client (tally held) a built b

let build_share () =
  let flow, _ = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let conn owner i = T.Client.connect t ~owner ~isolation:(Printf.sprintf "%s/%d" owner i) ~host:"example.com" ~port:443 () in
  (* one qube asks for 40 new circuits at once, then another for one *)
  let a = List.init 40 (fun i -> outcome (conn "a" i)) in
  let b = outcome (conn "b" 0) in
  let a = Lwt_main.run (Lwt.all a) and b = Lwt_main.run b in
  let waiting = count (fun s -> contains s "waiting to be built for this client") a in
  check "build_share" (waiting = 40 - T.Client.max_waiting_per_client && b = "ok")
    "one qube asks for 40 new circuits at once: %s; another qube then: %s" (tally a) b

(* KeepAliveIsolateSOCKSAuth: a key whose streams keep coming within
   max_dirtiness of each other keeps its circuit; without it, a stream
   after max_dirtiness gets a new circuit *)
let keepalive () =
  let flow, _ = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let use ~keepalive iso =
    let* s = T.Client.connect t ~keepalive ~isolation:iso ~host:"example.com" ~port:443 () in
    let c = s.T.Circuit.circ in
    let* () = T.Circuit.finish s in
    Lwt.return c
  in
  let k0, p0, k1, p1, k2, p2 =
    Lwt_main.run
      (let* k0 = use ~keepalive:true "k" in
       let* p0 = use ~keepalive:false "p" in
       let* () = wait 400. in
       let* k1 = use ~keepalive:true "k" in
       let* p1 = use ~keepalive:false "p" in
       let* () = wait 400. in
       let* k2 = use ~keepalive:true "k" in
       let* p2 = use ~keepalive:false "p" in
       Lwt.return (k0, p0, k1, p1, k2, p2))
  in
  check "keepalive" (k0 == k1 && k1 == k2 && p0 == p1 && p2 != p1)
    "streams at 0, 400 and 800 s: with keep-alive, one circuit: %b; without: the same at 400 s %b, a new one at 800 s %b"
    (k0 == k1 && k1 == k2) (p0 == p1) (p2 != p1)

(* the BEGIN cell carries the flags only when they are set, and the IPv6
   ones only to an exit whose IPv6 policy allows the port, as C tor *)
let exits_take_ipv6 (t : T.Client.t) v6 =
  let p = if v6 then `Accept [ (1, 65535) ] else `Reject [ (1, 65535) ] in
  Hashtbl.filter_map_inplace (fun _ (md : T.Netdoc.microdesc) -> Some { md with policy6 = p }) t.mds

let begin_flags () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let body key flags =
    let s = Lwt_main.run (T.Client.connect t ~flags ~isolation:key ~host:"example.com" ~port:443 ()) in
    Lwt_main.run (T.Circuit.finish s);
    snd (List.hd r.begin_data)
  in
  exits_take_ipv6 t true;
  let none = body "a" 0 and v6 = body "b" 5 in
  exits_take_ipv6 t false;
  let v4_exit = body "c" 5 in
  check "begin_flags" (none = "example.com:443\000" && v6 = "example.com:443\000\000\000\000\005" && v4_exit = "example.com:443\000")
    "BEGIN without flags: %S; with IPv6 okay and preferred, to an exit that takes IPv6: %S; the same to an exit that does not: %S"
    none v6 v4_exit

(* the SOCKS ports: at our address and at Whonix's gateway address; any
   other port there, or another address, is not SOCKS *)
let socks_ports () =
  let served dst dport =
    let t = Raw.create ~dst ~dport () in
    polite t ~cli:Raw.cli_ip ~sport:36000
  in
  let other = Ipaddr.V4.of_string_exn "10.137.0.77" in
  let r =
    [ "us:9050", served Raw.gw 9050; "us:9150", served Raw.gw 9150; "us:9189", served Raw.gw 9189;
      "10.152.152.10:9100", served Socks.whonix_gateway 9100; "10.152.152.10:9050", served Socks.whonix_gateway 9050 ]
  and not_socks =
    [ "us:9999", served Raw.gw 9999; "us:9112", served Raw.gw 9112; "10.137.0.77:9150", served other 9150;
      "10.152.152.10:9999", served Socks.whonix_gateway 9999 ] in
  check "socks_ports" (List.for_all snd r && not (List.exists snd not_socks))
    "SOCKS method reply at %s; none at %s" (String.concat " " (List.map (fun (k, v) -> Printf.sprintf "%s=%b" k v) r))
    (String.concat " " (List.map (fun (k, v) -> Printf.sprintf "%s=%b" k v) not_socks))

(* the isolation keys of the SOCKS ports: as core-tor's torrc *)
let socks_keys () =
  let l p = Option.get (Socks.listener p) in
  let k ?(client = "10.137.0.5") ?(auth = "") p host dport = Socks.isolation (l p) ~client ~auth ~host ~dport in
  let rules =
    [ "ports never share", k 9050 "a.com" 443 <> k 9100 "a.com" 443 && k 9100 "a.com" 443 <> k 9104 "a.com" 443;
      "9050: client and credentials only", k 9050 "a.com" 443 = k 9050 "b.com" 80;
      "9100: no destination", k 9100 "a.com" 443 = k 9100 "b.com" 80;
      "9101: address and port", k 9101 "a.com" 443 <> k 9101 "b.com" 443 && k 9101 "a.com" 443 <> k 9101 "a.com" 80;
      "9160: address only", k 9160 "a.com" 443 = k 9160 "a.com" 80 && k 9160 "a.com" 443 <> k 9160 "b.com" 443;
      "9170: port only", k 9170 "a.com" 443 = k 9170 "b.com" 443 && k 9170 "a.com" 443 <> k 9170 "a.com" 80;
      "credentials", k ~auth:":1:a:1:b" 9150 "x" 1 <> k ~auth:":1:a:1:c" 9150 "x" 1;
      "clients", k ~client:"10.137.0.6" 9050 "a" 1 <> k 9050 "a" 1;
      "not a transparent key", k 9050 "a" 443 <> "10.137.0.5/443";
      "flags", Socks.begin_flags (l 9050) = 0 && Socks.begin_flags (l 9100) = 1 && Socks.begin_flags (l 9150) = 5;
      "keep-alive on 9150 only", List.for_all (fun x -> x.Socks.keep_alive = (x.Socks.lport = 9150)) Socks.listeners;
      "keep-alive needs credentials", Socks.has_credentials ":1:a:0:" && not (Socks.has_credentials "" || Socks.has_credentials ":0::0:");
      "60 ports", List.length Socks.listeners = 60 ]
  in
  let bad = List.filter (fun (_, ok) -> not ok) rules in
  check "socks_keys" (bad = []) "%d rules; broken: %s" (List.length rules) (String.concat ", " (List.map fst bad))

(* An HTTP request on a SOCKS port (2026-12-17). Whonix's uwt wrappers
   probe the gateway's SOCKS port with `curl http://127.0.0.1:9050/` and
   use the proxy only if that gets an HTTP answer. C tor's parse_socks
   answers a first octet G, H, P or C with this page and its NUL
   (proto_socks.c, SOCKS_PROXY_IS_NOT_AN_HTTP_PROXY_MSG, replylen = strlen
   + 1), then flushes and closes; any other unknown octet gets nothing.
   Written out here fragment by fragment as in the C source, and checked
   against the MD5 of the bytes taken from tor's proto_socks.c (main). *)
let c_tor_501 =
  String.concat ""
    [ "HTTP/1.0 501 Tor is not an HTTP Proxy\r\n";
      "Content-Type: text/html; charset=iso-8859-1\r\n\r\n";
      "<html>\n";
      "<head>\n";
      "<title>This is a SOCKS Proxy, Not An HTTP Proxy</title>\n";
      "</head>\n";
      "<body>\n";
      "<h1>This is a SOCKS proxy, not an HTTP proxy.</h1>\n";
      "<p>\n";
      "It appears you have configured your web browser to use this Tor port as\n";
      "an HTTP proxy.\n";
      "</p>\n";
      "<p>\n";
      "This is not correct: This port is configured as a SOCKS proxy, not\n";
      "an HTTP proxy. If you need an HTTP proxy tunnel, use the HTTPTunnelPort\n";
      "configuration option in place of, or in addition to, SOCKSPort.\n";
      "Please configure your client accordingly.\n";
      "</p>\n";
      "<p>\n";
      "See <a href=\"https://www.torproject.org/documentation.html\">";
      "https://www.torproject.org/documentation.html</a> for more ";
      "information.\n";
      "</p>\n";
      "</body>\n";
      "</html>\n";
      "\000" ]

let c_tor_501_md5 = "5a6a5c47496931bccc9605af55a1263f"

(* Socks.handshake on [input], delivered [chunk] bytes per read: what it
   wrote, and how it ended *)
let handshake_on ?(chunk = max_int) input =
  let rest = ref input and written = Buffer.create 64 in
  let read () =
    if !rest = "" then Lwt.return_none
    else begin
      let n = min chunk (String.length !rest) in
      let c = String.sub !rest 0 n in
      rest := String.sub !rest n (String.length !rest - n);
      Lwt.return_some (Cstruct.of_string c)
    end
  in
  let write s = Buffer.add_string written s; Lwt.return_unit in
  let r = Lwt_main.run (Lwt.catch (fun () -> Lwt.map Result.ok (Socks.handshake ~read ~write)) (fun e -> Lwt.return (Error e))) in
  (Buffer.contents written, r)

(* the same, the outcome as one line (Compat) *)
let shown ?chunk input =
  let w, r = handshake_on ?chunk input in
  (w, match r with Ok r -> Ok (Compat.show_request r) | Error e -> Error (Compat.show_error e))

let socks_http () =
  let http =
    [ "GET / HTTP/1.1\r\nHost: 127.0.0.1:9050\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n";
      "HEAD / HTTP/1.1\r\nHost: 127.0.0.1:9050\r\n\r\n"; "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
      "PUT /x HTTP/1.1\r\n\r\n"; "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n" ]
  in
  let answered s =
    let w1, r1 = handshake_on s and w2, r2 = handshake_on ~chunk:1 s in
    w1 = c_tor_501 && w2 = c_tor_501 && Result.is_error r1 && Result.is_error r2
  in
  let silent s = match handshake_on s with "", Error _ -> true | _ -> false in
  let req = "\005\001\000\003\011example.com\001\187" in
  let rules =
    [ "the expected bytes are C's", Digest.to_hex (Digest.string c_tor_501) = c_tor_501_md5 && String.length c_tor_501 = 730;
      "GET, HEAD, POST, PUT, CONNECT: C's page and its NUL, then the handshake fails", List.for_all answered http;
      "other first octets: nothing written", List.for_all silent [ "XYZ / HTTP/1.1\r\n\r\n"; "get / HTTP/1.1\r\n\r\n"; "\022\003\001\002\000" ];
      "one byte, then EOF: nothing written (C decides on two)", silent "G";
      "SOCKS5, no auth: as before",
        shown ("\005\001\000" ^ req ^ "data") = ("\005\000", Ok "CONNECT auth=\"\" host=\"example.com\" port=443 leftover=\"data\"");
      "SOCKS5, user/pass: as before",
        shown ("\005\001\002" ^ "\001\001u\001p" ^ req) = ("\005\002\001\000", Ok "CONNECT auth=\":1:u:1:p\" host=\"example.com\" port=443 leftover=\"\"");
      "SOCKS5 byte by byte: as before",
        shown ~chunk:1 ("\005\001\000" ^ req) = ("\005\000", Ok "CONNECT auth=\"\" host=\"example.com\" port=443 leftover=\"\"") ]
  in
  let bad = List.filter (fun (_, ok) -> not ok) rules in
  let w, _ = handshake_on (List.hd http) in
  check "socks_http" (bad = []) "%d rules; broken: %s (a GET got %d bytes: %S...)" (List.length rules)
    (String.concat ", " (List.map fst bad)) (String.length w) (String.sub w 0 (min 40 (String.length w)))

(* The same through the terminating stack: a client that sends an HTTP GET
   to gw:9050 gets the whole page, then a FIN, never a reset; once the
   client has closed too, the flow and the connection are gone. Another
   unknown first octet gets no data and a reset, as before. *)
let socks_http_flow () =
  let t = Raw.create () in
  let p = 36100 in
  if not (Raw.handshake t ~sport:p) then failwith "handshake";
  Raw.settle 0.1;
  let isn = Raw.isn t p in
  let req = "GET / HTTP/1.1\r\nHost: 127.0.0.1:9050\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n" in
  Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req;
  Raw.settle 0.3;
  let off (o : Raw.out) = Int32.to_int (Int32.sub o.seq isn) - 1 in
  (* the bytes in sequence order, each offset once *)
  let data =
    let b = Bytes.make 4096 '\255' and hi = ref 0 in
    List.iter
      (fun (o : Raw.out) ->
        if o.data <> "" && off o >= 0 && off o + String.length o.data <= 4096 then begin
          Bytes.blit_string o.data 0 b (off o) (String.length o.data);
          hi := max !hi (off o + String.length o.data)
        end)
      (Raw.outs t p);
    Bytes.sub_string b 0 !hi
  in
  let fin = List.find_opt (fun (o : Raw.out) -> o.flags land Raw.fin <> 0) (Raw.outs t p) in
  let fin_at = match fin with Some o -> off o | None -> -1 in
  (* the client takes it all, and closes *)
  Raw.seg t ~sport:p ~seq:(Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length req)))
    ~ack:(Int32.add isn (Int32.of_int (String.length data + 2))) ~flags:(Raw.ack lor Raw.fin) "";
  Raw.settle 3.5 (* past TIME_WAIT *);
  let reset = Raw.any t p (fun o -> o.flags land Raw.rst <> 0) in
  let flows = t.ctx.n_flows and conns = Raw.channels t in
  (* 'X': no data, a reset *)
  let q = 36101 in
  ignore (Raw.handshake t ~sport:q);
  Raw.settle 0.1;
  Raw.seg t ~sport:q ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t q)) ~flags:(Raw.ack lor Raw.psh) "XYZ / HTTP/1.1\r\n\r\n";
  Raw.settle 0.3;
  let x_data = Raw.any t q (fun o -> o.data <> "") and x_reset = Raw.any t q (fun o -> o.flags land Raw.rst <> 0) in
  check "socks_http_flow"
    (data = c_tor_501 && fin_at = String.length c_tor_501 && (not reset) && flows = 0 && conns = 0 && (not x_data) && x_reset)
    "HTTP GET to gw:9050: %d bytes back (C's page and NUL: %b), FIN at offset %d, reset %b; the client closes too: %d flows, %d connections left; 'X' first: data %b, reset %b"
    (String.length data) (data = c_tor_501) fin_at reset flows conns x_data x_reset

(* ---------- SOCKS RESOLVE and RESOLVE_PTR, and the FIN after an error
   reply (2026-12-17) ----------

   C tor answers Tor's SOCKS extensions RESOLVE (F0) and RESOLVE_PTR (F1)
   (torsocks resolves every host name with them), and closes the
   connection after any SOCKS error reply with a flushed FIN
   (connection_mark_unattached_ap -> connection_mark_and_flush). The bytes
   below are C's: proto_socks.c for the handshake, connection_edge.c's
   connection_ap_handshake_socks_resolved for the answers. *)

let v4_reply a = "\005\000\000\001" ^ Ipaddr.V4.to_octets (Ipaddr.V4.of_string_exn a) ^ "\000\000"
let v6_reply a = "\005\000\000\004" ^ Ipaddr.V6.to_octets (Ipaddr.V6.of_string_exn a) ^ "\000\000"
let name_reply n = Printf.sprintf "\005\000\000\003%c%s\000\000" (Char.chr (String.length n)) n
let unreachable = "\005\004\000\000\000\000\000\000\000\000" (* ATYP 0 too *)
let c_socks_timeout = 120. (* C tor's SocksTimeout *)
let c_error code = Printf.sprintf "\005%c\000\001\000\000\000\000\000\000" (Char.chr code)

(* a SOCKS5 request: command, address (ATYP and bytes), port *)
let socks_req ?(port = 42) cmd atyp addr =
  let a = match atyp with 3 -> String.make 1 (Char.chr (String.length addr)) ^ addr | _ -> addr in
  Printf.sprintf "\005%c\000%c%s%c%c" (Char.chr cmd) (Char.chr atyp) a (Char.chr (port lsr 8)) (Char.chr (port land 255))

let v4b a = Ipaddr.V4.to_octets (Ipaddr.V4.of_string_exn a)
let v6b a = Ipaddr.V6.to_octets (Ipaddr.V6.of_string_exn a)

(* IP literals as C tor's lib/net/inaddr.c reads them (tor_inet_pton,
   tor_inet_aton) and lib/net/address.c's tor_addr_parse. The expected
   values are C's own unit tests, src/test/test_addr.c at tor 7102877
   (test_addr_ip6_helpers: test_pton6_same, test_ntop6_reduces,
   test_pton6_bad; test_addr_octal; test_addr_parse), except the rows
   marked "traced", worked out by hand from inaddr.c. *)

(* an address written out in full, 8 groups of 4 hex digits: the
   reference the parser's answer is compared with *)
let full_v6 s =
  match List.map (fun g -> int_of_string ("0x" ^ g)) (String.split_on_char ':' s) with
  | [ a; b; c; d; e; f; g; h ] -> Ipaddr.V6.make a b c d e f g h
  | _ -> invalid_arg "full_v6"

let pton6_same =
  [ ("0102:0304:0506:0708:090A:0B0C:0D0E:0F10", "0102:0304:0506:0708:090A:0B0C:0D0E:0F10");
    ("0102:0304:0506:0708:090A:0B0C:13.14.15.16", "0102:0304:0506:0708:090A:0B0C:0D0E:0F10");
    ("1:99:BEEF:0:0123:FFFF:1:1", "0001:0099:BEEF:0000:0123:FFFF:0001:0001");
    ("::9:c0a8:1:1", "0000:0000:0000:0000:0009:C0A8:0001:0001");
    ("::9:c0a8:0.1.0.1", "0000:0000:0000:0000:0009:C0A8:0001:0001");
    ("fe80::202:1111:1:1", "fe80:0000:0000:0000:0202:1111:0001:0001");
    ("1000:1:0:7::", "1000:0001:0000:0007:0000:0000:0000:0000");
    ("0:0:0:0:0:0:0:0", "0000:0000:0000:0000:0000:0000:0000:0000"); ("::", "0000:0000:0000:0000:0000:0000:0000:0000");
    ("1:99:beef:6:123:ffff:1:1", "0001:0099:BEEF:0006:0123:FFFF:0001:0001");
    ("0:0:0:0:0:ffff:c0a8:0101", "0000:0000:0000:0000:0000:ffff:c0a8:0101");
    ("::ffff:192.168.1.1", "0000:0000:0000:0000:0000:ffff:c0a8:0101");
    ("::192.168.1.1", "0000:0000:0000:0000:0000:0000:c0a8:0101");
    ("002:0:0000:0:3::4", "0002:0000:0000:0000:0003:0000:0000:0004"); ("2::3:0:0:4", "0002:0000:0000:0000:0003:0000:0000:0004");
    ("0:0::1:0:3", "0000:0000:0000:0000:0000:0001:0000:0003"); ("::1:0:3", "0000:0000:0000:0000:0000:0001:0000:0003");
    ("008:0::0", "0008:0000:0000:0000:0000:0000:0000:0000"); ("8::", "0008:0000:0000:0000:0000:0000:0000:0000");
    ("0:0:0:0:0:ffff::1", "0000:0000:0000:0000:0000:ffff:0000:0001"); ("::ffff:0.0.0.1", "0000:0000:0000:0000:0000:ffff:0000:0001");
    ("abcd:0:0:0:0:0:7f00::", "abcd:0000:0000:0000:0000:0000:7f00:0000"); ("abcd::7f00:0", "abcd:0000:0000:0000:0000:0000:7f00:0000");
    ("2001::1234", "2001:0000:0000:0000:0000:0000:0000:1234"); ("::ffff:192.168.1.2", "0000:0000:0000:0000:0000:ffff:c0a8:0102");
    ("11:22:33:44:55:66:1.2.3.4", "0011:0022:0033:0044:0055:0066:0102:0304");
    ("11:22::33:44:1.2.3.4", "0011:0022:0000:0000:0033:0044:0102:0304");
    ("123:45:6789::5005:11", "0123:0045:6789:0000:0000:0000:5005:0011"); ("2000::1337", "2000:0000:0000:0000:0000:0000:0000:1337");
    ("11:22::88:99", "0011:0022:0000:0000:0000:0000:0088:0099") ]

let pton6_bad =
  [ "foobar."; "-1::"; "00001::"; "10000::"; "::10000"; "55555::"; "9:-60::"; "9:+60::"; "9|60::"; "0x60::"; "::0x60";
    "9:0x60::"; "1:2:33333:4:0002:3::"; "1:2:3333:4:fish:3::"; "1:2:3:4:5:6:7:8:9"; "1:2:3:4:5:6:7";
    "1:2:3:4:5:6:1.2.3.4.5"; "1:2:3:4:5:6:1.2.3"; "::1.2.3"; "::1.2.3.4.5"; "::ffff:0xff.0.0.0"; "::ffff:ff.0.0.0";
    "::ffff:256.0.0.0"; "::ffff:-1.0.0.0"; "99"; ""; "."; ":"; "1::2::3:4"; "a:::b:c"; ":::a:b:c"; "a:b:c:::"; "1.2.3.4";
    ":1.2.3.4"; ".2.3.4"; "0xfoo"; "0x88"; "0xyxxy"; "0XFOO"; "0X88"; "0XYXXY"; "0x"; "0X"; "2000::1a00::1000:fc098" ]

(* traced: the review's spellings and the edges of each rule in inaddr.c *)
let traced_v6_same =
  [ ("::ffff:01.2.3.4", "0000:0000:0000:0000:0000:ffff:0102:0304"); ("::ffff:1.2.3.004", "0000:0000:0000:0000:0000:ffff:0102:0304");
    ("::ffff:001.002.003.004", "0000:0000:0000:0000:0000:ffff:0102:0304");
    ("1::", "0001:0000:0000:0000:0000:0000:0000:0000"); ("1:2:3:4:5:6:7::", "0001:0002:0003:0004:0005:0006:0007:0000");
    ("::1:2:3:4:5:6:7", "0000:0001:0002:0003:0004:0005:0006:0007"); ("1:2:3:4:5::1.2.3.4", "0001:0002:0003:0004:0005:0000:0102:0304");
    ("FFFF::Ab:cD", "ffff:0000:0000:0000:0000:0000:00ab:00cd") ]

let traced_v6_bad =
  [ "1::00001"; "::ffff:1.2.3.0004"; "::ffff:1234.2.3.4"; ":::"; "1:"; "1::2:"; "1:2:3:4:5:6:7:8::"; "::1:2:3:4:5:6:7:8";
    "1:2:3:4:5:6:7:1.2.3.4"; "::ffff:1.2.3.4:5"; "::ffff:1.2.3.4 "; " ::1"; "::1%eth0"; "[::1]"; "::ffff:a.2.3.4" ]

let aton_good = [ "0.1.2.3"; "1.0.2.3"; "1.2.3.0"; "176.192.208.224"; "18.0.0.1"; "1.2.3.4"; "255.255.255.255" ]

(* test_addr_octal, test_addr_parse ("192.0.1"); traced: the rest *)
let aton_bad = [ "01.1.2.3"; "1.02.3.4"; "1.2.3.04"; "192.0.1"; "1.2.3.256"; "1.2.3.4."; "1.2.3.4.5"; "0001.2.3.4"; " 1.2.3.4"; "1.2.3.-4"; "+1.2.3.4"; "" ]

(* test_addr_parse: TEST_ADDR_PARSE_XFAIL_MALFORMED and TEST_HOSTNAME *)
let addr_parse_bad =
  [ ""; "[192.0.2.1]"; "[192.0.2.3]:12345"; "[11:22::33:44"; "11:22::33:44]"; ":11:22::33:44"; "11:22::33:44:"; "[::1]:";
    "localhost:"; "192.0.2.2:66666"; "[::1]:77777"; "::1:88888"; "localhost:99999"; "192.0.2.2:-1"; "[::1]:-2"; "::1:-3";
    "localhost:-4"; "192.0.2.2:1 bad"; "192.0.2.2:bad-port"; "[::1]:bad-port-1"; "::1:1-bad-port"; "localhost:1-bad-port";
    "definitely invalid"; "localhost"; "torproject.org"; "11:22:33:44:55:66:77:88:1.2.3.4"; "11:22::33:44:12345";
    "11:22:33:44:55:66:77:88:99"; "192.0.1"; "::1:12345" ]

let literal_rules () =
  let v6 = Option.map Ipaddr.V6.to_octets in
  let same (a, full) = v6 (Socks.ipv6_literal a) = Some (Ipaddr.V6.to_octets (full_v6 full)) in
  let none f l = List.filter (fun a -> f a <> None) l in
  let wrong l = List.map fst (List.filter (fun x -> not (same x)) l) in
  (* what Socks.handshake writes for an ATYP 4 address, read back *)
  let rnd = Random.State.make [| 7102877 |] in
  let word () = match Random.State.int rnd 4 with 0 | 1 -> 0 | 2 -> 1 + Random.State.int rnd 9 | _ -> Random.State.int rnd 0x10000 in
  let fixed =
    List.map full_v6
      [ "0000:0000:0000:0000:0000:0000:0000:0000"; "0000:0000:0000:0000:0000:0000:0000:0001"; "0001:0000:0000:0000:0000:0000:0000:0000";
        "0000:0000:0000:0000:0000:ffff:0102:0304"; "0000:0000:0000:0000:0000:0000:0102:0304"; "0000:0001:0001:0001:0001:0001:0001:0001";
        "0001:0001:0001:0000:0001:0001:0001:0001"; "0001:0001:0001:0001:0001:0001:0001:0000"; "0000:0000:0000:0000:ffff:0000:0102:0304";
        "0064:ff9b:0000:0000:0000:0000:0102:0304"; "fe80:0000:0000:0000:0000:0000:0000:0001" ]
  in
  let randoms = List.init 3000 (fun _ -> Ipaddr.V6.make (word ()) (word ()) (word ()) (word ()) (word ()) (word ()) (word ()) (word ())) in
  let round_trip = List.filter (fun a -> Socks.ipv6_literal (Ipaddr.V6.to_string a) <> Some a) (fixed @ randoms) in
  let show l = if l = [] then "" else " [" ^ String.concat " " (List.map (Printf.sprintf "%S") l) ^ "]" in
  [ ("tor_inet_pton(AF_INET6), test_addr.c's good spellings: the same 16 bytes" ^ show (wrong pton6_same), wrong pton6_same = []);
    ("tor_inet_pton(AF_INET6), test_addr.c's bad spellings: refused" ^ show (none Socks.ipv6_literal pton6_bad), none Socks.ipv6_literal pton6_bad = []);
    ("traced: '::ffff:01.2.3.4' and other good spellings: the same 16 bytes" ^ show (wrong traced_v6_same), wrong traced_v6_same = []);
    ("traced: '1::00001' and other bad spellings: refused" ^ show (none Socks.ipv6_literal traced_v6_bad), none Socks.ipv6_literal traced_v6_bad = []);
    ("tor_inet_aton, test_addr.c (octal, test_addr_parse): good ones read",
      List.for_all (fun a -> Option.map Ipaddr.V4.to_string (Socks.ipv4_literal a) = Some a) aton_good);
    ("tor_inet_aton: leading zeros, short quads and the rest refused" ^ show (none Socks.ipv4_literal aton_bad), none Socks.ipv4_literal aton_bad = []);
    ("tor_addr_parse, test_addr_parse's malformed addresses and host names: no address" ^ show (none Socks.addr_parse addr_parse_bad),
      none Socks.addr_parse addr_parse_bad = []);
    ("tor_addr_parse: brackets for IPv6 only, IPv6 with or without them",
      Socks.addr_parse "[11:22::88:99]" = Some (Ipaddr.V6 (full_v6 "0011:0022:0000:0000:0000:0000:0088:0099"))
      && Socks.addr_parse "[::ffff:01.2.3.4]" = Some (Ipaddr.V6 (full_v6 "0000:0000:0000:0000:0000:ffff:0102:0304"))
      && Socks.addr_parse "18.0.0.1" = Some (Ipaddr.V4 (Ipaddr.V4.make 18 0 0 1)) && Socks.addr_parse "[00001::]" = None);
    ("string_is_valid_dest: '[1.2.3.4]' and '::ffff:01.2.3.4' yes, '00001::' and '[1::00001]' no",
      Socks.valid_dest "[1.2.3.4]" && Socks.valid_dest "::ffff:01.2.3.4" && Socks.valid_dest "[::ffff:01.2.3.4]"
      && (not (Socks.valid_dest "00001::")) && not (Socks.valid_dest "[1::00001]"));
    (Printf.sprintf "an ATYP 4 address as the handshake writes it (Ipaddr.V6.to_string) reads back the same, %d addresses%s"
       (List.length fixed + List.length randoms) (show (List.map Ipaddr.V6.to_string round_trip)), round_trip = []) ]

(* the handshake alone, as C parses it: what it wrote, how it ended *)
let socks_resolve_parse () =
  let ok = "\005\001\000" and nul = "\005\000" in
  let user = "torsocks-4242:1734430000" in
  let up = Printf.sprintf "\001%c%s\0010" (Char.chr (String.length user)) user in
  let reply_err = "error reply written, then a FIN" in
  let rules =
    [ "RESOLVE, ATYP 3 name: kept as sent, port as sent",
        shown (ok ^ socks_req 0xF0 3 "www.Example.COM") = (nul, Ok "RESOLVE auth=\"\" host=\"www.Example.COM\" port=42 leftover=\"\"");
      "RESOLVE after torsocks' user/pass (IsolatePID)",
        shown ("\005\001\002" ^ up ^ socks_req 0xF0 3 "example.com")
        = ("\005\002\001\000", Ok (Printf.sprintf "RESOLVE auth=\":%d:%s:1:0\" host=\"example.com\" port=42 leftover=\"\"" (String.length user) user));
      "RESOLVE byte by byte", shown ~chunk:1 (ok ^ socks_req 0xF0 3 "example.com") = (nul, Ok "RESOLVE auth=\"\" host=\"example.com\" port=42 leftover=\"\"");
      "RESOLVE, ATYP 1", shown (ok ^ socks_req 0xF0 1 (v4b "192.0.2.7")) = (nul, Ok "RESOLVE auth=\"\" host=\"192.0.2.7\" port=42 leftover=\"\"");
      "RESOLVE, ATYP 4: bracketed", shown (ok ^ socks_req 0xF0 4 (v6b "2001:db8::1")) = (nul, Ok "RESOLVE auth=\"\" host=\"[2001:db8::1]\" port=42 leftover=\"\"");
      "RESOLVE, a name with a NUL: cut there (C keeps a C string)",
        shown (ok ^ socks_req 0xF0 3 "example.com\000evil") = (nul, Ok "RESOLVE auth=\"\" host=\"example.com\" port=42 leftover=\"\"");
      "RESOLVE_PTR, ATYP 1", shown (ok ^ socks_req 0xF1 1 (v4b "1.2.3.4")) = (nul, Ok "RESOLVE_PTR auth=\"\" host=\"1.2.3.4\" port=42 leftover=\"\"");
      "RESOLVE_PTR, ATYP 4", shown (ok ^ socks_req 0xF1 4 (v6b "2001:db8::1")) = (nul, Ok "RESOLVE_PTR auth=\"\" host=\"[2001:db8::1]\" port=42 leftover=\"\"");
      "RESOLVE_PTR, ATYP 3 holding an address", shown (ok ^ socks_req 0xF1 3 "1.2.3.4") = (nul, Ok "RESOLVE_PTR auth=\"\" host=\"1.2.3.4\" port=42 leftover=\"\"");
      "RESOLVE_PTR of a name: 05 08", shown (ok ^ socks_req 0xF1 3 "4.3.2.1.in-addr.arpa") = (nul ^ c_error 8, Error reply_err);
      "RESOLVE of a malformed name: 05 01",
        List.for_all (fun n -> shown (ok ^ socks_req 0xF0 3 n) = (nul ^ c_error 1, Error reply_err)) [ "has space.example"; "-x.example"; "_x.example"; "a..b"; ""; "\000x" ];
      "BIND and UDP ASSOCIATE: 05 07", List.for_all (fun c -> shown (ok ^ socks_req c 1 (v4b "1.2.3.4")) = (nul ^ c_error 7, Error reply_err)) [ 2; 3 ];
      "05 07 only once the whole request is in (C judges it whole)", fst (shown (ok ^ "\005\002\000\001\001\002\003")) = nul;
      "an unknown command: 05 01 at once", shown (ok ^ "\005\009") = (nul ^ c_error 1, Error reply_err);
      "reserved octet not 0, or an unknown address type: 05 01",
        shown (ok ^ "\005\240\001\003") = (nul ^ c_error 1, Error reply_err) && shown (ok ^ "\005\240\000\005") = (nul ^ c_error 1, Error reply_err);
      "a request whose version is not 5: 05 01", shown (ok ^ "\006\001\000\001") = (nul ^ c_error 1, Error reply_err);
      "no method C takes: 05 FF, then a FIN", shown "\005\001\001" = ("\005\255", Error reply_err);
      "an empty method list: nothing written, then a FIN", shown "\005\000" = ("", Error reply_err);
      "CONNECT: as before", shown (ok ^ socks_req ~port:443 1 3 "example.com") = (nul, Ok "CONNECT auth=\"\" host=\"example.com\" port=443 leftover=\"\"");
      "RESOLVE of '00001::' (ATYP 3): 05 01, as C (a group of five hex digits is no address)",
        shown (ok ^ socks_req 0xF0 3 "00001::") = (nul ^ c_error 1, Error reply_err);
      "RESOLVE_PTR of '1::00001': 05 08, as C", shown (ok ^ socks_req 0xF1 3 "1::00001") = (nul ^ c_error 8, Error reply_err);
      "RESOLVE of '::ffff:01.2.3.4' and RESOLVE_PTR of '[::ffff:01.2.3.4]': taken, as C",
        shown (ok ^ socks_req 0xF0 3 "::ffff:01.2.3.4") = (nul, Ok "RESOLVE auth=\"\" host=\"::ffff:01.2.3.4\" port=42 leftover=\"\"")
        && shown (ok ^ socks_req 0xF1 3 "[::ffff:01.2.3.4]") = (nul, Ok "RESOLVE_PTR auth=\"\" host=\"[::ffff:01.2.3.4]\" port=42 leftover=\"\"") ]
    @ literal_rules ()
  in
  let bad = List.filter (fun (_, ok) -> not ok) rules in
  let w, r = shown (ok ^ socks_req 0xF0 3 "example.com") in
  check "socks_resolve_parse" (bad = []) "%d rules; broken: %s (a RESOLVE: wrote %S, %s)" (List.length rules)
    (String.concat ", " (List.map fst bad)) w (match r with Ok s | Error s -> s)

(* The server's bytes to [sport] in sequence order, where its FIN came (an
   offset into them, -1 for none), and whether it sent a reset *)
let server_side (t : Raw.t) sport =
  let isn = Raw.isn t sport in
  let off (o : Raw.out) = Int32.to_int (Int32.sub o.seq isn) - 1 in
  let b = Bytes.make 4096 '\255' and hi = ref 0 in
  List.iter
    (fun (o : Raw.out) ->
      if o.data <> "" && off o >= 0 && off o + String.length o.data <= 4096 then begin
        Bytes.blit_string o.data 0 b (off o) (String.length o.data);
        hi := max !hi (off o + String.length o.data)
      end)
    (Raw.outs t sport);
  let fin =
    match List.find_opt (fun (o : Raw.out) -> o.flags land Raw.fin <> 0) (Raw.outs t sport) with
    | Some o -> off o + String.length o.data
    | None -> -1
  in
  (Bytes.sub_string b 0 !hi, fin, Raw.any t sport (fun o -> o.flags land Raw.rst <> 0))

(* A SOCKS client on raw segments to port t.dport: each message once the
   server has sent the bytes the one before asked for, then a wait (at
   most [secs] of code time) for the server to end the connection; then
   the client takes it all and closes (also without the server's FIN if
   [close]). *)
let socks_raw ?(secs = 5.) ?(close = false) (t : Raw.t) ~sport msgs =
  if not (Raw.handshake t ~sport) then failwith "handshake";
  let isn = Raw.isn t sport in
  let sent = ref 1 in
  let received () = let d, _, _ = server_side t sport in String.length d in
  let send d =
    Raw.seg t ~sport ~seq:(Int32.add Raw.c0 (Int32.of_int !sent)) ~ack:(Int32.add isn (Int32.of_int (1 + received ())))
      ~flags:(Raw.ack lor Raw.psh) d;
    sent := !sent + String.length d
  in
  let got = ref 0 in
  List.iter
    (fun (m, want) ->
      send m;
      got := !got + want;
      let rec loop k = if received () < !got && k > 0 then (Raw.settle 0.05; loop (k - 1)) in
      loop 100)
    msgs;
  let until = Unix.gettimeofday () +. (secs /. Mock.scale ()) +. 1. in
  let rec loop () =
    let _, fin, rst = server_side t sport in
    if fin < 0 && (not rst) && Unix.gettimeofday () < until then (Raw.settle 0.05; loop ())
  in
  loop ();
  let r = server_side t sport in
  let data, fin, _ = r in
  if fin >= 0 || close then begin
    Raw.seg t ~sport ~seq:(Int32.add Raw.c0 (Int32.of_int !sent))
      ~ack:(Int32.add isn (Int32.of_int (String.length data + if fin >= 0 then 2 else 1)))
      ~flags:(Raw.ack lor Raw.fin) "";
    Raw.settle 0.05
  end;
  r

let hello_no_auth = ("\005\001\000", 2)

(* exactly [expect], then a FIN, no reset *)
let replied_then_fin expect (data, fin, rst) = data = expect && fin = String.length expect && not rst

let show_side (data, fin, rst) = Printf.sprintf "%S, FIN at %d, reset %b" data fin rst

(* RESOLVE and RESOLVE_PTR through the terminating stack, Tor on the mock
   network, the exit answering from [answers] *)
let socks_resolve () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let both = Mock.rr 4 (v4b "93.184.215.14") 60 ^ Mock.rr 6 (v6b "2606:2800:21f:cb07:6820:80da:af6b:8b2c") 60 in
  let answers =
    [ ("www.example.com", both); ("v6only.example", Mock.rr 6 (v6b "2001:db8:1::5") 30);
      ("4.3.2.1.in-addr.arpa", Mock.rr 0 "one.example" 300);
      ("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", Mock.rr 0 "six.example" 300);
      ("a.example", Mock.rr 4 (v4b "93.184.215.14") 60); ("data.example", Mock.rr 4 (v4b "93.184.215.14") 60) ]
  in
  r.on_resolve <- (fun ~circ:_ ~name -> match List.assoc_opt name answers with Some b -> `Resolved b | None -> `Silent);
  let n = ref 0 in
  let via ?(dport = 9050) ?(pre = [ hello_no_auth ]) req =
    t.dport <- dport;
    incr n;
    let before = List.length r.resolves in
    let side = socks_raw t ~sport:(41000 + !n) (pre @ [ (req, 1) ]) in
    let pre_bytes = String.concat "" (List.map (fun (m, _) -> if m = "\005\001\000" then "\005\000" else if m = "\005\001\002" then "\005\002" else "\001\000") pre) in
    let data, fin, rst = side in
    let ours = if String.length data >= String.length pre_bytes && String.sub data 0 (String.length pre_bytes) = pre_bytes then
        (String.sub data (String.length pre_bytes) (String.length data - String.length pre_bytes), fin - String.length pre_bytes, rst)
      else side in
    (ours, List.filteri (fun i _ -> i < List.length r.resolves - before) r.resolves)
  in
  let names l = List.map (fun (_, b) -> b) l in
  let v4, v4_cells = via (socks_req 0xF0 3 "www.Example.com") in
  let v6pref, _ = via ~dport:9150 (socks_req 0xF0 3 "www.example.com") in
  let v4on9100, _ = via ~dport:9100 (socks_req 0xF0 3 "www.example.com") in
  let v6only, _ = via (socks_req 0xF0 3 "v6only.example") in
  let ptr4, ptr4_cells = via (socks_req 0xF1 1 (v4b "1.2.3.4")) in
  let ptr6, ptr6_cells = via (socks_req 0xF1 4 (v6b "2001:db8::1")) in
  let lit, lit_cells = via (socks_req 0xF0 3 "127.0.0.1") in
  let lit6, _ = via (socks_req 0xF0 4 (v6b "2001:db8::7")) in
  (* spellings Ipaddr and C tor's tor_inet_pton read differently *)
  let lit_mapped, lit_mapped_cells = via (socks_req 0xF0 3 "::ffff:01.2.3.4") in
  let lit_long, lit_long_cells = via (socks_req 0xF0 3 "00001::") in
  (* an exit that sends DATA on the RESOLVE stream before its RESOLVED: its
     circuit is closed (C tor drops the cell); nothing is kept for anyone
     (the counters are process-wide: compared before and after) *)
  let held () = (!T.Circuit.queued_total, Hashtbl.length T.Circuit.backlog, Hashtbl.length T.Circuit.queued_by) in
  let held0 = held () in
  r.resolve_data <- 3;
  let dat, dat_cells = via (socks_req 0xF0 3 "data.example") in
  r.resolve_data <- 0;
  let held1 = held () in
  let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion" in
  let oni, oni_cells = via (socks_req 0xF0 3 onion) in
  let oni_ok =
    match oni with
    | d, _, _ when String.length d = 10 && String.sub d 0 4 = "\005\000\000\001" ->
        let ip = Ipaddr.V4.of_octets_exn (String.sub d 4 4) in
        Ipaddr.V4.Prefix.mem ip Term.Automap.prefix && Term.Automap.lookup t.ctx.automap ~client:Raw.cli_ip ip = Some onion
    | _ -> false
  in
  (* torsocks on 9050: a RESOLVE, then the CONNECT, the same credentials *)
  let up = "\001\001u\001p" in
  let creds = [ ("\005\001\002", 2); (up, 2) ] in
  let iso_res, iso_cells = via ~pre:creds (socks_req 0xF0 3 "a.example") in
  let begins = List.length r.begin_data in
  let ends0 = List.length r.end_reasons in
  t.dport <- 9050;
  incr n;
  let _ = socks_raw ~secs:0.5 ~close:true t ~sport:(41000 + !n) (creds @ [ (socks_req ~port:443 1 1 (v4b "93.184.215.14"), 10) ]) in
  let conn_circ = if List.length r.begin_data > begins then Some (fst (List.hd r.begin_data)) else None in
  let same_circuit = match iso_cells, conn_circ with [ (c, _) ], Some c' -> c = c' | _ -> false in
  run_wait 3.;
  (* the client acknowledges the FIN that followed: its connection is then
     gone (a closing one stays tracked until it is: Term.linger) *)
  Raw.close_peer ~fin:false t ~sport:(41000 + !n);
  run_wait 3.;
  (* the ENDs we sent since, all for the CONNECT the client closed *)
  let conn_ends = List.filteri (fun i _ -> i < List.length r.end_reasons - ends0) r.end_reasons in
  let rules =
    [ "IPv4 first (9050)", replied_then_fin (v4_reply "93.184.215.14") v4;
      "the exit asked for the lowercased name, NUL-terminated", names v4_cells = [ "www.example.com\000" ];
      "9150 (PreferIPv6): the IPv6 answer", replied_then_fin (v6_reply "2606:2800:21f:cb07:6820:80da:af6b:8b2c") v6pref;
      "9100 (IPv6Traffic): still IPv4 first", replied_then_fin (v4_reply "93.184.215.14") v4on9100;
      "only IPv6 in the answer: IPv6, on 9050 too", replied_then_fin (v6_reply "2001:db8:1::5") v6only;
      "PTR of 1.2.3.4: in-addr.arpa asked, the name back", replied_then_fin (name_reply "one.example") ptr4 && names ptr4_cells = [ "4.3.2.1.in-addr.arpa\000" ];
      "PTR of 2001:db8::1: ip6.arpa asked, the name back",
        replied_then_fin (name_reply "six.example") ptr6
        && names ptr6_cells = [ "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa\000" ];
      "an IP literal: itself, no exit asked", replied_then_fin (v4_reply "127.0.0.1") lit && lit_cells = [];
      "an IPv6 literal: itself", replied_then_fin (v6_reply "2001:db8::7") lit6;
      "'::ffff:01.2.3.4' (C's tor_inet_pton takes a leading zero in the IPv4 part): ::ffff:1.2.3.4, 22 bytes, no exit asked",
        replied_then_fin (v6_reply "::ffff:1.2.3.4") lit_mapped && lit_mapped_cells = [];
      "'00001::' (five hex digits: no address, and no host name): 05 01, no exit asked",
        replied_then_fin (c_error 1) lit_long && lit_long_cells = [];
      "DATA before RESOLVED: no answer from that circuit, nothing queued (queued_total, backlog, queued_by)",
        (not (replied_then_fin (v4_reply "93.184.215.14") dat)) && dat_cells <> [] && held1 = held0;
      "an onion name: the client's virtual address for it, no exit asked", oni_ok && oni_cells = [];
      "torsocks' RESOLVE and CONNECT share one circuit (9050, same credentials)", replied_then_fin (v4_reply "93.184.215.14") iso_res && same_circuit;
      "the CONNECT its client closed: one END to the exit, reason MISC (1), as C's client sends on its circuits",
        (match conn_ends, conn_circ with [ (c, _, 1) ], Some c' -> c = c' | _ -> false);
      "no stream slot left taken, every flow gone", T.Client.n_streams tor = 0 && t.ctx.n_flows = 0 ]
  in
  let bad = List.filter (fun (_, ok) -> not ok) rules in
  let show_held (q, b, o) = Printf.sprintf "%d bytes, %d streams, %d owners" q b o in
  check "socks_resolve" (bad = []) "%d rules; broken: %s (IPv4 RESOLVE on 9050: %s; RESOLVE cells: %d; streams %d, flows %d; DATA before RESOLVED: %s, queued %s -> %s; torsocks pair: RESOLVE on %s, CONNECT on %s, END reasons [%s]; '::ffff:01.2.3.4': %s; '00001::': %s)" (List.length rules)
    (String.concat ", " (List.map fst bad)) (show_side v4) (List.length r.resolves) (T.Client.n_streams tor) t.ctx.n_flows
    (show_side dat) (show_held held0) (show_held held1)
    (String.concat "," (List.map (fun (c, _) -> Int32.to_string c) iso_cells)) (match conn_circ with Some c -> Int32.to_string c | None -> "-")
    (String.concat "," (List.map (fun (_, _, x) -> string_of_int x) conn_ends)) (show_side lit_mapped) (show_side lit_long)

(* A RESOLVE that fails, in each way C tor knows: the same 10 bytes (REP 4,
   ATYP 0), then a FIN; the exit retried as C does; the stream slot given
   back. *)
let socks_resolve_fail () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  r.on_resolve <-
    (fun ~circ:_ ~name ->
      match name with
      | "nx.example" -> `Resolved (Mock.rr 0xF1 "Error resolving hostname" 60)
      | "busy.example" -> `Resolved (Mock.rr 0xF0 "Error resolving hostname" 60)
      | "inside.example" -> `Resolved (Mock.rr 4 (v4b "127.0.0.1") 60 ^ Mock.rr 6 (v6b "fe80::1") 60)
      | "bad.example" -> `Resolved "\004\005abcde\000\000\000\060"
      | "end.example" -> `End 2
      | "noaddr.example" -> `Resolved (Mock.rr 0 "x.example" 60)
      | "x.virtual" -> `Resolved (Mock.rr 4 (v4b "93.184.215.14") 60) (* an exit would answer it *)
      | _ -> `Silent);
  let n = ref 0 in
  let via ?secs req =
    incr n;
    let before = List.length r.resolves in
    let data, fin, rst = socks_raw ?secs t ~sport:(42000 + !n) [ hello_no_auth; (req, 1) ] in
    let strip = if String.length data >= 2 then String.sub data 2 (String.length data - 2) else data in
    ((strip, fin - 2, rst), List.length r.resolves - before)
  in
  let nx, _ = via (socks_req 0xF0 3 "nx.example") in
  let busy, _ = via (socks_req 0xF0 3 "busy.example") in
  let inside, _ = via (socks_req 0xF0 3 "inside.example") in
  let bad, _ = via (socks_req 0xF0 3 "bad.example") in
  let noaddr, _ = via (socks_req 0xF0 3 "noaddr.example") in
  let ptr_noname, _ = via (socks_req 0xF1 1 (v4b "203.0.113.5")) in
  let ended, end_tries = via (socks_req 0xF0 3 "end.example") in
  let ptr_inside, ptr_inside_cells = via (socks_req 0xF1 1 (v4b "10.1.2.3")) in
  let exit_name, exit_cells = via (socks_req 0xF0 3 "foo.exit") in
  let local, local_cells = via (socks_req 0xF0 3 "printer.local") in
  let unmapped, _ = via (socks_req 0xF0 3 "10.192.0.5") in
  (* a name in C tor's virtual range (".virtual", addressmap.c
     address_is_in_virtual_range) that nothing mapped: refused, never sent
     to an exit, for RESOLVE (05 04) and CONNECT (05 01, C's reply for
     END_STREAM_REASON_INTERNAL) alike *)
  let virt, virt_cells = via (socks_req 0xF0 3 "x.virtual") in
  let begins0 = r.begins in
  let virt_conn, _ = via (socks_req ~port:443 1 3 "Mail.Example.VIRTUAL") in
  let virt_begins = r.begins - begins0 in
  (* silent exit: retried on other circuits, given up after C's SocksTimeout *)
  t.dport <- 9050;
  incr n;
  let sport = 42000 + !n in
  let slow_before = List.length r.resolves in
  let slow_ends0 = List.length r.end_reasons in
  let held = ref (-1) in
  Lwt.async (fun () -> let* () = wait 5. in held := T.Client.n_streams tor; Lwt.return_unit);
  let slow_data, slow_fin, slow_rst = socks_raw ~secs:(c_socks_timeout +. 10.) t ~sport [ hello_no_auth; (socks_req 0xF0 3 "slow.example", 1) ] in
  let slow = (String.sub slow_data 2 (String.length slow_data - 2), slow_fin - 2, slow_rst) in
  let slow_tries = List.length r.resolves - slow_before in
  (* the ENDs we sent the silent exits, one per RESOLVE given up *)
  let slow_ends = List.map (fun (_, _, x) -> x) (List.filteri (fun i _ -> i < List.length r.end_reasons - slow_ends0) r.end_reasons) in
  (* a guard link that takes nothing (every write blocks): no circuit is
     ever built; the lookup still ends by SocksTimeout, slot given back *)
  let flow2, _ = Mock.mk_link ~stall:(ref true) () in
  let tor2 = Compat.mk_client ~chan:(Compat.mk_chan flow2) () in
  let t2 = Raw.create ~tor:(Lwt.return tor2) () in
  let held2 = ref (-1) in
  Lwt.async (fun () -> let* () = wait 5. in held2 := T.Client.n_streams tor2; Lwt.return_unit);
  let stuck_data, stuck_fin, stuck_rst = socks_raw ~secs:(c_socks_timeout +. 10.) t2 ~sport:42900 [ hello_no_auth; (socks_req 0xF0 3 "stuck.example", 1) ] in
  let stuck = ((if String.length stuck_data >= 2 then String.sub stuck_data 2 (String.length stuck_data - 2) else stuck_data), stuck_fin - 2, stuck_rst) in
  let stuck_streams = T.Client.n_streams tor2 in
  Raw.settle 0.3;
  let all_fail = List.for_all (replied_then_fin unreachable) in
  let rules =
    [ "ERROR, ERROR_TRANSIENT: 05 04 00 00..., then a FIN", all_fail [ nx; busy ];
      "only internal addresses in the answer (127.0.0.1, fe80::1): the same", replied_then_fin unreachable inside;
      "a malformed RESOLVED: the same", replied_then_fin unreachable bad;
      "no address in the answer, or no name for a PTR: the same", all_fail [ noaddr; ptr_noname ];
      "END RESOLVEFAILED: tried 3 times (MAX_RESOLVE_FAILURES), then the same", replied_then_fin unreachable ended && end_tries = 3;
      "PTR of an internal address, a .exit name, a .local name, an unmapped virtual address: the same, no exit asked",
        all_fail [ ptr_inside; exit_name; local; unmapped ] && ptr_inside_cells = 0 && exit_cells = 0 && local_cells = 0;
      "a .virtual name: RESOLVE 05 04 and CONNECT 05 01, each then a FIN, no exit asked",
        replied_then_fin unreachable virt && virt_cells = 0 && replied_then_fin (c_error 1) virt_conn && virt_begins = 0;
      "no answer: the slot held meanwhile, retried, the same after SocksTimeout", replied_then_fin unreachable slow && !held = 1 && slow_tries >= 3;
      "each RESOLVE given up: an END to its exit, reason MISC (1), as C's client sends (not TIMEOUT or DONE)",
        slow_ends <> [] && List.length slow_ends = slow_tries && List.for_all (( = ) 1) slow_ends;
      "no circuit: the same, the slot given back", replied_then_fin unreachable stuck && !held2 = 1 && stuck_streams = 0;
      "no stream slot left taken, every flow gone", T.Client.n_streams tor = 0 && t.ctx.n_flows = 0 ]
  in
  let bad_rules = List.filter (fun (_, ok) -> not ok) rules in
  check "socks_resolve_fail" (bad_rules = []) "%d rules; broken: %s (ERROR answer: %s; silent exit: %s after %d RESOLVEs, slot held %d, our END reasons [%s]; END x%d; no circuit: %s, slot held %d, then %d; .virtual: RESOLVE %s, %d cells, CONNECT %s, %d BEGINs)"
    (List.length rules) (String.concat ", " (List.map fst bad_rules)) (show_side nx) (show_side slow) slow_tries !held
    (String.concat "," (List.map string_of_int slow_ends)) end_tries
    (show_side stuck) !held2 stuck_streams (show_side virt) virt_cells (show_side virt_conn) virt_begins

(* Every SOCKS error reply arrives whole and is followed by a FIN, never a
   reset; Tor is not ready, so nothing reaches it *)
let socks_error_fin () =
  let t = Raw.create () in
  let n = ref 0 in
  let via msgs = incr n; socks_raw t ~sport:(43000 + !n) msgs in
  let bind = via [ hello_no_auth; (socks_req 2 1 (v4b "1.2.3.4"), 1) ] in
  let udp = via [ hello_no_auth; (socks_req 3 1 (v4b "0.0.0.0") ~port:0, 1) ] in
  let unknown = via [ hello_no_auth; ("\005\009\000\001", 1) ] in
  let noauth = via [ ("\005\001\001", 1) ] in
  let nomethods = via [ ("\005\000", 0) ] in
  let ptr_name = via [ hello_no_auth; (socks_req 0xF1 3 "example.com", 1) ] in
  let not_ready = via [ hello_no_auth; (socks_req 0xF0 3 "example.com", 1) ] in
  Raw.settle 0.3;
  (* each client acknowledged our FIN and sent its own: the connections
     are in TIME_WAIT (2 s), tracked until they are gone (Term.linger) *)
  run_wait 3.;
  let rules =
    [ "BIND: 05 07, then a FIN", replied_then_fin ("\005\000" ^ c_error 7) bind;
      "UDP ASSOCIATE: 05 07, then a FIN", replied_then_fin ("\005\000" ^ c_error 7) udp;
      "an unknown command: 05 01, then a FIN", replied_then_fin ("\005\000" ^ c_error 1) unknown;
      "no acceptable method: 05 FF, then a FIN", replied_then_fin "\005\255" noauth;
      "an empty method list: no reply, then a FIN (C's), no reset", replied_then_fin "" nomethods;
      "RESOLVE_PTR of a name: 05 08, then a FIN", replied_then_fin ("\005\000" ^ c_error 8) ptr_name;
      "RESOLVE while Tor is not ready: 05 04 00 00..., then a FIN", replied_then_fin ("\005\000" ^ unreachable) not_ready;
      "every flow gone", t.ctx.n_flows = 0 ]
  in
  let bad = List.filter (fun (_, ok) -> not ok) rules in
  check "socks_error_fin" (bad = []) "%d rules; broken: %s (BIND: %s; 05 FF: %s; no methods: %s)" (List.length rules) (String.concat ", " (List.map fst bad))
    (show_side bind) (show_side noauth) (show_side nomethods)


(* U2: short of memory, new connections are refused but the packets of
   existing ones get through (so they can end and free what they hold) *)
let memory_policy () =
  let short = ref false in
  let t = Raw.create ~memory:(fun () -> if !short then `Critical else `Ok) () in
  ignore (Raw.handshake t ~sport:34000);
  Raw.settle 0.1;
  short := true;
  (* a new connection: refused *)
  Raw.seg t ~sport:34001 ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "";
  Raw.settle 0.1;
  let refused = Raw.outs t 34001 = [] in
  (* the existing one still works: the greeting is answered *)
  Raw.seg t ~sport:34000 ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t 34000)) ~flags:(Raw.ack lor Raw.psh) hello;
  Raw.settle 0.3;
  let served = Raw.any t 34000 (fun o -> o.data = "\005\000") in
  check "memory_policy" (refused && served) "memory short: a new SYN refused %b; an existing connection still served %b" refused served


(* found while reading: what the stack keeps in flight for a client that
   took data quickly (so the congestion window grew) and then stops
   acknowledging, with a large advertised window *)
let tx_inflight () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 8000 (* 4 MB *);
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let p = 42000 in
  (* window scale 7: 65535 << 7, about 8 MB *)
  Raw.seg t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180\001\003\003\007" "";
  Raw.settle 0.05;
  let isn = Raw.isn t p in
  let req = "GET / HTTP/1.0\r\n\r\n" in
  let cseq = Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length req)) in
  Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req;
  let top () =
    List.fold_left (fun a (o : Raw.out) -> let e = Int32.add o.seq (Int32.of_int (String.length o.data)) in if Int32.compare e a > 0 then e else a)
      (Int32.succ isn) (Raw.outs t p)
  in
  (* acknowledge every segment, as it comes, until 1.5 MB came: each ACK
     grows the congestion window *)
  let acked = ref (Int32.succ isn) and acks = ref 0 in
  let rec ack_loop () =
    if Int32.to_int (Int32.sub !acked isn) < 1_500_000 then begin
      let ends =
        List.sort_uniq compare
          (List.filter_map
             (fun (o : Raw.out) ->
               let e = Int32.add o.seq (Int32.of_int (String.length o.data)) in
               if String.length o.data > 0 && Int32.compare e !acked > 0 then Some e else None)
             (Raw.outs t p))
      in
      List.iter (fun e -> incr acks; acked := e; Raw.seg t ~sport:p ~seq:cseq ~ack:e ~flags:Raw.ack ~win:65535 "") ends;
      Raw.settle 0.001;
      ack_loop ()
    end
  in
  ack_loop ();
  let last_ack = !acked in
  Raw.settle 1.;
  let inflight = Int32.to_int (Int32.sub (top ()) last_ack) in
  check "tx_inflight" (inflight <= Term.tx_window) "a client that took 1.5 MB, acknowledging every segment (%d ACKs), then stopped acknowledging: %d KB in flight (cap %d KB)"
    !acks (inflight / 1024) (Term.tx_window / 1024)


(* RT4/RT8: a flood of new names from one qube (all qubes behind fw-tor
   share one key): a name resolved within the TTL stays mapped, the flood
   is cut by the rate and by the full table, and an evicted address is not
   handed to another name while clients may still have it cached *)
let automap_flood () =
  let clock = ref 1000. in
  let am = Term.Automap.create ~cap:64 ~now:(fun () -> !clock) () in
  let fw = Raw.gw in
  let old_ip = Option.get (Term.Automap.map am ~client:fw "old.example") in
  clock := !clock +. 120.;
  let victim = Option.get (Term.Automap.map am ~client:fw "victim.example") in
  clock := !clock +. 10.;
  (* 2000 new names as fast as the client can send them *)
  let got = ref 0 in
  for i = 1 to 2000 do if Term.Automap.map am ~client:fw (Printf.sprintf "x%d.evil.example" i) <> None then incr got done;
  let victim_kept = Term.Automap.lookup am ~client:fw victim = Some "victim.example" in
  let old_gone = Term.Automap.lookup am ~client:fw old_ip = None in
  let old_quarantined = Term.Automap.quarantined am old_ip in
  check "automap_flood" (victim_kept && old_gone && old_quarantined && !got <= 64)
    "2000 new names in a burst: %d mapped; a name resolved 10 s before still mapped %b; one unused for 130 s evicted %b, its address quarantined %b"
    !got victim_kept old_gone old_quarantined

(* RT7: library log lines are limited too *)
let log_flood () =
  let lines = ref 0 in
  let counting = { Logs.report = (fun _ _ ~over k _ -> incr lines; over (); k ()) } in
  let clock = ref 0. in
  Logs.set_reporter (Term.rate_limited ~now:(fun () -> !clock) counting);
  let src = Logs.Src.create "dns" in
  Logs.Src.set_level src (Some Logs.Warning);
  let module L = (val Logs.src_log src : Logs.LOG) in
  for _ = 1 to 1000 do L.warn (fun m -> m "truncated packet") done;
  let first = !lines in
  clock := 61.;
  L.warn (fun m -> m "later");
  check "log_flood" (first <= 30 && !lines <= first + 2) "1000 warnings from one source in a minute: %d printed; a minute later %d more (with the count of the suppressed)"
    first (!lines - first)

(* RT9: a wall clock stepped back does not stop new connections *)
let clock_step () =
  let wall = ref 1_000_000. and mono = ref 0. in
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(fst (Lwt.wait ())) ~now:(fun () -> !wall) ~mono:(fun () -> !mono) ~sleep:Mock.sleep () in
  for _ = 1 to 50 do ignore (Term.admit_syn ctx ~cli:Raw.cli_ip) done;
  wall := !wall -. 3600.;
  mono := !mono +. 1.;
  let ok = Term.admit_syn ctx ~cli:Raw.cli_ip in
  check "clock_step" ok "the wall clock stepped back an hour: a new connection admitted %b" ok


(* dom0 status notices: core-tor's rule (liteqube-tor-monitor) *)
let torsignal () =
  let open Torsignal in
  let run states =
    let _, sent =
      List.fold_left (fun (last, acc) now -> (now, match to_send ~last ~now with Some n -> n :: acc | None -> acc)) (Disconnected, []) states
    in
    List.rev sent
  in
  let boot = run [ Bootstrapping 0; Bootstrapping 0; Connected; Connected; Disconnected; Disconnected; Connected ] in
  let failing = run [ Bootstrapping 0; Bootstrapping 0; Bootstrapping 0 ] in
  let ok =
    boot = [ 0; 100; 200; 100 ] && failing = [ 0 ] && resend Connected = Some 100 && resend Disconnected = None
    && service 100 = "liteqube.SignalTor+100"
  in
  check "torsignal" ok "boot, ready, outage, back: sent %s; a bootstrap that keeps failing: %s"
    (String.concat "," (List.map string_of_int boot)) (String.concat "," (List.map string_of_int failing))

(* ---------- review demonstrations ---------- *)

let st_name (s : T.Circuit.stream) =
  match s.state with `Open -> "Open" | `Opening -> "Opening" | `Eof r -> "Eof " ^ r | `Failed r -> "Failed " ^ r

(* a link whose reads return everything that arrived (as a TLS read
   returns a whole record of up to 16 KB, ~32 cells), not one cell each *)
let coalesce (f : T.Io.flow) =
  let q = Queue.create () and eof = ref false and cond = Lwt_condition.create () in
  let rec pump () =
    let* d = f.read () in
    (match d with Some d -> Queue.push d q | None -> eof := true);
    Lwt_condition.broadcast cond ();
    if !eof then Lwt.return_unit else pump ()
  in
  Lwt.async pump;
  let rec read () =
    if not (Queue.is_empty q) then begin
      let* () = Lwt_unix.sleep 0.02 in
      let b = Buffer.create 4096 in
      Queue.iter (Buffer.add_string b) q;
      Queue.clear q;
      Lwt.return (Some (Buffer.contents b))
    end
    else if !eof then Lwt.return_none
    else let* () = Lwt_condition.wait cond in read ()
  in
  { f with T.Io.read }

(* http_get gives up on a reply larger than [max]: what it leaves counted *)
let review_http_leak () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan (coalesce flow) in
  let body = String.make (200 * 1024) 'x' in
  r.serve <- (fun ~hop:_ _ -> Some body);
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  let q0 = !T.Circuit.queued_total and b0 = Hashtbl.length T.Circuit.backlog in
  let res =
    Lwt_main.run
      (Lwt.catch (fun () -> let* _ = T.Client.http_get ~max:(16 * 1024) c "/tor/x" in Lwt.return "ok")
         (fun e -> Lwt.return (Printexc.to_string e)))
  in
  Raw.settle 0.5;
  let q1 = !T.Circuit.queued_total and b1 = Hashtbl.length T.Circuit.backlog in
  Lwt_main.run (T.Circuit.destroy c);
  T.Channel.close chan "done";
  Raw.settle 0.5;
  Gc.full_major ();
  let q2 = !T.Circuit.queued_total and b2 = Hashtbl.length T.Circuit.backlog in
  check "review_http_leak" (q2 = q0 && b2 = b0)
    "http_get of a 200 KB reply with ~max:16 KB -> %s; queued_total %d -> %d bytes, backlog %d -> %d streams; after destroy+channel close: %d bytes, %d streams"
    res q0 q1 b0 b1 q2 b2

(* returning to the first guard: what happens to a stream open on the replacement guard *)
let review_primary_return () =
  let relays = Mock.relays ~guards:4 () in
  let primary_up = ref false in
  let connect ~addr ~port:_ ~rsa_id ~ed_id:_ =
    match Array.find_opt (fun (r : T.Netdoc.relay) -> Ipaddr.V4.compare r.ip addr = 0) relays with
    | Some r when r.rsa_id = relays.(0).rsa_id && not !primary_up -> Lwt.return (Error "unreachable")
    | Some r ->
        let flow, _ = Mock.mk_link () in
        let ed = (Mock.md_of_relay r).ed_id in
        Lwt.return (Ok (Compat.mk_chan ~rsa_id ?ed_id:ed flow))
    | None ->
        (* a fallback directory: the network works *)
        let flow, _ = Mock.mk_link () in
        Lwt.return (Ok (Compat.mk_chan ~rsa_id flow))
  in
  let t = Compat.mk_client ~relays ~connect () in
  ignore (Lwt_main.run (Lwt_list.map_s (fun i -> outcome (connect_k t i)) [ 1; 2; 3 ]));
  let rec janitor n =
    if n = 0 then Lwt.return_unit
    else let* () = wait 60. in T.Client.sweep t; let* () = T.Client.check_guard t in janitor (n - 1)
  in
  Lwt_main.run (janitor 15);
  let g2 = t.guard.nickname in
  let s = Lwt_main.run (connect_k t 4) in
  let old_chan = s.T.Circuit.circ.T.Circuit.chan in
  let st0 = st_name s in
  primary_up := true;
  Lwt_main.run (janitor 40);
  let back = t.guard.nickname in
  let st1 = st_name s in
  (* the stream ends; once nothing is left on the old guard's channel, it goes *)
  Lwt_main.run (T.Circuit.finish s);
  Lwt_main.run (janitor 15);
  let old_open = T.Channel.alive old_chan in
  check "review_primary_return" (g2 <> relays.(0).nickname && back = relays.(0).nickname && st1 = "Open" && not old_open)
    "replacement guard %s; a stream opened on it: %s; the first guard answers again, janitor switches to %s: the stream is now %s; stream ended, 15 min later the replacement's channel still open: %b"
    g2 st0 back st1 old_open


(* What one unread connection pins when the client pads its frames: the
   stack charges a 1-byte segment 257 bytes, but the segment is a view of
   the whole frame buffer (netback allocates total_size for every frame,
   up to 64 KB with feature-sg). *)
let review_padded () =
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let conns = 4 and per = 150 in
  let pad = try int_of_string (Sys.getenv "PAD") with _ -> 65535 in
  let ports = List.init conns (fun i -> 45000 + i) in
  List.iter (fun p -> ignore (Raw.handshake ~on_flow:never_reads t ~sport:p)) ports;
  Raw.settle 0.2;
  let created = ref 0 and freed = ref 0 in
  List.iter
    (fun p ->
      for i = 0 to per - 1 do
        let frame = Cstruct.create pad in
        incr created;
        Gc.finalise (fun _ -> incr freed) frame.Cstruct.buffer;
        let s = Cstruct.sub frame 34 21 in
        Cstruct.BE.set_uint16 s 0 p;
        Cstruct.BE.set_uint16 s 2 80;
        Cstruct.BE.set_uint32 s 4 (Int32.add (Int32.succ Raw.c0) (Int32.of_int i));
        Cstruct.BE.set_uint32 s 8 (Int32.succ (Raw.isn t p));
        Cstruct.set_uint8 s 12 (5 lsl 4);
        Cstruct.set_uint8 s 13 Raw.ack;
        Cstruct.BE.set_uint16 s 14 65535;
        Cstruct.set_char s 20 'x';
        Lwt.async (fun () -> Term.tcp_input t.tcp t.listening ~on_flow:never_reads ~src:Raw.cli_ip ~dst:t.dst s);
        if i mod 25 = 24 then Raw.settle 0.01
      done)
    ports;
  Raw.settle 0.5;
  Gc.full_major ();
  Raw.settle 0.1;
  Gc.full_major ();
  let pinned = !created - !freed in
  check "review_padded" (pinned * pad <= conns * 64 * 1024)
    "%d unread connections, %d one-byte segments each in %d-byte frames: %d frames still referenced = %.1f MB (window per connection 16 KB, charged 257 B per segment)"
    conns per pad pinned (float_of_int (pinned * pad) /. 1048576.)


(* the same with out-of-order segments only (held whether or not the
   application reads): the cap is a count, 8 per connection, 1024 per stack *)
let review_padded_ooo () =
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let conns = 130 and per = 10 in
  let pad = try int_of_string (Sys.getenv "PAD") with _ -> 65535 in
  let ports = List.init conns (fun i -> 46000 + i) in
  let ok = List.filter (fun p -> Raw.handshake ~on_flow:never_reads t ~sport:p) ports in
  Raw.settle 0.2;
  let created = ref 0 and freed = ref 0 in
  List.iter
    (fun p ->
      for i = 0 to per - 1 do
        let frame = Cstruct.create pad in
        incr created;
        Gc.finalise (fun _ -> incr freed) frame.Cstruct.buffer;
        let s = Cstruct.sub frame 34 21 in
        Cstruct.BE.set_uint16 s 0 p;
        Cstruct.BE.set_uint16 s 2 80;
        (* a hole at c0+1: every segment is in the future *)
        Cstruct.BE.set_uint32 s 4 (Int32.add (Int32.add Raw.c0 3l) (Int32.of_int (2 * i)));
        Cstruct.BE.set_uint32 s 8 (Int32.succ (Raw.isn t p));
        Cstruct.set_uint8 s 12 (5 lsl 4);
        Cstruct.set_uint8 s 13 Raw.ack;
        Cstruct.BE.set_uint16 s 14 65535;
        Cstruct.set_char s 20 'o';
        Lwt.async (fun () -> Term.tcp_input t.tcp t.listening ~on_flow:never_reads ~src:Raw.cli_ip ~dst:t.dst s)
      done;
      Raw.settle 0.005)
    ok;
  Raw.settle 0.5;
  Gc.full_major ();
  Raw.settle 0.1;
  Gc.full_major ();
  let pinned = !created - !freed in
  check "review_padded_ooo" (pinned * pad <= 8 lsl 20)
    "%d connections, %d out-of-order one-byte segments each in %d-byte frames: %d frames still referenced = %.1f MB"
    (List.length ok) per pad pinned (float_of_int (pinned * pad) /. 1048576.)


(* one client fills the (global) name table at the allowed rate and keeps
   its names in use by asking for them again (not rate limited): another
   client's new name *)
let review_automap_hog () =
  let clock = ref 1000. in
  let cap = 8192 in
  let am = Term.Automap.create ~cap ~now:(fun () -> !clock) () in
  let a = Ipaddr.V4.of_string_exn "10.137.0.20" and b = Ipaddr.V4.of_string_exn "10.137.0.21" in
  (* A: 20 new names a second (the rate) until the table is full *)
  let i = ref 0 in
  while Term.Automap.length am < cap do
    for _ = 1 to 20 do
      if Term.Automap.map am ~client:a (Printf.sprintf "n%d.hog.example" !i) <> None then incr i
    done;
    clock := !clock +. 1.
  done;
  let filled_after = !clock -. 1000. in
  (* for the next 30 minutes A asks for each of its names again every 50 s; B tries a new name every 10 s *)
  let b_ok = ref 0 and b_tries = ref 0 in
  for step = 1 to 180 do
    clock := !clock +. 10.;
    if step mod 5 = 0 then for k = 0 to !i - 1 do ignore (Term.Automap.map am ~client:a (Printf.sprintf "n%d.hog.example" k)) done;
    let r = Term.Automap.map am ~client:b (Printf.sprintf "page%d.example" step) <> None in
    if step > 10 then (incr b_tries; if r then incr b_ok)
  done;
  check "review_automap_hog" (!b_ok = !b_tries)
    "client A filled the %d-entry table in %.0f s at the allowed rate and re-asks its names every 50 s; client B's new names (after the first 100 s): %d of %d answered"
    cap filled_after !b_ok !b_tries


(* Real guard outages, the network up throughout (fallbacks answer): the
   first guard goes, then its replacement, which uses up the three guards;
   both come back and the client returns to the first; then the first goes
   again while the other two work. (Restaged after ee95b23: a dead network
   no longer uses up guards.) *)
let review_guard_budget () =
  let relays = Mock.relays ~guards:4 () in
  let down = ref [] in
  let name_of id = match Array.find_opt (fun (r : T.Netdoc.relay) -> r.rsa_id = id) relays with Some r -> r.nickname | None -> "?" in
  let connect ~addr ~port:_ ~rsa_id ~ed_id:_ =
    match Array.find_opt (fun (r : T.Netdoc.relay) -> Ipaddr.V4.compare r.ip addr = 0) relays with
    | Some r when List.mem r.rsa_id !down -> Lwt.return (Error "unreachable")
    | Some r ->
        let flow, _ = Mock.mk_link () in
        let ed = (Mock.md_of_relay r).ed_id in
        Lwt.return (Ok (Compat.mk_chan ~rsa_id ?ed_id:ed flow))
    | None ->
        let flow, _ = Mock.mk_link () in
        Lwt.return (Ok (Compat.mk_chan ~rsa_id flow))
  in
  let t = Compat.mk_client ~relays ~connect () in
  let g1 = relays.(0).rsa_id in
  let k = ref 0 in
  (* every minute a user connection attempt, then the janitor's guard step *)
  let rec minutes n =
    if n = 0 then Lwt.return_unit
    else
      let* () = wait 60. in
      incr k;
      let* _ = outcome (connect_k t (!k mod 50)) in
      T.Client.sweep t;
      let* () = T.Client.check_guard t in
      minutes (n - 1)
  in
  down := [ g1 ];
  Lwt_main.run (minutes 15);
  let g2 = t.guard.rsa_id in
  down := [ g1; g2 ];
  (* its link goes too *)
  (match t.guard_chan with Some c -> T.Channel.close c "second guard went away" | None -> ());
  Lwt_main.run (minutes 15);
  let g3 = t.guard.rsa_id in
  let used = List.length t.tried_guards in
  down := [];
  Lwt_main.run (minutes 120);
  let back = T.Crypto.ct_equal t.guard.rsa_id g1 in
  down := [ g1 ];
  (match t.guard_chan with Some c -> T.Channel.close c "first guard went away" | None -> ());
  Lwt_main.run (minutes 30);
  let st = T.Client.status t in
  let after = Lwt_main.run (outcome (connect_k t 49)) in
  check "review_guard_budget" (used = 3 && back && String.starts_with ~prefix:"ready" st && after = "ok")
    "first guard down: now %s; that one down too: now %s (%d guards used); both back, 2 h later on the first again: %b; then the first down 30 min, the other two fine: guard %s, status %S, a connect: %s"
    (name_of g2) (name_of g3) used back t.guard.nickname (String.sub st 0 (min 70 (String.length st))) after

(* review 9: our side closes first (TIME_WAIT), the flow is aborted after
   the close (as Io.close_within does with every Tor link), and the client
   reuses the 4-tuple at once: the first connection's TIME_WAIT timer must
   not take the new connection out of the stack's table *)
let stale_abort () =
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let p = 40002 in
  let first = ref None in
  let closer flow = first := Some flow; Term.TT.close flow in
  if not (Raw.handshake ~on_flow:closer t ~sport:p) then failwith "handshake";
  Raw.settle 0.1;
  (match List.find_opt (fun (o : Raw.out) -> o.flags land Raw.fin <> 0) (Raw.outs t p) with
   | Some f -> Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ f.seq) ~flags:(Raw.ack lor Raw.fin) ""
   | None -> failwith "no FIN from the stack");
  Raw.settle 0.1;
  Option.iter Term.TT.abort !first;
  Raw.settle 0.1;
  (* the same 4-tuple again *)
  Hashtbl.remove t.sent p;
  let again = Raw.handshake ~on_flow:never_reads t ~sport:p in
  Raw.settle 0.1;
  let n_before = Raw.channels t in
  (* the first connection's TIME_WAIT timer (2 s) runs out *)
  Raw.settle 3.;
  let n_after = Raw.channels t in
  Raw.seg ~on_flow:never_reads t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:Raw.ack "hello";
  Raw.settle 0.2;
  let got = acked t p and reset = Raw.any t p (fun o -> o.flags land Raw.rst <> 0) in
  check "stale_abort" (again && n_before = 1 && n_after = 1 && got = 5 && not reset)
    "closed by us, aborted in TIME_WAIT, the 4-tuple reused: handshake %b, connections %d; after the old TIME_WAIT timer: %d, 5 bytes sent: %d acknowledged, reset %b"
    again n_before n_after got reset

(* review 8: a stack offering a 256 KB window (the uplink's, to the guard)
   keeps a window's worth of out-of-order segments: one lost segment must
   not throw away the rest of the window *)
let ooo_scaled () =
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  Term.TT.set_rx_window t.tcp 262144;
  let p = 40003 in
  if not (Raw.handshake ~on_flow:never_reads t ~sport:p) then failwith "handshake";
  Raw.settle 0.1;
  let k = 120 and n = 1400 in
  (* the first segment is lost; the next [k] arrive *)
  for i = 1 to k do
    Raw.seg ~on_flow:never_reads t ~sport:p ~seq:(Int32.add (Int32.succ Raw.c0) (Int32.of_int (n * i)))
      ~ack:(Int32.succ (Raw.isn t p)) ~flags:Raw.ack (String.make n 'o')
  done;
  Raw.settle 0.3;
  Raw.seg ~on_flow:never_reads t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:Raw.ack (String.make n 'h');
  Raw.settle 0.3;
  let kept = (acked t p / n) - 1 in
  check "ooo_scaled" (kept = k) "a 256 KB window, one %d-byte segment lost, the next %d arrive, then the lost one: %d of them had been kept" n k kept

(* review 7: data sent along with the SOCKS request is written to the
   stream before anything else; with the circuit's window used up, that
   write waits. A client that leaves meanwhile frees its flow and its
   stream slot, as one that leaves in the middle of a stream does. *)
let socks_leftover () =
  let flow, _r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  (* a circuit for this client, its window used up (the exit sends no SENDME) *)
  let iso = Socks.isolation (Option.get (Socks.listener Socks.port)) ~client:(Term.client_id t.ctx Raw.cli_ip) ~auth:"" ~host:"example.com" ~dport:80 in
  let s0 = Lwt_main.run (T.Client.connect tor ~isolation:iso ~host:"example.com" ~port:80 ()) in
  let c0 = s0.T.Circuit.circ in
  Lwt_main.run (T.Circuit.finish s0);
  c0.cpackage <- 0;
  let p = 35000 in
  if not (Raw.handshake t ~sport:p) then failwith "handshake";
  Raw.settle 0.1;
  Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) hello;
  Raw.settle 0.2;
  let req = "\005\001\000\003\011example.com\000\080" ^ "GET / HTTP/1.0\r\n\r\n" in
  (* the request, acknowledging the 2-byte method reply *)
  Raw.seg t ~sport:p ~seq:(Int32.add Raw.c0 4l) ~ack:(Int32.add (Raw.isn t p) 3l) ~flags:(Raw.ack lor Raw.psh) req;
  Raw.settle 0.3;
  let replied = Raw.any t p (fun o -> String.length o.data >= 2 && String.sub o.data 0 2 = "\005\000" && String.length o.data = 10) in
  let held = t.ctx.n_flows and streams = T.Client.n_streams tor and same = c0.cpackage = 0 && T.Circuit.n_streams c0 = 1 in
  (* the client goes: a reset *)
  Raw.seg t ~sport:p ~seq:(Int32.add (Int32.add Raw.c0 4l) (Int32.of_int (String.length req))) ~ack:0l ~flags:Raw.rst "";
  run_wait 120.;
  check "socks_leftover" (replied && same && held = 1 && t.ctx.n_flows = 0 && T.Client.n_streams tor = 0)
    "SOCKS request with data after it, circuit window 0 (that circuit used: %b), success reply %b: %d flow, %d stream; the client resets: 120 s later %d flows, %d streams"
    same replied held streams t.ctx.n_flows (T.Client.n_streams tor)



(* U1: one qube's unread streams past its share of the queued-data total
   are dropped before another qube's paused stream *)
let queue_share () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 500;
  let conn owner i = T.Client.connect t ~owner ~isolation:(Printf.sprintf "%s/%d" owner i) ~host:"example.com" ~port:443 () in
  let v = Lwt_main.run (conn "victim" 0) in
  run_wait 2.;
  let st s = match s.T.Circuit.state with `Failed w -> "FAILED: " ^ w | `Open -> "open" | `Opening -> "opening" | `Eof _ -> "eof" in
  let before = st v and vq = v.T.Circuit.queued in
  let a = Lwt_main.run (Lwt_list.map_s (fun i -> conn "attacker" (i / 2)) (List.init 40 Fun.id)) in
  run_wait 2.;
  let dropped = count (fun s -> match s.T.Circuit.state with `Failed _ -> true | _ -> false) a in
  (* a dropped stream's END: MISC, as C's client sends on its circuits *)
  let reasons = List.map (fun (_, _, x) -> x) r.end_reasons in
  check "queue_share" (st v = "open" && dropped > 0 && !T.Circuit.queued_total <= !T.Circuit.max_queued
                       && List.length reasons = dropped && List.for_all (( = ) 1) reasons)
    "a paused stream of one qube (%s, %d bytes queued); another qube opens 40 streams and reads none: the first is %s, %d of the 40 dropped (END reasons to the exit: %s); %d bytes queued in all"
    before vq (st v) dropped (tally (List.map string_of_int reasons)) !T.Circuit.queued_total

(* U2: one qube's queued builds hold at most its share of the build slots *)
let slot_share () =
  let flow, _ = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let conn owner i = T.Client.connect t ~owner ~isolation:(Printf.sprintf "%s/%d" owner i) ~host:"example.com" ~port:443 () in
  let a = List.init 16 (fun i -> outcome (conn "a" i)) in
  let a_slots = T.Client.count t.client_building "a" in
  let done_at_b = ref (-1) in
  let b = outcome (conn "b" 0) in
  Lwt.on_success b (fun _ -> done_at_b := count (fun p -> Lwt.state p <> Lwt.Sleep) a);
  let b = Lwt_main.run b in
  let a = Lwt_main.run (Lwt.all a) in
  check "slot_share" (a_slots <= T.Client.max_building_per_client && b = "ok" && !done_at_b < 4 && List.for_all (( = ) "ok") a)
    "one qube queues 16 builds and holds %d build slots (its share: %d); another qube's build then: %s, when %d of the 16 had finished; the 16: %s"
    a_slots T.Client.max_building_per_client b !done_at_b (tally a)

(* U3: a qube that comes with a departed qube's address is a new client *)
let client_gen () =
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(fst (Lwt.wait ())) ~now:Mock.now ~sleep:Mock.sleep () in
  let ip = Raw.cli_ip in
  let unknown = Term.client_id ctx ip in
  Term.new_client ctx ip;
  let first = Term.client_id ctx ip in
  Lwt_main.run (Term.drop_client ctx ip);
  Term.new_client ctx ip;
  let second = Term.client_id ctx ip in
  check "client_gen" (unknown <> first && first <> second && second <> unknown)
    "one address: before it attaches %s, attached %s, gone and attached again %s" unknown first second

(* a client at its circuit share makes room from its own idle circuits only *)
let circuit_share_evict () =
  let flow, _ = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let use owner i =
    Lwt_main.run
      (let* s = T.Client.connect t ~owner ~isolation:(Printf.sprintf "%s/%d" owner i) ~host:"example.com" ~port:443 () in
       T.Circuit.finish s)
  in
  use "b" 0;
  List.iter (use "a") (List.init T.Client.max_circuits_per_client Fun.id);
  use "a" 999;
  let a = fst (T.Client.owned t "a") and b = fst (T.Client.owned t "b") in
  check "circuit_share_evict" (a = T.Client.max_circuits_per_client && b = 1)
    "a qube with %d idle circuits (its share) takes a new key: it has %d after; another qube's idle circuit: %d left"
    T.Client.max_circuits_per_client a b

(* U6: the whole path. SOCKS connects through the terminating stack, the
   port's listener, its isolation, its flags and the client as owner. *)
let socks_via (t : Raw.t) ~sport ?auth ~host ~port () =
  if not (Raw.handshake t ~sport) then false
  else begin
    let isn = Raw.isn t sport in
    let sent = ref 1 in
    let received () =
      List.fold_left (fun a (o : Raw.out) -> max a (Int32.to_int (Int32.sub o.seq isn) - 1 + String.length o.data)) 0 (Raw.outs t sport)
    in
    let send d =
      Raw.seg t ~sport ~seq:(Int32.add Raw.c0 (Int32.of_int !sent)) ~ack:(Int32.add isn (Int32.of_int (1 + received ())))
        ~flags:(Raw.ack lor Raw.psh) d;
      sent := !sent + String.length d
    in
    (* the server's bytes the exchange has had so far: an answer may come
       within the same scheduler step as the segment that asks for it *)
    let got = ref 0 in
    let expect n =
      got := !got + n;
      let rec loop k = if received () < !got && k > 0 then (Raw.settle 0.05; loop (k - 1)) in
      loop 100
    in
    send (if auth = None then "\005\001\000" else "\005\001\002");
    expect 2;
    (match auth with
     | Some (u, p) ->
         send (Printf.sprintf "\001%c%s%c%s" (Char.chr (String.length u)) u (Char.chr (String.length p)) p);
         expect 2
     | None -> ());
    let r0 = !got in
    send (Printf.sprintf "\005\001\000\003%c%s%c%c" (Char.chr (String.length host)) host (Char.chr (port lsr 8)) (Char.chr (port land 255)));
    expect 10;
    received () >= r0 + 10
    && Raw.any t sport (fun o -> String.length o.data >= 2 && String.sub o.data 0 2 = "\005\000" && Int32.to_int (Int32.sub o.seq isn) - 1 = r0)
  end

let socks_wiring () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  exits_take_ipv6 tor true;
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let n = ref 0 in
  let via ?auth dport host =
    t.dport <- dport;
    incr n;
    let ok = socks_via t ~sport:(39000 + !n) ?auth ~host ~port:443 () in
    Raw.settle 0.2;
    (ok, List.hd r.begin_data)
  in
  let c1 = via 9100 "a.example" and c2 = via 9100 "b.example" in
  let c3 = via 9101 "a.example" and c4 = via 9101 "b.example" in
  let c5 = via ~auth:("u", "p") 9150 "a.example" and c6 = via 9050 "a.example" in
  let all = [ c1; c2; c3; c4; c5; c6 ] in
  let circ (_, (c, _)) = c and body (_, (_, b)) = b in
  let flags c = let b = body c in let i = String.index b '\000' in String.sub b (i + 1) (String.length b - i - 1) in
  let owner = Term.client_id t.ctx Raw.cli_ip in
  let keys = Hashtbl.fold (fun k _ acc -> k :: acc) tor.pool [] in
  let rules =
    [ "every connect answered", List.for_all fst all;
      "9100: both destinations on one circuit", circ c1 = circ c2;
      "9101: one circuit per destination", circ c3 <> circ c4;
      "ports never share", List.length (List.sort_uniq compare [ circ c1; circ c3; circ c4; circ c5; circ c6 ]) = 5;
      "flags: 9100 IPv6 okay, 9150 also preferred, 9050 none",
        flags c1 = "\000\000\000\001" && flags c5 = "\000\000\000\005" && flags c6 = "";
      "the client is the owner", T.Client.count tor.client_streams owner = 6;
      "keys carry the client", keys <> [] && List.for_all (fun k -> String.starts_with ~prefix:(owner ^ " socks") k) keys ]
  in
  let bad = List.filter (fun (_, ok) -> not ok) rules in
  check "socks_wiring" (bad = []) "%d rules; broken: %s (owner %s; keys %s)" (List.length rules)
    (String.concat ", " (List.map fst bad)) owner (String.concat " | " (List.map String.escaped keys))

(* ---------- large segments: GSO (2026-12-17) ----------

   The uplink's netfront now accepts aggregated TCP (mirage-net-xen 2.1.9):
   behind fw-net or a Linux netvm its stack gets segments of up to 64 KB
   where it used to get at most 1460 bytes. These feed such segments
   straight into a stack (TT.input, past Term.tcp_input's gate), with the
   uplink's window (256 KB) or the client side's (16 KB). *)

let sizes = [ 16384; 32768; 65495 (* the most an IPv4 packet carries *) ]
let pattern off n = String.init n (fun i -> Char.chr ((off + i) mod 251))
let frames_alive = ref 0

(* one segment of the raw client's (sequence number [seq]) in a frame of
   its own that is counted while alive. Into the stack as the uplink hands
   it (TT.input), or with [~client:true] as clients.ml does
   (Term.tcp_input, behind its gate) *)
let frame_at ?(client = false) ?(on_flow = never_reads) ?(flags = Raw.ack) (t : Raw.t) ~sport ~seq data =
  let n = String.length data in
  let frame = Cstruct.create (34 + 20 + n) in
  incr frames_alive;
  Gc.finalise (fun _ -> decr frames_alive) frame.Cstruct.buffer;
  let s = Cstruct.shift frame 34 in
  Cstruct.BE.set_uint16 s 0 sport;
  Cstruct.BE.set_uint16 s 2 t.dport;
  Cstruct.BE.set_uint32 s 4 seq;
  Cstruct.BE.set_uint32 s 8 (Int32.succ (Raw.isn t sport));
  Cstruct.set_uint8 s 12 (5 lsl 4);
  Cstruct.set_uint8 s 13 flags;
  Cstruct.BE.set_uint16 s 14 65535;
  Cstruct.blit_from_string data 0 s 20 n;
  if client then
    Lwt.async (fun () ->
        Term.tcp_input ~admit:(fun () -> Term.admit_syn t.ctx ~cli:Raw.cli_ip) t.tcp t.listening ~on_flow ~src:Raw.cli_ip
          ~dst:t.dst s)
  else Lwt.async (fun () -> Term.TT.input t.tcp ~src:Raw.cli_ip ~dst:t.dst s)

(* one segment of the raw client's, as an aggregated frame would bring it:
   [data] is the stream from offset [off] (after ISN [isn]) *)
let big ?(isn = Raw.c0) (t : Raw.t) ~sport ~off ?(fin = false) data =
  frame_at t ~sport ~seq:(Int32.add (Int32.succ isn) (Int32.of_int off))
    ~flags:(Raw.ack lor if fin then Raw.fin else 0) data

let reader buf flow =
  let rec go () =
    let* r = Term.TT.read flow in
    match r with Ok (`Data b) -> Buffer.add_string buf (Cstruct.to_string b); go () | _ -> Lwt.return_unit
  in
  go ()

let uplink_window = 262144

let big_stack ?(window = Term.rx_window) ?isn ~sport on_flow =
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  Term.TT.set_rx_window t.tcp window;
  if not (Raw.handshake ~on_flow ?isn t ~sport) then failwith "handshake";
  Raw.settle 0.1;
  t

let live_frames () = Gc.full_major (); Raw.settle 0.05; Gc.full_major (); !frames_alive

(* a sender that respects the window: [total] bytes in segments of [size],
   each from what was acknowledged last, until all of it is or [rounds]
   pass *)
let send_all t ~sport ~size ~total ~rounds =
  let rec go r =
    let a = acked t sport in
    if a >= total || r = 0 then a
    else begin
      big t ~sport ~off:a (pattern a (min size (total - a)));
      Raw.settle 0.03;
      go (r - 1)
    end
  in
  go rounds

(* client side: a segment longer than the link never gets to the stack *)
let gso_gate () =
  let t = est () in
  let isn = Int32.succ (Raw.isn t 40000) in
  List.iter
    (fun n -> Raw.seg ~on_flow:never_reads t ~sport:40000 ~seq:(Int32.succ Raw.c0) ~ack:isn ~flags:Raw.ack (String.make n 'g'))
    sizes;
  Raw.settle 0.2;
  let big_acked = acked t 40000 in
  Raw.seg ~on_flow:never_reads t ~sport:40000 ~seq:(Int32.succ Raw.c0) ~ack:isn ~flags:Raw.ack (String.make 1460 'g');
  Raw.settle 0.2;
  let small_acked = acked t 40000 in
  check "gso_gate" (big_acked = 0 && small_acked = 1460)
    "a client sends 16/32/64 KB segments (no GSO offered): %d bytes accepted; then one of 1460: %d" big_acked small_acked

(* in order, read: every byte arrives, in order *)
let gso_inorder () =
  let res =
    List.concat_map
      (fun window ->
        List.map
          (fun size ->
            let buf = Buffer.create 65536 in
            let sport = 41000 + size mod 1000 in
            let t = big_stack ~window ~sport (reader buf) in
            let total = 8 * size in
            let a = send_all t ~sport ~size ~total ~rounds:200 in
            Raw.settle 0.1;
            let ok = a = total && Buffer.contents buf = pattern 0 total in
            (ok, Printf.sprintf "%d KB window, %d-byte segments: %d of %d acknowledged, data intact %b" (window / 1024) size a total
                   (Buffer.contents buf = pattern 0 total)))
          sizes)
      [ uplink_window; Term.rx_window ]
  in
  check "gso_inorder" (List.for_all fst res) "%s" (String.concat "; " (List.map snd res))

(* out of order: the first segment lost, the rest of the window arrives,
   then the lost one: what came out of order was kept *)
let gso_ooo () =
  let res =
    List.map
      (fun size ->
        let buf = Buffer.create 65536 in
        let sport = 42000 + size mod 1000 in
        let t = big_stack ~window:uplink_window ~sport (reader buf) in
        (* what the stack offers: 65535 scaled by 4 *)
        let k = ((65535 lsl 2) / size) - 1 in
        for i = 1 to k do big t ~sport ~off:(i * size) (pattern (i * size) size) done;
        Raw.settle 0.2;
        big t ~sport ~off:0 (pattern 0 size);
        Raw.settle 0.3;
        let a = acked t sport and total = (k + 1) * size in
        let ok = a = total && Buffer.contents buf = pattern 0 total in
        (ok, Printf.sprintf "%d-byte segments: %d kept out of order, then the lost one: %d of %d acknowledged, data intact %b" size k a
               total (Buffer.contents buf = pattern 0 total)))
      sizes
  in
  check "gso_ooo" (List.for_all fst res) "256 KB window; %s" (String.concat "; " (List.map snd res))

(* past the window: a segment longer than what we offered is cut at the
   window's edge, the rest sent again *)
let gso_past_window () =
  let res =
    List.map
      (fun size ->
        let buf = Buffer.create 65536 in
        let sport = 43000 + size mod 1000 in
        let t = big_stack ~sport (reader buf) in
        big t ~sport ~off:0 (pattern 0 size);
        Raw.settle 0.1;
        let first = acked t sport in
        let a = send_all t ~sport ~size ~total:(4 * size) ~rounds:200 in
        Raw.settle 0.1;
        let ok = first <= Term.rx_window && a = 4 * size && Buffer.contents buf = pattern 0 (4 * size) in
        (ok, Printf.sprintf "%d bytes: %d accepted at first; then %d of %d, intact %b" size first a (4 * size)
               (Buffer.contents buf = pattern 0 (4 * size))))
      sizes
  in
  check "gso_past_window" (List.for_all fst res) "16 KB window; %s" (String.concat "; " (List.map snd res))

(* a retransmission that the peer's GRO (or TSO) put together with new
   data: what is new is kept, not the whole segment dropped *)
let gso_overlap () =
  let res =
    List.map
      (fun size ->
        let buf = Buffer.create 65536 in
        let sport = 45000 + size mod 1000 in
        let t = big_stack ~window:uplink_window ~sport (reader buf) in
        big t ~sport ~off:0 (pattern 0 size);
        Raw.settle 0.1;
        let half = size / 2 in
        big t ~sport ~off:half (pattern half size);
        Raw.settle 0.1;
        let a = acked t sport and total = half + size in
        let ok = a = total && Buffer.contents buf = pattern 0 total in
        (ok, Printf.sprintf "%d bytes, then %d from %d: %d of %d acknowledged, intact %b" size size half a total
               (Buffer.contents buf = pattern 0 total)))
      sizes
  in
  check "gso_overlap" (List.for_all fst res) "%s" (String.concat "; " (List.map snd res))

(* into an unread flow: a sender that ignores the window, in order *)
let gso_unread () =
  let res =
    List.concat_map
      (fun window ->
        List.map
          (fun size ->
            let sport = 44000 + size mod 1000 in
            let f0 = live_frames () in
            let t = big_stack ~window ~sport never_reads in
            for i = 0 to 99 do
              big t ~sport ~off:(i * size) (pattern (i * size) size);
              if i mod 10 = 9 then Raw.settle 0.02
            done;
            Raw.settle 0.3;
            let a = acked t sport and pinned = (live_frames () - f0) * size in
            (* what one unread connection may hold: its window in the
               application's buffer, one more window waiting for it *)
            let ok = a <= 2 * window && pinned <= 3 * window in
            ignore (Sys.opaque_identity t);
            (ok, Printf.sprintf "%d KB window, 100 x %d bytes: %d acknowledged, %d KB of frames held" (window / 1024) size a
                   (pinned / 1024)))
          sizes)
      [ Term.rx_window; uplink_window ]
  in
  check "gso_unread" (List.for_all fst res) "nobody reads; %s" (String.concat "; " (List.map snd res))

(* out of order on many connections: what the stack holds in all *)
let gso_ooo_total () =
  let size = 65495 and conns = 40 in
  let f0 = live_frames () in
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  Term.TT.set_rx_window t.tcp uplink_window;
  let ports = List.init conns (fun i -> 47000 + i) in
  let ok = List.filter (fun p -> Raw.handshake ~on_flow:never_reads t ~sport:p) ports in
  Raw.settle 0.2;
  List.iter
    (fun sport ->
      (* a hole at 0: everything is in the future; 4 a byte apart, 4 a
         segment apart *)
      for i = 1 to 4 do big t ~sport ~off:i (pattern i size) done;
      for i = 1 to 4 do big t ~sport ~off:(i * size) (pattern (i * size) size) done;
      Raw.settle 0.01)
    ok;
  Raw.settle 0.3;
  let pinned = (live_frames () - f0) * size in
  check "gso_ooo_total" (pinned <= 3 lsl 20)
    "%d connections with a 256 KB window, 8 out-of-order segments of %d bytes each: %.1f MB of frames held" (List.length ok) size
    (float_of_int pinned /. 1048576.)

(* the uplink's filter (frames.ml) *)
let gso_frames () =
  let ipv4 ?(len = 40) ?(pad = 0) () =
    let f = Cstruct.create (14 + len + pad) in
    Cstruct.BE.set_uint16 f 12 0x0800;
    let ip = Cstruct.shift f 14 in
    Cstruct.set_uint8 ip 0 0x45;
    Cstruct.BE.set_uint16 ip 2 len;
    Cstruct.set_uint8 ip 8 64;
    Cstruct.set_uint8 ip 9 6;
    Cstruct.BE.set_uint16 ip 10 (Tcpip_checksum.ones_complement (Cstruct.sub ip 0 20));
    f
  in
  let verdict f = match Frames.check f with Frames.Pass g -> if g == f then "same" else Printf.sprintf "copy %d" (Cstruct.length g) | Frames.Drop why -> why in
  let full = ipv4 ~len:65535 () in
  let bad = ipv4 () in
  Cstruct.set_uint8 bad 30 1;
  let cases =
    [ ("64 KB packet", verdict full, "same"); ("small, Ethernet padding", verdict (ipv4 ~pad:6 ()), "same");
      ("1-byte packet in a 64 KB frame", verdict (ipv4 ~pad:65000 ()), "copy 54");
      ("frame past 65549 bytes", verdict (Cstruct.create (Frames.max_frame + 1)), "longer than any IPv4 packet");
      ("header checksum wrong", verdict bad, "IPv4 header checksum wrong");
      ("length past the frame", verdict (Cstruct.sub (ipv4 ~len:1500 ()) 0 1000), "IPv4 header malformed");
      ("ARP", verdict (let f = Cstruct.create 42 in Cstruct.BE.set_uint16 f 12 0x0806; f), "same") ]
  in
  let bad = List.filter (fun (_, got, want) -> got <> want) cases in
  check "gso_frames" (bad = []) "%d cases; wrong: %s" (List.length cases)
    (String.concat ", " (List.map (fun (n, got, want) -> Printf.sprintf "%s: %s, not %s" n got want) bad))

(* ---------- sequence numbers across 2^31 and 2^32 (2026-12-17) ----------

   The peer picks its ISN. The out-of-order set and the walk over it
   ordered sequence numbers with a signed Int32.compare: once rx_nxt
   passed 0x7FFFFFFF, an old segment (a retransmission, or one sent on
   purpose) counted as future data, past every cap, and stayed until the
   connection closed; and honest data beyond the crossing, out of order,
   counted as past and was dropped. *)

(* the heap that has grown since [w0], in MB *)
let live_mb w0 = Gc.full_major (); Gc.full_major (); float_of_int (((Gc.stat ()).live_words - w0) * 8) /. 1048576.

(* the crossings: none, 2^31 (signed), 2^32 (unsigned). The out-of-order
   budget is the process's, as it is the stack's: what one case leaks
   counts in the next *)
let crossings = [ ("none", 0x10000000l); ("2^31", 0x7FFFFF00l); ("2^32", 0xFFFFFF00l) ]

let vm_rss_mb () =
  let ic = open_in "/proc/self/status" in
  let rec go () =
    match input_line ic with
    | l when String.starts_with ~prefix:"VmRSS:" l ->
        close_in ic;
        Scanf.sscanf (String.sub l 6 (String.length l - 6)) " %d" (fun kb -> float_of_int kb /. 1024.)
    | _ -> go ()
    | exception End_of_file -> close_in ic; 0.
  in
  go ()

(* old segments after the crossing, from a client (Term.tcp_input, 1400
   bytes so they pass its gate; a 16 KB window). Term copies each segment
   into a buffer outside the OCaml heap, so what is kept shows in the
   stack's out-of-order budget: each one kept used to count against it, so
   after 3000 another connection could keep nothing out of order. *)
let wrap_client () =
  let res =
    List.mapi
      (fun k (name, isn) ->
        let buf = Buffer.create 1024 in
        let sport = 51000 + k in
        let t = big_stack ~isn ~sport (reader buf) in
        frame_at ~client:true ~on_flow:(reader buf) t ~sport ~seq:(Int32.succ isn) (String.make 0x200 'a');
        Raw.settle 0.05;
        let inseq = Int32.add (Int32.succ isn) 0x200l in
        let rss0 = vm_rss_mb () in
        let n = 3000 in
        for i = 0 to n - 1 do
          frame_at ~client:true ~on_flow:(reader buf) t ~sport ~seq:(Int32.sub (Int32.sub inseq 1400l) (Int32.of_int i))
            (String.make 1400 's');
          if i mod 500 = 499 then Raw.settle 0.005
        done;
        Raw.settle 0.2;
        let a = acked ~isn t sport in
        Hashtbl.replace t.sent sport [];
        Gc.full_major ();
        let rss = vm_rss_mb () -. rss0 in
        (* another connection (the port's listener reads it into [buf]): a
           hole, 5 segments, the hole filled *)
        let sport2 = sport + 100 in
        if not (Raw.handshake ~on_flow:(reader buf) t ~sport:sport2) then failwith "handshake";
        Raw.settle 0.1;
        let at off = Int32.add (Int32.succ Raw.c0) (Int32.of_int off) in
        for i = 1 to 5 do
          frame_at ~client:true ~on_flow:(reader buf) t ~sport:sport2 ~seq:(at (i * 1400)) (pattern (i * 1400) 1400)
        done;
        Raw.settle 0.1;
        frame_at ~client:true ~on_flow:(reader buf) t ~sport:sport2 ~seq:(at 0) (pattern 0 1400);
        Raw.settle 0.2;
        let a2 = acked t sport2 in
        let ok = a = 0x200 && a2 = 6 * 1400 in
        ignore (Sys.opaque_identity t);
        ( ok,
          Printf.sprintf "%s: %d acknowledged, RSS +%.1f MB; then another connection: %d of %d after the hole" name a rss a2
            (6 * 1400) ))
      crossings
  in
  check "wrap_client" (List.for_all fst res) "%d old 1400-byte segments after the crossing; %s" 3000
    (String.concat "; " (List.map snd res))

(* the same on the uplink's window with 64 KB segments, which are never
   copied *)
let wrap_uplink () =
  let res =
    List.mapi
      (fun k (name, isn) ->
        let buf = Buffer.create 1024 in
        let sport = 52000 + k in
        let t = big_stack ~window:uplink_window ~isn ~sport (reader buf) in
        big ~isn t ~sport ~off:0 (pattern 0 0x200);
        Raw.settle 0.05;
        let inseq = Int32.add (Int32.succ isn) 0x200l in
        let f0 = live_frames () in
        let n = 300 in
        for i = 0 to n - 1 do
          frame_at t ~sport ~seq:(Int32.sub (Int32.sub inseq 65495l) (Int32.of_int (i * 7))) (String.make 65495 's');
          if i mod 20 = 19 then Raw.settle 0.005
        done;
        Raw.settle 0.3;
        let held = live_frames () - f0 in
        ignore (Sys.opaque_identity t);
        (held <= 2, Printf.sprintf "%s: %d of %d held (%.1f MB)" name held n (float_of_int (held * 65549) /. 1048576.)))
      crossings
  in
  check "wrap_uplink" (List.for_all fst res) "old 64 KB segments after the crossing, 256 KB window; %s"
    (String.concat "; " (List.map snd res))

(* honest data out of order across each crossing: a hole, 7 segments of 16
   KB, then the hole filled: all of it arrives, intact *)
let wrap_honest () =
  let res =
    List.mapi
      (fun k (name, isn) ->
        let buf = Buffer.create 65536 in
        let sport = 57000 + k in
        (* the stream crosses at offset 0xFFFF, in the 4th segment *)
        let isn = Int32.sub isn 0xFF00l in
        let t = big_stack ~window:uplink_window ~isn ~sport (reader buf) in
        let size = 16384 in
        for i = 1 to 7 do big ~isn t ~sport ~off:(i * size) (pattern (i * size) size) done;
        Raw.settle 0.2;
        big ~isn t ~sport ~off:0 (pattern 0 size);
        Raw.settle 0.3;
        let a = acked ~isn t sport and total = 8 * size in
        let intact = Buffer.contents buf = pattern 0 total in
        (a = total && intact, Printf.sprintf "%s: %d of %d acknowledged, intact %b" name a total intact))
      crossings
  in
  check "wrap_honest" (List.for_all fst res) "%s" (String.concat "; " (List.map snd res))

(* ---------- large segments: more of the reviewers' cases (2026-12-17) ---------- *)

(* an unread flow, a sender that follows the ACKs and ignores the window
   (sends at the edge and a window past it) *)
let gso_zero_window () =
  let res =
    List.concat_map
      (fun window ->
        List.map
          (fun size ->
            let sport = 53000 + (size mod 1000) + if window = uplink_window then 500 else 0 in
            let f0 = live_frames () in
            let w0 = Gc.full_major (); (Gc.stat ()).live_words in
            let t = big_stack ~window ~sport never_reads in
            for _ = 1 to 300 do
              let a = acked t sport in
              big t ~sport ~off:a (pattern a size);
              big t ~sport ~off:(a + window) (pattern (a + window) size);
              Raw.settle 0.005
            done;
            Raw.settle 0.3;
            let a = acked t sport and pinned = live_frames () - f0 in
            let mb = live_mb w0 in
            ignore (Sys.opaque_identity t);
            (* frames are outside the OCaml heap: [mb] is the stack's own
               state, [pinned] the frames it holds *)
            ( a <= window + 65536 + 8192 && mb < 2.0 && pinned * size <= 3 * window,
              Printf.sprintf "%d KB window, %d-byte segments: %d acknowledged, %d frames, %.2f MB live" (window / 1024) size a
                pinned mb ))
          sizes)
      [ Term.rx_window; uplink_window ]
  in
  check "gso_zero_window" (List.for_all fst res) "%s" (String.concat "; " (List.map snd res))

(* connections that go away give the stack's out-of-order budget back:
   fill it, reset every connection, then a new one still keeps out-of-order
   data *)
let gso_vanish_ooo () =
  let size = 65495 in
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  Term.TT.set_rx_window t.tcp uplink_window;
  let f0 = live_frames () in
  let ports = List.init 10 (fun i -> 54000 + i) in
  let ok = List.filter (fun p -> Raw.handshake ~on_flow:never_reads t ~sport:p) ports in
  Raw.settle 0.1;
  List.iter
    (fun sport ->
      for i = 1 to 4 do big t ~sport ~off:(i * size) (pattern (i * size) size) done;
      Raw.settle 0.01)
    ok;
  Raw.settle 0.2;
  let held = live_frames () - f0 in
  List.iter
    (fun sport ->
      Raw.seg ~on_flow:never_reads t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t sport)) ~flags:Raw.rst "")
    ok;
  Raw.settle 0.5;
  let after = live_frames () - f0 in
  let buf = Buffer.create 65536 in
  let sport = 54100 in
  if not (Raw.handshake ~on_flow:(reader buf) t ~sport) then failwith "handshake";
  Raw.settle 0.1;
  for i = 1 to 3 do big t ~sport ~off:(i * size) (pattern (i * size) size) done;
  Raw.settle 0.2;
  big t ~sport ~off:0 (pattern 0 size);
  Raw.settle 0.3;
  let a = acked t sport in
  check "gso_vanish_ooo" (after <= 2 && a = 4 * size)
    "%d connections, %d frames held out of order; after RST: %d; a new connection: %d of %d acknowledged after the hole"
    (List.length ok) held after a (4 * size)

(* many unread connections on the uplink's window at once *)
let gso_many_unread () =
  let size = 65495 and conns = 8 in
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  Term.TT.set_rx_window t.tcp uplink_window;
  let f0 = live_frames () in
  let w0 = Gc.full_major (); (Gc.stat ()).live_words in
  let ports = List.init conns (fun i -> 55000 + i) in
  let ok = List.filter (fun p -> Raw.handshake ~on_flow:never_reads t ~sport:p) ports in
  Raw.settle 0.1;
  for r = 0 to 39 do
    List.iter (fun sport -> big t ~sport ~off:(r * size) (pattern (r * size) size)) ok;
    Raw.settle 0.01
  done;
  Raw.settle 0.3;
  let a = List.fold_left (fun n p -> n + acked t p) 0 ok in
  let pinned = (live_frames () - f0) * size in
  let mb = live_mb w0 in
  ignore (Sys.opaque_identity t);
  (* as gso_unread, per connection: its window read by nobody, one more
     window waiting; frames are outside the OCaml heap, [mb] is the rest *)
  check "gso_many_unread" (mb /. float conns < 1.0 && pinned <= List.length ok * 3 * uplink_window)
    "%d unread connections, 40 x 64 KB each: %d KB acknowledged in all, %d KB of frames held, %.1f MB live on the heap (%.2f MB a connection)"
    (List.length ok) (a / 1024) (pinned / 1024) mb (mb /. float conns)

(* a FIN past the window is not taken; overlapping out-of-order segments
   come out intact *)
let gso_fin_overlap () =
  let size = 32768 in
  let buf = Buffer.create 65536 in
  let sport = 56000 in
  let t = big_stack ~sport (reader buf) in
  (* 32 KB with FIN into a 16 KB window *)
  big t ~sport ~off:0 ~fin:true (pattern 0 size);
  Raw.settle 0.1;
  let finned = Raw.any t sport (fun o -> Int32.sub o.ack (Int32.succ Raw.c0) = Int32.of_int (size + 1)) in
  (* [a+8K, a+16K) and [a+4K, a+12K) out of order, then [a, a+6000) *)
  let a = acked t sport in
  big t ~sport ~off:(a + 8192) (pattern (a + 8192) 8192);
  big t ~sport ~off:(a + 4096) (pattern (a + 4096) 8192);
  Raw.settle 0.05;
  big t ~sport ~off:a (pattern a 6000);
  Raw.settle 0.1;
  let rec go r =
    let a = acked t sport in
    if a >= size || r = 0 then ()
    else begin
      big t ~sport ~off:a ~fin:true (pattern a (size - a));
      Raw.settle 0.03;
      go (r - 1)
    end
  in
  go 100;
  Raw.settle 0.2;
  let a2 = acked t sport in
  let intact = Buffer.contents buf = pattern 0 size in
  check "gso_fin_overlap" ((not finned) && intact && a2 = size + 1)
    "FIN past the window taken: %b; at the end %d acknowledged (want %d), intact %b (%d bytes)" finned a2 (size + 1) intact
    (Buffer.length buf)

(* ---------- proof of work for onion services (2026-12-17) ---------- *)

let pow_params ?(suggested = 0) ?(expiration = 0.) () = { T.Hs_pow.seed = String.make 32 's'; suggested_effort = suggested; expiration }

let fake_ip n =
  { T.Hs.lspecs = ""; ip = Ipaddr.V4.localhost; port = 1; rsa_id = String.make 20 'r'; ed_id = None; onion_key = "";
    auth_key = String.make 32 (Char.chr (65 + n)); enc_key = "" }

(* The effort for a request: C's (the suggested effort, raised by the
   introduction point's circuit failures for 120 s, per client), capped;
   torcat's forced one, capped too; an introduction point unusable at 5 *)
let pow_effort () =
  let t = Compat.mk_client () in
  let e ?(owner = "a") s ip = T.Client.pow_effort t ~user:owner ~pubkey:"P" (pow_params ~suggested:s ()) ip in
  let key ?(owner = "a") ip = T.Client.intro_key ~user:owner ~pubkey:"P" ip in
  let note ip = T.Hs_pow.Intro_state.note_unreachable t.hs_intro ~now:(Mock.now ()) (key ip) in
  let ip0 = fake_ip 0 and ip1 = fake_ip 1 in
  let fresh = (e 0 ip0, e 64 ip0, e 5000 ip0) in
  note ip0; note ip0; note ip0;
  let raised = (e 0 ip0, e 0 ip1, e ~owner:"b" 0 ip0, e 600 ip0) in
  note ip0;
  let usable4 = T.Hs_pow.Intro_state.usable t.hs_intro ~now:(Mock.now ()) (key ip0) in
  note ip0;
  let usable5 = T.Hs_pow.Intro_state.usable t.hs_intro ~now:(Mock.now ()) (key ip0) in
  run_wait 121.;
  let later = (e 0 ip0, T.Hs_pow.Intro_state.usable t.hs_intro ~now:(Mock.now ()) (key ip0)) in
  t.pow_test_effort <- Some 77;
  let forced = (e 0 ip0, e 5000 ip1) in
  t.pow_test_effort <- Some 50000;
  let forced_cap = e 0 ip0 in
  check "pow_effort"
    (fresh = (0, 64, 800) && raised = (32, 0, 0, 800) && usable4 && (not usable5) && later = (0, true) && forced = (77, 77)
    && forced_cap = 800)
    "suggested 0/64/5000 -> %d/%d/%d; after 3 failures of one point 0 -> %d (other point %d, other client %d, 600 -> %d); usable after 4: %b, after 5: %b; 121 s later %d, usable %b; forced 77 -> %d/%d, 50000 -> %d"
    (let a, _, _ = fresh in a) (let _, b, _ = fresh in b) (let _, _, c = fresh in c)
    (let a, _, _, _ = raised in a) (let _, b, _, _ = raised in b) (let _, _, c, _ = raised in c) (let _, _, _, d = raised in d)
    usable4 usable5 (fst later) (snd later) (fst forced) (snd forced) forced_cap

(* The test option pow-min-effort (the unikernel's --pow-min-effort,
   torcat's too): the effort is at least N, capped at 800, only for a
   descriptor with v1 parameters whose seed has not expired; 0 changes
   nothing; without v1 parameters never a proof. Each decision says why. *)
let pow_min_effort () =
  let ip0 = fake_ip 0 and ip1 = fake_ip 1 in
  let fresh ?suggested () = pow_params ?suggested ~expiration:(Mock.now () +. 3600.) () in
  let stale ?suggested () = pow_params ?suggested ~expiration:(Mock.now () -. 1.) () in
  let e t ?(ip = ip0) p = T.Client.pow_effort t ~user:"a" ~pubkey:"P" p ip in
  let why t ?(ip = ip0) p = snd (T.Client.pow_decision t ~user:"a" ~pubkey:"P" p ip) in
  let t0 = Compat.mk_client () and t50 = Compat.mk_client ~pow_min_effort:50 () in
  let t5000 = Compat.mk_client ~pow_min_effort:5000 () in
  let plain =
    List.concat_map (fun p -> List.map (fun s -> e t0 (p s)) [ 0; 64; 5000 ])
      [ (fun s -> fresh ~suggested:s ()); (fun s -> stale ~suggested:s ()) ]
  in
  let raised =
    let k = T.Client.intro_key ~user:"a" ~pubkey:"P" ip1 in
    List.iter (fun _ -> T.Hs_pow.Intro_state.note_unreachable t50.hs_intro ~now:(Mock.now ()) k) [ 1; 2; 3 ];
    (e t50 ~ip:ip1 (fresh ()), e t50 ~ip:ip1 (fresh ~suggested:40 ()))
  in
  let with50 = (e t50 (fresh ()), e t50 (fresh ~suggested:64 ()), e t50 (fresh ~suggested:5000 ()), e t50 (stale ()), e t50 (stale ~suggested:64 ())) in
  let clamped = e t5000 (fresh ()) in
  let none = T.Client.pow_decision t50 ~user:"a" ~pubkey:"P" None ip0 in
  let notes =
    [ why t0 (Some (fresh ())); why t0 (Some (fresh ~suggested:5000 ())); why t50 (Some (fresh ())); why t5000 (Some (fresh ()));
      why t50 (Some (stale ())); why t50 ~ip:ip1 (Some (fresh ~suggested:64 ())) ]
  in
  let want_notes =
    [ "none (suggested effort 0)"; "effort 800 (suggested effort 5000, capped at 800)";
      "effort 50 (test option pow-min-effort=50; suggested effort 0)";
      "effort 800 (test option pow-min-effort=5000, capped at 800; suggested effort 0)";
      "none (suggested effort 0; the seed has expired: the test option pow-min-effort does not apply)";
      "effort 512 (suggested effort 64, raised by 3 failures of this introduction point; at least the test option pow-min-effort=50)" ]
  in
  check "pow_min_effort"
    (plain = [ 0; 64; 800; 0; 64; 800 ] && raised = (50, 320) && with50 = (50, 64, 800, 0, 64) && clamped = 800
    && none = (0, "none (the descriptor has no pow-params)") && notes = want_notes)
    "off: %s; 50 after 3 failures: %d, %d; 50: %d, %d, %d, expired %d, %d; 5000: %d; no params: %d %S; notes: %s"
    (String.concat "/" (List.map string_of_int plain)) (fst raised) (snd raised)
    (let a, _, _, _, _ = with50 in a) (let _, b, _, _, _ = with50 in b) (let _, _, c, _, _ = with50 in c)
    (let _, _, _, d, _ = with50 in d) (let _, _, _, _, f = with50 in f) clamped (fst none) (snd none)
    (String.concat " | " (List.map2 (fun n w -> if n = w then "ok" else Printf.sprintf "%S" n) notes want_notes))

(* The decision for a join's requests is on the console at info once per
   join, however many introduction points it tries: a descriptor without
   v1 parameters says so and no proof goes; with the test option and an
   unexpired seed, one proof at the option's effort *)
let pow_note_once () =
  let lines = ref [] in
  Logs.set_reporter
    { Logs.report =
        (fun src level ~over k msgf ->
          msgf (fun ?header:_ ?tags:_ fmt ->
              Format.kasprintf
                (fun m ->
                  if Logs.Src.name src = "tor.client" && level = Logs.Info && String.starts_with ~prefix:"proof of work:" m then
                    lines := m :: !lines;
                  over ();
                  k ())
                fmt)) };
  Logs.Src.list () |> List.iter (fun src -> if Logs.Src.name src = "tor.client" then Logs.Src.set_level src (Some Logs.Info));
  let t = Compat.mk_client ~pow_min_effort:1 () in
  let desc pow = { T.Hs.intro_points = [ fake_ip 0; fake_ip 1 ]; single_onion = false; pow; revision = 0L } in
  let run job d ip = Lwt_main.run (T.Client.proof t ~job ~pubkey:"P" ~blinded:(String.make 32 'b') d ip) in
  let job = T.Client.new_job "a" in
  job.waiters <- 1;
  let bare = List.map (fun ip -> run job (desc None) ip) [ fake_ip 0; fake_ip 1; fake_ip 0 ] in
  let bare_lines = List.rev !lines in
  lines := [];
  let job = T.Client.new_job "a" in
  job.waiters <- 1;
  let d = desc (Some (pow_params ~expiration:(Mock.now () +. 3600.) ())) in
  let proofs = List.map (fun ip -> run job d ip) [ fake_ip 0; fake_ip 1; fake_ip 0 ] in
  let pow_lines = List.rev !lines in
  let decided = List.filter (fun l -> String.starts_with ~prefix:"proof of work: effort 1 (" l) pow_lines in
  let efforts = List.map (function Some (s : T.Hs_pow.solution) -> s.effort | None -> 0) proofs in
  check "pow_note_once"
    (List.for_all Option.is_none bare
    && bare_lines = [ "proof of work: none (the descriptor has no pow-params)" ]
    && efforts = [ 1; 1; 1 ]
    && decided = [ "proof of work: effort 1 (test option pow-min-effort=1; suggested effort 0)" ])
    "no params: %d proofs, lines %s; v1 with the option at 1: efforts %s, lines %s"
    (List.length (List.filter Option.is_some bare)) (String.concat " | " bare_lines)
    (String.concat "/" (List.map string_of_int efforts)) (String.concat " | " pow_lines)

(* The boot option's value: decimal digits only, to 2^32 - 1; a sign, a
   blank, hex, an underscore, nothing, or more is refused (and the
   unikernel ignores it: pow_min_effort_arg) *)
let pow_min_effort_opt () =
  let p = T.Client.pow_min_effort_of_string in
  let good = [ ("0", 0); ("1", 1); ("50", 50); ("0800", 800); ("10000", 10000); ("4294967295", 4294967295) ] in
  let bad = [ ""; "-1"; "-50"; "+5"; " 5"; "5 "; "0x10"; "1_000"; "5e2"; "abc"; "50abc"; "4294967296"; "99999999999"; "1.5" ] in
  let good_ok = List.filter (fun (s, v) -> p s <> Ok v) good and bad_ok = List.filter (fun s -> Result.is_ok (p s)) bad in
  check "pow_min_effort_opt" (good_ok = [] && bad_ok = [])
    "junk accepted: %s; good values refused: %s"
    (String.concat ", " (List.map (fun s -> Printf.sprintf "%S" s) bad_ok))
    (String.concat ", " (List.map (fun (s, _) -> Printf.sprintf "%S" s) good_ok))

(* The unikernel takes --pow-min-effort as a string, as --guard: junk is
   ignored (0, off) with one warning that never repeats it, and does not
   stop the unikernel at boot; unset and 0 say nothing; N > 0 says the
   test option is on *)
let pow_min_effort_arg () =
  let a o = try Ok (T.Client.pow_min_effort_of_arg o) with e -> Error (Printexc.to_string e) in
  let has s sub =
    let n = String.length sub in
    let rec go i = i + n <= String.length s && (String.sub s i n = sub || go (i + 1)) in
    n > 0 && go 0
  in
  let ignoring = "proof of work: ignoring the test option pow-min-effort, expected a decimal number from 0 to 4294967295; proof of work as without it" in
  let good =
    [ (None, (0, None)); (Some "0", (0, None)); (Some "000", (0, None));
      (Some "100", (100, Some "proof of work: test option pow-min-effort=100 (testing only)"));
      (Some "5000", (5000, Some "proof of work: test option pow-min-effort=5000 (testing only)")) ]
  in
  let junk = [ ""; "-1"; "+5"; " 5"; "0x10"; "1_000"; "abc"; "50abc"; "4294967296"; "99999999999"; "1\027[31mX"; "<b>pwn</b>" ] in
  let good_bad = List.filter (fun (o, want) -> a o <> Ok want) good in
  let junk_bad =
    List.filter
      (fun s -> match a (Some s) with Ok (0, Some w) -> w <> ignoring || (String.length s >= 2 && has w s) | _ -> true)
      junk
  in
  let show o = match o with None -> "unset" | Some s -> Printf.sprintf "%S" s in
  let got o = match a o with Ok (n, w) -> Printf.sprintf "%d, %s" n (Option.value w ~default:"no warning") | Error e -> "raised " ^ e in
  check "pow_min_effort_arg" (good_bad = [] && junk_bad = [])
    "%d values and unset, %d junk values (each: 0 and the same warning); %s; wrong: %s"
    (List.length good - 1) (List.length junk)
    (show (Some "abc") ^ " -> " ^ got (Some "abc"))
    (String.concat "; " (List.map (fun o -> show o ^ " -> " ^ got o) (List.map fst good_bad @ List.map Option.some junk_bad)))

(* A join's solving time is bounded: past it, no proof (the request goes
   without), and nothing left for the next *)
let pow_budget () =
  let t = Compat.mk_client () in
  let job = T.Client.new_job "a" in
  job.waiters <- 1;
  job.pow_left <- 2.;
  let t0 = Unix.gettimeofday () in
  let r = Lwt_main.run (T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1_000_000) in
  let dt = Unix.gettimeofday () -. t0 in
  let t1 = Unix.gettimeofday () in
  let r2 = Lwt_main.run (T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1) in
  let dt2 = Unix.gettimeofday () -. t1 in
  check "pow_budget"
    (r = None && dt >= 1.9 && dt < 3. && job.pow_left = 0. && r2 = None && dt2 < 0.1 && not (Lwt_mutex.is_locked t.pow_lock))
    "effort 10^6 with 2 s left: %s after %.2f s, %.1f s left; then effort 1: %s in %.3f s; solver free: %b"
    (if r = None then "no proof" else "a proof") dt job.pow_left (if r2 = None then "no proof" else "a proof") dt2
    (not (Lwt_mutex.is_locked t.pow_lock))

(* A client that goes away stops its wait; the last one stops the solve *)
let pow_abandoned () =
  let t = Compat.mk_client () in
  let job = T.Client.new_job "a" in
  let result, _ = Lwt.wait () in
  let gone1, go1 = Lwt.wait () and gone2, go2 = Lwt.wait () in
  let w1 = outcome (T.Client.wait_join job result ~gone:gone1 ()) and w2 = outcome (T.Client.wait_join job result ~gone:gone2 ()) in
  let solving = outcome (T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1_000_000) in
  run_wait 0.3;
  Lwt.wakeup go1 ();
  run_wait 0.3;
  let after_one = (state w1, state solving, job.waiters) in
  Lwt.wakeup go2 ();
  run_wait 0.3;
  let after_two = (state w2, state solving, job.waiters, Lwt_mutex.is_locked t.pow_lock) in
  let a1, s1, n1 = after_one and a2, s2, n2, locked = after_two in
  check "pow_abandoned"
    (contains a1 "went away" && s1 = "STILL PENDING" && n1 = 1 && contains a2 "went away" && s2 = "Tor.Client.Abandoned" && n2 = 0 && not locked)
    "one of two clients gone: %s, solve %s, %d waiting; both: %s, solve %s, %d waiting, solver held: %b" a1 s1 n1 a2 s2 n2 locked

(* Waiting for the solver's turn counts toward the budget, and ends when the
   clients go; a wait given up leaves nothing queued *)
let pow_wait () =
  let t = Compat.mk_client () in
  let hold = Lwt_main.run (T.Client.pow_turn t "x") in
  let job = T.Client.new_job "a" in
  job.waiters <- 1;
  job.pow_left <- 1.;
  let t0 = Unix.gettimeofday () in
  let r = Lwt_main.run (T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:10) in
  let dt = Unix.gettimeofday () -. t0 in
  let queued = Hashtbl.mem t.pow_queue "a" in
  let job2 = T.Client.new_job "b" in
  let result, _ = Lwt.wait () and gone, go = Lwt.wait () in
  let w = outcome (T.Client.wait_join job2 result ~gone ()) in
  let p = outcome (T.Client.solve_proof t ~job:job2 ~blinded:(String.make 32 'b') (pow_params ()) ~effort:10) in
  run_wait 0.2;
  Lwt.wakeup go ();
  run_wait 0.2;
  let ab = state p and wa = state w in
  hold ();
  let free = (not (Lwt_mutex.is_locked t.pow_lock)) && Hashtbl.length t.pow_queue = 0 in
  check "pow_wait"
    (r = None && dt >= 0.9 && dt < 1.5 && job.pow_left = 0. && (not queued) && contains ab "Abandoned" && contains wa "went away" && free)
    "solver busy, 1 s left: %s after %.2f s, still queued: %b; client gone while waiting: %s / %s; solver free afterwards: %b"
    (if r = None then "no proof" else "a proof") dt queued ab wa free

(* A SOCKS client that goes away while its onion connection waits (as for a
   proof of work) stops its wait: an end of file (FIN) or a reset. The last
   client to go abandons the join (its solve stops). *)
let socks_gone () =
  let flow, _r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let host = "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion" in
  let pubkey = Result.get_ok (T.Hs.parse_address host) in
  (* this client's join for the service, under way and never done *)
  let job = T.Client.new_job "x" in
  let result, _ = Lwt.wait () in
  let iso = Socks.isolation (Option.get (Socks.listener Socks.port)) ~client:(Term.client_id t.ctx Raw.cli_ip) ~auth:"" ~host ~dport:80 in
  Hashtbl.replace tor.hs_inflight (iso ^ "\000onion\000" ^ pubkey) (result, job);
  let req = "\005\001\000\003" ^ String.make 1 (Char.chr (String.length host)) ^ host ^ "\000\080" in
  let open_one p =
    if not (Raw.handshake t ~sport:p) then failwith "handshake";
    Raw.settle 0.1;
    Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) hello;
    Raw.settle 0.2;
    Raw.seg t ~sport:p ~seq:(Int32.add Raw.c0 4l) ~ack:(Int32.add (Raw.isn t p) 3l) ~flags:(Raw.ack lor Raw.psh) req;
    Raw.settle 0.3
  in
  let after = Int32.add (Int32.add Raw.c0 4l) (Int32.of_int (String.length req)) in
  let replied p = Raw.any t p (fun o -> String.length o.data >= 2 && String.sub o.data 0 2 = "\005\001") in
  let closed p = Raw.any t p (fun o -> o.flags land (Raw.fin lor Raw.rst) <> 0) in
  let a = 36000 and b = 36001 in
  open_one a;
  open_one b;
  let both = job.waiters in
  run_wait 5.;
  let still = (job.waiters, replied a || replied b) in
  (* b closes its side (FIN) *)
  Raw.seg t ~sport:b ~seq:after ~ack:(Int32.add (Raw.isn t b) 3l) ~flags:(Raw.ack lor Raw.fin) "";
  run_wait 2.;
  let after_fin = (job.waiters, replied b || closed b, Lwt.is_sleeping job.abandoned) in
  (* the client acknowledges our FIN, as TCP does: a closing connection stays tracked until it is gone (Term.linger) *)
  Raw.close_peer ~fin:false t ~sport:b;
  (* a resets *)
  Raw.seg t ~sport:a ~seq:after ~ack:0l ~flags:Raw.rst "";
  run_wait 2.;
  let w1, r1, s1 = after_fin in
  check "socks_gone"
    (both = 2 && still = (2, false) && w1 = 1 && r1 && s1 && job.waiters = 0 && not (Lwt.is_sleeping job.abandoned) && t.ctx.n_flows = 0)
    "two SOCKS clients wait for the same onion join: %d waiting, after 5 s %d (replied: %b); one sends FIN: %d waiting, it is answered/closed %b, join still wanted %b; the other resets: %d waiting, join abandoned %b, %d flows"
    both (fst still) (snd still) w1 r1 s1 job.waiters (not (Lwt.is_sleeping job.abandoned)) t.ctx.n_flows

(* Expired parameters are solved for all the same, as C does (it checks
   expiry only when it picks a cached descriptor for a new stream) *)
let pow_expired () =
  let t = Compat.mk_client () in
  let job = T.Client.new_job "a" in
  job.waiters <- 1;
  let desc =
    { T.Hs.intro_points = []; single_onion = false; revision = 0L;
      pow = Some { T.Hs_pow.seed = String.make 32 's'; suggested_effort = 1; expiration = Mock.now () -. 3600. } }
  in
  let blinded = String.make 32 'b' in
  let r = Lwt_main.run (T.Client.proof t ~job ~pubkey:"P" ~blinded desc (fake_ip 0)) in
  let ok = match r with Some s -> s.effort = 1 && T.Hs_pow.verify ~blinded_id:blinded ~seed:(String.make 32 's') s = Valid | None -> false in
  let none = Lwt_main.run (T.Client.proof t ~job ~pubkey:"P" ~blinded { desc with pow = None } (fake_ip 0)) = None in
  check "pow_expired" (ok && none) "parameters expired an hour ago, effort 1: %s; no parameters: %s"
    (if ok then "a good proof" else "NO PROOF") (if none then "no proof" else "A PROOF")

(* The last client gone, then one back: the join is wanted again *)
let pow_rejoin () =
  let t = Compat.mk_client () in
  let job = T.Client.new_job "a" in
  let result, _ = Lwt.wait () and gone, go = Lwt.wait () in
  let w1 = outcome (T.Client.wait_join job result ~gone ()) in
  Lwt.wakeup go ();
  run_wait 0.1;
  let left = (state w1, Lwt.is_sleeping job.abandoned) in
  let _w2 = T.Client.wait_join job result () in
  let back = (job.waiters, Lwt.is_sleeping job.abandoned) in
  let r = Lwt_main.run (T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1) in
  check "pow_rejoin"
    (contains (fst left) "went away" && (not (snd left)) && back = (1, true) && r <> None)
    "the only client went: %s, join abandoned %b; another came: %d waiting, wanted %b; its solve: %s" (fst left)
    (not (snd left)) (fst back) (snd back) (if r = None then "no proof" else "a proof")

(* A join that needs a proof and finds everything at hand (a cached
   descriptor, a free build slot, a free solver) reaches its solve before
   it first waits: its client must already count as waiting for it *)
let pow_cached_join () =
  let flow, _r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let pubkey = Result.get_ok (T.Hs.parse_address "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion") in
  let desc =
    { T.Hs.intro_points = [ fake_ip 0 ]; single_onion = false; revision = 1L;
      pow = Some { T.Hs_pow.seed = String.make 32 's'; suggested_effort = 1; expiration = Mock.now () +. 3600. } }
  in
  Hashtbl.replace t.hs_descs ("o\000" ^ pubkey)
    { T.Client.hd_tp = T.Hs.current_period t.consensus; hd_desc = desc; hd_blinded = String.make 32 'b'; hd_at = Mock.now ();
      hd_failed = false; hd_pow_retry = 0. };
  let p = outcome (T.Client.hs_circuit_for ~owner:"o" t ~isolation:"i" ~pubkey) in
  let job = Hashtbl.fold (fun _ (_, j) _ -> Some j) t.hs_inflight None in
  run_wait 3.;
  let r = state p in
  let proofs = match job with Some j -> String.concat "," j.proofs | None -> "?" in
  let solved = match job with Some j -> j.spare <> None || j.proofs <> [] | None -> false in
  check "pow_cached_join" ((not (contains r "no client waits")) && solved)
    "cached descriptor (suggested effort 1), free slot and solver: the join %s; a proof solved: %b (sent: %s)" r solved proofs

(* A join cancelled (its deadline) while it waits for the solver's turn
   stops waiting, and solves nothing later *)
let pow_cancel_wait () =
  let t = Compat.mk_client () in
  let hold = Lwt_main.run (T.Client.pow_turn t "x") in
  let job = T.Client.new_job "a" in
  job.waiters <- 1;
  let p = T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1 in
  let o = outcome p in
  run_wait 0.2;
  Lwt.cancel p;
  run_wait 0.2;
  hold ();
  run_wait 0.5;
  let r = state o and free = (not (Lwt_mutex.is_locked t.pow_lock)) && Hashtbl.length t.pow_queue = 0 in
  check "pow_cancel_wait" (contains r "Canceled" && free && job.spare = None)
    "cancelled while the solver was busy: %s; solver free and nothing queued once the other solve ended: %b; a proof solved later: %b" r free
    (job.spare <> None)

(* A join cancelled while it solves: the solve stops, the solver is free *)
let pow_cancel_solve () =
  let t = Compat.mk_client () in
  let job = T.Client.new_job "a" in
  job.waiters <- 1;
  let p = T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1_000_000 in
  let o = outcome p in
  run_wait 0.5;
  let busy = Lwt_mutex.is_locked t.pow_lock in
  Lwt.cancel p;
  run_wait 0.3;
  let r = state o and free = (not (Lwt_mutex.is_locked t.pow_lock)) && Hashtbl.length t.pow_queue = 0 in
  check "pow_cancel_solve" (busy && contains r "Canceled" && free) "solving: %b; cancelled: %s; solver free: %b" busy r free

(* Turns: one solve at a time, each client's further requests behind its own *)
let pow_turns () =
  let t = Compat.mk_client () in
  let order = ref [] in
  let take name owner =
    let* release = T.Client.pow_turn t owner in
    order := name :: !order;
    let* () = Lwt_unix.sleep 0.02 in
    release ();
    Lwt.return_unit
  in
  (* asked for in this order (a list's elements are evaluated right to left) *)
  let ps = List.map (fun (n, o) -> take n o) [ ("a1", "a"); ("a2", "a"); ("a3", "a"); ("b1", "b"); ("c1", "c"); ("b2", "b") ] in
  Lwt_main.run (Lwt.join ps);
  let got = String.concat " " (List.rev !order) in
  check "pow_turns" (got = "a1 b1 c1 a2 b2 a3" && Hashtbl.length t.pow_queue = 0) "turns: %s; queues left: %d" got (Hashtbl.length t.pow_queue)

(* While it solves a join holds no build slot, and the time is not counted
   toward its build deadline *)
let pow_off_slot () =
  let t = Compat.mk_client () in
  Lwt_main.run (T.Client.acquire_slot ~owner:"a" t);
  let st = { T.Client.holding = true; solving = false; excluded = 0. } in
  let during = ref (-1) in
  let start = Mock.now () in
  let dl = T.Client.join_deadline t ~start st in
  let dl_state = outcome dl in
  let r = Lwt_main.run (T.Client.off_slot t ~owner:"a" st (fun () -> during := t.building; let* () = wait 100. in Lwt.return 7)) in
  let back = (t.building, st.holding, st.excluded) in
  let fired_at = ref 0. in
  Lwt.on_failure dl (fun _ -> fired_at := Mock.now () -. start);
  run_wait 175.;
  let early = state dl_state in
  run_wait 115.;
  let late = state dl_state in
  let r2 = Lwt_main.run (outcome (T.Client.off_slot t ~owner:"a" st (fun () -> Lwt.fail T.Client.Abandoned))) in
  let b, h, x = back in
  check "pow_off_slot"
    (r = 7 && !during = 0 && b = 1 && h && x >= 99. && x < 102. && early = "STILL PENDING" && contains late "Timeout"
    && !fired_at >= 279. && !fired_at < 292. && contains r2 "Abandoned" && t.building = 0 && not st.holding)
    "slots during the solve: %d, after: %d (holding %b), %.1f s excluded; deadline at 175 s: %s, fired at %.0f s; an abandoned solve leaves %d slots"
    !during b h x early !fired_at t.building

(* Each way a request through an introduction point can fail, through the
   client's own handling (introduce_through), noted as C notes it
   (hs_client_circuit_cleanup_on_free, handle_introduce_ack_bad): a timeout
   while the circuit is built nothing, one after INTRODUCE1 [timed_out]; a
   NACK [error]; a DESTROY or a failed extend unreachable, before or after
   the send; our own failure to build any circuit (not ready) nothing; a
   cancelled join nothing (and
   it ends). The first two kinds make the point unusable at once, the
   third at 5; all for 120 s. *)
let pow_intro_state () =
  let t = Compat.mk_client () in
  let key ip = T.Client.intro_key ~user:"a" ~pubkey:"P" ip in
  let entry ip =
    match Hashtbl.find_opt t.hs_intro (key ip) with
    | None -> "-"
    | Some e ->
        Printf.sprintf "%s%s%d%s" (if e.error then "E" else "") (if e.timed_out then "T" else "") e.unreachable
          (if T.Hs_pow.Intro_state.usable t.hs_intro ~now:(Mock.now ()) (key ip) then "" else "x")
  in
  let go ip f =
    Lwt_main.run
      (Lwt.catch
         (fun () -> Lwt.map (function Ok () -> "ok" | Error e -> e) (T.Client.introduce_through t ~user:"a" ~pubkey:"P" ip f))
         (fun e -> Lwt.return (Printexc.to_string e)))
  in
  let before e = fun ~sent:_ -> Lwt.fail e in
  let after e = fun ~sent -> sent (); Lwt.fail e in
  let ack st = fun ~sent -> sent (); Lwt.return (Ok ((), st)) in
  let ip n = fake_ip n in
  (* not ready: our own failure, which C would not have launched a circuit into *)
  t.blocked <- Some "waiting for the guard's microdescriptor";
  let r =
    [ go (ip 0) (before (T.Circuit.Circuit_closed "timeout")); go (ip 1) (after (T.Circuit.Circuit_closed "timeout"));
      go (ip 2) (after T.Io.Timeout); go (ip 3) (ack 1); go (ip 4) (ack (-1)); go (ip 5) (before (T.Circuit.Circuit_closed "destroyed"));
      go (ip 6) (after (T.Circuit.Circuit_closed "destroyed")); go (ip 7) (fun ~sent:_ -> let* _ = T.Client.internal_circuit t in Lwt.fail Exit);
      go (ip 8) (before Lwt.Canceled); go (ip 9) (ack 0); go (ip 10) (fun ~sent:_ -> Lwt.return (Error "bad key")) ]
  in
  t.blocked <- None;
  let got = String.concat " " (List.init 11 (fun n -> entry (ip n))) in
  for _ = 1 to 4 do ignore (go (ip 5) (before (Failure "extend refused"))) done;
  let five = entry (ip 5) in
  run_wait 121.;
  let later = String.concat " " (List.init 11 (fun n -> entry (ip n))) in
  let usable_later = List.for_all (fun n -> T.Hs_pow.Intro_state.usable t.hs_intro ~now:(Mock.now ()) (key (ip n))) (List.init 11 Fun.id) in
  check "pow_intro_state"
    (got = "- T0x T0x E0x E0x 1 1 - - - -" && five = "5x" && usable_later
    && contains (List.nth r 8) "Canceled" && List.nth r 9 = "ok" && contains (List.nth r 3) "status 1" && List.nth r 10 = "bad key"
    && List.nth r 7 = "Failure(\"waiting for the guard's microdescriptor\")")
    "noted: %s (want - T0x T0x E0x E0x 1 1 - - - -); after 4 more failed extends: %s; 121 s later: %s, all usable %b; results: %s"
    got five later usable_later (String.concat " | " r)

(* The solver's context (2.2 MB of tables and the HashX scratch) is made
   for a solve and dropped right after it unless another solve waits for
   its turn, which then uses it (before: kept until 5 idle minutes); the
   janitor still drops one left idle, never during a solve *)
let pow_ctx () =
  let t = Compat.mk_client () in
  let job owner = let j = T.Client.new_job owner in j.waiters <- 1; j in
  let solve j = T.Client.solve_proof t ~job:j ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1 in
  let r1 = Lwt_main.run (solve (job "a")) in
  let dropped_alone = t.pow_ctx = None in
  (* two clients at once: the second waits for its turn *)
  let seen = ref [] in
  let p = Lwt.both (solve (job "a")) (solve (job "b")) in
  let rec watch () =
    (match t.pow_ctx with Some c when not (List.memq c !seen) -> seen := c :: !seen | _ -> ());
    if Lwt.is_sleeping p then let* () = Lwt.pause () in watch () else Lwt.return_unit
  in
  let r2, r3 = Lwt_main.run (let* () = watch () in p) in
  let shared = List.length !seen = 1 and dropped_after = t.pow_ctx = None in
  (* one left idle (as a solve stopped under way may leave it): the janitor's *)
  t.pow_ctx <- Some (T.Equix.create ());
  t.pow_ctx_used <- Mock.now ();
  let hold = Lwt_main.run (T.Client.pow_turn t "x") in
  run_wait 310.;
  T.Client.sweep_hs t;
  let kept_busy = t.pow_ctx <> None in
  hold ();
  T.Client.sweep_hs t;
  let swept = t.pow_ctx = None in
  check "pow_ctx"
    (r1 <> None && r2 <> None && r3 <> None && dropped_alone && shared && dropped_after && kept_busy && swept)
    "a solve alone: context dropped after it %b; two at once: %d context(s) made, dropped after the second %b; one idle 310 s while the solver is busy: kept %b; free: swept %b"
    dropped_alone (List.length !seen) dropped_after kept_busy swept

(* Directory work and the solver keep out of each other's way, each wait
   bounded: a solve waits while directory work is under way (here 5 s,
   then it ends: the solve goes then), at most pow_dir_wait (30 s) when it
   does not end; a consensus refresh waits for a solve under way (the
   solver's turn held here 5 s), then goes, and drops the idle context *)
let pow_dir () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let job () = let j = T.Client.new_job "a" in j.waiters <- 1; j in
  let solve () = T.Client.solve_proof t ~job:(job ()) ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1 in
  t.dir_busy <- 1;
  let p = solve () in
  run_wait 5.;
  let waited = Lwt.is_sleeping p && t.pow_ctx = None in
  t.dir_busy <- 0;
  (* the solve itself takes CPU time, which the mock clock scales: up to 30 s of it *)
  let settle p limit = let t0 = Mock.now () in while Lwt.is_sleeping p && Mock.now () -. t0 < limit do run_wait 0.5 done in
  settle p 30.;
  let went = match Lwt.state p with Lwt.Return (Some _) -> true | _ -> false in
  t.dir_busy <- 1;
  let t0 = Mock.now () in
  let p2 = solve () in
  run_wait 20.;
  let still = Lwt.is_sleeping p2 in
  settle p2 40.;
  let bounded = (match Lwt.state p2 with Lwt.Return (Some _) -> true | _ -> false) && Mock.now () -. t0 < 60. in
  t.dir_busy <- 0;
  (* the refresh behind a solve *)
  r.not_modified <- true;
  r.serve <- (fun ~hop:_ p -> if contains p "consensus" then Some "x" else Mock.serve_mds p);
  t.pow_ctx <- Some (T.Equix.create ());
  let hold = Lwt_main.run (T.Client.pow_turn t "x") in
  let rf = T.Client.refresh_result t in
  run_wait 5.;
  let held_back = Lwt.is_sleeping rf && r.dir_heads = [] in
  hold ();
  run_wait 3.;
  let refreshed = (match Lwt.state rf with Lwt.Return `Same -> true | _ -> false) && r.dir_heads <> [] && t.pow_ctx = None in
  check "pow_dir" (waited && went && still && bounded && held_back && refreshed)
    "a solve during directory work: waits %b, goes when it ends %b; work that does not end: still waiting at 20 s %b, a proof by 60 s %b; a refresh behind a solve: held back %b, then goes, the idle context dropped %b"
    waited went still bounded held_back refreshed

(* A SOCKS client that sends its data, then closes (FIN), while its onion
   join waits: C tor closes such a connection (connection_edge_reached_eof,
   whatever was sent before); the client no longer waits, and the last one
   gone abandons the join *)
let gone_after_data () =
  let flow, _r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let host = "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion" in
  let pubkey = Result.get_ok (T.Hs.parse_address host) in
  let job = T.Client.new_job "x" in
  let result, _ = Lwt.wait () in
  let iso = Socks.isolation (Option.get (Socks.listener Socks.port)) ~client:(Term.client_id t.ctx Raw.cli_ip) ~auth:"" ~host ~dport:80 in
  Hashtbl.replace tor.hs_inflight (iso ^ "\000onion\000" ^ pubkey) (result, job);
  let req = "\005\001\000\003" ^ String.make 1 (Char.chr (String.length host)) ^ host ^ "\000\080" in
  let p = 36010 in
  if not (Raw.handshake t ~sport:p) then failwith "handshake";
  Raw.settle 0.1;
  Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) hello;
  Raw.settle 0.2;
  Raw.seg t ~sport:p ~seq:(Int32.add Raw.c0 4l) ~ack:(Int32.add (Raw.isn t p) 3l) ~flags:(Raw.ack lor Raw.psh) req;
  Raw.settle 0.3;
  let after = Int32.add (Int32.add Raw.c0 4l) (Int32.of_int (String.length req)) in
  let data = "GET / HTTP/1.1\r\nHost: x.onion\r\n\r\n" in
  Raw.seg t ~sport:p ~seq:after ~ack:(Int32.add (Raw.isn t p) 3l) ~flags:(Raw.ack lor Raw.psh) data;
  Raw.settle 0.3;
  let w_data = job.waiters in
  let after = Int32.add after (Int32.of_int (String.length data)) in
  Raw.seg t ~sport:p ~seq:after ~ack:(Int32.add (Raw.isn t p) 3l) ~flags:(Raw.ack lor Raw.fin) "";
  run_wait 5.;
  let w_fin = job.waiters and abandoned = not (Lwt.is_sleeping job.abandoned) in
  check "gone_after_data" (w_data = 1 && w_fin = 0 && abandoned)
    "SOCKS client waits for an onion join: %d waiting; it sent data then FIN, 5 s later: %d waiting, join abandoned %b" w_data w_fin
    abandoned

(* The same through the transparent path, where the client speaks first
   (its TCP connection is already up), then closes (FIN); and a FIN with
   no data before it *)
let gone_transparent ?(send = true) () =
  let flow, _r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let host = "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion" in
  let pubkey = Result.get_ok (T.Hs.parse_address host) in
  let ip = Option.get (Term.Automap.map t.ctx.automap ~client:Raw.cli_ip host) in
  t.dst <- ip;
  t.dport <- 80;
  let job = T.Client.new_job "x" in
  let result, _ = Lwt.wait () in
  let iso = Printf.sprintf "%s/%d" (Term.client_id t.ctx Raw.cli_ip) 80 in
  Hashtbl.replace tor.hs_inflight (iso ^ "\000onion\000" ^ pubkey) (result, job);
  let p = if send then 36020 else 36021 in
  if not (Raw.handshake t ~sport:p) then failwith "handshake";
  Raw.settle 0.3;
  let w_conn = job.waiters in
  let data = "GET / HTTP/1.1\r\nHost: x.onion\r\n\r\n" in
  if send then Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) data;
  Raw.settle 0.3;
  let w_data = job.waiters in
  Raw.seg t ~sport:p ~seq:(Int32.add (Int32.succ Raw.c0) (Int32.of_int (if send then String.length data else 0)))
    ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.fin) "";
  run_wait 5.;
  let w_fin = job.waiters and abandoned = not (Lwt.is_sleeping job.abandoned) in
  let name = if send then "gone_transparent" else "gone_transparent_fin" in
  check name (w_conn = 1 && w_data = 1 && w_fin = 0 && abandoned)
    "transparent client to an onion: %d waiting after connect, %d after %s; FIN, 5 s later: %d waiting, join abandoned %b" w_conn w_data
    (if send then "its request" else "nothing") w_fin abandoned

(* What a client sends while its connection is set up is kept, in order,
   and goes first once it is: a transparent client to an exit sends two
   pieces while its first BEGIN gets no answer (the connection is retried
   on another circuit after 60 s) *)
let connect_data_kept () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let answer = ref false in
  r.on_begin <- (fun ~circ:_ ~n:_ -> if !answer then `Connected else `Silent);
  let p = 36030 in
  if not (Raw.handshake t ~sport:p) then failwith "handshake";
  Raw.settle 0.3;
  let a = "GET / HTTP/1.1\r\n" and b = "Host: example.com\r\n\r\n" in
  Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) a;
  Raw.settle 0.3;
  Raw.seg t ~sport:p ~seq:(Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length a))) ~ack:(Int32.succ (Raw.isn t p))
    ~flags:(Raw.ack lor Raw.psh) b;
  Raw.settle 0.3;
  let before = Buffer.contents r.client_bytes in
  answer := true;
  run_wait 75.;
  let got = Buffer.contents r.client_bytes in
  check "connect_data_kept" (before = "" && got = a ^ b && r.begins >= 2 && t.ctx.n_flows = 1)
    "sent while connecting: %S then %S; at the exit before the connection: %S; after (BEGINs %d): %S (%d DATA cells); flows %d" a b before
    r.begins got r.data_from_client t.ctx.n_flows

(* Onion joins parked for the solver (here held by another client) leave
   the build-wait counts that exit circuits share: client a's 16 joins
   would otherwise refuse its own exit circuit ("too many circuits waiting
   to be built for this client"), and with client b's 16 more a third
   client's. At most 4 per client and 8 in all are parked, and once 4 are,
   one for each client that has none (b's others are not: pow_users); the
   others go on without a proof at once. *)
let pow_parked_share () =
  let flow, _r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let pubkey = Result.get_ok (T.Hs.parse_address "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion") in
  let desc =
    { T.Hs.intro_points = [ fake_ip 0 ]; single_onion = false; revision = 1L;
      pow = Some { T.Hs_pow.seed = String.make 32 's'; suggested_effort = 1_000_000; expiration = Mock.now () +. 3600. } }
  in
  List.iter
    (fun o ->
      Hashtbl.replace t.hs_descs (o ^ "\000" ^ pubkey)
        { T.Client.hd_tp = T.Hs.current_period t.consensus; hd_desc = desc; hd_blinded = String.make 32 'b'; hd_at = Mock.now ();
          hd_failed = false; hd_pow_retry = 0. })
    [ "a"; "b" ];
  (* one solve under way for another client *)
  let hold = Lwt_main.run (T.Client.pow_turn t "x") in
  let joins o =
    List.init T.Client.max_waiting_per_client (fun i ->
        outcome (T.Client.hs_circuit_for ~owner:o t ~isolation:(Printf.sprintf "%s%d" o i) ~pubkey))
  in
  let ja = joins "a" in
  run_wait 2.;
  let pa = (t.pow_parked, T.Client.count t.pow_parked_by "a", T.Client.count t.client_waiting "a") in
  let exit_a = Lwt_main.run (outcome (T.Client.circuit_for ~owner:"a" t ~isolation:"exit-a" ~port:443)) in
  let jb = joins "b" in
  run_wait 2.;
  let pb = (t.pow_parked, T.Client.count t.pow_parked_by "b", t.waiting) in
  let exit_c = Lwt_main.run (outcome (T.Client.circuit_for ~owner:"c" t ~isolation:"exit-c" ~port:443)) in
  hold ();
  (* every join over: its budget, then its build deadline (the 310 s backstop) *)
  run_wait 400.;
  let states = tally (List.map state (ja @ jb)) in
  let after = (t.pow_parked, Hashtbl.length t.pow_parked_by, t.waiting) in
  let p1, pa1, wa = pa and p2, pb2, w2 = pb in
  check "pow_parked_share"
    (p1 = 4 && pa1 = 4 && p2 = 5 && pb2 = 1 && (not (contains exit_a "waiting")) && (not (contains exit_c "waiting")) && after = (0, 0, 0))
    "16 onion joins of client a, the solver busy: parked %d (a: %d), a's build waits %d; a's exit circuit: %s; 16 more of client b: parked %d (b: %d), build waits %d; client c's exit circuit: %s; at the end parked %d, %d clients, build waits %d; the joins: %s"
    p1 pa1 wa exit_a p2 pb2 w2 exit_c (let x, _, _ = after in x) (let _, y, _ = after in y) (let _, _, z = after in z) states

(* The places for joins parked for the solver, and its turns, are shared by
   the calls of a qube, not taken by one: a call has at most 2 of its qube's
   4 places, a client that has one no other once 4 of the 8 are taken, and
   the calls take turns in their qube's queue. Before, one call took its
   qube's 4, two clients all 8, and a call's next solve went before another
   call's first. *)
let pow_users () =
  let t = Compat.mk_client () in
  let hold = Lwt_main.run (T.Client.pow_turn t "x") in
  let order = ref [] in
  (* a join of [user] that holds its build slot and asks for a proof; whether it is parked *)
  let ask owner user =
    let job = T.Client.new_job ~user owner in
    job.waiters <- 1;
    Lwt_main.run (T.Client.acquire_slot ~owner t);
    t.waiting <- t.waiting + 1;
    T.Client.bump t.client_waiting owner 1;
    let st = { T.Client.holding = true; solving = false; excluded = 0. } in
    job.off_slot <- T.Client.off_slot ~user t ~owner st;
    let p = T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1 in
    let parked = Lwt.is_sleeping p in
    Lwt.on_termination p (fun () ->
        if parked then order := user :: !order;
        T.Client.release_slot ~owner t;
        t.waiting <- t.waiting - 1;
        T.Client.bump t.client_waiting owner (-1));
    parked
  in
  let one = List.map (ask "q") [ "q/1"; "q/1"; "q/1" ] in
  let calls = List.map (ask "q") [ "q/2"; "q/3"; "q/4" ] in
  let client = List.map (ask "c") [ "c"; "c" ] in
  let rest = List.map (fun o -> ask o o) [ "d"; "e"; "f"; "g" ] in
  let parked = t.pow_parked in
  hold ();
  let t0 = Mock.now () in
  while t.pow_parked > 0 && Mock.now () -. t0 < 60. do run_wait 0.1 done;
  let turns = String.concat " " (List.rev !order) in
  let left = t.pow_parked + Hashtbl.length t.pow_parked_by + Hashtbl.length t.pow_queue + t.building + t.waiting in
  let show l = String.concat "" (List.map (fun p -> if p then "p" else "-") l) in
  check "pow_users"
    (show one = "pp-" && show calls = "pp-" && show client = "p-" && show rest = "ppp-" && parked = 8
    && turns = "q/1 c d e f q/2 q/3 q/1" && left = 0)
    "parked: 3 joins of one call %s, three other calls of its qube %s, 2 of another client %s, four more clients %s, %d in all; the turns: %s; left at the end: %d"
    (show one) (show calls) (show client) (show rest) parked turns left

(* A join's rounds (join_rounds): a rendezvous-side failure is retried with
   the same descriptor, three rendezvous in all, and never marks it failed;
   an introduction failure marks it and, if it was cached, a fresh one gets
   its own rounds; a join's end and our own not being ready stop at once *)
let rendezvous_retry () =
  let run ~cached script =
    let calls = ref [] and failed = ref 0 and fetched = ref 0 and retried = ref [] in
    let attempt d =
      let n = List.length !calls in
      calls := d :: !calls;
      match List.nth_opt script n with
      | Some (Ok v) -> Lwt.return v
      | Some (Error e) -> Lwt.fail e
      | None -> Lwt.fail (Failure "script over")
    in
    let r =
      Lwt_main.run
        (Lwt.catch
           (fun () ->
             let* v =
               T.Client.join_rounds ~on_retry:(fun why -> retried := why :: !retried) ~cached ~failed:(fun () -> incr failed)
                 ~fresh:(fun () -> incr fetched; Lwt.return "fresh") attempt "cached"
             in
             Lwt.return ("ok " ^ v))
           (fun e -> Lwt.return (Printexc.to_string e)))
    in
    Printf.sprintf "%s [%s] failed %d fetched %d%s" r (String.concat "," (List.rev !calls)) !failed !fetched
      (if !retried = [] then "" else " retried for: " ^ String.concat "; " (List.rev !retried))
  in
  let rv = T.Client.Rendezvous_failed "no RENDEZVOUS2: timeout" and intro = Failure "no introduction point took the request" in
  let a = run ~cached:true [ Error rv; Error rv; Ok "joined" ] in
  let b = run ~cached:true [ Error rv; Error rv; Error rv; Ok "joined" ] in
  let c = run ~cached:true [ Error rv; Error intro; Error rv; Ok "joined" ] in
  let d = run ~cached:false [ Error intro; Ok "joined" ] in
  let e = run ~cached:true [ Error rv; Error T.Client.Abandoned ] in
  let f = run ~cached:true [ Error (T.Client.Not_ready "network down") ] in
  check "rendezvous_retry"
    (a = "ok joined [cached,cached,cached] failed 0 fetched 0 retried for: no RENDEZVOUS2: timeout; no RENDEZVOUS2: timeout"
    && b = "Failure(\"no RENDEZVOUS2: timeout\") [cached,cached,cached] failed 0 fetched 0 retried for: no RENDEZVOUS2: timeout; no RENDEZVOUS2: timeout"
    && c = "ok joined [cached,cached,fresh,fresh] failed 1 fetched 1 retried for: no RENDEZVOUS2: timeout; no RENDEZVOUS2: timeout"
    && contains d "no introduction point" && contains d "[cached] failed 1 fetched 0"
    && e = "Tor.Client.Abandoned [cached,cached] failed 0 fetched 0 retried for: no RENDEZVOUS2: timeout"
    && f = "Failure(\"network down\") [cached] failed 0 fetched 0")
    "two rendezvous failures, then joined: %s; three: %s; one, an introduction failure, one: %s; not cached, an introduction failure: %s; abandoned: %s; not ready: %s"
    a b c d e f

(* ---------- the control port (2026-12-17) ----------

   Whonix workstations' control port at gw:9051 and 10.152.152.10:9051
   (unikernel/control.ml; the bytes are checked in unix/controltest): how
   Term serves it. Raw control clients, Tor pending or on the mock
   network. *)

let ctl_stem =
  "PROTOCOLINFO 1\r\nAUTHENTICATE\r\nSETEVENTS \r\nGETCONF __OwningControllerProcess\r\nGETINFO version\r\n\
   SETEVENTS SIGNAL\r\nSETEVENTS SIGNAL CONF_CHANGED\r\nSETEVENTS SIGNAL CONF_CHANGED STATUS_SERVER\r\n"

let ctl_vinfo = Printf.sprintf "250-version=%s\r\n250 OK\r\n" Control.version

let ctl_stem_reply =
  Control.protocolinfo Control.version ^ "250 OK\r\n250 OK\r\n250 __OwningControllerProcess\r\n" ^ ctl_vinfo
  ^ "250 OK\r\n250 OK\r\n250 OK\r\n"

let ctl_ce b = Printf.sprintf "250-status/circuit-established=%d\r\n250 OK\r\n" (if b then 1 else 0)

(* the server's side of a connection, as server_side, for more than 4 KB *)
let server_bytes (t : Raw.t) sport =
  let isn = Raw.isn t sport in
  let off (o : Raw.out) = Int32.to_int (Int32.sub o.seq isn) - 1 in
  let size = List.fold_left (fun a (o : Raw.out) -> if o.data = "" then a else max a (off o + String.length o.data)) 0 (Raw.outs t sport) in
  let b = Bytes.make (max 0 size) '\255' in
  List.iter (fun (o : Raw.out) -> if o.data <> "" && off o >= 0 then Bytes.blit_string o.data 0 b (off o) (String.length o.data)) (Raw.outs t sport);
  let fin =
    match List.find_opt (fun (o : Raw.out) -> o.flags land Raw.fin <> 0) (Raw.outs t sport) with
    | Some o -> off o + String.length o.data
    | None -> -1
  in
  (Bytes.to_string b, fin, Raw.any t sport (fun o -> o.flags land Raw.rst <> 0))

(* A raw control client from [cli] to t.dst:t.dport: [conn] connects,
   [send] sends more of the stream (acknowledging what came), [wait_for]
   waits (at most [secs] of code time) until [n] bytes came or the server
   ended it. *)
type ctl_conn = { sport : int; cli : Ipaddr.V4.t; mutable sent : int }

let conn ?(cli = Raw.cli_ip) ?(win = 65535) (t : Raw.t) ~sport =
  if not (Raw.handshake ~cli ~win t ~sport) then failwith "handshake";
  { sport; cli; sent = 1 }

let send ?(win = 65535) ?(ack_all = true) (t : Raw.t) c data =
  let isn = Raw.isn t c.sport in
  let got = let d, _, _ = server_bytes t c.sport in String.length d in
  Raw.seg ~cli:c.cli t ~sport:c.sport ~seq:(Int32.add Raw.c0 (Int32.of_int c.sent))
    ~ack:(Int32.add isn (Int32.of_int (1 + if ack_all then got else 0))) ~flags:(Raw.ack lor Raw.psh) ~win data;
  c.sent <- c.sent + String.length data

(* as a client does: what came is acknowledged (the stack holds back a
   small reply while an earlier one is unacknowledged) *)
let ack_what_came (t : Raw.t) c =
  let d, _, _ = server_bytes t c.sport in
  Raw.seg ~cli:c.cli t ~sport:c.sport ~seq:(Int32.add Raw.c0 (Int32.of_int c.sent))
    ~ack:(Int32.add (Raw.isn t c.sport) (Int32.of_int (1 + String.length d))) ~flags:Raw.ack ""

let wait_for ?(secs = 2.) (t : Raw.t) c n =
  let until = Unix.gettimeofday () +. (secs /. Mock.scale ()) +. 0.3 in
  let rec loop seen =
    let d, fin, rst = server_bytes t c.sport in
    if String.length d > seen then ack_what_came t c;
    if String.length d < n && fin < 0 && (not rst) && Unix.gettimeofday () < until then (Raw.settle 0.02; loop (String.length d))
  in
  loop 0;
  server_bytes t c.sport

let ask ?cli ?secs (t : Raw.t) ~sport input want =
  let c = conn ?cli t ~sport in
  send t c input;
  wait_for ?secs t c (String.length want)

let answered want (d, fin, rst) = d = want && fin < 0 && not rst
let sessions ?cli (t : Raw.t) =
  Hashtbl.fold (fun _ (s : Term.control_session) n -> if match cli with None -> true | Some c -> Term.ip_eq c s.owner_ip then n + 1 else n)
    t.ctx.control.sessions 0

let mock_tor () =
  let flow, r = Mock.mk_link () in
  (Compat.mk_client ~chan:(Compat.mk_chan flow) (), r)

(* 9051 at our address and at Whonix's gateway address answers before Tor
   is ready (0, C tor's 551) and once it is (1, the consensus' times);
   any other port at 10.152.152.10, and 9051 elsewhere, is what it was *)
let control_listen () =
  let stem_ce_va = ctl_stem ^ "GETINFO status/circuit-established\r\nGETINFO consensus/valid-after\r\n" in
  let early = ctl_stem_reply ^ ctl_ce false ^ "551 No consensus available\r\n" in
  let pending dst =
    let t = Raw.create ~dst ~dport:Control.port () in
    answered early (ask t ~sport:45000 stem_ce_va early)
  in
  let tor, _ = mock_tor () in
  let ready dst =
    let t = Raw.create ~tor:(Lwt.return tor) ~dst ~dport:Control.port () in
    let want =
      ctl_stem_reply ^ ctl_ce true
      ^ Printf.sprintf "250-consensus/valid-after=%s\r\n250 OK\r\n" (Control.iso_time tor.consensus.valid_after)
    in
    answered want (ask t ~sport:45001 stem_ce_va want)
  in
  let reset ?tor dst dport =
    let t = Raw.create ?tor ~dst ~dport () in
    ignore (Raw.handshake t ~sport:45002);
    Raw.settle 0.3;
    Raw.any t 45002 (fun o -> o.flags land Raw.rst <> 0) && Raw.channels t = 0
  in
  let other = Ipaddr.V4.of_string_exn "93.184.216.34" in
  let rules =
    [ "gw:9051 before Tor is ready: the stem handshake, 0, 551", pending Raw.gw;
      "10.152.152.10:9051 before Tor is ready", pending Socks.whonix_gateway;
      "gw:9051 with Tor ready: 1, the consensus' valid-after", ready Raw.gw;
      "10.152.152.10:9051 with Tor ready", ready Socks.whonix_gateway;
      "10.152.152.10:9999, Tor not ready: reset", reset Socks.whonix_gateway 9999;
      "10.152.152.10:80, Tor ready: reset (internal address)", reset ~tor:(fake_ready ()) Socks.whonix_gateway 80;
      "10.152.152.10:9052, Tor ready: reset", reset ~tor:(fake_ready ()) Socks.whonix_gateway 9052;
      "93.184.216.34:9051, Tor not ready: reset (an exit's port, not ours)", reset other 9051 ]
  in
  let bad = List.filter (fun (_, ok) -> not ok) rules in
  check "control_listen" (bad = []) "%d rules; broken: %s" (List.length rules) (String.concat ", " (List.map fst bad))

(* a TCP segment, as Raw.seg makes it *)
let tcp_seg ~sport ~dport ~seq ~flags =
  let s = Cstruct.create (20 + String.length Raw.syn_opts) in
  Cstruct.BE.set_uint16 s 0 sport;
  Cstruct.BE.set_uint16 s 2 dport;
  Cstruct.BE.set_uint32 s 4 seq;
  Cstruct.set_uint8 s 12 (((20 + String.length Raw.syn_opts) / 4) lsl 4);
  Cstruct.set_uint8 s 13 flags;
  Cstruct.BE.set_uint16 s 14 65535;
  Cstruct.blit_from_string Raw.syn_opts 0 s 20 (String.length Raw.syn_opts);
  s

let repo_root () =
  let rec up d n = if Sys.file_exists (Filename.concat d "unikernel/uplink.ml") then Some d else if n = 0 then None else up (Filename.dirname d) (n - 1) in
  up (Sys.getcwd ()) 6

let read_file f = In_channel.with_open_bin f In_channel.input_all

(* OCaml source without its comments (nested), for the checks that read sources *)
let code_of s =
  let b = Buffer.create (String.length s) and n = String.length s in
  let rec go i depth =
    if i < n then
      if i + 1 < n && s.[i] = '(' && s.[i + 1] = '*' then go (i + 2) (depth + 1)
      else if i + 1 < n && s.[i] = '*' && s.[i + 1] = ')' && depth > 0 then go (i + 2) (depth - 1)
      else (if depth = 0 then Buffer.add_char b s.[i]; go (i + 1) depth)
  in
  go 0 0;
  Buffer.contents b

(* Only a qube attached here reaches the control port. The uplink's TCP
   stack (uplink.ml) is a Tcp.Flow of its own with no listener: a SYN to
   our 9051 from the netvm's side is reset there and never reaches Term.
   uplink.ml needs Xen and does not build here, so this is checked on a
   stack built the same way (no listen), plus the sources: only clients.ml
   feeds Term.tcp_input / Term.on_flow, from a client vif, after dropping
   a spoofed source. *)
let control_uplink () =
  let t = Raw.create ~dport:Control.port () in
  let client_side = answered ctl_vinfo (ask t ~sport:45100 "GETINFO version\r\n" ctl_vinfo) in
  let out = ref [] in
  let ip = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> Some (fun fill ->
      let buf = Cstruct.create 2048 in
      let n = fill buf in
      out := Cstruct.to_string (Cstruct.sub buf 20 (n - 20)) :: !out;
      Lwt.return_unit)) } in
  let up = Lwt_main.run (Term.TT.connect ip) in
  let netvm = Ipaddr.V4.of_string_exn "10.137.0.1" in
  Lwt.async (fun () -> Term.TT.input up ~src:netvm ~dst:Raw.gw (tcp_seg ~sport:45101 ~dport:Control.port ~seq:Raw.c0 ~flags:Raw.syn));
  Raw.settle 0.2;
  let uplink_reset = match !out with [ o ] -> Char.code o.[13] land Raw.rst <> 0 | _ -> false in
  let sources =
    match repo_root () with
    | None -> None
    | Some root ->
        let src f = code_of (read_file (Filename.concat root ("unikernel/" ^ f))) in
        let uplink = src "uplink.ml" and clients = src "clients.ml" in
        let others = List.filter (fun f -> Filename.check_suffix f ".ml" && f <> "clients.ml" && f <> "term.ml" && f <> "tor.ml")
            (Array.to_list (Sys.readdir (Filename.concat root "unikernel"))) in
        Some
          ((not (contains uplink "listen t.tcp" || contains uplink "T.listen" || contains uplink "Term."))
           && contains clients "Term.tcp_input" && contains clients "Term.on_flow" && contains clients "if not (ip_eq ip.src client.ip) then Lwt.return_unit"
           && List.for_all (fun f -> let s = src f in not (contains s "Term.tcp_input" || contains s "Term.on_flow")) others)
  in
  check "control_uplink" (client_side && uplink_reset && sources <> Some false && sessions t = 1)
    "from a client: answered %b; a SYN to gw:9051 on an uplink-like stack (no listener): reset %b, sessions %d (the client's); sources (uplink.ml has no TCP listener and no Term, only clients.ml feeds Term): %s"
    client_side uplink_reset (sessions t) (match sources with Some b -> string_of_bool b | None -> "not found")

(* 8 sessions per client, 32 in all; at the total, the longest-idle
   session of a client over its fair share makes room, else a refusal *)
let control_caps () =
  let t = Raw.create ~dport:Control.port () in
  let port = ref 46000 in
  let open_one cli =
    incr port;
    let c = conn ~cli t ~sport:!port in
    send t c "AUTHENTICATE\r\n";
    let r = wait_for t c 8 in
    (c, r)
  in
  let a = qube 60 in
  let mine = List.init 8 (fun _ -> open_one a) in
  let ninth_c, ninth = open_one a in
  let refused_ninth = (match ninth with "", fin, false -> fin = 0 | _ -> false) && sessions ~cli:a t = 8 in
  ignore ninth_c;
  (* three more clients fill the table: 32 *)
  let others = List.concat_map (fun n -> List.init 8 (fun _ -> (n, open_one (qube n)))) [ 61; 62; 63 ] in
  let full = sessions t = 32 in
  (* a fifth client: fair share 32/5; the longest idle session of a largest
     holder (a's first) is reset, the newcomer answered *)
  let first, _ = List.hd mine in
  let _, newcomer = open_one (qube 64) in
  Raw.settle 0.2;
  let _, _, first_reset = server_bytes t first.sport in
  let evicted = first_reset && answered "250 OK\r\n" newcomer && sessions t = 32 && sessions ~cli:a t = 7 in
  ignore others;
  (* 8 clients with 4 each: all at their share (32/8) *)
  let t2 = Raw.create ~dport:Control.port () in
  let port2 = ref 47000 in
  let open2 cli = incr port2; let c = conn ~cli t2 ~sport:!port2 in send t2 c "AUTHENTICATE\r\n"; (c, wait_for t2 c 8) in
  List.iter (fun n -> List.iter (fun _ -> ignore (open2 (qube n))) [ 1; 2; 3; 4 ]) [ 70; 71; 72; 73; 74; 75; 76; 77 ];
  let even = sessions t2 = 32 in
  let _, more = open2 (qube 72) in
  let at_share_refused = (match more with "", fin, false -> fin = 0 | _ -> false) && sessions ~cli:(qube 72) t2 = 4 in
  let _, ninth_client = open2 (qube 78) in
  let ninth_in = answered "250 OK\r\n" ninth_client && sessions ~cli:(qube 78) t2 = 1 && sessions t2 = 32 in
  check "control_caps" (refused_ninth && full && evicted && even && at_share_refused && ninth_in)
    "a 9th session of one client: refused with a FIN %b; 4 clients x 8: %b; a 5th client: the longest idle session of the first reset, the newcomer answered %b; 8 clients x 4 (their share): %b, one asks for a 5th: refused %b, a 9th client: answered %b"
    refused_ninth full evicted even at_share_refused ninth_in

(* drop_client: that client's sessions go, and their connections, without
   a word to its address (another qube's, maybe, by then); others stay *)
let control_drop () =
  let t = Raw.create ~dport:Control.port () in
  let a = qube 80 and b = qube 81 in
  let mk cli sport = let c = conn ~cli t ~sport in send t c "AUTHENTICATE\r\n"; ignore (wait_for t c 8); c in
  let ca = List.map (mk a) [ 48001; 48002; 48003 ] and cb = mk b 48004 in
  let before = (sessions ~cli:a t, sessions ~cli:b t) in
  let sent_a () = List.fold_left (fun n c -> n + List.length (Raw.outs t c.sport)) 0 ca in
  let conns_before = Raw.channels t and sent_before = sent_a () in
  Lwt_main.run (let* () = wait 0.01 in Term.drop_client t.ctx a);
  Raw.settle 0.3;
  let conns = Raw.channels t and more = sent_a () - sent_before in
  send t cb "GETINFO version\r\n";
  let b_after = wait_for t cb (8 + String.length ctl_vinfo) in
  let ok = before = (3, 1) && conns_before = 4 && conns = 1 && more = 0 && sessions ~cli:a t = 0 && sessions ~cli:b t = 1
           && answered ("250 OK\r\n" ^ ctl_vinfo) b_after in
  check "control_drop" ok "sessions before (a, b): (%d, %d); after drop_client a: a %d, b %d, connections in the stack %d -> %d, %d segments more to a, b still answers %b"
    (fst before) (snd before) (sessions ~cli:a t) (sessions ~cli:b t) conns_before conns more (answered ("250 OK\r\n" ^ ctl_vinfo) b_after)

(* A partial line has Control.line_timeout from its first byte, more
   bytes of it or not; an idle session between lines has no timeout *)
let control_slowloris () =
  let t = Raw.create ~dport:Control.port () in
  let loris = conn t ~sport:48100 and drip = conn t ~sport:48101 and idle = conn t ~sport:48102 in
  send t idle "AUTHENTICATE\r\n";
  send t loris "GETIN";
  send t drip "G";
  let alive c = let _, fin, rst = server_bytes t c.sport in fin < 0 && not rst in
  for _ = 1 to 5 do run_wait 5.; send t drip "E" done;
  run_wait 4.;
  (* 29 s after the first byte *)
  let at29 = alive loris && alive drip in
  run_wait 2.5;
  let at31 = (not (alive loris)) && not (alive drip) in
  run_wait 200.;
  send t idle "GETINFO version\r\n";
  let r = wait_for t idle (8 + String.length ctl_vinfo) in
  let idle_ok = answered ("250 OK\r\n" ^ ctl_vinfo) r in
  check "control_slowloris" (at29 && at31 && idle_ok && sessions t = 1)
    "a partial line (one held, one growing a byte every 5 s): open at 29 s %b, reset by 31.5 s %b; a session idle between lines for 230 s still answers %b (sessions left %d)"
    at29 at31 idle_ok (sessions t)

(* A client that sends lines and never takes the replies (window 0 after
   the first): the replies wait in the TCP stack, the session stops
   reading, and Control.write_timeout after it stopped it is reset. What
   the stack holds stays bounded: every reply answered sits in the stack
   (none was acknowledged), and their number stops at Control.max_unacked
   bytes plus one reply. *)
let control_write_deadline () =
  let t = Raw.create ~dport:Control.port () in
  let c = conn ~win:0 t ~sport:48200 in
  let line = "x\n" (* 510 Command filtered: 22 bytes each *) in
  let chunk = String.concat "" (List.init 700 (fun _ -> line)) in
  let machine () =
    Hashtbl.fold (fun _ (s : Term.control_session) acc -> if s.owner_ip = Raw.cli_ip then Some s.machine else acc) t.ctx.control.sessions None
  in
  let answered () = match machine () with Some m -> Control.commands m | None -> -1 in
  (* 14 KB of lines a second, as long as the receive window lets them in *)
  for _ = 1 to 20 do send ~win:0 ~ack_all:false t c chunk; run_wait 1. done;
  let n20 = answered () in
  for _ = 1 to 10 do send ~win:0 ~ack_all:false t c chunk; run_wait 1. done;
  let n30 = answered () in
  run_wait 35.;
  let gone = machine () = None and _, _, rst = server_bytes t c.sport in
  let held = n30 * 22 in
  check "control_write_deadline" (n20 > 0 && n20 = n30 && held <= Control.max_unacked + 22 && gone && rst)
    "replies answered and unacknowledged after 20 s: %d, after 30 s: %d (%d bytes held, at most %d); 65 s after: session gone %b, reset %b"
    n20 n30 held (Control.max_unacked + 22) gone rst

(* make_room takes stale SOCKS handshakes for room; a control session is
   never one, however long it has been open *)
let control_reaper () =
  let t = Raw.create ~max_flows:8 () in
  t.dport <- Control.port;
  let a = conn t ~sport:48300 and b = conn t ~sport:48301 in
  send t a "AUTHENTICATE\r\n";
  send t b "AUTHENTICATE\r\n";
  t.dport <- Socks.port;
  ignore (Raw.handshake t ~sport:48302);
  ignore (Raw.handshake t ~sport:48303);
  Raw.settle 0.2;
  run_wait 3.;
  (* at the client's share (4 of 8): new SOCKS clients, one after another *)
  let tries = List.map (fun p -> polite t ~cli:Raw.cli_ip ~sport:p) [ 48304; 48305; 48306 ] in
  t.dport <- Control.port;
  let still c = send t c "GETINFO version\r\n"; answered ("250 OK\r\n" ^ ctl_vinfo) (wait_for t c (8 + String.length ctl_vinfo)) in
  let sa = still a and sb = still b in
  check "control_reaper" (sa && sb && sessions t = 2)
    "a client at its share with 2 control sessions and 2 stalled SOCKS handshakes; 3 new SOCKS clients (%s): both control sessions still answer %b %b"
    (String.concat " " (List.map string_of_bool tries)) sa sb

(* What the control port can hold at its caps: 32 sessions (4 clients x
   8), first each with a partial line of 10240 bytes (the most a line may
   have), then each with replies piled up in the TCP stack (a client that
   takes none) and its input unread: the OCaml heap (line buffers,
   sessions) and the process's RSS (the stack's segments are outside the
   heap), against a 4 MB budget, 4% of the unikernel's 96 MB *)
let control_memory () =
  let seg_in (t : Raw.t) c data =
    let n = String.length data in
    let rec go o = if o < n then (let k = min 1400 (n - o) in send ~win:0 ~ack_all:false t c (String.sub data o k); go (o + k)) in
    go 0
  in
  let phase ?tor ~base ~input () =
    let t = Raw.create ?tor ~dport:Control.port () in
    Raw.settle 0.1;
    Gc.compact ();
    let w0 = (Gc.stat ()).live_words and r0 = vm_rss_mb () in
    let conns = List.concat_map (fun q -> List.init 8 (fun i -> conn ~win:0 ~cli:(qube q) t ~sport:(base + (q * 10) + i))) [ 30; 31; 32; 33 ] in
    List.iter (fun c -> seg_in t c input; Raw.settle 0.01) conns;
    Raw.settle 1.;
    let heap = live_mb w0 and rss = vm_rss_mb () -. r0 in
    let n = sessions t in
    let held =
      Hashtbl.fold (fun _ (s : Term.control_session) acc -> acc + Control.buffered s.machine) t.ctx.control.sessions 0
    in
    let answered = Hashtbl.fold (fun _ (s : Term.control_session) acc -> acc + Control.commands s.machine) t.ctx.control.sessions 0 in
    Hashtbl.iter (fun _ (f : Term.flow_rec) -> f.abort ()) t.ctx.flows;
    Raw.settle 0.3;
    (n, heap, rss, held, answered)
  in
  let na, ha, ra, buf_a, _ = phase ~base:50000 ~input:(String.make 10240 'X') () in
  let nb, hb, rb, _, ans_b = phase ~base:51000 ~input:(String.concat "" (List.init 15000 (fun _ -> "x\n"))) () in
  (* the replies made per write (the consensus' times, Tor ready), the
     longest that are not shared *)
  let tor, _ = mock_tor () in
  let va = "GETINFO consensus/valid-after\n" in
  let nc, hc, rc, _, ans_c = phase ~tor:(Lwt.return tor) ~base:52000 ~input:(String.concat "" (List.init 500 (fun _ -> va))) () in
  let budget = 4. in
  check "control_memory" (na = 32 && nb = 32 && nc = 32 && buf_a = 32 * 10240 && ha < budget && hb < budget && hc < budget && ra < budget && rb < budget && rc < budget)
    "32 sessions with a 10240-byte partial line: %d sessions, line buffers %d bytes, heap +%.2f MB, RSS +%.2f MB; 32 sessions with replies piled up and input unread: %d sessions, %d replies (%d bytes) queued, heap +%.2f MB, RSS +%.2f MB; the same with consensus times (a buffer each): %d sessions, %d replies, heap +%.2f MB, RSS +%.2f MB (budget %.0f MB each)"
    na buf_a ha ra nb ans_b (ans_b * 22) hb rb nc ans_c hc rc budget

(* A client that advertises a large window, never advances its ACK, and
   sends line after line (each data segment an ACK that does not move): the
   stack would send every reply, whatever the window allows, and hold each
   for retransmission. A session answers the next line only while what its
   client has not acknowledged is at most Control.max_unacked, so what it
   holds is that plus one reply, at every window scale, and the session is
   reset Control.write_timeout after it stopped. The client's segments are
   paced by the stack's ACK (in its receive window). Heap and RSS are
   printed, not checked: what they show beyond the replies is the stack's,
   for each segment the client sent meanwhile (any connection, until its
   timers end: README "Memory"), and it depends on how many were sent. *)
let control_inflight () =
  let reply = String.length Control.filtered (* "x\n": 510 Command filtered *) in
  let per_seg = 1400 / 2 in
  let payload = String.concat "" (List.init per_seg (fun _ -> "x\n")) in
  let run ~wscale ~nsess ~rounds ~base =
    let t = Raw.create ~dport:Control.port () in
    Raw.settle 0.1;
    Gc.compact ();
    let w0 = (Gc.stat ()).live_words and r0 = vm_rss_mb () in
    let opts = Printf.sprintf "\002\004\005\180\001\003\003%c" (Char.chr wscale) in
    let sess =
      List.init nsess (fun i ->
          let sport = base + i in
          Raw.seg t ~sport ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts "";
          Raw.settle 0.05;
          let isn = Raw.isn t sport in
          Raw.seg t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:Raw.ack ~win:65535 "";
          Raw.settle 0.02;
          (sport, isn, ref 1))
    in
    (* each round, a segment of lines from where the stack's ACK says the
       client is (in its receive window, never ahead of it) *)
    let t_loop = Unix.gettimeofday () in
    for round = 1 to rounds do
      List.iter
        (fun (sport, isn, off) ->
          (match Raw.last t sport with Some o -> off := max !off (Int32.to_int (Int32.sub o.ack Raw.c0)) | None -> ());
          Raw.seg t ~sport ~seq:(Int32.add Raw.c0 (Int32.of_int !off)) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) ~win:65535 payload)
        sess;
      Raw.settle 0.003;
      if round mod 50 = 0 then
        List.iter (fun (sport, _, off) ->
            (match Raw.last t sport with Some o -> off := max !off (Int32.to_int (Int32.sub o.ack Raw.c0)) | None -> ());
            Hashtbl.remove t.sent sport) sess
    done;
    let loop_s = Unix.gettimeofday () -. t_loop in
    Raw.settle 0.5;
    Hashtbl.reset t.sent;
    let most = Hashtbl.fold (fun _ (s : Term.control_session) acc -> max acc (Control.commands s.machine)) t.ctx.control.sessions 0 in
    let heap = live_mb w0 and rss = vm_rss_mb () -. r0 in
    let alive = sessions t in
    run_wait (Control.write_timeout +. 5.);
    let reset = List.for_all (fun (sport, _, _) -> Raw.any t sport (fun o -> o.flags land Raw.rst <> 0)) sess in
    let gone = sessions t = 0 in
    Hashtbl.iter (fun _ (f : Term.flow_rec) -> f.abort ()) t.ctx.flows;
    Raw.settle 0.2;
    Hashtbl.reset t.sent;
    let after = live_mb w0 in
    (alive, most, heap, rss, reset && gone, after, loop_s)
  in
  let cases = [ (0, 1, 60300); (3, 1, 60310); (14, 1, 60320); (14, 4, 60330) ] in
  let results = List.map (fun (wscale, nsess, base) -> (wscale, nsess, run ~wscale ~nsess ~rounds:600 ~base)) cases in
  let bound = Control.max_unacked + reply in
  let ok =
    List.for_all
      (fun (_, nsess, (alive, most, heap, rss, ended, after, _)) ->
        ignore (heap, rss, after);
        alive = nsess && most > 0 && most * reply <= bound && ended)
      results
  in
  check "control_inflight" ok "ACK never advanced, 600 segments of 700 lines per session; replies answered by the busiest session against %d bytes: %s" bound
    (String.concat "; "
       (List.map
          (fun (ws, n, (alive, most, heap, rss, ended, after, loop_s)) ->
            Printf.sprintf "window 65535<<%d, %d session(s) (alive %d, segments sent in %.1f s real): %d replies (%d bytes), heap +%.2f MB, RSS +%.2f MB, reset and gone %.0f s later %b (heap then +%.2f MB)"
              ws n alive loop_s most (most * reply) heap rss (Control.write_timeout +. 5.) ended after)
          results))

(* Every reply that is the same for every session is one buffer that all
   writes of it share (Control.step makes a new string for some of them):
   what a session holds in the stack is a view, not a copy *)
let control_shared () =
  let fixed =
    Control.
      [ ok; filtered; closing; no_consensus; owning; protocolinfo version; info "version" version;
        info "net/listeners/socks" socks_listeners; info "status/circuit-established" "0";
        info "status/circuit-established" "1" ]
  in
  let copy r = Bytes.to_string (Bytes.of_string r) in
  let unshared = List.filter (fun r -> not (Term.control_wire (copy r) == Term.control_wire (copy r))) fixed in
  let bytes = List.for_all (fun r -> Cstruct.to_string (Term.control_wire (copy r)) = r) fixed in
  let other = "250-consensus/valid-after=2026-12-17 12:00:00\r\n250 OK\r\n" in
  let made = Cstruct.to_string (Term.control_wire other) = other in
  check "control_shared" (unshared = [] && bytes && made) "fixed replies not shared: %d of %d (%s); bytes as given %b; a consensus reply made per write %b"
    (List.length unshared) (List.length fixed)
    (String.concat ", " (List.map String.escaped unshared))
    bytes made

(* ---------- NEWNYM on the control port, per client (2026-12-17) ---------- *)

(* SIGNAL NEWNYM [n] times on a control session from [cli], then QUIT *)
let newnym_via ?(cli = Raw.cli_ip) ?(n = 1) (t : Raw.t) ~sport =
  let saved = t.dport in
  t.dport <- Control.port;
  let c = conn ~cli t ~sport in
  send t c (String.concat "" (List.init n (fun _ -> "SIGNAL NEWNYM\r\n")) ^ "QUIT\r\n");
  let want = String.concat "" (List.init n (fun _ -> "250 OK\r\n")) ^ "250 closing connection\r\n" in
  let d, _, _ = wait_for t c (String.length want) in
  t.dport <- saved;
  d = want

let epoch_of (t : Raw.t) ip = match Hashtbl.find_opt t.ctx.control.epochs ip with Some e -> e.nym.epoch | None -> 0
let abort_flows (t : Raw.t) = Hashtbl.iter (fun _ (f : Term.flow_rec) -> f.abort ()) t.ctx.flows; Raw.settle 0.1

(* the isolation keys Tor.Client holds: exit circuits (pool) and onion
   setups (hs_inflight) and joined circuits (hs_circs) *)
let tor_keys (tor : T.Client.t) =
  let ks tbl = Hashtbl.fold (fun k _ acc -> k :: acc) tbl [] in
  ks tor.pool @ ks tor.hs_inflight @ ks tor.hs_circs

(* a raw SOCKS request (no auth) to t.dport: the reply's first bytes *)
let socks_once (t : Raw.t) ~sport req want =
  let c = conn t ~sport in
  send t c "\005\001\000";
  ignore (wait_for t c 2);
  send t c req;
  let d, _, _ = wait_for t c (2 + want) in
  String.length d >= 2 + want

(* Every place the client's traffic gets an isolation key, before and
   after a NEWNYM: CONNECT on each of the 60 SOCKS ports, RESOLVE,
   RESOLVE_PTR, the transparent path to an address and to a name mapped
   by our DNS, and onion services through SOCKS and through the
   transparent path. Each must get a new key (the epoch in it), while
   Tor.Client's owner (shares, limits) stays the client. *)
let newnym_keys () =
  (* exits and lookups on the mock network *)
  let tor, r = mock_tor () in
  r.on_resolve <- (fun ~circ:_ ~name:_ -> `Resolved (Mock.rr 4 (v4b "93.184.215.14") 60));
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let owner = Term.client_id t.ctx Raw.cli_ip in
  let sp = ref 49000 in
  let next () = incr sp; !sp in
  let use f =
    let before = tor_keys tor in
    let ok = f () in
    Raw.settle 0.05;
    let added = List.filter (fun k -> not (List.mem k before)) (tor_keys tor) in
    abort_flows t;
    (ok, added)
  in
  let via_port p host () = t.dport <- p; socks_via t ~sport:(next ()) ~host ~port:443 () in
  let dial ip port () =
    let saved = (t.dst, t.dport) in
    t.dst <- ip; t.dport <- port;
    let ok = Raw.handshake t ~sport:(next ()) in
    Raw.settle 0.3;
    t.dst <- fst saved; t.dport <- snd saved;
    ok
  in
  let mapped = Option.get (Term.Automap.map t.ctx.automap ~client:Raw.cli_ip "m.example") in
  let sites =
    List.map (fun (l : Socks.listener) -> (Printf.sprintf "CONNECT on %d" l.lport, via_port l.lport "a.example")) Socks.listeners
    @ [ ("RESOLVE (9101)", fun () -> t.dport <- 9101; socks_once t ~sport:(next ()) (socks_req 0xF0 3 "r.example") 10);
        ("RESOLVE_PTR (9160)", fun () -> t.dport <- 9160; socks_once t ~sport:(next ()) (socks_req 0xF1 1 (v4b "1.2.3.4")) 10);
        ("transparent to an address", dial (Ipaddr.V4.of_string_exn "93.184.216.34") 443);
        ("transparent to a name of our DNS", dial mapped 8443) ]
  in
  let pace () = run_wait 0.2 (* the client's share of the SYN rate *) in
  let before = List.map (fun (name, f) -> let k = use f in pace (); (name, k)) sites in
  let nym = newnym_via t ~sport:(next ()) in
  let after = List.map (fun (name, f) -> let k = use f in pace (); (name, k)) sites in
  let owners_kept =
    Hashtbl.fold (fun _ ps acc -> acc && List.for_all (fun (p : T.Client.pooled) -> p.owner = owner) ps) tor.pool true
  in
  (* onion services: the mock network has none (its consensus has no
     shared random value, so a setup fails at once). With the guard link
     taking no more writes, two exit circuits of the client hang in its
     two build slots, and every onion setup then waits for a slot, listed
     under its key *)
  let stall = ref false in
  let flow2, _ = Mock.mk_link ~stall () in
  let tor2 = Compat.mk_client ~chan:(Compat.mk_chan flow2) () in
  stall := true;
  let t2 = Raw.create ~tor:(Lwt.return tor2) () in
  List.iter
    (fun p ->
      t2.dport <- p;
      let c = conn t2 ~sport:(next ()) in
      send t2 c "\005\001\000";
      ignore (wait_for t2 c 2);
      send t2 c (socks_req ~port:443 1 3 "a.example"))
    [ 9050; 9100 ];
  Raw.settle 0.2;
  let slots_held = T.Client.count tor2.client_building owner in
  let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion" in
  let ovip = Option.get (Term.Automap.map t2.ctx.automap ~client:Raw.cli_ip onion) in
  let use2 f =
    let before = tor_keys tor2 in
    ignore (f ());
    Raw.settle 0.3;
    List.filter (fun k -> not (List.mem k before)) (tor_keys tor2)
  in
  let osites =
    [ ("onion through SOCKS (9050)", fun () -> t2.dport <- 9050; ignore (Raw.handshake t2 ~sport:(next ()));
        let c = { sport = !sp; cli = Raw.cli_ip; sent = 1 } in
        send t2 c "\005\001\000"; ignore (wait_for t2 c 2);
        send t2 c (socks_req ~port:80 1 3 onion); true);
      ("onion through the transparent path", fun () -> t2.dst <- ovip; t2.dport <- 80; let ok = Raw.handshake t2 ~sport:(next ()) in t2.dst <- Raw.gw; ok) ]
  in
  let obefore = List.map (fun (name, f) -> (name, (true, use2 f))) osites in
  let nym2 = newnym_via t2 ~sport:(next ()) in
  let oafter = List.map (fun (name, f) -> (name, (true, use2 f))) osites in
  let judge (name, (ok0, k0)) (_, (ok1, k1)) =
    let moved = ok0 && ok1 && k0 <> [] && k1 <> [] && List.for_all (fun k -> not (List.mem k k0)) k1
                && List.for_all (fun k -> contains k (owner ^ "~1")) k1 && List.for_all (fun k -> not (contains k "~")) k0 in
    (name, moved, k0, k1)
  in
  let res = List.map2 judge before after @ List.map2 judge obefore oafter in
  let bad = List.filter (fun (_, ok, _, _) -> not ok) res in
  let show (n, _, k0, k1) = Printf.sprintf "%s: %s -> %s" n (String.concat "|" (List.map String.escaped k0)) (String.concat "|" (List.map String.escaped k1)) in
  check "newnym_keys" (nym && nym2 && owners_kept && bad = [] && List.length res = 66 && slots_held = T.Client.max_building_per_client)
    "NEWNYM answered %b %b; %d key sites, a new key after it at %d (owner kept on every pooled circuit %b; onion setups waiting behind %d held build slots)%s; e.g. %s; %s"
    nym nym2 (List.length res) (List.length res - List.length bad) owners_kept slots_held
    (if bad = [] then "" else "; unchanged: " ^ String.concat "; " (List.map show bad))
    (show (List.hd res)) (show (List.nth res 64))

(* C tor's rate limit, per client: one NEWNYM at once, then one deferred
   to 10 s after it, the rest folded into that one; one timer *)
let newnym_rate () =
  let t = Raw.create () in
  let a = Raw.cli_ip in
  let max_timers = ref 0 in
  let watch () = max_timers := max !max_timers t.ctx.control.timers in
  let r1 = newnym_via ~n:5 t ~sport:49500 in
  watch ();
  let e1 = epoch_of t a and timers1 = t.ctx.control.timers in
  run_wait 4.;
  let r2 = newnym_via ~n:3 t ~sport:49501 and r3 = newnym_via t ~sport:49502 in
  watch ();
  let e2 = epoch_of t a in
  run_wait 7.;
  watch ();
  let e3 = epoch_of t a and timers3 = t.ctx.control.timers in
  run_wait 20.;
  let e4 = epoch_of t a in
  check "newnym_rate" (r1 && r2 && r3 && e1 = 1 && timers1 = 1 && e2 = 1 && e3 = 2 && timers3 = 0 && e4 = 2 && !max_timers = 1)
    "5 NEWNYMs at once: all 250 OK %b, epoch %d, timers %d; 4 more 4 s later on two sessions: epoch %d; at 11 s: epoch %d, timers %d; at 31 s: epoch %d; most timers at once %d"
    (r1 && r2 && r3) e1 timers1 e2 e3 timers3 e4 !max_timers

(* drop_client takes the epoch and the deferred NEWNYM's timer; the next
   attachment of the address starts afresh *)
let newnym_drop () =
  let t = Raw.create () in
  let a = Raw.cli_ip in
  Term.new_client t.ctx a;
  let ok = newnym_via ~n:2 t ~sport:49600 in
  let id1 = Term.isolation_id t.ctx a and e1 = epoch_of t a and timers1 = t.ctx.control.timers in
  Lwt_main.run (Term.drop_client t.ctx a);
  Raw.settle 0.1;
  let gone = not (Hashtbl.mem t.ctx.control.epochs a) and timers2 = t.ctx.control.timers in
  Term.new_client t.ctx a;
  run_wait 12.;
  let id2 = Term.isolation_id t.ctx a in
  check "newnym_drop" (ok && e1 = 1 && timers1 = 1 && gone && timers2 = 0 && id2 = Term.client_id t.ctx a && not (contains id2 "~"))
    "after NEWNYM x2: key name %S, epoch %d, timers %d; drop_client: epoch gone %b, timers %d; attached again, 12 s later: key name %S"
    id1 e1 timers1 gone timers2 id2

(* one client's NEWNYM is its own: another's keys and circuits stay *)
let newnym_other () =
  let tor, _ = mock_tor () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let a = qube 90 and b = qube 91 in
  let circ_of cli port =
    let saved = t.dport in
    t.dport <- 9050;
    let c = conn ~cli t ~sport:port in
    send t c "\005\001\000";
    ignore (wait_for t c 2);
    send t c (socks_req ~port:443 1 3 "a.example");
    ignore (wait_for t c 12);
    t.dport <- saved;
    let key = Term.isolation_id t.ctx cli ^ " socks9050" in
    let c' = match Hashtbl.find_opt tor.pool key with Some (p :: _) -> Some p.circ.T.Circuit.id | _ -> None in
    abort_flows t;
    (key, c')
  in
  let kb0, cb0 = circ_of b 49700 and ka0, ca0 = circ_of a 49701 in
  let ok = newnym_via ~cli:a t ~sport:49702 in
  let kb1, cb1 = circ_of b 49703 and ka1, ca1 = circ_of a 49704 in
  check "newnym_other" (ok && kb0 = kb1 && cb0 = cb1 && cb0 <> None && ka0 <> ka1 && ca0 <> ca1 && ca1 <> None)
    "a's NEWNYM: b's key %S -> %S, its circuit %s -> %s; a's key %S -> %S"
    kb0 kb1 (match cb0 with Some c -> Int32.to_string c | None -> "-") (match cb1 with Some c -> Int32.to_string c | None -> "-") ka0 ka1

(* A NEWNYM every 10 s (the most the rate limit lets through), each
   followed by new streams on two ports: the client's pooled circuits stay
   within its share, the pool within its total, the client's streams
   within theirs; one timer at most *)
let newnym_spam () =
  let tor, _ = mock_tor () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let owner = Term.client_id t.ctx Raw.cli_ip in
  let worst_own = ref 0 and worst_all = ref 0 and worst_timers = ref 0 and connects = ref 0 in
  let sp = ref 49800 in
  for _ = 1 to 40 do
    incr sp;
    ignore (newnym_via ~n:3 t ~sport:!sp);
    List.iter
      (fun p ->
        t.dport <- p;
        incr sp;
        if socks_via t ~sport:!sp ~host:"a.example" ~port:443 () then incr connects;
        abort_flows t)
      [ 9050; 9100 ];
    worst_own := max !worst_own (fst (T.Client.owned tor owner));
    worst_all := max !worst_all (T.Client.n_circuits tor);
    worst_timers := max !worst_timers t.ctx.control.timers;
    run_wait 10.
  done;
  let e = epoch_of t Raw.cli_ip in
  check "newnym_spam" (e >= 40 && !connects = 80 && !worst_own <= T.Client.max_circuits_per_client && !worst_all <= T.Client.max_circuits && !worst_timers <= 1)
    "40 rounds of 3 NEWNYMs and 2 new streams, 10 s apart: epoch %d, %d streams answered; most pooled circuits of the client %d (share %d), in all %d (cap %d); most deferred timers %d"
    e !connects !worst_own T.Client.max_circuits_per_client !worst_all T.Client.max_circuits !worst_timers

(* A NEWNYM whose 250 OK is still on its way out (the IP writer holds the
   segment, as a netfront ring can) when its qube goes and the address is
   attached again: once the write returns, the NEWNYM is dropped with its
   session, never applied to the client that came after (whose keys and
   rate limit start fresh) *)
let newnym_drop_race () =
  let gate = ref None in
  let term = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let tcp = Lwt_main.run (Term.connect_stack term) in
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(fst (Lwt.wait ())) ~now:Mock.now ~sleep:Mock.sleep () in
  let t = { Raw.ctx; tcp; listening = Hashtbl.create 4; sent = Hashtbl.create 64; dst = Raw.gw; dport = Control.port } in
  term.lookup <-
    (fun _ ->
      Some
        (fun fill ->
          let buf = Cstruct.create 2048 in
          let n = fill buf in
          let s = Cstruct.shift buf 20 in
          let hl = (Cstruct.get_uint8 s 12 lsr 4) * 4 in
          let o =
            { Raw.flags = Cstruct.get_uint8 s 13; seq = Cstruct.BE.get_uint32 s 4; ack = Cstruct.BE.get_uint32 s 8;
              win = Cstruct.BE.get_uint16 s 14; data = Cstruct.to_string (Cstruct.sub s hl (n - 20 - hl));
              sport = Cstruct.BE.get_uint16 s 0; opts = Cstruct.to_string (Cstruct.sub s 20 (hl - 20)) }
          in
          let port = Cstruct.BE.get_uint16 s 2 in
          Hashtbl.replace t.sent port (o :: Option.value ~default:[] (Hashtbl.find_opt t.sent port));
          match !gate with Some p when o.data <> "" -> p | _ -> Lwt.return_unit));
  let a = Raw.cli_ip in
  Term.new_client t.ctx a;
  let c = conn t ~sport:52000 in
  let p, u = Lwt.wait () in
  gate := Some p;
  send t c "SIGNAL NEWNYM\r\n";
  Raw.settle 0.2;
  let held = Hashtbl.length t.ctx.control.sessions in
  Lwt_main.run (Term.drop_client t.ctx a);
  Raw.settle 0.2;
  let after_drop = Hashtbl.mem t.ctx.control.epochs a in
  Term.new_client t.ctx a;
  gate := None;
  Lwt.wakeup u ();
  Raw.settle 0.5;
  let left = Hashtbl.mem t.ctx.control.epochs a in
  let id = Term.isolation_id t.ctx a in
  let fresh = id = Term.client_id t.ctx a in
  check "newnym_drop_race" (held = 1 && (not after_drop) && (not left) && fresh)
    "sessions while the 250 OK was held %d; epoch entry right after drop_client %b; after the write went on %b; the new attachment's key name %S (fresh %b)"
    held after_drop left id fresh

(* ---------- the merged branches together (2026-12-17) ---------- *)

(* What a client sends while its stream is being set up (watch_client,
   from the proof-of-work branch) leaves the TCP stack's receive window,
   which the client then fills again: it counts in the client stack's
   budget (the memory branch's), and past the budget the connections of
   the client holding the most are reset *)
let watch_kept () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.on_begin <- (fun ~circ:_ ~n:_ -> `Silent);
  let budget = 64 * 1024 in
  let t = Raw.create ~stack_budget:budget ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let n = 8 and each = 12 * 1024 and chunk = 1024 in
  for k = 0 to n - 1 do
    let p = 46000 + k in
    if not (Raw.handshake t ~sport:p) then failwith "handshake";
    let ack = Int32.succ (Raw.isn t p) in
    for i = 0 to (each / chunk) - 1 do
      Raw.seg t ~sport:p ~seq:(Int32.add (Int32.succ Raw.c0) (Int32.of_int (i * chunk))) ~ack ~flags:(Raw.ack lor Raw.psh)
        (String.make chunk 'x')
    done
  done;
  Raw.settle 0.5;
  let in_stack = Hashtbl.fold (fun _ (f : Term.flow_rec) acc -> acc + f.held ()) t.ctx.flows 0 in
  let counted = Term.stack_held t.ctx and flows = t.ctx.n_flows in
  Term.shed_stack t.ctx;
  let after = Term.stack_held t.ctx in
  check "watch_kept" (flows = n && counted >= n * each && t.ctx.stack_shed > 0 && after <= budget)
    "%d connections waiting for their streams, %d KB sent on each: %d KB left in the TCP stack, %d KB counted for the budget (%d KB); after shed_stack %d reset, %d KB counted"
    flows (each / 1024) (in_stack / 1024) (counted / 1024) (budget / 1024) t.ctx.stack_shed (after / 1024)

(* A RESOLVE whose client goes away while the exit is silent (its FIN, or
   a reset) gives its stream slot back at once and its flow goes, as C
   tor's connection_edge_reached_eof closes the connection: not after
   SocksTimeout (120 s), as when the lookup did not watch its client *)
let resolve_gone () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  r.on_resolve <- (fun ~circ:_ ~name:_ -> `Silent);
  let fin_side = socks_raw ~secs:0. ~close:true t ~sport:47000 [ hello_no_auth; (socks_req 0xF0 3 "slow.example", 0) ] in
  Raw.settle 0.2;
  (* the client acknowledges our FIN, as TCP does: a closing connection stays tracked until it is gone (Term.linger) *)
  Raw.close_peer ~fin:false t ~sport:47000;
  run_wait 2.;
  let after_fin = (T.Client.n_streams tor, t.ctx.n_flows) in
  let sport = 47001 in
  ignore (socks_raw ~secs:0. t ~sport [ hello_no_auth; (socks_req 0xF0 3 "slow2.example", 0) ]);
  let during = (T.Client.n_streams tor, t.ctx.n_flows) in
  Raw.seg t ~sport ~seq:(Int32.add Raw.c0 (Int32.of_int (1 + 3 + String.length (socks_req 0xF0 3 "slow2.example")))) ~ack:0l
    ~flags:Raw.rst "";
  run_wait 2.;
  let after_rst = (T.Client.n_streams tor, t.ctx.n_flows) in
  let resolves = List.length r.resolves in
  check "resolve_gone" (after_fin = (0, 0) && during = (1, 1) && after_rst = (0, 0) && resolves >= 2)
    "a silent exit; the client's FIN after its RESOLVE: 2 s later %d streams, %d flows (its side: %s); another RESOLVE: %d streams, %d flows while it waits; its reset: 2 s later %d streams, %d flows; RESOLVE cells %d"
    (fst after_fin) (snd after_fin) (show_side fin_side) (fst during) (snd during) (fst after_rst) (snd after_rst) resolves

(* Proof of work under the memory budget's levels (Client.memory_short,
   true at high and critical): no solve starts and no solver context is
   made, a solve under way stops at its next yield, the request goes
   without a proof, and the context (live size measured here) is dropped,
   by shed_idle too when no solve holds it *)
let pow_memory () =
  let t = Compat.mk_client () in
  let short = ref false in
  let saved = !T.Client.memory_short in
  T.Client.memory_short := (fun () -> !short);
  Fun.protect
    ~finally:(fun () -> T.Client.memory_short := saved)
    (fun () ->
      let job = T.Client.new_job "a" in
      job.waiters <- 1;
      let solve effort = T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort in
      let r1 = Lwt_main.run (solve 1) in
      (* a context left idle (the solve alone drops its own) *)
      t.pow_ctx <- Some (T.Equix.create ());
      short := true;
      ignore (T.Client.shed_idle t);
      let dropped_idle = t.pow_ctx = None in
      let t0 = Unix.gettimeofday () in
      let r2 = Lwt_main.run (solve 1) in
      let refused = r2 = None && t.pow_ctx = None && Unix.gettimeofday () -. t0 < 0.1 in
      short := false;
      let p = solve 1_000_000 in
      run_wait 0.3;
      let busy = t.pow_ctx <> None && Lwt.is_sleeping p in
      let ctx_bytes = match t.pow_ctx with Some c -> Obj.reachable_words (Obj.repr c) * (Sys.word_size / 8) | None -> 0 in
      ignore (T.Client.shed_idle t);
      let kept_busy = t.pow_ctx <> None in
      short := true;
      run_wait 0.3;
      let stopped = (match Lwt.state p with Lwt.Return None -> true | _ -> false) && t.pow_ctx = None in
      let free = not (Lwt_mutex.is_locked t.pow_lock) in
      check "pow_memory"
        (r1 <> None && ctx_bytes > 2_000_000 && dropped_idle && refused && busy && kept_busy && stopped && free)
        "a proof at normal: %b, the solver's context %d KB live; memory short: shed_idle drops it %b; a new solve goes without a proof at once, no context made: %b; a solve under way: shed_idle keeps its context %b, it stops when memory turns short, without a proof, context dropped: %b; solver free: %b"
        (r1 <> None) (ctx_bytes / 1024) dropped_idle refused kept_busy stopped free)

(* ---------- driver ---------- *)

(* ---------- memory: what grows, and its bounds (2026-12-17) ----------

   The crash of 2026-12-17 (a 96 MB VM, Tor Browser and Signal behind it,
   "allocation failure during minor GC" after 20 minutes, and after 4 the
   next boot). Each check fails on 96c8196, where these grew without a
   bound in bytes (Memshim says what the checks need from the memory
   budget). *)

(* Timers started per cell. On Xen and solo5 a cancelled timer stays
   queued until it would have fired (about 112 bytes): 96c8196 started a
   60 s timer for every cell written to a channel and a 30 s timer for
   every read of a directory reply, so an upload at 1 MB/s kept about
   13 MB of them. *)
let mem_timers () =
  let started = ref 0 in
  let net = { Mock.net with T.Io.sleep = (fun s -> incr started; Mock.net.T.Io.sleep s) } in
  let flow, r = Mock.mk_link () in
  let chan = Memshim.chan ~net flow in
  Lwt.async (fun () -> T.Channel.reader chan (ref ("", 0)));
  let c0 = !started in
  Lwt_main.run
    (Lwt_list.iter_s (fun _ -> T.Channel.send chan { T.Cell.circ = 0l; cmd = T.Cell.padding; body = "" }) (List.init 2000 Fun.id));
  let cells = !started - c0 in
  let size = 1 lsl 20 in
  r.serve <- (fun ~hop:_ _ -> Some (String.make size 'x'));
  let c = Lwt_main.run (T.Circuit.create_fast net chan) in
  let c1 = !started in
  let got = Lwt_main.run (outcome (T.Client.http_get ~max:(2 * size) c "/x")) in
  let reads = !started - c1 in
  check "mem_timers" (cells <= 10 && reads <= 20 && got = "ok")
    "timers started for 2,000 cells written: %d; for a 1 MB directory reply (%d cells read): %d (%s)" cells
    (size / T.Cell.Relay.max_data) reads got

(* Frames in flight while output is stalled. uplink.ml and clients.ml give
   each frame a thread of its own; a thread that waits in the stack holds
   its frame, and when nothing can be sent (a client that never refills
   its receive ring; an uplink whose transmit ring is full) every frame
   that wants an ACK waits. [client]: 1460-byte segments through
   Term.tcp_input, a 16 KB window; else 64 KB (GSO) segments straight into
   the stack, with the uplink's window. *)
let gate_flood ~client ~limit ~frames =
  let stall = ref false in
  let t = Raw.create ~stall ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let window = if client then Term.rx_window else Memshim.uplink_window (88 lsl 20) in
  Term.TT.set_rx_window t.tcp window;
  let sport = 47000 in
  (* the application writes and never reads (a download to the client; Tor
     cells to a relay): once output stalls, its writes wait in the stack,
     and so does every segment's ACK processing behind them *)
  let writer flow =
    let rec w () = let* _ = Term.TT.write flow (Cstruct.of_string (String.make 514 'c')) in let* () = Lwt_unix.sleep 0.005 in w () in
    w ()
  in
  if not (Raw.handshake ~on_flow:writer t ~sport) then failwith "handshake";
  Raw.settle 0.1;
  stall := true;
  Raw.settle 0.05;
  let size = if client then 1460 else 65495 in
  let g = Memshim.gate limit in
  Gc.full_major ();
  let w0 = (Gc.stat ()).live_words in
  let pending = ref 0 and held = ref 0 and peak = ref 0 and peak_n = ref 0 and dropped = ref 0 in
  let isn = Int32.succ (Raw.isn t sport) in
  for i = 0 to frames - 1 do
    (* new data, then the first segment again (a retransmission): each
       wants an ACK that cannot leave *)
    let off = if i land 1 = 0 then i / 2 * size else 0 in
    let data = String.make size 'f' in
    let frame = Cstruct.create (34 + 20 + size) in
    let seg = Cstruct.shift frame 34 in
    Cstruct.BE.set_uint16 seg 0 sport;
    Cstruct.BE.set_uint16 seg 2 t.dport;
    Cstruct.BE.set_uint32 seg 4 (Int32.add (Int32.succ Raw.c0) (Int32.of_int off));
    Cstruct.BE.set_uint32 seg 8 isn;
    Cstruct.set_uint8 seg 12 (5 lsl 4);
    Cstruct.set_uint8 seg 13 (Raw.ack lor Raw.psh);
    Cstruct.BE.set_uint16 seg 14 65535;
    Cstruct.blit_from_string data 0 seg 20 size;
    let n = Cstruct.length frame in
    let input () =
      if client then
        Term.tcp_input ~admit:(fun () -> true) t.tcp t.listening ~on_flow:writer ~src:Raw.cli_ip ~dst:t.dst seg
      else Term.TT.input t.tcp ~src:Raw.cli_ip ~dst:t.dst seg
    in
    let ran =
      Memshim.dispatch g n (fun () ->
          incr pending;
          held := !held + n;
          if !held > !peak then (peak := !held; peak_n := !pending);
          Lwt.finalize input (fun () -> decr pending; held := !held - n; Lwt.return_unit))
    in
    if not ran then incr dropped;
    if i mod 64 = 63 then Raw.settle 0.002
  done;
  Raw.settle 0.3;
  (* what the waiting threads really keep (their frames, if they still
     reference them, and themselves) *)
  let kept = live_mb w0 in
  (!peak, !peak_n, !pending, !dropped, kept)

let mem_gate name ~client ~frames () =
  (* a client has half of all clients' budget *)
  let limit = if client then Memshim.client_inflight_budget (88 lsl 20) / 2 else Memshim.inflight_budget (88 lsl 20) in
  let peak, peak_n, pending, dropped, kept = gate_flood ~client ~limit ~frames in
  (* what the gate charges: the frame and 1 KB for its thread *)
  check name (peak + (peak_n * 1024) <= limit && kept <= float_of_int limit /. 1048576.)
    "%d frames of %s while nothing can be sent: at most %d threads waiting at once, charged %d KB (budget %d KB: the frame and 1 KB a thread); %d still waiting, keeping %.1f MB; %d dropped at the gate"
    frames (if client then "1514 bytes from a client" else "64 KB from the netvm") peak_n ((peak + (peak_n * 1024)) / 1024) (limit / 1024) pending
    kept dropped

(* IPv4 fragments from the netvm: mirage-tcpip's reassembly cache charges
   a fragment its payload only, so 1-byte fragments, each holding its frame
   and the cache's bookkeeping, are cheap to send and dear to keep. Frames
   as the uplink takes them: Frames.check, then the IPv4 layer's
   reassembly (Static_ipv4.input, with its default 256 KB cache) *)
let mem_fragments () =
  let n = 40_000 in
  let cache = ref (Fragments.Cache.empty (256 * 1024)) in
  let passed = ref 0 in
  Gc.full_major ();
  let w0 = (Gc.stat ()).live_words in
  for i = 0 to n - 1 do
    let frame = Cstruct.create 60 in
    Cstruct.BE.set_uint16 frame 12 0x0800;
    let ip = Cstruct.shift frame 14 in
    Cstruct.set_uint8 ip 0 0x45;
    Cstruct.BE.set_uint16 ip 2 21;
    Cstruct.BE.set_uint16 ip 4 (i land 0xffff);
    Cstruct.BE.set_uint16 ip 6 0x2000 (* more fragments, offset 0 *);
    Cstruct.set_uint8 ip 8 64;
    Cstruct.set_uint8 ip 9 (if i < 0x10000 then 6 else 17);
    Cstruct.blit_from_string (Ipaddr.V4.to_octets (Ipaddr.V4.of_string_exn "203.0.113.7")) 0 ip 12 4;
    Cstruct.blit_from_string (Ipaddr.V4.to_octets (Ipaddr.V4.of_string_exn "10.137.0.20")) 0 ip 16 4;
    Cstruct.BE.set_uint16 ip 10 (Tcpip_checksum.ones_complement (Cstruct.sub ip 0 20));
    match Frames.check frame with
    | Frames.Drop _ -> ()
    | Frames.Pass f -> (
        incr passed;
        match Ipv4_packet.Unmarshal.of_cstruct (Cstruct.shift f 14) with
        | Ok (hdr, payload) -> cache := fst (Fragments.process !cache (Int64.of_int i) hdr payload)
        | Error _ -> ())
  done;
  let mb = live_mb w0 in
  ignore (Sys.opaque_identity !cache) (* the IPv4 layer keeps its cache *);
  check "mem_fragments" (mb < 1.) "%d one-byte IPv4 fragments from the netvm: %d passed to reassembly, which then held %.1f MB" n !passed mb

(* The receive window offered on connections we make (the uplink's to
   relays): 96c8196 set one only for connections accepted, so every
   relay saw 65535 << 2 = 256 KB, 21 Mbit/s at 100 ms *)
let mem_window () =
  let want = Memshim.uplink_window (88 lsl 20) in
  let t = Raw.create () in
  Term.TT.set_rx_window t.tcp want;
  let port = 9001 in
  let conn = Term.TT.create_connection t.tcp (Raw.cli_ip, port) in
  Raw.settle 0.05;
  let syn = List.find_opt (fun (o : Raw.out) -> o.flags land Raw.syn <> 0) (Raw.outs t port) in
  let scale_of opts =
    let rec go i = if i + 2 >= String.length opts then 0 else match Char.code opts.[i] with
      | 0 -> 0 | 1 -> go (i + 1)
      | 3 -> Char.code opts.[i + 2]
      | _ -> go (i + Char.code opts.[i + 1]) in
    go 0
  in
  match syn with
  | None -> check "mem_window" false "no SYN"
  | Some s ->
      let shift = scale_of s.opts in
      (* the relay's SYN-ACK, scaling too (7, as Linux), then what we ACK *)
      t.dport <- s.sport;
      Raw.seg t ~sport:port ~seq:Raw.c0 ~ack:(Int32.succ s.seq) ~flags:(Raw.syn lor Raw.ack) ~opts:"\002\004\005\180\001\003\003\007" "";
      Raw.settle 0.1;
      let ok = match Lwt.state conn with Lwt.Return (Ok _) -> true | _ -> false in
      let offered = match Raw.last t port with Some o when o.flags land Raw.syn = 0 -> o.win lsl shift | _ -> 0 in
      check "mem_window" (ok && offered >= want - (1 lsl shift) && want >= 2 lsl 20)
        "a connection we make offers window scale %d and a window of %d KB (wanted %d KB; connected: %b)" shift (offered / 1024)
        (want / 1024) ok

(* A consensus refresh that finds nothing newer: C tor asks with
   If-Modified-Since, and a cache that holds nothing newer answers 304
   with no body; 96c8196 downloaded the whole consensus (3.6 MB, and a
   second one parsed beside the first) every 5 to 10 minutes while the
   network had nothing new *)
let mem_ims () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.not_modified <- true;
  r.serve <- (fun ~hop:_ p -> if contains p "consensus" then Some (String.make (3 lsl 20) 'c') else Mock.serve_mds p);
  let res = Lwt_main.run (T.Client.refresh_result t) in
  let ims = List.exists (fun h -> contains h "If-Modified-Since: ") r.dir_heads in
  check "mem_ims" (r.dir_bytes < 4096 && res = `Same)
    "a refresh while the cache has nothing newer: If-Modified-Since sent %b; %d bytes of replies; %s" ims r.dir_bytes
    (match res with `Same -> "nothing new" | `Newer -> "newer" | `Failed -> "failed")

(* Two downloads that stalled under QEMU each began within seconds of a
   consensus refresh answered 304 on this branch. Here six streams download
   while refreshes answered 304 come one after another: every stream gets
   all its data *)
let refresh_304_streams () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 4000 (* 2 MB a stream *);
  r.fill_end <- true;
  r.not_modified <- true;
  r.serve <- (fun ~hop:_ p -> if contains p "consensus" then Some (String.make (3 lsl 20) 'c') else Mock.serve_mds p);
  let rec drain s n = let* d = T.Circuit.read s in match d with Some d -> drain s (n + String.length d) | None -> Lwt.return n in
  let download i =
    let* s = T.Client.connect t ~isolation:(Printf.sprintf "r/%d" i) ~host:"example.com" ~port:(300 + i) () in
    drain s 0
  in
  let refreshes = ref [] in
  let rec refresh k = if k = 0 then Lwt.return_unit else let* x = T.Client.refresh_result t in refreshes := x :: !refreshes; refresh (k - 1) in
  let got = Lwt_main.run (let dl = Lwt_list.map_p download (List.init 6 Fun.id) in let* () = refresh 30 in dl) in
  let same = count (fun x -> x = `Same) !refreshes in
  check "refresh_304_streams" (List.for_all (fun n -> n = 4000 * 498) got && same = 30)
    "six streams of %d KB each while 30 refreshes were answered 304 (%d nothing new): %s KB received" (4000 * 498 / 1024) same
    (String.concat "/" (List.map (fun n -> string_of_int (n / 1024)) got))

(* What the directory documents hold, as parsed: a consensus of 10,000
   relays with 40 distinct flag sets, and 9,500 microdescriptors with 200
   distinct exit policies (as the network has them: measured on the
   December consensus, 456 bytes a relay and 900 a microdescriptor, flag
   lists and policies most of it) *)
let mem_netdoc () =
  let flagsets = Array.init 40 (fun i ->
      String.concat " " (List.filteri (fun j _ -> (i lsr (j mod 7)) land 1 = 1 || j < 3)
        [ "Fast"; "Running"; "Valid"; "Guard"; "HSDir"; "Stable"; "V2Dir"; "Exit"; "StaleDesc" ])) in
  let b64 s = Base64.encode_string ~pad:false s in
  let n = 10_000 in
  let buf = Buffer.create (4 lsl 20) in
  Buffer.add_string buf "network-status-version 3 microdesc\nvalid-after 2026-12-17 10:00:00\nfresh-until 2026-12-17 11:00:00\nvalid-until 2026-12-17 13:00:00\n";
  for i = 0 to n - 1 do
    Printf.bprintf buf "r relay%d %s 2026-12-17 09:00:00 %d.%d.%d.%d 9001 0\nm %s\ns %s\nv Tor 0.4.8.21\npr Conflux=1 Cons=1-2 Desc=1-2 DirCache=2 FlowCtrl=1-2 HSDir=2 HSIntro=4-5 HSRend=1-2 Link=1-5 LinkAuth=1,3 Microdesc=1-2 Padding=2 Relay=1-4\nw Bandwidth=%d\n"
      i (b64 (T.Crypto.sha1 (string_of_int i))) (1 + i mod 200) (i / 200 mod 256) (i mod 256) (1 + i mod 250)
      (b64 (T.Crypto.sha256 (string_of_int i))) flagsets.(i mod 40) (i * 7)
  done;
  Buffer.add_string buf
    ("directory-footer\ndirectory-signature sha256 " ^ String.make 40 'A' ^ " " ^ String.make 40 'B'
   ^ "\n-----BEGIN SIGNATURE-----\n" ^ Base64.encode_string (String.make 256 's') ^ "\n-----END SIGNATURE-----\n");
  let c = T.Netdoc.parse_consensus (Buffer.contents buf) in
  let per_relay = Obj.reachable_words (Obj.repr c.relays) * 8 / n in
  let policies = Array.init 200 (fun i -> Printf.sprintf "p accept %s" (String.concat "," (List.init (5 + i mod 30) (fun j -> string_of_int (20 + (j * 97) + i))))) in
  let md i =
    Printf.sprintf "onion-key\nntor-onion-key %s\nfamily-ids ed25519:%s\nid ed25519 %s\n%s\n" (b64 (T.Crypto.sha256 ("n" ^ string_of_int i)))
      (b64 (T.Crypto.sha256 ("f" ^ string_of_int (i / 3)))) (b64 (T.Crypto.sha256 ("e" ^ string_of_int i))) policies.(i mod 200)
  in
  let m = 9_500 in
  let mds = List.concat_map (fun k -> T.Netdoc.parse_microdescs (String.concat "" (List.init 500 (fun j -> md ((k * 500) + j))))) (List.init (m / 500) Fun.id) in
  let per_md = Obj.reachable_words (Obj.repr mds) * 8 / m in
  check "mem_netdoc" (per_relay <= 300 && per_md <= 450 && Array.length c.relays = n && List.length mds = m)
    "parsed: %d relays, %d bytes each; %d microdescriptors, %d bytes each" (Array.length c.relays) per_relay (List.length mds) per_md

(* Data queued in streams for readers that do not take it: a budget that
   follows the arena (a 64 MB VM's is 56 MB), 8 MB whatever the memory on
   96c8196 *)
let mem_queued () =
  let arena = 56 lsl 20 in
  Memshim.configure ~arena;
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 500;
  let ss = Lwt_main.run (Lwt_list.map_s (fun i -> T.Client.connect t ~isolation:(Printf.sprintf "q/%d" i) ~host:"example.com" ~port:(200 + i) ()) (List.init 40 Fun.id)) in
  Raw.settle 0.5;
  let held = !T.Circuit.queued_total in
  ignore ss;
  check "mem_queued" (held <= Memshim.queued_budget arena)
    "40 streams of 250 KB nobody reads, in a VM whose arena is %d MB: %d KB queued (budget %d KB)" (arena lsr 20) (held / 1024)
    (Memshim.queued_budget arena / 1024)

(* The memory policy at run time. 96c8196 ran Gc.full_major (and trimmed)
   when a client SYN found less than 25% free: on OCaml 5.3 that leaves
   the GC's pacing ahead of the allocation, and the heap then grew with no
   automatic collection (under QEMU: 19 to 66 MB in 3 s, then "allocation
   failure during minor GC"). Here the arena fills and empties as under
   load, the policy asked as the unikernel asks it: no forced collection,
   and the pacing tighter than OCaml's default. *)
let mem_gc () =
  let arena = 88 lsl 20 and used = ref (20 lsl 20) in
  let poll = Memshim.policy ~arena ~used:(fun () -> !used) in
  let f0 = (Gc.quick_stat ()).forced_major_collections in
  let os = ref [] in
  for i = 0 to 3999 do
    (* up to 96% and back down, four times *)
    let phase = i mod 1000 in
    let f = if phase < 500 then 0.2 +. (0.76 *. float phase /. 500.) else 0.96 -. (0.76 *. float (phase - 500) /. 500.) in
    used := int_of_float (f *. float arena);
    poll ();
    let o = (Gc.get ()).space_overhead in
    if not (List.mem o !os) then os := o :: !os
  done;
  let forced = (Gc.quick_stat ()).forced_major_collections - f0 in
  let worst = List.fold_left max 0 !os in
  check "mem_gc" (forced = 0 && worst <= 40)
    "the arena filled to 96%% and emptied 4 times: %d forced major collections; space_overhead went through %s"
    forced (String.concat ", " (List.map string_of_int (List.rev !os)))

(* What the pacing does: the receive path's churn (each 16 KB TLS record
   copied about ten times, 64 KB frames in bigarrays) beside 13 MB of live
   data (the directory after bootstrap) *)
let mem_gc_peak () =
  let arena = 88 lsl 20 in
  let poll = Memshim.policy ~arena ~used:(fun () -> (Gc.quick_stat ()).heap_words * 8) in
  let live = Array.init (13 * 1024) (fun i -> String.make 1000 (Char.chr (i land 255))) in
  let keep = ref [] in
  for i = 1 to 20_000 do
    let frame = Cstruct.create 65536 in
    Cstruct.set_uint8 frame 0 i;
    let s = Cstruct.to_string frame in
    let copies = List.init 8 (fun k -> String.sub s (k * 1024) 16384) in
    keep := List.hd copies :: (match !keep with _ :: _ :: _ :: _ :: r -> List.filteri (fun j _ -> j < 3) r | r -> r);
    if i mod 4 = 0 then poll ()
  done;
  ignore (Sys.opaque_identity live);
  let st = Gc.quick_stat () in
  let top = float_of_int (st.top_heap_words * 8) /. 1048576. in
  check "mem_gc_peak" (top <= 30.)
    "13 MB live, 1.3 GB of 64 KB frames and their copies churned: heap peak %.1f MB (space_overhead %d)" top (Gc.get ()).space_overhead

(* ---------- kept pools, the insurance compaction, dom0's notices (2026-12-20) ---------- *)

module B = T.Membudget

(* the OCaml runtime's pools in use and their high-water mark, bytes, as
   the Xen unikernel reads them (memstat_stubs.c) *)
external pool_words : unit -> int = "mirage_memory_get_pool_words" [@@noalloc]
external pool_max_words : unit -> int = "mirage_memory_get_pool_max_words" [@@noalloc]
let real_pools () = (pool_words () * 8, pool_max_words () * 8)
let heap_bytes () = (Gc.quick_stat ()).heap_words * 8
let rss_mb () =
  let l = List.find (String.starts_with ~prefix:"VmRSS:") (String.split_on_char '\n' (In_channel.with_open_bin "/proc/self/status" In_channel.input_all)) in
  Scanf.sscanf l "VmRSS: %d" (fun kb -> float_of_int kb /. 1024.)

(* a budget on this process's heap, its pools read as the unikernel reads
   them, a clock of the check's own; started clean (compacted) *)
let pool_budget clock =
  let b = B.create ~now:(fun () -> !clock) ~pools:real_pools ~arena:(88 lsl 20) ~used:heap_bytes () in
  Gc.compact ();
  B.heap_compacted b;
  b

(* A spike of 20 MB of small blocks (OCaml's pools), gone again: OCaml
   keeps the pools (kept_pools, the runtime's counts); past 8 MB the
   insurance compaction is due, gives them back, and dom0 is told once
   (a lower-severity notice); not again within 30 minutes, not while busy
   or under pressure *)
let mem_insurance_spike () =
  let clock = ref 10_000. in
  let b = pool_budget clock in
  let a = B.Alert.create () in
  let k0 = Option.value ~default:(-1) (B.kept_pools b) in
  let spike () =
    let blocks = Array.init 200_000 (fun i -> Bytes.make 96 (Char.chr (i land 255))) in
    ignore (B.check b);
    ignore (Sys.opaque_identity blocks)
  in
  spike ();
  Gc.full_major ();
  Gc.full_major ();
  ignore (B.check b);
  let kept = Option.value ~default:0 (B.kept_pools b) in
  let busy_due = B.Insurance.due b ~busy:true and due = B.Insurance.due b ~busy:false in
  let rss0 = rss_mb () and t0 = Unix.gettimeofday () in
  let r = B.compact b in
  let pause = Unix.gettimeofday () -. t0 and rss1 = rss_mb () in
  let kept_after = Option.value ~default:(-1) (B.kept_pools b) in
  let n1 = B.Alert.reclaimed a ~now:!clock ~before:(int_of_float rss0 lsl 20) ~after:(int_of_float rss1 lsl 20) ~peak:b.peak in
  (* a second spike a minute later: kept again, not due (30 minutes) *)
  clock := !clock +. 60.;
  spike ();
  Gc.full_major ();
  Gc.full_major ();
  ignore (B.check b);
  let kept2 = Option.value ~default:0 (B.kept_pools b) in
  let due_soon = B.Insurance.due b ~busy:false in
  let n2 = B.Alert.reclaimed a ~now:!clock ~before:0 ~after:0 ~peak:0 in
  clock := !clock +. 1800.;
  let due_later = B.Insurance.due b ~busy:false in
  b.level <- B.High;
  let due_high = B.Insurance.due b ~busy:false in
  b.level <- B.Normal;
  let mb x = float_of_int x /. 1048576. in
  check "mem_insurance_spike"
    (k0 < 1 lsl 20 && kept >= 16 lsl 20 && due && (not busy_due) && rss0 -. rss1 >= 15. && kept_after < 1 lsl 20
    && r.paid > 0 && b.compactions = 1 && (match n1 with Some (B.Alert.Reclaimed _) -> true | _ -> false) && n2 = None
    && kept2 >= 8 lsl 20 && (not due_soon) && due_later && not due_high)
    "kept pools %.1f MB after a 20 MB spike (%.1f before): due %b (busy: %b); compaction: resident %.1f -> %.1f MB (heap %.1f -> %.1f MB) in %.0f ms, %d payback blocks, kept %.1f MB after; dom0 told: %s; a second spike a minute later: kept %.1f MB, due %b, told again %b; 30 minutes on: due %b (at high: %b)"
    (mb kept) (mb k0) due busy_due rss0 rss1 (mb r.heap_before) (mb r.heap_after) (pause *. 1000.) r.paid (mb kept_after)
    (match n1 with Some n -> B.Alert.code n | None -> "no") (mb kept2) due_soon (n2 <> None) due_later due_high

(* After a compaction the runtime's top_heap_words stays where it was:
   the credit's estimate (that mark less the heap, at most what is in use
   less the heap) would count live malloc data as OCaml's free pools. The
   budget's own peak, sampled since the compaction, takes its place
   (heap_compacted) until the runtime's mark is passed again *)
let mem_heap_compacted () =
  let clock = ref 0. in
  let b = pool_budget clock in
  let blocks = Array.init 200_000 (fun i -> Bytes.make 96 (Char.chr (i land 255))) in
  ignore (B.check b);
  ignore (Sys.opaque_identity blocks);
  Gc.full_major ();
  let _ = B.compact b in
  let h, top = B.gc_heap () in
  let runtime = top - h and ours = B.heap_top b h top - h in
  let mb x = float_of_int x /. 1048576. in
  check "mem_heap_compacted" (runtime >= 16 lsl 20 && ours < 1 lsl 20 && b.compactions = 1)
    "after a 20 MB spike and a compaction: the runtime's mark less the heap %.1f MB, the budget's %.1f MB" (mb runtime) (mb ours)

(* Heavy load (mem_gc_peak's churn: 13 MB live, 1.3 GB of 64 KB frames
   and their copies): the kept pools as the runtime counts them stay far
   under the insurance mark, so it is never due, and no notice; the
   credit's estimate (the heap's high-water mark less the heap) reads
   more, as it counts large blocks malloc took back *)
let mem_insurance_heavy () =
  let clock = ref 10_000. in
  let b = pool_budget clock in
  let a = B.Alert.create () in
  let live = Array.init (13 * 1024) (fun i -> String.make 1000 (Char.chr (i land 255))) in
  let keep = ref [] and kept_max = ref 0 and est_max = ref 0 and due = ref 0 and notices = ref 0 in
  for i = 1 to 20_000 do
    let frame = Cstruct.create 65536 in
    Cstruct.set_uint8 frame 0 i;
    let s = Cstruct.to_string frame in
    let copies = List.init 8 (fun k -> String.sub s (k * 1024) 16384) in
    keep := List.hd copies :: (match !keep with _ :: _ :: _ :: _ :: r -> List.filteri (fun j _ -> j < 3) r | r -> r);
    if i mod 4 = 0 then begin
      clock := !clock +. 1.;
      ignore (B.check b);
      kept_max := max !kept_max (Option.value ~default:0 (B.kept_pools b));
      let h, top = B.gc_heap () in
      est_max := max !est_max (B.heap_top b h top - h);
      if B.Insurance.due b ~busy:false then incr due;
      let percent = int_of_float (100. *. B.fraction b) in
      match B.Alert.look a ~now:!clock ~level:b.level ~percent ~gate_dropped:0 with Some _ -> incr notices | None -> ()
    end
  done;
  ignore (Sys.opaque_identity live);
  let mb x = float_of_int x /. 1048576. in
  check "mem_insurance_heavy" (!kept_max < B.Insurance.kept_mark / 2 && !due = 0 && !notices = 0 && b.compactions = 0)
    "13 MB live and 1.3 GB churned, 5,000 looks: kept pools at most %.1f MB (the mark %.0f MB), the credit's estimate at most %.1f MB; due %d times; %d notices"
    (mb !kept_max) (mb B.Insurance.kept_mark) (mb !est_max) !due !notices

(* The memory gates' drops that start a notice: a gate's own limit
   reached (the uplink's; all clients' together), not one client's share:
   a client that fills its share (a hostile one, or one that stalls) is
   turned away by its own gate, and the shared one counts that drop
   (dropped) but is not full (full stays 0): no notice. The uplink's gate
   past its limit is, and starts one. *)
let mem_gate_full () =
  let shared = B.Gate.create (B.client_inflight_budget (88 lsl 20)) in
  let mine = B.Gate.create (B.Gate.share shared 1) in
  let stuck () = fst (Lwt.task ()) in
  let n = ref 0 in
  while B.Gate.run ~within:shared mine 1514 stuck do incr n done;
  for _ = 1 to 100 do ignore (B.Gate.run ~within:shared mine 1514 stuck) done;
  let a = B.Alert.create () in
  let uplink = B.Gate.create (1 lsl 20) in
  let look now = B.Alert.look a ~now ~level:B.Normal ~percent:20 ~gate_dropped:(uplink.full + shared.full) in
  let quiet = look 0. = None in
  while B.Gate.run uplink 1514 stuck do () done;
  let told = match look 1. with Some (B.Alert.Critical _) -> true | _ -> false in
  check "mem_gate_full"
    (!n > 0 && mine.full = 101 && shared.dropped = 101 && shared.full = 0 && quiet && uplink.full = 1 && told)
    "a client fills its share (%d frames), 101 more turned away: its gate full %d, the shared one dropped %d, full %d: no notice %b; the uplink's gate full: %d, a notice %b"
    !n mine.full shared.dropped shared.full quiet uplink.full told

(* The [net] line (Netstat): per direction frames/s, KB/s and the average
   frame over the minute, from totals that include uplinks and clients
   gone; the drivers' 32-bit frame counts read unsigned *)
let net_line () =
  let c ~rf ~rb ~tf ~tb = { Netstat.rx_frames = rf; rx_bytes = rb; tx_frames = tf; tx_bytes = tb } in
  let u0 = c ~rf:1000 ~rb:1_000_000 ~tf:500 ~tb:40_000 and u1 = c ~rf:7000 ~rb:7_000_000 ~tf:3500 ~tb:280_000 in
  let gone = Netstat.zero () in
  Netstat.add gone (c ~rf:60 ~rb:6000 ~tf:120 ~tb:180_000);
  let c1 = Netstat.copy gone in
  Netstat.add c1 (c ~rf:0 ~rb:0 ~tf:0 ~tb:0);
  let line = Netstat.line ~secs:60. ~uplink:(u0, u1) ~clients:(Netstat.zero (), c1) in
  let want = "[net] uplink-rx=100/s 97.7KB/s avg 1000B, uplink-tx=50/s 3.9KB/s avg 80B; client-rx=1/s 0.1KB/s avg 100B, client-tx=2/s 2.9KB/s avg 1500B" in
  let wrapped = Netstat.of_driver ~rx_pkts:(-1l) ~rx_bytes:5L ~tx_pkts:0l ~tx_bytes:0L in
  check "net_line" (line = want && wrapped.rx_frames = 0xFFFF_FFFF)
    "%s (want %s); a 32-bit count of 0xFFFFFFFF reads %d" line want wrapped.rx_frames

(* The [mem] line's new fields and the status line's tail: malloc's
   footprint and what of it is not in use, the runtime's kept pools, the
   compactions; the level, the episodes, the compactions, the arena's
   peak *)
let mem_fields () =
  let used = ref (30 lsl 20) in
  let b =
    B.create ~arena:(100 lsl 20) ~used:(fun () -> !used) ~pools:(fun () -> (4 lsl 20, 7 lsl 20))
      ~footprint:(fun () -> (40 lsl 20, 31 lsl 20)) ()
  in
  ignore (B.check b);
  let a = B.Alert.create () in
  let line = B.line b and tail = B.status_tail b a in
  let has s sub = contains s sub in
  let bare = B.line (B.create ~arena:(100 lsl 20) ~used:(fun () -> !used) ()) in
  check "mem_fields"
    (has line "malloc-footprint=40960KB footprint-unused=9216KB kept-pools=3072KB" && has line "compactions=0"
    && has bare "malloc-footprint=- footprint-unused=- kept-pools=-"
    && tail = "mem-level=normal mem-episodes=0 compactions=0 arena-peak=30MB")
    "[mem] %s; without the readers: %s; status tail: %s" line bare tail

(* dom0's notices (Membudget.Alert): one per episode, a critical level
   injected through a budget whose use is the check's; the end told when
   the level has been normal for a minute; at most one every 10 minutes
   (episodes past it counted, not told, nor their end); high held 5
   minutes, an Out_of_memory caught, the memory gates' drops going up each
   start one too *)
let mem_alert () =
  let used = ref (20 lsl 20) and clock = ref 0. in
  let b = B.create ~now:(fun () -> !clock) ~arena:(100 lsl 20) ~used:(fun () -> !used) () in
  let a = B.Alert.create () in
  let drops = ref 0 in
  let log = ref [] in
  let look () =
    ignore (B.check b);
    let percent = int_of_float (100. *. B.fraction b) in
    match B.Alert.look a ~now:!clock ~level:b.level ~percent ~gate_dropped:!drops with
    | Some n -> log := Printf.sprintf "%.0f:%s" !clock (B.Alert.code n) :: !log
    | None -> ()
  in
  let run until f = while !clock < until do f (); look (); clock := !clock +. 1. done in
  run 10. ignore;
  used := 93 lsl 20;
  run 100. ignore;                       (* critical for 90 s: one notice *)
  used := 20 lsl 20;
  run 200. ignore;                       (* normal: told after a minute *)
  used := 93 lsl 20;
  run 220. ignore;                       (* a second episode within 10 minutes: counted, not told *)
  used := 20 lsl 20;
  run 400. ignore;                       (* its end: not told either *)
  used := 80 lsl 20;
  run 1000. ignore;                      (* high for 10 minutes: told once it has lasted 5 *)
  used := 20 lsl 20;
  run 1300. ignore;
  a.B.Alert.oom <- true;                 (* an Out_of_memory caught *)
  run 1500. ignore;
  run 2300. (fun () -> if !clock = 2200. then drops := 5);  (* the gates turn frames away *)
  let got = String.concat " " (List.rev !log) in
  let want = "10:critical-93 160:normal 700:critical-80 1060:normal 1300:critical-20 1361:normal 2200:critical-20 2261:normal" in
  check "mem_alert" (got = want && a.episodes = 5)
    "notices %s (want %s); %d episodes" got want a.episodes

(* the dom0 calls for the notices: liteqube's own Error and Message
   services, only the characters qrexec passes unchanged, at most 63
   bytes, the cause (our words, but free text) never in it, numbers
   clamped *)
let mem_alert_service () =
  let ok = function 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' | '.' | '+' | '-' -> true | _ -> false in
  let cases =
    [ B.Alert.Critical { cause = "x y \"z\"\n;rm"; percent = 87 };
      B.Alert.Critical { cause = ""; percent = max_int };
      B.Alert.Back_to_normal;
      B.Alert.Reclaimed { before = 30; after = 18; peak = 34 };
      B.Alert.Reclaimed { before = max_int; after = -5; peak = 123456 } ]
  in
  let svc = List.map B.Alert.service cases in
  let good s =
    String.length s <= 63 && String.for_all ok s
    && (String.starts_with ~prefix:"liteqube.Error+" s || String.starts_with ~prefix:"liteqube.Message+" s)
  in
  let all = String.concat " " svc in
  check "mem_alert_service"
    (List.for_all good svc
    && List.nth svc 0 = "liteqube.Error+memory_critical_87pct_send_console_log"
    && List.nth svc 2 = "liteqube.Message+memory_back_to_normal"
    && List.nth svc 3 = "liteqube.Message+memory_reclaimed_30to18MB_peak_34MB")
    "calls %s" all

(* ---------- the client side's bounds (2026-12-17, second round) ---------- *)

(* What the client side's countable things cost, measured: live words
   after a full major, before and after making n of them *)
let live_words () = Gc.full_major (); Gc.full_major (); (Gc.stat ()).live_words

let measure_costs () =
  let per w0 n = (live_words () - w0) * 8 / n in
  (* established connections in their SOCKS handshake (no Tor stream yet) *)
  let t = Raw.create ~max_flows:10_000 () in
  let w0 = live_words () in
  let n = 400 in
  for i = 0 to n - 1 do ignore (Raw.handshake ~admit:(fun () -> true) ~pause:0.002 t ~sport:(20000 + i)) done;
  Raw.settle 0.3;
  let flow_b = per w0 n in
  let flows = t.ctx.n_flows in
  (* half-open: SYN-ACK sent, no ACK *)
  let t = Raw.create () in
  let w0 = live_words () in
  for i = 0 to n - 1 do Raw.seg ~admit:(fun () -> true) t ~sport:(30000 + i) ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "" done;
  Raw.settle 0.3;
  let half_b = per w0 n and half = Term.TT.half_open t.tcp in
  (* names *)
  let a = Term.Automap.create ~cap:100_000 () in
  let w0 = live_words () in
  let m = ref 0 in
  for c = 1 to 20 do
    let client = Ipaddr.V4.of_string_exn (Printf.sprintf "10.137.1.%d" c) in
    for i = 1 to 300 do
      if Term.Automap.map a ~client (Printf.sprintf "host-%06d.some-long-subdomain.example-%d.com" i c) <> None then incr m
    done
  done;
  let name_b = per w0 !m in
  ignore (Sys.opaque_identity (Term.Automap.length a));
  (* listeners *)
  let t = Raw.create () in
  let w0 = live_words () in
  for p = 1 to 2000 do Term.TT.listen t.tcp ~port:p ~keepalive:Term.keepalive (fun _ -> Lwt.return_unit) done;
  let lis_b = per w0 2000 in
  ignore (Sys.opaque_identity (Term.TT.num_open_channels t.tcp));
  Printf.printf "costs (OCaml heap, live): a connection in its SOCKS handshake %d B (%d made); a half-open connection %d B (%d made); a name %d B (%d mapped, about 60-character names); a listener %d B\n%!"
    flow_b flows half_b half name_b !m lis_b;
  (flow_b, half_b, name_b)

let costs () = ignore (measure_costs ())


(* highest sequence number the stack sent on [p] *)
let top_of t isn p =
  List.fold_left (fun a (o : Raw.out) -> let e = Int32.add o.seq (Int32.of_int (String.length o.data)) in if Int32.compare e a > 0 then e else a)
    (Int32.succ isn) (Raw.outs t p)

let req80 = "GET / HTTP/1.0\r\n\r\n"
let cseq80 = Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length req80))

(* A client connection to port 80 through the mock Tor that grows the
   congestion window, advertises 1 GB (scale 14), then stops
   acknowledging. It grows the window as a fast reader does: [wiggles]
   ACKs, one for each segment that came (each grows the window by an MSS:
   only an ACK of new data does, cwnd_rule), each with a window one unit
   off the last (so that none is a duplicate). Its port, our ISN, and what
   it acknowledged last. *)
let pinner ?(cli = Raw.cli_ip) ?(mss = 1460) ~wiggles t p =
  let opts = Printf.sprintf "\002\004%c%c\001\003\003\014" (Char.chr (mss lsr 8)) (Char.chr (mss land 255)) in
  Raw.seg ~cli t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts "";
  Raw.settle 0.05;
  let isn = Raw.isn t p in
  Raw.seg ~cli t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req80;
  Raw.settle 0.2;
  let last = ref (Int32.succ isn) and sent = ref 0 and idle = ref 0 in
  while !sent < wiggles && !idle < 20 do
    let ends =
      List.sort_uniq compare
        (List.filter_map
           (fun (o : Raw.out) ->
             let e = Int32.add o.seq (Int32.of_int (String.length o.data)) in
             if o.data <> "" && Int32.compare (Int32.sub e !last) 0l > 0 then Some (Int32.to_int (Int32.sub e !last)) else None)
           (Raw.outs t p))
    in
    if ends = [] then incr idle else idle := 0;
    let base = !last in
    List.iter
      (fun off ->
        if !sent < wiggles then begin
          incr sent;
          last := Int32.add base (Int32.of_int off);
          Raw.seg ~cli t ~sport:p ~seq:cseq80 ~ack:!last ~flags:Raw.ack ~win:(65535 - (!sent land 1)) ""
        end)
      ends;
    Raw.settle 0.002
  done;
  last := top_of t isn p;
  Raw.seg ~cli t ~sport:p ~seq:cseq80 ~ack:!last ~flags:Raw.ack ~win:65535 "";
  (p, isn, !last)

(* The reviewer's demonstration: four connections of one client pinned
   92 MB in our retransmission queue (more than a 96 MB VM's arena) while
   Tor's queued-data budget saw 0.9 KB of it. Now each keeps at most the
   cap, and the rest waits in Tor's queue, where the budget counts it. *)
let cwnd_pin () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 80000;
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let flows = List.init 4 (fun k -> pinner ~wiggles:20000 t (42000 + k)) in
  Raw.settle 3.;
  let per = List.map (fun (p, isn, last_ack) -> Int32.to_int (Int32.sub (top_of t isn p) last_ack)) flows in
  let queued = !T.Circuit.queued_total in
  check "cwnd_pin" (List.for_all (fun x -> x <= Term.tx_window) per && queued <= !T.Circuit.max_queued)
    "4 connections of one client, 1 GB windows, congestion windows grown by 20000 ACKs each, then no more ACKs: %s KB sent and unacknowledged (cap %d KB each); Tor's queue %d KB (budget %d KB); stack %d KB"
    (String.concat "/" (List.map (fun x -> string_of_int (x / 1024)) per)) (Term.tx_window / 1024) (queued / 1024)
    (!T.Circuit.max_queued / 1024) (Term.stack_held t.ctx / 1024)

(* What all client connections hold in the stack has a budget: past it,
   the connections of the client holding the most are reset; a client
   that reads promptly meanwhile gets its whole download. *)
let stack_budget () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 2000 (* 1 MB a stream *);
  r.fill_end <- true;
  let budget = 1 lsl 20 in
  let t = Raw.create ~stack_budget:budget ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  ignore (List.init 16 (fun k -> pinner ~wiggles:400 t (43000 + k)));
  Raw.settle 2.;
  let held_after_pins = Term.stack_held t.ctx and shed = t.ctx.stack_shed in
  (* another qube downloads, acknowledging as it reads *)
  let cli = qube 51 and p = 44000 in
  Raw.seg ~cli t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "";
  Raw.settle 0.05;
  let isn = Raw.isn t p in
  Raw.seg ~cli t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req80;
  let rec reader n =
    let tp = top_of t isn p in
    Raw.seg ~cli t ~sport:p ~seq:cseq80 ~ack:tp ~flags:Raw.ack ~win:65535 "";
    Raw.settle 0.005;
    if n > 0 && not (Raw.any t p (fun o -> o.flags land (Raw.fin lor Raw.rst) <> 0)) then reader (n - 1)
  in
  reader 4000;
  let got = Int32.to_int (Int32.sub (top_of t isn p) (Int32.succ isn)) in
  let reset = Raw.any t p (fun o -> o.flags land Raw.rst <> 0) in
  let held = Term.stack_held t.ctx in
  check "stack_budget" (held_after_pins <= budget + (256 * 1024) && shed > 0 && got >= 2000 * 498 && not reset)
    "16 connections of one client stopped acknowledging (1 MB each to come): the stack held %d KB of them (budget %d KB), %d reset; another qube's download meanwhile: %d KB, reset %b; the stack holds %d KB now"
    (held_after_pins / 1024) (budget / 1024) shed (got / 1024) reset (held / 1024)

(* Half-open connections: at most the client's share, and another client
   still gets in *)
let half_open () =
  let t = Raw.create ~max_half_open:16 () in
  for i = 0 to 29 do Raw.seg t ~sport:(45000 + i) ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "" done;
  Raw.settle 0.2;
  let synacks = count (fun i -> Raw.any t (45000 + i) (fun o -> o.flags land Raw.syn <> 0)) (List.init 30 Fun.id) in
  let other = Raw.handshake ~cli:(qube 51) t ~sport:45100 in
  (* once their SYN-ACKs have been retried and given up, the count is 0
     again and the same client gets in *)
  run_wait 300.;
  let left = Term.TT.half_open t.tcp in
  let again = Raw.handshake t ~sport:45200 in
  check "half_open" (synacks <= 16 / Term.client_share && other && left = 0 && again)
    "30 SYNs from one client, never completed, with 16 half-open connections allowed: %d answered (its share: %d); another qube then: answered %b; 300 s later %d half-open, the first client again: answered %b"
    synacks (16 / Term.client_share) other left again

(* A listener per destination port dialled: no longer without end, and a
   connection on a port whose listener went keeps working *)
let listeners () =
  let t = Raw.create ~max_flows:100_000 () in
  ignore (Raw.handshake ~admit:(fun () -> true) t ~sport:46000);
  let first_port = t.dport in
  for i = 1 to 1000 do
    t.dport <- 10000 + i;
    Raw.seg ~admit:(fun () -> true) t ~sport:(46000 + i) ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts ""
  done;
  Raw.settle 0.3;
  let size = Hashtbl.length t.listening in
  (* the first connection (its port's listener long gone) still answers *)
  t.dport <- first_port;
  Raw.seg t ~sport:46000 ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t 46000)) ~flags:(Raw.ack lor Raw.psh) hello;
  Raw.settle 0.3;
  let answered = Raw.any t 46000 (fun o -> o.data = "\005\000") in
  (* and its port takes new connections again *)
  let again = Raw.handshake ~admit:(fun () -> true) t ~sport:46999 in
  check "listeners" (size <= Term.max_listeners && answered && again)
    "SYNs to 1000 ports: %d listeners kept (at most %d); a connection made before, its listener since removed: answered %b; a new connection to its port: %b"
    size Term.max_listeners answered again

(* A client whose output stalls holds a share of the shared gate; when it
   goes its share comes back at once, its threads end (its writes end, as
   Clients.send_ipv4's do, and its connections are aborted; nothing is
   cancelled: retire_inflight), and the count of frames dropped stays (the
   reviewer's gate_leak) *)
let gate_leak () =
  let stall = ref false and gone, client_gone = Lwt.wait () in
  let t = Raw.create ~stall ~gone ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let sport = 47000 in
  let the_flow = ref None in
  let writer flow =
    the_flow := Some flow;
    let rec w () = let* _ = Term.TT.write flow (Cstruct.of_string (String.make 514 'c')) in let* () = Lwt_unix.sleep 0.005 in w () in
    w ()
  in
  if not (Raw.handshake ~on_flow:writer t ~sport) then failwith "handshake";
  Raw.settle 0.1;
  stall := true;
  Raw.settle 0.05;
  let shared = Memshim.gate (Memshim.client_inflight_budget (88 lsl 20)) in
  let mine = Memshim.gate (Memshim.share shared 1) in
  let size = 1460 in
  let isn = Int32.succ (Raw.isn t sport) in
  for i = 0 to 3999 do
    let off = if i land 1 = 0 then i / 2 * size else 0 in
    let frame = Cstruct.create (34 + 20 + size) in
    let seg = Cstruct.shift frame 34 in
    Cstruct.BE.set_uint16 seg 0 sport;
    Cstruct.BE.set_uint16 seg 2 t.dport;
    Cstruct.BE.set_uint32 seg 4 (Int32.add (Int32.succ Raw.c0) (Int32.of_int off));
    Cstruct.BE.set_uint32 seg 8 isn;
    Cstruct.set_uint8 seg 12 (5 lsl 4);
    Cstruct.set_uint8 seg 13 (Raw.ack lor Raw.psh);
    Cstruct.BE.set_uint16 seg 14 65535;
    let n = Cstruct.length frame in
    ignore (Memshim.dispatch ~within:shared mine n (fun () ->
      Term.tcp_input ~admit:(fun () -> true) t.tcp t.listening ~on_flow:writer ~src:Raw.cli_ip ~dst:t.dst seg));
    if i mod 64 = 63 then Raw.settle 0.002
  done;
  (* the stack no longer parks a thread per such segment (ack_flood): the
     rest of the share is filled by frames whose replies wait on the
     client's ring, as an ARP or DNS reply's write does, until it goes *)
  while Memshim.dispatch ~within:shared mine 1514 (fun () -> Lwt.pick [ fst (Lwt.task ()); Lwt.protected gone ]) do () done;
  Raw.settle 0.3;
  let held_before = shared.held and frames_before = shared.frames and dropped_before = shared.dropped in
  (* the client goes, as clients.ml's cleanup has it *)
  Lwt.wakeup_later client_gone ();
  Lwt_main.run (Term.drop_client t.ctx Raw.cli_ip);
  Option.iter Term.TT.abort !the_flow;
  Memshim.retire ~within:shared mine;
  Raw.settle 2.;
  let a_fresh = Memshim.gate (Memshim.share shared 1) in
  let admitted = Memshim.dispatch ~within:shared a_fresh 1514 (fun () -> Lwt.return_unit) in
  check "gate_leak" (shared.held = 0 && mine.frames = 0 && admitted && shared.dropped >= dropped_before && dropped_before > 0)
    "a client whose output stalled: the shared gate held %d KB in %d threads (%d frames dropped); after it went: %d KB, its threads still waiting %d, drops counted %d; a new client's frame admitted %b"
    (held_before / 1024) frames_before dropped_before (shared.held / 1024) mine.frames shared.dropped admitted

(* Two clients stall at once (each fills its share), a third still gets
   its frames in *)
let gate_share () =
  let shared = Memshim.gate (Memshim.client_inflight_budget (88 lsl 20)) in
  let gates = List.init 3 (fun _ -> Memshim.gate (Memshim.share shared 3)) in
  let stuck () = fst (Lwt.task ()) in
  let fill g = let n = ref 0 in while Memshim.dispatch ~within:shared g 1514 stuck do incr n done; !n in
  let a = fill (List.nth gates 0) in
  let b = fill (List.nth gates 1) in
  let c = Memshim.dispatch ~within:shared (List.nth gates 2) 1514 (fun () -> Lwt.return_unit) in
  check "gate_share" c
    "three clients; two stall, %d and %d frames waiting (%d of %d KB of the shared gate); the third client's frame then: admitted %b"
    a b (shared.held / 1024) (shared.limit / 1024) c

(* A client that is well (its output flows) sending at full speed on
   many connections (each up to the 16 KB window a ring batch) through its
   share of the shared gate, with 8 and 16 clients attached: nothing is
   dropped *)
let gate_batch () =
  let t = Raw.create ~max_flows:1000 ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let n = 24 and got = ref 0 in
  let reader flow = let rec r () = let* x = Term.TT.read flow in match x with Ok (`Data b) -> got := !got + Cstruct.length b; r () | _ -> Lwt.return_unit in r () in
  let ports = List.init n (fun i -> 48000 + i) in
  List.iter (fun p -> ignore (Raw.handshake ~admit:(fun () -> true) ~pause:0.002 ~on_flow:reader t ~sport:p)) ports;
  Raw.settle 0.1;
  let shared = Memshim.gate (Memshim.client_inflight_budget (88 lsl 20)) in
  let run_with clients =
    let g = Memshim.gate (Memshim.share shared clients) in
    let sent = Hashtbl.create 16 in
    let size = 1460 in
    for _round = 1 to 40 do
      List.iter
        (fun p ->
          let isn = Int32.succ (Raw.isn t p) in
          let base = Option.value ~default:0 (Hashtbl.find_opt sent p) in
          (* what the window allows: what was acknowledged plus 16 KB *)
          let acked = match Raw.last t p with Some o -> Int32.to_int (Int32.sub o.ack (Int32.succ Raw.c0)) | None -> 0 in
          let k = ref base in
          while !k + size <= acked + Term.rx_window do
            let frame = Cstruct.create (34 + 20 + size) in
            let seg = Cstruct.shift frame 34 in
            Cstruct.BE.set_uint16 seg 0 p;
            Cstruct.BE.set_uint16 seg 2 t.dport;
            Cstruct.BE.set_uint32 seg 4 (Int32.add (Int32.succ Raw.c0) (Int32.of_int !k));
            Cstruct.BE.set_uint32 seg 8 isn;
            Cstruct.set_uint8 seg 12 (5 lsl 4);
            Cstruct.set_uint8 seg 13 (Raw.ack lor Raw.psh);
            Cstruct.BE.set_uint16 seg 14 65535;
            ignore (Memshim.dispatch ~within:shared g (Cstruct.length frame) (fun () ->
              Term.tcp_input ~admit:(fun () -> true) t.tcp t.listening ~on_flow:reader ~src:Raw.cli_ip ~dst:t.dst seg));
            k := !k + size
          done;
          Hashtbl.replace sent p !k)
        ports;
      Raw.settle 0.003
    done;
    Raw.settle 0.2;
    (g.limit, g.peak, g.dropped)
  in
  let l8, p8, d8 = run_with 8 in
  let got8 = !got in
  let l16, p16, d16 = run_with 16 in
  check "gate_batch" (d8 = 0 && d16 = 0)
    "a client on %d connections, each sending its 16 KB window each round (%d KB taken in all): with 8 clients' share (%d KB) at most %d KB in flight, %d dropped; with 16 clients' share (%d KB) at most %d KB, %d dropped"
    n (got8 / 1024) (l8 / 1024) (p8 / 1024) d8 (l16 / 1024) (p16 / 1024) d16

(* A client's connections must not hold its share of the gate for their
   whole life. mirage-tcpip hands a new connection to its listener inside
   the thread of the ACK that completes the handshake (process_ack waits on
   the callback), so a callback that ran for the connection's life kept that
   frame's charge (about 1.08 KB) for as long: with 10 clients attached
   (a share of 256 KB) about 240 open connections filled it, and from then
   on every frame of that client was dropped, its data, ACKs, FINs and
   resets alike, until connections ended on our side. Here one client opens
   300 SOCKS connections through its share of a 10-client gate (the default
   limits of Raw.create: Term.on_flow, max_flows, max_half_open; only the
   SYN rate is waived, so they come within SOCKS's 10 s), leaves them in the
   handshake, then sends a SOCKS greeting on one and a reset on another,
   through the gate. *)
let gate_latch () =
  let t = Raw.create () in
  let shared = Memshim.gate (Memshim.client_inflight_budget (88 lsl 20)) in
  let mine = Memshim.gate (Memshim.share shared 10) in
  let dropped = ref 0 in
  let dispatch n f = if not (Memshim.dispatch ~within:shared mine n f) then incr dropped in
  let n = 300 in
  let made = count (fun i -> Raw.handshake ~dispatch ~admit:(fun () -> true) ~pause:0.002 t ~sport:(49000 + i)) (List.init n Fun.id) in
  Raw.settle 0.2;
  let flows = t.ctx.n_flows and held = mine.held and dropped_open = !dropped in
  (* a greeting on the first, a reset on the second *)
  let d0 = !dropped in
  Raw.seg ~dispatch t ~sport:49000 ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t 49000)) ~flags:(Raw.ack lor Raw.psh) hello;
  let data_in = !dropped = d0 in
  let d1 = !dropped in
  Raw.seg ~dispatch t ~sport:49001 ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t 49001)) ~flags:Raw.rst "";
  let rst_in = !dropped = d1 in
  Raw.settle 0.3;
  let answered = Raw.any t 49000 (fun o -> o.data = "\005\000") in
  let after = t.ctx.n_flows in
  check "gate_latch" (data_in && rst_in && answered && after = flows - 1)
    "one client, its share of a 10-client gate (%d KB): %d of %d handshakes completed, %d connections open, holding %d KB of the share (%d frames dropped meanwhile); then a SOCKS greeting: admitted %b, answered %b; a reset: admitted %b, connections %d -> %d"
    (mine.limit / 1024) made n flows (held / 1024) dropped_open data_in answered rst_in flows after

(* A client that goes must not take the guard channel with it. Gate.retire
   cancelled the threads of a departed client's frames; a cancelled thread
   that was inside Channel.send_with, writing a cell while the uplink's
   transmit side was busy with another frame's, failed the write, and
   send_with's handler then closed the guard channel and every circuit of
   every client on it. (A frame no longer reaches Tor.Client once the
   handshake is done: gate_latch; but any cancel does, as Lwt.pick and
   with_deadline do on a client's connection.) Here: a connect run in a
   frame thread of a client's gate, the guard link's writes held up behind
   another frame, the client retired; then a RESOLVE whose client sends
   its FIN while the RESOLVE's circuit is being built behind the held link. *)
let retire_inflight () =
  let held_link () =
    let flow, r = Mock.mk_link () in
    let tx = Lwt_mutex.create () in
    let flow = { flow with T.Io.write = (fun s -> Lwt_mutex.with_lock tx (fun () -> flow.T.Io.write s)) } in
    let chan = Compat.mk_chan flow in
    (r, tx, chan, Compat.mk_client ~chan ())
  in
  (* a connect in a client's frame thread on the client's circuit (its
     BEGIN written in that thread), then the client goes *)
  let _, tx, chan, tor = held_link () in
  let shared = Memshim.gate (Memshim.client_inflight_budget (88 lsl 20)) in
  let mine = Memshim.gate (Memshim.share shared 1) in
  let first = Lwt_main.run (outcome (T.Client.connect tor ~owner:"a#1" ~isolation:"a#1/443" ~host:"example.com" ~port:443 ())) in
  if first <> "ok" then failwith ("first connect: " ^ first);
  Lwt_main.run (Lwt_mutex.lock tx) (* another frame is writing *);
  let result = ref "running" in
  ignore (Memshim.dispatch ~within:shared mine 1514 (fun () ->
    let* o = outcome (T.Client.connect tor ~owner:"a#1" ~isolation:"a#1/443" ~host:"example.com" ~port:443 ()) in
    result := o;
    Lwt.return_unit));
  Raw.settle 0.1;
  let writing = Lwt_mutex.is_locked chan.T.Channel.wlock in
  Memshim.retire ~within:shared mine;
  Raw.settle 0.1;
  Lwt_mutex.unlock tx;
  Raw.settle 0.5;
  let open_a = chan.T.Channel.closed = None and closed_a = Option.value ~default:"-" chan.T.Channel.closed in
  let other = Lwt_main.run (outcome (T.Client.connect tor ~owner:"b#1" ~isolation:"b#1/443" ~host:"example.org" ~port:443 ())) in
  (* a RESOLVE whose client sends its FIN while the link is held *)
  let r, tx, chan, tor = held_link () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  (* one answered first, so that the next goes on the same circuit *)
  r.on_resolve <- (fun ~circ:_ ~name:_ -> `Resolved (Mock.rr 4 (v4b "93.184.215.14") 60));
  ignore (socks_raw ~secs:0. t ~sport:47099 [ hello_no_auth; (socks_req 0xF0 3 "held.example", 10) ]);
  r.on_resolve <- (fun ~circ:_ ~name:_ -> `Silent);
  Lwt_main.run (Lwt_mutex.lock tx);
  let side = socks_raw ~secs:0. ~close:true t ~sport:47100 [ hello_no_auth; (socks_req 0xF0 3 "held.example", 0) ] in
  Raw.settle 0.2;
  let cells_held = List.length r.resolves in
  Lwt_mutex.unlock tx;
  run_wait 2.;
  (* the client acknowledges our FIN, as TCP does: a closing connection stays tracked until it is gone (Term.linger) *)
  Raw.close_peer t ~sport:47099;
  Raw.close_peer ~fin:false t ~sport:47100;
  run_wait 3.;
  let open_b = chan.T.Channel.closed = None in
  (* and the lookup gave up when its client went: the cell it was writing
     went whole, nothing more, its slot and its connection are free *)
  let cells_after = List.length r.resolves and left = (T.Client.n_streams tor, t.ctx.n_flows) in
  check "retire_inflight" (writing && open_a && other = "ok" && open_b && left = (0, 0) && cells_after <= cells_held + 1)
    "a connect in a client's frame thread writing a cell behind another frame's (%b), the client retired: guard channel open %b (closed: %s), the connect: %s, another client's connect then: %s; a RESOLVE whose client sent its FIN while its circuit waited on the link (%s): guard channel open %b (closed: %s); 2 s after the link went on: %d streams, %d flows, RESOLVE cells %d -> %d"
    writing open_a closed_a !result other (show_side side) open_b
    (Option.value ~default:"-" chan.T.Channel.closed) (fst left) (snd left) cells_held cells_after

(* Half-open connections are shared as the gate is: with three clients
   attached each may have max_half_open / 4, so two that never complete
   their handshakes leave room for the third (with a fixed half each, two
   filled the stack's count and locked everyone else out) *)
let half_open_three () =
  let t = Raw.create ~max_half_open:24 () in
  let a = qube 61 and b = qube 62 and c = qube 63 in
  List.iter (Term.new_client t.ctx) [ a; b; c ];
  let flood cli base = for i = 0 to 29 do Raw.seg ~cli t ~sport:(base + i) ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "" done in
  flood a 45300;
  flood b 45400;
  Raw.settle 0.2;
  let answered base = count (fun i -> Raw.any t (base + i) (fun o -> o.flags land Raw.syn <> 0)) (List.init 30 Fun.id) in
  let na = answered 45300 and nb = answered 45400 in
  let third = Raw.handshake ~cli:c t ~sport:45500 in
  check "half_open_three" (third && na <= 24 / 4 && nb <= 24 / 4)
    "three clients attached, 24 half-open connections allowed: two send 30 SYNs each and never complete: %d and %d answered (a share: %d); the third client then: answered %b"
    na nb (24 / 4) third

(* The level must not latch on OCaml's kept pools: [used] (malloc's count)
   stays at 92% of the arena after a burst while the OCaml heap falls to
   10 MB of a 60 MB high-water mark. Critical ends once nothing grows for
   the quiet time; growth past an arena/32 brings it back, and more quiet
   spells do not move that mark for [Membudget.reanchor] (10 minutes); after
   that long without growth the mark is set again where use is, and the
   level ends again: OCaml 5.3 never gives its pools back, so without this
   one lapse left the level critical (every new connection refused) for
   good. Near the top (less than arena/8 left to malloc, which Cstructs
   need and OCaml's free pools cannot give them) a credit never brings the
   level below high, so quiet spells cannot walk malloc's use to the top
   at the normal level; with less than arena/32 left a credit comes only
   after the 10 minutes, and gives high. *)
let mem_latch () =
  let arena = 88 lsl 20 in
  (* at boot: 6 MB in use, 1 MB of it the heap *)
  let used = ref (6 lsl 20) and heap = ref (1 lsl 20, 1 lsl 20) and now = ref 0. in
  let poll = Memshim.levels ~arena ~used:(fun () -> !used) ~heap:(fun () -> !heap) ~now:(fun () -> !now) in
  used := int_of_float (0.92 *. float arena);
  heap := (60 lsl 20, 60 lsl 20);
  let entered = poll () in
  heap := (10 lsl 20, 60 lsl 20);
  let rec run k = if k = 0 then poll () else (now := !now +. 1.; ignore (poll ()); run (k - 1)) in
  let after_10 = run 10 in
  let after_60 = run 50 in
  (* growth: up to arena/32 past where the credit began it holds, beyond
     that it lapses; more quiet spells do not move that mark *)
  used := !used + (arena / 32) - (1 lsl 20);
  let within = run 1 in
  used := !used + (2 lsl 20);
  heap := (14 lsl 20, 60 lsl 20);
  let after_growth = run 1 in
  heap := (10 lsl 20, 60 lsl 20);
  let requiet = run 120 in
  (* 10 minutes with no growth: the mark is set again, the level ends *)
  let reanchored = run 500 in
  (* with less than arena/32 left: no credit for 120 s, nor for 10
     minutes less a second; then high, never normal *)
  let used2 = ref (6 lsl 20) and heap2 = ref (1 lsl 20, 1 lsl 20) and now2 = ref 0. in
  let poll2 = Memshim.levels ~arena ~used:(fun () -> !used2) ~heap:(fun () -> !heap2) ~now:(fun () -> !now2) in
  used2 := int_of_float (0.98 *. float arena);
  heap2 := (10 lsl 20, 60 lsl 20);
  ignore (poll2 ());
  let rec run2 k = if k = 0 then poll2 () else (now2 := !now2 +. 1.; ignore (poll2 ()); run2 (k - 1)) in
  let full = run2 120 in
  let full_599 = run2 478 in
  let full_later = run2 2 in
  (* and growth still ends that credit: a MB more, critical at once *)
  used2 := !used2 + (1 lsl 20);
  let full_grown = run2 1 in
  (* the walk: from 80%, grow by arena/32 and a MB, then 10 minutes quiet,
     again and again: at no point normal with less than arena/8 left *)
  let used3 = ref (6 lsl 20) and heap3 = ref (1 lsl 20, 1 lsl 20) and now3 = ref 0. in
  let poll3 = Memshim.levels ~arena ~used:(fun () -> !used3) ~heap:(fun () -> !heap3) ~now:(fun () -> !now3) in
  used3 := int_of_float (0.80 *. float arena);
  heap3 := (60 lsl 20, 60 lsl 20);
  ignore (poll3 ());
  heap3 := (10 lsl 20, 60 lsl 20);
  let rec run3 k = if k = 0 then poll3 () else (now3 := !now3 +. 1.; ignore (poll3 ()); run3 (k - 1)) in
  let walk = ref [] and bad = ref 0 in
  while !used3 + (arena / 32) + (1 lsl 20) <= arena do
    used3 := !used3 + (arena / 32) + (1 lsl 20);
    let l = run3 1 in
    let l' = run3 601 in
    if l = "normal" || (l' = "normal" && !used3 + (arena / 8) > arena) then incr bad;
    walk := Printf.sprintf "%.0f%%: %s, then %s" (100. *. float !used3 /. float arena) l l' :: !walk
  done;
  let walk = List.rev !walk in
  check "mem_latch"
    (entered = "critical" && after_10 = "critical" && after_60 <> "critical" && within <> "critical" && after_growth = "critical"
     && requiet = "critical" && reanchored <> "critical" && full = "critical" && full_599 = "critical" && full_later = "high" && full_grown = "critical"
     && !bad = 0 && List.length walk >= 3)
    "92%% of the arena in use, the OCaml heap down to 10 of 60 MB: level %s, after 10 s %s, after 60 s with no growth %s; %d MB more: %s; %d MB more: %s; 120 s quiet after that: %s; 10 minutes quiet: %s; at 98%% (less than arena/32 left), 120 s quiet: %s, 599 s: %s, 601 s: %s, a MB more: %s; growing by arena/32 + 1 MB from 80%% with 10 minutes quiet after each: %s (normal with less than arena/8 left: %d times)"
    entered after_10 after_60 ((arena / 32 / 1048576) - 1) within ((arena / 32 / 1048576) + 1) after_growth requiet reanchored
    full full_599 full_later full_grown (String.concat "; " walk) !bad

(* A client that floods a connection with segments that do not advance
   its ACK (the control port review's unpaced attack: 10^6 lines of a
   filtered GETINFO, each segment repeating the first ACK; and pure ACKs)
   kept about 340 bytes of heap per segment for 5 minutes: each segment
   refreshed the connection's TCP keep-alive, which cancelled its timer and
   started a new one, and a cancelled sleep stays queued until it would
   have fired (in Lwt_unix's timer queue here; in mirage-xen's sleep queue
   on Xen). Every client connection did this, for every segment it
   received, honest ones included. Found with Gc.Memprof: every sample
   still live was Keepalive.refresh's sleep. Also with the client's output
   stalled (its ring never refilled), each such segment's thread waited to
   hand its ACK to the connection's transmit side, one thread per segment
   in the client's gate until the gate dropped everything (duplicate ACKs;
   and ACKs of data never sent, each answered by a challenge ACK that
   waited too). And in fast recovery each partial ACK started a
   retransmission, which waited on the stalled output, outside any gate:
   20,000 of them, 20,000 writes waiting (seen with the patch's guard taken
   out; the heap here does not show them, since Raw's stalled write is a
   promise nothing else holds, where a netback write waits on the ring).
   Heap per connection, with RSS and what the stack holds printed; then the
   stalled cases. *)
let ack_flood () =
  let flood ~what ~dport ~setup ~seg_of ~segs =
    let t = Raw.create ~dport () in
    Raw.settle 0.1;
    Gc.compact ();
    let w0 = (Gc.stat ()).live_words and r0 = vm_rss_mb () in
    let sport = 61000 + dport mod 1000 in
    Raw.seg t ~sport ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180\001\003\003\014" "";
    Raw.settle 0.05;
    let isn = Raw.isn t sport in
    Raw.seg t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:Raw.ack ~win:65535 "";
    Raw.settle 0.02;
    let off = setup t sport isn in
    for i = 1 to segs do
      seg_of t sport isn off i;
      if i mod 2000 = 0 then (Raw.settle 0.001; Hashtbl.remove t.sent sport)
    done;
    Raw.settle 0.5;
    Hashtbl.reset t.sent;
    let heap = live_mb w0 and rss = vm_rss_mb () -. r0 and held = Term.stack_held t.ctx in
    Hashtbl.iter (fun _ (f : Term.flow_rec) -> f.abort ()) t.ctx.flows;
    Raw.settle 0.2;
    (what, segs, heap, rss, held)
  in
  let line = "GETINFO consensus/valid-afteX\n" in
  let per_seg = 1400 / String.length line in
  let payload = String.concat "" (List.init per_seg (fun _ -> line)) in
  let segs = 1_000_000 / per_seg in
  (* unpaced lines: each segment further on, whatever the window *)
  let lines t sport isn off _ =
    Raw.seg t ~sport ~seq:(Int32.add Raw.c0 (Int32.of_int !off)) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) ~win:65535 payload;
    off := !off + String.length payload
  in
  let socks_open t sport isn =
    Raw.seg t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) ~win:65535 hello;
    Raw.settle 0.05;
    ref (1 + String.length hello)
  in
  (* pure ACKs that repeat the first, with the greeting's reply unacknowledged *)
  let acks t sport isn off _ = Raw.seg t ~sport ~seq:(Int32.add Raw.c0 (Int32.of_int !off)) ~ack:(Int32.succ isn) ~flags:Raw.ack ~win:65535 "" in
  let results =
    [ flood ~what:"control port, lines" ~dport:Control.port ~setup:(fun _ _ _ -> ref 1) ~seg_of:lines ~segs;
      flood ~what:"SOCKS, lines" ~dport:Socks.port ~setup:socks_open ~seg_of:lines ~segs;
      flood ~what:"SOCKS, pure ACKs" ~dport:Socks.port ~setup:socks_open ~seg_of:acks ~segs ]
  in
  (* the client's output stalled, on a download through the mock Tor all
     acknowledged, each segment through the client's share of a 10-client
     gate: duplicate ACKs; then ACKs of data never sent (ahead of what we
     sent: each is answered by a challenge ACK) *)
  let stalled ~ahead =
    let flow, r = Mock.mk_link () in
    let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
    r.fill <- 80000;
    let stall = ref false in
    let t = Raw.create ~stall ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
    let shared = Memshim.gate (Memshim.client_inflight_budget (88 lsl 20)) in
    let mine = Memshim.gate (Memshim.share shared 10) in
    let dispatch n f = ignore (Memshim.dispatch ~within:shared mine n f) in
    let p = 42200 + if ahead then 1 else 0 in
    Raw.seg t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180\001\003\003\014" "";
    Raw.settle 0.05;
    let isn = Raw.isn t p in
    Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req80;
    Raw.settle 0.3;
    for _ = 1 to 30 do Raw.seg t ~sport:p ~seq:cseq80 ~ack:(top_of t isn p) ~flags:Raw.ack ~win:65535 ""; Raw.settle 0.01 done;
    let acked = top_of t isn p in
    Raw.settle 0.2;
    stall := true;
    Hashtbl.reset t.sent;
    Gc.compact ();
    let w0 = (Gc.stat ()).live_words in
    let n = 30_000 in
    for i = 1 to n do
      let a = if ahead && i > 3 then Int32.add acked (Int32.of_int (i - 3)) else acked in
      Raw.seg ~dispatch t ~sport:p ~seq:cseq80 ~ack:a ~flags:Raw.ack ~win:65535 "";
      if i mod 1000 = 0 then (Raw.settle 0.001; Hashtbl.reset t.sent)
    done;
    Raw.settle 0.5;
    let heap = live_mb w0 in
    (n, heap, mine.peak, mine.dropped)
  in
  (* a real fast recovery with the output stalled: a short download all
     sent, its last 20,000 bytes or more unacknowledged; three duplicate
     ACKs, each serviced alone, start fast recovery (and its
     retransmission, which waits); then partial ACKs, from one byte of the
     first unacknowledged segment on to all but the last byte. Each that
     takes the queue past what was last sent again, so one for every
     segment, wants another retransmission, and has to wait for the first.
     Writes that wait on the stalled output are counted. *)
  let fr_cells = 400 in
  let fast_recovery n =
    let flow, r = Mock.mk_link () in
    let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
    r.fill <- fr_cells;
    r.fill_end <- true;
    let stall = ref false and stalled = ref 0 in
    let t = Raw.create ~stall ~stalled ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
    let p = 42202 in
    Raw.seg t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180\001\003\003\014" "";
    Raw.settle 0.05;
    let isn = Raw.isn t p in
    Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req80;
    Raw.settle 0.3;
    (* acknowledge up to 1000 bytes short of what came (less than the
       initial window, so the download goes on), but not its last 20,000
       bytes (less than the window by then, so it goes on to its FIN), the
       window one unit off each time (so that none is a duplicate), until
       nothing more comes *)
    let acked = ref (Int32.succ isn) and last_top = ref 0l and same = ref 0 and i = ref 0 in
    while !same < 20 do
      incr i;
      let top = top_of t isn p in
      let hold = Int32.add isn (Int32.of_int ((fr_cells * 498) - 20_000)) in
      let lim = let l = Int32.sub top 1000l in if Int32.compare (Int32.sub l hold) 0l < 0 then l else hold in
      (* at a segment's end, so that the stack's una moves there *)
      List.iter
        (fun (o : Raw.out) ->
          let e = Int32.add o.seq (Int32.of_int (String.length o.data)) in
          if o.data <> "" && Int32.compare (Int32.sub e !acked) 0l > 0 && Int32.compare (Int32.sub lim e) 0l >= 0 then acked := e)
        (List.rev (Raw.outs t p));
      Raw.seg t ~sport:p ~seq:cseq80 ~ack:!acked ~flags:Raw.ack ~win:(65535 - (!i land 1)) "";
      Raw.settle 0.01;
      if top = !last_top then incr same else (same := 0; last_top := top)
    done;
    let inflight = Int32.to_int (Int32.sub (top_of t isn p) !acked) in
    let fin = Raw.any t p (fun o -> o.flags land Raw.fin <> 0) in
    stall := true;
    Hashtbl.reset t.sent;
    Gc.compact ();
    let w0 = (Gc.stat ()).live_words in
    stalled := 0;
    for _ = 1 to 4 do Raw.seg t ~sport:p ~seq:cseq80 ~ack:!acked ~flags:Raw.ack ~win:65535 ""; Raw.settle 0.01 done;
    let after_dups = !stalled in
    for k = 1 to n do
      let partial = Int32.add !acked (Int32.of_int (1 + ((k - 1) * (inflight - 2) / n))) in
      Raw.seg t ~sport:p ~seq:cseq80 ~ack:partial ~flags:Raw.ack ~win:65535 "";
      if k mod 10 = 0 then Raw.settle 0.001
    done;
    Raw.settle 0.5;
    let heap = live_mb w0 in
    (inflight, fin, after_dups, !stalled, heap)
  in
  let fr_n = 20_000 in
  let fr_in, fr_fin, fr_dups, fr_stalled, fr_heap = fast_recovery fr_n in
  let dn, dheap, dpeak, ddrop = stalled ~ahead:false in
  let pn, pheap, ppeak, pdrop = stalled ~ahead:true in
  let bound = 1. in
  let ok =
    List.for_all (fun (_, _, heap, _, _) -> heap < bound) results && dheap < bound && pheap < bound && ddrop = 0 && pdrop = 0
    && fr_in >= 20_000 && fr_fin && fr_dups = 1 && fr_stalled = 1 && fr_heap < bound
  in
  check "ack_flood" ok "%s; output stalled, %d duplicate ACKs through a 10-client share: heap +%.2f MB, the share's peak %d KB, %d frames dropped; %d ACKs of data never sent (challenge ACKs): heap +%.2f MB, peak %d KB, %d dropped (bound %.0f MB a connection); fast recovery with the output stalled (%d bytes in flight, FIN sent %b): writes waiting after three duplicates %d (its retransmission), after %d partial ACKs %d (none more), heap +%.2f MB"
    (String.concat "; "
       (List.map (fun (w, n, heap, rss, held) -> Printf.sprintf "%s, %d segments: heap +%.2f MB, RSS +%.2f MB, stack %d KB" w n heap rss (held / 1024)) results))
    dn dheap (dpeak / 1024) ddrop pn pheap (ppeak / 1024) pdrop bound fr_in fr_fin fr_dups fr_n fr_stalled fr_heap

(* TCP keep-alive as before, with no timer per segment (ack_flood): a
   connection that received segment after segment, then nothing, is probed
   after the 5 minutes and a probe interval (mirage-tcpip sends its first
   probe once a full interval has passed since [after]: at 6 minutes),
   counted from its last segment, not its first; probed again a minute
   apart; and gone once the 5 probes go unanswered (11 minutes); a segment
   in between starts it all again. The same before the change and after. *)
let tcp_keepalive () =
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let reader flow = let rec r () = let* x = Term.TT.read flow in match x with Ok (`Data _) -> r () | _ -> Lwt.return_unit in r () in
  let sport = 46600 in
  if not (Raw.handshake ~admit:(fun () -> true) ~on_flow:reader t ~sport) then failwith "handshake";
  let isn = Raw.isn t sport in
  let sent = ref 1 in
  let byte () =
    Raw.seg t ~sport ~seq:(Int32.add Raw.c0 (Int32.of_int !sent)) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) "x";
    incr sent
  in
  (* 200 segments over 200 s *)
  let last = ref 0. in
  for _ = 1 to 200 do last := Mock.now (); byte (); Raw.settle (1. /. Mock.scale ()) done;
  let last = !last in
  let probe (o : Raw.out) = o.data = "" && o.flags land (Raw.rst lor Raw.syn) = 0 && o.seq = isn in
  let probes () = count probe (Raw.outs t sport) in
  let wait_until cond limit = let rec go () = if cond () || Mock.now () -. last > limit then Mock.now () -. last else (Raw.settle 0.01; go ()) in go () in
  let first = wait_until (fun () -> probes () >= 1) 400. in
  let second = wait_until (fun () -> probes () >= 2) 500. in
  (* a segment now: 5 minutes again from here *)
  byte ();
  let last2 = Mock.now () in
  let n2 = probes () in
  let next = (let rec go () = if probes () > n2 || Mock.now () -. last2 > 400. then Mock.now () -. last2 else (Raw.settle 0.01; go ()) in go ()) in
  let reset_at =
    let rec go () =
      if Raw.any t sport (fun o -> o.flags land Raw.rst <> 0) || Raw.channels t = 0 || Mock.now () -. last2 > 900. then Mock.now () -. last2
      else (Raw.settle 0.01; go ())
    in
    go ()
  in
  check "tcp_keepalive" (first >= 359. && first <= 370. && second >= 419. && second <= 430. && next >= 359. && next <= 370. && reset_at >= 659. && reset_at <= 700. && Raw.channels t = 0)
    "200 segments over 200 s, then silence: first probe %.0f s after the last segment, the second at %.0f s; a segment then, the next probe %.0f s after it, the connection gone %.0f s after it (open connections %d)"
    first second next reset_at (Raw.channels t)

(* The congestion window grows only for an ACK that acknowledges new
   data, in slow start by at most what it acknowledges (RFC 5681). It grew
   by an MSS for every segment that carried an ACK, moving or not: a
   client that never acknowledged anything but kept changing its window
   by one unit grew it without end, and only the cap on what a connection
   keeps unacknowledged (Term.tx_window) bounded what that pinned. Here the
   cap is lifted: 2000 such ACKs, nothing acknowledged; then 2000 ACKs
   that each acknowledge one byte more (ACK division). *)
let cwnd_rule () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 80000;
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  Term.TT.set_tx_window t.tcp (1 lsl 30);
  let run p ~step =
    Raw.seg t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180\001\003\003\014" "";
    Raw.settle 0.05;
    let isn = Raw.isn t p in
    Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req80;
    Raw.settle 0.3;
    let first = Int32.to_int (Int32.sub (top_of t isn p) (Int32.succ isn)) in
    for i = 1 to 2000 do
      Raw.seg t ~sport:p ~seq:cseq80 ~ack:(Int32.add (Int32.succ isn) (Int32.of_int (step * i))) ~flags:Raw.ack ~win:(65535 - (i land 1)) "";
      if i mod 100 = 0 then Raw.settle 0.002
    done;
    Raw.settle 0.5;
    let acked = step * 2000 in
    let inflight = Int32.to_int (Int32.sub (top_of t isn p) (Int32.succ isn)) - acked in
    (first, inflight)
  in
  let f0, still = run 46700 ~step:0 in
  let f1, divided = run 46701 ~step:1 in
  (* true duplicates (the same window): fast recovery, whose inflation
     (an MSS per duplicate, RFC 5681 3.2) is bounded by the flight at its
     start, as many duplicates as an honest peer can send for it *)
  let dups p =
    Raw.seg t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180\001\003\003\014" "";
    Raw.settle 0.05;
    let isn = Raw.isn t p in
    Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req80;
    Raw.settle 0.3;
    let first = Int32.to_int (Int32.sub (top_of t isn p) (Int32.succ isn)) in
    for i = 1 to 2000 do
      Raw.seg t ~sport:p ~seq:cseq80 ~ack:(Int32.succ isn) ~flags:Raw.ack ~win:65535 "";
      if i mod 100 = 0 then Raw.settle 0.002
    done;
    Raw.settle 0.5;
    (first, Int32.to_int (Int32.sub (top_of t isn p) (Int32.succ isn)))
  in
  let f2, duplicated = dups 46702 in
  let mss = 1460 in
  check "cwnd_rule" (still <= f0 && divided <= f1 + (2 * mss) && duplicated <= (2 * f2) + (4 * mss))
    "tx cap lifted; first flight %d bytes; 2000 ACKs acknowledging nothing, the window changed by one unit each: %d bytes in flight then (at most the first flight); first flight %d bytes, 2000 ACKs each acknowledging one byte more: %d bytes in flight then (at most the first flight and 2 MSS); first flight %d bytes, 2000 duplicate ACKs: %d bytes in flight then (at most twice the first flight and 4 MSS)"
    f0 still f1 divided f2 duplicated

(* A connection of our stack to a relay played here, for the checks of
   what it sends: our segments recorded (sequence offset from our ISN,
   flags, payload length), the relay's segments handed in at once; the
   SYN-ACK offers [mss] and window scale 7, and the relay then
   acknowledges only what the check says. [tso]: the stack's set_tso, as
   the uplink sets it on a netfront that sends aggregated frames. *)
type sent_seg = { off : int; len : int; sflags : int }

let relay_conn ?(tso = false) ?(mss = 1460) () =
  let term = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let tcp = Lwt_main.run (Term.connect_stack term) in
  if tso then Term.TT.set_tso tcp (65535 - 54);
  let our_isn = ref 0l and our_port = ref 0 and isn = 7000l in
  let sent = ref [] in
  let to_us ~flags ~ack_off ?(opts = "") () =
    let hl = 20 + String.length opts in
    let seg = Cstruct.create hl in
    Cstruct.BE.set_uint16 seg 0 9001;
    Cstruct.BE.set_uint16 seg 2 !our_port;
    Cstruct.BE.set_uint32 seg 4 (if flags land Raw.syn <> 0 then isn else Int32.succ isn);
    Cstruct.BE.set_uint32 seg 8 (Int32.add !our_isn (Int32.of_int (1 + ack_off)));
    Cstruct.set_uint8 seg 12 ((hl / 4) lsl 4);
    Cstruct.set_uint8 seg 13 flags;
    Cstruct.BE.set_uint16 seg 14 65535;
    Cstruct.blit_from_string opts 0 seg 20 (String.length opts);
    Lwt.async (fun () -> Term.TT.input tcp ~src:Raw.cli_ip ~dst:Raw.gw seg)
  in
  term.lookup <- (fun _ -> Some (fun fill ->
      let buf = Cstruct.create 65536 in
      let n = fill buf in
      let seg = Cstruct.sub buf 20 (n - 20) in
      let hl = (Cstruct.get_uint8 seg 12 lsr 4) * 4 and flags = Cstruct.get_uint8 seg 13 in
      if flags land Raw.syn <> 0 then begin
        our_isn := Cstruct.BE.get_uint32 seg 4;
        our_port := Cstruct.BE.get_uint16 seg 0;
        let m = Printf.sprintf "\002\004%c%c\001\003\003\007" (Char.chr (mss lsr 8)) (Char.chr (mss land 0xff)) in
        to_us ~flags:(Raw.syn lor Raw.ack) ~ack_off:0 ~opts:m ()
      end else begin
        let off = Int32.to_int (Int32.sub (Cstruct.BE.get_uint32 seg 4) (Int32.succ !our_isn)) in
        sent := { off; len = Cstruct.length seg - hl; sflags = flags } :: !sent
      end;
      Lwt.return_unit));
  let flow =
    match Lwt_main.run (Term.TT.create_connection tcp (Raw.cli_ip, 9001)) with
    | Ok f -> f
    | Error _ -> failwith "relay_conn: no connection"
  in
  (tcp, flow, sent, to_us)

(* A partial ACK: the peer acknowledges part of a segment, on a
   connection that sends no aggregated segments (they are off, or it has
   sent none yet). The acknowledged part goes, and the retransmission
   starts after it, as with aggregated ones (tso_rexmit). Here 4,096
   bytes are written and 1,460 and 1,460 go out (the rest waits for an
   ACK of all of that); the relay acknowledges 700 and then nothing: the
   760 bytes from 700 again. (mirage-tcpip 9.0.1 sent the whole segment
   again, from 0; see rexmit_inside for what came of that.) *)
let tcp_partial_ack () =
  let run tso =
    let _tcp, flow, sent, to_us = relay_conn ~tso () in
    ignore (Lwt_main.run (Term.TT.write flow (Cstruct.create 4096)));
    run_wait 0.05;
    let first = List.rev !sent in
    to_us ~flags:Raw.ack ~ack_off:700 ();
    run_wait 0.1;
    sent := [];
    run_wait 3.;
    let re = List.filter (fun s -> s.len > 0) (List.rev !sent) in
    (first, re, match re with r :: _ -> r.off = 700 && r.len = 760 | [] -> false)
  in
  let show l = if l = [] then "nothing" else String.concat " " (List.map (fun s -> Printf.sprintf "%d+%d" s.off s.len) l) in
  let f0, r0, ok0 = run false in
  let f1, r1, ok1 = run true in
  check "tcp_partial_ack" (ok0 && ok1)
    "(offset+length) first sent %s; 700 acknowledged; retransmitted %s; with set_tso and no aggregated segment sent yet: %s; retransmitted %s (what is left of the first segment, 700+760, wanted of both)"
    (show f0) (show r0) (show f1) (show r1)

(* Aggregated segments off: the stack puts the same bytes on the wire as
   before it could send them, as long as the peer acknowledges whole
   segments. One scripted connection (stackwire.ml: a cell's records and
   long writes, a timeout, duplicate ACKs and a fast recovery, a FIN sent
   again), every packet whole but for what is drawn at random, to a relay
   with an MSS of 1,460 and to one with 1,220. The digests are those of the same script over the library as it was before
   set_tso (this patch of commit 39f880a). A run in which this process
   was held up for most of a second sees a timer too early, so three may
   be tried. *)
let stack_off_wire () =
  let want = [ (1460, "4a5a7bf2d38dc74f42364e7ed1bc7708"); (1220, "6be428f09033141158a9fdcda6e9bded") ] in
  let one (mss, digest) =
    let rec go left =
      let r = Stackwire.transcript ~mss in
      let got = Digest.to_hex (Digest.string (Buffer.contents r.Stackwire.log)) in
      if got = digest || left = 0 then (got = digest, Printf.sprintf "MSS %d: %d packets, %d bytes, digest %s (%s)" mss r.packets
        (Buffer.length r.log) got (if got = digest then "as before" else "WANTED " ^ digest))
      else go (left - 1)
    in
    go 2
  in
  let l = List.map one want in
  check "stack_off_wire" (List.for_all fst l) "%s" (String.concat "; " (List.map snd l))

(* An ACK inside the segment a fast retransmission has just sent again, on
   a connection without aggregated segments. The rest of that segment is
   on its way, so nothing is due; when the timer goes off, what is left of
   it goes out. mirage-tcpip 9.0.1 answered the ACK with the segment's
   bytes from its first one, under the sequence number of the ACK: a peer
   that lacked them took 1,460 wrong bytes for the stream's. *)
let rexmit_inside () =
  let at_once, later = Stackwire.inside_recovery ~inside:500 in
  let show l =
    if l = [] then "nothing"
    else String.concat ", " (List.map (fun (off, len, right) -> Printf.sprintf "%d bytes at %d (%s)" len off (if right then "the stream's" else "NOT the stream's there")) l)
  in
  let right = List.for_all (fun (_, _, right) -> right) in
  check "rexmit_inside" (right at_once && right later && at_once = [] && (match later with (500, 960, _) :: _ -> true | _ -> false))
    "a segment lost and sent again, 500 bytes of it acknowledged: sent at once %s; at the timeout %s (nothing wanted, then 960 bytes at 500)" (show at_once) (show later)

(* Aggregated segments (set_tso, as the uplink to a netvm that takes
   GSO). Writes reach the stack a MSS at a time (Flow.write), so what
   goes out aggregated is what waited in the buffer for the congestion
   window: a 64 KB write, its first flight (one MSS a segment)
   acknowledged, then the next flight: segments of a whole number of MSS
   (the last excepted), longer than the MSS. The relay acknowledges 2,000
   bytes into the first of them and then nothing: the retransmission
   resends at most one MSS from there (a whole aggregated segment after a
   loss would be a burst the congestion window does not allow; 9.0.1 also
   resent the acknowledged front). The same to a relay whose MSS (1,400)
   is under the link's (1,460): no segment longer than 1,400 (the netvm
   would cut at 1,460). *)
let tso_rexmit () =
  let run mss =
    let _tcp, flow, sent, to_us = relay_conn ~tso:true ~mss () in
    Lwt.async (fun () -> Lwt.map ignore (Term.TT.write flow (Cstruct.create 65536)));
    run_wait 0.05;
    let f1 = List.filter (fun s -> s.len > 0) (List.rev !sent) in
    let top = List.fold_left (fun a s -> max a (s.off + s.len)) 0 f1 in
    sent := [];
    to_us ~flags:Raw.ack ~ack_off:top ();
    run_wait 0.05;
    let f2 = List.filter (fun s -> s.len > 0) (List.rev !sent) in
    (f1, f2, top, to_us, sent)
  in
  let f1, f2, top, to_us, sent = run 1460 in
  let longest = List.fold_left (fun a s -> max a s.len) 0 f2 in
  let rec whole = function [] | [ _ ] -> true | s :: r -> (s.len mod 1460 = 0 || s.len < 1460) && whole r in
  to_us ~flags:Raw.ack ~ack_off:(top + 2000) ();
  run_wait 0.1;
  sent := [];
  run_wait 3.;
  let re = List.filter (fun s -> s.len > 0) (List.rev !sent) in
  let head = match f2 with s :: _ -> s.len | [] -> 0 in
  let g1, g2, _, _, _ = run 1400 in
  let longest2 = List.fold_left (fun a s -> max a s.len) 0 (g1 @ g2) in
  let show l = String.concat " " (List.map (fun s -> Printf.sprintf "%d+%d" s.off s.len) l) in
  check "tso_rexmit"
    (longest > 1460 && whole f2
     && (match re with r :: _ -> r.off = top + 2000 && r.len = min 1460 (head - 2000) | [] -> false)
     && longest2 <= 1400 && longest2 > 0)
    "MSS 1,460: first flight %s, acknowledged; next %s (the longest %d); %d acknowledged; retransmitted %s (%d bytes at %d wanted); MSS 1,400: the longest segment %d bytes (at most 1,400 wanted)"
    (show f1) (show f2) longest (top + 2000) (if re = [] then "nothing" else show re) (min 1460 (head - 2000)) (top + 2000) longest2

(* An upload, aggregated, to a relay (relay_conn) that acknowledges whole
   flights until one starts with a segment of [long] MSS and has [others]
   more after it: one segment of what waited for the window (a write of
   more than an MSS reaches the stack an MSS at a time), then one MSS a
   segment. Offsets are from its start from then on. Returns our segments
   as they are recorded, what was sent so far, and [ack ~n off]: the ACK
   of [off] bytes, [n] times, and what comes of it, data sent again and
   new data apart, by offset and length. No step waits for a time (a
   timer could go off in it), only until nothing more is sent. *)
let upload_flight ~long ~others =
  let mss = 1460 in
  let _tcp, flow, sent, to_us = relay_conn ~tso:true ~mss () in
  Lwt.async (fun () -> Lwt.map ignore (Term.TT.write flow (Cstruct.create 3_000_000)));
  let settle () =
    let rec go left n =
      if left = 0 then Lwt.return_unit
      else
        let* () = Lwt.pause () in
        let m = List.length !sent in
        go (if m = n then left - 1 else 50) m
    in
    Lwt_main.run (go 50 (-1))
  in
  let data () = List.filter (fun s -> s.len > 0) (List.rev !sent) in
  let top = ref 0 in
  let reach l = List.iter (fun s -> top := max !top (s.off + s.len)) l in
  let rec go left base =
    settle ();
    let flight = data () in
    reach flight;
    match flight with
    | a :: rest when a.off = base && a.len = long * mss && List.length rest = others -> base
    | _ when left = 0 -> failwith "upload_flight: no such flight"
    | _ ->
        let t = !top in
        sent := [];
        to_us ~flags:Raw.ack ~ack_off:t ();
        go (left - 1) t
  in
  let base = go 60 0 in
  let ack ?(n = 1) off =
    let before = !top in
    sent := [];
    for _ = 1 to n do to_us ~flags:Raw.ack ~ack_off:(base + off) () done;
    settle ();
    let l = data () in
    reach l;
    let again, fresh = List.partition (fun s -> s.off < before) l in
    let show = List.map (fun s -> (s.off - base, s.len)) in
    (show again, show fresh)
  in
  (sent, (fun () -> !top - base), ack)

let show_pieces l =
  if l = [] then "nothing" else String.concat " " (List.map (fun (o, n) -> Printf.sprintf "%d+%d" o n) l)

(* An aggregated segment is one frame up to where it is cut, so a loss
   before that (the netvm's ring or queue) takes all of it. The peer's
   ACKs tell it from the loss of one MSS after the cut only one round
   trip later: the first MSS, sent again, is acknowledged, and nothing
   past it. The rest then goes out again in slow start, twice as much for
   each ACK of all that was sent again, an MSS a segment, at most the
   window after the loss (half of what was in flight): 16 KB in five
   round trips, where one MSS for each took eleven. The relay's ACKs
   here, and the retransmissions each must bring (offset+length in the
   flight; new data may go out as well):
   - a flight of 11 MSS in one segment and 14 more: three duplicates of
     the ACK before it: the first MSS; three more duplicates: nothing;
     the ACK of that MSS: two; of one of these: nothing (the other is on
     its way); of both: four; of those: the last four; then the relay has
     the two segments that follow as well, and not the third: that one;
     then it has the flight: nothing; then all that was sent since: new
     data;
   - a flight of 7 MSS in one segment, lost too: one MSS, two, three
     (half of the flight, where twice two would be more), one. *)
let tso_frame_loss () =
  let run ~long ~others steps =
    let _, reached, ack = upload_flight ~long ~others in
    let mss = 1460 in
    let flight = reached () in
    let bad =
      List.filter_map (fun (n, at, want) ->
          let again, _ = ack ~n (at * mss) in
          let want = List.map (fun (o, k) -> (o * mss, k * mss)) want in
          if again = want then None
          else Some (Printf.sprintf "%d ACK(s) of %d MSS brought %s, %s wanted" n at (show_pieces again) (show_pieces want)))
        steps
    in
    let again, fresh = ack (reached ()) in
    (bad, flight, again = [] && fresh <> [])
  in
  let one k = List.init k (fun i -> i) in
  let from o k = List.map (fun i -> (o + i, 1)) (one k) in
  let b1, f1, fresh =
    run ~long:11 ~others:14
      [ (3, 0, from 0 1); (3, 0, []); (1, 1, from 1 2); (1, 2, []); (1, 3, from 3 4); (1, 7, from 7 4); (1, 13, from 13 1);
        (1, 25, []) ]
  in
  let b2, f2, fresh2 = run ~long:7 ~others:0 [ (3, 0, from 0 1); (1, 1, from 1 2); (1, 3, from 3 3); (1, 6, from 6 1) ] in
  check "tso_frame_loss" (b1 = [] && b2 = [] && fresh && fresh2)
    "the first segment of a flight lost whole: %d bytes in flight, 16,060 of them in that segment: %s; %d bytes in flight, all in one: %s (sent again: 1, 2, 4 and 4 MSS wanted, and 1, 2, 3 and 1, each for the ACK of the last)%s"
    f1 (if b1 = [] then "as wanted" else String.concat "; " b1)
    f2 (if b2 = [] then "as wanted" else String.concat "; " b2)
    (if fresh && fresh2 then "; then new data" else "; and NO new data after it")

(* A recovery that takes several timeouts: a whole aggregated segment
   lost, and each time all but the first MSS of what is sent again. The
   ACK of that MSS ends the backoff, and the next timeout comes as soon
   as the first did. mirage-tcpip 9.0.1 ends it only with the recovery:
   it waited longer after each, and gave the connection up at the
   seventh, with a peer that had answered every one. The times are the
   stack's, 50 times as fast here. *)
let tso_backoff () =
  let sent, _, ack = upload_flight ~long:11 ~others:4 in
  let mss = 1460 in
  let t0 = Unix.gettimeofday () in
  let rec go n =
    if n = 9 then n
    else begin
      sent := [];
      (* the next retransmission: 9.0.1's sixth came 85 s after its
         fifth, and a seventh would have taken 171 s *)
      let rec wait left =
        if List.exists (fun s -> s.len > 0) !sent then true
        else if left = 0 then false
        else begin run_wait 0.5; wait (left - 1) end
      in
      if not (wait 500) then n
      else begin
        ignore (ack ((n + 1) * mss));
        go (n + 1)
      end
    end
  in
  let n = go 0 in
  check "tso_backoff" (n = 9)
    "one MSS more acknowledged after each timeout of one recovery, all that follows it lost: %d timeouts answered (9 wanted) in %.0f s of the stack's time%s"
    n (50. *. (Unix.gettimeofday () -. t0))
    (if n < 9 then ", and then nothing more came: the connection was given up" else "")

(* The uplink's IPv4 layer (mirage-tcpip's Static_ipv4) over an Ethernet
   played here, which carries frames up to [carry] bytes after its header *)
module Fake_eth = struct
  type error = [ `Exceeds_mtu ]
  let pp_error ppf (_ : error) = Fmt.string ppf "exceeds MTU"
  type t = { frames : Cstruct.t list ref; carry : int }
  let disconnect _ = Lwt.return_unit
  let mac _ = Macaddr.of_string_exn "00:16:3e:00:00:02"
  let mtu _ = 1500
  let input ~arpv4:_ ~ipv4:_ ~ipv6:_ _ _ = Lwt.return_unit
  let write t ?src:_ _dst _proto ?(size = 1500) fill =
    if size > t.carry then Lwt.return (Error `Exceeds_mtu)
    else begin
      let b = Cstruct.create size in
      let n = fill b in
      t.frames := Cstruct.sub b 0 n :: !(t.frames);
      Lwt.return (Ok ())
    end
end

module Fake_arp = struct
  type t = unit
  type error = [ `Timeout ]
  let disconnect () = Lwt.return_unit
  let pp_error ppf (_ : error) = Fmt.string ppf "timeout"
  let pp ppf () = Fmt.string ppf "arp"
  let get_ips () = []
  let set_ips () _ = Lwt.return_unit
  let remove_ip () _ = Lwt.return_unit
  let add_ip () _ = Lwt.return_unit
  let query () _ = Lwt.return (Ok (Macaddr.of_string_exn "00:16:3e:00:00:01"))
  let input () _ = Lwt.return_unit
end

module I4 = Static_ipv4.Make (Fake_eth) (Fake_arp)

(* Static_ipv4.set_tso: a TCP packet longer than the MTU that may not be
   fragmented (as TCP writes every segment) goes as one frame, DF set, up
   to the length set; without it, or longer, Would_fragment as before; a
   packet that may be fragmented (UDP, or TCP asked to) is fragmented as
   before. *)
let ipv4_tso () =
  let frames = ref [] in
  let eth = { Fake_eth.frames; carry = 65535 } in
  let ip = Lwt_main.run (I4.connect ~no_init:true ~cidr:(Ipaddr.V4.Prefix.of_string_exn "10.137.0.10/24") eth ()) in
  let dst = Ipaddr.V4.of_string_exn "10.137.0.1" in
  let wr ?(fragment = false) proto n =
    frames := [];
    let payload = Cstruct.create n in
    let r = Lwt_main.run (I4.write ip ~fragment dst proto ~size:20 (fun b -> Cstruct.memset (Cstruct.sub b 0 20) 0; 20) [ payload ]) in
    (match r with Ok () -> "ok" | Error `Would_fragment -> "would fragment" | Error _ -> "error"), List.rev !frames
  in
  let r0, _ = wr `TCP 30000 in
  I4.set_tso ip 65535;
  let r1, f1 = wr `TCP 30000 in
  let hdr f = match Ipv4_packet.Unmarshal.of_cstruct f with Ok (h, p) -> Some (h, Cstruct.length p) | Error _ -> None in
  let one_ok =
    match f1 with
    | [ f ] -> (
        match hdr f with
        | Some (h, plen) -> h.Ipv4_packet.off = 0x4000 && plen = 30020 && Cstruct.BE.get_uint16 f 2 = 30040
                            && Tcpip_checksum.ones_complement (Cstruct.sub f 0 20) = 0
        | None -> false)
    | _ -> false
  in
  let r2, _ = wr `TCP (65535 - 39) in
  let r3, f3 = wr `UDP 30000 ~fragment:true in
  let r4, f4 = wr `TCP 30000 ~fragment:true in
  let small l = List.for_all (fun f -> Cstruct.length f <= 1500) l in
  check "ipv4_tso"
    (r0 = "would fragment" && r1 = "ok" && one_ok && r2 = "would fragment" && r3 = "ok" && List.length f3 > 1 && small f3
     && r4 = "ok" && List.length f4 > 1 && small f4)
    "a 30,040-byte TCP packet, not to be fragmented: %s before set_tso; after it %s in %d frame(s)%s; one of 65,536 bytes: %s; 30,000 bytes of UDP: %s in %d frames, of TCP that may be fragmented: %s in %d frames"
    r0 r1 (List.length f1) (if one_ok then " (DF, its lengths and header checksum right)" else " (WRONG)") r2 r3 (List.length f3) r4 (List.length f4)

(* Uploads through a 100 Mbit/s link with a 10 ms round trip, about 3 s
   each (regress bulk upload: the relay checks every byte), aggregated but
   for the last, the link cutting each segment at the MSS as the netvm
   does:
   - a segment lost at 1 MB, after the cut;
   - the frame our stack wrote there lost, before the cut;
   - writes of 543 bytes, a Tor cell in its TLS record, as a channel makes
     them: three of them that waited together are one segment, in a frame
     of 1,515 to 2,048 bytes, longer than the link and short enough for
     one of the netfront's half-page blocks;
   - the same, where the netfront does not mark a frame of one block as
     aggregated, as it once did not: a netvm that forwards it drops it
     (longer than the MTU, not to be fragmented), and the upload stalls;
   - one MSS a segment, a segment lost at 1 MB.
   Wanted: every byte right; every loss recovered (tso_frame_loss judges
   how); segments longer than the MSS and at most 64,240 bytes, none on
   the wire longer than the MSS, retransmissions of at most one MSS; at
   most half as many segments a MB from our stack; and, for the two runs
   with a cell's records to say anything, frames of that length in the
   first and losses of them in the second. The times and rates are
   printed, not judged: two runs one after the other on a loaded machine
   differ by more than aggregation does (regress bulk upload compares
   them). *)
let tso_upload () =
  let run = Bulkup.run ~quiet:true ~rate:100. ~rtt:0.01 in
  let a = run ~loss:1.0 ~tso:true ~secs:3. () in
  let w = run ~loss:1.0 ~whole:true ~tso:true ~secs:3. () in
  let c = run ~record:543 ~tso:true ~secs:3. () in
  let u = run ~record:543 ~unmarked:2048 ~tso:true ~secs:2.5 () in
  let b = run ~loss:1.0 ~secs:3. () in
  let per st = float_of_int st.Bulkup.ours /. (float_of_int (max 1 st.Bulkup.ours_bytes) /. 1048576.) in
  let mbit st = st.Bulkup.steady_bps *. 8. /. 1e6 in
  let recovered st = match st.Bulkup.recovered_s with Some t -> Printf.sprintf "recovered in %.3f s" t | None -> "NOT recovered" in
  let sizes st =
    st.Bulkup.longest > 1460 && st.longest <= 64240 && st.wire_longest <= 1460 && st.longest_rexmit <= 1460 && st.bad_bytes = 0
  in
  check "tso_upload"
    (List.for_all sizes [ a; w; c; u ] && b.bad_bytes = 0 && List.for_all (fun st -> st.Bulkup.recovered_s <> None) [ a; w; b ]
     && per a <= per b /. 2. && c.half_page > 0 && u.unmarked_dropped > 0)
    "aggregated: %.1f Mbit/s, %.1f segments a MB from our stack (the longest %d bytes; %d on the wire, the longest %d), %d retransmissions (the longest %d bytes), the loss %s, %d bytes wrong; a whole frame lost: %.1f Mbit/s, %d retransmissions, the loss %s, %d bytes wrong; writes of 543 bytes: %.1f Mbit/s, %d of %d segments in frames of 1,515 to 2,048 bytes, %d retransmissions, %d bytes wrong; were those not marked as aggregated: %d of them dropped, %.1f Mbit/s (%.2f MB in all, %.2f MB with them marked); one MSS a segment: %.1f Mbit/s, %.1f segments a MB, the loss %s, %d bytes wrong"
    (mbit a) (per a) a.longest a.wire a.wire_longest a.rexmits a.longest_rexmit (recovered a) a.bad_bytes
    (mbit w) w.rexmits (recovered w) w.bad_bytes
    (mbit c) c.half_page c.ours c.rexmits c.bad_bytes
    u.unmarked_dropped (mbit u) (float_of_int u.acked /. 1048576.) (float_of_int c.acked /. 1048576.)
    (mbit b) (per b) (recovered b) b.bad_bytes

(* A client that advertises a tiny MSS (88, the least mirage-tcpip takes)
   got segments of 88 bytes, and each segment kept for it has its
   bookkeeping beside the payload: the transmit cap (Term.tx_window) and
   the stack budget count payload bytes, so the same bytes pinned in our
   retransmission queue cost several times the heap (the memory review: 1.67
   bytes of heap per byte held at MSS 88, 0.45 at 1460). No honest client
   on a Qubes vif (MTU 1500) advertises less than 536, IPv4's default; the
   stack now sends segments of at least that (as FreeBSD's net.inet.tcp.minmss
   does), whatever the peer says. Here 16 connections pinned at their caps,
   with MSS 1460 and with MSS 88: the smallest data segment sent, and the
   OCaml heap per byte the stack holds (what Tor's queue holds subtracted,
   with its 8% overhead; the connections' own records are left in, about
   0.07 of it). The payload itself is outside the heap (Cstruct), counted
   by the budgets; this is what comes beside it, which client_bounds adds
   to the stack's row: at most [stack_heap_per_byte]. Segments are mostly
   a cell's 498 bytes whatever the MSS (splice writes a cell at a time). *)
let stack_heap_per_byte = 0.45

let small_mss () =
  let run mss =
    let flow, r = Mock.mk_link () in
    let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
    r.fill <- 80000;
    let t = Raw.create ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
    Raw.settle 0.1;
    Gc.compact ();
    let w0 = (Gc.stat ()).live_words in
    let flows = List.init 16 (fun k -> pinner ~mss ~wiggles:3000 t (42000 + k)) in
    Raw.settle 2.;
    let smallest =
      List.fold_left
        (fun a (p, _, _) -> List.fold_left (fun a (o : Raw.out) -> if o.data = "" then a else min a (String.length o.data)) a (Raw.outs t p))
        max_int flows
    in
    (* what Raw recorded is not the stack's: keep only the SYN-ACKs *)
    Hashtbl.filter_map_inplace (fun _ l -> Some (List.filter (fun (o : Raw.out) -> o.flags land Raw.syn <> 0) l)) t.sent;
    let held = Term.stack_held t.ctx and q = !T.Circuit.queued_total in
    let heap = live_mb w0 in
    Hashtbl.iter (fun _ (f : Term.flow_rec) -> f.abort ()) t.ctx.flows;
    Raw.settle 0.3;
    let per = ((heap *. 1048576.) -. (float_of_int q *. 1.08)) /. float_of_int (max 1 held) in
    (smallest, held, q, heap, per)
  in
  let s1, h1, q1, heap1, per1 = run 1460 in
  let s88, h88, q88, heap88, per88 = run 88 in
  check "small_mss" (s88 >= min 536 s1 && per1 <= stack_heap_per_byte && per88 <= stack_heap_per_byte)
    "16 pinned connections; MSS 1460: smallest segment %d bytes, the stack holds %d KB, Tor's queue %d KB, heap +%.2f MB, %.2f B of heap per byte held; MSS 88: smallest segment %d bytes (at least 536 or what 1460 gave), the stack %d KB, queue %d KB, heap +%.2f MB, %.2f B per byte held (at most %.2f each)"
    s1 (h1 / 1024) (q1 / 1024) heap1 per1 s88 (h88 / 1024) (q88 / 1024) heap88 per88 stack_heap_per_byte

(* For the next unexplained stall (one download in 84 under QEMU stopped
   right after a consensus refresh answered 304): a stream that has had no
   data from Tor for 30 s gets one debug line with its windows, its
   circuit's, its channel's write state and its client connection's, once
   per quiet spell, at most 10 a minute in all, from splice's watchdog (no
   timer of its own). Here 12 downloads whose exit goes quiet after 250
   cells, at debug level. *)
let stall_note () =
  let lines = ref [] in
  Logs.set_reporter { Logs.report = (fun src _ ~over k msgf -> msgf (fun ?header:_ ?tags:_ fmt -> Format.kasprintf (fun m -> if Logs.Src.name src = "term" then lines := m :: !lines; over (); k ()) fmt)) };
  Logs.Src.list () |> List.iter (fun src -> if Logs.Src.name src = "term" then Logs.Src.set_level src (Some Logs.Debug));
  let r, _, _, c = tor_setup () in
  r.fill <- 250;
  let flows = Lwt_main.run (Lwt_list.map_s (fun _ -> let* f = dial c 80 in let* _ = Term.TT.write f (Cstruct.of_string req80) in Lwt.return f) (List.init 12 Fun.id)) in
  ignore (Lwt_main.run (Lwt_list.map_p (fun f -> read_n f (250 * 498) 0) flows));
  run_wait 45.;
  let quiet = List.filter (fun l -> String.starts_with ~prefix:"stream quiet" l) !lines in
  let once = List.length quiet in
  run_wait 30.;
  let later = List.length (List.filter (fun l -> String.starts_with ~prefix:"stream quiet" l) !lines) in
  let has w = List.for_all (fun l -> contains l w) quiet in
  check "stall_note" (once = 10 && later = once && has "deliver" && has "package" && has "channel guard" && has "unacknowledged")
    "12 streams quiet for 45 s: %d lines (at most 10 a minute), %d after 30 s more (once per quiet spell); e.g. %s"
    once later (match quiet with l :: _ -> l | [] -> "-")

(* The worst case a hostile client reaches on the client side, from the
   measured cost of each thing (connections, half-open ones, names) and the
   budgets, with the rest of the VM at its worst too: what has to fit the
   arena before the GC's slack *)
let client_bounds () =
  let flow_b, half_b, name_b = measure_costs () in
  (* the proof-of-work solver's context, live (Client keeps one, made at the
     first solve), and a control session's line buffer at its bound *)
  let pow_b = Obj.reachable_words (Obj.repr (T.Equix.create ())) * (Sys.word_size / 8) in
  let control_b = Control.max_line + 512 in
  let mb x = float_of_int x /. 1048576. in
  let total arena =
    let cooling = 40 * 600 * 120 (* names cooling for 600 s at two clients' rate (20/s each), 120 B each *) in
    let parts =
      [ ("client connections", Memshim.max_flows arena * flow_b);
        ("half-open connections", Memshim.max_half_open arena * half_b);
        (* the payload, and what each segment and write has beside it in
           the heap (small_mss) *)
        ("their data in the TCP stack",
          int_of_float (float_of_int (Memshim.client_stack_budget arena + (256 * 1024)) *. (1. +. stack_heap_per_byte)));
        ("names", (Memshim.automap_cap arena * (name_b + 200)) + cooling);
        ("listeners", Term.max_listeners * 100);
        ("client frames in flight", Memshim.client_inflight_budget arena);
        (* the budget counts each cell's overhead itself (len + 48 a cell,
           Circuit.cell_overhead; regress queue_tiny_cells) *)
        ("queued stream data", Memshim.queued_budget arena);
        ("Tor streams and circuits", 1 lsl 20);
        (* what waits for a channel's write lock: per circuit and per stream
           at most 10 SENDMEs (pending only while owed), one END, one
           DESTROY, one cell per writer: about 3,000 for 130 circuits and
           128 streams, each a closure and its message, about 256 bytes
           (74 at most measured behind a drip-reading guard: drip_guard) *)
        ("cells waiting for a channel", 3000 * 256);
        (* today's directory (5 MB: consensus 2.0, microdescriptors 3.0,
           measured; no family lines are served today, and the families'
           table is at most Netdoc.max_families_bytes, 2 MB) and, while a
           refresh finds a newer one, the second consensus parsed as it
           arrives: its text is not held (regress refresh_peak). A genuine
           one is 2.0 MB parsed; an unauthenticated cache can make the parse
           hold up to Netdoc.max_parsed (6 MB) before its signatures are
           checked, for as long as the fetch's deadline (300 s) *)
        ("directory, and a refresh's second copy", (5 lsl 20) + T.Netdoc.max_parsed);
        (* connections Term has closed whose FIN is unacknowledged: at most
           max_lingering (a quarter of max_half_open) once their 5 s grace
           is over, and the SYN admissions of those 6 s (a burst of 100 and
           20 a second) younger; about 9.5 KB each beside their data, which
           is in the stack's budget (regress closing_cap) *)
        ("connections closed, not yet let go", ((Memshim.max_half_open arena / 4) + 220) * 9728);
        (* an estimate, taken to include the live netfront's own pages (its
           1 MB receive block, at most 512 KB of transmit pages, two rings);
           no breakdown of the 3 MB was ever measured *)
        ("rings and onion caches", 3 lsl 20);
        (* the net-xen patch's whole pages for the aggregated frames the
           netfront sends to a backend that writes feature-gso-tcpv4 (32,
           made as such frames need them: Netif's tx_gso_pages; none to
           fw-net), and the one frame being copied into them (its buffer,
           at most 65,535 bytes, one at a time under the netfront's
           tx_mutex) *)
        ("uplink netfront's pages for aggregated frames", (32 * 4096) + 65535);
        (* pages of torn-down netfronts the netvm still maps, which stay
           ours until it lets go: the net-xen patch's Netif.connect makes no
           new netfront past 256 KB of them (libregress/xen netfront_held),
           so a netvm that keeps them all holds the next netfront's place *)
        ("netfronts' pages the netvm keeps", 256 lsl 10);
        (* frames for client qubes that have not posted receive requests
           for them yet: the net-xen patch's backlog, 128 KB a vif and
           256 KB for all, each frame's bookkeeping charged in it
           (libregress/xen netback_backlog_bound) *)
        ("frames queued for client qubes", 256 lsl 10);
        ("uplink frames in flight", Memshim.inflight_budget arena);
        ("uplink out-of-order data", Memshim.uplink_window arena * 5 / 4);
        (* one TLS record a cell, so a segment of about 543 bytes each:
           its bookkeeping taken as the client side's (not measured here) *)
        ("uplink sent and unacknowledged", int_of_float (float_of_int (Memshim.uplink_window arena) *. (1. +. stack_heap_per_byte)));
        (* the relay connections' TLS state while they handshake: the Tor
           client opens them from three threads, one at a time each (the
           guard's channel under chan_lock, the janitor, the refresher);
           each at most a 64 KB handshake message in pieces and joined, 4
           certificates of 8 KB, and a read of linger (64 KB): the tls
           patch's caps. Relink's 32 connections are the bound behind it *)
        ("relay connections' TLS handshakes", 3 * 224 * 1024);
        ("control sessions' lines", Control.max_sessions * control_b) ]
    in
    (List.fold_left (fun a (_, b) -> a + b) 0 parts, parts)
  in
  (* what exists only below the high level: entering it drops it
     (Client.shed_idle, solve_proof), so it must fit under the high mark
     with everything else *)
  let below_high = pow_b in
  let t96, parts = total (88 lsl 20) and t64, _ = total (56 lsl 20) in
  check "client_bounds"
    (float_of_int t96 <= 0.72 *. float_of_int (88 lsl 20)
    && float_of_int (t96 + below_high) <= Memshim.high_at *. float_of_int (88 lsl 20))
    "measured: a connection %d B, a half-open one %d B, a name %d B, the proof-of-work solver %d KB; at 96 MB (88 MB arena) everything at its bound: %.1f MB (%.0f%%: %s), and below the high level the solver: %.1f MB (%.0f%%, high at %.0f%%); at 64 MB: %.1f MB of 56 MB (%.0f%%), with the solver %.1f MB (%.0f%%)"
    flow_b half_b name_b (pow_b / 1024) (mb t96) (100. *. float t96 /. float (88 lsl 20))
    (String.concat ", " (List.map (fun (n, b) -> Printf.sprintf "%s %.1f" n (mb b)) parts))
    (mb (t96 + below_high)) (100. *. float (t96 + below_high) /. float (88 lsl 20)) (100. *. Memshim.high_at)
    (mb t64) (100. *. float t64 /. float (56 lsl 20))
    (mb (t64 + below_high)) (100. *. float (t64 + below_high) /. float (56 lsl 20))

(* ---------- throughput (not a check): regress bulk ... ----------

   regress bulk uplink RATE_MBIT RTT_MS WINDOW_KB SECONDS [LOSS]
     A relay sends to a stack of ours over a link of RATE_MBIT with a round
     trip of RTT_MS, in aggregated frames of up to 64 KB (what fw-net hands
     the uplink), as fast as the window we offer lets it (an ideal sender:
     no congestion window, fast retransmit on three duplicate ACKs, a
     timeout after 4 round trips). Our side made the connection, as the
     uplink does, and offers WINDOW_KB (Memshim.uplink_window's share when
     0); its reader copies what it reads, as uplink.ml does. LOSS: the
     frame at that many MB into the stream is lost once. Prints MB/s.
   regress bulk term MB
     A download of MB through the terminating stack: Tor stream (the mock
     network, its window and SENDMEs) -> Term's splice -> a client's TCP
     stack on a link of no delay. Prints MB/s (the CPU's rate). *)

let bulk_uplink ~rate ~rtt ~window ~secs ~loss =
  let d = rtt /. 2. and bps = rate *. 1e6 /. 8. in
  (* SEG=n: frames of n bytes of payload (1448: a netvm that does not
     aggregate) *)
  let seg_max = match Sys.getenv_opt "SEG" with Some v -> int_of_string v | None -> 65495 in
  let term = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let tcp = Lwt_main.run (Term.connect_stack term) in
  Term.TT.set_rx_window tcp window;
  let relay_port = 9001 in
  let isn = 1000l in
  let our_isn = ref 0l and our_port = ref 0 and scale = ref 0 in
  let una = ref 0 and nxt = ref 0 and wnd = ref 0 and dup = ref 0 and last_progress = ref (Unix.gettimeofday ()) in
  let established = ref false and lost = ref false and rexmits = ref 0 in
  let wake = Lwt_condition.create () in
  let frame ~seq ~flags ?(opts = "") data =
    let hl = 20 + String.length opts in
    let n = String.length data in
    let seg = Cstruct.create (hl + n) in
    Cstruct.BE.set_uint16 seg 0 relay_port;
    Cstruct.BE.set_uint16 seg 2 !our_port;
    Cstruct.BE.set_uint32 seg 4 seq;
    Cstruct.BE.set_uint32 seg 8 (Int32.succ !our_isn);
    Cstruct.set_uint8 seg 12 ((hl / 4) lsl 4);
    Cstruct.set_uint8 seg 13 flags;
    Cstruct.BE.set_uint16 seg 14 65535;
    Cstruct.blit_from_string opts 0 seg 20 (String.length opts);
    Cstruct.blit_from_string data 0 seg hl n;
    seg
  in
  (* frames reach the stack as the uplink hands them over: what arrived
     since the last poll, as one batch (a ring batch is at most 256 pages,
     1 MB), each frame through the gate on frames in flight (GATE=half: at
     the halved budget of a high memory level) *)
  let limit = Memshim.inflight_budget (88 lsl 20) / (if Sys.getenv_opt "GATE" = Some "half" then 2 else 1) in
  let g = Memshim.gate limit in
  let ring = Queue.create () and refused = ref 0 and held = ref 0 and peak = ref 0 in
  let rec poll () =
    let* () = Lwt_unix.sleep 0.001 in
    let batch = ref 0 in
    while (not (Queue.is_empty ring)) && !batch < 1 lsl 20 do
      let seg = Queue.pop ring in
      let n = Cstruct.length seg + 34 in
      batch := !batch + n;
      if not (Memshim.dispatch g n (fun () ->
          held := !held + n + 1024;
          if !held > !peak then peak := !held;
          Lwt.finalize (fun () -> Term.TT.input tcp ~src:Raw.cli_ip ~dst:Raw.gw seg) (fun () -> held := !held - n - 1024; Lwt.return_unit)))
      then incr refused
    done;
    poll ()
  in
  Lwt.async poll;
  let acks = ref 0 and frames_in = ref 0 in
  let deliver seg = incr frames_in; Lwt.async (fun () -> let* () = Lwt_unix.sleep d in Queue.push seg ring; Lwt.return_unit) in
  let scale_of opts =
    let rec go i = if i + 2 >= String.length opts then 0 else match Char.code opts.[i] with
      | 0 -> 0 | 1 -> go (i + 1) | 3 -> Char.code opts.[i + 2] | _ -> go (i + max 2 (Char.code opts.[i + 1])) in
    go 0
  in
  (* what our stack sends, at the relay a one-way delay later *)
  let on_out seg =
    incr acks;
    let flags = Cstruct.get_uint8 seg 13 and hl = (Cstruct.get_uint8 seg 12 lsr 4) * 4 in
    if flags land Raw.syn <> 0 then begin
      our_isn := Cstruct.BE.get_uint32 seg 4;
      our_port := Cstruct.BE.get_uint16 seg 0;
      scale := scale_of (Cstruct.to_string (Cstruct.sub seg 20 (hl - 20)));
      (* SYN-ACK: MSS of a 64 KB frame, window scale 7 *)
      deliver (frame ~seq:isn ~flags:(Raw.syn lor Raw.ack) ~opts:"\002\004\255\215\001\003\003\007" "")
    end
    else begin
      let ack = Int32.to_int (Int32.sub (Cstruct.BE.get_uint32 seg 8) (Int32.succ isn)) in
      let w = Cstruct.BE.get_uint16 seg 14 lsl !scale in
      if not !established then (established := true; wnd := w);
      if ack > !una then (una := ack; dup := 0; last_progress := Unix.gettimeofday ())
      else if ack = !una && !nxt > !una && Cstruct.length seg = hl then begin
        incr dup;
        if !dup = 3 then begin
          (* fast retransmit: the segment at una *)
          incr rexmits;
          let n = min seg_max (!nxt - !una) in
          deliver (frame ~seq:(Int32.add (Int32.succ isn) (Int32.of_int !una)) ~flags:Raw.ack (String.make n 'r'))
        end
      end;
      wnd := w;
      if !nxt < !una then nxt := !una;
      Lwt_condition.broadcast wake ()
    end
  in
  term.lookup <- (fun _ -> Some (fun fill ->
      let buf = Cstruct.create 2048 in
      let n = fill buf in
      let seg = Cstruct.sub buf 20 (n - 20) in
      Lwt.async (fun () -> let* () = Lwt_unix.sleep d in on_out seg; Lwt.return_unit);
      Lwt.return_unit));
  let got = ref 0 and t_start = ref 0. and got_start = ref 0 in
  let cpu () = let t = Unix.times () in t.Unix.tms_utime +. t.Unix.tms_stime in
  let counts0 = ref (0, 0, 0., 0.) and counts1 = ref (0, 0, 0., 0.) in
  let reader flow =
    let rec go () =
      let* r = Term.TT.read flow in
      match r with
      | Ok (`Data b) -> got := !got + String.length (Cstruct.to_string b); go ()
      | _ -> Lwt.return_unit
    in
    go ()
  in
  let total_bytes = int_of_float (bps *. (secs +. 2.)) in
  let loss_at = match loss with Some f -> int_of_float (f *. 1048576.) | None -> max_int in
  let rec pump () =
    let now = Unix.gettimeofday () in
    if !una >= total_bytes then Lwt.return_unit
    else if now -. !last_progress > Float.max 0.3 (4. *. rtt) && !nxt > !una then begin
      (* timeout: go back to una *)
      incr rexmits; nxt := !una; last_progress := now; pump ()
    end
    else
      let avail = !wnd - (!nxt - !una) in
      if avail < 1460 || !nxt >= total_bytes then
        let* () = Lwt.pick [ Lwt_condition.wait wake; Lwt_unix.sleep 0.05 ] in pump ()
      else begin
        let n = min seg_max (min avail (total_bytes - !nxt)) in
        let seq = !nxt in
        nxt := !nxt + n;
        let* () = Lwt_unix.sleep (float_of_int n /. bps) in
        if (not !lost) && seq <= loss_at && loss_at < seq + n then lost := true
        else deliver (frame ~seq:(Int32.add (Int32.succ isn) (Int32.of_int seq)) ~flags:Raw.ack (String.make n 'd'));
        pump ()
      end
  in
  let run =
    let* r = Term.TT.create_connection tcp (Raw.cli_ip, relay_port) in
    match r with
    | Error _ -> Lwt.fail_with "connect"
    | Ok flow ->
        Lwt.async (fun () -> reader flow);
        Lwt.async pump;
        let* () = Lwt_unix.sleep 1. in
        t_start := Unix.gettimeofday ();
        got_start := !got;
        counts0 := (!frames_in, !acks, cpu (), Gc.minor_words ());
        let* () = Lwt_unix.sleep secs in
        counts1 := (!frames_in, !acks, cpu (), Gc.minor_words ());
        Lwt.return (float_of_int (!got - !got_start) /. (Unix.gettimeofday () -. !t_start) /. 1048576.)
  in
  let mbs = Lwt_main.run run in
  (* what the stack spent per MB read, over the measured seconds: the
     relay's frames, our segments (ACKs, window updates), CPU (the relay
     simulated in this process too) and OCaml words (the relay's frames
     included) *)
  let (f0, a0, c0, w0), (f1, a1, c1, w1) = (!counts0, !counts1) in
  let mb_read = float_of_int (!got - !got_start) /. 1048576. in
  let per x = float_of_int x /. mb_read in
  Printf.printf "bulk uplink per MB read: %.1f frames in, %.1f segments out, CPU %.2f ms, %.0f words allocated\n%!"
    (per (f1 - f0)) (per (a1 - a0)) ((c1 -. c0) *. 1000. /. mb_read) ((w1 -. w0) /. mb_read);
  Printf.printf "bulk uplink: %.0f Mbit/s link, %.0f ms RTT, %d-byte frames, window %d KB asked, scale %d offered: %.2f MB/s (%.1f Mbit/s)%s; %d retransmissions; frames in flight at most %d KB of a %d KB budget, %d refused\n%!"
    rate (rtt *. 1000.) seg_max (window / 1024) !scale mbs (mbs *. 8.388608)
    (match loss with Some f -> Printf.sprintf ", one frame lost %.0f MB in" f | None -> "") !rexmits (!peak / 1024) (limit / 1024) !refused

let bulk_term ~mb =
  wire_delay := (match Sys.getenv_opt "WIRE_DELAY_US" with Some us -> float_of_string us /. 1e6 | None -> 0.);
  let r, _, _, c = tor_setup () in
  let total = mb * 1048576 in
  r.fill <- (total / 498) + 1;
  r.fill_end <- true;
  let cpu () = let t = Unix.times () in t.Unix.tms_utime +. t.Unix.tms_stime in
  let t0 = Unix.gettimeofday () and c0 = cpu () in
  let got =
    Lwt_main.run
      (let* f = dial c 80 in
       let* _ = Term.TT.write f (Cstruct.of_string "GET / HTTP/1.0\r\n\r\n") in
       read_n f total 0)
  in
  let dt = Unix.gettimeofday () -. t0 and dc = cpu () -. c0 in
  let st = Gc.quick_stat () in
  let mb = float_of_int got /. 1048576. in
  Printf.printf "bulk term: %d MB through Tor stream -> Term splice -> client TCP (one-way delay %.0f us, tx cap %s): %.2f MB/s (%.1f s), CPU %.3f s/MB (%.1f MB per CPU second); space_overhead %d; heap peak %.1f MB\n%!"
    (got / 1048576) (!wire_delay *. 1e6) (Option.value ~default:"default" (Sys.getenv_opt "TERM_TX_KB")) (mb /. dt) dt (dc /. mb) (mb /. dc) (Gc.get ()).space_overhead
    (float_of_int (st.top_heap_words * 8) /. 1048576.)


let bulk args =
  match args with
  | "uplink" :: rate :: rtt :: wkb :: secs :: rest ->
      let window = match int_of_string wkb with 0 -> Memshim.uplink_window (88 lsl 20) | k -> k * 1024 in
      let loss = match rest with [ l ] -> Some (float_of_string l) | _ -> None in
      bulk_uplink ~rate:(float_of_string rate) ~rtt:(float_of_string rtt /. 1000.) ~window ~secs:(float_of_string secs) ~loss
  | "upload" :: rate :: rtt :: secs :: rest ->
      (* [LOSS_MB] [lose=N] [whole] [tso] [mss=N] [record=N] [unmarked=N] [queue=KB] *)
      let tso = List.mem "tso" rest and whole = List.mem "whole" rest in
      let num key = List.find_map (fun w -> match String.split_on_char '=' w with [ k; n ] when k = key -> Some (int_of_string n) | _ -> None) rest in
      let loss = List.find_map (fun w -> float_of_string_opt w) rest in
      ignore (Bulkup.run ?loss ?lose:(num "lose") ~whole ~tso ?relay_mss:(num "mss") ?record:(num "record") ?unmarked:(num "unmarked")
        ?queue:(num "queue") ~rate:(float_of_string rate) ~rtt:(float_of_string rtt /. 1000.) ~secs:(float_of_string secs) ())
  | [ "term"; mb ] -> bulk_term ~mb:(int_of_string mb)
  | [ "term"; mb; "policy" ] ->
      (* with the memory policy the unikernel runs (its GC pacing) *)
      let poll = Memshim.policy ~arena:(88 lsl 20) ~used:(fun () -> (Gc.quick_stat ()).heap_words * 8) in
      poll ();
      bulk_term ~mb:(int_of_string mb)
  | "netdoc" :: consensus :: mds :: rest ->
      (* what the directory holds once parsed: a consensus and
         microdescriptors from files (C tor's or torcat's caches);
         "nofamily": without their family lines, as today's network
         serves them *)
      let read f = In_channel.with_open_bin f In_channel.input_all in
      let mb w = float_of_int (w * 8) /. 1048576. in
      let c = T.Netdoc.parse_consensus (read consensus) in
      let cw = Obj.reachable_words (Obj.repr c) in
      let text = read mds in
      let text =
        if rest = [ "nofamily" ] then String.concat "\n" (List.filter (fun l -> not (String.starts_with ~prefix:"family " l)) (String.split_on_char '\n' text))
        else text
      in
      let tbl = Hashtbl.create 16384 in
      List.iter (fun (m : T.Netdoc.microdesc) -> Hashtbl.replace tbl m.digest m) (T.Netdoc.parse_microdescs text);
      let mw = Obj.reachable_words (Obj.repr tbl) in
      Printf.printf "netdoc: consensus %d relays: %.2f MB (%d bytes each); %d microdescriptors%s: %.2f MB (%d bytes each)\n%!"
        (Array.length c.relays) (mb cw) (cw * 8 / max 1 (Array.length c.relays)) (Hashtbl.length tbl)
        (if rest = [ "nofamily" ] then " without family lines" else "") (mb mw) (mw * 8 / max 1 (Hashtbl.length tbl))
  | [ "costs" ] -> costs ()
  | _ -> prerr_endline "regress bulk uplink RATE_MBIT RTT_MS WINDOW_KB SECONDS [LOSS] | regress bulk upload RATE_MBIT RTT_MS SECONDS [LOSS_MB] [lose=N] [whole] [tso] [mss=N] [record=N] [unmarked=N] [queue=KB] | regress bulk term MB [policy] | regress bulk netdoc CONSENSUS MICRODESCS [nofamily]"; exit 2

(* Tor.Client's shares with three clients attached: each named client
   may take half of the streams (and of the circuit waits), so two that
   filled theirs (RESOLVEs the exit never answers hold a stream for 120 s)
   locked a third out of both: its RESOLVE and its CONNECT were refused
   ("too many open streams"). Now each other attached client keeps a
   reserve (Client.reserved). Then the same for builds waiting: two clients
   ask for 40 new circuits each; and for pooled circuits that carry
   streams: two clients hold 32 silent RESOLVEs each, each on a key of its
   own (a circuit each: 64, the pool), and a third asks for a stream. *)
let stream_reserve () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  T.Client.set_attached t (fun () -> [ "a"; "b"; "c" ]);
  r.on_resolve <- (fun ~circ:_ ~name:_ -> `Silent);
  let look o i = T.Client.lookup t ~owner:o ~isolation:(o ^ "/r") (Printf.sprintf "%s%d.example" o i) in
  let ps o = List.init (T.Client.max_streams_per_client + 2) (fun i -> outcome (look o i)) in
  let pa = ps "a" in
  let pb = ps "b" in
  run_wait 1.;
  let held o l = count (fun p -> Lwt.is_sleeping p) l |> fun n -> (o, n) in
  let (_, na), (_, nb) = (held "a" pa, held "b" pb) in
  let streams = T.Client.n_streams t in
  let c = Lwt.state (outcome (look "c" 0)) in
  let c = match c with Lwt.Return s -> s | Lwt.Fail e -> Printexc.to_string e | Lwt.Sleep -> "pending (admitted)" in
  let cc = Lwt_main.run (outcome (T.Client.connect t ~owner:"c" ~isolation:"c/443" ~host:"example.com" ~port:443 ())) in
  (* circuits waiting to be built *)
  let flow2, _ = Mock.mk_link () in
  let t2 = Compat.mk_client ~chan:(Compat.mk_chan flow2) () in
  T.Client.set_attached t2 (fun () -> [ "a"; "b"; "c" ]);
  let conn o i = T.Client.connect t2 ~owner:o ~isolation:(Printf.sprintf "%s/%d" o i) ~host:"example.com" ~port:443 () in
  let wa = List.init 40 (fun i -> outcome (conn "a" i)) in
  let wb = List.init 40 (fun i -> outcome (conn "b" i)) in
  let wc = outcome (conn "c" 0) in
  let wa = Lwt_main.run (Lwt.all wa) and wb = Lwt_main.run (Lwt.all wb) and wc = Lwt_main.run wc in
  (* pooled circuits: a key per lookup, issued in rounds as builds end *)
  let flow3, r3 = Mock.mk_link () in
  let t3 = Compat.mk_client ~chan:(Compat.mk_chan flow3) () in
  T.Client.set_attached t3 (fun () -> [ "a"; "b"; "c" ]);
  r3.on_resolve <- (fun ~circ:_ ~name:_ -> `Silent);
  let held = Hashtbl.create 64 in
  for _ = 1 to 6 do
    List.iter
      (fun o ->
        for i = 0 to 31 do
          if not (Hashtbl.mem held (o, i)) then
            Hashtbl.replace held (o, i)
              (T.Client.lookup t3 ~owner:o ~isolation:(Printf.sprintf "%s/%d" o i) (Printf.sprintf "%s%d.example" o i))
        done)
      [ "a"; "b" ];
    run_wait 2.;
    Hashtbl.filter_map_inplace (fun _ p -> if Lwt.is_sleeping p then Some p else None) held
  done;
  let keys o = Hashtbl.fold (fun (o', _) _ n -> if o' = o then n + 1 else n) held 0 in
  let ka = keys "a" and kb = keys "b" in
  let kc = Lwt_main.run (outcome (T.Client.connect t3 ~owner:"c" ~isolation:"c/443" ~host:"example.com" ~port:443 ())) in
  let reserve = T.Client.max_streams / 6 in
  check "stream_reserve"
    (na = T.Client.max_streams_per_client && nb = T.Client.max_streams - na - reserve && not (contains c "too many") && cc = "ok" && wc = "ok"
     && count (( = ) "ok") wa >= 1 && count (( = ) "ok") wb >= 1 && kc = "ok")
    "three clients attached; two ask for %d RESOLVEs each that the exit never answers: %d and %d held (a share: %d; the third's reserve: %d), %d streams in all; the third then: RESOLVE %s, CONNECT %s; two ask for 40 new circuits each: %s; %s; the third: %s; two hold silent RESOLVEs on keys of their own (a circuit each): %d and %d; the third's CONNECT: %s"
    (T.Client.max_streams_per_client + 2) na nb T.Client.max_streams_per_client reserve streams c cc (tally wa) (tally wb) wc ka kb kc

(* Joined rendezvous circuits held after their streams ended: at a cap
   (a client's, or all clients'), the oldest without streams is closed for
   a new onion key. They stayed for max_dirtiness (10 minutes), and every
   new key was refused meanwhile: Tor Browser's per-site keys reached a
   workstation's 8 in a few pages. One that carries a stream, or was joined
   a moment ago, is never taken. *)
let hs_room () =
  let pubkey = Result.get_ok (T.Hs.parse_address "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion") in
  let fresh () = let flow, _ = Mock.mk_link () in Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let n = ref 0 in
  let circ t =
    incr n;
    let p = Lwt_main.run (T.Client.circuit_for ~owner:"builder" t ~isolation:(Printf.sprintf "build/%d" !n) ~port:443) in
    Hashtbl.reset t.T.Client.pool;
    p.circ
  in
  let key o i = Printf.sprintf "%s/%d\000onion\000%s" o i pubkey in
  let hold t o i ~age =
    let c = circ t in
    Hashtbl.replace t.T.Client.hs_circs (key o i) [ (c, Mock.now () -. age, o) ];
    c
  in
  let held t o = Hashtbl.fold (fun _ l acc -> acc + List.length (List.filter (fun (_, _, o') -> o = "" || o' = o) l)) t.T.Client.hs_circs 0 in
  (* a refusal comes at once; anything else is a join under way (or its own failure) *)
  let ask t o i =
    let p = outcome (T.Client.hs_circuit_for ~owner:o t ~isolation:(Printf.sprintf "%s/%d" o i) ~pubkey) in
    run_wait 0.5;
    match Lwt.state p with Lwt.Return s when contains s "too many onion-service circuits" -> s | _ -> "admitted"
  in
  let cap = T.Client.max_hs_circuits_per_client in
  (* a client at its share, every circuit idle (joined 50 s to 400 s ago,
     within max_dirtiness) *)
  let t1 = fresh () in
  let cs = List.init cap (fun i -> hold t1 "a" i ~age:(float_of_int (50 * (i + 1)))) in
  let r1 = ask t1 "a" cap in
  let oldest = List.nth cs (cap - 1) in
  run_wait 0.5;
  let gone1 = (not (Hashtbl.mem t1.hs_circs (key "a" (cap - 1)))) && not (T.Circuit.alive oldest) in
  let h1 = held t1 "a" in
  (* every one carries a stream *)
  let t2 = fresh () in
  let cs2 = List.init cap (fun i -> let c = hold t2 "a" i ~age:300. in ignore (T.Circuit.new_stream c `Connect); c) in
  let r2 = ask t2 "a" cap in
  let alive2 = count T.Circuit.alive cs2 in
  (* every one joined a moment ago *)
  let t3 = fresh () in
  let _ = List.init cap (fun i -> hold t3 "a" i ~age:0.5) in
  let r3 = ask t3 "a" cap in
  (* all clients' cap: four clients at their share; a fifth asks *)
  let t4 = fresh () in
  let owners = List.init (T.Client.max_hs_circuits / cap) (fun k -> Printf.sprintf "o%d" k) in
  List.iteri (fun k o -> List.iter (fun i -> ignore (hold t4 o i ~age:(float_of_int (100 + (10 * i) + k)))) (List.init cap Fun.id)) owners;
  let r4 = ask t4 "f" 0 in
  let h4 = held t4 "" in
  (* nine keys in nine minutes, each joined (here: listed) once admitted *)
  let t5 = fresh () in
  let peak = ref 0 in
  let r5 =
    List.init (cap + 1) (fun i ->
        let r = ask t5 "a" i in
        if r = "admitted" then ignore (hold t5 "a" i ~age:0.);
        peak := max !peak (held t5 "a");
        run_wait 60.;
        r)
  in
  (* nine keys at once, its share held idle: none refused *)
  let t6 = fresh () in
  let _ = List.init cap (fun i -> hold t6 "a" i ~age:60.) in
  let ps6 = List.init (cap + 1) (fun i -> outcome (T.Client.hs_circuit_for ~owner:"a" t6 ~isolation:(Printf.sprintf "a/%d" (100 + i)) ~pubkey)) in
  run_wait 0.5;
  let r6 = List.map (fun p -> match Lwt.state p with Lwt.Return s when contains s "too many onion-service circuits" -> s | _ -> "admitted") ps6 in
  let h6 = held t6 "a" in
  (* joins under way of one client (that may never be held) close no
     other client's circuit while those held are under the total *)
  let t7 = fresh () in
  List.iter (fun o -> List.iter (fun i -> ignore (hold t7 o i ~age:60.)) (List.init cap Fun.id)) [ "o0"; "o1" ];
  List.iter
    (fun i -> let pending, _ = Lwt.wait () in Hashtbl.replace t7.hs_inflight (Printf.sprintf "z%d" i) (pending, T.Client.new_job "z"))
    (List.init (T.Client.max_hs_circuits - (2 * cap)) Fun.id);
  let r7 = ask t7 "z" 0 in
  let h7 = held t7 "o0" + held t7 "o1" in
  check "hs_room"
    (r1 = "admitted" && gone1 && h1 = cap - 1 && contains r2 "for this client" && alive2 = cap && contains r3 "for this client"
     && r4 = "admitted" && h4 = T.Client.max_hs_circuits - 1 && List.for_all (( = ) "admitted") r5 && !peak <= cap
     && List.for_all (( = ) "admitted") r6 && h6 <= cap && r7 = "admitted" && h7 = 2 * cap)
    "a client holding its %d joined circuits, all idle, asks for a new onion key: %s; the oldest closed: %b; held %d. All carrying streams: %s (%d still open). All joined 0.5 s ago: %s. Four clients at their share, a fifth asks: %s; held %d. Nine keys a minute apart: %s; at most %d held. Nine at once with its share held idle: %s; held %d (here the joins fail at once, without a descriptor). Two clients hold %d idle, a third with %d joins under way asks: %s; the two still hold %d"
    cap r1 gone1 h1 r2 alive2 r3 r4 h4 (tally r5) !peak (tally r6) h6 (2 * cap) (T.Client.max_hs_circuits - (2 * cap)) r7 h7

(* Clients that connect again as soon as they are refused, as clients.ml
   wires them (Term.admit_syn on every SYN): [honest] qubes, 16 connections
   at a time each, half SOCKS RESOLVE (Tor not ready: a reply and a FIN),
   half transparent (a reset), for [secs]; [silent] qubes send their SOCKS
   request and then nothing (no ACK of the reply or the FIN, no reset).
   Returns: connections admitted, peak connections in the stack, peak live
   MB over the start, connections and live MB over the start [after] s
   after the flood. *)
let flood ~honest ~silent ~secs ~after =
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(fst (Lwt.wait ())) ~now:Mock.now ~sleep:Mock.sleep () in
  let srv_ip = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let srv = Lwt_main.run (Term.connect_stack srv_ip) in
  let listening = Hashtbl.create 4 in
  let ip k = Ipaddr.V4.of_string_exn (Printf.sprintf "10.137.0.%d" (50 + k)) in
  let ips = List.init (honest + silent) ip in
  List.iter (Term.new_client ctx) ips;
  let input ~src ~dst seg =
    Term.tcp_input ~admit:(fun () -> Term.admit_syn ~tcp:srv ctx ~cli:src) srv listening ~on_flow:(Term.on_flow ctx) ~src ~dst seg
  in
  let stacks =
    List.init honest (fun k ->
        let cli = { Term.Term_ip.gw = ip k; lookup = (fun _ -> None) } in
        let c = Lwt_main.run (Term.TT.connect cli) in
        cli.lookup <- (fun _ -> Some (wire input));
        (ip k, c))
  in
  (* the silent qubes: the server ISN of each port, from its SYN-ACK *)
  let isns = Hashtbl.create 64 in
  srv_ip.lookup <-
    (fun dst ->
      match List.find_opt (fun (a, _) -> Term.ip_eq a dst) stacks with
      | Some (_, c) -> Some (wire (fun ~src ~dst seg -> Term.TT.input c ~src ~dst seg))
      | None ->
          Some
            (fun fill ->
              let buf = Cstruct.create 2048 in
              let _ = fill buf in
              let s = Cstruct.shift buf 20 in
              if Cstruct.get_uint8 s 13 land Raw.syn <> 0 then
                Hashtbl.replace isns (Ipaddr.V4.to_string dst, Cstruct.BE.get_uint16 s 2) (Cstruct.BE.get_uint32 s 4);
              Lwt.return_unit));
  let raw ~cli ~sport ~seq ~ack ~flags data =
    let seg = Cstruct.create (20 + String.length data) in
    Cstruct.BE.set_uint16 seg 0 sport;
    Cstruct.BE.set_uint16 seg 2 Socks.port;
    Cstruct.BE.set_uint32 seg 4 seq;
    Cstruct.BE.set_uint32 seg 8 ack;
    Cstruct.set_uint8 seg 12 (5 lsl 4);
    Cstruct.set_uint8 seg 13 flags;
    Cstruct.BE.set_uint16 seg 14 65535;
    Cstruct.blit_from_string data 0 seg 20 (String.length data);
    Lwt.async (fun () -> input ~src:cli ~dst:Raw.gw seg)
  in
  let stop = ref false and admitted = ref 0 in
  let resolve = "\005\001\000\005\xf0\000\003\011example.com\000\000" in
  let rec worker c socks =
    if !stop then Lwt.return_unit
    else
      let dst = if socks then (Raw.gw, Socks.port) else (Ipaddr.V4.of_string_exn "93.184.216.34", 80) in
      let* () =
        Lwt.catch
          (fun () ->
            Lwt.pick
              [ (let* r = Term.TT.create_connection c dst in
                 match r with
                 | Error _ -> Lwt.return_unit
                 | Ok f ->
                     incr admitted;
                     let* _ = if socks then Term.TT.write f (Cstruct.of_string resolve) else Lwt.return (Ok ()) in
                     let* _ = read_n f max_int 0 in
                     Term.TT.close f);
                (let* () = wait 30. in Lwt.return_unit) ])
          (fun _ -> Lwt.return_unit)
      in
      worker c socks
  in
  let rec silent_loop k port =
    if !stop then Lwt.return_unit
    else begin
      let cli = ip (honest + k) in
      raw ~cli ~sport:port ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn "";
      let* () = wait 0.02 in
      (match Hashtbl.find_opt isns (Ipaddr.V4.to_string cli, port) with
       | Some isn ->
           incr admitted;
           Hashtbl.remove isns (Ipaddr.V4.to_string cli, port);
           raw ~cli ~sport:port ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:Raw.ack "";
           raw ~cli ~sport:port ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) resolve
       | None -> ());
      silent_loop k (if port >= 60000 then 1024 else port + 1)
    end
  in
  let live () = Gc.full_major (); float_of_int ((Gc.stat ()).live_words * 8) /. 1048576. in
  let base = live () in
  let peak = ref 0 and peak_live = ref 0. and untracked = ref 0 in
  let rec sample n =
    if !stop then Lwt.return_unit
    else begin
      peak := max !peak (Term.TT.num_open_channels srv);
      (* num_open_channels counts established and closing connections, not half-open ones *)
      untracked := max !untracked (Term.TT.num_open_channels srv - ctx.n_flows);
      if n mod 20 = 0 then peak_live := Float.max !peak_live (live () -. base);
      let* () = wait 0.25 in
      sample (n + 1)
    end
  in
  let threads =
    List.concat_map (fun (_, c) -> List.init 16 (fun i -> worker c (i mod 2 = 0))) stacks
    @ List.init silent (fun k -> silent_loop k 1024)
  in
  Lwt_main.run (Lwt.pick [ Lwt.join (sample 0 :: threads); (let* () = wait secs in stop := true; Lwt.return_unit) ]);
  stop := true;
  run_wait after;
  (!admitted, !peak, !untracked, !peak_live, Term.TT.num_open_channels srv, live () -. base)

(* The reported flood (one client reconnecting as soon as it is refused)
   held thousands of connections only in termtest's bridge, which let
   every SYN in; through admit_syn, as clients.ml wires it, three such
   clients keep a few dozen, all counted. A client that never acknowledges
   our reply and FIN left each connection in the stack about 170 s, counted
   nowhere (3,500 and 26 MB at the SYN rate); now the flow is tracked until
   the connection is gone, so the table (max_flows) bounds them. *)
let refuse_flood () =
  (* closed connections' keep-alive sleeps stay queued up to 300 s (the
     tcpip patch's keepalive.ml): live memory is back after that *)
  let a, peak, ut, pl, left, l = flood ~honest:3 ~silent:0 ~secs:60. ~after:310. in
  let sa, speak, sut, spl, sleft, sl = flood ~honest:0 ~silent:2 ~secs:60. ~after:300. in
  check "refuse_flood"
    (peak <= 100 && ut <= 4 && left = 0 && l < 1. && speak <= Term.max_flows + 4 && sut <= 4 && spl < 12. && sleft = 0 && sl < 1.)
    "three clients reconnecting at once when refused: %d admitted in 60 s, at most %d connections in the stack (%d not tracked), live +%.1f MB at most; 310 s later %d connections, live +%.2f MB. Two that never acknowledge our reply or FIN: %d admitted, at most %d connections (%d not tracked; the table holds %d), live +%.1f MB; 300 s later %d, live +%.2f MB"
    a peak ut pl left l sa speak sut Term.max_flows spl sleft sl

(* A stream's end to a client that acknowledges nothing more: the exit
   sends 498 bytes and END, the client took its handshake and sent its request
   and then is silent. The flow was untracked as soon as the FIN was
   queued, and the connection stayed in the stack, its data unacknowledged
   and counted nowhere (not in the stack budget either), while it was sent
   again for about 170 s. Now it is tracked until it is gone, and reset
   once nothing has been acknowledged for drain_timeout. *)
let linger_end () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 1;
  r.fill_end <- true;
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let p = 42000 in
  Raw.seg t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180" "";
  Raw.settle 0.05;
  let isn = Raw.isn t p in
  Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) "GET / HTTP/1.0\r\n\r\n";
  run_wait 5.;
  let fin = Raw.any t p (fun o -> o.flags land Raw.fin <> 0) in
  (* its unacknowledged bytes are the stack's lingering ones (counted
     once: Term.holds leaves them to lingering_room) *)
  let flows5, held5 = (t.ctx.n_flows, Term.stack_held t.ctx + snd (t.ctx.lingering None `Count)) in
  let chans5 = Raw.channels t in
  run_wait (Term.drain_timeout +. Term.drain_check +. 10.);
  let flows_end, chans_end = (t.ctx.n_flows, Raw.channels t) in
  check "linger_end"
    (fin && flows5 = 1 && held5 > 0 && chans5 = 1 && flows_end = 0 && chans_end = 0)
    "498 bytes and END from the exit, the client silent after its request: FIN sent %b; 5 s later %d flow, %d bytes charged to the stack budget, %d connection in the stack; %.0f s later %d flows, %d connections"
    fin flows5 held5 chans5 (Term.drain_timeout +. Term.drain_check +. 15.) flows_end chans_end

(* ---------- the clients' SYNs, names and logs (2026-12-24) ---------- *)

let web = Ipaddr.V4.of_string_exn "93.184.216.34"
let synacks t port = List.filter (fun (o : Raw.out) -> o.flags land Raw.syn <> 0) (Raw.outs t port)
let isns_of outs = List.sort_uniq compare (List.map (fun (o : Raw.out) -> o.seq) outs)

(* A SYN that comes again before the handshake is done (the client's own
   retransmission: both read at once, or the first SYN-ACK lost) made a
   second connection with another sequence number: a client that
   acknowledged the first SYN-ACK got no answer to anything and a reset
   after 3 minutes. Now the same SYN gets the same SYN-ACK: one connection,
   and its request is acknowledged. The SYN-ACK sent again, for a SYN or by
   its timer, has the options of the first (it went out without: the
   client's MSS and window scale then were not ours). *)
let syn_again () =
  let t = Raw.create ~dst:web ~dport:80 () in
  let flows = ref 0 in
  let on_flow f = incr flows; Term.TT.gone f in
  let syn () = Raw.seg ~on_flow t ~sport:42000 ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "" in
  syn ();
  syn ();
  Raw.settle 0.002;
  let sa = synacks t 42000 in
  (* and the timer's, 0.7 s and 2 s later *)
  run_wait 3.;
  let later = synacks t 42000 in
  let opts = List.sort_uniq compare (List.map (fun (o : Raw.out) -> o.opts) later) in
  let half = Term.TT.half_open t.tcp in
  let first = match List.rev later with o :: _ -> o.seq | [] -> 0l in
  let req = "GET / HTTP/1.0\r\n\r\n" in
  Raw.seg ~on_flow t ~sport:42000 ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ first) ~flags:(Raw.ack lor Raw.psh) req;
  Raw.settle 0.05;
  let acked = Raw.any t 42000 (fun o -> o.flags land Raw.syn = 0 && o.ack = Int32.add Raw.c0 (Int32.of_int (1 + String.length req))) in
  check "syn_again" (List.length sa = 2 && List.length later >= 3 && List.length (isns_of later) = 1 && half = 1 && List.length opts = 1 && opts <> [ "" ] && !flows = 1 && acked)
    "one SYN read twice: %d SYN-ACKs, %d with the timer's in 3 s, %d different sequence numbers, %d different sets of options (one of them empty: %b), %d half-open; the client acknowledges the first and sends its request: %d connection, request acknowledged: %b"
    (List.length sa) (List.length later) (List.length (isns_of later)) (List.length opts) (List.mem "" opts) half !flows acked

(* As above with the first SYN-ACK lost, through the terminator: the
   client's SYN again after a second, the handshake done with the second
   SYN-ACK, its request sent, then the client waits for a slow answer,
   acknowledging what comes. The first connection, forgotten but not ended,
   timed out after 3 minutes and took the established one out of the
   table: the client got a reset, and the terminator kept its flow until
   the keep-alive ended it. *)
let syn_lost_answer () =
  let flow, _r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:web ~dport:80 () in
  Term.new_client t.ctx Raw.cli_ip;
  let p = 41000 in
  let syn () = Raw.seg t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "" in
  syn ();
  run_wait 1.;
  Hashtbl.reset t.sent;
  syn ();
  Raw.settle 0.02;
  let isn = Raw.isn t p in
  let req = "GET / HTTP/1.0\r\n\r\n" in
  let cseq = Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length req)) in
  Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req;
  Raw.settle 0.3;
  let acked = Raw.any t p (fun o -> o.flags land Raw.syn = 0 && o.ack = cseq) in
  let t0 = Mock.now () and reset_at = ref nan in
  while Mock.now () -. t0 < 400. && Float.is_nan !reset_at do
    run_wait 20.;
    let top = List.fold_left (fun a (o : Raw.out) -> max a (Int32.sub (Int32.add o.seq (Int32.of_int (String.length o.data))) isn)) 1l (Raw.outs t p) in
    Raw.seg t ~sport:p ~seq:cseq ~ack:(Int32.add isn top) ~flags:Raw.ack "";
    Raw.settle 0.02;
    if Raw.any t p (fun o -> o.flags land Raw.rst <> 0) then reset_at := Mock.now () -. t0
  done;
  let chans = Raw.channels t and flows = t.ctx.n_flows in
  check "syn_lost_answer" (acked && Float.is_nan !reset_at && chans = 1 && flows = 1)
    "the first SYN-ACK lost, the SYN again after 1 s, the handshake done with the second: request acknowledged %b; the client then waits: %s; in the stack %d connections, in the terminator %d flows"
    acked (if Float.is_nan !reset_at then "not reset in 400 s" else Printf.sprintf "reset after %.0f s" !reset_at) chans flows

(* SYNs on one 4-tuple, each with another sequence number: each replaced
   the half-open connection before it without ending it, so that all of
   them stayed, 6 KB each and for 3 minutes, and the count of half-open
   connections saw one. Now the old one ends as by a reset. The last one
   is as good as any: established and still there after the others' time *)
let syn_new_seq () =
  let t = Raw.create ~dst:web ~dport:80 () in
  let up = ref None in
  let on_flow f = up := Some f; Term.TT.gone f in
  let p = 40000 and n = 300 in
  let seq i = Int32.add Raw.c0 (Int32.of_int (i * 7)) in
  let send i = Raw.seg ~admit:(fun () -> true) ~on_flow t ~sport:p ~seq:(seq i) ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "" in
  Raw.settle 0.1;
  let w0 = live_words () in
  for i = 1 to n do send i done;
  Raw.settle 0.05;
  let answered = List.length (isns_of (synacks t p)) and half = Term.TT.half_open t.tcp in
  let isn = match synacks t p with o :: _ -> o.seq | [] -> 0l in
  Hashtbl.reset t.sent;
  let held = (live_words () - w0) * 8 / 1024 in
  run_wait 20.;
  let alive = List.length (isns_of (synacks t p)) in
  let cseq = Int32.succ (seq n) in
  let ack () = Raw.seg ~on_flow t ~sport:p ~seq:cseq ~ack:(Int32.succ isn) ~flags:Raw.ack "" in
  ack ();
  Raw.settle 0.02;
  let chans = Raw.channels t in
  for _ = 1 to 12 do run_wait 20.; ack () done;
  Raw.settle 0.02;
  let chans' = Raw.channels t and rst = Raw.any t p (fun o -> o.flags land Raw.rst <> 0) in
  let gone = match !up with Some f -> not (Lwt.is_sleeping (Term.TT.gone f)) | None -> true in
  check "syn_new_seq" (answered = n && half = 1 && held < 100 && alive = 1 && chans = 1 && chans' = 1 && not rst && not gone)
    "%d SYNs on one 4-tuple, each with a new sequence number: %d SYN-ACKs, %d half-open, %d KB of heap for them; in the next 20 s SYN-ACKs sent again for %d of them; the last one's handshake done: %d connection in the stack, 240 s later %d (client reset: %b, gone: %b)"
    n answered half held alive chans chans' rst gone

(* The same at the rate admit_syn lets in, 3 minutes long, from [n]
   clients: 1,800 connections and 10 MB from one, counted nowhere *)
let syn_rate n () =
  let clients = List.init n (fun i -> qube (61 + i)) in
  let t = Raw.create ~dst:web ~dport:80 () in
  List.iter (Term.new_client t.ctx) clients;
  Raw.settle 0.1;
  let w0 = live_words () in
  let made = ref 0 and k = ref 0 in
  let t0 = Mock.now () in
  while Mock.now () -. t0 < 175. do
    List.iteri
      (fun ci cli ->
        for _ = 1 to 4 do
          incr k;
          let admit () = let ok = Term.admit_syn ~tcp:t.tcp t.ctx ~cli in if ok then incr made; ok in
          Raw.seg ~cli ~admit t ~sport:(30000 + ci) ~seq:(Int32.of_int (1000 + (!k * 13))) ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts ""
        done)
      clients;
    run_wait 0.1
  done;
  Hashtbl.reset t.sent;
  let held = (live_words () - w0) * 8 / 1024 in
  run_wait 70.;
  let alive = List.length (isns_of (List.concat (List.init n (fun ci -> synacks t (30000 + ci))))) in
  check (Printf.sprintf "syn_rate%d" n) (!made > 500 && held < 100 && alive <= n)
    "%d client(s), SYNs on one 4-tuple each for 175 s: %d admitted, %d half-open, %d KB of heap held; SYN-ACKs sent again in the next 70 s for %d of them"
    n !made (Term.TT.half_open t.tcp) held alive

(* A client goes in the middle of handshakes: its half-open connections
   were in no table of the terminator, so their SYN-ACKs were sent for 3
   minutes more to whoever had the address by then, each showing an
   address, a port and the port it was dialled from. All its connections
   end now, and nothing more is sent to the address; another client's
   handshake goes on. *)
let drop_half_open () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:web ~dport:80 () in
  let a = qube 90 and b = qube 91 in
  Term.new_client t.ctx a;
  Term.new_client t.ctx b;
  let syn cli p = Raw.seg ~cli t ~sport:p ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "" in
  let ca = conn ~cli:a t ~sport:43000 in
  send t ca "GET / HTTP/1.0\r\n\r\n";
  List.iter (syn a) [ 43001; 43002; 43003 ];
  syn b 43010;
  Raw.settle 0.05;
  let before = (Term.TT.half_open t.tcp, Raw.channels t) in
  let isn_b = Raw.isn t 43010 in
  Hashtbl.reset t.sent;
  (* from a thread that has waited, as Clients' (here and below): what it
     wakes runs after it *)
  Lwt_main.run (let* () = wait 0.01 in Term.drop_client t.ctx a);
  let after = (Term.TT.half_open t.tcp, Raw.channels t) in
  run_wait 10.;
  let to_a = List.fold_left (fun n p -> n + List.length (Raw.outs t p)) 0 [ 43000; 43001; 43002; 43003 ] in
  let to_b = List.length (synacks t 43010) in
  Raw.seg ~cli:b t ~sport:43010 ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn_b) ~flags:(Raw.ack lor Raw.psh) "GET / HTTP/1.0\r\n\r\n";
  Raw.settle 0.3;
  let b_up = Raw.channels t = 1 && Raw.any t 43010 (fun o -> o.flags land Raw.syn = 0 && o.data = "" && o.ack <> Int32.succ Raw.c0) in
  check "drop_half_open" (before = (4, 1) && after = (1, 0) && to_a = 0 && to_b > 0 && b_up && r.ends_from_client = 1)
    "a client with 3 handshakes under way and 1 connection goes, another has 1 handshake under way: half-open %d -> %d, connections %d -> %d; in the next 10 s %d segments sent to the address of the first, %d SYN-ACKs to the other, whose handshake is then done and its request acknowledged: %b"
    (fst before) (fst after) (snd before) (snd after) to_a to_b b_up

(* A second vif with an address comes before the first is seen to go (a
   qube started again at once): Clients keeps the newer one and does not
   call drop_client for the older, whose connections then wrote to the
   newer, and whose names answered it. The new attachment ends the old. *)
let vif_same_address () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:web ~dport:80 () in
  let a = qube 92 and b = qube 93 in
  Term.new_client t.ctx a;
  Term.new_client t.ctx b;
  let name ip = Option.get (Term.Automap.map t.ctx.automap ~client:ip "example.com") in
  let na = name a and nb = name b in
  let ca = conn ~cli:a t ~sport:43100 and cb = conn ~cli:b t ~sport:43110 in
  List.iter (fun c -> send t c "GET / HTTP/1.0\r\n\r\n") [ ca; cb ];
  Raw.seg ~cli:a t ~sport:43101 ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "";
  Raw.settle 0.05;
  let before = (Term.TT.half_open t.tcp, Raw.channels t, t.ctx.n_flows) in
  Hashtbl.reset t.sent;
  Lwt_main.run (let* () = wait 0.01 in Term.new_client t.ctx a; Lwt.return_unit);
  run_wait 10.;
  let after = (Term.TT.half_open t.tcp, Raw.channels t, t.ctx.n_flows) in
  let to_a = List.length (Raw.outs t 43100) + List.length (Raw.outs t 43101) in
  let known ip n = Term.Automap.lookup t.ctx.automap ~client:ip n <> None in
  let ka = known a na and kb = known b nb in
  let p (h, c, f) = Printf.sprintf "%d half-open, %d connections, %d flows" h c f in
  check "vif_same_address" (before = (1, 2, 2) && after = (0, 1, 1) && to_a = 0 && (not ka) && kb && r.ends_from_client = 1)
    "a second vif comes with a client's address: %s before, 10 s after: %s (another client's 1), %d segments sent to the address, RELAY_END sent %d; the first one's names still answer: %b, the other client's: %b"
    (p before) (p after) to_a r.ends_from_client ka kb

(* The console's log, which dom0 keeps and people send with a report, says
   of a connection that failed whose it was, its port and the reason, and
   nothing of where it was to go: neither the name nor the address. At the
   debug level both are there. Nor what an onion service's address gives
   away to who knows it: the request with its blinded key, the directories
   and introduction points asked. *)
let log_names () =
  let lines = ref [] and others = ref [] in
  Logs.set_reporter { Logs.report = (fun src level ~over k msgf -> msgf (fun ?header:_ ?tags:_ fmt -> Format.kasprintf (fun m -> if Logs.Src.name src = "term" then lines := (level, m) :: !lines else others := m :: !others; over (); k ()) fmt)) };
  Logs.Src.list () |> List.iter (fun src -> Logs.Src.set_level src (Some (if Logs.Src.name src = "term" then Logs.Debug else Logs.Info)));
  let flow, r = Mock.mk_link () in
  r.on_begin <- (fun ~circ:_ ~n:_ -> `End 3 (* CONNECTREFUSED *));
  (* directories for onion services that have no descriptor: 404 *)
  let relays =
    Array.of_list
      ((Mock.relay_rec 1 [ "Guard"; "Stable"; "V2Dir" ] :: List.init 4 (fun i -> Mock.relay_rec (2 + i) [ "V2Dir"; "HSDir" ]))
      @ List.init 5 (fun i -> Mock.relay_rec (1000 + i) [ "Exit"; "V2Dir" ]))
  in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) ~relays () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  let onion = "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion" in
  let key =
    let tp = T.Hs.current_period tor.consensus and pubkey = Result.get_ok (T.Hs.parse_address onion) in
    T.Wire.b64_encode_nopad (Option.get (T.Hs.blind_public ~param:(T.Hs.blind_param ~pubkey ~period:tp.num ~length:tp.length) pubkey))
  in
  (* what stands for a destination, in no line at info; [Mock]'s relays are r2, r3 ... *)
  let telling = key :: "10.9.8.7" :: List.init 4 (fun i -> Printf.sprintf "r%d:" (2 + i)) in
  let sport = ref 44000 in
  let dial dst dport say =
    t.dst <- dst;
    t.dport <- dport;
    incr sport;
    let c = conn t ~sport:!sport in
    List.iter (fun s -> send t c s; Raw.settle 0.05) say
  in
  let socks cmd host port = [ hello; Printf.sprintf "\005%c\000\003%c%s%c%c" cmd (Char.chr (String.length host)) host (Char.chr (port lsr 8)) (Char.chr (port land 255)) ] in
  let kinds =
    [ "a mapped name", "one.example", 8001, "END CONNECTREFUSED", (fun () -> dial (Option.get (Term.Automap.map t.ctx.automap ~client:Raw.cli_ip "one.example")) 8001 []);
      "an address", Ipaddr.V4.to_string web, 8002, "END CONNECTREFUSED", (fun () -> dial web 8002 []);
      "an internal address", "192.168.7.7", 8003, "internal address", (fun () -> dial (Ipaddr.V4.of_string_exn "192.168.7.7") 8003 []);
      "SOCKS", "four.example", 8004, "END CONNECTREFUSED", (fun () -> dial Raw.gw Socks.port (socks '\001' "four.example" 8004));
      "SOCKS, a refused name", "five.exit", 8005, ".exit names are not supported", (fun () -> dial Raw.gw Socks.port (socks '\001' "five.exit" 8005));
      "SOCKS RESOLVE", "six.exit", 0, ".exit names are not supported", (fun () -> dial Raw.gw Socks.port (socks '\240' "six.exit" 0));
      "SOCKS, an onion service", onion, 8007, "no usable descriptor", (fun () -> dial Raw.gw Socks.port (socks '\001' onion 8007));
      "a mapped onion name", onion, 8008, "no usable descriptor", (fun () -> dial (Option.get (Term.Automap.map t.ctx.automap ~client:Raw.cli_ip onion)) 8008 []);
      (* no service with introduction points here: the text of Tor.Client.hs_rendezvous *)
      "an onion service's introduction points", onion, 8009, "no introduction point took the request",
      (fun () ->
        Term.note_failed t.ctx ~label:(Ipaddr.V4.to_string Raw.cli_ip) ~host:onion ~port:8009 "failed"
          "no introduction point took the request (10.9.8.7: Failure(\"timeout\")) (proof of work sent: effort 12)") ]
  in
  let bad =
    List.filter_map
      (fun (what, host, port, why, go) ->
        lines := [];
        go ();
        run_wait 1.;
        let debug, console = List.partition (fun (l, _) -> l = Logs.Debug) !lines in
        let tells l = contains l (Ipaddr.V4.to_string Raw.cli_ip) && contains l why && (port = 0 || contains l (string_of_int port)) in
        if List.exists (fun (_, l) -> List.exists (contains l) (host :: telling)) console then Some (Printf.sprintf "%s: the log has %s" what (String.concat " | " (List.map snd console)))
        else if not (List.exists (fun (_, l) -> tells l) console) then Some (what ^ ": client, port and reason not in the log")
        else if not (List.exists (fun (_, l) -> contains l host) debug) then Some (what ^ ": not at debug either")
        else None)
      kinds
  in
  (* nor does a line of the Tor client's own, which names no qube, have the
     key or a directory's name *)
  let bad = bad @ List.filter (fun l -> List.exists (contains l) telling) !others in
  check "log_names" (bad = [] && List.exists (fun l -> contains l "HTTP status 404") !others) "%d kinds of failed connection, at info the client, the port and the reason, where to at debug only; wrong: %s"
    (List.length kinds) (match bad with [] -> "none" | l -> String.concat "; " l)

(* Our source ports on the uplink are drawn at random: they counted up by
   one, so that the netvm, and a relay we call twice, knew how many
   connections came in between. When this relay has a connection from every
   port, all of them are in use and the next one gets an error (it looked
   for a port for ever, and that with the one thread there is). *)
let uplink_ports () =
  let first = Stackwire.dialled 40 in
  let next = List.fold_left (fun (n, prev) p -> ((if Option.is_some prev && p = Option.map succ prev then n + 1 else n), p)) (0, None) first |> fst in
  let l = List.filter_map Fun.id first in
  let low = List.fold_left min 65535 l and high = List.fold_left max 0 l in
  let drawn = List.length l = 40 && next <= 3 && low >= 10000 && high - low > 10000 in
  (* not without the first: a stack that counts never comes back here *)
  let total = 65536 - 10000 in
  let all = if drawn then Stackwire.dialled (total + 1) else [] in
  let used = List.sort_uniq compare (List.filter_map Fun.id all) in
  check "uplink_ports" (drawn && List.length used = total && List.nth all total = None)
    "40 connections to one relay: %d from the port after the last one's (at most 3 wanted), ports %d to %d; then of %d connections to one relay %d have a port of their own, the last none"
    next low high (List.length all) (List.length used)

(* A DNS query as it goes over the wire: [labels] for the name, then the
   type, class IN, and [more] behind the question ([ar] records, says the
   header) *)
let dns_wire ?(flags = 0x0100) ?(ar = 0) ?(more = "") labels qtype =
  let u16 n = Printf.sprintf "%c%c" (Char.chr (n lsr 8)) (Char.chr (n land 255)) in
  String.concat "" ([ u16 0x1234; u16 flags; u16 1; u16 0; u16 0; u16 ar ] @ List.map (fun l -> Printf.sprintf "%c%s" (Char.chr (String.length l)) l) labels @ [ "\000"; u16 qtype; u16 1; more ])

(* the v3 onion address of a 32-byte key, whatever the key *)
let onion_of_key key =
  let raw = key ^ String.sub (T.Hs.sha3 (".onion checksum" ^ key ^ "\003")) 0 2 ^ "\003" in
  let bit i = (Char.code raw.[i / 8] lsr (7 - (i mod 8))) land 1 in
  String.init 56 (fun k -> "abcdefghijklmnopqrstuvwxyz234567".[List.fold_left (fun a j -> (2 * a) + bit ((5 * k) + j)) 0 [ 0; 1; 2; 3; 4 ]])

(* What a client's DNS question costs our one thread, ahead of every limit:
   a v3 onion name took 1.1 ms (the check of its key), a name of 127 labels
   2.5 ms and a packet full of records behind the question 3 ms (the dns
   library), where an ordinary name takes 1 us. The best of 20 runs each. *)
let dns_cost () =
  let am = Term.Automap.create ~now:(fun () -> 0.) () in
  let cost q =
    let once () =
      let t0 = Unix.gettimeofday () in
      for _ = 1 to 10 do ignore (Term.dns_answer am ~client:Raw.cli_ip q) done;
      (Unix.gettimeofday () -. t0) *. 1e5
    in
    List.fold_left (fun a () -> min a (once ())) infinity (List.init 20 (fun _ -> ()))
  in
  let www = [ "www"; "example"; "com" ] and ones n = List.init n (fun _ -> "a") in
  let a_record name = name ^ "\000\001\000\001\000\000\000\060\000\004\001\002\003\004" in
  let kinds =
    [ "an ordinary name", dns_wire www 1;
      "an onion name", dns_wire [ "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad"; "onion" ] 1;
      "127 labels", dns_wire (ones 127) 1;
      "700 labels", dns_wire (ones 700) 1;
      "50 records behind the question", dns_wire ~ar:50 (ones 126) 1 ~more:(String.concat "" (List.init 50 (fun i -> a_record (Printf.sprintf "\001%c\192\014" (Char.chr (65 + i))))));
      "EDNS with 300 options", dns_wire ~ar:1 www 1 ~more:("\000\000\041\004\208\000\000\000\000\004\176" ^ String.concat "" (List.init 300 (fun _ -> "\255\001\000\000"))) ]
  in
  let us = List.map (fun (what, q) -> (what, String.length q, cost q)) kinds in
  check "dns_cost" (List.for_all (fun (_, _, c) -> c < 100.) us) "%s"
    (String.concat "; " (List.map (fun (what, n, c) -> Printf.sprintf "%s (%d bytes): %.1f us" what n c) us))

(* The answers are byte for byte those the dns library makes (it is what
   answered before), for names and types of every kind, and what it does
   not take as a question gets no answer: 20,000 questions with bytes
   changed at random too *)
let dns_same () =
  let now = ref 0. in
  let am = Term.Automap.create ~now:(fun () -> !now) () in
  let library q =
    match Dns.Packet.decode q with
    | Ok ({ data = `Query; _ } as pkt) ->
        let name, qtype = pkt.question in
        let reply data =
          Some (fst (Dns.Packet.encode `Udp (Dns.Packet.create (fst pkt.header, Dns.Packet.Flags.of_list [ `Recursion_desired; `Recursion_available ]) pkt.question data)))
        in
        (match Term.clean_name (Domain_name.to_string name) with
         | None -> reply (`Rcode_error (Dns.Rcode.NXDomain, Dns.Opcode.Query, None))
         | Some n when T.Hs.is_onion n && Result.is_error (T.Hs.parse_address n) -> reply (`Rcode_error (Dns.Rcode.NXDomain, Dns.Opcode.Query, None))
         | Some n -> (
             match qtype with
             | `K (Dns.Rr_map.K Dns.Rr_map.A) -> (
                 match Term.Automap.map am ~client:Raw.cli_ip n with
                 | Some ip -> reply (`Answer (Dns.Name_rr_map.singleton name Dns.Rr_map.A (60l, Ipaddr.V4.Set.singleton ip), Dns.Name_rr_map.empty))
                 | None -> reply (`Rcode_error (Dns.Rcode.ServFail, Dns.Opcode.Query, None)))
             | _ -> reply (`Answer (Dns.Name_rr_map.empty, Dns.Name_rr_map.empty))))
    | _ -> None
  in
  let same q =
    now := !now +. 1.;
    let a = Term.dns_answer am ~client:Raw.cli_ip q in
    if a = library q then Some (a <> None) else None
  in
  let split = String.split_on_char '.' in
  let names =
    List.map split
      [ "www.example.com"; "wWw.eXample.cOm"; "x"; "localhost"; "1.0.0.127.in-addr.arpa"; "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        "www.duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"; "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczae.onion";
        "expyuzz4wqqyqhjn.onion"; "onion"; "a:b.example"; "nul\000.example"; "_dns.resolver.arpa" ]
    @ [ []; [ "dot.in.label"; "example" ]; List.init 34 (fun i -> string_of_int (i mod 10)); List.init 127 (fun _ -> "a"); List.init 128 (fun _ -> "a"); [ String.make 63 'l'; "example" ]; [ String.make 64 'l'; "example" ] ]
  in
  let types = [ 1; 2; 5; 6; 12; 15; 16; 28; 33; 43; 64; 65; 99; 255; 4242 ] in
  let opt = "\000\000\041\004\208\000\000\000\000\000\000" in
  let good = dns_wire [ "www"; "example"; "com" ] 1 in
  let asked =
    List.concat_map (fun n -> List.concat_map (fun ty -> [ dns_wire n ty; dns_wire ~flags:0x0120 ~ar:1 ~more:opt n ty ]) types) names
    @ List.map (fun flags -> dns_wire ~flags [ "www"; "example"; "com" ] 1) [ 0; 0x8100; 0x0300; 0x0103; 0x0900; 0x2100; 0x2900; 0x0130; 0x0500 ]
    @ List.init (String.length good) (fun n -> String.sub good 0 n)
  in
  (* any byte but the count of what is behind the question and the type,
     where the library is stricter: it reads them *)
  let changed _ =
    let b = Bytes.of_string good in
    for _ = 0 to T.Wire.random_int 2 do
      let at = T.Wire.random_int (String.length good - 2) in
      let at = if at = 10 || at = 11 then 4 else if at >= String.length good - 4 then at + 2 else at in
      Bytes.set b at (Char.chr (T.Wire.random_int 256))
    done;
    Bytes.to_string b
  in
  let results = List.map (fun q -> (q, same q)) (asked @ List.init 20000 changed) in
  let bad = List.filter (fun (_, r) -> r = None) results in
  let n v = List.length (List.filter (fun (_, r) -> r = Some v) results) in
  check "dns_same" (bad = [] && n true > 1000 && n false > 1000) "%d questions: %d answered as by the library, %d not a question for both, %d different%s"
    (List.length results) (n true) (n false) (List.length bad)
    (match bad with (q, _) :: _ -> ": " ^ String.escaped q | [] -> "")

(* An onion name whose key is none (no point of the curve) has a mapping
   now, as the check of the key is left to the connection: there it is
   refused on every path (through its address, a SOCKS name, a SOCKS
   request for its address), and nothing of an onion service's setup
   starts *)
let dns_onion_key () =
  let key = List.find (fun k -> T.Hs.Point.decode k = None) (List.init 64 (fun i -> String.make 32 (Char.chr i))) in
  let name = onion_of_key key ^ ".onion" in
  let tor, _ = mock_tor () in
  let t = Raw.create ~tor:(Lwt.return tor) () in
  Term.new_client t.ctx Raw.cli_ip;
  let address d = if String.length d >= 4 then Some (Ipaddr.V4.of_octets_exn (String.sub d (String.length d - 4) 4)) else None in
  let ask () = Option.bind (Term.dns_answer t.ctx.automap ~client:Raw.cli_ip (dns_wire [ onion_of_key key; "onion" ] 1)) address in
  let ip = ask () in
  let mapped = Option.bind ip (fun ip -> Term.Automap.lookup t.ctx.automap ~client:Raw.cli_ip ip) = Some name in
  (* the same name again with the client's rate used up *)
  for i = 1 to 400 do ignore (Term.Automap.map t.ctx.automap ~client:Raw.cli_ip (Printf.sprintf "n%d.example" i)) done;
  let again = ask () = ip in
  let sp = ref 47000 in
  let next () = incr sp; !sp in
  let socks dport req =
    t.dport <- dport;
    let c = conn t ~sport:(next ()) in
    send t c "\005\001\000";
    ignore (wait_for t c 2);
    send t c req;
    let d, _, _ = wait_for t c 12 in
    if String.length d >= 4 then Char.code d.[3] else -1
  in
  let by_name = socks 9050 (socks_req ~port:80 1 3 name) in
  let by_address = match ip with Some ip -> socks 9050 (socks_req ~port:80 1 1 (Ipaddr.V4.to_octets ip)) | None -> -1 in
  let resolved = socks 9050 (socks_req 0xF0 3 name) in
  let reset =
    match ip with
    | None -> false
    | Some ip ->
        t.dst <- ip;
        t.dport <- 80;
        let p = next () in
        ignore (Raw.handshake t ~sport:p);
        Raw.settle 0.3;
        Raw.any t p (fun o -> o.flags land Raw.rst <> 0)
  in
  let keys = tor_keys tor in
  check "dns_onion_key" (mapped && again && by_name > 0 && by_address > 0 && resolved = 0 && reset && keys = [] && Term.acceptable_host name = Ok name
     && T.Hs.parse_address name = Error "onion address key is not a curve point")
    "an onion name with a key that is no point: mapped %b, answered the same past the client's rate %b; SOCKS by name: reply %d, by address: reply %d, RESOLVE: reply %d (its address); the transparent connection reset %b; circuits asked for: %d"
    mapped again by_name by_address resolved reset (List.length keys)

(* ---------- the tor/ side of the growth audit (2026-12-18) ---------- *)

(* F2: the signature section of a consensus is read before anything in it
   is authenticated. A "directory-signature " line followed by 2 MB of
   spaces was split into 2 million empty strings (+77 MB on 96c8196); one
   object line of 8 MiB was copied whole and then appended to the
   signature buffer before its size was checked *)
let dir_sig_spaces () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let doc = "network-status-version 3 microdesc\nvalid-after 2026-12-18 10:00:00\ndirectory-signature " ^ String.make (2 lsl 20) ' ' ^ "\n" in
  r.serve <- (fun ~hop:_ _ -> Some doc);
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  let res = ref "" in
  let grown, _ =
    heap_growth (fun () ->
        res :=
          Lwt_main.run
            (Lwt.catch (fun () -> let* _ = T.Client.get_consensus_from c ~certs:[] in Lwt.return "accepted")
               (fun e -> Lwt.return (Printexc.to_string e))))
  in
  let res = !res in
  check "dir_sig_spaces" (grown < 8. && contains res "too long")
    "\"directory-signature \" and 2 MB of spaces served as the consensus: heap +%.1f MB (%s)" grown res

let dir_sig_longobj () =
  let text =
    "network-status-version 3 microdesc\nvalid-after 2026-12-18 10:00:00\ndirectory-signature sha256 " ^ String.make 40 'A' ^ " "
    ^ String.make 40 'B' ^ "\n-----BEGIN SIGNATURE-----\n" ^ String.make (8 lsl 20) 'Q' ^ "\n-----END SIGNATURE-----\n"
  in
  (* the text is made before: what reading it allocates *)
  Gc.full_major ();
  let a0 = Gc.allocated_bytes () in
  let res = try ignore (T.Netdoc.parse_consensus text); "accepted" with Failure m -> m | e -> Printexc.to_string e in
  let alloc = (Gc.allocated_bytes () -. a0) /. 1048576. in
  check "dir_sig_longobj" (alloc < 12. && res <> "accepted")
    "a signature object of one 8 MiB line: %.1f MB allocated while it was read (%s)" alloc res

(* F2: a VERSIONS cell's body (up to 65,535 bytes, before the relay is
   authenticated) was made into a list of every version it offers (24
   bytes of list a version: 786 KB) before the best one was picked *)
let versions_big () =
  let body = String.make 65534 '\000' in
  let cell = T.Cell.encode ~circid_len:2 { T.Cell.circ = 0l; cmd = T.Cell.versions; body } in
  let given = ref false in
  let flow =
    { T.Io.read = (fun () -> if !given then fst (Lwt.wait ()) else (given := true; Lwt.return (Some cell)));
      write = (fun _ -> Lwt.return_unit); close = (fun () -> Lwt.return_unit); abort = ignore; peer_cert_der = Some "x" }
  in
  let net = { Mock.net with T.Io.connect_tls = (fun _ _ -> Lwt.return (Ok flow)) } in
  Gc.full_major ();
  let a0 = Gc.allocated_bytes () in
  let r = Lwt_main.run (T.Channel.connect net ~addr:Ipaddr.V4.localhost ~port:9001 ~rsa_id:(String.make 20 'i') ()) in
  let alloc = Gc.allocated_bytes () -. a0 in
  let res = match r with Ok _ -> "a channel" | Error e -> e in
  (* reading the cell itself copies its 64 KB about four times (the read
     buffer, its contents, the body) *)
  check "versions_big" (alloc < 384. *. 1024. && contains res "no common link protocol")
    "a VERSIONS cell of 65,534 bytes offering no version we speak: %.0f KB allocated for the exchange (%s)" (alloc /. 1024.) res

(* F11: SENDMEs are sent for what was delivered, and owed only once
   written. The window used to be credited back as each SENDME was
   spawned (one Lwt.async each), so neither window could ever run out: an
   exit (or a last hop) flooding DATA, while a guard in league with it
   read our cells at a drip, piled up SENDMEs without end (one per 100
   cells for the circuit, per 50 for a stream). Now a SENDME is credited
   when it is encoded, at most the window's worth (10) are pending, the
   windows are enforced, and DATA on stream 0, or more DATA to streams
   that are not ours than they could still be owed, kills the circuit.
   What the client sent shows how many were pending: each one is written
   in the end, at one cell a second (at most 10 pending, and those written
   before the circuit is killed). *)
let sendme_unknown_flood () =
  let drip () = Mock.sleep 1. in
  (* the circuit: 20,000 DATA cells to a stream that was never opened *)
  let flow, r = Mock.mk_link ~gate:drip () in
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow)) in
  Mock.flood r ~circ:c.id ~stream:77 20_000;
  run_wait 400.;
  let why1 = Option.value ~default:"alive" c.dead in
  (* a stream that is read as fast as cells come, and an exit that sends
     past the stream's window *)
  let flow2, r2 = Mock.mk_link ~gate:drip () in
  let c2 = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow2)) in
  let s = Lwt_main.run (T.Circuit.begin_dir c2) in
  let rec drain n = Lwt.catch (fun () -> let* d = T.Circuit.read s in match d with Some _ -> drain (n + 1) | None -> Lwt.return n) (fun _ -> Lwt.return n) in
  let reader = drain 0 in
  Mock.flood r2 ~circ:c2.id ~stream:s.sid 20_000;
  run_wait 800.;
  let why2 = Option.value ~default:"alive" c2.dead in
  let read = match Lwt.state reader with Lwt.Return n -> n | _ -> -1 in
  check "sendme_unknown_flood"
    (r.circ_sendmes <= 20 && why1 <> "alive" && r2.circ_sendmes <= 20 && r2.stream_sendmes <= 20 && why2 <> "alive")
    "20,000 DATA cells to an unknown stream, our cells read one a second: %d circuit SENDMEs sent, circuit %s; 20,000 to an open stream read at once (%d cells read): %d circuit and %d stream SENDMEs sent, circuit %s"
    r.circ_sendmes why1 read r2.circ_sendmes r2.stream_sendmes why2

(* The honest side of F11: an exit that keeps to its windows, a download
   of 8 MB on three streams of one circuit (so the circuit window, 1000
   cells, is the one that runs out) through a 5 s stall of our writes. The
   SENDMEs owed pile up during the stall and go once it ends: killing a
   circuit past 10 pending (the first proposed rule) would have ended
   this one. Every circuit SENDME must carry the digest of its 100th
   cell. Then three streams closed unread, each with its 500 cells on the
   way: the circuit takes them, as they were owed. *)
let sendme_honest () =
  let stall_until = ref 0. in
  let gate () = let d = !stall_until -. Mock.now () in if d > 0. then Mock.sleep d else Lwt.return_unit in
  let flow, r = Mock.mk_link ~gate () in
  r.windowed <- true;
  let per = (8 lsl 20) / 3 in
  r.fill <- (per / 498) + 1;
  r.fill_end <- true;
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  (* the stall: 5 s from the first MB received *)
  let total = ref 0 and stalled = ref false in
  let rec drain s n =
    let* d = T.Circuit.read s in
    match d with
    | Some d ->
        total := !total + String.length d;
        if !total > 1 lsl 20 && not !stalled then (stalled := true; stall_until := Mock.now () +. 5.);
        drain s (n + String.length d)
    | None -> Lwt.return n
  in
  let open_one () = T.Client.connect t ~isolation:"h/1" ~host:"example.com" ~port:80 () in
  let t0 = Mock.now () in
  let got =
    Lwt_main.run
      (Lwt.pick
         [ Lwt_list.map_p (fun () -> Lwt.catch (fun () -> let* s = open_one () in drain s 0) (fun e -> prerr_endline (Printexc.to_string e); Lwt.return (-1))) [ (); (); () ];
           (let* () = Mock.sleep 120. in Lwt.return []) ])
  in
  let took = Mock.now () -. t0 in
  let circs = Hashtbl.fold (fun _ ps acc -> ps @ acc) t.pool [] in
  let circ = match circs with p :: _ -> Some p.T.Client.circ | [] -> None in
  let alive () = match circ with Some c -> T.Circuit.alive c | None -> false in
  let alive1 = alive () in
  (* streams closed with their 500 cells on the way *)
  r.windowed <- false;
  r.fill <- 500;
  r.fill_end <- false;
  let closed = Lwt_main.run (Lwt_list.map_s (fun () -> outcome (let* s = open_one () in T.Circuit.close s)) [ (); (); () ]) in
  run_wait 2.;
  let alive2 = alive () in
  r.fill <- 100;
  r.fill_end <- true;
  let after = Lwt_main.run (Lwt.pick [ outcome (let* s = open_one () in drain s 0); (let* () = Mock.sleep 60. in Lwt.return "no end") ]) in
  check "sendme_honest"
    (List.length got = 3 && List.for_all (fun n -> n = ((per / 498) + 1) * 498) got && List.length circs = 1 && alive1
    && r.sendme_bad = 0 && r.circ_sendmes >= 3 * ((per / 498) + 1) / 100 - 3 && alive2 && after = "ok")
    "8 MB on three streams of one circuit (%d circuits), a 5 s stall of our writes: %s bytes in %.0f s, circuit alive %b; %d circuit SENDMEs (%d with a wrong digest), %d stream SENDMEs; three streams closed with 500 cells each on the way (%s): circuit alive %b; another stream then: %s"
    (List.length circs) (String.concat "/" (List.map string_of_int got)) took alive1 r.circ_sendmes r.sendme_bad r.stream_sendmes
    (tally closed) alive2 after

(* TR07, measured once SENDMEs are counted (F11): what waits on a channel
   whose guard takes one cell a second, for 300 s, with four downloads on
   two circuits, four uploads of 1 MB, and an exit flooding a third
   circuit. Every writer waits for its own cell and SENDMEs are pending
   only while owed, so the waiters stay at a few per stream and circuit,
   far under the 1,024 a cap on the channel would have allowed: no cap *)
let drip_guard () =
  let flow, r = Mock.mk_link ~gate:(fun () -> Mock.sleep 1.) () in
  r.windowed <- true;
  r.fill <- 4000;
  r.fill_end <- true;
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let rec drain s = let* d = T.Circuit.read s in match d with Some _ -> drain s | None -> Lwt.return_unit in
  let peak = ref 0 in
  let rec sample () = peak := max !peak !T.Channel.sends_pending; let* () = Mock.sleep 0.5 in sample () in
  Lwt.async sample;
  let job iso i =
    Lwt.catch
      (fun () ->
        let* s = T.Client.connect t ~isolation:iso ~host:"example.com" ~port:(80 + i) () in
        if i mod 2 = 0 then drain s else T.Circuit.write s (String.make (1 lsl 20) 'u'))
      (fun _ -> Lwt.return_unit)
  in
  List.iter (fun i -> Lwt.async (fun () -> job (if i < 4 then "d/1" else "d/2") i)) (List.init 8 Fun.id);
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net (match t.guard_chan with Some c -> c | None -> assert false)) in
  Mock.flood r ~circ:c.id ~stream:9 5000;
  run_wait 300.;
  check "drip_guard" (!peak <= 200)
    "a guard that takes one cell a second for 300 s; four downloads, four uploads and a flooding exit: at most %d cells waited for the channel (%d circuit and %d stream SENDMEs written; the flooded circuit %s)"
    !peak r.circ_sendmes r.stream_sendmes (Option.value ~default:"alive" c.dead)

(* F14: work goes on after its waiter's deadline. An exit build is waited
   for 180 s (build_deadline); its retries caught everything, the
   waiter's cancel included (wait_or_die made it a Circuit_closed), so a
   retry started after the waiter had left, and the circuit it built went
   to nobody and stayed registered on the guard's channel. As the policy
   shapes it: each step answers just under its own deadline (wait_or_die's
   60 s), only the build's 180 s runs out. The first attempt's CREATE2 is
   answered at 25 s and its EXTEND2 by a DESTROY; the retry's three steps
   take 55 s each, so it would end at 190 s *)
let late_build () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let t = Compat.mk_client ~chan () in
  r.answer <-
    (fun ~create ~n ~hop:_ -> if create && n = 1 then `After 25. else if (not create) && n = 1 then `Destroy_after 0. else `After 55.);
  let circs0 = Hashtbl.length chan.circs in
  let p = outcome (T.Client.circuit_for t ~isolation:"late/1" ~port:443) in
  run_wait 179.;
  let c179 = r.creates in
  run_wait 6.;
  let at185 = (state p, t.building) in
  run_wait 215.;
  let c400 = r.creates and circs400 = Hashtbl.length chan.circs in
  check "late_build"
    (contains (fst at185) "Timeout" && c400 = c179 && snd at185 = 1 && circs400 = circs0 && t.building = 0 && t.waiting = 0)
    "a build whose retry ends at 190 s, waited for 180 s: at 185 s the waiter has %s and %d build slot is held; CREATE2s by 179 s: %d, by 400 s: %d; circuits on the guard's channel at 400 s: %d (before: %d); slots %d, waiting %d"
    (fst at185) (snd at185) c179 c400 circs400 circs0 t.building t.waiting

(* The same for an onion-service join (180 s, more while it solves a
   proof of work): the next HSDir, the next introduction point or a fresh
   descriptor came after the deadline, from catch-alls that took the
   cancel as one more failure. Eight HSDirs that answer at 50 s (their
   reads fail at 30-40 s, the idle guard), and, with a cached descriptor,
   introduction points whose EXTEND2 is answered by a DESTROY at 25 s
   (black-holed, under wait_or_die's 60 s) *)
let late_onion () =
  let pubkey = Result.get_ok (T.Hs.parse_address "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion") in
  (* HSDirs *)
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let gf = [ "Guard"; "Stable"; "V2Dir" ] in
  let relays =
    Array.of_list
      ((Mock.relay_rec 1 gf :: List.init 8 (fun i -> Mock.relay_rec (2 + i) [ "V2Dir"; "HSDir" ]))
      @ List.init 5 (fun i -> Mock.relay_rec (1000 + i) [ "Exit"; "V2Dir" ]))
  in
  let t = Compat.mk_client ~chan ~relays () in
  (* every one of the eight HSDirs asked, one after the other *)
  t.consensus <- { t.consensus with params = [ ("hsdir_n_replicas", 4) ] };
  r.dir_delay <- 50.;
  let t0 = Mock.now () in
  let p = outcome (T.Client.hs_circuit_for ~owner:"o" t ~isolation:"i" ~pubkey) in
  run_wait 600.;
  let dirs_late = count (fun at -> at > t0 +. 181.) r.dir_at and dirs = List.length r.dir_at in
  let res1 = state p and circs1 = Hashtbl.length chan.circs in
  (* introduction points *)
  let flow2, r2 = Mock.mk_link () in
  let chan2 = Compat.mk_chan flow2 in
  let t2 = Compat.mk_client ~chan:chan2 () in
  r2.answer <- (fun ~create ~n:_ ~hop -> if (not create) && hop = 2 then `Destroy_after 25. else `Now);
  let ip n =
    { T.Hs.lspecs = ""; ip = Ipaddr.V4.of_string_exn (Printf.sprintf "10.99.%d.1" n); port = 9001;
      rsa_id = Printf.sprintf "%020d" (9000 + n); ed_id = None; onion_key = Mock.b_pub; auth_key = String.make 32 (Char.chr (65 + n));
      enc_key = Mock.b_pub }
  in
  let desc = { T.Hs.intro_points = List.init 10 ip; single_onion = false; revision = 1L; pow = None } in
  Hashtbl.replace t2.hs_descs ("o\000" ^ pubkey)
    { T.Client.hd_tp = T.Hs.current_period t2.consensus; hd_desc = desc; hd_blinded = String.make 32 'b'; hd_at = Mock.now ();
      hd_failed = false; hd_pow_retry = 0. };
  let t0 = Mock.now () in
  let p2 = outcome (T.Client.hs_circuit_for ~owner:"o" t2 ~isolation:"i" ~pubkey) in
  run_wait 600.;
  let intros = List.filter (fun (_, create, hop) -> (not create) && hop = 2) r2.handshakes_at in
  let intros_late = count (fun (at, _, _) -> at > t0 +. 181.) intros in
  let res2 = state p2 and circs2 = Hashtbl.length chan2.circs in
  check "late_onion"
    (dirs_late = 0 && intros_late = 0 && circs1 = 0 && circs2 = 0 && t.building = 0 && t2.building = 0)
    "HSDirs answering at 50 s: %d fetches, %d of them begun after the 180 s deadline (%s; circuits left %d); introduction points failing at 25 s: %d tried, %d begun after it (%s; circuits left %d)"
    dirs dirs_late res1 circs1 (List.length intros) intros_late res2 circs2

(* TC18: a connection through an exit had no deadline of its own (three
   tries of 60 s each, after builds of up to 180 s), and went on when its
   client had gone (Term passes [gone]; only onion connections used it).
   Now 120 s in all (C tor's SocksTimeout), and the client going ends it
   at once: its stream slot is free, and nothing more is sent for it *)
let connect_deadline () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.on_begin <- (fun ~circ:_ ~n:_ -> `Silent);
  let p = outcome (T.Client.connect t ~owner:"q" ~isolation:"c/1" ~host:"example.com" ~port:443 ()) in
  run_wait 121.;
  let at121 = state p and b121 = r.begins and streams121 = T.Client.n_streams t in
  run_wait 200.;
  let b_after = r.begins - b121 in
  (* the client goes *)
  let flow2, r2 = Mock.mk_link () in
  let t2 = Compat.mk_client ~chan:(Compat.mk_chan flow2) () in
  r2.on_begin <- (fun ~circ:_ ~n:_ -> `Silent);
  let gone, go = Lwt.wait () in
  let p2 = outcome (T.Client.connect t2 ~owner:"q" ~isolation:"c/2" ~host:"example.com" ~port:443 ~gone ()) in
  run_wait 5.;
  Lwt.wakeup go ();
  run_wait 1.;
  let at6 = state p2 and streams6 = T.Client.n_streams t2 and b6 = r2.begins in
  run_wait 300.;
  let b2_after = r2.begins - b6 in
  check "connect_deadline"
    (at121 <> "STILL PENDING" && streams121 = 0 && b_after = 0 && at6 <> "STILL PENDING" && streams6 = 0 && b2_after = 0)
    "an exit that never answers BEGIN: at 121 s the connect has %s (%d BEGINs, %d stream slots held), %d BEGINs after; the client gone at 5 s: at 6 s %s, %d slots held, %d BEGINs after"
    at121 b121 streams121 b_after at6 streams6 b2_after

(* TR10: what streams hold for their readers is charged by the payload's
   length alone, so 500 cells of one byte counted 500 bytes, when each
   holds about 48 more (the string's header and padding, its queue cell):
   now len + 48 a cell *)
let queue_tiny_cells () =
  let flow, r = Mock.mk_link () in
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow)) in
  let s = Lwt_main.run (T.Circuit.begin_dir c) in
  let q0 = !T.Circuit.queued_total in
  Mock.flood ~data:"x" r ~circ:c.id ~stream:s.sid 500;
  run_wait 1.;
  let counted = !T.Circuit.queued_total - q0 in
  check "queue_tiny_cells" (Queue.length s.data = 500 && counted >= 24_000 && s.queued = counted)
    "500 DATA cells of one byte nobody reads: %d cells held, counted %d bytes (the stream: %d)" (Queue.length s.data) counted s.queued

(* TR15: a circuit was registered on its channel when it was made, before
   its first handshake step: a key that made the handshake's first step
   raise left it registered for ever (only steps kill their circuit) *)
let make_raises () =
  let flow, _ = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let n0 = Hashtbl.length chan.circs in
  let try_ f = Lwt_main.run (Lwt.catch (fun () -> Lwt.map (fun _ -> "ok") (f ())) (fun e -> Lwt.return (Printexc.to_string e))) in
  let r1 = try_ (fun () -> T.Circuit.create Mock.net chan ~rsa_id:(String.make 20 'i') ~ntor_key:"short") in
  let r2 = try_ (fun () -> T.Circuit.create Mock.net chan ~rsa_id:"short" ~ntor_key:(String.make 32 'k')) in
  let n = Hashtbl.length chan.circs in
  check "make_raises" (r1 <> "ok" && r2 <> "ok" && n = n0)
    "two circuits whose ntor keys are malformed: %s; %s; circuits registered on the channel: %d (before: %d)" r1 r2 n n0

(* TC06: the ports an exit refused, kept with its circuit so the retry
   gets another one, were prepended with no dedup and no cap; a circuit
   kept fresh took one more for each port its exit refused. Now each once,
   at most 8, and at 8 the circuit takes no new stream *)
let refused_cap () =
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  (* the first circuit is built; every build after it fails at once *)
  r.answer <- (fun ~create ~n ~hop:_ -> if create && n > 1 then `Destroy_after 0. else `Now);
  r.on_begin <- (fun ~circ:_ ~n:_ -> `End 4 (* EXITPOLICY *));
  let conn port = outcome (T.Client.connect t ~isolation:"r/1" ~host:"example.com" ~port ()) in
  ignore (Lwt_main.run (conn 999));
  (* two at once to one port: both on the same circuit *)
  let rs2 = Lwt_main.run (Lwt.all [ conn 2000; conn 2000 ]) in
  let rs = Lwt_main.run (Lwt_list.map_s conn (List.init 20 (fun i -> 1000 + i))) in
  let p = match Hashtbl.find_opt t.pool "r/1" with Some (p :: _) -> Some p | _ -> None in
  let refused = match p with Some p -> p.refused | None -> [] in
  let dup = List.length refused <> List.length (List.sort_uniq compare refused) in
  let fresh = match p with Some p -> T.Client.fresh t p | None -> true in
  check "refused_cap" (p <> None && List.length refused <= 8 && (not dup) && not fresh)
    "an exit that refuses every port, 20 ports one after the other and one twice at once (%s; %s): %d ports kept with its circuit (duplicates: %b), circuit still taking streams: %b"
    (tally rs) (tally rs2) (List.length refused) dup fresh

(* TC07: channels to a guard we left while it worked were kept until no
   circuit was left on them, with no cap and no age limit: at most 2 now,
   and none past 2 hours *)
let retired_cap () =
  let relays = Mock.relays ~guards:4 () in
  let chan_with_circ () =
    let flow, _ = Mock.mk_link () in
    let c = Compat.mk_chan flow in
    T.Channel.register c 1l (fun _ -> ());
    c
  in
  let t = Compat.mk_client ~chan:(chan_with_circ ()) ~relays () in
  let chans = List.init 5 (fun _ -> chan_with_circ ()) in
  List.iteri
    (fun i c -> Lwt_main.run (T.Client.switch_guard ~retire:true t relays.(1 + (i mod 4)) ~chan:(Some c)))
    chans;
  let n5 = List.length t.retired in
  let first = match t.guard_chan with Some _ -> true | None -> false in
  run_wait 7300.;
  T.Client.sweep t;
  let n2h = List.length t.retired in
  check "retired_cap" (n5 <= 2 && n2h = 0 && first)
    "five guards left while they worked, each channel with a circuit on it: %d channels kept; 2 hours later: %d" n5 n2h

(* TC12/TR14: an onion-service descriptor fetch kept up to the consensus's
   HSV3MaxDescriptorSize (clamped only to 2^31 - 1) or 16 MB of the body:
   now at most 128 KB, whatever the consensus says *)
let hsdesc_param_clamp () =
  let pubkey = Result.get_ok (T.Hs.parse_address "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion") in
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let gf = [ "Guard"; "Stable"; "V2Dir" ] in
  let relays =
    Array.of_list
      ((Mock.relay_rec 1 gf :: List.init 4 (fun i -> Mock.relay_rec (2 + i) [ "V2Dir"; "HSDir" ]))
      @ List.init 5 (fun i -> Mock.relay_rec (1000 + i) [ "Exit"; "V2Dir" ]))
  in
  let t = Compat.mk_client ~chan ~relays () in
  t.consensus <- { t.consensus with params = [ ("HSV3MaxDescriptorSize", 0x7fff_ffff); ("hsdir_n_replicas", 1); ("hsdir_spread_fetch", 1) ] };
  let max_d = T.Hs.max_descriptor t.consensus in
  r.serve <- (fun ~hop:_ _ -> Some (String.make (1 lsl 20) 'd'));
  let longest = ref 0 in
  let res =
    Lwt_main.run (outcome (T.Client.fetch_hs_descriptor ~on_body:(fun _ b -> longest := max !longest (String.length b)) t ~pubkey))
  in
  check "hsdesc_param_clamp" (max_d <= 128 * 1024 && !longest <= 128 * 1024)
    "HSV3MaxDescriptorSize 2^31 - 1 in the consensus: descriptors up to %d bytes; an HSDir serving 1 MB without a NUL: %d bytes kept (%s)"
    max_d !longest res

(* TC08: admission to the joined circuits counts those held, not the
   setups under way, and a joined circuit was added with no second look:
   one client's setups that all ended together held more than its share.
   Now hs_hold checks again: past a cap the oldest idle one goes (none
   joined within hs_evict_grace: its caller is about to open its first
   stream), and if none is idle the new one is not kept *)
let hs_circs_insert () =
  let flow, _ = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let t = Compat.mk_client ~chan () in
  let circ () = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  let held o = Hashtbl.fold (fun _ l acc -> acc + List.length (List.filter (fun (_, _, o') -> o' = o) l)) t.hs_circs 0 in
  let cap = T.Client.max_hs_circuits_per_client in
  (* the client's share, each in use (a stream on it) *)
  let busy = List.init cap (fun i -> let c = circ () in ignore (T.Client.hs_hold t ~key:(Printf.sprintf "k%d" i) ~owner:"o" c); ignore (Lwt_main.run (T.Circuit.begin_dir c)); c) in
  (* four more setups of the same client end *)
  let extra = List.init 4 (fun i -> let c = circ () in (c, T.Client.hs_hold t ~key:(Printf.sprintf "x%d" i) ~owner:"o" c)) in
  let kept_busy = held "o" and extra_kept = count snd extra in
  (* its circuits idle again, joined a moment ago: none is taken *)
  List.iter (fun c -> Hashtbl.iter (fun _ s -> T.Circuit.queue_clear s) c.T.Circuit.streams; Hashtbl.reset c.T.Circuit.streams) busy;
  let young = T.Client.hs_hold t ~key:"z" ~owner:"o" (circ ()) in
  let young_alive = count T.Circuit.alive busy in
  (* past the grace: one more replaces the oldest *)
  run_wait (T.Client.hs_evict_grace +. 1.);
  let one = T.Client.hs_hold t ~key:"y" ~owner:"o" (circ ()) in
  run_wait 0.5;
  let first_alive = T.Circuit.alive (List.hd busy) in
  check "hs_circs_insert" (kept_busy <= cap && extra_kept = 0 && (not young) && young_alive = cap && one && held "o" <= cap && not first_alive)
    "a client's %d joined circuits in use, four more setups end: %d held (%d of the four kept); all idle, joined a moment ago, one more: kept %b (%d of them still open); %.0f s later one more: kept %b, %d held, the oldest closed %b"
    cap kept_busy extra_kept young young_alive (T.Client.hs_evict_grace +. 1.) one (held "o") (not first_alive)

(* TC10: the authority certificates a fetch brought (up to 16 a reply)
   were all kept, a repeated one as often as it came, before those held:
   now each signing key once, and at most two for each authority *)
let certs_dedupe () =
  let key () = T.Crypto.Rsa.of_pub (Mirage_crypto_pk.Rsa.pub_of_priv (Mirage_crypto_pk.Rsa.generate ~bits:512 ())) in
  let ident = key () in
  let cert fp expires = { T.Netdoc.fingerprint = fp; identity_key = ident; signing_key = key (); expires; text = "" } in
  let a1 = cert "AAAA" 100. and a2 = cert "AAAA" 200. and a3 = cert "AAAA" 300. and b1 = cert "BBBB" 100. in
  (* held: two of the first authority, one expiring later than any
     fetched: what was fetched (for a signature naming it) is kept first *)
  let a4 = cert "AAAA" 999. in
  let fresh = List.init 16 (fun _ -> a3) @ [ a2 ] and old = [ a1; a4; b1 ] in
  let kept = T.Client.merge_certs ~fresh old in
  let per fp = count (fun (c : T.Netdoc.authority_cert) -> c.fingerprint = fp) kept in
  let digests = List.map (fun (c : T.Netdoc.authority_cert) -> T.Client.signing_digest c) kept in
  let dup = List.length digests <> List.length (List.sort_uniq compare digests) in
  check "certs_dedupe" (per "AAAA" <= 2 && per "BBBB" = 1 && (not dup) && List.exists (fun c -> c == a3) kept && List.exists (fun c -> c == a2) kept)
    "a fetch brought one certificate 16 times and another of the same authority, which had two held (one expiring later), and another authority one: %d kept (%d of the first authority, both fetched: %b; repeats: %b)"
    (List.length kept) (per "AAAA") (List.exists (fun c -> c == a3) kept && List.exists (fun c -> c == a2) kept) dup

(* F12: microdescriptors' family lines. A family member was a list cell
   (24 bytes) and an interned string a token, nicknames kept though only
   $-fingerprints are ever matched: 500 microdescriptors of one operator,
   each listing the family's 370 relays (as the largest June families
   did; the network serves one line to all of them, in any order), held
   about 4.4 MB. Now the family is one string of sorted 20-byte ids
   shared by every line that lists the same set *)
let md_family_heavy () =
  let b64 s = Base64.encode_string ~pad:false s in
  let ids = Array.init 370 (fun i -> "$" ^ T.Wire.hex (T.Crypto.sha1 ("fam" ^ string_of_int i))) in
  let md i =
    (* each line in its own order, with two nicknames *)
    let l = Array.copy ids in
    let n = Array.length l in
    for k = n - 1 downto 1 do let j = (i * 7919 + k * 104729) mod (k + 1) in let x = l.(k) in l.(k) <- l.(j); l.(j) <- x done;
    Printf.sprintf "onion-key\nntor-onion-key %s\nid ed25519 %s\np accept 80,443\nfamily nick%d %s othernick\n"
      (b64 (T.Crypto.sha256 ("n" ^ string_of_int i))) (b64 (T.Crypto.sha256 ("e" ^ string_of_int i))) i (String.concat " " (Array.to_list l))
  in
  let text = String.concat "" (List.init 500 md) in
  let mds = T.Netdoc.parse_microdescs text in
  let bytes = Obj.reachable_words (Obj.repr mds) * 8 in
  (* the relays the family names are related by it, both ways *)
  let relay i = { (Mock.relay_rec 1 []) with T.Netdoc.rsa_id = T.Crypto.sha1 ("fam" ^ string_of_int i) } in
  let m0 = List.nth mds 0 and m1 = List.nth mds 1 in
  let related = T.Client.related m0 (relay 1) m1 (relay 2) && not (T.Client.related m0 (relay 1) m1 (Mock.relay_rec 3 [])) in
  check "md_family_heavy" (List.length mds = 500 && bytes < 2 lsl 20 && related)
    "500 microdescriptors each listing the same 370-relay family (in its own order, with nicknames): %d parsed, %d KB held; related as listed: %b"
    (List.length mds) (bytes / 1024) related

(* TR09: a reply that repeats one microdescriptor we asked for: each copy
   was parsed (and kept until the table took one) *)
let md_repeat () =
  let text = String.concat "" (List.init 100 (fun _ -> Mock.md_text 7)) in
  let d = T.Crypto.sha256 (Mock.md_text 7) in
  Gc.full_major ();
  let a0 = Gc.allocated_bytes () in
  let one = T.Netdoc.parse_microdescs ~wanted:(fun x -> x = d) (Mock.md_text 7) in
  let a1 = Gc.allocated_bytes () in
  let many = T.Netdoc.parse_microdescs ~wanted:(fun x -> x = d) text in
  let a2 = Gc.allocated_bytes () in
  let per1 = a1 -. a0 and per100 = a2 -. a1 in
  check "md_repeat" (List.length one = 1 && List.length many = 1 && per100 < 20. *. per1)
    "one wanted microdescriptor 100 times in a reply: %d parsed (one copy: %d); %.0f KB allocated, %.0f KB for one copy"
    (List.length many) (List.length one) (per100 /. 1024.) (per1 /. 1024.)

(* F12: batches of microdescriptors were 500 whatever their size; a batch
   whose reply passed max_md_batch (2 MiB) failed, and the same batch was
   asked for again, and failed again, every round. 500 of 4.7 KB each:
   now batches are sized by the bytes expected, and one too large is
   split *)
let md_batch_bytes () =
  let b64 s = Base64.encode_string ~pad:false s in
  let fam = String.concat " " (List.init 110 (fun i -> "$" ^ T.Wire.hex (T.Crypto.sha1 ("big" ^ string_of_int i)))) in
  let big i (r : T.Netdoc.relay) =
    let text =
      Printf.sprintf "onion-key\nntor-onion-key %s\nid ed25519 %s\np accept 1-65535\nfamily %s\n" (b64 Mock.b_pub)
        (b64 (T.Crypto.sha256 ("big" ^ string_of_int i))) fam
    in
    let digest = T.Crypto.sha256 text in
    Hashtbl.replace Mock.md_texts digest text;
    { r with T.Netdoc.md_digest = digest }
  in
  let relays = Mock.relays ~middles:499 () in
  let relays = Array.mapi (fun i r -> if i = 0 then r else big i r) relays in
  let flow, r = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) ~relays ~have:(fun x -> x == relays.(0)) () in
  r.serve <- (fun ~hop:_ p -> Mock.serve_mds p);
  Lwt_main.run (T.Client.update_mds t);
  let held = Hashtbl.length t.mds and want = Array.length relays in
  check "md_batch_bytes" (held = want)
    "%d microdescriptors of about 4.7 KB to fetch (%d KB in all, max_md_batch %d KB): %d held after one round (%d requests)"
    (want - 1) ((want - 1) * 4700 / 1024) (T.Client.max_md_batch / 1024) held (List.length r.dir_requests)

(* Over the directory's budget, microdescriptors are still
   all taken (refusing new ones would bias paths toward the relays whose
   came first): an alarm, a log line and a count for the memory line *)
let dir_alarm () =
  let flow, r = Mock.mk_link () in
  let relays = Mock.relays ~middles:200 () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) ~relays ~have:(fun x -> x == relays.(0)) () in
  r.serve <- (fun ~hop:_ p -> Mock.serve_mds p);
  T.Client.dir_budget := 20_000;
  let a0 = !T.Client.dir_alarms in
  Lwt_main.run (T.Client.update_mds t);
  let held = Hashtbl.length t.mds and est = T.Client.dir_bytes t in
  check "dir_alarm" (held = Array.length relays && !T.Client.dir_alarms > a0)
    "a directory budget of 20 KB, %d relays: %d microdescriptors held, about %d KB estimated, %d alarms"
    (Array.length relays) held (est / 1024) (!T.Client.dir_alarms - a0)

(* F11's two other kills: DATA on stream 0 (it was dropped), and an exit
   past the circuit's window: three open streams that 400 cells each take
   (each stream's window allows them) while none of our SENDMEs is
   written. The circuit was credited as each SENDME was spawned, so the
   1,001st cell went through *)
let sendme_window () =
  let flow, r = Mock.mk_link () in
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow)) in
  Mock.flood r ~circ:c.id ~stream:0 1;
  run_wait 0.5;
  let why0 = Option.value ~default:"alive" c.dead in
  let stall = ref false in
  let flow2, r2 = Mock.mk_link ~stall () in
  let c2 = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow2)) in
  let ss = List.init 3 (fun _ -> Lwt_main.run (T.Circuit.begin_dir c2)) in
  stall := true;
  List.iter (fun (s : T.Circuit.stream) -> Mock.flood r2 ~circ:c2.id ~stream:s.sid 400) ss;
  run_wait 1.;
  let why = Option.value ~default:"alive" c2.dead in
  check "sendme_window" (contains why0 "stream 0" && contains why "circuit deliver window")
    "one DATA cell on stream 0: circuit %s; 1,200 cells on three streams with our SENDMEs held back: circuit %s" why0 why

(* A family of more than 512 ids makes its relay unusable; its
   microdescriptor is kept (not fetched again), and paths skip it *)
let md_crowded () =
  let b64 s = Base64.encode_string ~pad:false s in
  let md n =
    Printf.sprintf "onion-key\nntor-onion-key %s\nid ed25519 %s\np accept 80\nfamily %s\n" (b64 Mock.b_pub)
      (b64 (T.Crypto.sha256 (string_of_int n)))
      (String.concat " " (List.init n (fun i -> "$" ^ T.Wire.hex (T.Crypto.sha1 ("c" ^ string_of_int i)))))
  in
  let one n = match T.Netdoc.parse_microdescs (md n) with [ m ] -> Some m | _ -> None in
  let m512 = one 512 and m513 = one 513 in
  let t = Compat.mk_client () in
  let r = t.consensus.relays.(3) in
  (match m513 with Some m -> Hashtbl.replace t.mds r.md_digest m | None -> ());
  let skipped = T.Client.no_md t r in
  let show = function Some (m : T.Netdoc.microdesc) -> Printf.sprintf "kept, %d ids, crowded %b" (String.length m.family / 20) m.crowded | None -> "not kept" in
  check "md_crowded"
    ((match m512 with Some m -> (not m.crowded) && String.length m.family = 512 * 20 | None -> false)
    && (match m513 with Some m -> m.crowded | None -> false) && skipped)
    "a family of 512 ids: %s; of 513: %s, its relay skipped by paths: %b" (show m512) (show m513) skipped

(* The table that shares families keeps what it took until it starts
   again: families of up to 10 KB, where the members it shared before
   were short strings. 300 distinct families of 512 ids (3 MB) leave at
   most 2 MB in it (what microdescriptors hold stays theirs) *)
let md_families_table () =
  let b64 s = Base64.encode_string ~pad:false s in
  let md k =
    Printf.sprintf "onion-key\nntor-onion-key %s\nid ed25519 %s\np accept 80\nfamily %s\n" (b64 Mock.b_pub)
      (b64 (T.Crypto.sha256 ("t" ^ string_of_int k)))
      (String.concat " " (List.init 512 (fun i -> "$" ^ T.Wire.hex (T.Crypto.sha1 (Printf.sprintf "f%d/%d" k i)))))
  in
  let mds = List.concat_map (fun k -> T.Netdoc.parse_microdescs (md k)) (List.init 300 Fun.id) in
  let table = Hashtbl.fold (fun k _ a -> a + String.length k) T.Netdoc.families 0 in
  check "md_families_table" (List.length mds = 300 && table <= (2 lsl 20) + (20 * 512))
    "300 microdescriptors, each its own family of 512 ids: %d parsed; the families' table holds %d KB" (List.length mds) (table / 1024)

(* the process's resident set, and its high-water mark since [vm_reset]
   (Linux: clear_refs 5 starts the mark again from now) *)
let vm_status key =
  let ic = open_in "/proc/self/status" in
  let rec go () =
    match input_line ic with
    | l when String.starts_with ~prefix:key l ->
        close_in ic;
        Scanf.sscanf (String.sub l (String.length key) (String.length l - String.length key)) " %d" (fun kb -> float_of_int kb /. 1024.)
    | _ -> go ()
    | exception End_of_file -> close_in ic; 0.
  in
  go ()

let vm_reset () = try Out_channel.with_open_bin "/proc/self/clear_refs" (fun oc -> output_string oc "5") with _ -> ()

(* A consensus of [n] relays as the network has them (as mem_netdoc's),
   made in a file and read whole into a string of its exact size, so that
   making it leaves no peak behind *)
let consensus_text n =
  let b64 s = Base64.encode_string ~pad:false s in
  let flagsets = Array.init 40 (fun i ->
      String.concat " " (List.filteri (fun j _ -> (i lsr (j mod 7)) land 1 = 1 || j < 3)
        [ "Fast"; "Running"; "Valid"; "Guard"; "HSDir"; "Stable"; "V2Dir"; "Exit"; "StaleDesc" ])) in
  let file = Filename.temp_file "consensus" ".txt" in
  Out_channel.with_open_bin file (fun oc ->
      output_string oc "network-status-version 3 microdesc\nvalid-after 2026-12-17 10:00:00\nfresh-until 2026-12-17 11:00:00\nvalid-until 2026-12-17 13:00:00\n";
      for i = 0 to n - 1 do
        Printf.fprintf oc "r relay%d %s 2026-12-17 09:00:00 %d.%d.%d.%d 9001 0\nm %s\ns %s\nv Tor 0.4.8.21\npr Conflux=1 Cons=1-2 Desc=1-2 DirCache=2 FlowCtrl=1-2 HSDir=2 HSIntro=4-5 HSRend=1-2 Link=1-5 LinkAuth=1,3 Microdesc=1-2 Padding=2 Relay=1-4\nw Bandwidth=%d\n"
          i (b64 (T.Crypto.sha1 (string_of_int i))) (1 + i mod 200) (i / 200 mod 256) (i mod 256) (1 + i mod 250)
          (b64 (T.Crypto.sha256 (string_of_int i))) flagsets.(i mod 40) (i * 7)
      done;
      output_string oc
        ("directory-footer\ndirectory-signature sha256 " ^ String.make 40 'A' ^ " " ^ String.make 40 'B'
       ^ "\n-----BEGIN SIGNATURE-----\n" ^ Base64.encode_string (String.make 256 's') ^ "\n-----END SIGNATURE-----\n"));
  let text = In_channel.with_open_bin file (fun ic -> really_input_string ic (Int64.to_int (In_channel.length ic))) in
  Sys.remove file;
  text

(* F13: the consensus refresh is the largest burst of allocation: the
   reply was kept as a list of cell-sized pieces and then joined (two
   copies of the text at once), then parsed beside the consensus held;
   later read into one buffer and parsed in place once verified (the
   buffer, an eighth more than the text, held through the parse). Now it
   is parsed as it arrives: the text is never held. What a refresh takes
   beyond what was held before it, by the process's high-water mark: the
   reply fetched (as get_consensus_from does) from an exit that keeps to
   the stream window, parsed, with the old consensus held (the
   signatures are not checked: no authority signs a mock), under the
   unikernel's GC pacing (Membudget at 96 MB: space_overhead 40). Moving
   6,600 cells through the mock network (its encryption, the cells, the
   decryption) costs about as much again in garbage whatever is done
   with them: that floor is measured in a process of its own, the same
   reply read and dropped, and what the refresh takes above it is
   compared with the text: the new parse alone (the buffer and the parse
   measured 1.4 times the text; the pieces and their join made it 2.1) *)
(* The consensus is parsed as it arrives, before its signatures are
   checked: a refresh that fails anywhere (the reply cut short, a
   malformed relay line, no good signature) leaves the consensus held as
   it was, the very value, and its certificates *)
let refresh_keeps_old () =
  let text = consensus_text 2000 in
  let cut = String.sub text 0 (String.length text / 2) in
  let bad_ip =
    let k = " 1.0.0.1 9001" in
    match T.Netdoc.find_after text ~from:0 k with
    | Some e -> String.sub text 0 (e - String.length k) ^ " 1.0.0.999 9001" ^ String.sub text e (String.length text - e)
    | None -> text
  in
  let try_with doc =
    let flow, r = Mock.mk_link () in
    let t = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
    let held = t.consensus and certs = t.certs in
    r.serve <- (fun ~hop:_ p -> if contains p "consensus" then Some doc else Mock.serve_mds p);
    let res = Lwt_main.run (T.Client.refresh_result t) in
    (res = `Failed && t.consensus == held && t.certs == certs, match res with `Failed -> "failed" | `Same -> "same" | `Newer -> "newer")
  in
  let cases = [ ("cut in half", cut); ("a relay's address malformed", bad_ip); ("whole but unsigned", text) ] in
  let rs = List.map (fun (n, d) -> (n, try_with d)) cases in
  check "refresh_keeps_old" (bad_ip <> text && List.for_all (fun (_, (ok, _)) -> ok) rs)
    "refreshes served a consensus %s: the one held kept"
    (String.concat ", " (List.map (fun (n, (ok, r)) -> Printf.sprintf "%s (%s%s)" n r (if ok then "" else ", REPLACED")) rs))

(* The boot options as the unikernel's terms parse them: --pow-min-effort
   and --uplink-tx-gso without a value and twice never an error (exit 64
   at boot: before, a bare one stopped the unikernel) *)
let bootopts () =
  let quiet = Format.make_formatter (fun _ _ _ -> ()) ignore in
  let parse term argv =
    match Cmdliner.Cmd.eval_value ~help:quiet ~err:quiet ~argv:(Array.of_list ("unikernel" :: argv)) (Cmdliner.Cmd.v (Cmdliner.Cmd.info "unikernel") term) with
    | Ok (`Ok v) -> Ok v
    | _ -> Error "refused"
  in
  let guard = Cmdliner.Arg.(value & opt (some string) None (info [ "guard" ])) in
  let all = Cmdliner.Term.(const (fun g p u -> (g, p, u)) $ guard $ Bootopts.pow_min_effort $ Bootopts.uplink_tx_gso) in
  let cases =
    [ ([], Ok (None, None, None)); ([ "--pow-min-effort=20" ], Ok (None, Some "20", None)); ([ "--pow-min-effort" ], Ok (None, Some "", None));
      ([ "--pow-min-effort=1"; "--pow-min-effort=20" ], Ok (None, Some "20", None)); ([ "--pow-min-effort"; "20" ], Ok (None, Some "20", None));
      ([ "--pow-min"; "20" ], Ok (None, Some "20", None)); ([ "--guard=A"; "--pow-min-effort=junk" ], Ok (Some "A", Some "junk", None));
      ([ "--uplink-tx-gso=on" ], Ok (None, None, Some "on")); ([ "--uplink-tx-gso" ], Ok (None, None, Some ""));
      ([ "--uplink-tx-gso=on"; "--uplink-tx-gso=off" ], Ok (None, None, Some "off")); ([ "--uplink-tx-gso"; "on" ], Ok (None, None, Some "on"));
      ([ "--guard=A"; "--uplink-tx-gso=on"; "--pow-min-effort=20" ], Ok (Some "A", Some "20", Some "on")) ]
  in
  (* what Cmdliner still refuses at boot: a stray word, a misspelled option, --guard twice, --help *)
  let refused =
    [ [ "--pow-min-effort"; "20"; "stray" ]; [ "--pow-min-efort=5" ]; [ "--uplink-tso=on" ]; [ "--guard=A"; "--guard=B" ]; [ "--help=plain" ] ]
  in
  let bad = List.filter (fun (argv, want) -> parse all argv <> want) cases in
  let taken = List.filter (fun argv -> parse all argv <> Error "refused") refused in
  let bare = T.Client.pow_min_effort_of_arg (Some "") in
  (* --guards beside --guard, of which it is no abbreviation *)
  let both = Cmdliner.Term.(const (fun g l -> (g, l)) $ guard $ Bootopts.guards) in
  let bad =
    bad
    @ List.filter_map
        (fun (argv, want) -> if parse both argv = want then None else Some (argv, Error "guards"))
        [ ([ "--guard=A"; "--guards=B,C" ], Ok (Some "A", Some "B,C")); ([ "--guards=B" ], Ok (None, Some "B")); ([ "--guard=A" ], Ok (Some "A", None));
          ([ "--guards" ], Ok (None, Some "")); ([ "--guards=B"; "--guards=C" ], Ok (None, Some "C")) ]
  in
  check "bootopts" (bad = [] && taken = [] && fst bare = 0 && snd bare <> None)
    "%d argument vectors parsed as expected (bare, twice: the last counts; a space before the value; a prefix of the name)%s; %d refused as at boot%s; --pow-min-effort bare: %d, %s"
    (List.length cases - List.length bad) (if bad = [] then "" else "; wrong: " ^ String.concat " | " (List.map (fun (a, _) -> String.concat " " a) bad))
    (List.length refused - List.length taken) (if taken = [] then "" else "; taken: " ^ String.concat " | " (List.map (String.concat " ") taken))
    (fst bare) (Option.value ~default:"no warning" (snd bare))

(* --uplink-tx-gso's values: only on (in any case, spaces around it) turns
   aggregated sends on; unset and off say nothing; anything else is off,
   with one warning that never repeats it *)
let uplink_tx_gso_arg () =
  let a o = try Ok (Bootopts.uplink_tx_gso_of_arg o) with e -> Error (Printexc.to_string e) in
  let ignoring = "uplink: ignoring the option uplink-tx-gso, expected on or off; TCP goes out a frame for each MSS, as without it" in
  let good = [ (None, false); (Some "off", false); (Some "OFF", false); (Some "on", true); (Some "On", true); (Some " on ", true) ] in
  let junk = [ ""; "1"; "true"; "yes"; "onn"; "on off"; "of"; "0"; "<b>on</b>"; "1\027[31mX" ] in
  let good_bad = List.filter (fun (o, want) -> a o <> Ok (want, None)) good in
  let junk_bad = List.filter (fun s -> a (Some s) <> Ok (false, Some ignoring)) junk in
  let show o = match o with None -> "unset" | Some s -> Printf.sprintf "%S" s in
  check "uplink_tx_gso_arg" (good_bad = [] && junk_bad = [])
    "unset and off: off, nothing said; on: on; %d other values: off, each with the same warning; wrong: %s" (List.length junk)
    (match List.map (fun (o, _) -> show o) good_bad @ List.map (fun s -> show (Some s)) junk_bad with [] -> "none" | l -> String.concat " " l)

let refresh_floor = "REFRESH_FLOOR"

let refresh_peak () =
  let poll = Memshim.policy ~arena:(88 lsl 20) ~used:(fun () -> (Gc.quick_stat ()).heap_words * 8) in
  poll ();
  let floor_run = Sys.getenv_opt refresh_floor = Some "1" in
  let text = consensus_text 10_000 in
  let len = String.length text in
  let flow, r = Mock.mk_link () in
  r.windowed <- true;
  r.serve <- (fun ~hop:_ _ -> Some text);
  let old = T.Netdoc.parse_consensus text in
  let c = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow)) in
  Gc.compact ();
  vm_reset ();
  let base = vm_status "VmRSS:" in
  let got =
    Lwt_main.run
      (if floor_run then begin
         (* the same reply, read and dropped *)
         let* s = T.Circuit.begin_dir c in
         let* () = T.Circuit.write s "GET /tor/status-vote/current/consensus-microdesc HTTP/1.0\r\n\r\n" in
         let rec drain n = let* d = T.Circuit.read s in match d with Some d -> drain (n + String.length d) | None -> Lwt.return n in
         let* n = drain 0 in
         Lwt.return (n, 0)
       end
       else
         let* cons, _ = T.Client.fetch_consensus c in
         Lwt.return (len, Array.length cons.relays))
  in
  let peak = vm_status "VmHWM:" -. base in
  ignore (Sys.opaque_identity old);
  if floor_run then Printf.printf "floor %f %d\n%!" peak (fst got)
  else begin
    let mb = float_of_int len /. 1048576. in
    let cmd = Printf.sprintf "%s=1 REGRESS_CHILD=1 %s refresh_peak" refresh_floor (Filename.quote Sys.executable_name) in
    let ic = Unix.open_process_in cmd in
    let floor = try Scanf.sscanf (input_line ic) "floor %f %d" (fun f _ -> f) with _ -> nan in
    ignore (Unix.close_process_in ic);
    let above = (peak -. floor) /. mb in
    check "refresh_peak" (fst got = len && snd got = 10_000 && above <= 1.1)
      "a consensus of %d relays (%.1f MB of text) fetched and parsed beside the one held: %.1f MB above what was held (%.2f times the text); moving its cells alone %.1f MB: the refresh %.2f times the text above that"
      (snd got) mb peak (peak /. mb) floor above
  end

(* ---------- the Tor side: memory levels, onion services, the guard's link (2026-12-24) ---------- *)

(* A memory budget of 88 MB whose arena in use and OCaml heap are given:
   [at u h]: the level a second later, with them at [u] and [h] bytes; the
   heap's highest so far. 6 MB are in use at boot, 1 MB of them the heap. *)
let mem_arena () =
  let arena = 88 lsl 20 in
  let pct p = int_of_float (p /. 100. *. float arena) in
  let mb n = n lsl 20 in
  let budget () =
    let used = ref (mb 6) and heap = ref (mb 1) and top = ref (mb 1) and now = ref 0. in
    let look = Memshim.levels ~arena ~used:(fun () -> !used) ~heap:(fun () -> top := max !top !heap; (!heap, !top)) ~now:(fun () -> !now) in
    let at u h = now := !now +. 1.; used := u; heap := h; look () in
    ignore (look ());
    (at, fun () -> !top)
  in
  (arena, pct, mb, budget)

(* The level ends when the memory in use is really down, also while what is
   in use swings. After a peak at 92% of the arena, 60 MB of it the OCaml
   heap, the heap falls to 10 MB: 50 MB are OCaml's free pools. Growth was
   counted from the lowest point of a swing, so one of 1.5% every 20 s was
   growth for ever, and critical (every new connection refused) lasted as
   long as it did. And a heap that filled its pools for a moment left the
   part of them counted as free at what it was in that moment. The heap
   swings too, with the GC's cycle: what is in use less the free pools may
   come near 90%, where critical begins, as often as it likes; when it
   gets there every few seconds, the level stays and does not flap.
   The other way round, whatever the figures do: critical whenever more
   than 90% is in use without counting OCaml's free pools, never normal
   with less than an eighth of the arena left to malloc, and critical again
   before the use is more than an arena/32 past those 92%. *)
let mem_swings () =
  let arena, pct, mb, budget = mem_arena () in
  let peak () =
    let at, top = budget () in
    ignore (at (pct 92.) (mb 60));
    (at, top)
  in
  (* seconds critical in an hour *)
  let hour f =
    let at, _ = peak () in
    let n = ref 0 in
    for s = 1 to 3600 do
      let u, h = f s in
      if at u h = "critical" then incr n
    done;
    !n
  in
  let flat = hour (fun _ -> (pct 92., mb 10)) in
  let saws =
    List.concat_map
      (fun dip ->
        List.map
          (fun half -> (dip, 2 * half, hour (fun s -> ((if s / half mod 2 = 1 then pct (92. -. dip) else pct 92.), mb 10))))
          [ 1; 10; 25; 100; 700 ])
      [ 1.1; 1.5; 3.; 5.; 15. ]
  in
  let worst_dip, worst_period, worst = List.fold_left (fun (_, _, n as a) (_, _, m as b) -> if m > n then b else a) (0., 0, 0) saws in
  let refilled = hour (fun s -> (pct 92., if s >= 100 && s < 110 then mb 59 else mb 10)) in
  (* the use stays, the heap swings: what is in use less the free pools
     goes from [lo] to [hi]% every [period] s *)
  let heap_at ~lo ~hi ~period s =
    let taken = lo +. ((hi -. lo) *. float (s mod period) /. float (period - 1)) in
    (pct 92., mb 60 - (pct 92. - pct taken))
  in
  let heap_worst =
    List.fold_left max 0
      (List.map (fun (lo, hi, period) -> hour (heap_at ~lo ~hi ~period)) [ (70., 84., 10); (70., 86., 10); (60., 88., 25); (80., 89., 20); (84., 86., 5) ])
  in
  let flaps =
    let at, _ = peak () in
    let n = ref 0 and last = ref "" in
    for s = 1 to 3600 do
      let u, h = heap_at ~lo:70. ~hi:91. ~period:10 s in
      let l = at u h in
      if l <> !last then incr n;
      last := l
    done;
    !n
  in
  (* the use climbs again under the credit: 1.5% swings and a MB more every
     20 s; the highest use at which it was not critical *)
  let highest_admitted =
    let at, _ = peak () in
    let hi = ref 0 in
    let u = ref (pct 92.) in
    for s = 1 to 120 do
      ignore (at (if s / 10 mod 2 = 1 then pct 90.5 else pct 92.) (mb 10))
    done;
    let s = ref 0 in
    while !u < arena do
      incr s;
      if !s mod 20 = 0 then u := !u + mb 1;
      let use = if !s / 10 mod 2 = 1 then !u - pct 1.5 else !u in
      if at use (mb 10) <> "critical" then hi := max !hi use
    done;
    !hi
  in
  let rng = Random.State.make [| 1224 |] in
  let late = ref 0 and low = ref 0 and steps = ref 0 and levels = Hashtbl.create 3 in
  for _ = 1 to 200 do
    let at, top = budget () in
    let r n = Random.State.int rng (max 1 n) in
    let other = ref (mb 5 + r (mb 60)) and h = ref (mb 1 + r (mb 40)) in
    for _ = 1 to 3000 do
      if r 40 = 0 then other := mb 5 + r (mb 60) else other := max (mb 5) (!other + r (mb 1) - (mb 1 / 2));
      if r 25 = 0 then h := mb 1 + r (mb 40) else h := max (mb 1) (!h + r (mb 1) - (mb 1 / 2));
      (* the pools are kept: what is in use has the heap's highest in it *)
      let pools = max (top ()) !h in
      if !other + pools > arena then other := max 0 (arena - pools);
      let u = !other + pools in
      let l = at u !h in
      incr steps;
      Hashtbl.replace levels l (1 + Option.value ~default:0 (Hashtbl.find_opt levels l));
      if float (!other + !h) >= 0.9 *. float arena && l <> "critical" then incr late;
      if l = "normal" && u + (arena / 8) > arena then incr low
    done
  done;
  let share l = 100 * Option.value ~default:0 (Hashtbl.find_opt levels l) / !steps in
  check "mem_swings"
    (flat <= 35 && worst <= 65 && refilled <= 80 && heap_worst <= 35 && flaps <= 3 && highest_admitted < pct (92. +. 3.2) && highest_admitted > pct 92. && !late = 0 && !low = 0
     && share "critical" > 0 && share "high" > 0 && share "normal" > 0)
    "at 92%% of the arena, 50 MB of it OCaml's free pools: critical for %d s of an hour; with the use swinging, at worst for %d s (by %.1f%%, every %d s); after the heap filled its pools for 10 s: %d s; with the heap swinging, up to 89%% taken: at worst %d s, up to 91%%: %d levels in an hour; use that climbs again: critical past %.1f%%; %d random steps (%d%% normal, %d%% high, %d%% critical): %d times not critical with 90%% taken, %d times normal with less than an eighth left"
    flat worst worst_dip worst_period refilled heap_worst flaps (100. *. float highest_admitted /. float arena) !steps (share "normal") (share "high") (share "critical") !late !low

(* A peak that is over does not say how far the use may grow later: what
   the pools left free is OCaml's, and Cstructs take what is left of the
   arena. After a peak of less than 30 s, and 10 to 20 minutes after a
   longer one, critical comes with a sixteenth of the arena left at the
   least (at 93.1% of it); it came at 97% when the mark was set from the
   peak, however long that was ago. And a peak past that mark is critical
   itself, each time, and for 30 s after. *)
let mem_after_peak () =
  let arena, pct, mb, budget = mem_arena () in
  (* [secs] at [peak]%, [rest] s at [low]%, then 0.25% more a second: the
     use at which it becomes critical *)
  let climb (peak, secs, low, rest) =
    let at, _ = budget () in
    for s = 1 to secs do ignore (at (pct peak) (if s = 1 then mb 60 else mb 10)) done;
    let l = ref "" in
    for _ = 1 to rest do l := at (pct low) (mb 10) done;
    let ended = !l <> "critical" in
    let rec go u = if u > 100. || at (pct u) (mb 10) = "critical" then u else go (u +. 0.25) in
    (ended, go (low +. 0.25))
  in
  (* the last two: 96% for as long as it takes to count as where the use is *)
  let cases = [ (94., 20, 88., 120); (96., 20, 88., 120); (96., 20, 80., 120); (96., 20, 88., 7200); (96., 100, 88., 1300); (96., 100, 80., 1300) ] in
  let climbs = List.map (fun c -> (c, climb c)) cases in
  let right (_, (ended, u)) = ended && u > 90. && pct u <= (arena * 15 / 16) in
  (* 20 s at 96% every minute *)
  let at, _ = budget () in
  ignore (at (pct 96.) (mb 60));
  let top = ref 0 in
  for s = 1 to 3600 do
    let burst = s mod 60 < 20 in
    if at (pct (if burst then 96. else 88.)) (mb 10) = "critical" && burst then incr top
  done;
  (* one second of it, after a while at rest *)
  for _ = 1 to 120 do ignore (at (pct 88.) (mb 10)) done;
  let after = ref 0 in
  if at (pct 96.) (mb 10) = "critical" then
    for _ = 1 to 120 do if at (pct 88.) (mb 10) = "critical" then incr after done;
  check "mem_after_peak"
    (List.for_all right climbs && !top = 1200 && !after >= 28 && !after <= 35)
    "%s; 20 s at 96%% every minute: critical in %d of 1200 s of them; one second of it: critical for %d s more"
    (String.concat "; "
       (List.map
          (fun ((peak, secs, low, rest), (ended, u)) ->
            Printf.sprintf "%d s at %.0f%%, %d s at %.0f%% (the level ended: %b), then growth: critical at %.2f%%" secs peak rest low ended u)
          climbs))
    !top !after

let an_onion = lazy (Result.get_ok (T.Hs.parse_address "dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion"))

(* The relay an onion service is told (the rendezvous point) and the one an
   introduction point or an HSDir sees before it: chosen among all relays
   by their weight as a middle, the guard's /16 and its family with them,
   as C tor does. What never shows up there names the guard to a service
   that makes a client join again and again. Only the guard itself does not:
   the relay before it would not extend back to it. And the middle next to
   the guard is no relative of either neighbour, wherever the last hop is.
   The relay before an introduction point is no relative of it either. *)
let onion_middles () =
  let base = Mock.relays ~middles:14 () in
  let g = base.(0) in
  (* r2 and r3: the guard's /16; r4 and r5: its family; r6 and r7: one
     family, not the guard's; r8: for middle positions only *)
  let ip b = Ipaddr.V4.of_octets_exn (String.sub (Ipaddr.V4.to_octets g.ip) 0 2 ^ b) in
  let relays =
    Array.map
      (fun (r : T.Netdoc.relay) ->
        match r.nickname with
        | "r2" -> { r with ip = ip "\002\002" }
        | "r3" -> { r with ip = ip "\003\003" }
        | "r8" -> { r with flags = "MiddleOnly" :: r.flags }
        | _ -> r)
      base
  in
  let family (r : T.Netdoc.relay) = match r.nickname with "r1" | "r4" | "r5" -> [ "ed25519:G" ] | "r6" | "r7" -> [ "ed25519:M" ] | _ -> [] in
  let flow, m = Mock.mk_link () in
  let t = Compat.mk_client ~chan:(Compat.mk_chan flow) ~relays () in
  Array.iter (fun (r : T.Netdoc.relay) -> Hashtbl.replace t.mds r.md_digest { (Mock.md_of_relay r) with family_ids = family r }) relays;
  let by_id id = List.find (fun (r : T.Netdoc.relay) -> r.rsa_id = id) (Array.to_list relays) in
  let kin (a : T.Netdoc.relay) (b : T.Netdoc.relay) =
    T.Client.same_16 a b || List.exists (fun f -> List.mem f (family b)) (family a)
  in
  (* the paths of [n] circuits, each the relays after the guard *)
  let paths n build =
    List.init n (fun _ ->
        m.extended <- [];
        Lwt_main.run (build ());
        List.rev_map (fun (_, id) -> by_id id) m.extended)
  in
  let rend n = paths n (fun () -> let* c, _, _ = T.Client.internal_circuit t in T.Circuit.destroy c) in
  let to_ r n = paths n (fun () -> T.Client.with_circuit_to t r (fun _ -> Lwt.return_unit)) in
  let count_last l =
    let h = Hashtbl.create 32 in
    List.iter (fun p -> let (r : T.Netdoc.relay) = List.nth p 1 in Hashtbl.replace h r.nickname (1 + Option.value ~default:0 (Hashtbl.find_opt h r.nickname))) l;
    fun n -> Option.value ~default:0 (Hashtbl.find_opt h n)
  in
  let bad l = List.length (List.filter (function m1 :: m2 :: _ -> kin g m1 || kin m1 m2 | _ -> true) l) in
  (* 20 relays of one weight, 18 of them possible: 50 of 900 each (12 is
     five standard deviations off) *)
  let n = 900 in
  let names = List.filter (fun n -> n <> "r1" && n <> "r8") (List.map (fun (r : T.Netdoc.relay) -> r.nickname) (Array.to_list relays)) in
  let a = rend n in
  let ca = count_last a in
  let least = List.fold_left (fun x n -> min x (ca n)) n names and most = List.fold_left (fun x n -> max x (ca n)) 0 names in
  (* the hop before an HSDir: one unrelated, the guard itself, one of its family *)
  let find n = List.find (fun (r : T.Netdoc.relay) -> r.nickname = n) (Array.to_list relays) in
  let dirs =
    List.map
      (fun d ->
        let l = to_ (find d) 300 in
        let c = count_last l in
        let related n = n = d || kin (find n) (find d) in
        let missing = List.filter (fun n -> (not (related n)) && c n = 0) names in
        let wrong = function [ (m1 : T.Netdoc.relay); (m2 : T.Netdoc.relay); (x : T.Netdoc.relay) ] -> related m1.nickname || related m2.nickname || x.nickname <> d | _ -> true in
        (d, missing, bad l + List.length (List.filter wrong l)))
      [ "r9"; "r1"; "r4" ]
  in
  (* the hop before an introduction point, one with a relative that is not
     the guard's and one of the guard's /16: a join each, by a client of its
     own, whose request to extend to it fails *)
  let pubkey = Lazy.force an_onion in
  m.answer <- (fun ~create ~n:_ ~hop -> if (not create) && hop = 2 then `Destroy_after 0. else `Now);
  let intros =
    List.map
      (fun d ->
        let r = find d in
        let ip =
          { T.Hs.lspecs = ""; ip = r.ip; port = r.or_port; rsa_id = r.rsa_id; ed_id = None; onion_key = Mock.b_pub;
            auth_key = String.make 32 'A'; enc_key = Mock.b_pub }
        in
        let desc = { T.Hs.intro_points = [ ip ]; single_onion = false; revision = 1L; pow = None } in
        let l =
          List.init 150 (fun i ->
              m.extended <- [];
              ignore
                (Lwt_main.run
                   (outcome
                      (let* _ = T.Client.hs_rendezvous t ~job:(T.Client.new_job (string_of_int i)) ~pubkey ~desc ~blinded:(String.make 32 'b') in
                       Lwt.return_unit)));
              (* the circuit that was to end at it *)
              match List.find_opt (fun (_, id) -> id = r.rsa_id) m.extended with
              | Some (c, _) when List.length (List.filter (fun (c', _) -> c' = c) m.extended) = 3 ->
                  List.rev (List.filter_map (fun (c', id) -> if c' = c then Some (by_id id) else None) m.extended)
              | _ -> [])
        in
        let wrong = function [ m1; m2; x ] -> x.T.Netdoc.nickname <> d || kin g m1 || kin m1 m2 || m2.nickname = d || kin m2 r | _ -> true in
        (d, List.length (List.filter wrong l)))
      [ "r6"; "r2" ]
  in
  check "onion_middles"
    (List.for_all (fun (_, w) -> w = 0) intros && least >= 12 && most <= 95 && ca "r1" = 0 && ca "r8" = 0 && bad a = 0 && List.for_all (fun (_, miss, b) -> miss = [] && b = 0) dirs)
    "%d rendezvous circuits: each of the %d relays the rendezvous point %d to %d times (the guard's /16: %d and %d, its family: %d and %d), the guard itself %d, a MiddleOnly relay %d; a middle related to its neighbour: %d; the hop before an HSDir, 300 circuits: %s; before an introduction point, 150 circuits: %s"
    n (List.length names) least most (ca "r2") (ca "r3") (ca "r4") (ca "r5") (ca "r1") (ca "r8") (bad a)
    (String.concat "; "
       (List.map (fun (d, miss, b) -> Printf.sprintf "to %s never %s, bad paths %d" d (if miss = [] then "(none missing)" else String.concat "," miss) b) dirs))
    (String.concat "; " (List.map (fun (d, w) -> Printf.sprintf "to %s bad paths %d" d w) intros))

(* The relay after the guard in onion-service circuits is one of four, for
   days: 300 circuits, the same after 23 hours, all others after 13 days,
   and another in the place of one that has left the consensus. *)
let onion_layer2 () =
  let relays = Mock.relays ~middles:30 () in
  let flow, m = Mock.mk_link () in
  let shift = ref 0. in
  let net = { Mock.net with T.Io.now = (fun () -> Mock.now () +. !shift) } in
  let t = Compat.mk_client ~net ~chan:(Compat.mk_chan flow) ~relays () in
  let seen n =
    List.sort_uniq compare
      (List.init n (fun _ ->
           m.extended <- [];
           Lwt_main.run (let* c, _, _ = T.Client.internal_circuit t in T.Circuit.destroy c);
           snd (List.nth (List.rev m.extended) 0)))
  in
  let later days =
    shift := days *. 86400.;
    t.consensus <- { t.consensus with valid_until = Mock.now () +. !shift +. 7200. }
  in
  let first = seen 300 in
  later (23. /. 24.);
  let same = seen 300 in
  let gone = List.hd first in
  let without = Array.of_list (List.filter (fun (r : T.Netdoc.relay) -> r.rsa_id <> gone) (Array.to_list relays)) in
  t.consensus <- { t.consensus with relays = without };
  let replaced = seen 300 in
  t.consensus <- { t.consensus with relays };
  later 13.;
  let new_ = seen 300 in
  let common a b = List.length (List.filter (fun x -> List.mem x b) a) in
  let untils = List.map (fun (_, u) -> (u -. t.net.now ()) /. 86400.) t.layer2 in
  check "onion_layer2"
    (List.length first = 4 && same = first && List.length replaced = 4 && common first replaced = 3 && List.length new_ = 4
     && List.for_all (fun d -> d > 0.99 && d <= 12.) untils && not (List.mem relays.(0).rsa_id (first @ new_)))
    "300 circuits use %d relays after the guard; 23 hours later the same: %b; one gone from the consensus: %d of them stay, %d in all; after 13 days %d, for %s days"
    (List.length first) (same = first) (common first replaced) (List.length replaced) (List.length new_)
    (String.concat ", " (List.map (Printf.sprintf "%.1f") untils))

(* The guards of an earlier run: read from the option, the first usable one
   taken, the others before any new one, and named again for the next run. *)
let guards_kept () =
  let relays = Mock.relays ~guards:4 () in
  let c = Mock.consensus_of relays in
  let fp i = T.Wire.hex relays.(i).rsa_id in
  let gone = String.make 40 'A' and middle = fp 5 in
  let parse s = T.Client.guards_of_arg (Some s) in
  let read =
    parse (String.concat "," [ fp 1; String.lowercase_ascii (fp 2); fp 1; "junk"; fp 3; fp 4 ]) = ([ fp 1; fp 2; fp 3 ], Some "option guards: 3 of 6 names used")
    && parse "" = ([], None) && T.Client.guards_of_arg None = ([], None) && parse (" " ^ fp 2 ^ " ,") = ([ fp 2 ], None)
  in
  let chosen keep = List.init 40 (fun _ -> let g, why = T.Client.resolve_guard ~keep c ~pinned:None ~current:None in (T.Wire.hex g.rsa_id, why)) in
  let first = List.for_all (fun x -> x = (fp 3, None)) (chosen [ gone; middle; fp 3; fp 1 ]) in
  let new_ = List.length (List.sort_uniq compare (chosen [ gone; middle ])) > 1 in
  let pinned = fst (T.Client.resolve_guard ~keep:[ fp 3 ] c ~pinned:(Some (Ok (fp 1))) ~current:None) in
  let t = Compat.mk_client ~relays () in
  t.tried_guards <- [ relays.(2).rsa_id; relays.(3).rsa_id; relays.(0).rsa_id ];
  let named = T.Client.kept_guards t in
  let in_status = contains (T.Client.status t) (" guards=" ^ String.concat "," named) in
  let p = Compat.mk_client ~relays ~pin:(fp 0) () in
  check "guards_kept"
    (read && first && new_ && T.Wire.hex pinned.rsa_id = fp 1 && named = [ fp 0; fp 3; fp 2 ] && in_status && T.Client.kept_guards p = [])
    "the option read: %b; the first usable of four taken: %b; a new one when none is: %b; the status names %d, the preferred one first: %b; none while one is pinned: %b"
    read first new_ (List.length named) in_status (T.Client.kept_guards p = [])

(* "Network down" ends with the first sign that it is not: after the first
   guard was taken back, after a consensus refreshed through a fallback
   brought another guard, and when a directory request reaches the guard
   while the fallback is still being asked. Nothing else asked the guard
   again then: every connection was refused until its idle link was closed
   and the next directory request came. *)
let offline_ends () =
  let relays = Mock.relays ~guards:4 () in
  let primary_up = ref false and net_up = ref true and slow_fallback = ref false in
  let connect ~addr ~port:_ ~rsa_id ~ed_id:_ =
    match Array.find_opt (fun (r : T.Netdoc.relay) -> Ipaddr.V4.compare r.ip addr = 0) relays with
    | None when !slow_fallback -> let* () = wait 30. in Lwt.return (Error "unreachable")
    | _ when not !net_up -> Lwt.return (Error "unreachable")
    | Some r when r.rsa_id = relays.(0).rsa_id && not !primary_up -> Lwt.return (Error "unreachable")
    | r ->
        let flow, _ = Mock.mk_link () in
        Lwt.return (Ok (Compat.mk_chan ~rsa_id ?ed_id:(Option.bind r (fun r -> (Mock.md_of_relay r).ed_id)) flow))
  in
  let t = Compat.mk_client ~relays ~connect () in
  let tick () = let* () = wait 60. in T.Client.sweep t; T.Client.check_guard t in
  let rec until n f = if n = 0 || f () then Lwt.return_unit else let* () = tick () in until (n - 1) f in
  let ready () = match T.Client.ready t with Ok () -> "ready" | Error e -> e in
  let connects l = Lwt_main.run (Lwt_list.map_s (fun i -> outcome (connect_k t i)) l) in
  let outage () =
    net_up := false;
    (match t.guard_chan with Some c -> T.Channel.close c "outage" | None -> ());
    ignore (connects [ 1; 2; 3 ]);
    Lwt_main.run (until 30 (fun () -> t.offline));
    t.offline
  in
  (* the first guard does not answer: another one is used *)
  ignore (connects [ 1; 2; 3 ]);
  Lwt_main.run (until 15 (fun () -> t.guard.rsa_id <> relays.(0).rsa_id && t.guard_chan <> None));
  let moved = t.guard.rsa_id <> relays.(0).rsa_id in
  let off1 = outage () in
  (* the network is back just before the first guard is tried again *)
  Lwt_main.run (until 400 (fun () -> t.retry_primary_at -. Mock.now () < 55.));
  net_up := true;
  primary_up := true;
  Lwt_main.run (tick ());
  let back = t.guard.nickname and r1 = ready () and o1 = connects [ 4 ] in
  let off2 = outage () in
  net_up := true;
  Lwt_main.run (T.Client.switch_guard t relays.(1) ~chan:None);
  let r2 = ready () and o2 = connects [ 5 ] in
  t.offline <- false;
  (* an outage as long as it takes to ask a fallback, which is slow to fail *)
  net_up := false;
  (match t.guard_chan with Some c -> T.Channel.close c "outage" | None -> ());
  ignore (connects [ 1; 2; 3 ]);
  Lwt_main.run (wait 700.);
  slow_fallback := true;
  let g3 = t.guard.nickname in
  Lwt_main.run
    (Lwt.join
       [ T.Client.check_guard t;
         (let* () = wait 10. in net_up := true; let* _ = T.Client.guard_channel ~dir:true t in Lwt.return_unit) ]);
  let r3 = ready () and o3 = connects [ 6 ] in
  check "offline_ends"
    (moved && off1 && back = relays.(0).nickname && r1 = "ready" && o1 = [ "ok" ] && off2 && r2 = "ready" && o2 = [ "ok" ]
     && t.guard.nickname = g3 && r3 = "ready" && o3 = [ "ok" ])
    "the first guard taken back after an outage (%b, %b, %s): %S, a connect: %s; another guard from a new consensus (%b): %S, a connect: %s; the guard reached while a fallback is asked (%s, %s): %S, a connect: %s"
    moved off1 back r1 (String.concat "," o1) off2 r2 (String.concat "," o2) g3 t.guard.nickname r3 (String.concat "," o3)

(* A consensus without relays, signed for five of the directory
   authorities with a key of our own, and the certificates that say the key
   is theirs *)
let signed_consensus ~valid_after ~fresh_until ~valid_until =
  let key = Lazy.force Checks_link.rsa in
  let pub = T.Crypto.Rsa.of_pub (Mirage_crypto_pk.Rsa.pub_of_priv key) in
  let time t =
    let (y, mo, d), ((h, mi, s), _) = Ptime.to_date_time (Option.get (Ptime.of_float_s t)) in
    Printf.sprintf "%04d-%02d-%02d %02d:%02d:%02d" y mo d h mi s
  in
  let signed =
    Printf.sprintf "network-status-version 3 microdesc\nvalid-after %s\nfresh-until %s\nvalid-until %s\ndirectory-footer\n" (time valid_after)
      (time fresh_until) (time valid_until)
  in
  let sg = Base64.encode_string (Mirage_crypto_pk.Rsa.PKCS1.sig_encode ~key (T.Crypto.sha256 (signed ^ "directory-signature "))) in
  let five = List.filteri (fun i _ -> i < 5) T.Client.trusted in
  let signature id =
    Printf.sprintf "directory-signature sha256 %s %s\n-----BEGIN SIGNATURE-----\n%s\n-----END SIGNATURE-----\n" id
      (T.Wire.hex (T.Crypto.Rsa.digest pub)) sg
  in
  ( signed ^ String.concat "" (List.map signature five),
    List.map (fun id -> { T.Netdoc.fingerprint = id; identity_key = pub; signing_key = pub; expires = Mock.now () +. 1e6; text = "" }) five )

(* A directory with nothing newer than a consensus that is out of date
   cannot help, though another one may: it is asked, as after a failure.
   Its 304 passed for "nothing new yet" before, however old the consensus;
   past its day of grace no circuit can be built and the guard was asked
   for ever, while no connection was made. The same consensus sent once
   more, by a directory that does not look at If-Modified-Since, is nothing
   newer either. *)
let refresh_stale () =
  let relays = Mock.relays () in
  (* the refresher for [minutes] with a consensus out of date for [age] s,
     every relay answering 304 (or, with [resend], sending the consensus
     held) and a fallback failing: who was asked for a consensus, when (s) *)
  let run ?(resend = false) ~age ~minutes () =
    let start = Mock.now () in
    let until = Float.floor (start -. age) in
    let text, certs = if resend then signed_consensus ~valid_after:(until -. 10800.) ~fresh_until:(until -. 7200.) ~valid_until:until else ("", []) in
    let links = ref [] in
    let connect ~addr ~port:_ ~rsa_id ~ed_id:_ =
      let relay = Array.find_opt (fun (r : T.Netdoc.relay) -> Ipaddr.V4.compare r.ip addr = 0) relays in
      let flow, r = Mock.mk_link () in
      r.not_modified <- relay <> None && not resend;
      if resend && relay <> None then r.serve <- (fun ~hop:_ _ -> Some text);
      links := (relay <> None, r) :: !links;
      Lwt.return (Ok (Compat.mk_chan ~rsa_id ?ed_id:(Option.bind relay (fun r -> (Mock.md_of_relay r).ed_id)) flow))
    in
    let t = Compat.mk_client ~relays ~connect () in
    t.certs <- certs;
    t.consensus <- { t.consensus with valid_after = until -. 10800.; fresh_until = until -. 7200.; valid_until = until };
    Lwt_main.run (Lwt.pick [ T.Client.refresher t; wait (60. *. minutes) ]);
    let asked =
      List.concat_map
        (fun (relay, (r : Mock.relay)) ->
          List.map2
            (fun at (hop, _) -> (at -. start, if not relay then "fallback" else if hop = 0 then "guard" else "cache"))
            r.dir_at r.dir_requests)
        !links
      |> List.sort compare
    in
    let one = Lwt_main.run (T.Client.refresh_result t) in
    (asked, one)
  in
  let kinds l = List.map snd l in
  let rec starts p l = match p, l with [], _ -> true | a :: p, b :: l -> a = b && starts p l | _ -> false in
  let show l = String.concat " " (List.map (fun (at, k) -> Printf.sprintf "%s@%.0f" k at) l) in
  (* its first day out of date: caches over three hops and the guard, with
     the pauses after a failure, then fallbacks *)
  let a, ra = run ~age:7200. ~minutes:30. () in
  (* later: no circuit can be built any more *)
  let b, rb = run ~age:108000. ~minutes:15. () in
  (* still valid: nothing new yet, and nobody else is asked *)
  let c, rc = run ~age:(-3600.) ~minutes:15. () in
  (* the same, sent once more: half an hour out of date, or it would be
     refused as expired (an hour after its end) *)
  let d, rd = run ~resend:true ~age:1800. ~minutes:15. () in
  let pauses a = match a with (_, _) :: (g1, _) :: (c2, _) :: (g2, _) :: (c3, _) :: _ -> c2 -. g1 >= 29. && c3 -. g2 >= 59. | _ -> false in
  check "refresh_stale"
    (List.for_all
       (fun (l, res) -> starts [ "cache"; "guard"; "cache"; "guard"; "cache"; "guard"; "fallback" ] (kinds l) && pauses l && res = `Failed)
       [ (a, ra); (d, rd) ]
     && starts [ "guard"; "fallback" ] (kinds b) && rb = `Failed
     && c <> [] && List.for_all (( = ) "cache") (kinds c) && rc = `Same)
    "every relay answers 304; asked for a consensus two hours out of date: %s; 30 hours: %s; one that is valid: %s; the consensus held sent once more: %s" (show a) (show b) (show c) (show d)

(* The time of day over a sleep of the computer: Xen's wall clock jumps, and
   Solo5's does not (Wallclock). Small corrections and steps back are left
   out, the latter told of once. *)
let wallclock () =
  let show = function `Same -> "same" | `Forward by -> Printf.sprintf "forward %.0f" by | `Back by -> Printf.sprintf "back %.0f" by in
  let l =
    List.map
      (fun (moved, want, ahead) ->
        let got = show (Wallclock.check moved) in
        (got = want && Wallclock.now 1000. = 1000. +. ahead, Printf.sprintf "%.0f: %s, %.0f ahead" moved got !Wallclock.ahead))
      [ (0., "same", 0.); (2., "same", 0.); (-3., "same", 0.); (28801., "forward 28801", 28801.); (28802., "same", 28801.);
        (* many small corrections add up to one step *)
        (28825., "same", 28801.); (28835., "forward 34", 28835.);
        (* an hour back, told of once; right again; and an hour back once more *)
        (25235., "back 3600", 28835.); (25234., "same", 28835.); (28834., "same", 28835.); (25235., "back 3600", 28835.);
        (32435., "forward 3600", 32435.) ]
  in
  check "wallclock" (List.for_all fst l) "Xen's clock moved by: %s" (String.concat "; " (List.map snd l))

(* The refresher after a sleep ([clock_forward]): the guard's link, dead by
   then, is dropped, and a consensus that went out of date is refreshed in
   seconds, not when the pause begun before the sleep ends (an hour or
   more). Past the day of grace, when nothing works without a new one, it is
   tried every few minutes. After a short sleep nothing is asked. *)
let refresh_after_sleep () =
  let relays = Mock.relays () in
  let run ~slept ~minutes =
    let jumped = ref 0. in
    let now () = Mock.now () +. !jumped in
    let links = ref [] in
    let connect ~addr:_ ~port:_ ~rsa_id ~ed_id:_ =
      let relay = Array.find_opt (fun (r : T.Netdoc.relay) -> T.Crypto.ct_equal r.rsa_id rsa_id) relays in
      let flow, r = Mock.mk_link () in
      r.not_modified <- relay <> None;
      links := r :: !links;
      Lwt.return (Ok (Compat.mk_chan ~rsa_id ?ed_id:(Option.bind relay (fun r -> (Mock.md_of_relay r).ed_id)) flow))
    in
    let t = Compat.mk_client ~net:{ Mock.net with now } ~relays ~connect () in
    let start = now () in
    t.consensus <- { t.consensus with valid_after = start -. 600.; fresh_until = start +. 3000.; valid_until = start +. 10200. };
    let dropped = ref false in
    let woke = ref 0. in
    Lwt_main.run
      (Lwt.pick
         [ T.Client.refresher t;
           (let* chan = T.Client.guard_channel ~dir:true t in
            let* () = wait 300. in
            jumped := slept;
            woke := Mock.now ();
            T.Client.clock_forward t;
            dropped := (not (T.Channel.alive chan)) && t.guard_chan = None;
            wait (60. *. minutes)) ]);
    let asked = List.concat_map (fun (r : Mock.relay) -> r.dir_at) !links |> List.map (fun at -> at -. !woke) |> List.sort compare in
    (!dropped, asked)
  in
  let show l = String.concat " " (List.map (Printf.sprintf "%.0f") l) in
  let d1, short = run ~slept:600. ~minutes:20. in
  let d2, night = run ~slept:36000. ~minutes:5. in
  let d3, days = run ~slept:200000. ~minutes:60. in
  let soon = function at :: _ -> at > 4. && at < 25. | [] -> false in
  let rec gaps = function a :: (b :: _ as l) -> (b -. a) :: gaps l | _ -> [] in
  check "refresh_after_sleep"
    (d1 && d2 && d3 && short = [] && soon night && soon days && List.for_all (fun g -> g < 480.) (gaps days) && List.fold_left max 0. days > 3000.)
    "asked for a consensus (s after waking), after 10 minutes: [%s], 10 hours: [%s], two days: [%s]; the old link dropped: %b %b %b" (show short)
    (show night) (show days) d1 d2 d3

(* ---------- What is remembered of a client's onion services ---------- *)

(* a client with eight HSDirs, every one of them responsible *)
let eight_hsdirs () =
  let flow, r = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let relays =
    Array.of_list
      ((Mock.relay_rec 1 [ "Guard"; "Stable"; "V2Dir" ] :: List.init 8 (fun i -> Mock.relay_rec (2 + i) [ "V2Dir"; "HSDir" ]))
      @ List.init 5 (fun i -> Mock.relay_rec (1000 + i) [ "Exit"; "V2Dir" ]))
  in
  let t = Compat.mk_client ~chan ~relays () in
  t.consensus <- { t.consensus with params = [ ("hsdir_n_replicas", 4) ] };
  (t, r)

(* The HSDirs asked since this was called last: the last hop of every
   four-hop circuit *)
let hsdirs_asked (r : Mock.relay) =
  let l =
    List.filter_map
      (fun c -> match List.filter (fun (c', _) -> c' = c) r.extended with (_, id) :: _ :: _ :: _ -> Some id | _ -> None)
      (List.sort_uniq compare (List.map fst r.extended))
  in
  r.extended <- [];
  l

(* As C tor (hs_pick_hsdir), an HSDir is asked for a service's descriptor
   once in 15 minutes: a connection after one that was cut off asks the
   others, and two at once share one fetch. When none is left the record
   is dropped, so that the next connection asks them all, as C tor's does
   (hs_client_refetch_hsdesc). Before, every connection asked all of them. *)
let hs_requery () =
  let pubkey = Lazy.force an_onion in
  let t, r = eight_hsdirs () in
  let join owner i = outcome (T.Client.hs_circuit_for ~owner t ~isolation:(owner ^ i) ~pubkey) in
  let distinct l = List.length (List.sort_uniq compare l) in
  let short s = if String.length s > 40 then String.sub s 0 40 ^ "..." else s in
  let tried ?(wait = 30.) ?(owner = "o") () =
    let p = join owner "i" in
    run_wait wait;
    (hsdirs_asked r, state p)
  in
  (* no HSDir has it: each asked once, by each connection *)
  let d1, s1 = tried () in
  let d2, _ = tried () in
  let dead = List.length d1 = 8 && distinct d1 = 8 && contains s1 "no usable descriptor" && distinct d2 = 8 in
  (* two isolation keys at once *)
  let p1 = join "o" "i" and p2 = join "o" "j" in
  run_wait 30.;
  let both = List.length (hsdirs_asked r) and s3 = state p1 and s4 = state p2 in
  let shared = both = 8 && s3 = s4 && contains s3 "no usable descriptor" in
  (* they answer too late: the deadline after some of them, then the others
     only, then all again *)
  r.dir_delay <- 50.;
  let d5, s5 = tried ~wait:200. () in
  r.dir_delay <- 0.;
  let other, _ = tried ~owner:"p" () in
  let d6, s6 = tried () in
  let d7, _ = tried () in
  let n5 = List.length d5 in
  let cut =
    n5 > 0 && n5 < 8 && distinct other = 8 && List.length d6 = 8 - n5 && distinct (d5 @ d6) = 8
    && contains s6 "no usable descriptor" && distinct d7 = 8
  in
  (* ... and all once 15 minutes have gone since *)
  r.dir_delay <- 50.;
  let d8, _ = tried ~wait:200. () in
  r.dir_delay <- 0.;
  run_wait 900.;
  let d9, _ = tried () in
  let later = List.length d8 < 8 && distinct d9 = 8 in
  (* the deadline while the last one that is left answers: that was all of
     them, and the next connection asks all again. As many are left as were
     asked by then before; fewer the next time, if it took longer. *)
  r.dir_delay <- 50.;
  let d10, _ = tried ~owner:"e" ~wait:200. () in
  let asked = Compat.hs_asked t in
  let key = List.find (String.starts_with ~prefix:"e\000") (Hashtbl.fold (fun k _ l -> k :: l) asked []) in
  let rec leaving n tries =
    Hashtbl.replace asked key (List.filteri (fun i _ -> i < 8 - n) d1 |> List.map (fun id -> (id, Mock.now ())));
    let d, s = tried ~owner:"e" ~wait:200. () in
    if List.length d < n && tries > 1 then leaving (List.length d) (tries - 1) else (n, d, s)
  in
  let left, d11, s11 = leaving (List.length d10) 3 in
  r.dir_delay <- 0.;
  let d12, _ = tried ~owner:"e" () in
  let last = List.length d11 = left && (not (contains s11 "no usable descriptor")) && distinct d12 = 8 in
  (* the fetch two share ends with the deadline of the one that began it:
     the other goes on, with the HSDirs that are left *)
  r.dir_delay <- 50.;
  let p3 = join "s" "i" in
  run_wait 60.;
  let p4 = join "s" "j" in
  run_wait 100.;
  let d13 = hsdirs_asked r in
  r.dir_delay <- 0.;
  run_wait 75.;
  let d14 = hsdirs_asked r in
  let s13 = state p3 and s14 = state p4 in
  let taken_over = List.length d13 < 8 && List.length d13 + List.length d14 = 8 && distinct (d13 @ d14) = 8 && s13 <> s14 && contains s14 "no usable descriptor" in
  check "hs_requery" (dead && shared && cut && later && last && taken_over)
    "eight HSDirs without the descriptor: %d asked (%s), by the next connection %d; two connections at once: %d requests, %s and %s; answers after the deadline: %d asked (%s), then another client %d, the same one %d, %d of them again (%s), then %d; %d asked, 15 minutes later %d; the deadline at number %d of %d left (%s), then %d; two connections, the first one's deadline after %d (%s), %d more for the second (%s)"
    (List.length d1) (short s1) (List.length d2) both (short s3) (short s4) n5 s5 (List.length other) (List.length d6)
    (count (fun d -> List.mem d d5) d6) (short s6) (List.length d7) (List.length d8) (List.length d9) (List.length d11) left s11 (List.length d12)
    (List.length d13) s13 (List.length d14) (short s14)

(* What a new descriptor leaves of its service's requests: nothing when no
   introduction point in it answers (the next connection may ask any HSDir
   again, as in C tor), all of them when the rendezvous side failed. The
   descriptor comes from another join's fetch, which this one waits for. *)
let hs_requery_end () =
  let pubkey = Lazy.force an_onion in
  let blinded = String.make 32 'b' in
  let run ~last_hop =
    let t, r = eight_hsdirs () in
    r.answer <- (fun ~create ~n:_ ~hop -> if (not create) && hop = last_hop then `Destroy_after 0.1 else `Now);
    let under_way, u = Lwt.wait () in
    Hashtbl.replace t.hs_fetching ("o\000" ^ pubkey) under_way;
    Hashtbl.replace t.hs_asked ("o\000" ^ blinded) [ (String.make 20 'h', Mock.now ()) ];
    let p = outcome (T.Client.hs_circuit_for ~owner:"o" t ~isolation:"i" ~pubkey) in
    run_wait 5.;
    let waits = Lwt.is_sleeping p && hsdirs_asked r = [] in
    let ip =
      { T.Hs.lspecs = ""; ip = Ipaddr.V4.of_string_exn "10.99.1.1"; port = 9001; rsa_id = String.make 20 'i'; ed_id = None;
        onion_key = Mock.b_pub; auth_key = String.make 32 'A'; enc_key = Mock.b_pub }
    in
    Hashtbl.remove t.hs_fetching ("o\000" ^ pubkey);
    Lwt.wakeup_later u (Ok ({ T.Hs.intro_points = [ ip ]; single_onion = false; revision = 1L; pow = None }, blinded));
    run_wait 100.;
    (waits, state p, Hashtbl.length t.hs_asked)
  in
  let w1, s1, n1 = run ~last_hop:2 in
  let w2, s2, n2 = run ~last_hop:1 in
  check "hs_requery_end" (w1 && w2 && contains s1 "no introduction point took the request" && contains s2 "rendezvous" && n1 = 0 && n2 = 1)
    "a join waits for another's fetch %b %b; the introduction point fails: %s, requests kept %d; the rendezvous circuit fails: %s, requests kept %d"
    w1 w2 s1 n1 s2 n2

(* Descriptors, requests and introduction failures go with their client
   (Term.drop_client), also those of a join under way, and descriptors go
   when their time period is over or when they are more than an hour old
   and not in use. Before, only a 65th descriptor pushed the oldest out. *)
let hs_forget () =
  let pubkey = Lazy.force an_onion in
  let t, r = eight_hsdirs () in
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(Lwt.return t) ~now:Mock.now ~sleep:Mock.sleep () in
  let a = Raw.cli_ip and b = Ipaddr.V4.of_string_exn "10.137.0.77" in
  Term.new_client ctx a;
  Term.new_client ctx b;
  let ida = Term.client_id ctx a and idb = Term.client_id ctx b in
  let service c = String.make 32 c in
  let desc ?(tp = T.Hs.current_period t.consensus) ?(age = 0.) owner c =
    Hashtbl.replace t.hs_descs (owner ^ "\000" ^ service c)
      { T.Client.hd_tp = tp; hd_desc = { T.Hs.intro_points = []; single_onion = false; revision = 1L; pow = None };
        hd_blinded = service 'B'; hd_at = Mock.now () -. age; hd_failed = false; hd_pow_retry = 0. }
  in
  let left owner =
    let mine tbl = Hashtbl.fold (fun k _ n -> if String.starts_with ~prefix:(owner ^ "\000") k then n + 1 else n) tbl 0 in
    (mine t.hs_descs, mine (Compat.hs_asked t), mine t.hs_intro)
  in
  r.dir_delay <- 50.;
  List.iter
    (fun id ->
      desc id 'k';
      desc id 'l';
      T.Hs_pow.Intro_state.note_unreachable t.hs_intro ~now:(Mock.now ()) (id ^ "\000" ^ service 'k' ^ "\000" ^ service 'A');
      ignore (outcome (T.Client.hs_circuit_for ~owner:id t ~isolation:id ~pubkey)))
    [ ida; idb ];
  run_wait 60.;
  let before = left ida and before_b = left idb in
  Lwt_main.run (Term.drop_client ctx a);
  let dropped = left ida in
  run_wait 150.;
  let joined_out = left ida and after_b = left idb in
  let show (d, q, i) = Printf.sprintf "%d/%d/%d" d q i in
  let gone = before = (2, 1, 1) && dropped = (0, 0, 0) && joined_out = (0, 0, 0) && before_b = (2, 1, 1) && after_b = before_b in
  (* by age *)
  let flow, _ = Mock.mk_link () in
  let chan = Compat.mk_chan flow in
  let circ = Lwt_main.run (T.Circuit.create_fast Mock.net chan) in
  ignore (T.Client.hs_hold t ~key:("iso\000onion\000" ^ service 'u') ~owner:"o" circ);
  let tp = T.Hs.current_period t.consensus in
  desc "o" 'f' ~age:3000.;
  desc "o" 'p' ~tp:{ tp with num = tp.num - 1 };
  desc "o" 'h' ~age:3700.;
  desc "o" 'u' ~age:3700.;
  desc "q" 'u' ~age:3700.;
  (* requests to HSDirs count for 15 minutes *)
  let asked = Compat.hs_asked t and now = Mock.now () in
  Hashtbl.reset asked;
  Hashtbl.replace asked "o\000some" [ ("new", now -. 800.); ("old", now -. 901.) ];
  Hashtbl.replace asked "o\000none" [ ("old", now -. 901.) ];
  T.Client.sweep_hs t;
  let requests = List.sort compare (Hashtbl.fold (fun k l acc -> List.map (fun (d, _) -> String.sub k 2 4 ^ ":" ^ d) l @ acc) asked []) in
  let has o c = Hashtbl.mem t.hs_descs (o ^ "\000" ^ service c) in
  let swept = has "o" 'f' && (not (has "o" 'p')) && (not (has "o" 'h')) && has "o" 'u' && (not (has "q" 'u')) && requests = [ "some:new" ] && Hashtbl.length asked = 1 in
  check "hs_forget" (gone && swept)
    "descriptors/requests/introduction failures of a client, with a join under way: %s, it goes: %s, its join ended: %s; another client's: %s, then %s; the janitor's sweep keeps a descriptor of 50 minutes %b, one of the last time period %b, one of 62 minutes %b, the same of a service connected to %b (of another client %b); of requests 800 and 901 s old: %s"
    (show before) (show dropped) (show joined_out) (show before_b) (show after_b) (has "o" 'f') (has "o" 'p') (has "o" 'h') (has "o" 'u')
    (has "q" 'u') (String.concat "," requests)

(* The descriptor fetches under way go as well, as C tor cancels them
   (cancel_descriptor_fetches): the circuit to the HSDir is closed, and the
   connections that wait go on with a new fetch, the same as one made after
   the NEWNYM, which may ask any HSDir; they are told nothing of it. An
   answer that comes all the same is not used. For a client that is gone
   nothing more is asked. Before, a connection made after a NEWNYM took what
   the fetch of before it brought. *)
let newnym_fetches () =
  let t, r = eight_hsdirs () in
  let raw = Raw.create ~tor:(Lwt.return t) () in
  let a = Raw.cli_ip and pubkey = Lazy.force an_onion in
  Term.new_client raw.ctx a;
  let mine = Term.client_id raw.ctx a ^ "\000" ^ pubkey in
  let others, _ = Lwt.task () in
  Hashtbl.replace t.hs_fetching ("other\000" ^ pubkey) others;
  let fetches () = Hashtbl.length t.hs_fetching - 1 and joins () = Hashtbl.length t.hs_inflight in
  let asked () = List.length (hsdirs_asked r) in
  let sport = ref 50000 in
  let next () = incr sport; !sport in
  let connect port =
    raw.dport <- port;
    let c = conn raw ~sport:(next ()) in
    send raw c "\005\001\000";
    ignore (wait_for raw c 2);
    send raw c (socks_req ~port:80 1 3 (onion_of_key pubkey ^ ".onion"));
    c
  in
  (* more than the answer to the greeting, or its end *)
  let told c = let d, fin, rst = server_bytes raw c.sport in String.length d > 2 || fin >= 0 || rst in
  (* two connections, of two listeners, wait for one fetch; a third is made after the NEWNYM *)
  r.dir_delay <- 20.;
  let c1 = connect 9050 in
  let c2 = connect 9100 in
  run_wait 5.;
  let shared = (joins (), fetches (), asked ()) and closed = r.destroys in
  let nym = newnym_via raw ~sport:(next ()) in
  let c3 = connect 9050 in
  run_wait 5.;
  let closed = r.destroys - closed and first = hsdirs_asked r in
  let anew = (joins (), fetches (), List.length first) and told_then = List.exists told [ c1; c2; c3 ] in
  r.dir_delay <- 0.;
  run_wait 20.;
  let all = List.length (List.sort_uniq compare (first @ hsdirs_asked r)) in
  let answered = List.for_all told [ c1; c2; c3 ] && joins () = 0 && fetches () = 0 in
  (* a fetch that has its answer in the moment of the NEWNYM *)
  r.dir_delay <- 20.;
  let under_way, u = Lwt.task () in
  Hashtbl.replace t.hs_fetching mine under_way;
  let c4 = connect 9050 in
  run_wait 1.;
  let waits = (joins (), asked ()) in
  let nym = newnym_via raw ~sport:(next ()) && nym in
  (match Hashtbl.find_opt t.hs_fetching mine with Some f when f == under_way -> Hashtbl.remove t.hs_fetching mine | _ -> ());
  Lwt.wakeup_later u (Ok ({ T.Hs.intro_points = []; single_onion = false; revision = 1L; pow = None }, String.make 32 'b'));
  run_wait 5.;
  let kept = Hashtbl.length t.hs_descs and asks = (joins (), asked ()) and told_c4 = told c4 in
  (* the client goes while a fetch of its waits, for one more connection as well *)
  ignore (connect 9050);
  run_wait 1.;
  ignore (asked ());
  Lwt_main.run (Term.drop_client raw.ctx a);
  run_wait 25.;
  let gone = (joins (), fetches (), asked ()) and slots = t.building in
  let show (j, f, d) = Printf.sprintf "%d/%d/%d" j f d in
  check "newnym_forgets"
    (nym && shared = (2, 1, 1) && closed = 1 && anew = (3, 1, 1) && (not told_then) && all = 8 && answered && waits = (1, 0) && kept = 0
     && asks = (1, 1) && (not told_c4) && gone = (0, 0, 0) && slots = 0 && Lwt.is_sleeping others)
    "joins/fetches/HSDirs asked, two connections: %s; a NEWNYM (%b) and a third one: %s, %d circuit closed, a connection told of it %b; then %d of 8 HSDirs asked, all answered %b; a fetch that ends with a NEWNYM: %d descriptor kept, %d HSDir asked, told %b; the client gone: %s, %d build slots held; another client's fetch goes on %b"
    (show shared) nym (show anew) closed told_then all answered kept (snd asks) told_c4 (show gone) slots (Lwt.is_sleeping others)

(* A NEWNYM drops what is remembered of its client's onion services, as C
   tor's does (hs_client_purge_state), at once or, rate limited, when it
   takes effect; a join under way leaves nothing either, but does not take
   along what one begun after the NEWNYM leaves. Another client's stay. *)
let newnym_forgets () =
  newnym_fetches ();
  let t, r = eight_hsdirs () in
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(Lwt.return t) ~now:Mock.now ~sleep:Mock.sleep () in
  let a = Raw.cli_ip and b = Ipaddr.V4.of_string_exn "10.137.0.77" in
  Term.new_client ctx a;
  Term.new_client ctx b;
  let ida = Term.client_id ctx a and idb = Term.client_id ctx b in
  let service c = String.make 32 c in
  let desc owner c =
    Hashtbl.replace t.hs_descs (owner ^ "\000" ^ service c)
      { T.Client.hd_tp = T.Hs.current_period t.consensus;
        hd_desc = { T.Hs.intro_points = []; single_onion = false; revision = 1L; pow = None };
        hd_blinded = service 'B'; hd_at = Mock.now (); hd_failed = false; hd_pow_retry = 0. }
  in
  let left owner =
    let mine tbl = Hashtbl.fold (fun k _ n -> if String.starts_with ~prefix:(owner ^ "\000") k then n + 1 else n) tbl 0 in
    (mine t.hs_descs, mine (Compat.hs_asked t), mine t.hs_intro)
  in
  let join ip = ignore (outcome (T.Client.hs_circuit_for ~owner:(Term.client_id ctx ip) t ~isolation:(Term.isolation_id ctx ip) ~pubkey:(Lazy.force an_onion))) in
  r.dir_delay <- 50.;
  List.iter
    (fun (ip, id) ->
      desc id 'k';
      desc id 'l';
      T.Hs_pow.Intro_state.note_unreachable t.hs_intro ~now:(Mock.now ()) (id ^ "\000" ^ service 'k' ^ "\000" ^ service 'A');
      join ip)
    [ (a, ida); (b, idb) ];
  run_wait 60.;
  let before = left ida and before_b = left idb in
  Term.newnym ctx a;
  let at_once = left ida in
  (* what the join under way still leaves goes when it ends *)
  run_wait 45.;
  let during = left ida in
  run_wait 105.;
  let ended = Hashtbl.length t.hs_inflight = 0 && left ida = (0, 0, 0) and after_b = left idb in
  (* a second NEWNYM soon after another waits, and so does this *)
  Term.newnym ctx a;
  desc ida 'm';
  Term.newnym ctx a;
  let waits = left ida in
  run_wait 12.;
  let later = left ida in
  (* one join under way at the NEWNYM, the next begun after it *)
  join a;
  run_wait 60.;
  Term.newnym ctx a;
  join a;
  let two = Hashtbl.length t.hs_inflight in
  run_wait 300.;
  let after = left ida in
  let show (d, q, i) = Printf.sprintf "%d/%d/%d" d q i in
  check "newnym_forgets"
    (before = (2, 1, 1) && at_once = (0, 0, 0) && during = (0, 1, 0) && ended && waits = (1, 0, 0) && later = (0, 0, 0) && two = 2
     && after = (0, 1, 0) && before_b = (2, 1, 1) && after_b = before_b)
    "descriptors/requests/introduction failures of a client: %s, after its NEWNYM %s, with the join going on %s, that one ended: none left %b; a NEWNYM that waits: %s, then %s; %d joins, one of them begun after a NEWNYM, leave %s; another client's: %s, then %s"
    (show before) (show at_once) (show during) ended (show waits) (show later) two (show after) (show before_b) (show after_b)

(* ---------- qtb.SocksMux and the control port for browsers ---------- *)

(* The caller's end of a qtb.SocksMux call, frame by frame *)
module Caller = struct
  type t = {
    send : string -> unit;
    hang_up : unit -> unit;
    got : Buffer.t; (* everything the server wrote *)
    mutable stuck : unit Lwt.t; (* the server's writes wait for this *)
    ended : (unit, string) result Lwt.t;
  }

  let start ?(qube = "gvp-backend") ?(greet = true) ctx =
    let input, push = Lwt_stream.create () in
    let got = Buffer.create 1024 in
    let me = ref None in
    let write s =
      let* () = match !me with Some c -> c.stuck | None -> Lwt.return_unit in
      Buffer.add_string got s;
      Lwt.return_unit
    in
    let ended = Term.serve_call ctx ~qube ~read:(fun () -> Lwt_stream.get input) ~write in
    let c = { send = (fun s -> push (Some s)); hang_up = (fun () -> push None); got; stuck = Lwt.return_unit; ended } in
    me := Some c;
    if greet then c.send Mux.greeting;
    c

  let raw id ty flags len payload =
    let b = Bytes.create 8 in
    Bytes.set_int32_le b 0 (Int32.of_int id);
    Bytes.set_uint8 b 4 ty;
    Bytes.set_uint8 b 5 flags;
    Bytes.set_uint16_le b 6 len;
    Bytes.to_string b ^ payload

  let frame id ty payload = raw id ty 0 (String.length payload) payload
  let credit id n = frame id 5 (let b = Bytes.create 4 in Bytes.set_int32_le b 0 (Int32.of_int n); Bytes.to_string b)

  (* what came back: (stream, type, payload), oldest first *)
  let frames c =
    let s = Buffer.contents c.got in
    let n = String.length s in
    let g = String.length Mux.greeting in
    if n < g || String.sub s 0 g <> Mux.greeting then failwith "no greeting from the server";
    let rec go o acc =
      if o + 8 > n then List.rev acc
      else
        let l = String.get_uint16_le s (o + 6) in
        go (o + 8 + l) ((Int32.to_int (String.get_int32_le s o), Char.code s.[o + 4], String.sub s (o + 8) l) :: acc)
    in
    go g []

  let data c id = String.concat "" (List.filter_map (fun (i, t, p) -> if i = id && t = 2 then Some p else None) (frames c))
  let has c id ty = List.exists (fun (i, t, _) -> i = id && t = ty) (frames c)
  let alive c = Lwt.state c.ended = Lwt.Sleep

  let socks ?(auth = Some ("site", "nonce")) ?(host = "example.com") ?(port = 443) () =
    let str s = String.make 1 (Char.chr (String.length s)) ^ s in
    let dst = "\005\001\000\003" ^ str host ^ T.Wire.be16 port in
    match auth with None -> "\005\001\000" ^ dst | Some (u, p) -> "\005\001\002\001" ^ str u ^ str p ^ dst

  (* a stream with its whole SOCKS exchange at once, as qtb-socks may send it *)
  let connect ?auth ?host ?port c id = c.send (frame id 1 "" ^ frame id 2 (socks ?auth ?host ?port ()))

  let answer = "\005\002\001\000" ^ Socks.reply_ok
  let connected c id = let d = data c id in String.starts_with ~prefix:answer d || String.starts_with ~prefix:("\005\000" ^ Socks.reply_ok) d
  let body c id = let d = data c id and n = String.length answer in String.sub d n (String.length d - n)
end

let mux_world ?memory ?control_port () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  exits_take_ipv6 tor true;
  let ctx = Term.make_ctx ?memory ?control_port ~gw:Raw.gw ~tor:(Lwt.return tor) ~now:Mock.now ~sleep:Mock.sleep () in
  (ctx, tor, r)

(* wait until [f] holds, 5 real seconds at most *)
let until f =
  let rec go n = if f () then true else if n = 0 then false else (Raw.settle 0.01; go (n - 1)) in
  go 500

let broken rules = String.concat ", " (List.filter_map (fun (n, ok) -> if ok then None else Some n) rules)
let check_rules name rules fmt =
  Printf.ksprintf (fun s -> check name (broken rules = "") "%d rules; broken: %s%s" (List.length rules) (match broken rules with "" -> "none" | b -> b) s) fmt

(* a browser's streams, end to end: SOCKS inside, both directions, ends *)
let mux_streams () =
  let ctx, tor, r = mux_world () in
  r.fill <- 3;
  let c = Caller.start ctx in
  Caller.connect c 1;
  let ok1 = until (fun () -> Caller.connected c 1 && String.length (Caller.body c 1) = 3 * 498) in
  let flags = let _, b = List.hd r.begin_data in let i = String.index b '\000' in String.sub b (i + 1) (String.length b - i - 1) in
  c.send (Caller.frame 1 2 "GET / HTTP/1.0\r\n\r\n");
  let up = until (fun () -> r.data_from_client = 1) in
  Mock.end_last r;
  let fin = until (fun () -> Caller.has c 1 3) in
  let lingers = Raw.settle 0.05; Caller.alive c && not (Caller.has c 1 4) in
  c.send (Caller.frame 1 3 "" ^ Caller.frame 1 4 "" ^ Caller.frame 1 2 "late");
  (* the browser ends first: END goes to the exit *)
  Caller.connect c 5;
  let ok5 = until (fun () -> Caller.connected c 5) in
  let ends = r.ends_from_client in
  c.send (Caller.frame 5 3 "");
  let client_first = until (fun () -> r.ends_from_client = ends + 1 && Caller.has c 5 3) in
  (* a reset does the same, and nothing more comes for that stream *)
  Caller.connect c 6;
  let ok6 = until (fun () -> Caller.connected c 6) in
  c.send (Caller.frame 6 4 "");
  let reset = until (fun () -> r.ends_from_client = ends + 2) in
  Raw.settle 0.1;
  let after = not (Caller.has c 6 3 || Caller.has c 6 4) in
  let clean = ctx.n_flows = 0 && ctx.n_streams = 0 && Caller.alive c in
  c.hang_up ();
  let over = until (fun () -> Lwt.state c.ended = Lwt.Return (Ok ())) in
  check_rules "mux_streams"
    [ "SOCKS and data down", ok1; "BEGIN says IPv6 okay and preferred", flags = "\000\000\000\005"; "data up", up; "exit's END is EOF", fin;
      "then the stream waits for the caller", lingers; "frames for an ended stream ignored", ok5; "EOF from the caller ends it", client_first;
      "RESET too", ok6 && reset; "nothing after a RESET", after; "nothing left", clean; "the call ends well", over;
      "not counted as TCP clients' streams", T.Client.n_streams tor = 0 ] ""

(* who shares a circuit *)
let mux_isolation () =
  let ctx, tor, r = mux_world () in
  let a = Caller.start ctx and b = Caller.start ctx and other = Caller.start ~qube:"work" ctx in
  let circ c id auth =
    let n = List.length r.begin_data in
    Caller.connect ~auth c id;
    if not (until (fun () -> Caller.connected c id && List.length r.begin_data > n)) then failwith "no connection";
    fst (List.hd r.begin_data)
  in
  let site = Some ("site", "nonce") and site2 = Some ("site2", "nonce") in
  let a1 = circ a 1 site in
  let a2 = circ a 2 site and a3 = circ a 3 site2 and a4 = circ a 4 None in
  let b1 = circ b 1 site and o1 = circ other 1 site in
  let before = fst (T.Client.owned tor "qube gvp-backend") in
  a.hang_up ();
  let freed = until (fun () -> fst (T.Client.owned tor "qube gvp-backend") <= 3 && ctx.n_flows = 2) in
  T.Client.sweep tor;
  let left = fst (T.Client.owned tor "qube gvp-backend") in
  b.hang_up ();
  other.hang_up ();
  let empty = until (fun () -> Hashtbl.length ctx.calls = 0 && ctx.n_flows = 0 && T.Client.n_circuits tor = 0) in
  check_rules "mux_isolation"
    [ "same credentials share", a1 = a2; "others do not", List.length (List.sort_uniq compare [ a1; a3; a4 ]) = 3;
      "two calls of one qube never share", b1 <> a1; "nor two qubes", o1 <> a1 && o1 <> b1; "all of a qube's count as its own", before = 4;
      "a call that ends takes its circuits with it", freed && left = 1; "nothing left at the end", empty ]
    " (the calls' circuits: %d, after the first ended %d)" before left

(* what ends a call, and what does not *)
let mux_violations () =
  let f = Caller.frame in
  let opened = f 1 1 "" in
  let bad =
    [ "greeting", None, "QTBMUX2\n"; "http", None, "GET / HTTP/1.1\r\n"; "type 0", Some "", f 1 0 ""; "type 6", Some opened, f 1 6 "";
      "flags", Some "", Caller.raw 1 1 1 0 ""; "OPEN 0", Some "", f 0 1 ""; "OPEN with payload", Some "", f 1 1 "x"; "OPEN twice", Some opened, opened;
      "OPEN goes down", Some (f 7 1 ""), f 6 1 ""; "never opened", Some opened, f 2 2 "x"; "stream 0", Some opened, f 0 2 "x";
      "DATA too long", Some opened, Caller.raw 1 2 0 16385 ""; "EOF with payload", Some opened, f 1 3 "x"; "RESET with payload", Some opened, f 1 4 "x";
      "short WINDOW", Some opened, f 1 5 "abc"; "credit for nothing", Some opened, Caller.credit 1 1; "huge credit", Some opened, f 1 5 "\255\255\255\255";
    ]
  in
  (* in one piece, or the stream would be over (or have been read) before the last frame *)
  let at_once =
    [ "DATA after EOF", opened ^ f 1 2 "\005" ^ f 1 3 "" ^ f 1 2 "x"; "second EOF", opened ^ f 1 2 "\005" ^ f 1 3 "" ^ f 1 3 "";
      "DATA beyond the window", opened ^ String.concat "" (List.init 16 (fun _ -> f 1 2 (String.make 16384 'x'))) ^ f 1 2 "x" ]
  in
  let ends (name, before, frames) =
    let ctx, _, _ = mux_world () in
    let c = Caller.start ~greet:(before <> None) ctx in
    Option.iter c.send before;
    Raw.settle 0.02;
    let was = Caller.alive c in
    (* byte by byte: where a chunk ends must not matter *)
    String.iter (fun ch -> c.send (String.make 1 ch)) frames;
    let error = until (fun () -> match Lwt.state c.ended with Lwt.Return (Error _) -> true | _ -> false) in
    if was && error && ctx.n_flows = 0 then None else Some name
  in
  let ends_at_once (name, frames) =
    let ctx, _, _ = mux_world () in
    let c = Caller.start ctx in
    Raw.settle 0.02;
    c.send frames;
    if until (fun () -> match Lwt.state c.ended with Lwt.Return (Error _) -> true | _ -> false) then None else Some name
  in
  let survived = List.filter_map ends bad @ List.filter_map ends_at_once at_once in
  (* odd, but allowed *)
  let ctx, _, _ = mux_world () in
  let c = Caller.start ctx in
  c.send (f 1 1 "" ^ f 1 2 "" ^ Caller.credit 1 0 ^ f 1 4 "" ^ f 1 2 "x" ^ f 1 3 "" ^ f 1 3 "" ^ f 1 4 "" ^ Caller.credit 1 5 ^ f 0xFFFFFFF0 1 "" ^ f 0xFFFFFFFF 1 "");
  Raw.settle 0.1;
  let fine = Caller.alive c in
  (* no greeting at all *)
  let mute = Caller.start ~greet:false ctx in
  mute.send "QTB";
  run_wait 5.;
  let waits = Caller.alive mute in
  run_wait 6.;
  let ctx2, _, _ = mux_world () in
  ignore ctx2;
  check "mux_violations" (survived = [] && fine && waits && not (Caller.alive mute))
    "%d violations; the call went on after: %s; odd but allowed frames end it: %b; without a greeting it ends within 11 s: %b"
    (List.length bad + List.length at_once) (match survived with [] -> "none" | l -> String.concat ", " l) (not fine) (not (Caller.alive mute))

(* anything at all, cut anywhere: no exception gets out, a call that breaks
   the rules ends, and when it has ended nothing of it is left *)
let mux_fuzz () =
  let escaped = ref 0 in
  Lwt.async_exception_hook := (fun e -> incr escaped; Printf.printf "escaped: %s\n%!" (Printexc.to_string e));
  let seed = match Sys.getenv_opt "FUZZ_SEED" with Some s -> int_of_string s | None -> 1 in
  Random.init seed;
  let ctx, tor, r = mux_world () in
  let pick l = List.nth l (Random.int (List.length l)) in
  let bad = ref 0 and clean = ref 0 and late = ref 0 and frames = ref 0 in
  for round = 1 to 400 do
    r.fill <- pick [ 0; 0; 1; 60; 600 ];
    r.on_begin <- (fun ~circ:_ ~n:_ -> pick [ `Connected; `Connected; `Connected; `End 3; `Silent ]);
    let c = Caller.start ~qube:(Printf.sprintf "q%d" (round mod 3)) ctx in
    let next = ref 1 in
    let tame = Random.int 4 > 0 in
    let frame () =
      incr frames;
      let id = if Random.int 10 = 0 then Random.int 40 else max 1 (!next - 1 - Random.int 4) in
      match Random.int (if tame then 15 else 17) with
      | 0 | 1 | 2 | 3 ->
          let i = !next in
          next := i + 1 + Random.int 2;
          Caller.frame i 1 "" ^ if Random.bool () then Caller.frame i 2 (Caller.socks ~auth:(pick [ None; Some ("a", "b"); Some ("c", "d") ]) ()) else Caller.frame i 2 "PROTOCOLINFO\r\nAUTHENTICATE\r\nSETEVENTS CIRC STREAM\r\nGETINFO circuit-status\r\n"
      | 4 | 5 | 6 when not tame -> Caller.frame id 2 (String.init (Random.int 3000) (fun _ -> Char.chr (Random.int 256)))
      | 4 | 5 | 6 -> Caller.frame (!next) 1 "" ^ (let i = !next in incr next; Caller.frame i 2 (String.init (Random.int 300) (fun _ -> Char.chr (Random.int 256))))
      | 7 | 8 -> Caller.frame id 4 ""
      | 9 when not tame -> Caller.frame id 3 ""
      | 10 when not tame -> Caller.credit id (Random.int 100000)
      | 15 -> String.init (Random.int 20) (fun _ -> Char.chr (Random.int 256))
      | 16 -> Caller.raw id (Random.int 7) (Random.int 2) (Random.int 65536) ""
      | _ -> let i = !next in incr next; Caller.frame i 1 "" ^ Caller.frame i 2 "SIGNAL NEWNYM\r\n" ^ Caller.frame i 4 ""
    in
    let all = String.concat "" (List.init (1 + Random.int 40) (fun _ -> frame ())) in
    let rec send o =
      if o < String.length all then begin
        let n = min (String.length all - o) (1 + Random.int (pick [ 3; 100; 20000 ])) in
        c.send (String.sub all o n);
        if Random.int 3 = 0 then Raw.settle 0.;
        send (o + n)
      end
    in
    if Random.int 5 = 0 then c.stuck <- Lwt_unix.sleep 0.02;
    send 0;
    if Random.bool () then Raw.settle 0.002;
    c.hang_up ();
    if not (until (fun () -> not (Caller.alive c))) then incr late
    else match Lwt.state c.ended with Lwt.Return (Ok ()) -> incr clean | Lwt.Return (Error _) -> incr bad | _ -> incr late
  done;
  let left () = ctx.n_flows + Hashtbl.length ctx.calls + ctx.n_streams + T.Client.n_circuits tor + Browserctl.clients ctx.hub + ctx.pool.beside + ctx.hub.out in
  let nothing = until (fun () -> T.Client.sweep tor; left () = 0) in
  check "mux_fuzz" (!escaped = 0 && !late = 0 && nothing && !bad > 20 && !clean > 20)
    "400 calls, %d frames, seed %d: %d ended well, %d for a violation, %d not at all; exceptions that got out: %d; left: %d connections, %d calls, %d streams, %d circuits, %d subscribers"
    !frames seed !clean !bad !late !escaped ctx.n_flows (Hashtbl.length ctx.calls) ctx.n_streams (T.Client.n_circuits tor) (Browserctl.clients ctx.hub)

(* the window, both ways *)
let mux_window () =
  let ctx, _, r = mux_world () in
  let c = Caller.start ctx in
  (* down: 700 cells (348,600 bytes) for a caller that gives no credit *)
  r.fill <- 700;
  Caller.connect c 1;
  ignore (until (fun () -> String.length (Caller.data c 1) >= Mux.window));
  Raw.settle 0.2;
  let first = String.length (Caller.data c 1) in
  c.send (Caller.credit 1 100000);
  let all = until (fun () -> String.length (Caller.body c 1) = 700 * 498) in
  let biggest = List.fold_left (fun m (_, _, p) -> max m (String.length p)) 0 (Caller.frames c) in
  (* up: more than a window, given back as Tor takes it *)
  r.fill <- 0;
  Caller.connect c 2;
  ignore (until (fun () -> Caller.connected c 2));
  let socks = String.length (Caller.socks ()) in
  let given () = List.fold_left (fun n (i, t, p) -> if i = 2 && t = 5 then n + Int32.to_int (String.get_int32_le p 0) else n) 0 (Caller.frames c) in
  let credits () = count (fun (i, t, _) -> i = 2 && t = 5) (Caller.frames c) in
  for _ = 1 to 12 do c.send (Caller.frame 2 2 (String.make 16384 'u')) done;
  (* the stream's window at the exit is 500 cells: 196,608 bytes fit in *)
  let taken = until (fun () -> given () >= 131072) in
  let n = credits () and g = given () in
  check_rules "mux_window"
    [ "no byte beyond the window", first = Mux.window; "credit lets the rest through", all; "frames of 16 KB at most", biggest <= 16384;
      "credit for what Tor took", taken && g <= socks + (12 * 16384); "in steps of 64 KB", n <= g / Mux.credit_step; "the call goes on", Caller.alive c ]
    " (down: %d bytes without credit; up: %d bytes given back in %d steps)" first g n

(* uploads that Tor does not take: what they may hold, and that they end *)
let mux_held () =
  let ctx, _, _ = mux_world () in
  let c = Caller.start ctx in
  let n = 20 in
  for i = 1 to n do Caller.connect c i done;
  ignore (until (fun () -> List.for_all (Caller.connected c) (List.init n succ)));
  (* all on one circuit, whose exit gives no SENDME: it takes 1000 cells in all *)
  for i = 1 to n do
    for _ = 1 to 15 do c.send (Caller.frame i 2 (String.make 16384 'u')) done
  done;
  Raw.settle 0.2;
  let share = Hashtbl.find ctx.calls "qube gvp-backend" in
  let held = share.bytes in
  (* another qube is not held up, nor is another call of this one that holds nothing *)
  let other = Caller.start ~qube:"work" ctx and second = Caller.start ctx in
  Caller.connect other 1;
  Caller.connect second 1;
  let others = until (fun () -> Caller.connected other 1 && Caller.connected second 1) in
  let resets () = count (fun i -> Caller.has c i 4) (List.init n succ) in
  let early = resets () in
  run_wait (Mux.stall_timeout *. 15.);
  let late = resets () in
  (* and then the call is served again *)
  Caller.connect c 100;
  let again = until (fun () -> Caller.connected c 100) in
  let bytes = share.bytes in
  c.hang_up ();
  other.hang_up ();
  second.hang_up ();
  let zero = until (fun () -> share.bytes = 0 && ctx.n_flows = 0) in
  check_rules "mux_held"
    [ "held at most 2 MB and a frame", held >= Mux.held_max && held <= Mux.held_max + 65536; "others served meanwhile", others; "nothing reset at once", early = 0;
      "later one after the other is", late > 0 && late < n; "then the call goes on", again && bytes < Mux.held_max; "all given back at the end", zero ]
    " (held %d bytes; %d of %d streams reset)" held late n

(* The calls of a qube once they hold 2 MB together: one holds 2.4 MB that
   nobody takes, another 100 bytes that are taken after 40 s. The second is
   read all the time, as it holds little (Mux.held_floor), and keeps its
   stream. Before, it was not read while its 100 bytes waited, and its own
   timer reset its stream after 30 s, though that made no room. *)
let mux_stall () =
  let call share on_stream =
    let input, push = Lwt_stream.create () in
    let got = Buffer.create 1024 in
    let ended =
      Mux.serve ~share ~sleep:Mock.sleep
        ~read:(fun () -> Lwt_stream.get input)
        ~write:(fun s -> Buffer.add_string got s; Lwt.return_unit)
        on_stream
    in
    { Caller.send = (fun s -> push (Some s)); hang_up = (fun () -> push None); got; stuck = Lwt.return_unit; ended }
  in
  let upload id sizes = Caller.frame id 1 "" ^ String.concat "" (List.map (fun n -> Caller.frame id 2 (String.make n 'u')) sizes) in
  let full = List.init 15 (fun _ -> Mux.max_payload) in
  let nobody (_ : Conn.t) = Lwt.return_unit in
  let resets c = count (fun (_, ty, _) -> ty = 4) (Caller.frames c) in
  let share = Mux.new_share (Mux.new_pool ()) in
  (* 16 KB of the big one's are taken after 10 s, so its timer begins anew at 30 s and resets a stream at 60 s *)
  let opened = ref 0 in
  let big =
    call share (fun (c : Conn.t) ->
        incr opened;
        if !opened > 1 then Lwt.return_unit
        else
          let* () = wait 10. in
          let* _ = c.read () in
          Lwt.map ignore (c.read ()))
  in
  let taken = ref "" and streams = ref 0 in
  let small =
    call share (fun (c : Conn.t) ->
        incr streams;
        let* () = wait 40. in
        let* d = c.read () in
        taken := !taken ^ Option.value ~default:"" d;
        Lwt.map ignore (c.read ()))
  in
  (* all of it in one read *)
  big.send (Mux.greeting ^ String.concat "" (List.init 10 (fun i -> upload (i + 1) full)));
  run_wait 5.;
  let held = share.bytes in
  small.send (Mux.greeting ^ upload 1 [ 100 ]);
  run_wait 2.;
  (* its next stream is opened while the 100 bytes still wait *)
  small.send (Caller.frame 2 1 "");
  run_wait 3.;
  let meanwhile = !streams = 2 && !taken = "" in
  run_wait 40.;
  let kept = resets small = 0 && !taken = String.make 100 'u' and early = resets big in
  run_wait 25.;
  let late = resets big in
  (* after its next one, at 90 s, it holds less than the limit and is read again: only then does it see that its caller is gone *)
  run_wait 20.;
  big.hang_up ();
  small.hang_up ();
  let nothing = until (fun () -> share.bytes = 0) in
  (* a call that holds more than a little waits with the others, and loses its own stream when nothing of it moves *)
  let share = Mux.new_share (Mux.new_pool ()) in
  let big = call share nobody and more = call share nobody in
  let rest = Mux.held_max - 50 - (8 * 15 * Mux.max_payload) in
  let last = List.init (rest / Mux.max_payload) (fun _ -> Mux.max_payload) @ [ rest mod Mux.max_payload ] in
  big.send (Mux.greeting ^ String.concat "" (List.init 8 (fun i -> upload (i + 1) full)) ^ upload 9 last);
  run_wait 1.;
  more.send (Mux.greeting ^ upload 1 [ Mux.held_floor + 100 ]);
  run_wait 40.;
  let own = resets more = 1 && resets big = 0 in
  big.hang_up ();
  more.hang_up ();
  Raw.settle 0.05;
  check_rules "mux_stall"
    [ "the qube is at its limit", held >= Mux.held_max; "a call that holds little is read meanwhile", meanwhile; "its small upload is taken, not reset", kept;
      "the big call loses one in its turn", early = 0 && late = 1; "nothing left at the end", nothing; "a call that holds more loses its own", own ]
    " (%d bytes held; streams of the big call reset: %d, then %d)" held early late

(* what the calls of all qubes hold together is inside the clients' stack
   budget: uploads nobody takes, downloads the callers do not take *)
let mux_total () =
  let ctx, _, r = mux_world () in
  let budget = ctx.stack_budget in
  let held () = Term.stack_held ctx + ctx.pool.beside in
  let peak = ref 0 in
  let settle () = Raw.settle 0.05; peak := max !peak (held ()) in
  (* seven qubes' uploads that no exit takes, up to 2 MB each *)
  let up = List.init 7 (fun i -> Caller.start ~qube:(Printf.sprintf "up%d" i) ctx) in
  List.iter
    (fun c ->
      for i = 1 to 12 do Caller.connect c i done;
      ignore (until (fun () -> List.for_all (Caller.connected c) (List.init 12 succ)));
      for i = 1 to 12 do for _ = 1 to 15 do c.send (Caller.frame i 2 (String.make 16384 'u')) done done;
      settle ())
    up;
  let uploads = !peak and shed = ctx.stack_shed in
  let other = Caller.start ~qube:"work" ctx in
  Caller.connect other 1;
  let served = until (fun () -> Caller.connected other 1) in
  List.iter (fun (c : Caller.t) -> c.hang_up ()) (other :: up);
  let zero1 = until (fun () -> held () = 0 && ctx.n_flows = 0) in
  (* forty calls that take nothing of what they download *)
  r.fill <- 400;
  let down = List.init 40 (fun i -> Caller.start ~qube:(Printf.sprintf "down%d" (i mod 4)) ctx) in
  Raw.settle 0.05;
  List.iter (fun (c : Caller.t) -> c.stuck <- fst (Lwt.wait ())) down;
  List.iter (fun c -> for i = 1 to 3 do Caller.connect c i done) down;
  Raw.settle 0.5;
  let beside = ctx.pool.beside in
  let reader = Caller.start ~qube:"reader" ctx in
  Caller.connect reader 1;
  let fast = until (fun () -> Caller.connected reader 1 && String.length (Caller.body reader 1) = 400 * 498) in
  List.iter (fun (c : Caller.t) -> c.hang_up (); c.stuck <- Lwt.return_unit) (reader :: down);
  let zero2 = until (fun () -> held () = 0 && ctx.n_flows = 0) in
  (* short of memory: no new stream *)
  let level = ref `Ok in
  let ctx, _, _ = mux_world ~memory:(fun () -> !level) () in
  let c = Caller.start ctx in
  Caller.connect c 1;
  let before = until (fun () -> Caller.connected c 1) in
  level := `Critical;
  Caller.connect c 2;
  let refused = until (fun () -> Caller.has c 2 4) in
  level := `Ok;
  Caller.connect c 3;
  let again = until (fun () -> Caller.connected c 3) && not (Caller.has c 1 4) in
  check_rules "mux_total"
    [ "uploads inside the budget", uploads <= budget + (256 * 1024) + 65536; "by resetting some", shed > 0; "another qube is served", served;
      "nothing left", zero1 && zero2; "downloads inside an eighth of it, and a frame a call", beside <= (budget / 8) + (40 * (Mux.max_payload + 64));
      "a caller that reads gets its download", fast; "none new while memory is critical", before && refused; "then again", again ]
    " (uploads %d KB with %d resets, downloads %d KB, budget %d KB)" (uploads / 1024) shed (beside / 1024) (budget / 1024)

(* a window full of one-byte frames costs its bytes, not a string for each *)
let mux_tiny () =
  let ctx, _, _ = mux_world () in
  let c = Caller.start ctx in
  let live () = Gc.full_major (); (Gc.stat ()).live_words * 8 in
  Caller.connect c 1;
  ignore (until (fun () -> Caller.connected c 1));
  let one = Caller.frame 1 2 "x" in
  let chunk = String.concat "" (List.init 1000 (fun _ -> one)) in
  let base = live () in
  (* 250 cells' worth is all that leaves: writes of single bytes wait for the stream's window *)
  for _ = 1 to 250 do c.send chunk; Raw.settle 0.002 done;
  Raw.settle 0.3;
  let cost = live () - base in
  let share = Hashtbl.find ctx.calls "qube gvp-backend" in
  check "mux_tiny" (Caller.alive c && cost < 1_500_000)
    "250,000 one-byte frames on one stream: %d bytes held, %d bytes of memory" share.bytes cost

(* a caller that takes nothing *)
let mux_stuck () =
  let ctx, tor, r = mux_world () in
  r.fill <- 400;
  let c = Caller.start ctx in
  Raw.settle 0.05;
  c.stuck <- fst (Lwt.wait ());
  for i = 1 to 8 do Caller.connect c i done;
  Raw.settle 0.5;
  (* answers cost it nothing, so ask for as many as possible: opened and refused *)
  for i = 0 to 199 do c.send (String.concat "" (List.init 1000 (fun k -> Caller.frame (1000 + (i * 1000) + k) 1 ""))) done;
  Raw.settle 0.5;
  let live = Gc.full_major (); (Gc.stat ()).live_words * 8 in
  let other = Caller.start ~qube:"work" ctx in
  Caller.connect other 1;
  let served = until (fun () -> Caller.connected other 1 && String.length (Caller.body other 1) > 100000) in
  let flows = Term.flows_of ctx "qube gvp-backend" in
  c.hang_up ();
  c.stuck <- Lwt.return_unit;
  ignore tor;
  check_rules "mux_stuck"
    [ "another qube is served", served; "its share of connections at most", flows <= Term.max_flows_per_client ctx; "memory bounded", live < 40_000_000 ]
    " (%d connections open, %d bytes of memory)" flows live

(* limits of a call, and of a qube *)
let mux_limits () =
  let ctx, _, _ = mux_world () in
  let c = Caller.start ctx in
  for i = 1 to 300 do c.send (Caller.frame i 1 "") done;
  Raw.settle 0.2;
  let refused = count (fun (_, t, _) -> t = 4) (Caller.frames c) in
  let qube = Term.flows_of ctx "qube gvp-backend" in
  (* silent streams end like silent SOCKS clients do *)
  run_wait (Term.socks_timeout +. 5.);
  let after = ctx.n_flows in
  let more = List.init 40 (fun _ -> Caller.start ctx) in
  let others = List.init 40 (fun _ -> Caller.start ~qube:"work" ctx) in
  Raw.settle 0.1;
  let up l = count Caller.alive l in
  let a = up more and b = up others in
  List.iter (fun (c : Caller.t) -> c.hang_up ()) (c :: more @ others);
  Raw.settle 0.1;
  let again = Caller.start ctx in
  Raw.settle 0.05;
  check_rules "mux_limits"
    [ "256 streams a call", refused = 300 - Mux.max_streams && qube = Mux.max_streams; "silent streams end", after = 0; "32 calls a qube", a + 1 = Term.max_calls_per_qube;
      "the other qube has as many", b = Term.max_calls_per_qube; "a call that ended makes room", Caller.alive again ]
    " (%d of 300 streams refused; %d and %d calls)" refused (a + 1) b

(* a stream we ended, whose caller never answers *)
let mux_linger () =
  let ctx, _, r = mux_world () in
  let c = Caller.start ctx in
  Caller.connect c 1;
  ignore (until (fun () -> Caller.connected c 1));
  Mock.end_last r;
  ignore (until (fun () -> Caller.has c 1 3));
  c.send (Caller.frame 1 2 (String.make 16384 'x'));
  Raw.settle 0.1;
  let share = Hashtbl.find ctx.calls "qube gvp-backend" in
  let early = Caller.has c 1 4 and held = share.bytes in
  run_wait (Mux.linger +. 10.);
  check "mux_linger" ((not early) && held = 0 && Caller.has c 1 4 && Caller.alive c)
    "the exit ends a stream, the caller does not: data after that held: %d bytes; reset at once: %b, after %.0f s: %b" held early (Mux.linger +. 10.) (Caller.has c 1 4)

(* a caller whose pipe is never empty: its frames, for a stream that is
   over, count against no window, and each read returns at once. Everything
   else still gets its turns, one for each read. Before, it got none until
   the caller stopped. *)
let mux_yields () =
  let total = 2000 in
  let chunk = String.concat "" (List.init 100 (fun _ -> Caller.frame 1 4 "")) in
  let reads = ref 0 and turns = ref 0 and over = ref false in
  let read () =
    incr reads;
    if !reads = 1 then Lwt.return_some (Mux.greeting ^ Caller.frame 1 1 "" ^ Caller.frame 1 4 "")
    else if !reads <= total then Lwt.return_some chunk
    else Lwt.return_none
  in
  let rec other () =
    let* () = Lwt.pause () in
    if !over then Lwt.return_unit else (incr turns; other ())
  in
  let ended, others =
    Lwt_main.run
      (let beside = other () in
       let* ended =
         Mux.serve ~share:(Mux.new_share (Mux.new_pool ())) ~sleep:Mock.sleep ~read ~write:(fun _ -> Lwt.return_unit)
           (fun (c : Conn.t) -> Lwt.map ignore (c.read ()))
       in
       let others = !turns in
       over := true;
       let* () = beside in
       Lwt.return (ended, others))
  in
  check "mux_yields" (ended = Ok () && !reads = total + 1 && others >= total / 2)
    "%d reads that were ready at once; another thread had %d turns meanwhile; the call ended well: %b" !reads others (ended = Ok ())

(* internal addresses and onion names get a SOCKS answer, not a reset;
   before Tor is ready a connection waits for it, two minutes at most *)
let mux_refused () =
  let ready, _, r = mux_world () in
  let refused c = Caller.data c 1 = "\005\002\001\000" ^ Socks.reply_fail && Caller.alive c in
  let failed host =
    let c = Caller.start ready in
    Caller.connect ~host c 1;
    until (fun () -> Caller.has c 1 3) && refused c
  in
  let bad = [ "10.137.0.5"; "127.0.0.1"; "10.192.0.1"; "localhost"; "printer.local"; "abc.onion"; "0x7f.1" ] in
  let slipped = List.filter (fun h -> not (failed h)) bad in
  let asked = r.begins in
  let early ?host () =
    let tor, set = Lwt.wait () in
    let ctx = Term.make_ctx ~gw:Raw.gw ~tor ~now:Mock.now ~sleep:Mock.sleep () in
    let c = Caller.start ctx in
    Caller.connect ?host c 1;
    (ctx, c, set)
  in
  let _, c0, _ = early ~host:"10.137.0.5" () in
  let at_once = until (fun () -> refused c0) in
  let _, c1, set = early () and ctx2, c2, _ = early () in
  run_wait 60.;
  let waits = not (Caller.has c1 1 3 || Caller.has c2 1 3) in
  let flow, _ = Mock.mk_link () in
  Lwt.wakeup set (Compat.mk_client ~chan:(Compat.mk_chan flow) ());
  let served = until (fun () -> Caller.connected c1 1) in
  run_wait (Term.ready_timeout -. 50.);
  let gives_up = refused c2 in
  (* it counts until the caller has ended it too *)
  c2.send (Caller.frame 1 3 "");
  Raw.settle 0.1;
  let _, c3, _ = early () in
  Raw.settle 0.05;
  c3.hang_up ();
  Raw.settle 0.1;
  check "mux_refused" (slipped = [] && at_once && asked = 0 && waits && served && gives_up && ctx2.n_flows = 0 && not (Caller.alive c3))
    "%d hosts no exit is asked for, refused with a SOCKS reply; not so: %s (BEGIN cells: %d); before Tor is ready: local address refused at once %b, waits %b, served then %b, refused after %.0f s: %b"
    (List.length bad) (match slipped with [] -> "none" | l -> String.concat " " l) asked at_once waits served Term.ready_timeout gives_up

(* ---- the control port for browsers (Browserctl) ---- *)

let ask_tcp = ask

(* control commands on stream [id] of a call; the replies to the last ones *)
let ask (c : Caller.t) id cmds =
  let before = String.length (Caller.data c id) in
  c.send (Caller.frame id 2 (String.concat "" (List.map (fun s -> s ^ "\r\n") cmds)));
  Raw.settle 0.1;
  let d = Caller.data c id in
  String.sub d before (String.length d - before)

let control_open (c : Caller.t) id = c.send (Caller.frame id 1 ""); ask c id [ "AUTHENTICATE" ]

(* what Tor Browser asks, in its order, and how its parser wants it *)
let control_browser () =
  let ctx, tor, _ = mux_world () in
  let c = Caller.start ctx in
  let auth = control_open c 1 in
  let events = ask c 1 [ "SETEVENTS CIRC STREAM" ] in
  let none = ask c 1 [ "GETINFO circuit-status" ] in
  Caller.connect ~auth:(Some ("a \"b\\\001.example", "p")) c 2;
  ignore (until (fun () -> Caller.connected c 2));
  let ev = ask c 1 [] in
  let ev = if ev = "" then let d = Caller.data c 1 in let n = String.length (auth ^ events ^ none) in String.sub d n (String.length d - n) else ev in
  let p = List.hd (T.Client.circuits tor ~user:"qube gvp-backend/1") in
  let guard, mid, ex = match p.path with [ g; m; e ] -> (g, m, e) | _ -> failwith "path" in
  let fp (r : T.Netdoc.relay) = T.Wire.hex r.rsa_id in
  let zero = String.make 40 '0' in
  let path = Printf.sprintf "$%s~guard,$%s~%s,$%s~%s" zero (fp mid) mid.nickname (fp ex) ex.nickname in
  let status = ask c 1 [ "GETINFO circuit-status" ] in
  let bridge = ask c 1 [ "GETCONF BRIDGE" ] in
  let ns = ask c 1 [ "GETINFO ns/id/" ^ fp ex ] in
  let ns0 = ask c 1 [ "GETINFO ns/id/" ^ zero ] in
  let country = ask c 1 [ "GETINFO ip-to-country/" ^ Ipaddr.V4.to_string ex.ip ] in
  let r_fields s = match String.split_on_char '\n' s with _ :: r :: _ -> String.split_on_char ' ' (String.trim r) | _ -> [] in
  let all = Caller.data c 1 in
  c.send (Caller.frame 2 3 "");
  Raw.settle 0.1;
  let closed = contains (Caller.data c 1) " CLOSED " in
  let lines = String.split_on_char '\n' ev in
  let index f = let rec go i = function [] -> -1 | l :: r -> if f l then i else go (i + 1) r in go 0 lines in
  let built = index (String.starts_with ~prefix:(Printf.sprintf "650 CIRC %s BUILT %s " p.cid path))
  and sent = index (fun l -> contains l (Printf.sprintf " SENTCONNECT %s example.com:443 SOCKS_USERNAME=\"a \\\"b\\\\\\001.example\" SOCKS_PASSWORD=\"p\"" p.cid)) in
  check_rules "control_browser"
    [ "AUTHENTICATE", auth = "250 OK\r\n"; "SETEVENTS", events = "250 OK\r\n"; "no circuits yet", none = "250-circuit-status=\r\n250 OK\r\n";
      "CIRC BUILT comes first", built >= 0 && sent > built; "SENTCONNECT with quoted credentials", sent >= 0; "the stream's end", closed;
      "circuit-status", String.starts_with ~prefix:(Printf.sprintf "250+circuit-status=\r\n%s BUILT %s " p.cid path) status && String.ends_with ~suffix:"\r\n.\r\n250 OK\r\n" status;
      "no bridge", bridge = "250 Bridge\r\n"; "the exit's address", List.length (r_fields ns) = 9 && List.nth (r_fields ns) 6 = Ipaddr.V4.to_string ex.ip;
      "a stand-in for the guard", List.nth_opt (r_fields ns0) 6 = Some "0.0.0.0"; "country unknown", country = Printf.sprintf "250-ip-to-country/%s=??\r\n250 OK\r\n" (Ipaddr.V4.to_string ex.ip);
      "the guard never shows", not (contains all (fp guard) || contains all (Ipaddr.V4.to_string guard.ip) || contains all ("~" ^ guard.nickname ^ ",")) ] ""

(* everything else is refused, and nothing before AUTHENTICATE *)
let control_refused () =
  let ctx, tor, _ = mux_world () in
  let fresh cmd =
    let c = Caller.start ctx in
    c.send (Caller.frame 1 1 "" ^ Caller.frame 1 2 (cmd ^ "\r\n"));
    Raw.settle 0.05;
    (Caller.data c 1, Caller.has c 1 3)
  in
  let c = Caller.start ctx in
  ignore (control_open c 1);
  let refused = [ "SETCONF SocksPort=1"; "RESETCONF SocksPort"; "GETCONF SocksPort"; "GETINFO address"; "GETINFO config-text"; "GETINFO entry-guards";
      "GETINFO stream-status"; "GETINFO ns/all"; "GETINFO ns/id/zz"; "GETINFO orconn-status"; "GETINFO" ^ String.concat "" (List.init 17 (fun _ -> " version")); "GETINFO version address"; "SAVECONF"; "SIGNAL SHUTDOWN"; "SIGNAL"; "SIGNAL RELOAD";
      "TAKEOWNERSHIP"; "SETEVENTS CIRC ADDRMAP"; "SETEVENTS ORCONN"; "ATTACHSTREAM 1 2"; "EXTENDCIRCUIT 0"; "CLOSECIRCUIT 1"; "MAPADDRESS 1.2.3.4=a"; "ADD_ONION NEW:BEST"; "" ] in
  let taken = List.filter (fun cmd -> let r = ask c 1 [ cmd ] in not (String.length r > 4 && r.[0] = '5' && String.ends_with ~suffix:"\r\n" r && String.index r '\n' = String.length r - 1)) refused in
  let known = ask c 1 [ "GETINFO version"; "getinfo status/bootstrap-phase"; "GETINFO status/circuit-established consensus/valid-after"; "PROTOCOLINFO 1" ] in
  let valid = Browserctl.time ~sep:" " tor.consensus.valid_after in
  let quit = ask c 1 [ "QUIT"; "GETINFO version" ] in
  let d = Caller.start ctx in
  ignore (control_open d 1);
  let plus = ask d 1 [ "+LOADCONF"; "SocksPort 1"; "." ] in
  let e = Caller.start ctx in
  ignore (control_open e 1);
  e.send (Caller.frame 1 2 (String.make 5000 'a'));
  Raw.settle 0.1;
  (* pipelined, and cut anywhere *)
  let g = Caller.start ctx in
  g.send (Caller.frame 1 1 "");
  String.iter (fun ch -> g.send (Caller.frame 1 2 (String.make 1 ch))) "authenticate \"x\"\r\nGETINFO version\nGETINFO version\r\n";
  Raw.settle 0.1;
  let v = "250-version=" ^ Browserctl.version ^ "\r\n250 OK\r\n" in
  let first cmd = let r, closed = fresh cmd in String.starts_with ~prefix:"514 " r && closed in
  check_rules "control_refused"
    [ Printf.sprintf "refused with one 5xx line (not: %s)" (String.concat "; " taken), taken = []; "first AUTHENTICATE", first "GETINFO version" && first "SIGNAL NEWNYM" && first "SETEVENTS CIRC";
      "PROTOCOLINFO before it", contains (fst (fresh "PROTOCOLINFO")) "METHODS=NULL";
      "what sdwdate asks", known = v ^ "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n250-status/circuit-established=1\r\n250-consensus/valid-after=" ^ valid ^ "\r\n250 OK\r\n250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"" ^ Browserctl.version ^ "\"\r\n250 OK\r\n";
      "QUIT ends it", quit = "250 closing connection\r\n" && Caller.has c 1 3; "data commands end it", String.starts_with ~prefix:"510 " plus && String.index plus '\n' = String.length plus - 1 && Caller.has d 1 3;
      "so does an endless line", Caller.has e 1 3; "commands in pieces", Caller.data g 1 = "250 OK\r\n" ^ v ^ v ] ""

(* each client sees and changes its own *)
let control_apart () =
  let ctx, tor, r = mux_world () in
  let a = Caller.start ctx and b = Caller.start ctx in
  ignore (control_open a 1);
  ignore (control_open b 1);
  ignore (ask a 1 [ "SETEVENTS CIRC STREAM" ]);
  ignore (ask b 1 [ "SETEVENTS CIRC STREAM" ]);
  let seen (c : Caller.t) = Caller.data c 1 in
  let quiet = seen b in
  Caller.connect a 2;
  ignore (until (fun () -> Caller.connected a 2));
  Raw.settle 0.05;
  let b_hears_nothing = seen b = quiet and b_sees_none = ask b 1 [ "GETINFO circuit-status" ] = "250-circuit-status=\r\n250 OK\r\n" in
  Caller.connect b 2;
  ignore (until (fun () -> Caller.connected b 2));
  let circ_of () = fst (List.hd r.begin_data) in
  let b1 = circ_of () in
  Caller.connect a 3;
  ignore (until (fun () -> Caller.connected a 3));
  let a1 = circ_of () in
  (* one that is still being built when NEWNYM comes is not used after it either *)
  Caller.connect ~auth:(Some ("new", "p")) ~port:80 a 4;
  a.send (Caller.frame 1 2 "SIGNAL NEWNYM\r\n");
  Caller.connect ~auth:(Some ("new", "p")) ~port:80 a 5;
  ignore (until (fun () -> Caller.connected a 4 && Caller.connected a 5));
  let racing = match r.begin_data with (x, _) :: (y, _) :: _ -> x <> y | _ -> false in
  Caller.connect a 6;
  ignore (until (fun () -> Caller.connected a 6));
  let a2 = circ_of () in
  Caller.connect b 3;
  ignore (until (fun () -> Caller.connected b 3));
  let b2 = circ_of () in
  let streams_live = Caller.connected a 2 && not (Caller.has a 2 3 || Caller.has a 2 4) in
  let n c = List.length (T.Client.circuits tor ~user:c) in
  let before = n "qube gvp-backend/1" in
  a.send (Caller.frame 2 3 "" ^ Caller.frame 3 3 "");
  Raw.settle 0.1;
  T.Client.sweep tor;
  let after = n "qube gvp-backend/1" in
  check_rules "control_apart"
    [ "no events of another call", b_hears_nothing; "nor its circuits", b_sees_none; "NEWNYM gives new circuits", a2 <> a1; "also past one being built", racing;
      "streams go on", streams_live; "the other call keeps its own", b2 = b1; "an old circuit goes with its last stream", after = before - 1;
      "CLOSED is told", contains (seen a) " CLOSED $" ]
    " (circuits of the call that asked: %d, then %d)" before after

(* What is remembered of onion services is a call's own, for another call
   of the qube could time what it has: each fetches its descriptors itself,
   its NEWNYM leaves the others' alone, and all of it goes when the call
   ends, whatever other calls are open. The shares are the qube's. Before,
   all of this was one for all calls of a qube, until the last had ended. *)
let mux_onion () =
  let t, r = eight_hsdirs () in
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(Lwt.return t) ~now:Mock.now ~sleep:Mock.sleep () in
  let pubkey = Lazy.force an_onion in
  let ida = "qube gvp-backend/1" and idb = "qube gvp-backend/2" and idc = "qube gvp-backend/3" in
  let visit c id = Caller.connect ~host:(onion_of_key pubkey ^ ".onion") ~port:80 c id in
  let asked () = List.length (hsdirs_asked r) in
  let fetch id = Hashtbl.find_opt t.hs_fetching (id ^ "\000" ^ pubkey) in
  let same p q = match (p, q) with Some p, Some q -> p == q | _ -> false in
  let service c = String.make 32 c in
  let desc ?(age = 0.) id c =
    Hashtbl.replace t.hs_descs (id ^ "\000" ^ service c)
      { T.Client.hd_tp = T.Hs.current_period t.consensus;
        hd_desc = { T.Hs.intro_points = []; single_onion = false; revision = 1L; pow = None };
        hd_blinded = service 'B'; hd_at = Mock.now () -. age; hd_failed = false; hd_pow_retry = 0. }
  in
  let left id =
    let mine tbl = Hashtbl.fold (fun k _ n -> if String.starts_with ~prefix:(id ^ "\000") k then n + 1 else n) tbl 0 in
    (mine t.hs_descs, mine (Compat.hs_asked t), mine t.hs_intro)
  in
  let a = Caller.start ctx in
  let b = Caller.start ctx in
  List.iter
    (fun id ->
      desc id 'k';
      T.Hs_pow.Intro_state.note_unreachable t.hs_intro ~now:(Mock.now ()) (id ^ "\000" ^ service 'k' ^ "\000" ^ service 'A'))
    [ ida; idb ];
  (* every answer of an HSDir takes 50 s: the fetches last *)
  r.dir_delay <- 50.;
  visit a 1;
  run_wait 5.;
  let first = asked () in
  visit b 1;
  run_wait 5.;
  let second = asked () in
  let share = Hashtbl.find_opt t.client_waiting "qube gvp-backend" in
  let fa = fetch ida and fb = fetch idb in
  ignore (control_open b 2);
  let told = ask b 2 [ "SIGNAL NEWNYM" ] in
  run_wait 2.;
  let goes_on = same fa (fetch ida) && left ida = (1, 1, 1) in
  let anew = Option.is_some (fetch idb) && (not (same fb (fetch idb))) && asked () = 1 && left idb = (0, 1, 0) in
  a.hang_up ();
  let over = until (fun () -> not (Caller.alive a)) in
  let at_end = left ida in
  run_wait 5.;
  let gone = at_end = (0, 0, 0) && left ida = (0, 0, 0) && Option.is_none (fetch ida) && asked () = 0 in
  let stays = Caller.alive b && Option.is_some (fetch idb) && left idb = (0, 1, 0) in
  let c = Caller.start ctx in
  visit c 1;
  run_wait 5.;
  let third = asked () in
  (* a descriptor over an hour old stays while its own call is connected to the service *)
  let flow, _ = Mock.mk_link () in
  let circ = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow)) in
  ignore (T.Client.hs_hold t ~key:(idb ^ " socks\000onion\000" ^ service 'u') ~owner:"qube gvp-backend" circ);
  desc idb 'u' ~age:3700.;
  desc idc 'u' ~age:3700.;
  T.Client.sweep_hs t;
  let has id = Hashtbl.mem t.hs_descs (id ^ "\000" ^ service 'u') in
  check_rules "mux_onion"
    [ "each call asks an HSDir itself", first = 1 && second = 1; "both count in the qube's share", share = Some 2;
      "a NEWNYM leaves the other call's fetch and memory", told = "250 OK\r\n" && goes_on; "and begins its own anew", anew;
      "a call that ends is forgotten, another still open", over && gone; "which keeps its own", stays; "a later call asks itself", third = 1;
      "a descriptor in use is kept, for its call only", has idb && not (has idc) ]
    " (HSDirs asked by the first call %d, the second %d, one after the first had ended %d)" first second third

(* The key of an onion name is checked (over 1 ms) once for each join that
   begins, and not at all for a connection that shares a circuit or waits
   for a join, or that a cap refuses. Before, it was checked twice for every
   connection, ahead of everything that could refuse it. *)
let onion_key_once () =
  let t, r = eight_hsdirs () in
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(Lwt.return t) ~now:Mock.now ~sleep:Mock.sleep () in
  let owner = "qube gvp-backend" in
  let first = Lazy.force an_onion in
  let second = Result.get_ok (T.Hs.parse_address "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion") in
  (* on the curve, of order 4 *)
  let torsion = String.make 32 '\000' in
  let c = Caller.start ctx in
  let visit id key =
    let before = !T.Hs.key_checks in
    Caller.connect ~host:(onion_of_key key ^ ".onion") ~port:80 c id;
    run_wait 2.;
    !T.Hs.key_checks - before
  in
  let refused id = Caller.data c id = "\005\002\001\000" ^ Socks.reply_fail in
  let joins () = Hashtbl.length t.hs_inflight in
  (* every answer of an HSDir takes 50 s: the join lasts *)
  r.dir_delay <- 50.;
  let begins = visit 1 first in
  let begun = joins () = 1 && not (refused 1) in
  let waits = visit 2 first in
  let waiting = joins () = 1 && not (refused 2) in
  let bad = visit 3 torsion in
  let kept_out = joins () = 1 && refused 3 in
  (* the client's share of circuits waiting to be built is full *)
  let now_waiting = T.Client.count t.client_waiting owner in
  Hashtbl.replace t.client_waiting owner T.Client.max_waiting_per_client;
  let capped = visit 4 second in
  let capped_out = joins () = 1 && refused 4 in
  Hashtbl.replace t.client_waiting owner now_waiting;
  (* a circuit to the second service is there *)
  let key = Hashtbl.fold (fun k _ _ -> k) t.hs_inflight "" in
  let flow, _ = Mock.mk_link () in
  let circ = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow)) in
  let held = T.Client.hs_hold t ~key:(String.sub key 0 (max 0 (String.length key - 32)) ^ second) ~owner circ in
  let shares = visit 5 second in
  let shared = held && joins () = 1 in
  check_rules "onion_key_once"
    [ "a join begins: one check", begins = 1 && begun; "another connection waits for it: none", waits = 0 && waiting;
      "a key that is none: one, and it is refused", bad = 1 && kept_out; "refused by a cap: none", capped = 0 && capped_out;
      "on a circuit that is there: none", shares = 0 && shared ]
    " (checks: %d, %d, %d, %d, %d)" begins waits bad capped shares

(* What is remembered of onion services has room for all users together. A
   user that fills a table loses its own oldest entries, and one that comes
   later gets its part from it, not from a user that has only a few. The
   calls of one qube have one such part together. Before, the oldest entry
   went, whoever it was of. *)
let onion_tables () =
  let clock = ref (Mock.now ()) in
  let t = Compat.mk_client ~net:{ Mock.net with T.Io.now = (fun () -> !clock) } () in
  let drive tbl ~most insert =
    let key u i = T.Client.user_key u (string_of_int i) in
    let add u n = for i = 1 to n do clock := !clock +. 0.001; insert (key u i) done in
    let held u = Hashtbl.fold (fun k _ n -> if String.starts_with ~prefix:(T.Client.user_key u "") k then n + 1 else n) tbl 0 in
    add "few" 2;
    add "many" (most + 6);
    let own = held "few" = 2 && held "many" = most - 2 in
    add "later" (most / 2);
    let f = held "few" and m = held "many" and l = held "later" in
    let part = f = 2 && l = most / 3 && m = most - 2 - l in
    let oldest = (not (Hashtbl.mem tbl (key "later" 1))) && Hashtbl.mem tbl (key "later" (most / 2)) in
    (* eight calls of one qube have one part together, a quarter with four owners there: it comes from the one that holds most *)
    let calls = List.init 8 (fun c -> Printf.sprintf "qube/%d" (c + 1)) in
    List.iter (fun u -> add u (most / 4)) calls;
    let q = List.fold_left (fun sum u -> sum + held u) 0 calls in
    let qube = held "few" = 2 && held "later" = l && q = most / 4 && held "many" = m - q in
    (own && part && oldest && qube, Printf.sprintf "%d/%d/%d, then %d for the calls of a qube" f m l q)
  in
  let tp = T.Hs.current_period t.consensus in
  let fetch ~accept:_ = Lwt.return ({ T.Hs.intro_points = []; single_onion = false; revision = 1L; pow = None }, String.make 32 'b') in
  let descs, d =
    drive t.hs_descs ~most:T.Client.max_hs_descs (fun key ->
        ignore (Lwt_main.run (T.Client.hs_cached_descriptor ~now:!clock ~tp ~fresh:false ~fetch t.hs_descs key)))
  in
  let hsdir = (Mock.relays ()).(0) in
  let asked, a = drive t.hs_asked ~most:T.Client.max_hs_descs (fun key -> T.Client.note_asked t key hsdir) in
  let intro, i =
    drive t.hs_intro ~most:T.Hs_pow.Intro_state.max_entries (fun key ->
        T.Hs_pow.Intro_state.note_unreachable t.hs_intro ~now:!clock key)
  in
  check_rules "onion_tables"
    [ "descriptors", descs; "HSDirs asked", asked; "introduction points' failures", intro ]
    " (held by a user with 2, one that fills the table, a later one: %s, %s, %s)" d a i

(* New joins with onion services: for each call 32 at once, then 2 a minute;
   for an attached qube 16, then 2 a second. What is past that is refused
   before the key is checked. The calls of one qube have four times that
   together, so that new calls bring no more. The client's clock stands
   still but for the steps made here; each join ends at once, as no HSDir is
   known. *)
let onion_join_rate () =
  let clock = ref (Mock.now ()) in
  let t = Compat.mk_client ~net:{ Mock.net with T.Io.now = (fun () -> !clock) } () in
  let pubkey = Lazy.force an_onion in
  let n = ref 0 in
  let limited ?(owner = "qube") ?(joins = T.Client.call_joins) user k =
    count (fun s -> contains s "too many new onion-service connections")
      (List.init k (fun _ ->
           incr n;
           Lwt_main.run
             (outcome (T.Client.hs_circuit_for ~owner ~user ~joins t ~isolation:(Printf.sprintf "%s socks%d" user !n) ~pubkey))))
  in
  let attached = limited ~owner:"10.137.0.5" ~joins:T.Client.qube_joins "10.137.0.5" in
  let before = !T.Hs.key_checks in
  let burst = limited "qube/1" 32 in
  let past = limited "qube/1" 1 in
  let checks = !T.Hs.key_checks - before in
  let other = limited "qube/2" 1 in
  (* no way around it for a call that sends NEWNYM *)
  T.Client.forget_user t "qube/1";
  let newnym = limited "qube/1" 1 in
  let buckets = Hashtbl.length t.hs_joins in
  let qube = attached 16 in
  let qube_past = attached 1 in
  clock := !clock +. 1.;
  let qube_second = attached 3 and second = limited "qube/1" 1 in
  clock := !clock +. 60.;
  let minute = limited "qube/1" 3 in
  let kept = Hashtbl.mem t.hs_joins "qube/1" && not (Hashtbl.mem t.hs_joins "10.137.0.5") in
  clock := !clock +. 1000.;
  T.Client.sweep_hs t;
  let left = Hashtbl.length t.hs_joins + Hashtbl.length t.hs_owner_joins in
  (* four new calls use up what their qube has; a fifth gets nothing, another qube's call does *)
  let together = List.fold_left (fun r i -> r + limited (Printf.sprintf "qube/%d" i) 32) 0 [ 3; 4; 5; 6 ] in
  let fifth = limited "qube/7" 1 in
  let elsewhere = limited ~owner:"other" "other/1" 1 in
  check_rules "onion_join_rate"
    [ "32 at once", burst = 0; "the 33rd is refused", past = 1; "its key is not checked", checks = 32; "another call has its own", other = 0;
      "a NEWNYM gives no more", newnym = 1; "none more after a second", second = 1; "2 more after a minute", minute = 1;
      "an attached qube: 16 at once, 2 more after a second", qube = 0 && qube_past = 1 && qube_second = 1;
      "nothing is kept once it is full again", buckets = 2 && kept && left = 0;
      "the calls of one qube: 128 at once together", together = 0 && fifth = 1; "another qube has its own", elsewhere = 0 ]
    " (refused of 32: %d; of 3 a minute later: %d; an attached qube's: %d, %d, %d; key checks: %d; buckets: %d, then %d)" burst minute qube
    qube_past qube_second checks buckets left

(* Every cell of a circuit was asked for or is owed; one that is not closes
   it (C tor drops many of them and goes on): padding, a command that no
   client gets, a cell to a stream that is not open. What an honest exit
   may still send for a stream just closed is taken: here its END, and the
   END after a RESOLVED. *)
let circuit_strict () =
  let fresh () =
    let flow, r = Mock.mk_link () in
    let c = Lwt_main.run (T.Circuit.create_fast Mock.net (Compat.mk_chan flow)) in
    let send ?(n = 1) rcmd stream =
      let ci = Hashtbl.find r.circs c.id in
      for _ = 1 to n do Mock.reply r c.id ci ~hop:0 { T.Cell.Relay.rcmd; stream; data = "\006" } done;
      Raw.settle 0.2
    in
    (c, send)
  in
  let module R = T.Cell.Relay in
  let stream c = Lwt_main.run (T.Circuit.begin_dir c) in
  let after f = let c, send = fresh () in f c send; Option.value ~default:"alive" c.T.Circuit.dead in
  let closed c = let s = stream c in Lwt_main.run (T.Circuit.close s); Raw.settle 0.2; s.T.Circuit.sid in
  let dies = [
    "padding", after (fun _ send -> send R.drop 0);
    "padding on a stream", after (fun c send -> send R.drop (stream c).sid);
    "an unknown command", after (fun _ send -> send 99 0);
    "an unknown command on a stream", after (fun c send -> send 99 (stream c).sid);
    "one DATA cell to a stream never opened", after (fun _ send -> send R.data 77);
    "END to a stream never opened", after (fun _ send -> send R.end_ 77);
    "SENDME to a stream never opened", after (fun _ send -> send R.sendme 77);
    "an unknown command to a closed stream", after (fun c send -> send 99 (closed c));
    "more to a closed stream than it is owed", after (fun c send -> send ~n:3 R.end_ (closed c)) ]
  in
  let lives = [
    "END to a closed stream", after (fun c send -> send R.end_ (closed c));
    "a window of DATA and END to a closed stream", after (fun c send -> let sid = closed c in send ~n:500 R.data sid; send R.end_ sid);
    "an answer, then END", after (fun c send ->
        let p = T.Circuit.open_with c `Resolve R.resolve "a.example\000" in
        Raw.settle 0.2;
        let sid = Hashtbl.fold (fun sid _ _ -> sid) c.streams 0 in
        send R.resolved sid; ignore (Lwt_main.run p); send R.end_ sid) ]
  in
  check_rules "circuit_strict"
    (List.map (fun (n, r) -> (n ^ " closes the circuit", r <> "alive")) dies @ List.map (fun (n, r) -> (n ^ ": taken", r = "alive")) lives)
    " (%s)" (String.concat "; " (List.map (fun (n, r) -> n ^ ": " ^ r) (dies @ lives)))

(* NEWNYM is rate limited here as on Whonix's port: one at once, then one
   deferred to 10 s after it, more fold into that; for each call, and the
   timer goes with the call. Before, every one acted at once. *)
let control_newnym () =
  let ctx, _, _ = mux_world () in
  let ida = "qube gvp-backend/1" and idb = "qube gvp-backend/2" in
  let a = Caller.start ctx in
  let b = Caller.start ctx in
  ignore (control_open a 1);
  ignore (control_open b 1);
  let state id = (match Hashtbl.find_opt ctx.nyms id with Some (e : Term.epoch) -> e.nym.epoch | None -> 0), ctx.control.timers in
  let told = ask a 1 [ "SIGNAL NEWNYM"; "SIGNAL NEWNYM"; "SIGNAL NEWNYM" ] in
  let at_once = state ida in
  ignore (ask b 1 [ "SIGNAL NEWNYM" ]);
  let other = state idb in
  run_wait 11.;
  let later = state ida in
  (* the next one waits from the deferred one on, and its call ends first *)
  ignore (ask a 1 [ "SIGNAL NEWNYM" ]);
  let waits = state ida in
  a.hang_up ();
  let over = until (fun () -> not (Caller.alive a)) in
  Raw.settle 0.05;
  let gone = ctx.control.timers = 0 && not (Hashtbl.mem ctx.nyms ida) in
  check_rules "control_newnym"
    [ "each is answered", told = "250 OK\r\n250 OK\r\n250 OK\r\n"; "one acts at once, one waits", at_once = (1, 1); "another call's is its own", other = (1, 1);
      "the one that waits acts after 10 s", later = (2, 0); "10 s count from it", waits = (2, 1); "nothing left with the call", over && gone ]
    " (epoch and timers: %d/%d, then %d/%d)" (fst at_once) (snd at_once) (fst later) (snd later)

(* on port 9051 for attached qubes only where it is asked for; without it
   Whonix's (Control) answers there, which lists no client's circuits *)
let control_tcp () =
  let version v = Printf.sprintf "250 OK\r\n250-version=%s\r\n250 OK\r\n" v in
  let browsers = version Browserctl.version ^ "250 Bridge\r\n" and whonix = version Control.version ^ Control.filtered in
  let answers control_port want =
    let t = Raw.create ~tor:(fake_ready ()) ~dport:Control.port () in
    let t = if control_port then { t with ctx = Term.make_ctx ~control_port ~gw:Raw.gw ~tor:(fake_ready ()) ~now:Mock.now ~sleep:Mock.sleep () } else t in
    answered want (ask_tcp t ~sport:41000 "AUTHENTICATE\r\nGETINFO version\r\nGETCONF BRIDGE\r\n" want)
  in
  let on = answers true browsers and off = answers false whonix in
  check "control_tcp" (on && off) "port 9051 with the option: the browsers' answers %b; without it: Whonix's %b" on off

(* a client that takes no events, too many connections, silence *)
let control_limits () =
  let ctx, _, _ = mux_world () in
  let c = Caller.start ctx in
  let conns = List.init 6 succ in
  List.iter (fun i -> ignore (control_open c i)) conns;
  let open_ = count (fun i -> Caller.data c i = "250 OK\r\n" && not (Caller.has c i 4)) conns in
  ignore (ask c 1 [ "SETEVENTS STREAM" ]);
  (* its window is used up, nothing is given back, events go on *)
  let subs () = List.length (Browserctl.subs ctx.hub "qube gvp-backend/1") in
  let before = subs () in
  for _ = 1 to 3000 do Browserctl.publish ctx.hub ~id:"qube gvp-backend/1" "STREAM" (fun () -> String.make 200 'e') done;
  Raw.settle 0.3;
  let dropped = Caller.has c 1 4 && subs () = before - 1 in
  c.send (Caller.frame 10 1 "" ^ Caller.frame 10 2 "P");
  run_wait (Browserctl.auth_timeout +. 5.);
  let silent = Caller.has c 10 3 in
  let stays = Caller.data c 2 = "250 OK\r\n" && not (Caller.has c 2 3) in
  c.hang_up ();
  let none = until (fun () -> Browserctl.clients ctx.hub = 0) in
  check_rules "control_limits"
    [ "4 connections a client", open_ = Browserctl.max_connections; "one that takes no events is dropped", dropped; "one that says nothing ends", silent;
      "one that has authenticated stays", stays; "all gone with the call", none ] " (%d of 6 open)" open_

(* ---------- driver ---------- *)

let tests =
  [ ("socks_stuck", 20., socks_stuck); ("refused", 20., refused); ("rx_tiny", 1., rx_tiny); ("ooo", 1., ooo);
    ("rx_parked", 1., rx_parked); ("vanish", 20., vanish); ("end_unread", 10., end_unread);
    ("paused_download", 30., paused_download); ("drop_client", 5., drop_client);
    ("tcp_outage", 20., tcp_outage); ("stall_write", 100., stall_write); ("close_hang", 100., close_hang);
    ("ended_uncounted", 1., ended_uncounted); ("cap_during_build", 1., cap_during_build); ("dead_streams", 1., dead_streams);
    ("room_before_build", 1., room_before_build); ("cancelled_writer", 1., cancelled_writer); ("end_reasons", 1., end_reasons);
    ("dir_newlines", 1., dir_newlines); ("dir_flags", 1., dir_flags); ("dir_md_newlines", 1., dir_md_newlines); ("dir_certs_time", 1., dir_certs_time);
    ("dir_error_text", 1., dir_error_text); ("dir_unverified_text", 1., dir_unverified_text); ("dir_flag_collide", 1., dir_flag_collide); ("dir_digest_runs", 1., dir_digest_runs); ("dir_trickle", 100., dir_trickle); ("guard_md", 1., guard_md);
    ("guard_down", 10., guard_down); ("md_withheld", 1., md_withheld); ("flow_table_full", 1., flow_table_full);
    ("memory_policy", 1., memory_policy); ("client_share_flows", 1., client_share_flows); ("syn_share", 1., syn_share);
    ("stream_share", 1., stream_share); ("circuit_share", 1., circuit_share); ("build_share", 1., build_share);
    ("keepalive", 100., keepalive); ("begin_flags", 1., begin_flags); ("socks_ports", 1., socks_ports);
    ("socks_keys", 1., socks_keys); ("socks_http", 1., socks_http); ("socks_http_flow", 1., socks_http_flow);
    (* SOCKS RESOLVE / RESOLVE_PTR as C tor, and a FIN after every error reply (2026-12-17) *)
    ("socks_resolve_parse", 1., socks_resolve_parse); ("socks_resolve", 1., socks_resolve);
    ("socks_resolve_fail", 20., socks_resolve_fail); ("socks_error_fin", 1., socks_error_fin);
    ("queue_share", 1., queue_share); ("slot_share", 1., slot_share);
    ("client_gen", 1., client_gen); ("circuit_share_evict", 1., circuit_share_evict); ("socks_wiring", 1., socks_wiring); ("tx_inflight", 1., tx_inflight);
    ("guard_replaced", 100., fun () -> guard_replaced ~pinned:false ());
    ("pinned_guard_kept", 100., fun () -> guard_replaced ~pinned:true ());
    ("network_down", 100., fun () -> guard_replaced ~network:false ~pinned:false ());
    ("automap_flood", 1., automap_flood); ("log_flood", 1., log_flood); ("clock_step", 1., clock_step);
    ("torsignal", 1., torsignal);
    ("signal_single_flight", 1., fun () -> let ok, m = Checks_a.signal_single_flight () in check "signal_single_flight" ok "%s" m); ("uplink_backoff", 1., fun () -> let ok, m = Checks_a.uplink_backoff () in check "uplink_backoff" ok "%s" m); ("uplink_flows_raise", 1., fun () -> let ok, m = Checks_a.uplink_flows_raise () in check "uplink_flows_raise" ok "%s" m);
    ("uplink_refused", 1., fun () -> let ok, m = Checks_a.uplink_refused () in check "uplink_refused" ok "%s" m);
    ("uplink_rebuild_deadline", 1., fun () -> let ok, m = Checks_a.uplink_rebuild_deadline () in check "uplink_rebuild_deadline" ok "%s" m);
    (* the independent review's demonstrations (2026-12-14) *)
    ("review_http_leak", 1., review_http_leak); ("review_padded", 1., review_padded);
    ("review_automap_hog", 1., review_automap_hog); ("review_padded_ooo", 1., review_padded_ooo);
    ("review_primary_return", 100., review_primary_return); ("review_guard_budget", 100., review_guard_budget);
    ("stale_abort", 1., stale_abort); ("ooo_scaled", 1., ooo_scaled); ("socks_leftover", 20., socks_leftover);
    (* large segments, now that the uplink takes aggregated frames (2026-12-17) *)
    ("gso_gate", 1., gso_gate); ("gso_inorder", 1., gso_inorder); ("gso_ooo", 1., gso_ooo);
    ("gso_past_window", 1., gso_past_window); ("gso_overlap", 1., gso_overlap); ("gso_unread", 1., gso_unread); ("gso_ooo_total", 1., gso_ooo_total);
    ("gso_frames", 1., gso_frames);
    ("certs_der", 1., fun () -> let ok, m = Checks_c.certs_der () in check "certs_der" ok "%s" m); ("synrcvd_rst", 50., fun () -> let ok, m = Checks_c.synrcvd_rst () in check "synrcvd_rst" ok "%s" m); ("closing_cap", 5., fun () -> let ok, m = Checks_c.closing_cap () in check "closing_cap" ok "%s" m); ("closing_bytes", 1., fun () -> let ok, m = Checks_c.closing_bytes () in check "closing_bytes" ok "%s" m); ("buckets_forget", 1., fun () -> let ok, m = Checks_c.buckets_forget () in check "buckets_forget" ok "%s" m);
    (* sequence numbers across 2^31 and 2^32, and the second review's large-segment cases (2026-12-17) *)
    ("wrap_client", 1., wrap_client); ("wrap_uplink", 1., wrap_uplink); ("wrap_honest", 1., wrap_honest);
    ("gso_zero_window", 1., gso_zero_window); ("gso_vanish_ooo", 1., gso_vanish_ooo);
    ("gso_many_unread", 1., gso_many_unread); ("gso_fin_overlap", 1., gso_fin_overlap);
    (* memory: what grew without a bound in bytes (2026-12-17) *)
    ("mem_timers", 1., mem_timers); ("mem_gate_client", 1., mem_gate "mem_gate_client" ~client:true ~frames:20_000);
    ("mem_gate_uplink", 1., mem_gate "mem_gate_uplink" ~client:false ~frames:1_000); ("mem_fragments", 1., mem_fragments);
    ("mem_window", 1., mem_window); ("mem_ims", 1., mem_ims); ("mem_netdoc", 1., mem_netdoc); ("mem_queued", 1., mem_queued);
    ("mem_gc", 1., mem_gc); ("mem_gc_peak", 1., mem_gc_peak);
    ("dir_sig_spaces", 1., dir_sig_spaces); ("dir_sig_longobj", 1., dir_sig_longobj); ("versions_big", 1., versions_big);
    ("sendme_unknown_flood", 100., sendme_unknown_flood); ("sendme_honest", 1., sendme_honest); ("drip_guard", 100., drip_guard);
    ("late_build", 100., late_build); ("late_onion", 100., late_onion); ("connect_deadline", 100., connect_deadline);
    ("queue_tiny_cells", 1., queue_tiny_cells); ("make_raises", 1., make_raises); ("refused_cap", 100., refused_cap);
    ("retired_cap", 1000., retired_cap); ("hsdesc_param_clamp", 100., hsdesc_param_clamp);
    ("hs_circs_insert", 1., hs_circs_insert); ("certs_dedupe", 1., certs_dedupe);
    ("md_family_heavy", 1., md_family_heavy); ("md_repeat", 1., md_repeat); ("md_batch_bytes", 1., md_batch_bytes); ("dir_alarm", 1., dir_alarm);
    ("bootopts", 1., bootopts); ("uplink_tx_gso_arg", 1., uplink_tx_gso_arg); ("mem_alert", 1., mem_alert); ("mem_alert_service", 1., mem_alert_service); ("mem_insurance_spike", 1., mem_insurance_spike); ("mem_heap_compacted", 1., mem_heap_compacted);
    ("mem_insurance_heavy", 1., mem_insurance_heavy); ("mem_gate_full", 1., mem_gate_full); ("net_line", 1., net_line); ("mem_fields", 1., mem_fields); ("refresh_keeps_old", 10., refresh_keeps_old); ("refresh_peak", 1., refresh_peak); ("sendme_window", 1., sendme_window); ("md_crowded", 1., md_crowded);
    ("md_families_table", 1., md_families_table);
    (* the Tor side: memory levels, onion services, the guard's link (2026-12-24) *)
    ("mem_swings", 1., mem_swings); ("mem_after_peak", 1., mem_after_peak); ("onion_middles", 1., onion_middles); ("onion_layer2", 1., onion_layer2); ("guards_kept", 1., guards_kept); ("offline_ends", 100., offline_ends); ("refresh_stale", 300., refresh_stale); ("wallclock", 1., wallclock); ("refresh_after_sleep", 200., refresh_after_sleep); ("hs_requery", 100., hs_requery); ("hs_requery_end", 100., hs_requery_end); ("hs_forget", 100., hs_forget); ("link_certs", 1., fun () -> let ok, m = Checks_link.link_certs () in check "link_certs" ok "%s" m); ("link_handshake", 10., fun () -> let ok, m = Checks_link.link_handshake () in check "link_handshake" ok "%s" m);
    (* the client side's bounds, and levels that end (2026-12-17, second round) *)
    ("cwnd_pin", 1., cwnd_pin); ("stack_budget", 1., stack_budget); ("half_open", 100., half_open); ("listeners", 1., listeners);
    ("gate_leak", 1., gate_leak); ("gate_share", 1., gate_share); ("gate_batch", 1., gate_batch); ("mem_latch", 1., mem_latch); ("refresh_304_streams", 1., refresh_304_streams); ("client_bounds", 1., client_bounds);
    (* proof of work for onion services (2026-12-17) *)
    ("pow_effort", 100., pow_effort); ("pow_budget", 1., pow_budget); ("pow_abandoned", 1., pow_abandoned);
    ("pow_turns", 1., pow_turns); ("pow_wait", 1., pow_wait); ("pow_off_slot", 100., pow_off_slot);
    ("socks_gone", 1., socks_gone); ("pow_expired", 1., pow_expired); ("pow_rejoin", 1., pow_rejoin);
    ("pow_cached_join", 1., pow_cached_join); ("pow_cancel_wait", 1., pow_cancel_wait); ("pow_cancel_solve", 1., pow_cancel_solve);
    (* the review of the proof of work (2026-12-17) *)
    ("pow_intro_state", 100., pow_intro_state); ("pow_dir", 10., pow_dir); ("pow_ctx", 100., pow_ctx);
    ("gone_after_data", 1., gone_after_data); ("gone_transparent", 1., fun () -> gone_transparent ());
    ("gone_transparent_fin", 1., fun () -> gone_transparent ~send:false ()); ("connect_data_kept", 10., connect_data_kept);
    ("pow_parked_share", 100., pow_parked_share); ("pow_users", 1., pow_users); ("rendezvous_retry", 1., rendezvous_retry);
    (* the control port for Whonix workstations (2026-12-17) *)
    ("control_listen", 1., control_listen); ("control_uplink", 1., control_uplink); ("control_caps", 1., control_caps);
    ("control_drop", 1., control_drop); ("control_slowloris", 10., control_slowloris);
    ("control_write_deadline", 10., control_write_deadline); ("control_reaper", 1., control_reaper); ("control_memory", 1., control_memory);
    ("newnym_forgets", 5., newnym_forgets); ("newnym_keys", 5., newnym_keys); ("newnym_rate", 5., newnym_rate); ("newnym_drop", 5., newnym_drop);
    ("newnym_other", 1., newnym_other); ("newnym_spam", 20., newnym_spam);
    (* the control port's review (2026-12-17) *)
    ("control_inflight", 5., control_inflight); ("control_shared", 1., control_shared); ("newnym_drop_race", 5., newnym_drop_race);
    (* the merged branches together (2026-12-17) *)
    ("watch_kept", 1., watch_kept); ("resolve_gone", 20., resolve_gone); ("pow_memory", 1., pow_memory);
    (* the open issues of the memory budget's review, on the merged branches (2026-12-17) *)
    ("gate_latch", 1., gate_latch); ("retire_inflight", 1., retire_inflight);
    ("half_open_three", 1., half_open_three); ("ack_flood", 1., ack_flood); ("tcp_keepalive", 50., tcp_keepalive);
    ("cwnd_rule", 1., cwnd_rule); ("stall_note", 10., stall_note);
    (* the review of the open issues' fixes (2026-12-17) *)
    ("small_mss", 1., small_mss); ("stream_reserve", 1., stream_reserve);
    (* aggregated segments to a netvm that takes GSO (2026-12-22) *)
    ("tcp_partial_ack", 1., tcp_partial_ack); ("tso_rexmit", 1., tso_rexmit); ("tso_upload", 1., tso_upload); ("ipv4_tso", 1., ipv4_tso);
    ("rexmit_inside", 5., rexmit_inside); ("stack_off_wire", 1., stack_off_wire); ("tso_frame_loss", 1., tso_frame_loss); ("tso_backoff", 50., tso_backoff);
    (* the guard's own microdescriptor at bootstrap (2026-12-17) *)
    ("guard_md_sources", 100., guard_md_sources); ("guard_dir_link", 1., guard_dir_link);
    (* the release candidate's review (2026-12-18) *)
    ("hs_room", 100., hs_room); ("refuse_flood", 10., refuse_flood);
    ("linger_end", 10., linger_end);
    (* the clients' SYNs, names and logs (2026-12-24) *)
    ("syn_again", 50., syn_again); ("syn_lost_answer", 50., syn_lost_answer); ("syn_new_seq", 50., syn_new_seq);
    ("syn_rate1", 50., syn_rate 1); ("syn_rate2", 50., syn_rate 2);
    ("drop_half_open", 40., drop_half_open); ("vif_same_address", 40., vif_same_address);
    ("log_names", 10., log_names); ("uplink_ports", 1., uplink_ports);
    ("dns_cost", 1., dns_cost); ("dns_same", 1., dns_same); ("dns_onion_key", 10., dns_onion_key);
    (* proof-of-work diagnostics and the test option pow-min-effort (2026-12-18) *)
    ("pow_min_effort", 1., pow_min_effort); ("pow_note_once", 1., pow_note_once); ("pow_min_effort_opt", 1., pow_min_effort_opt);
    ("pow_min_effort_arg", 1., pow_min_effort_arg);
    (* qtb.SocksMux and the control port for browsers (2026-12-29) *)
    ("mux_streams", 1., mux_streams); ("mux_isolation", 1., mux_isolation); ("mux_violations", 10., mux_violations);
    ("mux_fuzz", 20., mux_fuzz); ("mux_window", 1., mux_window); ("mux_held", 50., mux_held); ("mux_stall", 5., mux_stall); ("mux_total", 1., mux_total); ("mux_tiny", 1., mux_tiny); ("mux_stuck", 1., mux_stuck);
    ("mux_limits", 10., mux_limits); ("mux_linger", 20., mux_linger); ("mux_yields", 1., mux_yields); ("mux_refused", 30., mux_refused);
    ("control_browser", 1., control_browser); ("control_refused", 1., control_refused); ("control_apart", 1., control_apart);
    ("mux_onion", 5., mux_onion); ("onion_key_once", 5., onion_key_once); ("circuit_strict", 1., circuit_strict); ("onion_join_rate", 1., onion_join_rate); ("onion_tables", 1., onion_tables); ("control_newnym", 5., control_newnym); ("control_tcp", 1., control_tcp); ("control_limits", 20., control_limits) ]

let () =
  Lwt.async_exception_hook := (fun e -> Printf.eprintf "async exception: %s\n%!" (Printexc.to_string e));
  match Array.to_list Sys.argv with
  | [ _; "list" ] -> List.iter (fun (n, _, _) -> print_endline n) tests
  | _ :: "bulk" :: args -> bulk args
  | [ _; name ] when Sys.getenv_opt "REGRESS_CHILD" = Some "1" ->
      let _, scale, f = List.find (fun (n, _, _) -> n = name) tests in
      Unix.putenv "TIME_SCALE" (string_of_float scale);
      (try f () with e -> check name false "exception %s" (Printexc.to_string e));
      exit (if !failed > 0 then 1 else 0)
  | _ :: names ->
      let names = if names = [] then List.map (fun (n, _, _) -> n) tests else names in
      Unix.putenv "REGRESS_CHILD" "1";
      let bad =
        List.filter
          (fun n ->
            let pid = Unix.create_process Sys.executable_name [| Sys.executable_name; n |] Unix.stdin Unix.stdout Unix.stderr in
            match snd (Unix.waitpid [] pid) with Unix.WEXITED 0 -> false | _ -> true)
          names
      in
      Printf.printf "%d of %d checks failed%s\n" (List.length bad) (List.length names)
        (if bad = [] then "" else ": " ^ String.concat " " bad);
      exit (if bad = [] then 0 else 1)
  | [] -> ()
