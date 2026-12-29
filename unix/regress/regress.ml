(* Regression checks for the findings of the Mythos recheck of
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

let fake_ready : T.Client.t Lwt.t = Lwt.return (Compat.mk_client ()) (* never asked for anything on these paths *)

(* RT1: a refused connection must be reset and gone, not FIN-and-forget *)
let refused () =
  let t = Raw.create ~tor:fake_ready ~dst:(Ipaddr.V4.of_string_exn "10.0.0.1") ~dport:80 () in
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

let acked t port = match Raw.last t port with Some o -> Int32.to_int (Int32.sub o.ack (Int32.succ Raw.c0)) | None -> 0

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

let wire deliver fill =
  let buf = Cstruct.create 2048 in
  let n = fill buf in
  let pkt = Cstruct.sub buf 0 n in
  if not !cut then (
    match Ipv4_packet.Unmarshal.of_cstruct pkt with
    | Error _ -> ()
    | Ok (ip, payload) -> Lwt.async (fun () -> let* () = Lwt.pause () in deliver ~src:ip.Ipv4_packet.src ~dst:ip.dst payload));
  Lwt.return_unit

(* a client qube's stack wired to a terminating stack with [ctx] *)
let pair ctx =
  let srv_ip = { Term.Term_ip.gw = Raw.gw; lookup = (fun _ -> None) } in
  let cli = { Term.Term_ip.gw = Raw.cli_ip; lookup = (fun _ -> None) } in
  let* srv = Term.connect_stack srv_ip in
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
  (* acknowledge everything promptly until 1.5 MB came *)
  let rec ack_loop () =
    let tp = top () in
    if Int32.to_int (Int32.sub tp isn) < 1_500_000 then begin
      Raw.seg t ~sport:p ~seq:cseq ~ack:tp ~flags:Raw.ack ~win:65535 "";
      Raw.settle 0.005;
      ack_loop ()
    end
    else tp
  in
  let last_ack = ack_loop () in
  Raw.settle 1.;
  let inflight = Int32.to_int (Int32.sub (top ()) last_ack) in
  check "tx_inflight" (inflight <= 262144) "a client that took 1.5 MB promptly, then stopped acknowledging: %d KB in flight" (inflight / 1024)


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
  check "queue_share" (st v = "open" && dropped > 0 && !T.Circuit.queued_total <= !T.Circuit.max_queued)
    "a paused stream of one qube (%s, %d bytes queued); another qube opens 40 streams and reads none: the first is %s, %d of the 40 dropped; %d bytes queued in all"
    before vq (st v) dropped !T.Circuit.queued_total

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

(* ---------- qtb.SocksMux and the control port ---------- *)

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
  let left () = ctx.n_flows + Hashtbl.length ctx.calls + ctx.n_streams + T.Client.n_circuits tor + Hashtbl.length ctx.control in
  let nothing = until (fun () -> T.Client.sweep tor; left () = 0) in
  check "mux_fuzz" (!escaped = 0 && !late = 0 && nothing && !bad > 20 && !clean > 20)
    "400 calls, %d frames, seed %d: %d ended well, %d for a violation, %d not at all; exceptions that got out: %d; left: %d connections, %d calls, %d streams, %d circuits, %d subscribers"
    !frames seed !clean !bad !late !escaped ctx.n_flows (Hashtbl.length ctx.calls) ctx.n_streams (T.Client.n_circuits tor) (Hashtbl.length ctx.control)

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
  let _, c3, _ = early () in
  Raw.settle 0.05;
  c3.hang_up ();
  Raw.settle 0.1;
  check "mux_refused" (slipped = [] && at_once && asked = 0 && waits && served && gives_up && ctx2.n_flows = 0 && not (Caller.alive c3))
    "%d hosts no exit is asked for, refused with a SOCKS reply; not so: %s (BEGIN cells: %d); before Tor is ready: local address refused at once %b, waits %b, served then %b, refused after %.0f s: %b"
    (List.length bad) (match slipped with [] -> "none" | l -> String.concat " " l) asked at_once waits served Term.ready_timeout gives_up

(* ---- the control port ---- *)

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
      "GETINFO stream-status"; "GETINFO ns/all"; "GETINFO ns/id/zz"; "GETINFO orconn-status"; "GETINFO version address"; "SAVECONF"; "SIGNAL SHUTDOWN"; "SIGNAL"; "SIGNAL RELOAD";
      "TAKEOWNERSHIP"; "SETEVENTS CIRC ADDRMAP"; "SETEVENTS ORCONN"; "ATTACHSTREAM 1 2"; "EXTENDCIRCUIT 0"; "CLOSECIRCUIT 1"; "MAPADDRESS 1.2.3.4=a"; "ADD_ONION NEW:BEST"; "" ] in
  let taken = List.filter (fun cmd -> let r = ask c 1 [ cmd ] in not (String.length r > 4 && r.[0] = '5' && String.ends_with ~suffix:"\r\n" r && String.index r '\n' = String.length r - 1)) refused in
  let known = ask c 1 [ "GETINFO version"; "getinfo status/bootstrap-phase"; "GETINFO status/circuit-established consensus/valid-after"; "PROTOCOLINFO 1" ] in
  let valid = Control.time ~sep:" " tor.consensus.valid_after in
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
  let v = "250-version=" ^ Control.version ^ "\r\n250 OK\r\n" in
  let first cmd = let r, closed = fresh cmd in String.starts_with ~prefix:"514 " r && closed in
  check_rules "control_refused"
    [ Printf.sprintf "refused with one 5xx line (not: %s)" (String.concat "; " taken), taken = []; "first AUTHENTICATE", first "GETINFO version" && first "SIGNAL NEWNYM" && first "SETEVENTS CIRC";
      "PROTOCOLINFO before it", contains (fst (fresh "PROTOCOLINFO")) "METHODS=NULL";
      "what sdwdate asks", known = v ^ "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n250-status/circuit-established=1\r\n250-consensus/valid-after=" ^ valid ^ "\r\n250 OK\r\n250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"" ^ Control.version ^ "\"\r\n250 OK\r\n";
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

(* on port 9051 for attached qubes, only where it is asked for *)
let control_tcp () =
  let try_ control_port =
    let t = Raw.create ~tor:fake_ready ~dport:Control.port () in
    let t = if control_port then { t with ctx = Term.make_ctx ~control_port ~gw:Raw.gw ~tor:fake_ready ~now:Mock.now ~sleep:Mock.sleep () } else t in
    let p = 41000 in
    ignore (Raw.handshake t ~sport:p);
    Raw.settle 0.1;
    let cmd = "AUTHENTICATE\r\nGETINFO version\r\n" in
    Raw.seg t ~sport:p ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t p)) ~flags:(Raw.ack lor Raw.psh) cmd;
    Raw.settle 0.2;
    let got = String.concat "" (List.rev_map (fun (o : Raw.out) -> o.data) (Raw.outs t p)) in
    (contains got Control.version, Raw.any t p (fun o -> o.flags land Raw.rst <> 0))
  in
  let on, on_rst = try_ true and off, off_rst = try_ false in
  check "control_tcp" (on && (not on_rst) && (not off) && off_rst) "port 9051 with the option: answers %b; without it: answers %b, reset %b" on off off_rst

(* a client that takes no events, too many connections, silence *)
let control_limits () =
  let ctx, _, _ = mux_world () in
  let c = Caller.start ctx in
  let conns = List.init 6 succ in
  List.iter (fun i -> ignore (control_open c i)) conns;
  let open_ = count (fun i -> Caller.data c i = "250 OK\r\n" && not (Caller.has c i 4)) conns in
  ignore (ask c 1 [ "SETEVENTS STREAM" ]);
  (* its window is used up, nothing is given back, events go on *)
  let subs () = List.length (Control.subs ctx.control "qube gvp-backend/1") in
  let before = subs () in
  for _ = 1 to 3000 do Control.publish ctx.control ~id:"qube gvp-backend/1" "STREAM" (fun () -> String.make 200 'e') done;
  Raw.settle 0.3;
  let dropped = Caller.has c 1 4 && subs () = before - 1 in
  c.send (Caller.frame 10 1 "" ^ Caller.frame 10 2 "P");
  run_wait (Control.auth_timeout +. 5.);
  let silent = Caller.has c 10 3 in
  let stays = Caller.data c 2 = "250 OK\r\n" && not (Caller.has c 2 3) in
  c.hang_up ();
  let none = until (fun () -> Hashtbl.length ctx.control = 0) in
  check_rules "control_limits"
    [ "4 connections a client", open_ = Control.max_connections; "one that takes no events is dropped", dropped; "one that says nothing ends", silent;
      "one that has authenticated stays", stays; "all gone with the call", none ] " (%d of 6 open)" open_

(* ---------- driver ---------- *)

let tests =
  [ ("socks_stuck", 20., socks_stuck); ("refused", 20., refused); ("rx_tiny", 1., rx_tiny); ("ooo", 1., ooo);
    ("rx_parked", 1., rx_parked); ("vanish", 20., vanish); ("end_unread", 10., end_unread);
    ("paused_download", 30., paused_download); ("drop_client", 5., drop_client);
    ("tcp_outage", 20., tcp_outage); ("stall_write", 100., stall_write); ("close_hang", 100., close_hang);
    ("ended_uncounted", 1., ended_uncounted); ("cap_during_build", 1., cap_during_build); ("dead_streams", 1., dead_streams);
    ("room_before_build", 1., room_before_build); ("cancelled_writer", 1., cancelled_writer); ("end_reasons", 1., end_reasons);
    ("dir_newlines", 1., dir_newlines); ("dir_md_newlines", 1., dir_md_newlines); ("dir_certs_time", 1., dir_certs_time);
    ("dir_error_text", 1., dir_error_text); ("dir_trickle", 100., dir_trickle); ("guard_md", 1., guard_md);
    ("guard_down", 10., guard_down); ("md_withheld", 1., md_withheld); ("flow_table_full", 1., flow_table_full);
    ("memory_policy", 1., memory_policy); ("client_share_flows", 1., client_share_flows); ("syn_share", 1., syn_share);
    ("stream_share", 1., stream_share); ("circuit_share", 1., circuit_share); ("build_share", 1., build_share);
    ("keepalive", 100., keepalive); ("begin_flags", 1., begin_flags); ("socks_ports", 1., socks_ports);
    ("socks_keys", 1., socks_keys); ("queue_share", 1., queue_share); ("slot_share", 1., slot_share);
    ("client_gen", 1., client_gen); ("circuit_share_evict", 1., circuit_share_evict); ("socks_wiring", 1., socks_wiring); ("tx_inflight", 1., tx_inflight);
    ("guard_replaced", 100., fun () -> guard_replaced ~pinned:false ());
    ("pinned_guard_kept", 100., fun () -> guard_replaced ~pinned:true ());
    ("network_down", 100., fun () -> guard_replaced ~network:false ~pinned:false ());
    ("automap_flood", 1., automap_flood); ("log_flood", 1., log_flood); ("clock_step", 1., clock_step);
    ("torsignal", 1., torsignal);
    (* the independent review's demonstrations (2026-12-14) *)
    ("review_http_leak", 1., review_http_leak); ("review_padded", 1., review_padded);
    ("review_automap_hog", 1., review_automap_hog); ("review_padded_ooo", 1., review_padded_ooo);
    ("review_primary_return", 100., review_primary_return); ("review_guard_budget", 100., review_guard_budget);
    ("stale_abort", 1., stale_abort); ("ooo_scaled", 1., ooo_scaled); ("socks_leftover", 20., socks_leftover);
    ("mux_streams", 1., mux_streams); ("mux_isolation", 1., mux_isolation); ("mux_violations", 10., mux_violations);
    ("mux_fuzz", 20., mux_fuzz); ("mux_window", 1., mux_window); ("mux_held", 50., mux_held); ("mux_tiny", 1., mux_tiny); ("mux_stuck", 1., mux_stuck);
    ("mux_limits", 10., mux_limits); ("mux_linger", 20., mux_linger); ("mux_refused", 30., mux_refused);
    ("control_browser", 1., control_browser); ("control_refused", 1., control_refused); ("control_apart", 1., control_apart);
    ("control_tcp", 1., control_tcp); ("control_limits", 20., control_limits) ]

let () =
  Lwt.async_exception_hook := (fun e -> Printf.eprintf "async exception: %s\n%!" (Printexc.to_string e));
  match Array.to_list Sys.argv with
  | [ _; "list" ] -> List.iter (fun (n, _, _) -> print_endline n) tests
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
