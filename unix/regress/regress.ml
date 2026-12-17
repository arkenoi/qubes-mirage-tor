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

let fake_ready : T.Client.t Lwt.t = Lwt.return (Obj.magic 0 : T.Client.t) (* never touched on these paths *)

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
  let held = Term.flows_of t.ctx Raw.cli_ip in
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
        handshake_on ("\005\001\000" ^ req ^ "data") = ("\005\000", Ok ("", "example.com", 443, "data"));
      "SOCKS5, user/pass: as before",
        handshake_on ("\005\001\002" ^ "\001\001u\001p" ^ req) = ("\005\002\001\000", Ok (":1:u:1:p", "example.com", 443, ""));
      "SOCKS5 byte by byte: as before",
        handshake_on ~chunk:1 ("\005\001\000" ^ req) = ("\005\000", Ok ("", "example.com", 443, "")) ]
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

let pow_params ?(suggested = 0) () = { T.Hs_pow.seed = String.make 32 's'; suggested_effort = suggested; expiration = 0. }

let fake_ip n =
  { T.Hs.lspecs = ""; ip = Ipaddr.V4.localhost; port = 1; rsa_id = String.make 20 'r'; ed_id = None; onion_key = "";
    auth_key = String.make 32 (Char.chr (65 + n)); enc_key = "" }

(* The effort for a request: C's (the suggested effort, raised by the
   introduction point's circuit failures for 120 s, per client), capped;
   torcat's forced one, capped too; an introduction point unusable at 5 *)
let pow_effort () =
  let t = Compat.mk_client () in
  let e ?(owner = "a") s ip = T.Client.pow_effort t ~owner ~pubkey:"P" (pow_params ~suggested:s ()) ip in
  let key ?(owner = "a") ip = T.Client.intro_key ~owner ~pubkey:"P" ip in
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
  let key ip = T.Client.intro_key ~owner:"a" ~pubkey:"P" ip in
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
         (fun () -> Lwt.map (function Ok () -> "ok" | Error e -> e) (T.Client.introduce_through t ~owner:"a" ~pubkey:"P" ip f))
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

(* The solver's context (3.4 MB of tables and the HashX scratch) is made
   once and shared by the solves, which take turns; the janitor drops it
   after 5 idle minutes, never during a solve *)
let pow_ctx () =
  let t = Compat.mk_client () in
  let job = T.Client.new_job "a" in
  job.waiters <- 1;
  let solve () = Lwt_main.run (T.Client.solve_proof t ~job ~blinded:(String.make 32 'b') (pow_params ()) ~effort:1) in
  let r1 = solve () in
  let c1 = t.pow_ctx in
  let r2 = solve () in
  let same = match c1, t.pow_ctx with Some a, Some b -> a == b | _ -> false in
  run_wait 200.;
  T.Client.sweep_hs t;
  let kept = t.pow_ctx <> None in
  let hold = Lwt_main.run (T.Client.pow_turn t "x") in
  run_wait 110.;
  T.Client.sweep_hs t;
  let kept_busy = t.pow_ctx <> None in
  hold ();
  T.Client.sweep_hs t;
  let dropped = t.pow_ctx = None in
  let r3 = solve () in
  check "pow_ctx"
    (r1 <> None && r2 <> None && r3 <> None && same && kept && kept_busy && dropped && t.pow_ctx <> None)
    "two solves, one context: %b; kept 200 s later: %b; 310 s, solver busy: kept %b; free: dropped %b; the next solve makes one: %b" same
    kept kept_busy dropped (t.pow_ctx <> None)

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
   client's. At most 4 per client and 8 in all are parked; the others go
   on without a proof at once. *)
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
    (p1 = 4 && pa1 = 4 && p2 = 8 && pb2 = 4 && (not (contains exit_a "waiting")) && (not (contains exit_c "waiting")) && after = (0, 0, 0))
    "16 onion joins of client a, the solver busy: parked %d (a: %d), a's build waits %d; a's exit circuit: %s; 16 more of client b: parked %d (b: %d), build waits %d; client c's exit circuit: %s; at the end parked %d, %d clients, build waits %d; the joins: %s"
    p1 pa1 wa exit_a p2 pb2 w2 exit_c (let x, _, _ = after in x) (let _, y, _ = after in y) (let _, _, z = after in z) states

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
    ("socks_keys", 1., socks_keys); ("socks_http", 1., socks_http); ("socks_http_flow", 1., socks_http_flow);
    ("queue_share", 1., queue_share); ("slot_share", 1., slot_share);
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
    (* large segments, now that the uplink takes aggregated frames (2026-12-17) *)
    ("gso_gate", 1., gso_gate); ("gso_inorder", 1., gso_inorder); ("gso_ooo", 1., gso_ooo);
    ("gso_past_window", 1., gso_past_window); ("gso_overlap", 1., gso_overlap); ("gso_unread", 1., gso_unread); ("gso_ooo_total", 1., gso_ooo_total);
    ("gso_frames", 1., gso_frames);
    (* sequence numbers across 2^31 and 2^32, and the second review's large-segment cases (2026-12-17) *)
    ("wrap_client", 1., wrap_client); ("wrap_uplink", 1., wrap_uplink); ("wrap_honest", 1., wrap_honest);
    ("gso_zero_window", 1., gso_zero_window); ("gso_vanish_ooo", 1., gso_vanish_ooo);
    ("gso_many_unread", 1., gso_many_unread); ("gso_fin_overlap", 1., gso_fin_overlap);
    (* proof of work for onion services (2026-12-17) *)
    ("pow_effort", 100., pow_effort); ("pow_budget", 1., pow_budget); ("pow_abandoned", 1., pow_abandoned);
    ("pow_turns", 1., pow_turns); ("pow_wait", 1., pow_wait); ("pow_off_slot", 100., pow_off_slot);
    ("socks_gone", 1., socks_gone); ("pow_expired", 1., pow_expired); ("pow_rejoin", 1., pow_rejoin);
    ("pow_cached_join", 1., pow_cached_join); ("pow_cancel_wait", 1., pow_cancel_wait); ("pow_cancel_solve", 1., pow_cancel_solve);
    (* the review of the proof of work (2026-12-17) *)
    ("pow_intro_state", 100., pow_intro_state); ("pow_ctx", 100., pow_ctx);
    ("gone_after_data", 1., gone_after_data); ("gone_transparent", 1., fun () -> gone_transparent ());
    ("gone_transparent_fin", 1., fun () -> gone_transparent ~send:false ()); ("connect_data_kept", 100., connect_data_kept);
    ("pow_parked_share", 100., pow_parked_share); ("rendezvous_retry", 1., rendezvous_retry) ]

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
