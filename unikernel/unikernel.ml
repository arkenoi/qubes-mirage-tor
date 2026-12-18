(* qubes-mirage-tor: a Qubes netvm unikernel that sends every client TCP
   connection and DNS lookup through Tor, and drops everything else.
   Network plumbing derived from qubes-mirage-firewall; Tor client in tor.ml
   (packed from ../tor by scripts/pack-tor.sh). EXPERIMENTAL. *)

open Lwt.Syntax

(* our term.ml, before Cmdliner's Term hides it *)
module Term_ = Term

open Qubes
open Cmdliner

let src = Logs.Src.create "unikernel" ~doc:"Main unikernel code"

module Log = (val Logs.src_log src : Logs.LOG)

let guard =
  let doc = Arg.info ~doc:"Pin the entry guard (RSA fingerprint, hex). Set via qvm-prefs kernelopts." [ "guard" ] in
  Mirage_runtime.register_arg Arg.(value & opt (some string) None doc)

(* Testing only: the least proof-of-work effort for an onion service whose
   descriptor has v1 parameters with an unexpired seed (Tor.Client's
   pow_decision; capped at Tor.Client.pow_max_effort). Taken as a string,
   as --guard is, and parsed in start: a value that is not a decimal number
   is ignored with a warning (Tor.Client.pow_min_effort_of_arg), where a
   Cmdliner converter's error would stop the unikernel at boot. *)
let pow_min_effort =
  let doc =
    Arg.info ~docv:"N"
      ~doc:
        "Testing only: solve proofs of work at effort N at least (capped) for onion services whose descriptor has \
         v1 proof-of-work parameters with an unexpired seed; 0 (the default) is off. Set via qvm-prefs kernelopts."
      [ "pow-min-effort" ]
  in
  Mirage_runtime.register_arg Arg.(value & opt (some string) None doc)

(* Testing only: N seconds after Tor is ready, take memory until the
   emergency reinit fires (Tor.Membudget.Hog), once. Taken as a string and
   parsed in start, as --pow-min-effort: a value that is not a number of
   seconds is ignored with a warning, never an error at boot. *)
let test_mem_hog =
  let doc =
    Arg.info ~docv:"N"
      ~doc:
        "Testing only: N seconds after Tor is ready, take memory (OCaml heap and malloc) until the emergency reinit \
         fires, which drops it; once. Set via qvm-prefs kernelopts; clear it after the test."
      [ "test-mem-hog" ]
  in
  Mirage_runtime.register_arg Arg.(value & opt (some string) None doc)

(* A failing detached thread is logged; only a burst of them (a loop that
   keeps failing) stops the VM, which fails closed. *)
let async_failures = ref []

(* the emergency reinit's bookkeeping (Tor.Membudget.Emergency), set in start *)
let emergency = ref (Tor.Membudget.Emergency.create ~parachute:false ~now:(fun () -> 0.) ~arena:0 ())

let on_async_exception e =
  Tor.Membudget.saw_exn e;
  let now = Ptime.to_float_s (Mirage_ptime.now ()) in
  (* Not counted during an emergency reinit and the minute after it: it
     ends every connection and circuit at once, and must never be what
     stops the VM *)
  if not (Tor.Membudget.Emergency.recent !emergency 60.) then
    (* bound: the failures of the last 60 s; past 100 the VM stops (below) *)
    async_failures := now :: List.filter (fun t -> now -. t < 60.) !async_failures;
  Log.err (fun f -> f "uncaught exception in a background thread: %s" (Printexc.to_string e));
  if List.length !async_failures > 100 then begin
    Log.err (fun f -> f "more than 100 uncaught exceptions in a minute; stopping");
    exit 2
  end

let mono () = Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9

(* What may reach the status line from an error: letters, digits and a
   little punctuation, 160 characters at most. Directory errors carry only
   status codes now; this keeps any other text out of what dom0's
   lq-mirage-tor.sh reads (RD6). *)
let printable why =
  let ok c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || String.contains " .,:;/_()+-" c in
  let s = String.map (fun c -> if ok c then c else '?') why in
  if String.length s > 160 then String.sub s 0 160 ^ "..." else s

(* ---- liteqube's Tor status notices to dom0 (see torsignal.ml) ---- *)

(* One qrexec call to dom0's liteqube.SignalTor+N. The handler takes no
   input: our side ends its stdin and waits for the exit, 30 s at most.
   The call's vchan is closed when it ends (RExec.Client_flow.read does on
   the exit code) and at the 30 s, whether dom0 connected the call before
   or connects it later: mirage-qubes 2.1.0 never closed it, and each call
   kept a grant reference, a page and an event channel. The close is never
   waited for: it waits for dom0 to unmap the page (Export.unshare tries
   every 10 s), and the next notice must not. One call at a time
   (Torsignal.send). *)
let signal_tor qrexec n =
  let service = Torsignal.service n in
  let flow = ref None and abandoned = ref false in
  let close f =
    (* bound: one per call, ends once dom0 has unmapped the call's page *)
    Lwt.dont_wait (fun () -> RExec.Client_flow.close f) (fun e -> Log.warn (fun m -> m "%s: closing: %s" service (Printexc.to_string e)))
  in
  let close_flow () =
    match !flow with
    | Some f ->
        flow := None;
        close f
    | None -> ()
  in
  let call =
    (* bound: one per notice to dom0, one notice in flight at a time (Torsignal.send) *)
    let finished, u = Lwt.wait () in
    let over () = if Lwt.is_sleeping finished then Lwt.wakeup_later u () in
    let client = function
      | `Ok f when !abandoned -> close f; Lwt.return_unit (* connected after the 30 s *)
      | `Ok f ->
          flow := Some f;
          Lwt.finalize
            (fun () ->
              Lwt.catch
                (fun () ->
                  let* _ = RExec.Client_flow.write f "" in
                  let rec drain () =
                    let* r = RExec.Client_flow.read f in
                    match r with `Stdout _ | `Stderr _ -> drain () | `Eof | `Exit_code _ -> Lwt.return_unit
                  in
                  drain ())
                (fun e -> Log.warn (fun m -> m "%s: %s" service (Printexc.to_string e)); Lwt.return_unit))
            (fun () -> over (); close_flow (); Lwt.return_unit)
      | `Permission_denied ->
          Log.warn (fun f -> f "dom0 refused %s: no qrexec policy for this qube? (lq-mirage-tor.sh install adds one)" service);
          over ();
          Lwt.return_unit
      | `Closed | `Error _ -> over (); Lwt.return_unit
    in
    let* r = RExec.qrexec qrexec ~vm:"dom0" ~service client in
    match r with `Ok -> finished | `Closed -> Lwt.return_unit
  in
  Lwt.finalize
    (fun () ->
      Lwt.catch
        (fun () ->
          (* bound: one call at a time (Torsignal.send), 30 s each; the timer
             is cancelled with the pick *)
          Lwt.pick [ call; Mirage_sleep.ns (Duration.of_sec 30) ])
        (fun e -> Log.warn (fun f -> f "%s: %s" service (Printexc.to_string e)); Lwt.return_unit))
    (fun () ->
      abandoned := true;
      close_flow ();
      Lwt.return_unit)

(* Every 5 s: the state now, and a notice when core-tor's rule says so. *)
let rec watch_tor signals ~current ~last =
  (* bound: one 5 s timer at a time, re-armed after it fires *)
  let* () = Mirage_sleep.ns (Duration.of_sec 5) in
  let now = current () in
  (match Torsignal.to_send ~last ~now with
   | Some n -> Torsignal.send signals n
   | None -> ());
  watch_tor signals ~current ~last:now

(* ---- memory: the budget (Tor.Membudget, Memory_pressure) ---- *)

module B = Tor.Membudget

let kb n = n / 1024

(* One line a minute on the console: what holds memory. *)
let mem_line mem holder clients tor =
  let g = Uplink.gate in
  let cheld, cdropped = Clients.inflight clients in
  let sheld, sbudget, sshed = Clients.stack clients in
  let lnum, lheld = Clients.lingering clients in
  let tor_part =
    match Lwt.state tor with
    | Lwt.Return c ->
        let descs, hcircs = Tor.Client.n_onion c in
        let solver, parked = Tor.Client.pow_state c in
        (* dir: the directory held, estimated (Tor.Client.dir_bytes); over
           its budget, an alarm counted in dir-alarms, never a refusal *)
        Printf.sprintf "circuits=%d streams=%d onion-descs=%d onion-circs=%d pow-solver=%s pow-parked=%d dir=%dKB dir-alarms=%d"
          (Tor.Client.n_circuits c) (Tor.Client.n_streams c) descs hcircs (if solver then "held" else "none") parked
          (kb (Tor.Client.dir_bytes c)) !Tor.Client.dir_alarms
    | _ -> "circuits=- streams=- onion-descs=- onion-circs=- pow-solver=- pow-parked=- dir=- dir-alarms=-"
  in
  (* the timer heap (mirage-xen's Time.stats: entries, cancelled ones not
     yet dropped), the grant table's free references (each netfront,
     netback page and vchan holds some; under 512 is an alarm, see start)
     and the pages of torn-down netfronts the netvm still maps
     (Netif.held_after_disconnect: past 256 KB no new uplink is made);
     client-frames-queued: frames waiting for a client to post receive
     requests (Netif.backlogged, 256 KB at most), client-frames-starved
     those dropped from it; client-stack: what client connections hold in
     the TCP stack, client-stack-lingering those closed whose FIN is not
     acknowledged yet, and what they hold (each byte in one of the two;
     the closing ones are in flows= too until they are gone) *)
  let timers, cancelled = Xen_os.Time.stats () in
  Printf.sprintf
    "[mem] %s malloc=%dKB uplink-frames-inflight=%dKB (%d, peak %dKB, budget %dKB) uplink-frames-dropped=%d client-frames-inflight=%dKB client-frames-dropped=%d client-frames-starved=%d client-frames-queued=%dKB flows=%d/%d control-sessions=%d %s queued-for-clients=%dKB/%dKB client-stack=%dKB/%dKB client-stack-lingering=%d (%dKB) client-stack-resets=%d channel-sends=%d timers=%d (%d cancelled) grants-free=%d netfront-held=%dKB"
    (B.line mem) (kb (Memory_pressure.malloc_used ())) (kb g.held) g.frames (kb g.peak) (kb g.limit) g.dropped (kb cheld)
    cdropped (Netif.rx_starved ()) (kb (Netif.backlogged ())) (Uplink.n_flows holder) (Clients.n_flows clients) (Clients.control_sessions clients) tor_part
    (kb !Tor.Circuit.queued_total) (kb !Tor.Circuit.max_queued) (kb sheld) (kb sbudget) lnum (kb lheld) sshed !Tor.Channel.sends_pending timers cancelled
    (Xen_os.Xen.Export.num_free_grants ()) (kb (Netif.held_after_disconnect ()))
  ^ " " ^ B.Emergency.line !emergency

(* Under this many free grant references, the memory line is a warning:
   the uplink (386 when it is rebuilt), a client vif or a qrexec call may
   soon find none (Export.get fails instead of waiting) *)
let grants_alarm = 512

(* For liteqube.TorStatus, after everything else on the line *)
let mem_status mem clients =
  let _, cdropped = Clients.inflight clients in
  let e = !emergency in
  Printf.sprintf "%s frames-dropped=%d emergency-reinits=%d%s" (B.status mem) (Uplink.gate.dropped + cdropped) e.B.Emergency.reinits
    (if B.Emergency.degraded e then Printf.sprintf " degraded=%.0fs" (B.Emergency.degraded_left e) else "")

let start () =
  Lwt.async_exception_hook := on_async_exception;
  (* first, before anything allocates much: the budget, the GC's pacing and
     the bounds that follow from the arena *)
  let mem = Memory_pressure.init () in
  (* the emergency reinit's parachute, taken now (Reinit) *)
  let em = B.Emergency.create ~now:mono ~arena:mem.arena () in
  emergency := em;
  let full_queued = B.queued_budget mem.arena and full_gate = B.inflight_budget mem.arena in
  Tor.Circuit.max_queued := full_queued;
  Tor.Client.dir_budget := B.dir_budget mem.arena;
  Uplink.window := B.uplink_window mem.arena;
  Uplink.gate.limit <- full_gate;
  Uplink.on_bytes := B.tick mem;
  Tor.Client.memory_short := (fun () -> mem.level <> B.Normal);
  (* the degraded mode after a repeated emergency reinit: no new client
     streams (Tor.Client), no new client connections (Memory_pressure.status) *)
  let degraded () = if B.Emergency.degraded em then Some "degraded mode after a repeated emergency reinit" else None in
  Tor.Client.refuse_new := degraded;
  Memory_pressure.refuse_new := (fun () -> degraded () <> None);
  (* the end of each major GC cycle: counted, and noted past the emergency
     mark (Membudget.alarm; acted on by the next look) *)
  ignore (Gc.create_alarm (fun () -> B.alarm mem));
  (* an Out_of_memory caught: a look at once *)
  B.oom_hook := (fun () -> mem.oom_seen <- true; ignore (B.check mem));
  (* the console is read in dom0 and a console write blocks the VM: every
     source is rate limited, and the libraries' per-packet chatter is off
     (dns warns once per truncated query, tcpip notes every timed-out
     connection: RT7) *)
  List.iter
    (fun src ->
      let n = Logs.Src.name src in
      if n = "dns" then Logs.Src.set_level src (Some Logs.Error)
      else if String.starts_with ~prefix:"tcp" n then Logs.Src.set_level src (Some Logs.Warning))
    (Logs.Src.list ());
  Logs.set_reporter (Term_.rate_limited ~now:mono (Logs.reporter ()));
  let pow_min_effort, pow_warning = Tor.Client.pow_min_effort_of_arg (pow_min_effort ()) in
  Option.iter (fun w -> Log.warn (fun f -> f "%s" w)) pow_warning;
  let hog_after, hog_warning = B.Hog.of_arg (test_mem_hog ()) in
  Option.iter (fun w -> Log.warn (fun f -> f "%s" w)) hog_warning;
  let hog = B.Hog.create hog_after in
  if hog_after > 0 then
    Log.warn (fun f ->
        f "TEST OPTION ON: --test-mem-hog=%d: %d s after Tor is ready, memory is taken until the emergency reinit fires (once); clear kernelopts after the test"
          hog_after hog_after);
  let* qrexec = RExec.connect ~domid:0 () in
  let agent_listener = RExec.listen qrexec ~handler:Command.handler () in
  let* qubesDB = DB.connect ~domid:0 () in
  let shutdown_rq =
    let* (`Poweroff | `Reboot) = Xen_os.Lifecycle.await_shutdown_request () in
    Lwt.return_unit
  in
  let* config = Dao.read_network_config qubesDB in
  Dao.print_network_config config;
  let* uplink = Uplink.connect config in
  let holder = Uplink.holder () in
  let net = Uplink.tor_net holder in
  (* bound: once, at boot *)
  let tor, tor_ready = Lwt.wait () in
  (* a netvm that restarts or changes: the uplink is rebuilt on the new one,
     and what the Tor client had open on the old one is dropped *)
  let on_uplink_change () =
    match Lwt.state tor with Lwt.Return client -> Tor.Client.uplink_changed client | _ -> ()
  in
  (* Shedding (Membudget.check, once per level entered): queued stream data
     and what client connections hold in the TCP stack cut to half (high)
     or a quarter (critical) of their budgets, the oldest waits and the
     biggest holders first; the uplink's frames in flight to half; idle
     circuits closed. New connections are refused while critical
     (Term.admit_syn). Never the guard's channel, nor the consensus. *)
  let full_stack = B.client_stack_budget mem.arena in
  let clients_ref = ref None in
  mem.on_level <-
    (fun lvl ->
      let q, g, st =
        match lvl with
        | B.Normal -> (full_queued, full_gate, full_stack)
        | B.High -> (full_queued / 2, full_gate / 2, full_stack / 2)
        | B.Critical -> (full_queued / 4, full_gate / 2, full_stack / 4)
      in
      Tor.Circuit.max_queued := q;
      Tor.Circuit.shed_to q;
      Uplink.gate.limit <- g;
      Option.iter (fun (c : Clients.t) -> c.ctx.stack_budget <- st; Term_.shed_stack c.ctx) !clients_ref;
      match lvl, Lwt.state tor with
      | (B.High | B.Critical), Lwt.Return c ->
          let n = Tor.Client.shed_idle c in
          Log.warn (fun f ->
              f "memory %s: %d idle circuits closed; queued stream data now at most %d KB, client connections' data in the TCP stack %d KB"
                (B.level_name lvl) n (kb q) (kb st))
      | _ -> ());
  let uplink_listener = Uplink.serve holder qubesDB ~on_change:on_uplink_change (config, uplink) in
  let reinit_ref = ref None in
  let current_tor () =
    if (match !reinit_ref with Some r -> Reinit.restarting r | None -> false) then Torsignal.Disconnected
    else
    match Lwt.state tor with
    | Lwt.Return client -> ( match Tor.Client.ready client with Ok () -> Torsignal.Connected | Error _ -> Torsignal.Disconnected)
    | Lwt.Sleep | Lwt.Fail _ -> Torsignal.Bootstrapping 0
  in
  (* notices to dom0, one call at a time (Torsignal.send) *)
  let signals = Torsignal.flight (signal_tor qrexec) in
  (* as core-tor's monitor starts: nothing logged yet counts as 200 *)
  (* bound: one watch loop for the VM's life *)
  Lwt.async (fun () -> watch_tor signals ~current:current_tor ~last:Torsignal.Disconnected);
  Command.tor_monitor :=
    (fun () -> match Torsignal.resend (current_tor ()) with Some n -> Torsignal.send signals n | None -> ());
  let* clients = Clients.create ~gw:config.our_ip ~dns_ips:[ config.dns; config.dns2 ] ~tor in
  clients_ref := Some clients;
  let tor_now () = match Lwt.state tor with Lwt.Return c -> Some c | _ -> None in
  let reinit =
    Reinit.create ~mem ~em ~hog ~tor:tor_now
      ~clients:(fun () -> Term_.reset_all clients.ctx)
      ~busy:(fun () -> Clients.n_flows clients + match tor_now () with Some c -> Tor.Client.n_streams c | None -> 0)
      (* bound: the sleep given to the reinit, one at a time (Reinit's unwind) *)
      ~sleep:(fun s -> Mirage_sleep.ns (Duration.of_f s)) ~mono
  in
  reinit_ref := Some reinit;
  mem.on_emergency <- Reinit.trigger reinit;
  (* bound: one loop for the VM's life, one reinit at a time *)
  Lwt.async (fun () -> Reinit.loop reinit);
  let* () = Dao.set_iptables_error qubesDB "" in
  (* bound: one closure, replaced (never appended) *)
  Command.status := (fun () -> "bootstrapping; " ^ Clients.status clients ^ " " ^ mem_status mem clients);
  (* the budget looked at every second (and on the data path, every 256 KB
     of frames), and a line of figures every minute *)
  (* bound: one timer per loop at a time, re-armed after it fires; two loops for the VM's life *)
  let rec every n k f = let* () = Mirage_sleep.ns (Duration.of_sec n) in f k; every n (k + 1) f in
  (* bound: one loop for the VM's life *)
  Lwt.async (fun () ->
      every 1 0 (fun _ ->
          ignore (B.check mem);
          B.Emergency.tick em ~level:mem.level ~fraction:(B.fraction mem);
          Term_.shed_stack clients.ctx));
  Log.info (fun f -> f "%s" (mem_line mem holder clients tor));
  (* bound: one loop for the VM's life *)
  Lwt.async (fun () ->
      every 60 0 (fun _ ->
          let line = mem_line mem holder clients tor in
          if Xen_os.Xen.Export.num_free_grants () < grants_alarm then
            Log.warn (fun f -> f "%s (fewer than %d grant references free)" line grants_alarm)
          else Log.info (fun f -> f "%s" line)));
  (* Retries back off from 30 s to 30 minutes: a wrong clock or a dead
     uplink should not mean a full consensus download every minute. *)
  let rec boot n =
    Lwt.catch
      (fun () -> Tor.Client.create ?guard_id:(guard ()) ~pow_min_effort net)
      (fun e ->
        let delay = min 1800 (30 * (1 lsl min 6 (n - 1))) in
        let why = printable (Printexc.to_string e) in
        Log.warn (fun f -> f "Tor bootstrap failed (%s); next try in %d s" why delay);
        Command.status := (fun () -> Printf.sprintf "bootstrap failed (%s), retrying; %s %s" why (Clients.status clients) (mem_status mem clients));
        (* bound: one sleeper: the bootstrap loop waits here alone, 30 minutes at most *)
        let* () = Mirage_sleep.ns (Duration.of_sec delay) in
        boot (n + 1))
  in
  (* bound: once, at boot *)
  Lwt.async (fun () ->
      let* client = boot 1 in
      Log.info (fun f -> f "Tor ready: %s" (Tor.Client.status client));
      (* the memory fields go last: lq-mirage-tor.sh pin-guard reads
         "ready guard=FP " at the start *)
      (* bound: one closure, replaced (never appended) *)
      Command.status := (fun () -> Tor.Client.status client ^ " " ^ Clients.status clients ^ " " ^ mem_status mem clients);
      Lwt.wakeup tor_ready client;
      (* testing only (--test-mem-hog): once, N seconds from now *)
      (* bound: one hog for the VM's life, which stops at the reinit *)
      Lwt.async (fun () -> B.Hog.run hog ~mem ~sleep:(fun s -> Mirage_sleep.ns (Duration.of_f s)));
      Lwt.async (fun () -> Tor.Client.janitor client);
      Tor.Client.refresher client);
  (* bound: once: the main thread's four listeners (this line and the next, the last second at shutdown) *)
  let* () = Lwt.choose [ agent_listener; uplink_listener; Clients.watch clients; shutdown_rq ] in
  Mirage_sleep.ns (Duration.of_sec 1)
