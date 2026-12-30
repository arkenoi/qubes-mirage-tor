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

(* The guards of earlier runs, as text (Tor.Client.guards_of_arg) *)
let guards = Mirage_runtime.register_arg Bootopts.guards

(* Testing only: the least proof-of-work effort for an onion service whose
   descriptor has v1 parameters with an unexpired seed (Tor.Client's
   pow_decision; capped at Tor.Client.pow_max_effort). Taken as a string,
   as --guard is, and parsed in start: a value that is not a decimal number
   is ignored with a warning (Tor.Client.pow_min_effort_of_arg), where a
   Cmdliner converter's error would stop the unikernel at boot; the
   option without a value, or given twice (the last counts), does not stop
   it either (Bootopts). *)
let pow_min_effort = Mirage_runtime.register_arg Bootopts.pow_min_effort

(* Whether TCP to the relays goes out in aggregated frames (GSO) where the
   netvm's backend takes them: off unless --uplink-tx-gso=on. As the one
   above, text parsed in start (Bootopts.uplink_tx_gso_of_arg). *)
let uplink_tx_gso = Mirage_runtime.register_arg Bootopts.uplink_tx_gso

let control_port =
  let doc =
    Arg.info [ "control-port" ]
      ~doc:"Answer a part of tor's control protocol on port 9051 for attached qubes. Each sees its own circuits and streams; qubes behind one firewall see each other's."
  in
  Mirage_runtime.register_arg Arg.(value & flag doc)

(* A failing detached thread is logged; only a burst of them (a loop that
   keeps failing) stops the VM, which fails closed. *)
let async_failures = ref []

let on_async_exception e =
  Tor.Membudget.saw_exn e;
  let now = Ptime.to_float_s (Mirage_ptime.now ()) in
  (* bound: the failures of the last 60 s; past 100 the VM stops (below) *)
  async_failures := now :: List.filter (fun t -> now -. t < 60.) !async_failures;
  Log.err (fun f -> f "uncaught exception in a background thread: %s" (Printexc.to_string e));
  if List.length !async_failures > 100 then begin
    Log.err (fun f -> f "more than 100 uncaught exceptions in a minute; stopping");
    exit 2
  end

let mono () = Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9

(* Xen's wall clock as Solo5 took it at boot, near enough (wallclock.ml) *)
let clock_base = Xen_os.Wallclock.base_ns ()

(* [Wallclock.check], every 5 s for ever; [on_forward] after a step forward *)
let rec follow_clock on_forward =
  (* bound: one sleeper, 5 s at a time *)
  let* () = Mirage_sleep.ns (Duration.of_sec 5) in
  (match Wallclock.check (Int64.to_float (Int64.sub (Xen_os.Wallclock.base_ns ()) clock_base) /. 1e9) with
   | `Same -> ()
   | `Forward by ->
       Log.warn (fun f -> f "the clock went %.0f s forward (the computer slept, or dom0 set it): connections made before are dropped" by);
       on_forward ()
   | `Back by -> Log.warn (fun f -> f "dom0 set its clock %.0f s back: not followed until the next start" by));
  follow_clock on_forward

(* What may reach the status line from an error: letters, digits and a
   little punctuation, 160 characters at most. Directory errors carry only
   status codes now; this keeps any other text out of what dom0's
   lq-mirage-tor.sh reads (RD6). *)
let printable why =
  let ok c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || String.contains " .,:;/_()+-" c in
  let s = String.map (fun c -> if ok c then c else '?') why in
  if String.length s > 160 then String.sub s 0 160 ^ "..." else s

(* ---- liteqube's Tor status notices to dom0 (see torsignal.ml) ---- *)

(* One qrexec call to dom0's [service] (liteqube.SignalTor+N, or
   liteqube.Error+TEXT / liteqube.Message+TEXT). The handler takes no input: our side
   ends its stdin and waits for the exit, 30 s at most.
   The call's vchan is closed when it ends (RExec.Client_flow.read does on
   the exit code) and at the 30 s, whether dom0 connected the call before
   or connects it later: mirage-qubes 2.1.0 never closed it, and each call
   kept a grant reference, a page and an event channel. The close is never
   waited for: it waits for dom0 to unmap the page (Export.unshare tries
   every 10 s), and the next notice must not. One call at a time
   (Torsignal.send). *)
let call_dom0 qrexec service =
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

let signal_tor qrexec n = call_dom0 qrexec (Torsignal.service n)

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

(* Memory notices (Membudget.Alert): liteqube's own dom0 notice services,
   liteqube.Error and liteqube.Message (Alert.service), allowed for this
   qube by lq-mirage-tor.sh install's policy lines; nothing of ours runs
   in dom0. One call at a time, a flight of its own: a memory notice never
   replaces a Tor status one. *)
let signal_memory qrexec notice = call_dom0 qrexec (B.Alert.service notice)

let describe_notice = function
  | B.Alert.Critical { cause; percent } ->
      Printf.sprintf "memory: %s (%d%% of the arena in use): dom0 told (please send this console log)" cause percent
  | B.Alert.Back_to_normal -> "memory: back to normal: dom0 told"
  | B.Alert.Reclaimed { before; after; peak } ->
      Printf.sprintf "memory: reclaimed (arena in use %d -> %d MB; its peak since boot %d MB): dom0 told" before after peak

(* the memory gates' drops that say memory is short: the uplink's, and
   all clients' together (one client past its own share is not) *)
let gate_full clients = Uplink.gate.B.Gate.full + clients.Clients.client_gate.B.Gate.full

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

(* Under this many free grant references, the memory line is a warning:
   the uplink (386 when it is rebuilt), a client vif or a qrexec call may
   soon find none (Export.get fails instead of waiting) *)
let grants_alarm = 512

(* For liteqube.TorStatus, after everything else on the line *)
let mem_status mem alert clients =
  let _, cdropped = Clients.inflight clients in
  Printf.sprintf "%s frames-dropped=%d %s" (B.status mem) (Uplink.gate.dropped + cdropped) (B.status_tail mem alert)

let start () =
  Lwt.async_exception_hook := on_async_exception;
  (* first, before anything allocates much: the budget, the GC's pacing and
     the bounds that follow from the arena *)
  let mem = Memory_pressure.init () in
  let alert = B.Alert.create () in
  (* an Out_of_memory caught: told to dom0 at the next look *)
  B.oom_hook := (fun () -> alert.B.Alert.oom <- true);
  let full_queued = B.queued_budget mem.arena and full_gate = B.inflight_budget mem.arena in
  Tor.Circuit.max_queued := full_queued;
  Tor.Client.dir_budget := B.dir_budget mem.arena;
  Uplink.window := B.uplink_window mem.arena;
  Uplink.gate.limit <- full_gate;
  Uplink.on_bytes := B.tick mem;
  Tor.Client.memory_short := (fun () -> mem.level <> B.Normal);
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
  let tx_gso, tx_gso_warning = Bootopts.uplink_tx_gso_of_arg (uplink_tx_gso ()) in
  Option.iter (fun w -> Log.warn (fun f -> f "%s" w)) tx_gso_warning;
  Uplink.tx_gso := tx_gso;
  let* qrexec = RExec.connect ~domid:0 () in
  (* bound: the sleeps are RExec's, one per call that is set up or closed (its max_calls) *)
  let agent_listener = RExec.listen qrexec ~handler:Command.handler ~sleep:(fun s -> Mirage_sleep.ns (Duration.of_sec s)) () in
  let* qubesDB = DB.connect ~domid:0 () in
  let shutdown_rq =
    let* (`Poweroff | `Reboot) = Xen_os.Lifecycle.await_shutdown_request () in
    Lwt.return_unit
  in
  let* config, uplink = Uplink.attach qubesDB in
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
  let current_tor () =
    match Lwt.state tor with
    | Lwt.Return client -> ( match Tor.Client.ready client with Ok () -> Torsignal.Connected | Error _ -> Torsignal.Disconnected)
    | Lwt.Sleep | Lwt.Fail _ -> Torsignal.Bootstrapping 0
  in
  (* notices to dom0, one call at a time (Torsignal.send) *)
  let signals = Torsignal.flight (signal_tor qrexec) in
  let memory_signals = Torsignal.flight (signal_memory qrexec) in
  let notify n = Log.warn (fun f -> f "%s" (describe_notice n)); Torsignal.send memory_signals n in
  (* as core-tor's monitor starts: nothing logged yet counts as 200 *)
  (* bound: one watch loop for the VM's life *)
  Lwt.async (fun () -> watch_tor signals ~current:current_tor ~last:Torsignal.Disconnected);
  Command.tor_monitor :=
    (fun () -> match Torsignal.resend (current_tor ()) with Some n -> Torsignal.send signals n | None -> ());
  let* clients = Clients.create ~gw:config.our_ip ~dns_ips:[ config.dns; config.dns2 ] ~control_port:(control_port ()) ~tor in
  clients_ref := Some clients;
  Lwt.wakeup_later Command.set_socks_mux (Clients.serve_call clients);
  let* () = Dao.set_iptables_error qubesDB "" in
  (* bound: one closure, replaced (never appended) *)
  Command.status := (fun () -> "bootstrapping; " ^ Clients.status clients ^ " " ^ mem_status mem alert clients);
  (* the budget looked at every second (and on the data path, every 256 KB
     of frames), and a line of figures every minute *)
  (* a look that raises is logged and the loop goes on (an Out_of_memory
     noted for dom0's notice) *)
  let rec every n k f =
    (* bound: one timer per loop at a time, re-armed after it fires; two loops for the VM's life *)
    let* () = Mirage_sleep.ns (Duration.of_sec n) in
    (try f k with e -> B.saw_exn e; Log.err (fun m -> m "every %d s: %s" n (Printexc.to_string e)));
    every n (k + 1) f
  in
  (* the insurance compaction (Membudget.Insurance): looked at every 10 s;
     never while the Tor client solves a proof of work or does directory
     work, nor before it is up (the bootstrap is directory work) *)
  let insure () =
    let busy = match Lwt.state tor with Lwt.Return c -> Tor.Client.busy c | _ -> true in
    if B.Insurance.due mem ~busy then begin
      let kept = Option.value ~default:0 (B.kept_pools mem) in
      let r = B.compact mem in
      Log.info (fun f ->
          f "memory: compaction (kept pools %d KB, past %d KB): heap %d -> %d KB, arena in use %d -> %d KB, pause %.0f ms, credit paid back with %d blocks"
            (kb kept) (kb B.Insurance.kept_mark) (kb r.B.heap_before) (kb r.heap_after) (kb r.used_before) (kb r.used_after)
            (r.pause *. 1000.) r.paid);
      Option.iter notify (B.Alert.reclaimed alert ~now:(mono ()) ~before:r.used_before ~after:r.used_after ~peak:mem.peak)
    end
  in
  let look () =
    let percent = int_of_float (100. *. B.fraction mem) in
    Option.iter notify (B.Alert.look alert ~now:(mono ()) ~level:mem.level ~percent ~gate_dropped:(gate_full clients))
  in
  (* bound: one loop for the VM's life *)
  Lwt.async (fun () ->
      every 1 0 (fun k ->
          ignore (B.check mem);
          Term_.shed_stack clients.ctx;
          look ();
          if k mod 10 = 9 then insure ()));
  Log.info (fun f -> f "%s" (mem_line mem holder clients tor));
  (* the [net] line's totals a minute ago, and when *)
  let last_net = ref (mono (), Uplink.net_count holder, Clients.net_count clients) in
  (* bound: one loop for the VM's life *)
  Lwt.async (fun () ->
      every 60 0 (fun _ ->
          let line = mem_line mem holder clients tor in
          if Xen_os.Xen.Export.num_free_grants () < grants_alarm then
            Log.warn (fun f -> f "%s (fewer than %d grant references free)" line grants_alarm)
          else Log.info (fun f -> f "%s" line);
          let t0, u0, c0 = !last_net in
          let now = mono () and u = Uplink.net_count holder and c = Clients.net_count clients in
          last_net := (now, u, c);
          Log.info (fun f -> f "%s" (Netstat.line ~secs:(now -. t0) ~uplink:(u0, u) ~clients:(c0, c)))));
  (* Retries back off from 30 s to 30 minutes: a wrong clock or a dead
     uplink should not mean a full consensus download every minute. *)
  let keep, keep_warning = Tor.Client.guards_of_arg (guards ()) in
  Option.iter (fun w -> Log.warn (fun f -> f "%s" w)) keep_warning;
  let clock_forward = Lwt_condition.create () in
  let rec boot n =
    Lwt.catch
      (fun () -> Tor.Client.create ?guard_id:(guard ()) ~keep ~pow_min_effort net)
      (fun e ->
        let delay = min 1800 (30 * (1 lsl min 6 (n - 1))) in
        let why = printable (Printexc.to_string e) in
        Log.warn (fun f -> f "Tor bootstrap failed (%s); next try in %d s" why delay);
        Command.status := (fun () -> Printf.sprintf "bootstrap failed (%s), retrying; %s %s" why (Clients.status clients) (mem_status mem alert clients));
        (* a clock put right is worth a try at once: a wrong one may be why it failed *)
        (* bound: one sleeper and one waiter: the bootstrap loop waits here alone, 30 minutes at most *)
        let* n = Lwt.pick [ (let* () = Mirage_sleep.ns (Duration.of_sec delay) in Lwt.return (n + 1)); (let* () = Lwt_condition.wait clock_forward in Lwt.return 1) ] in
        boot n)
  in
  (* bound: once, at boot *)
  Lwt.async (fun () ->
      follow_clock (fun () ->
          Lwt_condition.broadcast clock_forward ();
          match Lwt.state tor with Lwt.Return client -> Tor.Client.clock_forward client | _ -> ()));
  (* bound: once, at boot *)
  Lwt.async (fun () ->
      let* client = boot 1 in
      Log.info (fun f -> f "Tor ready: %s" (Tor.Client.status client));
      (* the memory fields go last: lq-mirage-tor.sh pin-guard reads
         "ready guard=FP " at the start *)
      (* bound: one closure, replaced (never appended) *)
      Command.status := (fun () -> Tor.Client.status client ^ " " ^ Clients.status clients ^ " " ^ mem_status mem alert clients);
      Lwt.wakeup tor_ready client;
      Lwt.async (fun () -> Tor.Client.janitor client);
      Tor.Client.refresher client);
  (* bound: once: the main thread's four listeners (this line and the next, the last second at shutdown) *)
  let* () = Lwt.choose [ agent_listener; uplink_listener; Clients.watch clients; shutdown_rq ] in
  Mirage_sleep.ns (Duration.of_sec 1)
