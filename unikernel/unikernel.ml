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
  let now = Ptime.to_float_s (Mirage_ptime.now ()) in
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
   input: our side ends its stdin and waits for the exit, 30 s at most. *)
let signal_tor qrexec n =
  let service = Torsignal.service n in
  let call =
    let finished, u = Lwt.wait () in
    let client = function
      | `Ok flow ->
          let* _ = RExec.Client_flow.write flow "" in
          let rec drain () =
            let* r = RExec.Client_flow.read flow in
            match r with `Stdout _ | `Stderr _ -> drain () | `Eof | `Exit_code _ -> Lwt.return_unit
          in
          let* () = drain () in
          Lwt.wakeup_later u ();
          Lwt.return_unit
      | `Permission_denied ->
          Log.warn (fun f -> f "dom0 refused %s: no qrexec policy for this qube? (lq-mirage-tor.sh install adds one)" service);
          Lwt.wakeup_later u ();
          Lwt.return_unit
      | `Closed | `Error _ -> Lwt.wakeup_later u (); Lwt.return_unit
    in
    let* r = RExec.qrexec qrexec ~vm:"dom0" ~service client in
    match r with `Ok -> finished | `Closed -> Lwt.return_unit
  in
  Lwt.catch
    (fun () -> Lwt.pick [ call; Mirage_sleep.ns (Duration.of_sec 30) ])
    (fun e -> Log.warn (fun f -> f "%s: %s" service (Printexc.to_string e)); Lwt.return_unit)

(* Every 5 s: the state now, and a notice when core-tor's rule says so. *)
let rec watch_tor qrexec ~current ~last =
  let* () = Mirage_sleep.ns (Duration.of_sec 5) in
  let now = current () in
  (match Torsignal.to_send ~last ~now with
   | Some n -> Lwt.async (fun () -> signal_tor qrexec n)
   | None -> ());
  watch_tor qrexec ~current ~last:now

let start () =
  Lwt.async_exception_hook := on_async_exception;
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
  let tor, tor_ready = Lwt.wait () in
  (* a netvm that restarts or changes: the uplink is rebuilt on the new one,
     and what the Tor client had open on the old one is dropped *)
  let on_uplink_change () =
    match Lwt.state tor with Lwt.Return client -> Tor.Client.uplink_changed client | _ -> ()
  in
  let uplink_listener = Uplink.serve holder qubesDB ~on_change:on_uplink_change (config, uplink) in
  let current_tor () =
    match Lwt.state tor with
    | Lwt.Return client -> ( match Tor.Client.ready client with Ok () -> Torsignal.Connected | Error _ -> Torsignal.Disconnected)
    | Lwt.Sleep | Lwt.Fail _ -> Torsignal.Bootstrapping 0
  in
  (* as core-tor's monitor starts: nothing logged yet counts as 200 *)
  Lwt.async (fun () -> watch_tor qrexec ~current:current_tor ~last:Torsignal.Disconnected);
  Command.tor_monitor :=
    (fun () -> match Torsignal.resend (current_tor ()) with Some n -> Lwt.async (fun () -> signal_tor qrexec n) | None -> ());
  let* clients = Clients.create ~gw:config.our_ip ~dns_ips:[ config.dns; config.dns2 ] ~control_port:(control_port ()) ~tor in
  Lwt.wakeup_later Command.set_socks_mux (Clients.serve_call clients);
  let* () = Dao.set_iptables_error qubesDB "" in
  Command.status := (fun () -> "bootstrapping; " ^ Clients.status clients);
  (* Retries back off from 30 s to 30 minutes: a wrong clock or a dead
     uplink should not mean a full consensus download every minute. *)
  let rec boot n =
    Lwt.catch
      (fun () -> Tor.Client.create ?guard_id:(guard ()) net)
      (fun e ->
        let delay = min 1800 (30 * (1 lsl min 6 (n - 1))) in
        let why = printable (Printexc.to_string e) in
        Log.warn (fun f -> f "Tor bootstrap failed (%s); next try in %d s" why delay);
        Command.status := (fun () -> Printf.sprintf "bootstrap failed (%s), retrying; %s" why (Clients.status clients));
        let* () = Mirage_sleep.ns (Duration.of_sec delay) in
        boot (n + 1))
  in
  Lwt.async (fun () ->
      let* client = boot 1 in
      Log.info (fun f -> f "Tor ready: %s" (Tor.Client.status client));
      Command.status := (fun () -> Tor.Client.status client ^ " " ^ Clients.status clients);
      Lwt.wakeup tor_ready client;
      Lwt.async (fun () -> Tor.Client.janitor client);
      Tor.Client.refresher client);
  Memory_pressure.init ();
  let* () = Lwt.choose [ agent_listener; uplink_listener; Clients.watch clients; shutdown_rq ] in
  Mirage_sleep.ns (Duration.of_sec 1)
