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
  let uplink_listener = Uplink.listen uplink in
  let net = Uplink.tor_net uplink in
  let tor, tor_ready = Lwt.wait () in
  let* clients = Clients.create ~gw:config.our_ip ~dns_ips:[ config.dns; config.dns2 ] ~tor in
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
