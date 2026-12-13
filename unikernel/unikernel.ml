(* qubes-mirage-tor: a Qubes netvm unikernel that sends every client TCP
   connection and DNS lookup through Tor, and drops everything else.
   Network plumbing derived from qubes-mirage-firewall; Tor client in tor.ml
   (packed from ../tor by scripts/pack-tor.sh). EXPERIMENTAL. *)

open Lwt.Syntax
open Qubes
open Cmdliner

let src = Logs.Src.create "unikernel" ~doc:"Main unikernel code"

module Log = (val Logs.src_log src : Logs.LOG)

let guard =
  let doc = Arg.info ~doc:"Pin the entry guard (RSA fingerprint, hex). Set via qvm-prefs kernelopts." [ "guard" ] in
  Mirage_runtime.register_arg Arg.(value & opt (some string) None doc)

let start () =
  let* qrexec = RExec.connect ~domid:0 () in
  let agent_listener = RExec.listen qrexec Command.handler in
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
  let rec boot n =
    Lwt.catch
      (fun () -> Tor.Client.create ?guard_id:(guard ()) net)
      (fun e ->
        Log.warn (fun f -> f "Tor bootstrap failed (%s), retrying" (Printexc.to_string e));
        let* () = Mirage_sleep.ns (Duration.of_sec (min 60 (5 * n))) in
        boot (n + 1))
  in
  Lwt.async (fun () ->
      let* client = boot 1 in
      Log.info (fun f -> f "Tor ready; guard %s" (Tor.Client.guard_fingerprint client));
      Command.status :=
        (fun () ->
          Printf.sprintf "ready guard=%s circuits=%d consensus-valid-until=%.0f %s" (Tor.Client.guard_fingerprint client)
            (Tor.Client.n_circuits client) client.Tor.Client.consensus.valid_until (Clients.status clients));
      Lwt.wakeup tor_ready client;
      Lwt.async (fun () -> Tor.Client.janitor client);
      Tor.Client.refresher client);
  Memory_pressure.init ();
  let* () = Lwt.choose [ agent_listener; uplink_listener; Clients.watch clients; shutdown_rq ] in
  Mirage_sleep.ns (Duration.of_sec 1)
