(* qrexec services we answer (adapted from qubes-mirage-firewall command.ml;
   BSD-2, see LICENSE.qubes-mirage-firewall.md). *)

open Lwt.Infix
module Flow = Qubes.RExec.Flow

let src = Logs.Src.create "command" ~doc:"qrexec command handler"

module Log = (val Logs.src_log src : Logs.LOG)

(* [status] is filled in by Unikernel once the Tor client is up. *)
let status : (unit -> string) ref = ref (fun () -> "bootstrapping")

(* liteqube.TorMonitor: send dom0 the current Tor state again (Unikernel
   sets it; see torsignal.ml) *)
let tor_monitor : (unit -> unit) ref = ref ignore

let handler ~user:_ cmd flow =
  let error fmt =
    fmt
    |> Printf.ksprintf @@ fun s ->
       Log.warn (fun f -> f "<< %s" s);
       Flow.ewritef flow "%s [while processing %S]" s cmd >|= fun () -> 1
  in
  (* qrexec names the service with its argument: qvm-run --service sends
     "QUBESRPC liteqube.TorStatus+ dom0" (an empty argument), so match the
     name before any '+' *)
  let service s = match String.index_opt s '+' with Some i -> String.sub s 0 i | None -> s in
  (* bound: the words of one qrexec command line from dom0 (trusted); transient *)
  match String.split_on_char ' ' cmd with
  | [ "QUBESRPC"; svc; _ ] when service svc = "qubes.WaitForSession" -> Lwt.return 0
  | [ "QUBESRPC"; svc; _ ] when service svc = "qubes.SetDateTime" -> Lwt.return 0
  (* qvm-run --service core-tor-u liteqube.TorStatus -> one line of status *)
  | [ "QUBESRPC"; svc; _ ] when service svc = "liteqube.TorStatus" -> Flow.writef flow "%s" (!status ()) >|= fun () -> 0
  (* as core-tor's: the state again, as liteqube.SignalTor to dom0 *)
  | [ "QUBESRPC"; svc; _ ] when service svc = "liteqube.TorMonitor" -> !tor_monitor (); Lwt.return 0
  | _ -> error "Unknown command %S" cmd
