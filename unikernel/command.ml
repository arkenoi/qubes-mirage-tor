(* qrexec services we answer (adapted from qubes-mirage-firewall command.ml;
   BSD-2, see LICENSE.qubes-mirage-firewall.md). *)

open Lwt.Infix
module Flow = Qubes.RExec.Flow

let src = Logs.Src.create "command" ~doc:"qrexec command handler"

module Log = (val Logs.src_log src : Logs.LOG)

(* [status] is filled in by Unikernel once the Tor client is up. *)
let status : (unit -> string) ref = ref (fun () -> "bootstrapping")

let handler ~user:_ cmd flow =
  let error fmt =
    fmt
    |> Printf.ksprintf @@ fun s ->
       Log.warn (fun f -> f "<< %s" s);
       Flow.ewritef flow "%s [while processing %S]" s cmd >|= fun () -> 1
  in
  match String.split_on_char ' ' cmd with
  | [ "QUBESRPC"; "qubes.WaitForSession"; _ ] -> Lwt.return 0
  | [ "QUBESRPC"; "qubes.SetDateTime"; _ ] -> Lwt.return 0
  (* qrexec-client-vm core-tor liteqube.TorStatus -> one line of status *)
  | [ "QUBESRPC"; "liteqube.TorStatus"; _ ] -> Flow.writef flow "%s" (!status ()) >|= fun () -> 0
  | _ -> error "Unknown command %S" cmd
