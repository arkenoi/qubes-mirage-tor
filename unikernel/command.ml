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

(* qtb.SocksMux: one call of [qube] until it ends (Term.serve_call). A call
   can come before that is there, since it can be what starts this VM. *)
type socks_mux = qube:string -> read:(unit -> string option Lwt.t) -> write:(string -> unit Lwt.t) -> (unit, string) result Lwt.t

(* bound: one, for the VM's life; Unikernel fills it once the clients' side is up *)
let (socks_mux : socks_mux Lwt.t), set_socks_mux = Lwt.wait ()

(* qtb.SocksMux's calls that are open: the qube, its domain id, and what
   ends the call. A domain that is destroyed, or powers off with its call
   open, tells us nothing: the call would hold its slot for good. But a
   qube has one domain at a time, so when a call comes from a newer domain
   of the same name (both are dom0's word), those of its older ones are
   over. (Ids begin again after 32751: a call from before that stays.) *)
let mux_calls : (string * int * unit Lwt.u) list ref = ref []

let serve_mux ~qube flow =
  let domid = Flow.domid flow in
  (* bound: one per open call (RExec's max_calls), gone with it *)
  let gone, over = Lwt.task () in
  let call = (qube, domid, over) in
  let older, others = List.partition (fun (q, d, _) -> q = qube && d < domid) !mux_calls in
  (* bound: the open calls (RExec's max_calls); removed below, or by a newer domain's call *)
  mux_calls := call :: others;
  List.iter (fun (_, _, over) -> Lwt.wakeup_later over ()) older;
  let read () = Flow.read flow >|= function `Ok s -> Some s | `Eof -> None in
  Lwt.finalize
    (fun () ->
      (* the older calls' slots are free by then *)
      Lwt.pause () >>= fun () ->
      (* bound: one per call; no timer *)
      Lwt.pick
        [ (socks_mux >>= fun serve -> serve ~qube ~read ~write:(Flow.write flow));
          (gone >|= fun () -> Error "its domain is gone: the qube was started again") ])
    (fun () ->
      mux_calls := List.filter (fun c -> c != call) !mux_calls;
      Lwt.return_unit)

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
  | [ "QUBESRPC"; svc; _ ] when service svc = "liteqube.TorStatus" -> Flow.writef flow "%s calls=%d" (!status ()) (List.length !mux_calls) >|= fun () -> 0
  (* as core-tor's: the state again, as liteqube.SignalTor to dom0 *)
  | [ "QUBESRPC"; svc; _ ] when service svc = "liteqube.TorMonitor" -> !tor_monitor (); Lwt.return 0
  (* a browser in a qube without a network; dom0's policy says whose *)
  | [ "QUBESRPC"; svc; qube ] when service svc = "qtb.SocksMux" -> (
      serve_mux ~qube flow >|= function
      | Ok () -> 0
      | Error why -> Log.warn (fun f -> f "qtb.SocksMux from %s: %s" qube why); 1)
  | _ -> error "Unknown command %S" cmd
