(* One client's vif, from when dom0 makes it until it is gone.

   A vif outlives a connection over it: the client's frontend closes and
   comes back when its driver is loaded again (Linux's after a kexec,
   Windows' at every start), and dom0 changes nothing then. So its
   connections are made one after another, each with new rings, once all of
   the last one has been given back. *)

open Lwt.Syntax

module Netback = Netif.Make (Xenstore.Make (Xen_os.Xs))

let src = Logs.Src.create "client-vif" ~doc:"Downstream qubes' vifs"

module Log = (val Logs.src_log src : Logs.LOG)

(* Before the next connection after one that failed, or whose client broke
   its ring: a client can make each of them end so, and each costs us memory,
   hypercalls and xenstore requests. Twice as long each time up to a minute;
   as at first after a connection of a minute. After one that its frontend
   closed, the next is made at once. *)
let first_pause = Duration.of_sec 1
let longest_pause = Duration.of_sec 60
let long_enough = Duration.of_sec 60

type t = {
  vif : Dao.ClientVif.t;
  gone : unit Lwt.t; (* made by Lwt.wait: a pick does not cancel it *)
  take_away : unit Lwt.u;
}

let is_gone t = not (Lwt.is_sleeping t.gone)

(* One connection, from the wait for the frontend until all is given back:
   how it ended, and whether it lasted *)
let connection t run =
  let { Dao.ClientVif.domid; device_id } = t.vif in
  Lwt.try_bind
    (fun () -> Netback.make_backend ~domid ~device_id)
    (fun backend ->
      let since = Mirage_mtime.elapsed_ns () in
      let cleanup = Cleanup.create () in
      let* failed =
        Lwt.catch
          (fun () ->
            let+ () =
              if is_gone t then Lwt.return_unit
              else
                (* bound: the connection's three ends, no timer *)
                Lwt.choose [ run backend cleanup; Lwt.map ignore (Netback.ended backend); t.gone ]
            in
            None)
          (fun ex -> Lwt.return_some (Printexc.to_string ex))
      in
      let lasted = Int64.sub (Mirage_mtime.elapsed_ns ()) since >= long_enough in
      Cleanup.cleanup cleanup;
      let* () = Netback.disconnect backend in
      let* () = Netback.closed backend in
      let+ how = Netback.ended backend in
      match (failed, how) with
      | Some why, _ -> (`Failed why, lasted)
      | None, `Broke_ring -> (`Failed "it broke the ring protocol", lasted)
      | None, `Closed -> (`Closed, lasted))
    (function
      | Netif.Vif_removed -> Lwt.return (`Removed, false)
      | ex -> Lwt.return (`Failed (Printexc.to_string ex), false))

let rec connections t run pause =
  let* ended, lasted = connection t run in
  let pause = if lasted then first_pause else pause in
  if is_gone t then Lwt.return_unit
  else
    match ended with
    | `Removed ->
        Log.info (fun f -> f "client %a: its vif is taken away" Dao.ClientVif.pp t.vif);
        (* Its directory goes a second later: that it goes before libxl has
           read Closed is an error to libxl *)
        (* bound: one sleeper per vif, at its end *)
        let* () = Lwt.pick [ Mirage_sleep.ns (Duration.of_sec 1); t.gone ] in
        if is_gone t then Lwt.return_unit
        else
          let* another = Dao.finish_removal t.vif in
          if another && not (is_gone t) then connections t run first_pause else Lwt.return_unit
    | `Closed ->
        Log.info (fun f -> f "client %a: closed" Dao.ClientVif.pp t.vif);
        connections t run pause
    | `Failed why ->
        Log.warn (fun f ->
            f "client %a: disconnected (%s), to be connected again in %a" Dao.ClientVif.pp t.vif why Duration.pp pause);
        (* bound: one sleeper per vif, before its next connection; gone with the vif *)
        let* () = Lwt.pick [ Mirage_sleep.ns pause; t.gone ] in
        if is_gone t then Lwt.return_unit else connections t run (min longest_pause (Int64.mul 2L pause))

(* [run backend cleanup] is what is done with a connection: it ends with it,
   or fails if it cannot go on. What it registers with [cleanup] is done
   once, when the connection ends or the vif goes. The thread ends when the
   vif is gone, and does not fail. *)
let serve vif run =
  (* bound: one per vif in xenstore (Clients.watch), woken when it goes *)
  let gone, take_away = Lwt.wait () in
  let t = { vif; gone; take_away } in
  let served =
    Lwt.catch
      (fun () -> connections t run first_pause)
      (fun ex ->
        Log.err (fun f -> f "client %a: %s: its vif is no longer served" Dao.ClientVif.pp vif (Printexc.to_string ex));
        Lwt.return_unit)
  in
  (t, served)

(* The vif is no longer in xenstore *)
let stop t = if not (is_gone t) then Lwt.wakeup_later t.take_away ()
