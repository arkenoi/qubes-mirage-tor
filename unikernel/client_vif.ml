(* One client's vif, from when dom0 makes it until it is gone.

   A vif outlives a connection over it: the client's frontend closes and
   comes back when its driver is loaded again (Linux's after a kexec,
   Windows' at every start), and dom0 changes nothing then. So its
   connections are made one after another, each with new rings, once all of
   the last one has been given back. *)

open Lwt.Syntax

module Store = Xenstore.Make (Xen_os.Xs)
module Netback = Netif.Make (Store)

let src = Logs.Src.create "client-vif" ~doc:"Downstream qubes' vifs"

module Log = (val Logs.src_log src : Logs.LOG)

(* Before the next connection after one that failed, or whose client broke
   its ring: a client can make each of them end so, and each costs us memory,
   hypercalls and xenstore requests. Twice as long each time up to a minute;
   as at first after a connection of a minute. After one that its frontend
   closed, the next is made at once, but only so many times in a row: a
   client that starts, or loads its driver again, closes a few times, and
   each connection costs as much as one that fails. *)
let first_pause = Duration.of_sec 1
let longest_pause = Duration.of_sec 60
let long_enough = Duration.of_sec 60
let closes_at_once = 5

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
      | Netif.Frontend_closed -> Lwt.return (`Closed, false)
      | ex -> Lwt.return (`Failed (Printexc.to_string ex), false))

(* The pause: over, or the vif is taken away in it. libxl gives a detach
   10 s, so it cannot wait for the end of a long one. An error of xenstore's
   does not shorten the pause. *)
let wait_pause t pause =
  let { Dao.ClientVif.domid; device_id } = t.vif in
  let taken_away = ref false in
  let rec removed () =
    Lwt.try_bind
      (fun () -> Store.wait_removed (`Server (domid, device_id)))
      (fun () -> taken_away := true; Lwt.return_unit)
      (function
        | Lwt.Canceled -> Lwt.fail Lwt.Canceled
        (* bound: one sleeper, cancelled at the end of the pause *)
        | _ -> Lwt.bind (Mirage_sleep.ns (Duration.of_sec 1)) removed)
  in
  (* bound: one per vif, before its next connection; gone with the vif.
     [t.gone] itself, no promise made of it: that would stay with it until
     the vif goes, one of each pause. *)
  let+ () = Lwt.pick [ Mirage_sleep.ns pause; t.gone; removed () ] in
  if !taken_away || is_gone t then `Removed else `Over

(* [closes]: the connections in a row that their frontend closed, none of
   them a long one. Ends as [serve] does. *)
let rec connections t run ~closes pause =
  let* ended, lasted = connection t run in
  let closes, pause = if lasted then (0, first_pause) else (closes, pause) in
  let after_pause () =
    let* pause_ended = wait_pause t pause in
    match pause_ended with
    | `Over -> connections t run ~closes (min longest_pause (Int64.mul 2L pause))
    | `Removed -> removed t
  in
  if is_gone t then Lwt.return_false
  else
    match ended with
    | `Removed -> removed t
    | `Closed when closes < closes_at_once ->
        Log.info (fun f -> f "client %a: closed" Dao.ClientVif.pp t.vif);
        connections t run ~closes:(closes + 1) pause
    | `Closed ->
        Log.info (fun f -> f "client %a: closed, to be connected again in %a" Dao.ClientVif.pp t.vif Duration.pp pause);
        after_pause ()
    | `Failed why ->
        Log.warn (fun f ->
            f "client %a: disconnected (%s), to be connected again in %a" Dao.ClientVif.pp t.vif why Duration.pp pause);
        after_pause ()

and removed t =
  if is_gone t then Lwt.return_false
  else begin
    Log.info (fun f -> f "client %a: its vif is taken away" Dao.ClientVif.pp t.vif);
    (* Its directory goes a second later: that it goes before libxl has
       read Closed is an error to libxl. If xenstore refuses that, it is
       tried again: libxl waits ten seconds, and nobody would come back to a
       directory left behind. *)
    let rec finish tries =
      (* bound: one sleeper per vif, at its end *)
      let* () = Lwt.pick [ Mirage_sleep.ns (Duration.of_sec 1); t.gone ] in
      if is_gone t then Lwt.return_false
      else
        let* finished = Dao.finish_removal t.vif in
        match finished with
        | Ok another -> Lwt.return (another && not (is_gone t))
        | Error ex ->
            Log.warn (fun f ->
                f "client %a: its directory cannot be removed (%s)%s" Dao.ClientVif.pp t.vif (Printexc.to_string ex)
                  (if tries > 1 then ", trying again" else ""));
            if tries > 1 then finish (tries - 1) else Lwt.return_false
    in
    finish 5
  end

(* [run backend cleanup] is what is done with a connection: it ends with it,
   or fails if it cannot go on. What it registers with [cleanup] is done
   once, when the connection ends or the vif goes. The thread ends when the
   vif is gone, and does not fail: true if dom0 has made another vif in its
   place, which is to be served as a new one. *)
let serve vif run =
  (* bound: one per vif in xenstore (Clients.watch), woken when it goes *)
  let gone, take_away = Lwt.wait () in
  let t = { vif; gone; take_away } in
  let served =
    Lwt.catch
      (fun () -> connections t run ~closes:0 first_pause)
      (fun ex ->
        Log.err (fun f -> f "client %a: %s: its vif is no longer served" Dao.ClientVif.pp vif (Printexc.to_string ex));
        Lwt.return_false)
  in
  (t, served)

(* The vif is no longer in xenstore *)
let stop t = if not (is_gone t) then Lwt.wakeup_later t.take_away ()
