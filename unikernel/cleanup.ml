(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See LICENSE.qubes-mirage-firewall.md. *)

type t = (unit -> unit) list ref

let create () = ref []
(* bound: one callback a client vif (Clients.add_client registers one); the list is run and dropped when the vif goes *)
let on_cleanup t fn = t := fn :: !t

let cleanup t =
  let tasks = !t in
  t := [];
  List.iter (fun f -> f ()) tasks
