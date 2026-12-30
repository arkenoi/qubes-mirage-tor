(* mirage-qubes' RExec.listen with the [sleep] the patch adds *)
let listen = Some (fun t ~handler ~sleep -> ignore (Qubes.RExec.listen t ~handler ~sleep () : unit Lwt.t))
