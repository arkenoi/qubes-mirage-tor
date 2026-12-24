(* What the uplink's code names of mirage-qubes: a QubesDB whose bindings
   the checks set ([put]: a new value of the whole). *)
module DB = struct
  module KeyMap = Map.Make (String)

  type t = { mutable db : string KeyMap.t; changed : unit Lwt_condition.t }

  let make l = { db = KeyMap.of_list l; changed = Lwt_condition.create () }
  let put t l = t.db <- KeyMap.of_list l; Lwt_condition.broadcast t.changed ()
  let bindings t = t.db

  let rec after t old =
    if KeyMap.equal String.equal t.db old then Lwt.bind (Lwt_condition.wait t.changed) (fun () -> after t old)
    else Lwt.return t.db

  let write _ _ _ = Lwt.return_unit
end
