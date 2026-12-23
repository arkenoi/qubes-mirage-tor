(* What the uplink's code names of mirage-qubes: a QubesDB whose bindings
   the caller gives, and which never change. *)
module DB = struct
  module KeyMap = Map.Make (String)

  type t = string KeyMap.t

  let bindings t = t
  let after _ _ : string KeyMap.t Lwt.t = fst (Lwt.wait ())
  let write _ _ _ = Lwt.return_unit
end
