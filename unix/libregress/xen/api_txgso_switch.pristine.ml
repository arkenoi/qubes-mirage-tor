(* mirage-net-xen without a switch for the frontend's aggregated frames
   (none there, or sent to every backend that takes GSO) *)
let set : (bool -> unit) option = None
