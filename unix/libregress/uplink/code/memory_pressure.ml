(* What the client side names of the image's memory_pressure.ml: the limits
   of a VM of 96 MB, and memory never short. *)
let budget = lazy (Tor.Membudget.create ~arena:(88 lsl 20) ~used:(fun () -> 20 lsl 20) ())
let get () = Lazy.force budget
let status () = `Ok
