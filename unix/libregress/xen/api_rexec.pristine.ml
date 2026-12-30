(* mirage-qubes without this repository's patch, or an earlier version of
   it (or no gen/): RExec.listen takes no [sleep],
   and there is no Flow.domid *)
let listen : ('t -> handler:'h -> sleep:'s -> unit) option = None
let domid : ('f -> int) option = None
