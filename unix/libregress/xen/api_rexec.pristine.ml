(* mirage-qubes without this repository's patch, or an earlier version of
   it (or no gen/): RExec.listen takes no [sleep],
   and there is no Flow.domid *)
let listen = None
let domid = None
