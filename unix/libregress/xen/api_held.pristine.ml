(* mirage-net-xen without this repository's patch, or an earlier version of
   it: no Netif.held_after_disconnect; the check that reads it says so *)
let held : (unit -> int) option = None
