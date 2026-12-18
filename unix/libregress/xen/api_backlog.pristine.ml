(* mirage-net-xen without this repository's patch, or an earlier version of
   it: no Netif.backlogged; the check that reads it says so *)
let backlogged : (unit -> int) option = None
