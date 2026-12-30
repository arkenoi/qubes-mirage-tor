(* mirage-net-xen without this repository's patch, or an earlier version of
   it: no Netif.rx_oversize; the check that reads it says so *)
let rx_oversize : (unit -> int) option = None
