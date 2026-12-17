(* mirage-net-xen without this repository's patch (or no gen/): no
   Netif.rx_starved; the check that reads it says so *)
let rx_starved : (unit -> int) option = None
