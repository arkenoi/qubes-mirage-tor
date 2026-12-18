(* mirage-net-xen's Netif.rx_starved, which the patch adds *)
let rx_starved : (unit -> int) option = Some Mirage_net_xen.Netif.rx_starved
