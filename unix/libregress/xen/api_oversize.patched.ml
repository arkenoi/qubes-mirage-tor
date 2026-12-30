(* mirage-net-xen's Netif.rx_oversize, which the patch adds *)
let rx_oversize : (unit -> int) option = Some Mirage_net_xen.Netif.rx_oversize
