(* mirage-net-xen's Netif.tx_aggregated, which the patch adds *)
let tx_aggregated : (unit -> int) option = Some Mirage_net_xen.Netif.tx_aggregated
