(* mirage-net-xen's Netif.backlogged, which the patch adds *)
let backlogged : (unit -> int) option = Some Mirage_net_xen.Netif.backlogged
