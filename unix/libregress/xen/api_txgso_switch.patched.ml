(* mirage-net-xen's Netif.set_frontend_tx_gso, which the patch adds *)
let set : (bool -> unit) option = Some Mirage_net_xen.Netif.set_frontend_tx_gso
