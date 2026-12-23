(* mirage-net-xen's Netif as the image names it, its netfront, with the
   netvm the checks play (Xr_netvm) in place of xenstore. *)
include Xr_netvm.N

let set_frontend_tx_gso = Mirage_net_xen.Netif.set_frontend_tx_gso
