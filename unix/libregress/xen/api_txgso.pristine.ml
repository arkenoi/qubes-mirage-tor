(* mirage-net-xen without the frontend's aggregated frames (this
   repository's patch before them): no Netif.tx_aggregated *)
let tx_aggregated : (unit -> int) option = None
