(* mirage-net-xen's Netif.held_after_disconnect, which the patch adds *)
let held : (unit -> int) option = Some Mirage_net_xen.Netif.held_after_disconnect
