(* mirage-net-xen without this repository's patch, or an earlier version of
   it: no Netif.tx_answers; the checks that read it say so *)
let answers (_ : Xr_netvm.N.t) = (-1, -1)
