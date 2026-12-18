(* mirage-xen's Time.stats, which the patch adds *)
let stats : (unit -> int * int) option = Some Time.stats
