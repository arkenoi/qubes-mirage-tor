(* mirage-xen without this repository's patch (or no gen/): no Time.stats;
   the check that reads it says so *)
let stats : (unit -> int * int) option = None
