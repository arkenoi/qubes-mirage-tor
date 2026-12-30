(* Counts of grant_access and end_access calls through the stubs. *)
external granted : unit -> int = "xr_gnttab_granted"
external ended : unit -> int = "xr_gnttab_ended"
