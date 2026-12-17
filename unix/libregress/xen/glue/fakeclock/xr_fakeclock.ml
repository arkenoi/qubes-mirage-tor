(* The clock mirage-xen's Time and mirage-sleep read, in ns. *)
external set : int64 -> unit = "xr_fakeclock_set"
external now : unit -> int64 = "caml_get_monotonic_time"
