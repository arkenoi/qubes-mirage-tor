(* See end_access_stubs.c. *)
type peer = Idle | Reads | Writes | Flickers

(* [run peer flags]: whether the access is ended, the flags then, and how
   many exchanges it took *)
external run : peer -> int -> bool * int * int = "xr_end_access"
