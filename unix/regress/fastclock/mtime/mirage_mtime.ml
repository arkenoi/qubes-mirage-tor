(* mirage-mtime for tests, consistent with the fast mirage-sleep. *)
let scale () = match Sys.getenv_opt "TIME_SCALE" with Some s -> float_of_string s | None -> 1.
let elapsed_ns () = Int64.of_float (Int64.to_float (Mtime_clock.elapsed_ns ()) *. scale ())
let period_ns () = None
