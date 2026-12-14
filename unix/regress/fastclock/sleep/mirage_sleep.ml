(* mirage-sleep for tests: sleeps last 1/TIME_SCALE of their nominal time,
   so the TCP stack's timers (retransmission, FIN_WAIT_2) run fast. *)
let scale () = match Sys.getenv_opt "TIME_SCALE" with Some s -> float_of_string s | None -> 1.
let ns ns = Lwt_unix.sleep (Duration.to_f ns /. scale ())

type t = { time : int64; mutable canceled : bool; thread : unit Lwt.u }

let new_sleepers () = []
