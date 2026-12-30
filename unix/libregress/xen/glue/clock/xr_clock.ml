(* The time of the code under test: Mirage_sleep and Mirage_mtime as it
   names them, [speed] times as fast as the wall clock, so that a check sees
   a wait of a minute end in a second. A sleep keeps the speed it began
   with. *)

let speed = ref 1.
let from = ref (Unix.gettimeofday (), 0.) (* the wall clock and this one, when the speed was set *)

(* seconds of this time *)
let now () = let wall, mine = !from in mine +. ((Unix.gettimeofday () -. wall) *. !speed)

let set_speed s =
  from := (Unix.gettimeofday (), now ());
  speed := s

let sleeping = ref 0 (* the sleeps under way *)

module Mirage_sleep = struct
  let ns n =
    incr sleeping;
    Lwt.finalize (fun () -> Lwt_unix.sleep (Int64.to_float n /. 1e9 /. !speed)) (fun () -> decr sleeping; Lwt.return_unit)
end

module Mirage_mtime = struct
  let elapsed_ns () = Int64.of_float (now () *. 1e9)
end
