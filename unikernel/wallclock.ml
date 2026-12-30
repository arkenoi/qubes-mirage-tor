(* The time of day, kept right while the VM runs. Solo5 takes it from Xen
   once, at boot, and adds the monotonic clock, which stands still while the
   computer sleeps: after a night the time was a night late, every new
   consensus "not yet valid", and past the old one's day of grace no circuit
   could be built until the VM was started again. Xen's own wall clock is
   right again as soon as the computer wakes, so [check] compares the two
   every few seconds (unikernel.ml).

   Forward steps only. Deadlines and pauses all over the client are times of
   day, and a step back would stretch each of them by as much; a clock that
   dom0 sets back is told of in the log, and taken at the next start. And
   none under [step]: dom0 corrects its clock by a little all the time, and
   Tor does not mind half a minute.

   No Mirage in here, so that unix/regress can check it. *)

let step = 30.

(* seconds to add to Solo5's time of day *)
let ahead = ref 0.

(* the step back last told of, 0 for none *)
let told = ref 0.

let now solo5 = solo5 +. !ahead

(* [check moved]: Xen's wall clock has moved by [moved] s since boot, over
   and above the time that passed. What that means for [now]. *)
let check moved =
  let by = moved -. !ahead in
  if by >= step then begin
    ahead := moved;
    told := 0.;
    `Forward by
  end
  else if by > -.step then (told := 0.; `Same)
  else if Float.abs (by -. !told) >= step then (told := by; `Back (-.by))
  else `Same
