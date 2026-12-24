(* Cstruct, its [create] counted: mirage-net-xen's copy opens this module
   (gen/netxen), so every buffer it makes with Cstruct.create (a received
   frame's, on the frontend) goes through here. A check resets the counts
   and reads the largest buffer and the bytes since. [refuse] says for which
   sizes there is no memory. *)
module Cstruct = struct
  include Cstruct

  let largest = ref 0
  let bytes = ref 0
  let count = ref 0
  let refuse : (int -> bool) ref = ref (fun _ -> false)

  let reset () = largest := 0; bytes := 0; count := 0

  let create n =
    if !refuse n then raise Out_of_memory;
    if n > !largest then largest := n;
    bytes := !bytes + n;
    incr count;
    Cstruct.create n
end
