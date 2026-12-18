(* bound: 64 entries, evicts oldest (see max_x) *)
let add t k v = Hashtbl.replace t k v

let f t =
  Hashtbl.replace t 1 2; (* bound: none *)
  Queue.push 1 q

(* bounds: one per flow, removed in finalize; timers 10 s *)
let g ctx =
  Lwt.async (fun () -> ctx.sleep 10.);
  let b = Bytes.create 16 in
  let c = Bytes.create n in
  (* "Hashtbl.add in a comment" *) print_string "Lwt.async in a string"

(* bounds: none *)
let h t k =
  Hashtbl.replace t k k

(* bounds: TODO *)
let i q x =
  Queue.push x q
