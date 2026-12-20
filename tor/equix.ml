(* Ported from HashX and Equi-X by tevador (Copyright (c) 2020 tevador
   <tevador@gmail.com>), as C tor carries them in src/ext/equix, which are
   under the GNU Lesser General Public License, version 3: so is this file
   (see the README's License section). *)

(* Equi-X as C tor builds it (src/ext/equix: solver.c, solver_heap.h,
   equix.c): a solution for a challenge is eight 16-bit indices whose HashX
   values sum, pair by pair, to 0 modulo 2^15, by fours modulo 2^30 and all
   eight modulo 2^60, in a canonical tree order. The solver is ported
   literally: the same bucket capacities (336 per coarse bucket, 12 per
   fine one) and drops, the scratch table filled from the complementary
   bucket, the self-complementary buckets 0 and 128 paired while filling
   (an item with itself too), no deduplication, at most 8 solutions in the
   order C finds them. The test vectors pin that order, and the PoW nonce a
   solve ends on depends on it.

   The work is cut into slices so that a caller can yield between them:
   [stage0] over a range of indices, [stage] over a range of buckets; the
   results do not depend on the slicing. *)

let num_coarse = 256
let num_fine = 128
let coarse_items = 336
let fine_items = 12
let max_sols = 8
let index_space = 1 lsl 16
let buck_end = (num_coarse / 2) + 1 (* buckets 0..128 are paired with their complements *)

(* All values fit an OCaml int: stage-1 data < 2^56, sums < 2^57. As in C
   the stage-1 data are dead once stage 1 is done, so the stage-3 data
   reuse their array. The index tables are kept as C keeps them: stage 1's
   indices in 16 bits, the items of stages 2 and 3 (make_item: 26 bits) in
   32, in bytes (the native order: never on the wire); as int arrays they
   were 2.1 of the context's 3.4 MB. *)
type ctx = {
  s1cnt : int array;
  s1idx : Bytes.t; (* 16 bits each *)
  s1data : int array; (* then stage-3 data *)
  s2cnt : int array;
  s2idx : Bytes.t; (* 32 bits each *)
  s2data : int array;
  s3cnt : int array;
  s3idx : Bytes.t; (* 32 bits each *)
  ftcnt : int array;
  ft : int array;
  sols : int array; (* max_sols * 8 *)
  mutable nsols : int;
  drops : int array; (* items dropped from full buckets: stage 1, scratch, stage 2, stage 3 (for the tests) *)
  hx : Hashx.scratch; (* where each challenge's HashX program is made *)
}

external get16 : Bytes.t -> int -> int = "%caml_bytes_get16u"
external set16 : Bytes.t -> int -> int -> unit = "%caml_bytes_set16u"
external get32 : Bytes.t -> int -> int32 = "%caml_bytes_get32u"
external set32 : Bytes.t -> int -> int32 -> unit = "%caml_bytes_set32u"
let[@inline] idx16 b k = get16 b (2 * k)
let[@inline] idx32 b k = Int32.to_int (get32 b (4 * k))

(* bounds: one context, fixed sizes (num_coarse x coarse_items, num_fine x fine_items, max_sols x 8 words; 2.2 MB live in all), one at a time (Client.pow_ctx), dropped after a solve unless another waits, or at the high level *)
let create () =
  let table () = Array.make (num_coarse * coarse_items) 0 in
  let bytes w = Bytes.make (w * num_coarse * coarse_items) '\000' in
  { s1cnt = Array.make num_coarse 0; s1idx = bytes 2; s1data = table (); s2cnt = Array.make num_coarse 0; s2idx = bytes 4;
    s2data = table (); s3cnt = Array.make num_coarse 0; s3idx = bytes 4; ftcnt = Array.make num_fine 0;
    ft = Array.make (num_fine * fine_items) 0; sols = Array.make (max_sols * 8) 0; nsols = 0; drops = Array.make 4 0;
    hx = Hashx.scratch () }

(* The HashX of [challenge], made in [ctx]'s scratch: valid until the next *)
let hashx ctx challenge = Hashx.make ~scratch:ctx.hx challenge

let reset ctx =
  Array.fill ctx.s1cnt 0 num_coarse 0;
  Array.fill ctx.drops 0 4 0;
  ctx.nsols <- 0

external get64 : Bytes.t -> int -> int64 = "%caml_bytes_get64u"

(* solve_stage0, for indices [lo, hi) *)
let stage0 ctx (hx : Hashx.t) lo hi =
  let cnt = ctx.s1cnt and idx = ctx.s1idx and data = ctx.s1data and regs = hx.regs in
  for i = lo to hi - 1 do
    Hashx.eval hx i;
    (* the hash, r0 ^ r4, read here so that it is not boxed *)
    let v = Int64.logxor (get64 regs 0) (get64 regs 32) in
    let b = Int64.to_int v land 0xff in
    let k = Array.unsafe_get cnt b in
    if k < coarse_items then begin
      Array.unsafe_set cnt b (k + 1);
      set16 idx (2 * ((b * coarse_items) + k)) i;
      Array.unsafe_set data ((b * coarse_items) + k) (Int64.to_int (Int64.shift_right_logical v 8))
    end
    else ctx.drops.(0) <- ctx.drops.(0) + 1
  done

let[@inline] invert_bucket b = (num_coarse - b) land (num_coarse - 1)
let[@inline] make_item bucket left right = (left lsl 17) lor (right lsl 8) lor bucket

(* build_solution_stage1/2 and build_solution, with C's swaps *)
let build_stage1 ctx out o s2item =
  let b = s2item land 0xff in
  let l = idx16 ctx.s1idx ((b * coarse_items) + (s2item lsr 17))
  and r = idx16 ctx.s1idx ((invert_bucket b * coarse_items) + ((s2item lsr 8) land 511)) in
  if l <= r then (out.(o) <- l; out.(o + 1) <- r) else (out.(o) <- r; out.(o + 1) <- l)

(* tree_cmp2: (a[1] << 16 | a[0]); tree_cmp4: the 64-bit word of four
   indices, the last most significant, compared index by index here (it
   does not fit a native int) *)
let idx2 a o = (a.(o + 1) lsl 16) lor a.(o)
let le4 a o b =
  let rec go k = if k < 0 then true else if a.(o + k) <> a.(b + k) then a.(o + k) < a.(b + k) else go (k - 1) in
  go 3

let swap a i j = let x = a.(i) in a.(i) <- a.(j); a.(j) <- x

let build_stage2 ctx out o s3item =
  let b = s3item land 0xff in
  build_stage1 ctx out o (idx32 ctx.s2idx ((b * coarse_items) + (s3item lsr 17)));
  build_stage1 ctx out (o + 2) (idx32 ctx.s2idx ((invert_bucket b * coarse_items) + ((s3item lsr 8) land 511)));
  if not (idx2 out o <= idx2 out (o + 2)) then (swap out o (o + 2); swap out (o + 1) (o + 3))

let build_solution ctx left right =
  let out = Array.make 8 0 in
  build_stage2 ctx out 0 left;
  build_stage2 ctx out 4 right;
  if not (le4 out 0 4) then for k = 0 to 3 do swap out k (k + 4) done;
  out

exception Full

(* solve_stage1, 2 or 3 for buckets [blo, bhi) of 0..128. Each stage clears
   its output counts at its first bucket. *)
let stage ctx n blo bhi =
  let cnt, data = match n with 1 -> (ctx.s1cnt, ctx.s1data) | 2 -> (ctx.s2cnt, ctx.s2data) | _ -> (ctx.s3cnt, ctx.s1data) in
  let out_cnt, out_idx, out_data =
    match n with 1 -> (ctx.s2cnt, ctx.s2idx, ctx.s2data) | _ -> (ctx.s3cnt, ctx.s3idx, ctx.s1data)
  in
  if blo = 0 && n < 3 then Array.fill out_cnt 0 num_coarse 0;
  let ftcnt = ctx.ftcnt and ft = ctx.ft in
  try
    for bucket = blo to bhi - 1 do
      let cpl = invert_bucket bucket in
      let carry = if bucket <> 0 then 1 else 0 in
      Array.fill ftcnt 0 num_fine 0;
      let make_pairs item =
        let value = Array.unsafe_get data ((bucket * coarse_items) + item) + carry in
        let fc = (num_fine - (value land (num_fine - 1))) land (num_fine - 1) in
        for j = 0 to Array.unsafe_get ftcnt fc - 1 do
          let ci = Array.unsafe_get ft ((fc * fine_items) + j) in
          let sum = (value + Array.unsafe_get data ((cpl * coarse_items) + ci)) lsr 7 in
          if n < 3 then begin
            let b2 = sum land 0xff in
            let k = Array.unsafe_get out_cnt b2 in
            if k < coarse_items then begin
              Array.unsafe_set out_cnt b2 (k + 1);
              set32 out_idx (4 * ((b2 * coarse_items) + k)) (Int32.of_int (make_item bucket item ci));
              Array.unsafe_set out_data ((b2 * coarse_items) + k) (sum lsr 8)
            end
            else ctx.drops.(n + 1) <- ctx.drops.(n + 1) + 1
          end
          else if sum land 0x7FFF = 0 then begin
            let s =
              build_solution ctx (idx32 ctx.s3idx ((bucket * coarse_items) + item)) (idx32 ctx.s3idx ((cpl * coarse_items) + ci))
            in
            Array.blit s 0 ctx.sols (ctx.nsols * 8) 8;
            ctx.nsols <- ctx.nsols + 1;
            if ctx.nsols >= max_sols then raise Full
          end
        done
      in
      for item = 0 to cnt.(cpl) - 1 do
        let fv = Array.unsafe_get data ((cpl * coarse_items) + item) land (num_fine - 1) in
        let k = Array.unsafe_get ftcnt fv in
        if k < fine_items then begin
          Array.unsafe_set ftcnt fv (k + 1);
          Array.unsafe_set ft ((fv * fine_items) + k) item;
          if cpl = bucket then make_pairs item
        end
        else ctx.drops.(1) <- ctx.drops.(1) + 1
      done;
      if cpl <> bucket then
        for item = 0 to cnt.(bucket) - 1 do
          make_pairs item
        done
    done
  with Full -> ()

let full ctx = ctx.nsols >= max_sols

(* bound: at most max_sols (8) solutions of 8 indices, a fresh list per challenge, garbage after *)
let solutions ctx = List.init ctx.nsols (fun i -> Array.sub ctx.sols (i * 8) 8)

(* equix_solve on a prepared HashX: the solutions in C's order *)
let solve_hashx ctx hx =
  reset ctx;
  stage0 ctx hx 0 index_space;
  stage ctx 1 0 buck_end;
  stage ctx 2 0 buck_end;
  stage ctx 3 0 buck_end;
  solutions ctx

(* None: HashX refuses the challenge (EQUIX_FAIL_CHALLENGE) *)
let solve ?(ctx = create ()) challenge = Option.map (solve_hashx ctx) (hashx ctx challenge)

(* tree_cmp1/2/4 (solver.h): equality allowed *)
let order_ok s = le4 s 0 4 && idx2 s 0 <= idx2 s 2 && idx2 s 4 <= idx2 s 6 && s.(0) <= s.(1) && s.(2) <= s.(3) && s.(4) <= s.(5) && s.(6) <= s.(7)

type verdict = Valid | Fail_order | Fail_challenge | Fail_partial_sum | Fail_final_sum

let verdict_name = function
  | Valid -> "OK"
  | Fail_order -> "FAIL_ORDER"
  | Fail_challenge -> "FAIL_CHALLENGE"
  | Fail_partial_sum -> "FAIL_PARTIAL_SUM"
  | Fail_final_sum -> "FAIL_FINAL_SUM"

(* equix_verify: the order first, then the challenge, then the sums *)
let verify_hashx hx s =
  let h i = Hashx.hash hx (Int64.of_int s.(i)) in
  let ( +! ) = Int64.add and zero m x = Int64.logand x m = 0L in
  let m15 = 0x7FFFL and m30 = 0x3FFF_FFFFL and m60 = 0x0FFF_FFFF_FFFF_FFFFL in
  let p0 = h 0 +! h 1 in
  if not (zero m15 p0) then Fail_partial_sum
  else
    let p1 = h 2 +! h 3 in
    if not (zero m15 p1) then Fail_partial_sum
    else
      let p4 = p0 +! p1 in
      if not (zero m30 p4) then Fail_partial_sum
      else
        let p2 = h 4 +! h 5 in
        if not (zero m15 p2) then Fail_partial_sum
        else
          let p3 = h 6 +! h 7 in
          if not (zero m15 p3) then Fail_partial_sum
          else
            let p5 = p2 +! p3 in
            if not (zero m30 p5) then Fail_partial_sum
            else if not (zero m60 (p4 +! p5)) then Fail_final_sum
            else Valid

let verify challenge s =
  if Array.length s <> 8 || not (order_ok s) then Fail_order
  else match Hashx.make challenge with None -> Fail_challenge | Some hx -> verify_hashx hx s

(* The 16 bytes on the wire: each index little-endian *)
let pack s =
  let b = Bytes.create 16 in
  Array.iteri (fun i x -> Bytes.set_uint16_le b (2 * i) x) s;
  Bytes.unsafe_to_string b

let unpack b = Array.init 8 (fun i -> String.get_uint16_le b (2 * i))
