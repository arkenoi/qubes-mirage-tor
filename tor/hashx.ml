(* Ported from HashX and Equi-X by tevador (Copyright (c) 2020 tevador
   <tevador@gmail.com>), as C tor carries them in src/ext/equix, which are
   under the GNU Lesser General Public License, version 3: so is this file
   (see the README's License section). *)

(* HashX as C tor builds it (src/ext/equix/hashx: counter mode, 8-byte
   output, interpreted): a seed gives, through BLAKE2b-512 salted
   "HashX v1", two SipHash keys; the first drives the generator of a random
   512-instruction program, the second initialises the registers of each
   hash and finalises it. The generator is ported literally (program.c),
   down to its quirks: the byte and word random streams share one counter
   but have their own buffers, the last template's group is updated even
   when the attempt fails, SUB_R is in ADD_RS's group, the wide multiplies
   draw a word they do not use, and a two-uop instruction is committed
   with two fresh port searches. A program that misses its targets (512
   instructions, 192 multiplies, latency 194) is refused, as C refuses the
   seed. *)

external get64 : Bytes.t -> int -> int64 = "%caml_bytes_get64u"
external set64 : Bytes.t -> int -> int64 -> unit = "%caml_bytes_set64u"

(* opcodes, in C's order (is_mul is op <= mul_r) *)
let umulh_r = 0
let smulh_r = 1
let mul_r = 2
let sub_r = 3
let xor_r = 4
let add_rs = 5
let ror_c = 6
let add_c = 7
let xor_c = 8
let target = 9
let branch = 10

let op_names = [| "UMULH_R"; "SMULH_R"; "MUL_R"; "SUB_R"; "XOR_R"; "ADD_RS"; "ROR_C"; "ADD_C"; "XOR_C"; "TARGET"; "BRANCH" |]

(* execution ports *)
let p0 = 1
let p1 = 2
let p5 = 4
let p01 = 3
let p05 = 5
let p015 = 7
let port_none = 0

type tpl = {
  op : int;
  latency : int;
  uop1 : int;
  uop2 : int;
  imm_mask : int; (* 0x80000000: a branch mask *)
  group : int;
  imm_can_be_0 : bool;
  distinct_dst : bool;
  op_par_src : bool;
  has_src : bool;
  has_dst : bool;
}

let branch_marker = 0x80000000

let tpl op latency uop1 uop2 imm_mask group imm_can_be_0 distinct_dst op_par_src has_src has_dst =
  { op; latency; uop1; uop2; imm_mask; group; imm_can_be_0; distinct_dst; op_par_src; has_src; has_dst }

(* program.c's templates *)
let t_umulh = tpl umulh_r 4 p1 p5 0 umulh_r false false false true true
let t_smulh = tpl smulh_r 4 p1 p5 0 smulh_r false false false true true
let t_mul = tpl mul_r 3 p1 port_none 0 mul_r false true true true true
let t_sub = tpl sub_r 1 p015 port_none 0 add_rs false true true true true
let t_xor = tpl xor_r 1 p015 port_none 0 xor_r false true true true true
let t_add_rs = tpl add_rs 1 p01 port_none 3 add_rs true true true true true
let t_ror = tpl ror_c 1 p05 port_none 63 ror_c false true false false true
let t_add_c = tpl add_c 1 p015 port_none 0xFFFF_FFFF add_c false true false false true
let t_xor_c = tpl xor_c 1 p015 port_none 0xFFFF_FFFF xor_c false true false false true
let t_target = tpl target 1 p015 p015 0 target false true false false false
let t_branch = tpl branch 1 p015 p015 branch_marker branch false true false false false

type item = { templates : tpl array; mask0 : int; mask1 : int; duplicates : bool }

let i_mul = { templates = [| t_mul |]; mask0 = 0; mask1 = 0; duplicates = true }
let i_target = { templates = [| t_target |]; mask0 = 0; mask1 = 0; duplicates = true }
let i_branch = { templates = [| t_branch |]; mask0 = 0; mask1 = 0; duplicates = true }
let i_wide = { templates = [| t_smulh; t_umulh |]; mask0 = 1; mask1 = 1; duplicates = true }
let i_any =
  { templates = [| t_ror; t_xor_c; t_add_c; t_add_c; t_sub; t_xor; t_xor_c; t_add_rs |]; mask0 = 7; mask1 = 3; duplicates = false }

let layout =
  [| i_mul; i_target; i_any; i_mul; i_any; i_any; i_mul; i_any; i_any; i_mul; i_any; i_any;
     i_wide; i_any; i_any; i_mul; i_any; i_any; i_mul; i_branch; i_any; i_mul; i_any; i_any;
     i_wide; i_any; i_any; i_mul; i_any; i_any; i_mul; i_any; i_any; i_mul; i_any; i_any |]

let target_cycle = 192
let requirement_size = 512
let requirement_mul_count = 192
let requirement_latency = 195
let register_needs_displacement = 5
let port_map_size = 196
let max_retries = 1
let log2_branch_prob = 4

(* siphash_rng: one counter, two buffers. [on_block] sees each new 64-bit
   block and may replace it (C's HASHX_RNG_CALLBACK, for the tests only) *)
type rng = {
  key : Siphash.key;
  mutable counter : int;
  mutable buf8 : int64;
  mutable count8 : int;
  mutable buf32 : int64;
  mutable count32 : int;
  on_block : (int64 -> int64) option;
}

let rng ?on_block key = { key; counter = 0; buf8 = 0L; count8 = 0; buf32 = 0L; count32 = 0; on_block }

let block g =
  let v = Siphash.ctr13 g.key (Int64.of_int g.counter) in
  g.counter <- g.counter + 1;
  match g.on_block with None -> v | Some f -> f v

let u8 g =
  if g.count8 = 0 then begin
    g.buf8 <- block g;
    g.count8 <- 8
  end;
  g.count8 <- g.count8 - 1;
  Int64.to_int (Int64.shift_right_logical g.buf8 (8 * g.count8)) land 0xff

let u32 g =
  if g.count32 = 0 then begin
    g.buf32 <- block g;
    g.count32 <- 2
  end;
  g.count32 <- g.count32 - 1;
  Int64.to_int (Int64.shift_right_logical g.buf32 (32 * g.count32)) land 0xFFFF_FFFF

type instr = { mutable opcode : int; mutable src : int; mutable dst : int; mutable imm32 : int; mutable op_par : int }

type program = { code : instr array; accepted : bool; size : int; mul_count : int; latency : int; rng_blocks : int }

(* Where a program is generated and flattened: allocated once and reused
   for every challenge of a solve (C's hashx_ctx holds the same), so that a
   challenge leaves nothing on the major heap. One generation at a time per
   scratch; a [t] made in it is valid until the next. *)
type scratch = {
  ports : int array; (* port_map_size cycles x 3 ports *)
  reg_latency : int array;
  reg_last_op : int array;
  reg_last_op_par : int array;
  avail : int array;
  cur : instr; (* the instruction being generated *)
  opcode : int array; (* the program so far, requirement_size at most *)
  src : int array;
  dst : int array;
  imm32 : int array;
  op_par : int array;
  pos : int array;
  flat : int array;
  sregs : Bytes.t;
}

(* bounds: one scratch per solver context, fixed sizes (requirement_size = 512 instructions, port_map_size x 3, 8 registers) *)
let scratch () =
  let a () = Array.make requirement_size 0 in
  { ports = Array.make (port_map_size * 3) 0; reg_latency = Array.make 8 0; reg_last_op = Array.make 8 0;
    reg_last_op_par = Array.make 8 0; avail = Array.make 8 0; cur = { opcode = 0; src = 0; dst = 0; imm32 = 0; op_par = 0 };
    opcode = a (); src = a (); dst = a (); imm32 = a (); op_par = a (); pos = Array.make (requirement_size + 1) 0;
    flat = Array.make (4 * requirement_size) 0; sregs = Bytes.make 96 '\000' }

type summary = { s_accepted : bool; s_size : int; s_mul_count : int; s_latency : int; s_rng_blocks : int }

(* program.c's hashx_program_generate, into [sc] *)
let generate_into ?on_block sc (gen_key : Siphash.key) =
  let g = rng ?on_block gen_key in
  let ports = sc.ports and reg_latency = sc.reg_latency and reg_last_op = sc.reg_last_op
  and reg_last_op_par = sc.reg_last_op_par and ins = sc.cur in
  Array.fill ports 0 (port_map_size * 3) 0;
  Array.fill reg_latency 0 8 0;
  Array.fill reg_last_op 0 8 (-1);
  Array.fill reg_last_op_par 0 8 0xFFFF_FFFF;
  let cycle = ref 0 and sub_cycle = ref 0 and mul_count = ref 0 and chain_mul = ref false and latency = ref 0 in
  let size = ref 0 in
  let attempt = ref 0 and last_instr = ref (-1) in
  let schedule_uop uop start commit =
    let rec go c =
      if c >= port_map_size then -1
      else if uop land p5 <> 0 && ports.((c * 3) + 2) = 0 then (if commit then ports.((c * 3) + 2) <- uop; c)
      else if uop land p0 <> 0 && ports.(c * 3) = 0 then (if commit then ports.(c * 3) <- uop; c)
      else if uop land p1 <> 0 && ports.((c * 3) + 1) = 0 then (if commit then ports.((c * 3) + 1) <- uop; c)
      else go (c + 1)
    in
    go start
  in
  let schedule_instr t commit =
    if t.uop2 = port_none then schedule_uop t.uop1 !cycle commit
    else
      let rec go c =
        if c >= port_map_size then -1
        else
          let c1 = schedule_uop t.uop1 c false and c2 = schedule_uop t.uop2 c false in
          if c1 >= 0 && c1 = c2 then begin
            if commit then begin
              ignore (schedule_uop t.uop1 c true);
              ignore (schedule_uop t.uop2 c true)
            end;
            c1
          end
          else go (c + 1)
      in
      go !cycle
  in
  let select_template () =
    let item = layout.(!sub_cycle mod 36) in
    let rec draw () =
      let index = if item.mask0 <> 0 then u8 g land (if !attempt > 0 then item.mask1 else item.mask0) else 0 in
      let t = item.templates.(index) in
      if item.duplicates || t.group <> !last_instr then t else draw ()
    in
    draw ()
  in
  let branch_mask () =
    let mask = ref 0 and popcnt = ref 0 in
    while !popcnt < log2_branch_prob do
      let bit = u8 g mod 32 in
      if !mask land (1 lsl bit) = 0 then begin
        mask := !mask lor (1 lsl bit);
        incr popcnt
      end
    done;
    !mask
  in
  let instr_from_template t =
    ins.opcode <- t.op;
    if t.imm_mask <> 0 then begin
      if t.imm_mask = branch_marker then ins.imm32 <- branch_mask ()
      else begin
        ins.imm32 <- u32 g land t.imm_mask;
        while ins.imm32 = 0 && not t.imm_can_be_0 do
          ins.imm32 <- u32 g land t.imm_mask
        done
      end
    end;
    if not t.op_par_src then ins.op_par <- (if t.distinct_dst then 0xFFFF_FFFF else u32 g);
    if not t.has_src then ins.src <- -1;
    if not t.has_dst then ins.dst <- -1
  in
  (* -1: none available *)
  let avail = sc.avail in
  let select_register n = if n = 0 then -1 else if n > 1 then avail.(u32 g mod n) else avail.(0) in
  let select_source t c =
    let n = ref 0 in
    for i = 0 to 7 do
      if reg_latency.(i) <= c then (avail.(!n) <- i; incr n)
    done;
    if !n = 2 && ins.opcode = add_rs && (avail.(0) = register_needs_displacement || avail.(1) = register_needs_displacement)
    then begin
      ins.op_par <- register_needs_displacement;
      ins.src <- register_needs_displacement;
      true
    end
    else
      let r = select_register !n in
      if r < 0 then false
      else begin
        ins.src <- r;
        if t.op_par_src then ins.op_par <- r;
        true
      end
  in
  let select_destination t c =
    let n = ref 0 in
    for i = 0 to 7 do
      if
        reg_latency.(i) <= c
        && ((not t.distinct_dst) || i <> ins.src)
        && (!chain_mul || t.group <> mul_r || reg_last_op.(i) <> mul_r)
        && (reg_last_op.(i) <> t.group || reg_last_op_par.(i) <> ins.op_par)
        && (ins.opcode <> add_rs || i <> register_needs_displacement)
      then (avail.(!n) <- i; incr n)
    done;
    let r = select_register !n in
    if r < 0 then false else (ins.dst <- r; true)
  in
  (* a failed attempt: retry once at the same sub-cycle, then stall a cycle *)
  let failed () =
    let a = !attempt in
    attempt := a + 1;
    if a >= max_retries then begin
      sub_cycle := !sub_cycle + 3;
      cycle := !sub_cycle / 3;
      attempt := 0
    end
  in
  let stop = ref false in
  while (not !stop) && !size < requirement_size do
    let t = select_template () in
    last_instr := t.group;
    ins.opcode <- 0;
    ins.src <- 0;
    ins.dst <- 0;
    ins.imm32 <- 0;
    ins.op_par <- 0;
    instr_from_template t;
    let c = schedule_instr t false in
    if c < 0 then stop := true
    else begin
      chain_mul := !attempt > 0;
      if t.has_src && not (select_source t c) then failed ()
      else if t.has_dst && not (select_destination t c) then failed ()
      else begin
        attempt := 0;
        let c = schedule_instr t true in
        if c < 0 || c >= target_cycle then stop := true
        else begin
          if t.has_dst then begin
            let retire = c + t.latency in
            reg_latency.(ins.dst) <- retire;
            reg_last_op.(ins.dst) <- t.group;
            reg_last_op_par.(ins.dst) <- ins.op_par;
            latency := max retire !latency
          end;
          let k = !size in
          sc.opcode.(k) <- ins.opcode;
          sc.src.(k) <- ins.src;
          sc.dst.(k) <- ins.dst;
          sc.imm32.(k) <- ins.imm32;
          sc.op_par.(k) <- ins.op_par;
          size := k + 1;
          if ins.opcode <= mul_r then incr mul_count;
          sub_cycle := !sub_cycle + 1 + (if t.uop2 <> port_none then 1 else 0);
          cycle := !sub_cycle / 3
        end
      end
    end
  done;
  let accepted = !size = requirement_size && !mul_count = requirement_mul_count && !latency = requirement_latency - 1 in
  { s_accepted = accepted; s_size = !size; s_mul_count = !mul_count; s_latency = !latency; s_rng_blocks = g.counter }

(* The program generated in [sc], as records (for the tests) *)
let program_of sc (m : summary) =
  { code =
      (* bound: s_size <= requirement_size (512) instructions; for the tests (generate) *)
      Array.init m.s_size (fun i ->
          { opcode = sc.opcode.(i); src = sc.src.(i); dst = sc.dst.(i); imm32 = sc.imm32.(i); op_par = sc.op_par.(i) });
    accepted = m.s_accepted; size = m.s_size; mul_count = m.s_mul_count; latency = m.s_latency; rng_blocks = m.s_rng_blocks }

let generate ?on_block gen_key =
  let sc = scratch () in
  program_of sc (generate_into ?on_block sc gen_key)

(* The program of [sc] ([n] instructions) flattened for the interpreter into
   [sc.flat]: four ints per instruction (opcode, dst and src as byte
   offsets into the register file, immediate), TARGETs dropped. A BRANCH
   holds its mask and, in the src slot, where execution resumes when it is
   taken: after the last TARGET before it (C's [target], 0 if none), as the
   first taken branch is the only one (branch_enable). ADD_C and XOR_C hold
   their immediate sign extended. Returns the flat length. *)
let flatten_into sc n =
  let pos = sc.pos and flat = sc.flat in
  pos.(0) <- 0;
  for i = 0 to n - 1 do
    pos.(i + 1) <- (pos.(i) + if sc.opcode.(i) = target then 0 else 4)
  done;
  let last_target = ref 0 in
  for i = 0 to n - 1 do
    let op = sc.opcode.(i) and imm = sc.imm32.(i) in
    if op = target then last_target := i
    else begin
      let o = pos.(i) in
      flat.(o) <- op;
      if op = branch then begin
        flat.(o + 1) <- 0;
        flat.(o + 2) <- pos.(!last_target + 1);
        flat.(o + 3) <- imm
      end
      else begin
        flat.(o + 1) <- 8 * sc.dst.(i);
        flat.(o + 2) <- (if sc.src.(i) >= 0 then 8 * sc.src.(i) else 0);
        flat.(o + 3) <-
          (if op = add_c || op = xor_c then if imm land 0x8000_0000 <> 0 then imm - 0x1_0000_0000 else imm
           else if op = add_rs || op = ror_c then imm
           else 0)
      end
    end
  done;
  pos.(n)

type t = {
  flat : int array;
  flat_len : int;
  gen_key : Siphash.key;
  reg_key : Siphash.key;
  regs : Bytes.t; (* r0..r7, then SipHash scratch *)
}

(* hashx_make: BLAKE2b-512 with salt "HashX v1" over the seed, eight
   little-endian words, the first four the generator's key, the others the
   registers' *)
let keys seed =
  let k = Blake2b.digest ~salt:"HashX v1" ~outlen:64 seed in
  let w i = String.get_int64_le k (8 * i) in
  (Siphash.key_of_words [| w 0; w 1; w 2; w 3 |], Siphash.key_of_words [| w 4; w 5; w 6; w 7 |])

let generate_seed ?on_block seed =
  let gen_key, reg_key = keys seed in
  (generate ?on_block gen_key, gen_key, reg_key)

(* None when C refuses the seed (HASHX_FAIL_SEED). With [scratch], the
   result lives in it (valid until its next use); without, in a fresh one. *)
let make ?on_block ?scratch:sc seed =
  let sc = match sc with Some sc -> sc | None -> scratch () in
  let gen_key, reg_key = keys seed in
  let m = generate_into ?on_block sc gen_key in
  if not m.s_accepted then None
  else Some { flat = sc.flat; flat_len = flatten_into sc m.s_size; gen_key; reg_key; regs = sc.sregs }

let[@inline] umulh a b =
  let m32 = 0xFFFF_FFFFL in
  let ah = Int64.shift_right_logical a 32 and al = Int64.logand a m32 in
  let bh = Int64.shift_right_logical b 32 and bl = Int64.logand b m32 in
  let x00 = Int64.mul al bl and x01 = Int64.mul al bh and x10 = Int64.mul ah bl and x11 = Int64.mul ah bh in
  let m1 = Int64.add (Int64.add (Int64.logand x10 m32) (Int64.logand x01 m32)) (Int64.shift_right_logical x00 32) in
  let m2 =
    Int64.add
      (Int64.add (Int64.add (Int64.shift_right_logical x10 32) (Int64.shift_right_logical x01 32)) (Int64.logand x11 m32))
      (Int64.shift_right_logical m1 32)
  in
  let m3 = Int64.add (Int64.shift_right_logical x11 32) (Int64.shift_right_logical m2 32) in
  Int64.add (Int64.shift_left m3 32) (Int64.logand m2 m32)

let[@inline] smulh a b =
  let h = umulh a b in
  let h = if Int64.compare a 0L < 0 then Int64.sub h b else h in
  if Int64.compare b 0L < 0 then Int64.sub h a else h

(* hashx_program_execute on the registers at the start of [r] *)
let run (flat : int array) n (r : Bytes.t) =
  let pc = ref 0 and enabled = ref true and result = ref 0 in
  while !pc < n do
    let i = !pc in
    pc := i + 4;
    let d = Array.unsafe_get flat (i + 1) in
    match Array.unsafe_get flat i with
    | 0 ->
        let v = umulh (get64 r d) (get64 r (Array.unsafe_get flat (i + 2))) in
        set64 r d v;
        result := Int64.to_int v
    | 1 ->
        let v = smulh (get64 r d) (get64 r (Array.unsafe_get flat (i + 2))) in
        set64 r d v;
        result := Int64.to_int v
    | 2 -> set64 r d (Int64.mul (get64 r d) (get64 r (Array.unsafe_get flat (i + 2))))
    | 3 -> set64 r d (Int64.sub (get64 r d) (get64 r (Array.unsafe_get flat (i + 2))))
    | 4 -> set64 r d (Int64.logxor (get64 r d) (get64 r (Array.unsafe_get flat (i + 2))))
    | 5 -> set64 r d (Int64.add (get64 r d) (Int64.shift_left (get64 r (Array.unsafe_get flat (i + 2))) (Array.unsafe_get flat (i + 3))))
    | 6 ->
        let x = get64 r d and c = Array.unsafe_get flat (i + 3) in
        set64 r d (Int64.logor (Int64.shift_right_logical x c) (Int64.shift_left x (64 - c)))
    | 7 -> set64 r d (Int64.add (get64 r d) (Int64.of_int (Array.unsafe_get flat (i + 3))))
    | 8 -> set64 r d (Int64.logxor (get64 r d) (Int64.of_int (Array.unsafe_get flat (i + 3))))
    | _ ->
        (* BRANCH (TARGETs are not in the flat program) *)
        if !enabled && !result land Array.unsafe_get flat (i + 3) = 0 then begin
          enabled := false;
          pc := Array.unsafe_get flat (i + 2)
        end
  done

(* One hash: registers from SipHash-2-4 of the input, the program, then
   r0 += k0, r1 += k1, r6 += k2, r7 += k3 and a SipRound on each half.
   The output words (r0^r4, r1^r5, ...) are left as r0..r3 ^ r4..r7. *)
let[@inline] finish t =
  let r = t.regs and k = t.reg_key in
  set64 r 0 (Int64.add (get64 r 0) (get64 k 0));
  set64 r 8 (Int64.add (get64 r 8) (get64 k 8));
  set64 r 48 (Int64.add (get64 r 48) (get64 k 16));
  set64 r 56 (Int64.add (get64 r 56) (get64 k 24));
  Siphash.rounds r 0 1;
  Siphash.rounds r 32 1

let eval t (input : int) =
  Siphash.state512_into_int t.reg_key input t.regs 0;
  run t.flat t.flat_len t.regs;
  finish t

let eval64 t (input : int64) =
  Siphash.state512_into t.reg_key input t.regs 0;
  run t.flat t.flat_len t.regs;
  finish t

(* The 8-byte output tor uses, as a word: r0 ^ r4 *)
let[@inline] word t = Int64.logxor (get64 t.regs 0) (get64 t.regs 32)

let hash t input = eval64 t input; word t

(* The reference implementation's 32-byte output (HASHX_SIZE 32): its first
   8 bytes are tor's *)
let hash32 t input =
  eval64 t input;
  let b = Bytes.create 32 in
  for i = 0 to 3 do
    Bytes.set_int64_le b (8 * i) (Int64.logxor (get64 t.regs (8 * i)) (get64 t.regs (32 + (8 * i))))
  done;
  Bytes.unsafe_to_string b

let hash8 t input =
  let b = Bytes.create 8 in
  Bytes.set_int64_le b 0 (hash t input);
  Bytes.unsafe_to_string b
