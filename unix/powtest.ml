(* Offline checks of onion-service proof of work v1 (tor/blake2b.ml,
   siphash.ml, hashx.ml, equix.ml, hs_pow.ml): every vector of C tor's and
   Arti's tests that applies to a client (unix/powvectors.ml, extracted by
   script from their test files, with file:line), the procedural tests
   (permutations, swaps, corrupted proofs), C's client effort ladder, and
   "derived:" checks from a stdlib Python model that reproduces all of the
   sourced vectors (intermediate values of the generator, per-nonce
   traces) and from Python's hashlib.
     powtest          the checks (about a minute)
     powtest bench    speed: HashX, Equi-X, expected solve times, the
                      longest stretch without a yield *)

open Lwt.Syntax
module V = Powvectors

let failures = ref 0
let count = ref 0
let pass s = incr count; Printf.printf "PASS %s\n%!" s
let fail s = incr count; incr failures; Printf.printf "FAIL %s\n%!" s
let check name b = if b then pass name else fail name
let hex s = String.lowercase_ascii (Tor.Wire.hex s)
let unhex = Tor.Wire.of_hex
let hx_exn seed = match Tor.Hashx.make seed with Some h -> h | None -> failwith "seed refused"
let sol_str s = "[" ^ String.concat " " (Array.to_list (Array.map (Printf.sprintf "%04x") s)) ^ "]"

let blake2b () =
  let module D4 = Digestif.Make_BLAKE2B (struct let digest_size = 4 end) in
  List.iter
    (fun (inp, salted, b4, b64) ->
      let d = unhex inp in
      let n = String.length d in
      check (Printf.sprintf "derived: BLAKE2b-512 salted \"HashX v1\", %d bytes (hashlib)" n)
        (hex (Tor.Blake2b.digest ~salt:"HashX v1" ~outlen:64 d) = salted);
      check (Printf.sprintf "derived: BLAKE2b-32, %d bytes (hashlib, digestif)" n)
        (hex (Tor.Blake2b.digest ~outlen:4 d) = b4 && D4.(to_raw_string (digest_string d)) = unhex b4);
      check (Printf.sprintf "derived: BLAKE2b-512, %d bytes (hashlib, digestif)" n)
        (hex (Tor.Blake2b.digest ~outlen:64 d) = b64 && Digestif.BLAKE2B.(to_raw_string (digest_string d)) = unhex b64))
    V.blake2b;
  let p = Tor.Blake2b.param_block ~outlen:64 ~salt:"HashX v1" ~personal:"" in
  check "derived: HashX's parameter block words P0 = 0x01010040, P4 = \"HashX v1\""
    (Bytes.get_int64_le p 0 = 0x0000000001010040L && Bytes.get_int64_le p 32 = 0x3176205868736148L);
  let p = Tor.Blake2b.param_block ~outlen:4 ~salt:"" ~personal:"" in
  check "derived: the effort test's parameter block P0 = 0x01010004, nothing else" (Bytes.get_int64_le p 0 = 0x0000000001010004L && Bytes.sub_string p 8 56 = String.make 56 '\000')

let siphash () =
  let before, after, src = V.sipround in
  check ("two SipRounds (" ^ src ^ ")") (Tor.Siphash.sipround (Tor.Siphash.sipround before) = after);
  List.iter
    (fun (seed, k0, k1, src) ->
      let g, r = Tor.Hashx.keys (unhex seed) in
      check ("generator and register keys of seed \"" ^ unhex seed ^ "\" (" ^ src ^ ")") (Tor.Siphash.words g = k0 && Tor.Siphash.words r = k1))
    V.seed_keys;
  let _, reg_abc = Tor.Hashx.keys "abc" in
  List.iter
    (fun (input, r, src) ->
      check (Printf.sprintf "registers of input %Ld, register key of \"abc\" (%s)" input src) (Tor.Siphash.state512 reg_abc input = r))
    V.state512;
  let draws, src = V.rng_abc in
  let gen_abc, _ = Tor.Hashx.keys "abc" in
  let g = Tor.Hashx.rng gen_abc in
  check
    (Printf.sprintf "%d interleaved u32/u8 draws: separate buffers, one counter (%s)" (List.length draws) src)
    (List.for_all (fun (is32, v) -> (if is32 then Tor.Hashx.u32 g else Tor.Hashx.u8 g) = v) draws)

let derived_generator () =
  let seed = unhex V.d_seed in
  check "derived: BLAKE2b-512 salted of \"This is a test\\000\"" (hex (Tor.Blake2b.digest ~salt:"HashX v1" ~outlen:64 seed) = V.d_blake);
  let (program, gen_key, reg_key) = Tor.Hashx.generate_seed seed in
  check "derived: its generator and register keys" (Tor.Siphash.words gen_key = V.d_gen_key && Tor.Siphash.words reg_key = V.d_reg_key);
  check "derived: SipHash-1-3 counter blocks 0-3" (List.init 4 (fun c -> Tor.Siphash.ctr13 gen_key (Int64.of_int c)) = Array.to_list V.d_ctr13);
  let g = Tor.Hashx.rng gen_key in
  let u8s, u32s = V.d_rng in
  let a = Array.init 3 (fun _ -> Tor.Hashx.u8 g) in
  let b = Array.init 2 (fun _ -> Tor.Hashx.u32 g) in
  check "derived: 3 u8 draws from block 0 (high byte first), then 2 u32 from block 1" (a = u8s && b = u32s);
  let size, muls, lat, blocks = V.d_program in
  check (Printf.sprintf "derived: program accepted, %d instructions, %d multiplies, latency %d, %d RNG blocks" size muls lat blocks)
    (program.accepted && program.size = size && program.mul_count = muls && program.latency = lat && program.rng_blocks = blocks);
  check "derived: its first 24 instructions (opcode, dst, src, imm32)"
    (List.for_all2
       (fun (i : Tor.Hashx.instr) (op, dst, src, imm) ->
         i.opcode = op && i.dst = dst && i.src = src && i.imm32 = imm)
       (Array.to_list (Array.sub program.code 0 24)) V.d_code);
  let hist = Array.make 11 0 in
  Array.iter (fun (i : Tor.Hashx.instr) -> hist.(i.opcode) <- hist.(i.opcode) + 1) program.code;
  check "derived: its opcode histogram" (hist = V.d_histogram);
  check "derived: SipHash-2-4 registers of input 0" (Tor.Siphash.state512 reg_key 0L = V.d_state0);
  let hx = hx_exn seed in
  check "derived: H(0) and H(123456)" (List.for_all (fun (i, h) -> Tor.Hashx.hash hx i = h) V.d_hashes);
  check "derived: an accepted program starts MUL_R, TARGET; TARGET and BRANCH alternate"
    (program.code.(0).opcode = Tor.Hashx.mul_r && program.code.(1).opcode = Tor.Hashx.target
    &&
    let tb = List.filter (fun o -> o = Tor.Hashx.target || o = Tor.Hashx.branch) (Array.to_list (Array.map (fun (i : Tor.Hashx.instr) -> i.opcode) program.code)) in
    List.length tb = 32 && List.for_all2 (fun o k -> o = if k mod 2 = 0 then Tor.Hashx.target else Tor.Hashx.branch) tb (List.init 32 Fun.id))

let mulh () =
  let ok = List.for_all (fun (a, b, u, s) -> Tor.Hashx.umulh a b = u && Tor.Hashx.smulh a b = s) V.mulh in
  check (Printf.sprintf "derived: umulh and smulh (32-bit limbs) against exact 128-bit products, %d pairs (81 edge cases)" (List.length V.mulh)) ok

let hashx () =
  List.iter
    (fun (seed, input, out, src) -> check (Printf.sprintf "HashX 8-byte output, input %Lu (%s)" input src) (hex (Tor.Hashx.hash8 (hx_exn (unhex seed)) input) = out))
    V.hashx8;
  List.iter
    (fun (seed, input, out, src) -> check (Printf.sprintf "HashX 32-byte output, input %Lx (%s)" input src) (hex (Tor.Hashx.hash32 (hx_exn (unhex seed)) input) = out))
    V.hashx32;
  List.iter
    (fun (seed, input, v, src) -> check (Printf.sprintf "HashX first word, input %Ld (%s)" input src) (Tor.Hashx.hash (hx_exn (unhex seed)) input = v))
    V.hashx_u64;
  List.iter
    (fun (seed, ok, src) ->
      check (Printf.sprintf "HashX seed %S %s (%s)" (unhex seed) (if ok then "accepted" else "refused") src) ((Tor.Hashx.make (unhex seed) <> None) = ok))
    V.hashx_seeds;
  (* C tor's Rust binding tests: the generator's RNG stream read, or
     replaced (a constant forces many destination retries; a sequence makes
     a seed the generator refuses otherwise accepted), block by block *)
  let run_outputs hx outs = List.for_all (fun (input, out, _) -> hex (Tor.Hashx.hash8 hx input) = out) outs in
  let seed, n, first, outs, src = V.rng_read in
  let seen = ref [] in
  let hx = Tor.Hashx.make ~on_block:(fun v -> seen := v :: !seen; v) (unhex seed) in
  let seen = List.rev !seen in
  check (Printf.sprintf "HashX seed \"abc\", its RNG stream read: %d blocks, the first four, H(12345) (%s)" n src)
    (match hx with
     | Some hx -> List.length seen = n && List.filteri (fun i _ -> i < 4) seen = Array.to_list first && run_outputs hx outs
     | None -> false);
  let seed, value, n, outs, src = V.rng_replace in
  let count = ref 0 in
  let hx = Tor.Hashx.make ~on_block:(fun _ -> incr count; value) (unhex seed) in
  check (Printf.sprintf "HashX seed \"abc\", every RNG block replaced by %016Lx: accepted, %d blocks, H(12345) (%s)" value n src)
    (match hx with Some hx -> !count = n && run_outputs hx outs | None -> false);
  let seed, blocks, outs, src = V.rng_sequence in
  let count = ref 0 in
  let refused = Tor.Hashx.make (unhex seed) = None in
  let hx = Tor.Hashx.make ~on_block:(fun _ -> let v = blocks.(!count) in incr count; v) (unhex seed) in
  check
    (Printf.sprintf "HashX seed %S, refused, accepted with its RNG stream replaced by %d given blocks, all drawn; H(0), H(123), H(12345) (%s)"
       (unhex seed) (Array.length blocks) src)
    (refused && match hx with Some hx -> !count = Array.length blocks && run_outputs hx outs | None -> false);
  (* one scratch for many programs (the solver's): one the generator
     refuses leaves nothing behind for the next *)
  let sc = Tor.Hashx.scratch () in
  let refused = Tor.Hashx.make ~scratch:sc "qfjsfv" = None in
  let same =
    match Tor.Hashx.make ~scratch:sc "abc" with
    | Some h -> List.for_all (fun i -> Tor.Hashx.hash h i = Tor.Hashx.hash (hx_exn "abc") i) [ 0L; 1L; 12345L; -1L ]
    | None -> false
  in
  check "a HashX scratch reused after a refused seed (\"qfjsfv\") makes \"abc\"'s program as a fresh one" (refused && same);
  (* the interpreter allocates nothing per hash *)
  let hx = hx_exn "abc" in
  let w0 = Gc.minor_words () in
  for i = 0 to 65535 do Tor.Hashx.eval hx i done;
  let w = Gc.minor_words () -. w0 in
  check (Printf.sprintf "65,536 hashes allocate %.0f words on the minor heap (no Int64 boxed per hash)" w) (w < 1000.);
  let ctx = Tor.Equix.create () in
  let w0 = Gc.minor_words () in
  Tor.Equix.stage0 ctx hx 0 Tor.Equix.index_space;
  let w = Gc.minor_words () -. w0 in
  check (Printf.sprintf "Equi-X stage 0 (65,536 hashes into the buckets) allocates %.0f words" w) (w < 1000.);
  (* the index tables in 16 and 32 bits, as C keeps them (3.4 MB as int arrays) *)
  let mb = float (Obj.reachable_words (Obj.repr ctx) * 8) /. 1048576. in
  check (Printf.sprintf "a solver context holds %.2f MB" mb) (mb < 2.4)

let equix () =
  let ctx = Tor.Equix.create () in
  List.iter
    (fun (ch, sol, exp, src) ->
      check (Printf.sprintf "Equi-X verify %s on %S: %s (%s)" (sol_str sol) (unhex ch) exp src)
        (Tor.Equix.verdict_name (Tor.Equix.verify (unhex ch) sol) = exp))
    V.equix_verify;
  List.iter
    (fun (ch, sols, src) ->
      let c = unhex ch in
      let got = match Tor.Equix.solve ~ctx c with Some l -> l | None -> [ [| -1 |] ] in
      check (Printf.sprintf "Equi-X solve %S: %d solutions in C's order (%s)" c (List.length sols) src) (got = sols);
      check (Printf.sprintf "Equi-X %S: each verifies; idx0/idx1 swapped FAIL_ORDER; idx0+1 FAIL_PARTIAL_SUM (%s)" c src)
        (List.for_all
           (fun s ->
             let sw = Array.copy s in
             sw.(0) <- s.(1);
             sw.(1) <- s.(0);
             let inc = Array.copy s in
             inc.(0) <- (s.(0) + 1) land 0xffff;
             Tor.Equix.verify c s = Valid && Tor.Equix.verify c sw = Fail_order && Tor.Equix.verify c inc = Fail_partial_sum)
           got))
    V.equix_solve;
  (* equix/src/tests.c and Arti equix_verify.rs: challenge = 4-byte LE nonce *)
  let le n = let b = Bytes.create 4 in Bytes.set_int32_le b 0 (Int32.of_int n); Bytes.to_string b in
  let all = List.init 20 (fun n -> (n, Option.get (Tor.Equix.solve ~ctx (le n)))) in
  let s0 = List.hd (snd (List.hd all)) in
  check "nonce 0 has one solution, which verifies (tests.c test_solve, equix_verify.rs solve_verify_1)"
    (List.length (snd (List.hd all)) = 1 && Tor.Equix.verify (le 0) s0 = Valid);
  let sw a i j = let a = Array.copy a in let x = a.(i) in a.(i) <- a.(j); a.(j) <- x; a in
  check "idx0/idx1 swapped: FAIL_ORDER (tests.c test_verify2)" (Tor.Equix.verify (le 0) (sw s0 0 1) = Fail_order);
  check "halves swapped: FAIL_ORDER (tests.c test_verify3)"
    (Tor.Equix.verify (le 0) (Array.append (Array.sub s0 4 4) (Array.sub s0 0 4)) = Fail_order);
  check "idx1/idx2 swapped: FAIL_PARTIAL_SUM (tests.c test_verify4)" (Tor.Equix.verify (le 0) (sw s0 1 2) = Fail_partial_sum);
  let distinct = List.sort_uniq compare (List.concat_map snd all) in
  check "nonces 0-19: 38 solutions, none twice (equix_verify.rs expected_solution_count)" (List.length distinct = 38 && List.length (List.concat_map snd all) = 38);
  check "derived: nonces 0-19: every solution, in C's order" (List.for_all2 (fun (n, l) (n', l') -> n = n' && l = l') all V.d_int);
  (* every permutation of nonce 0's solution *)
  let hx = hx_exn (le 0) in
  let ok = ref 0 and order = ref 0 and sum = ref 0 and other = ref 0 in
  let a = Array.copy s0 in
  let rec perm k =
    if k = 8 then (
      if not (Tor.Equix.order_ok a) then incr order
      else match Tor.Equix.verify_hashx hx a with Valid -> incr ok | Fail_partial_sum | Fail_final_sum -> incr sum | _ -> incr other)
    else
      for i = k to 7 do
        let x = a.(k) in a.(k) <- a.(i); a.(i) <- x;
        perm (k + 1);
        let x = a.(k) in a.(k) <- a.(i); a.(i) <- x
      done
  in
  perm 0;
  List.iter
    (fun (n, sols, drops) ->
      let c = le n in
      let got = Option.get (Tor.Equix.solve ~ctx c) in
      check
        (Printf.sprintf "derived: rare path, int challenge %d: %d solutions in C's order, drops (stage 1, scratch, stage 2, stage 3) %s" n
           (List.length sols) (String.concat "," (Array.to_list (Array.map string_of_int drops))))
        (got = sols && ctx.drops = drops && List.for_all (fun s -> Tor.Equix.verify c s = Valid) got))
    V.d_rare;
  List.iter (fun n -> check (Printf.sprintf "derived: int challenge %d refused by HashX (solve and verify)" n)
    (Tor.Equix.solve ~ctx (le n) = None && Tor.Equix.verify (le n) s0 = Fail_challenge)) V.d_refused_int;
  check (Printf.sprintf "40,320 permutations: %d valid (tests.c test_permutations), %d hash-sum errors (equix_verify.rs incorrect_order), %d order" !ok !sum !order)
    (!ok = 1 && !sum = 314 && !order = 40005 && !other = 0)

let solution_of ~seed ~nonce ~effort sol = { Tor.Hs_pow.nonce = unhex nonce; effort; seed_head = String.sub seed 0 4; equix = unhex sol }

(* C's testing_one_hs_pow_solution: the proof verifies; nine corrupted ones
   (a nonce byte or a solution byte incremented) do not *)
let corrupted_fail ~blinded_id ~seed (s : Tor.Hs_pow.solution) =
  List.for_all
    (fun variant ->
      let bump str k = let b = Bytes.of_string str in Bytes.set_uint8 b k ((Bytes.get_uint8 b k + 1) land 0xff); Bytes.to_string b in
      let s = if variant land 1 = 1 then { s with nonce = bump s.nonce (variant / 2 mod 16) } else { s with equix = bump s.equix (variant / 2 mod 16) } in
      Tor.Hs_pow.verify ~blinded_id ~seed s <> Valid)
    [ 1; 2; 3; 4; 5; 6; 7; 8; 9 ]

let pow () =
  (* the service's verify (seed head, replay cache, effort, Equi-X) and the extension *)
  let seen = Hashtbl.create 7 in
  List.iter
    (fun (v : V.pow_verify_c) ->
      let seed = unhex v.seed and blinded_id = unhex v.id in
      let s = solution_of ~seed ~nonce:v.nonce ~effort:v.claimed v.sol in
      let ok = (not (Hashtbl.mem seen (s.nonce, s.seed_head))) && Tor.Hs_pow.verify ~blinded_id ~seed s = Valid in
      if ok then Hashtbl.replace seen (s.nonce, s.seed_head) ();
      check (Printf.sprintf "service verdict %d, effort %d: %s (%s)" v.retval v.validated v.comment v.src)
        ((if ok then 0 else -1) = v.retval && (if ok then v.claimed else 0) = v.validated);
      check (Printf.sprintf "extension body, effort %d (%s)" v.claimed v.src) (hex (Tor.Hs_pow.ext_body s) = v.encoded))
    V.pow_verify_c;
  List.iter
    (fun (v : V.pow_verify_arti) ->
      let seed = unhex v.a_seed and blinded_id = unhex v.a_id in
      let s = { Tor.Hs_pow.nonce = unhex v.a_nonce; effort = v.a_effort; seed_head = unhex v.a_seed_head; equix = unhex v.a_sol } in
      let got =
        match Tor.Hs_pow.verify ~blinded_id ~seed s with
        | Valid -> "OK"
        | Bad_seed -> "Seed"
        | Bad_effort -> "Effort"
        | Bad_equix (Fail_partial_sum | Fail_final_sum) -> "HashSum"
        | Bad_equix Fail_order -> "Order"
        | Bad_equix _ -> "other"
      in
      check (Printf.sprintf "verify, effort %d: %s (%s)" v.a_effort v.expected v.a_src) (got = v.expected))
    V.pow_verify_arti;
  let ctx = Tor.Equix.create () in
  let solve_vector tag (v : V.pow_solve) =
    let seed = unhex v.seed and blinded_id = unhex v.id in
    let stats = Tor.Hs_pow.new_stats () in
    let t0 = Unix.gettimeofday () in
    match Tor.Hs_pow.solve_sync ~ctx ~stats ~blinded_id ~seed ~effort:v.effort ~nonce:(unhex v.first_nonce) () with
    | None -> fail ("no solution: " ^ v.src)
    | Some s ->
        check
          (Printf.sprintf "%s solve, effort %d from nonce %s: nonce and solution after %d challenges, %.1f s (%s)" tag v.effort v.first_nonce
             stats.challenges (Unix.gettimeofday () -. t0) v.src)
          (hex s.nonce = v.nonce && hex s.equix = v.sol && s.effort = v.effort && s.seed_head = String.sub seed 0 4);
        if tag = "C" then
          check (Printf.sprintf "C proof verifies, 9 corrupted ones do not (%s)" v.src)
            (Tor.Hs_pow.verify ~blinded_id ~seed s = Valid && corrupted_fail ~blinded_id ~seed s)
  in
  List.iter (solve_vector "C") V.pow_solve_c;
  List.iter (solve_vector "Arti") V.pow_solve_arti;
  (* the model's per-nonce traces: Equi-X solution counts at each nonce *)
  let by_src = Hashtbl.create 31 in
  List.iter (fun (v : V.pow_solve) -> Hashtbl.replace by_src v.src v) (V.pow_solve_c @ V.pow_solve_arti);
  let traces_ok =
    List.for_all
      (fun (src, effort, first, trace) ->
        let v = Hashtbl.find_opt by_src ("tor:" ^ src) |> function Some v -> Some v | None -> Hashtbl.find_opt by_src ("arti:" ^ src) in
        match v with
        | None -> false
        | Some v ->
            let seed = unhex v.seed and blinded_id = unhex v.id in
            let rec go nonce = function
              | [] -> true
              | (n, k) :: rest ->
                  hex nonce = n
                  && (let c = Tor.Hs_pow.challenge ~blinded_id ~seed ~nonce ~effort in
                      match Tor.Equix.solve ~ctx c with Some l -> List.length l = k | None -> false)
                  && go (Tor.Hs_pow.next_nonce nonce) rest
            in
            v.effort = effort && v.first_nonce = first && go (unhex first) trace)
      V.d_traces
  in
  check (Printf.sprintf "derived: the %d solve vectors' traces, Equi-X solutions at every nonce tried" (List.length V.d_traces)) traces_ok;
  List.iter
    (fun (effort, ch, key_hash, sols) ->
      let c = Tor.Hs_pow.challenge ~blinded_id:(String.make 32 '\x11') ~seed:(String.make 32 '\xaa') ~nonce:(String.make 16 '\x55') ~effort in
      let got = Option.get (Tor.Equix.solve ~ctx c) in
      check (Printf.sprintf "derived: challenge 11../aa../55.., effort %d: bytes, HashX key hash, %d solutions with BLAKE2b-32 and effort test" effort (List.length sols))
        (hex c = ch
        && hex (Tor.Blake2b.digest ~salt:"HashX v1" ~outlen:64 c) = key_hash
        && List.length got = List.length sols
        && List.for_all2
             (fun s (s', b, ok) ->
               s = s' && hex (Tor.Blake2b.digest ~outlen:4 (c ^ Tor.Equix.pack s)) = b && Tor.Hs_pow.effort_ok c (Tor.Equix.pack s) effort = ok)
             got sols))
    V.d_pow

(* rules read in hs_pow.c and hs_client.c that no C test pins *)
let rules () =
  check "derived: nonce increment is little-endian: 00.. -> 01 00.., ff 00.. -> 00 01.., ff..ff -> 00..00"
    (Tor.Hs_pow.next_nonce (String.make 16 '\000') = "\001" ^ String.make 15 '\000'
    && Tor.Hs_pow.next_nonce ("\255" ^ String.make 15 '\000') = "\000\001" ^ String.make 14 '\000'
    && Tor.Hs_pow.next_nonce (String.make 16 '\255') = String.make 16 '\000'
    && Tor.Hs_pow.next_nonce ("\254" ^ String.make 15 '\255') = String.make 16 '\255');
  (* the effort test against the exact 64-bit product, at its boundary *)
  let c = Tor.Hs_pow.challenge ~blinded_id:(String.make 32 '\x11') ~seed:(String.make 32 '\xaa') ~nonce:(String.make 16 '\x55') ~effort:0 in
  let rs =
    List.init 2000 (fun k ->
        let sol = Tor.Equix.pack (Array.init 8 (fun i -> (k * 8) + i)) in
        let h = Tor.Blake2b.digest ~outlen:4 (c ^ sol) in
        (sol, Int64.of_int32 (String.get_int32_be h 0) |> Int64.logand 0xFFFF_FFFFL))
  in
  let exact r e = (* R * E <= 2^32 - 1 in 128 bits: both < 2^32 *) Int64.unsigned_compare (Int64.mul r (Int64.of_int e)) 0xFFFF_FFFFL <= 0 in
  let efforts = [ 0; 1; 2; 3; 7; 8; 1000; 10000; 65535; 65536; 1_000_000; 0x3FFF_FFFF; 0x4000_0000; 0x7FFF_FFFF; 0xFFFF_FFFF ] in
  check "derived: the effort test equals R * E <= 2^32 - 1 (64-bit product), 2,000 solutions x 15 efforts up to 2^32 - 1"
    (List.for_all (fun (sol, r) -> List.for_all (fun e -> Tor.Hs_pow.effort_ok c sol e = exact r e) efforts) rs);
  check "derived: effort 0 and 1 pass every solution; at 2^32 - 1 only R <= 1 does"
    (List.for_all (fun (sol, r) -> Tor.Hs_pow.effort_ok c sol 0 && Tor.Hs_pow.effort_ok c sol 1 && Tor.Hs_pow.effort_ok c sol 0xFFFF_FFFF = (r <= 1L)) rs);
  let e ~s ~n = Tor.Hs_pow.client_effort ~suggested:s ~unreachable:n in
  check "derived: client effort from a suggested 0: 0, then 8, 16, 32, ... 1024, 1536, 2304, 3456, 5184, 7776, 10000 (hs_client.c)"
    (List.init 16 (fun n -> e ~s:0 ~n) = [ 0; 8; 16; 32; 64; 128; 256; 512; 1024; 1536; 2304; 3456; 5184; 7776; 10000; 10000 ]);
  check "derived: suggested efforts above 10000 are solved at 10000; others kept as they are (3 stays 3) until a failure"
    (e ~s:20000 ~n:0 = 10000 && e ~s:0xFFFF_FFFF ~n:3 = 10000 && e ~s:3 ~n:0 = 3 && e ~s:3 ~n:1 = 8 && e ~s:5 ~n:1 = 10 && e ~s:999 ~n:1 = 1998
    && e ~s:1000 ~n:1 = 1500 && e ~s:9999 ~n:1 = 10000 && e ~s:6667 ~n:1 = 10000 && e ~s:6666 ~n:1 = 9999);
  let s = solution_of ~seed:(String.make 32 '\xaa') ~nonce:(String.make 32 '5') ~effort:0x01020304 (String.make 32 'f') in
  check "derived: extension field: type 2, length 41, version 1, nonce, effort big-endian, seed head, solution"
    (Tor.Hs_pow.extension s = "\002\041\001" ^ s.nonce ^ "\001\002\003\004" ^ "\xaa\xaa\xaa\xaa" ^ s.equix)

(* the v1 pow-params line as the descriptor decoder reads it *)
let descriptor () =
  let line, seed, effort, exp = V.desc_line in
  let toks = String.split_on_char ' ' line in
  check (Printf.sprintf "a C tor pow-params line (Arti testdata): seed, effort %d, expiration %.0f" effort exp)
    (match toks with
    | [ _; "v1"; s64; e; t ] ->
        Tor.Hs.c_b64_string ~destlen:32 s64 = Some (unhex seed) && int_of_string e = effort && Tor.Hs.iso_time_nospace t = Some exp
    | _ -> false);
  check "derived: expirations as timegm: 1970-01-01T00:00:00 = 0, 2027-02-31 = 2027-03-03, second 60 = next minute, 2000-02-29 leap"
    (Tor.Hs.iso_time_nospace "1970-01-01T00:00:00" = Some 0.
    && Tor.Hs.iso_time_nospace "2027-02-31T00:00:00" = Tor.Hs.iso_time_nospace "2027-03-03T00:00:00"
    && Tor.Hs.iso_time_nospace "2027-1-1T0:0:60" = Tor.Hs.iso_time_nospace "2027-01-01T00:01:00"
    && Tor.Hs.iso_time_nospace "2000-03-01T00:00:00" = Some 951868800.
    && Tor.Hs.iso_time_nospace "2024-04-11T05:15:37" = Some 1712812537.)

(* The cooperative solve: same result as C's loop, yields, stops *)
let coop () =
  let v = List.find (fun (v : V.pow_solve) -> v.effort = 10 && v.first_nonce = "ffffffffffffffffffffffffffffffff") V.pow_solve_c in
  let seed = unhex v.seed and blinded_id = unhex v.id in
  let stats = Tor.Hs_pow.new_stats () in
  let yields = ref 0 in
  let r =
    Lwt_main.run
      (Tor.Hs_pow.solve ~stats ~yield:(fun () -> incr yields; Lwt.pause ()) ~check:(fun () -> None) ~blinded_id ~seed ~effort:v.effort
         ~nonce:(unhex v.first_nonce) ())
  in
  (* per challenge: one yield before it, 64 in stage 0 (1,024 hashes each),
     9 in each pairing stage (16 buckets each, of 129) *)
  check
    (Printf.sprintf "cooperative solve: C's nonce and solution (%s), %d challenges, %d yields (92 a challenge)" v.src stats.challenges !yields)
    (hex r.nonce = v.nonce && hex r.equix = v.sol && !yields = stats.slices && stats.refused = 0 && !yields = 92 * stats.challenges
    && Tor.Hs_pow.slice_hashes = 1024 && Tor.Hs_pow.slice_buckets = 16);
  (* stopped: at the first check that says so, with nothing more done *)
  let calls = ref 0 in
  let stats = Tor.Hs_pow.new_stats () in
  let r =
    Lwt_main.run
      (Lwt.catch
         (fun () ->
           let* _ =
             Tor.Hs_pow.solve ~stats ~yield:Lwt.pause ~check:(fun () -> incr calls; if !calls > 40 then Some "budget" else None) ~blinded_id
               ~seed ~effort:1_000_000 ~nonce:(unhex v.first_nonce) ()
           in
           Lwt.return "solved")
         (function Tor.Hs_pow.Stopped why -> Lwt.return why | e -> Lwt.return (Printexc.to_string e)))
  in
  check (Printf.sprintf "a solve stops when its check says so (%s after %d checks, %d slices)" r !calls stats.slices) (r = "budget" && !calls = 41 && stats.slices = 40);
  (* cancelled from outside (Lwt.cancel), as a deadline's Lwt.pick does *)
  let ticks = ref 0 in
  let p = Tor.Hs_pow.solve ~yield:Lwt.pause ~check:(fun () -> incr ticks; None) ~blinded_id ~seed ~effort:1_000_000 ~nonce:(unhex v.first_nonce) () in
  let r =
    Lwt_main.run
      (Lwt.catch
         (fun () ->
           let* _ = Lwt.pick [ Lwt.map (fun _ -> "solved") p; (let* () = Lwt_unix.sleep 0.3 in Lwt.return "timeout") ] in
           let n = !ticks in
           let* () = Lwt_unix.sleep 0.2 in
           Lwt.return (if !ticks = n then "cancelled, no more work" else "still running"))
         (fun e -> Lwt.return (Printexc.to_string e)))
  in
  check (Printf.sprintf "a solve cancelled by Lwt.pick stops working (%s)" r) (r = "cancelled, no more work" && Lwt.state p = Lwt.Fail Lwt.Canceled);
  (* the major heap: a solver context reused, a minor collection at every
     yield (what a busy unikernel does to the solve's live data), so that
     whatever a challenge keeps across slices is promoted: the slice's
     continuation, a few words each of its 92 yields. Its HashX program is
     made in the context's scratch and adds nothing (with a fresh program
     each challenge, this was 9,285 words) *)
  let ctx = Tor.Equix.create () in
  let run n =
    let stats = Tor.Hs_pow.new_stats () in
    Lwt_main.run
      (Lwt.catch
         (fun () ->
           let* _ =
             Tor.Hs_pow.solve ~ctx ~stats ~yield:(fun () -> Gc.minor (); Lwt.return_unit)
               ~check:(fun () -> if stats.challenges > n then Some "enough" else None) ~blinded_id ~seed ~effort:1_000_000
               ~nonce:(unhex v.first_nonce) ()
           in
           Lwt.return_unit)
         (fun _ -> Lwt.return_unit));
    stats.challenges - 1
  in
  ignore (run 1);
  let m0 = (Gc.quick_stat ()).major_words in
  let n = run 20 in
  let per = ((Gc.quick_stat ()).major_words -. m0) /. float n in
  check (Printf.sprintf "a challenge in a reused solver context, a minor collection at each yield, puts %.0f words on the major heap (%d challenges)" per n) (per < 1000.)

(* A ticker every millisecond, alongside a solve: the longest gap it sees *)
let longest_gap ~effort ~nonce =
  let v = List.hd V.pow_solve_c in
  let seed = unhex v.seed and blinded_id = unhex v.id in
  let gap = ref 0. and last = ref (Unix.gettimeofday ()) and stop = ref false and ticks = ref 0 in
  let rec ticker () =
    let* () = Lwt_unix.sleep 0.001 in
    let now = Unix.gettimeofday () in
    gap := Float.max !gap (now -. !last);
    last := now;
    incr ticks;
    if !stop then Lwt.return_unit else ticker ()
  in
  let stats = Tor.Hs_pow.new_stats () in
  let t0 = Unix.gettimeofday () in
  let solve =
    let* s = Tor.Hs_pow.solve ~stats ~yield:Lwt.pause ~check:(fun () -> None) ~blinded_id ~seed ~effort ~nonce () in
    stop := true;
    Lwt.return s
  in
  let s, () = Lwt_main.run (Lwt.both solve (ticker ())) in
  (s, stats, Unix.gettimeofday () -. t0, !gap, !ticks)

let bench () =
  let hx = hx_exn "This is a test\000" in
  let n = 65536 * 8 in
  let t0 = Unix.gettimeofday () in
  for i = 0 to n - 1 do Tor.Hashx.eval hx (i land 0xffff) done;
  let dt = Unix.gettimeofday () -. t0 in
  Printf.printf "HashX: %d hashes in %.3f s: %.0f hashes/s, %.2f us/hash\n%!" n dt (float n /. dt) (dt /. float n *. 1e6);
  let t0 = Unix.gettimeofday () in
  let k = 200 in
  for i = 0 to k - 1 do ignore (Tor.Hashx.make (Printf.sprintf "seed %d" i)) done;
  Printf.printf "HashX program generation: %.0f us each\n%!" ((Unix.gettimeofday () -. t0) /. float k *. 1e6);
  let ctx = Tor.Equix.create () in
  let m = 100 in
  let sols = ref 0 and t_hash = ref 0. in
  let t0 = Unix.gettimeofday () in
  for i = 0 to m - 1 do
    let c = Tor.Hs_pow.challenge ~blinded_id:(String.make 32 '\x11') ~seed:(String.make 32 '\xaa') ~nonce:(Tor.Wire.random 16) ~effort:i in
    match Tor.Hashx.make c with
    | None -> ()
    | Some hx ->
        let t1 = Unix.gettimeofday () in
        Tor.Equix.reset ctx;
        Tor.Equix.stage0 ctx hx 0 Tor.Equix.index_space;
        t_hash := !t_hash +. (Unix.gettimeofday () -. t1);
        Tor.Equix.stage ctx 1 0 Tor.Equix.buck_end;
        Tor.Equix.stage ctx 2 0 Tor.Equix.buck_end;
        Tor.Equix.stage ctx 3 0 Tor.Equix.buck_end;
        sols := !sols + ctx.nsols
  done;
  let dt = Unix.gettimeofday () -. t0 in
  let per = dt /. float m and mean = float !sols /. float m in
  Printf.printf "Equi-X: %d solves in %.2f s: %.3f s per solve (%.0f%% in the 65,536 hashes), %.2f solves/s, %.2f solutions per challenge\n%!" m dt per
    (100. *. !t_hash /. dt) (1. /. per) mean;
  (* a challenge gives about 2 solutions (Equi-X's README), each passing
     with probability 1/E: about E/2 challenges, at least one; the count is
     close to exponential, so 95% of solves end within 3 times the mean *)
  List.iter
    (fun e ->
      let n = Float.max 1. (float e /. 2.) in
      Printf.printf "  effort %5d: about %.0f Equi-X challenges, %.1f s on average, 95%% within %.1f s\n%!" e n (n *. per) (3. *. n *. per))
    [ 1; 8; 10; 64; 100; 500; 1000; 10000 ];
  List.iter
    (fun effort ->
      let s, stats, dt, gap, ticks = longest_gap ~effort ~nonce:(Tor.Wire.random 16) in
      Printf.printf "cooperative solve at effort %d: %d challenges, %.2f s, %d yields; a 1 ms ticker ran %d times, longest gap %.1f ms%s\n%!" effort
        stats.challenges dt stats.slices ticks (gap *. 1000.) (if Tor.Hs_pow.effort_ok (Tor.Hs_pow.challenge ~blinded_id:(unhex (List.hd V.pow_solve_c).id) ~seed:(unhex (List.hd V.pow_solve_c).seed) ~nonce:s.nonce ~effort) s.equix effort then "" else " BAD"))
    [ 1; 10; 100 ];
  (* the work between two yields, as the solver sees it *)
  let v = List.hd V.pow_solve_c in
  let slices = ref [] and last = ref 0. in
  let check () = let now = Unix.gettimeofday () in if !last > 0. then slices := (now -. !last) :: !slices; None in
  let yield () = let* () = Lwt.pause () in last := Unix.gettimeofday (); Lwt.return_unit in
  let minor0 = Gc.minor_words () and major0 = (Gc.quick_stat ()).major_collections in
  let _ =
    Lwt_main.run (Tor.Hs_pow.solve ~yield ~check ~blinded_id:(unhex v.id) ~seed:(unhex v.seed) ~effort:200 ~nonce:(Tor.Wire.random 16) ())
  in
  let a = Array.of_list !slices in
  Array.sort compare a;
  let n = Array.length a in
  let pct p = a.(min (n - 1) (int_of_float (p *. float n))) *. 1000. in
  Printf.printf "slices of a solve at effort 200: %d; median %.2f ms, 99%% %.2f ms, 99.9%% %.2f ms, longest %.2f ms; %.0f words allocated, %d major collections\n%!" n
    (pct 0.5) (pct 0.99) (pct 0.999) (a.(n - 1) *. 1000.) (Gc.minor_words () -. minor0) ((Gc.quick_stat ()).major_collections - major0)

(* Challenges (4-byte little-endian ints from [a] to [b]) that reach the
   solver's rare paths: 8 solutions (its early return), or items dropped
   from a full bucket; for the model to pin *)
let search a b =
  let ctx = Tor.Equix.create () in
  for n = a to b do
    let c = let x = Bytes.create 4 in Bytes.set_int32_le x 0 (Int32.of_int n); Bytes.to_string x in
    match Tor.Hashx.make c with
    | None -> Printf.printf "%d refused\n%!" n
    | Some hx ->
        ignore (Tor.Equix.solve_hashx ctx hx);
        if ctx.nsols >= 8 || Array.exists (fun d -> d > 0) ctx.drops then
          Printf.printf "%d sols %d drops %s\n%!" n ctx.nsols (String.concat "," (Array.to_list (Array.map string_of_int ctx.drops)))
  done

(* [n] solves at [effort] from random nonces: how many challenges and how
   long each took (the model behind the effort cap: E/2 on average, close
   to exponential) *)
let dist effort n =
  let v = List.hd V.pow_solve_c in
  let ctx = Tor.Equix.create () in
  let runs =
    List.init n (fun _ ->
        let stats = Tor.Hs_pow.new_stats () in
        let t0 = Unix.gettimeofday () in
        ignore (Tor.Hs_pow.solve_sync ~ctx ~stats ~blinded_id:(unhex v.id) ~seed:(Tor.Wire.random 32) ~effort ~nonce:(Tor.Wire.random 16) ());
        (stats.challenges, stats.solutions, Unix.gettimeofday () -. t0))
  in
  let a = Array.of_list (List.map (fun (c, _, _) -> c) runs) and ts = Array.of_list (List.map (fun (_, _, t) -> t) runs) in
  Array.sort compare a;
  Array.sort compare ts;
  let mean f = List.fold_left (fun acc r -> acc +. f r) 0. runs /. float n in
  let pct arr p = arr.(min (n - 1) (int_of_float (p *. float n))) in
  Printf.printf
    "effort %d, %d solves: challenges mean %.1f, median %d, 95th percentile %d, max %d; time mean %.1f s, 95th percentile %.1f s, max %.1f s; %.2f solutions tested per challenge\n%!"
    effort n (mean (fun (c, _, _) -> float c)) (pct a 0.5) (pct a 0.95) a.(n - 1) (mean (fun (_, _, t) -> t)) (pct ts 0.95) ts.(n - 1)
    (mean (fun (_, s, _) -> float s) /. mean (fun (c, _, _) -> float c))

let () =
  Mirage_crypto_rng_unix.use_default ();
  match Array.to_list Sys.argv |> List.tl with
  | [ "bench" ] -> bench ()
  | [ "search"; a; b ] -> search (int_of_string a) (int_of_string b)
  | [ "dist"; e; n ] -> dist (int_of_string e) (int_of_string n)
  | _ ->
      let t0 = Unix.gettimeofday () in
      blake2b ();
      siphash ();
      derived_generator ();
      mulh ();
      hashx ();
      equix ();
      pow ();
      rules ();
      descriptor ();
      coop ();
      Printf.printf "%d checks in %.0f s\n" !count (Unix.gettimeofday () -. t0);
      if !failures > 0 then (Printf.printf "%d FAILED\n" !failures; exit 1) else print_endline "all passed"
