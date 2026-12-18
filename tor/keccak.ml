(* SHAKE-256 (FIPS 202): the KDF of onion services v3 (rend-spec-v3 0.3).
   Digestif has the fixed-length SHA3 functions but no XOF. Lanes are
   Int64: only short inputs are hashed (KDF inputs of a few hundred bytes). *)

let rc =
  [| 0x0000000000000001L; 0x0000000000008082L; 0x800000000000808AL; 0x8000000080008000L;
     0x000000000000808BL; 0x0000000080000001L; 0x8000000080008081L; 0x8000000000008009L;
     0x000000000000008AL; 0x0000000000000088L; 0x0000000080008009L; 0x000000008000000AL;
     0x000000008000808BL; 0x800000000000008BL; 0x8000000000008089L; 0x8000000000008003L;
     0x8000000000008002L; 0x8000000000000080L; 0x000000000000800AL; 0x800000008000000AL;
     0x8000000080008081L; 0x8000000000008080L; 0x0000000080000001L; 0x8000000080008008L |]

(* rho offsets, lane x + 5y *)
let rot =
  [| 0; 1; 62; 28; 27; 36; 44; 6; 55; 20; 3; 10; 43; 25; 39; 41; 45; 15; 21; 8; 18; 2; 61; 56; 14 |]

let rotl x n = if n = 0 then x else Int64.(logor (shift_left x n) (shift_right_logical x (64 - n)))

let keccak_f (a : int64 array) =
  let c = Array.make 5 0L and b = Array.make 25 0L in
  for round = 0 to 23 do
    for x = 0 to 4 do
      c.(x) <- Int64.(logxor a.(x) (logxor a.(x + 5) (logxor a.(x + 10) (logxor a.(x + 15) a.(x + 20)))))
    done;
    for x = 0 to 4 do
      let d = Int64.logxor c.((x + 4) mod 5) (rotl c.((x + 1) mod 5) 1) in
      for y = 0 to 4 do
        a.(x + (5 * y)) <- Int64.logxor a.(x + (5 * y)) d
      done
    done;
    (* rho and pi: B[y, 2x + 3y] = rot(A[x, y]) *)
    for x = 0 to 4 do
      for y = 0 to 4 do
        b.(y + (5 * (((2 * x) + (3 * y)) mod 5))) <- rotl a.(x + (5 * y)) rot.(x + (5 * y))
      done
    done;
    for x = 0 to 4 do
      for y = 0 to 4 do
        a.(x + (5 * y)) <-
          Int64.(logxor b.(x + (5 * y)) (logand (lognot b.(((x + 1) mod 5) + (5 * y))) b.(((x + 2) mod 5) + (5 * y))))
      done
    done;
    a.(0) <- Int64.logxor a.(0) rc.(round)
  done

(* The sponge with the given rate (bytes) and domain padding byte. *)
let sponge ~rate ~pad msg outlen =
  let a = Array.make 25 0L in
  let absorb s off =
    for i = 0 to (rate / 8) - 1 do
      a.(i) <- Int64.logxor a.(i) (String.get_int64_le s (off + (8 * i)))
    done;
    keccak_f a
  in
  let len = String.length msg in
  let full = len / rate in
  for i = 0 to full - 1 do
    absorb msg (i * rate)
  done;
  (* bound: rate bytes (136 or 168), a constant of the sponge *)
  let last = Bytes.make rate '\000' in
  let r = len - (full * rate) in
  Bytes.blit_string msg (full * rate) last 0 r;
  let xor_at i v = Bytes.set last i (Char.chr (Char.code (Bytes.get last i) lxor v)) in
  xor_at r pad;
  xor_at (rate - 1) 0x80;
  absorb (Bytes.unsafe_to_string last) 0;
  let out = Buffer.create (outlen + rate) in
  (* bound: rate bytes (136 or 168), a constant of the sponge *)
  let block = Bytes.create rate in
  let rec squeeze () =
    for i = 0 to (rate / 8) - 1 do
      Bytes.set_int64_le block (8 * i) a.(i)
    done;
    (* bound: outlen + rate bytes; every caller passes a constant outlen (at most 128); transient *)
    Buffer.add_bytes out block;
    if Buffer.length out < outlen then (keccak_f a; squeeze ())
  in
  squeeze ();
  Buffer.sub out 0 outlen

let shake256 msg outlen = sponge ~rate:136 ~pad:0x1f msg outlen

(* Only for checking the permutation against digestif's SHA3-256. *)
let sha3_256 msg = sponge ~rate:136 ~pad:0x06 msg 32
