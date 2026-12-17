(* Ported from HashX and Equi-X by tevador (Copyright (c) 2020 tevador
   <tevador@gmail.com>), as C tor carries them in src/ext/equix, which are
   under the GNU Lesser General Public License, version 3: so is this file
   (see the README's License section). *)

(* The SipHash pieces HashX uses (C tor's src/ext/equix/hashx/src/siphash.c):
   SipRound on a 4-word state, SipHash-1-3 in counter mode for the program
   generator, SipHash-2-4 with a 512-bit output for a hash's registers. The
   keys are four 64-bit words used directly as the state (no SipHash key
   schedule). The state lives in a 32-byte buffer so that no Int64 is boxed:
   the register initialisation runs once per hash. *)

external get64 : Bytes.t -> int -> int64 = "%caml_bytes_get64u"
external set64 : Bytes.t -> int -> int64 -> unit = "%caml_bytes_set64u"

let[@inline] rotl x c = Int64.logor (Int64.shift_left x c) (Int64.shift_right_logical x (64 - c))

(* [n] SipRounds on the words v0..v3 at [o] of [b] (native byte order: the
   buffer is private, only its words are read) *)
let rounds b o n =
  let v0 = ref (get64 b o) and v1 = ref (get64 b (o + 8)) and v2 = ref (get64 b (o + 16)) and v3 = ref (get64 b (o + 24)) in
  for _ = 1 to n do
    v0 := Int64.add !v0 !v1;
    v2 := Int64.add !v2 !v3;
    v1 := rotl !v1 13;
    v3 := rotl !v3 16;
    v1 := Int64.logxor !v1 !v0;
    v3 := Int64.logxor !v3 !v2;
    v0 := rotl !v0 32;
    v2 := Int64.add !v2 !v1;
    v0 := Int64.add !v0 !v3;
    v1 := rotl !v1 17;
    v3 := rotl !v3 21;
    v1 := Int64.logxor !v1 !v2;
    v3 := Int64.logxor !v3 !v0;
    v2 := rotl !v2 32
  done;
  set64 b o !v0;
  set64 b (o + 8) !v1;
  set64 b (o + 16) !v2;
  set64 b (o + 24) !v3

let[@inline] xor_at b o x = set64 b o (Int64.logxor (get64 b o) x)

type key = Bytes.t (* 32 bytes: v0..v3 *)

let key_of_words (a : int64 array) : key =
  if Array.length a <> 4 then invalid_arg "Siphash.key_of_words";
  let b = Bytes.create 32 in
  Array.iteri (fun i w -> set64 b (8 * i) w) a;
  b

let words (k : key) = Array.init 4 (fun i -> get64 k (8 * i))

(* SipRound on four words, for the tests *)
let sipround (a : int64 array) =
  let b = key_of_words a in
  rounds b 0 1;
  words b

(* hashx_siphash13_ctr: v3 ^= input, a round, v0 ^= input, v2 ^= 0xff,
   three rounds, v0 ^ v1 ^ v2 ^ v3 *)
let ctr13 (k : key) (input : int64) =
  let b = Bytes.sub k 0 32 in
  xor_at b 24 input;
  rounds b 0 1;
  xor_at b 0 input;
  xor_at b 16 0xffL;
  rounds b 0 3;
  Int64.logxor (Int64.logxor (get64 b 0) (get64 b 8)) (Int64.logxor (get64 b 16) (get64 b 24))

(* hashx_siphash24_ctr_state512 into the 64 bytes at [o] of [out] (r0..r7):
   v1 ^= 0xee, v3 ^= input, two rounds, v0 ^= input, v2 ^= 0xee, four
   rounds, r0..r3 = v0..v3, v1 ^= 0xdd, four rounds, r4..r7 = v0..v3 *)
let state512_into (k : key) (input : int64) out o =
  Bytes.blit k 0 out (o + 32) 32;
  xor_at out (o + 40) 0xeeL;
  xor_at out (o + 56) input;
  rounds out (o + 32) 2;
  xor_at out (o + 32) input;
  xor_at out (o + 48) 0xeeL;
  rounds out (o + 32) 4;
  Bytes.blit out (o + 32) out o 32;
  xor_at out (o + 40) 0xddL;
  rounds out (o + 32) 4

(* The same for an input given as a native int (Equi-X's indices), so that
   no Int64 is boxed on the way *)
let state512_into_int (k : key) (input : int) out o =
  let input = Int64.of_int input in
  Bytes.blit k 0 out (o + 32) 32;
  xor_at out (o + 40) 0xeeL;
  xor_at out (o + 56) input;
  rounds out (o + 32) 2;
  xor_at out (o + 32) input;
  xor_at out (o + 48) 0xeeL;
  rounds out (o + 32) 4;
  Bytes.blit out (o + 32) out o 32;
  xor_at out (o + 40) 0xddL;
  rounds out (o + 32) 4

let state512 k input =
  let b = Bytes.create 64 in
  state512_into k input b 0;
  Array.init 8 (fun i -> get64 b (8 * i))
