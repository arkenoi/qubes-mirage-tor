(* BLAKE2b (RFC 7693) driven by an explicit parameter block, as onion-service
   proof of work uses it (C tor's src/ext/equix/hashx/src/blake2.c): HashX
   derives its keys with a 64-byte digest salted "HashX v1", and the effort
   test is a separate 4-byte digest. Neither has a key or a personalization.
   digestif's BLAKE2b takes no salt, hence this one; it is cold code (one
   call per Equi-X challenge and one per solution tested). *)

let iv =
  [| 0x6a09e667f3bcc908L; 0xbb67ae8584caa73bL; 0x3c6ef372fe94f82bL; 0xa54ff53a5f1d36f1L;
     0x510e527fade682d1L; 0x9b05688c2b3e6c1fL; 0x1f83d9abfb41bd6bL; 0x5be0cd19137e2179L |]

let sigma =
  [| [| 0; 1; 2; 3; 4; 5; 6; 7; 8; 9; 10; 11; 12; 13; 14; 15 |];
     [| 14; 10; 4; 8; 9; 15; 13; 6; 1; 12; 0; 2; 11; 7; 5; 3 |];
     [| 11; 8; 12; 0; 5; 2; 15; 13; 10; 14; 3; 6; 7; 1; 9; 4 |];
     [| 7; 9; 3; 1; 13; 12; 11; 14; 2; 6; 5; 10; 4; 0; 15; 8 |];
     [| 9; 0; 5; 7; 2; 4; 10; 15; 14; 1; 11; 12; 6; 8; 3; 13 |];
     [| 2; 12; 6; 10; 0; 11; 8; 3; 4; 13; 7; 5; 15; 14; 1; 9 |];
     [| 12; 5; 1; 15; 14; 13; 4; 10; 0; 7; 6; 3; 9; 2; 8; 11 |];
     [| 13; 11; 7; 14; 12; 1; 3; 9; 5; 0; 15; 4; 8; 6; 2; 10 |];
     [| 6; 15; 14; 9; 11; 3; 0; 8; 12; 2; 13; 7; 1; 4; 10; 5 |];
     [| 10; 2; 8; 4; 7; 6; 1; 5; 15; 11; 9; 14; 3; 12; 13; 0 |] |]

let rotr x c = Int64.logor (Int64.shift_right_logical x c) (Int64.shift_left x (64 - c))

(* One compression of the 128-byte block at [off] of [buf]; [t] bytes so
   far (inputs here are far below 2^63, so the high counter word is 0) *)
let compress h buf off t last =
  let m = Array.init 16 (fun i -> Bytes.get_int64_le buf (off + (8 * i))) in
  let v = Array.make 16 0L in
  Array.blit h 0 v 0 8;
  Array.blit iv 0 v 8 8;
  v.(12) <- Int64.logxor v.(12) t;
  if last then v.(14) <- Int64.lognot v.(14);
  let g a b c d x y =
    v.(a) <- Int64.add (Int64.add v.(a) v.(b)) x;
    v.(d) <- rotr (Int64.logxor v.(d) v.(a)) 32;
    v.(c) <- Int64.add v.(c) v.(d);
    v.(b) <- rotr (Int64.logxor v.(b) v.(c)) 24;
    v.(a) <- Int64.add (Int64.add v.(a) v.(b)) y;
    v.(d) <- rotr (Int64.logxor v.(d) v.(a)) 16;
    v.(c) <- Int64.add v.(c) v.(d);
    v.(b) <- rotr (Int64.logxor v.(b) v.(c)) 63
  in
  for r = 0 to 11 do
    let s = sigma.(r mod 10) in
    g 0 4 8 12 m.(s.(0)) m.(s.(1));
    g 1 5 9 13 m.(s.(2)) m.(s.(3));
    g 2 6 10 14 m.(s.(4)) m.(s.(5));
    g 3 7 11 15 m.(s.(6)) m.(s.(7));
    g 0 5 10 15 m.(s.(8)) m.(s.(9));
    g 1 6 11 12 m.(s.(10)) m.(s.(11));
    g 2 7 8 13 m.(s.(12)) m.(s.(13));
    g 3 4 9 14 m.(s.(14)) m.(s.(15))
  done;
  for i = 0 to 7 do
    h.(i) <- Int64.logxor h.(i) (Int64.logxor v.(i) v.(i + 8))
  done

(* The 64-byte parameter block (blake2.h): digest length, key length 0,
   fanout 1, depth 1, everything else 0 but the salt (at 32, 16 bytes) and
   the personalization (at 48, 16 bytes), each zero-padded *)
let param_block ~outlen ~salt ~personal =
  if outlen < 1 || outlen > 64 || String.length salt > 16 || String.length personal > 16 then
    invalid_arg "Blake2b.param_block";
  let p = Bytes.make 64 '\000' in
  Bytes.set_uint8 p 0 outlen;
  Bytes.set_uint8 p 2 1;
  Bytes.set_uint8 p 3 1;
  Bytes.blit_string salt 0 p 32 (String.length salt);
  Bytes.blit_string personal 0 p 48 (String.length personal);
  p

(* As blake2b_update/final: a block is compressed only when more input
   follows it, so the last one (possibly full, possibly empty) is always
   compressed as the final block *)
let digest ?(salt = "") ?(personal = "") ~outlen data =
  let p = param_block ~outlen ~salt ~personal in
  let h = Array.init 8 (fun i -> Int64.logxor iv.(i) (Bytes.get_int64_le p (8 * i))) in
  let n = String.length data in
  let buf = Bytes.of_string data in
  let off = ref 0 in
  while n - !off > 128 do
    compress h buf !off (Int64.of_int (!off + 128)) false;
    off := !off + 128
  done;
  let last = Bytes.make 128 '\000' in
  Bytes.blit buf !off last 0 (n - !off);
  compress h last 0 (Int64.of_int n) true;
  let out = Bytes.create 64 in
  Array.iteri (fun i w -> Bytes.set_int64_le out (8 * i) w) h;
  Bytes.sub_string out 0 outlen
