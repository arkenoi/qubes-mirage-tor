(* Byte-level helpers. All Tor integers are big-endian. *)

(* Bounds-checked: reading past the end raises Failure "truncated message",
   like [sub], so every parser fails the same way on short input. *)
let check s o n = if o < 0 || o + n > String.length s then failwith "truncated message"
let u8 s o = check s o 1; Char.code (String.unsafe_get s o)
let u16 s o = check s o 2; String.get_uint16_be s o
let u32 s o = check s o 4; Int32.to_int (String.get_int32_be s o) land 0xFFFF_FFFF

let be8 n = String.make 1 (Char.chr (n land 0xff))

let be16 n =
  let b = Bytes.create 2 in
  Bytes.set_uint16_be b 0 (n land 0xffff);
  Bytes.unsafe_to_string b

let be32 n =
  let b = Bytes.create 4 in
  Bytes.set_int32_be b 0 (Int32.of_int (n land 0xFFFF_FFFF));
  Bytes.unsafe_to_string b

let be32_of_int32 n =
  let b = Bytes.create 4 in
  Bytes.set_int32_be b 0 n;
  Bytes.unsafe_to_string b

let xor a b =
  assert (String.length a = String.length b);
  (* bound: the length of [a], equal to [b]'s (asserted): a cell body or a key; transient *)
  String.init (String.length a) (fun i ->
      Char.unsafe_chr (Char.code a.[i] lxor Char.code b.[i]))

let hex s =
  (* bound: twice the input's length; callers pass digests and keys of 20-32 bytes; transient *)
  String.concat "" (List.init (String.length s) (fun i -> Printf.sprintf "%02X" (u8 s i)))

let of_hex h =
  (* bound: half the input's length (this line and the next); callers pass fingerprints, 40 hex digits; transient *)
  let h = String.concat "" (String.split_on_char ' ' h) in
  if String.length h mod 2 <> 0 then invalid_arg "of_hex";
  String.init (String.length h / 2) (fun i ->
      Char.chr (int_of_string ("0x" ^ String.sub h (2 * i) 2)))

(* Tor's unpadded base64 *)
let b64_decode s =
  let s = String.trim s in
  match Base64.decode ~pad:false s with
  | Ok v -> v
  (* a fixed text: what fails to decode may be a directory's, unverified *)
  | Error (`Msg _) -> failwith "base64: malformed"

let b64_encode_nopad s = Base64.encode_string ~pad:false s

let sub s o l =
  if o < 0 || l < 0 || o + l > String.length s then failwith "truncated message"
  else String.sub s o l

let random n = Mirage_crypto_rng.generate n

let random_int bound =
  (* uniform in [0, bound) for bound < 2^30 *)
  if bound <= 0 then invalid_arg "random_int";
  let rec go () =
    let r = u32 (random 4) 0 land 0x3FFF_FFFF in
    let lim = 0x4000_0000 - (0x4000_0000 mod bound) in
    if r < lim then r mod bound else go ()
  in
  go ()

let starts_with ~prefix s = String.starts_with ~prefix s
