(* Onion services v3, client side (rend-spec-v3): onion addresses, key
   blinding, the HSDir hash ring, descriptors, and the introduction /
   rendezvous handshake (hs-ntor). Pure: the circuits are in Client.
   Domain-separation strings are copied from rend-spec-v3, and where the
   spec and C tor differ (the INTRODUCE1 MAC, its padding) C tor's
   src/feature/hs/hs_cell.c is followed: services run C tor. *)

(* ---- Building blocks (rend-spec-v3 0.3) ---- *)

let sha3 s = Digestif.SHA3_256.(to_raw_string (digest_string s))

(* INT_8: eight bytes, big-endian *)
let int8 n =
  let b = Bytes.create 8 in
  Bytes.set_int64_be b 0 (Int64.of_int n);
  Bytes.unsafe_to_string b

(* MAC(key, msg) = H(INT_8(len key) | key | msg) *)
let mac ~key m = sha3 (int8 (String.length key) ^ key ^ m)
let kdf = Keccak.shake256

(* Tor's base64, with or without its padding *)
let b64 s =
  let s = String.trim s in
  let rec stop i = if i > 0 && s.[i - 1] = '=' then stop (i - 1) else i in
  Wire.b64_decode (String.sub s 0 (stop (String.length s)))

(* ---- Ed25519 points, for key blinding (Appendix A) ---- *)

(* Affine twisted Edwards arithmetic with Zarith: every input here is
   public (onion keys), so nothing needs to be constant time, and only a
   few multiplications are made per onion service. *)
module Point = struct
  let p = Z.(sub (shift_left one 255) (of_int 19))
  let order = Z.(add (shift_left one 252) (of_string "27742317777372353535851937790883648493"))
  let md x = Z.erem x p
  let ( +% ) a b = md (Z.add a b)
  let ( -% ) a b = md (Z.sub a b)
  let ( *% ) a b = md (Z.mul a b)
  let inv a = Z.invert a p
  let d = md (Z.mul (Z.of_int (-121665)) (inv (Z.of_int 121666)))
  let sqrt_m1 = Z.powm (Z.of_int 2) (Z.div (Z.sub p Z.one) (Z.of_int 4)) p

  type t = { x : Z.t; y : Z.t }

  let zero = { x = Z.zero; y = Z.one }
  let is_zero a = Z.equal a.x Z.zero && Z.equal a.y Z.one

  (* the complete addition law for a = -1: d is not a square, so the
     denominators never vanish *)
  let add a b =
    let xx = a.x *% b.x and yy = a.y *% b.y in
    let dxy = d *% xx *% yy in
    { x = ((a.x *% b.y) +% (b.x *% a.y)) *% inv (Z.one +% dxy); y = (yy +% xx) *% inv (Z.one -% dxy) }

  let mul n pt =
    let rec go acc q n =
      if Z.equal n Z.zero then acc else go (if Z.testbit n 0 then add acc q else acc) (add q q) (Z.shift_right n 1)
    in
    go zero pt n

  let le32 z =
    let b = Z.to_bits z in
    if String.length b >= 32 then String.sub b 0 32 else b ^ String.make (32 - String.length b) '\000'

  let encode pt =
    let b = Bytes.of_string (le32 pt.y) in
    if Z.testbit pt.x 0 then Bytes.set b 31 (Char.chr (Char.code (Bytes.get b 31) lor 0x80));
    Bytes.unsafe_to_string b

  let decode s =
    if String.length s <> 32 then None
    else
      let sign = Char.code s.[31] lsr 7 in
      let yb = Bytes.of_string s in
      Bytes.set yb 31 (Char.chr (Char.code s.[31] land 0x7f));
      let y = Z.of_bits (Bytes.unsafe_to_string yb) in
      if Z.geq y p then None
      else
        let y2 = y *% y in
        let x2 = (y2 -% Z.one) *% inv ((d *% y2) +% Z.one) in
        let x = Z.powm x2 (Z.div (Z.add p (Z.of_int 3)) (Z.of_int 8)) p in
        let x = if Z.equal (x *% x) x2 then x else x *% sqrt_m1 in
        if not (Z.equal (x *% x) x2) then None
        else if Z.equal x Z.zero && sign = 1 then None
        else
          let parity = if Z.testbit x 0 then 1 else 0 in
          Some { x = (if parity <> sign then md (Z.neg x) else x); y }
end

let basepoint_string =
  "(15112221349535400772501151409588531511454012693041857206046113283949847762202, 46316835694926478169428394003475163141307993866256225615783033603165251855960)"

(* h = H(BLIND_STRING | A | s | B | N), s empty *)
let blind_param ~pubkey ~period ~length =
  sha3
    (String.concat ""
       [ "Derive temporary signing key\000"; pubkey; basepoint_string; "key-blind"; int8 period; int8 length ])

let clamp param =
  let b = Bytes.of_string (String.sub param 0 32) in
  Bytes.set b 0 (Char.chr (Char.code (Bytes.get b 0) land 248));
  Bytes.set b 31 (Char.chr (Char.code (Bytes.get b 31) land 63 lor 64));
  Bytes.unsafe_to_string b

(* how often validate_pubkey ran: for the checks in unix/regress *)
let key_checks = ref 0

(* A service's key as C tor takes it (crypto_ed25519.c
   ed25519_validate_pubkey): on the curve; not the identity, under which
   anybody can sign; and without a torsion component (l A must be the
   identity), or one service would have several addresses. Costs over 1 ms. *)
let validate_pubkey pubkey =
  incr key_checks;
  match Point.decode pubkey with
  | None -> Error "is not a curve point"
  | Some a when Point.is_zero a -> Error "is the identity"
  | Some a when not (Point.is_zero (Point.mul Point.order a)) -> Error "has a torsion component"
  | Some _ -> Ok ()

(* A' = h A, the clamped h as an unreduced scalar, as C tor's ref10 does.
   None: A is no point, or one of the eight of small order (h is a multiple
   of 8, so A' is the identity for exactly these) *)
let blind_public ~param pubkey =
  match Option.map (Point.mul (Z.of_bits (clamp param))) (Point.decode pubkey) with
  | None -> None
  | Some a when Point.is_zero a -> None
  | Some a -> Some (Point.encode a)

(* N_hs_subcred = H("subcredential" | H("credential" | A) | A') *)
let subcredential ~pubkey ~blinded = sha3 ("subcredential" ^ sha3 ("credential" ^ pubkey) ^ blinded)

(* ---- Onion addresses (rend-spec-v3 6, 2.2.7) ---- *)

let base32_decode s =
  let alphabet = "abcdefghijklmnopqrstuvwxyz234567" in
  let out = Buffer.create (String.length s * 5 / 8) in
  let acc = ref 0 and bits = ref 0 in
  try
    String.iter
      (fun c ->
        let v = match String.index_opt alphabet c with Some v -> v | None -> raise Exit in
        acc := ((!acc lsl 5) lor v) land 0xffff;
        bits := !bits + 5;
        if !bits >= 8 then begin
          bits := !bits - 8;
          (* bound: 5/8 of the input: an onion address label, 56 characters (checked by the only caller); transient *)
          Buffer.add_char out (Char.chr ((!acc lsr !bits) land 0xff))
        end)
      s;
    Some (Buffer.contents out)
  with Exit -> None

let is_onion host =
  let h = String.lowercase_ascii host in
  let h = if String.ends_with ~suffix:"." h then String.sub h 0 (String.length h - 1) else h in
  h = "onion" || String.ends_with ~suffix:".onion" h

(* The service's identity key A from "[subdomains.]<56 chars>.onion".
   Refused: another version, a bad checksum. Whether the key is one is not
   looked at here (check_key). *)
let parse_spelling host =
  let h = String.lowercase_ascii host in
  let h = if String.ends_with ~suffix:"." h then String.sub h 0 (String.length h - 1) else h in
  (* bound: the labels of one SOCKS host name (at most 255 bytes); transient *)
  match List.rev (String.split_on_char '.' h) with
  | "onion" :: label :: _ when String.length label = 56 -> (
      match base32_decode label with
      | Some raw when String.length raw = 35 ->
          let pubkey = String.sub raw 0 32 and cks = String.sub raw 32 2 in
          if raw.[34] <> '\003' then Error "unsupported onion address version"
          else if not (Crypto.ct_equal cks (String.sub (sha3 (".onion checksum" ^ pubkey ^ "\003")) 0 2)) then
            Error "bad onion address checksum"
          else Ok pubkey
      | _ -> Error "bad onion address")
  | "onion" :: _ -> Error "not a v3 onion address (56 characters)"
  | _ -> Error "not an onion address"

(* The key of an address, before anything is asked for its service: over
   1 ms (validate_pubkey) *)
let check_key pubkey = Result.map_error (( ^ ) "onion address key ") (validate_pubkey pubkey)

(* Both (hs_common.c hs_address_is_valid) *)
let parse_address host = Result.bind (parse_spelling host) (fun pubkey -> Result.map (fun () -> pubkey) (check_key pubkey))

(* ---- Time periods and the hash ring (rend-spec-v3 2.2) ---- *)

type period = { num : int; length : int (* minutes *) }

(* Consensus times, never the local clock (2.2.4). *)
let voting_interval (c : Netdoc.consensus) =
  let v = c.fresh_until -. c.valid_after in
  if v > 0. then v else 3600.

(* A consensus parameter as C tor's networkstatus_get_param: the default
   when absent, else clamped to [min, max] (networkstatus.c
   get_net_param_from_list). Netdoc keeps only values that are base-10
   int32, as tor_parse_long. *)
let param (c : Netdoc.consensus) name ~default ~min ~max =
  match List.assoc_opt name c.params with None -> default | Some v -> if v < min then min else if v > max then max else v

(* "hsdir_interval" as C tor reads it (hs_common.c get_time_period_length,
   bounds HS_TIME_PERIOD_LENGTH_MIN/MAX of hs_common.h); rend-spec-v3's text
   says "hsdir-interval" and a minimum of 30 *)
let period_length c = param c "hsdir_interval" ~default:1440 ~min:5 ~max:14400

(* The rotation offset is 12 voting intervals (sr_state_get_phase_duration):
   in whole minutes for the period number (hs_get_time_period_num), in
   seconds for the start of the next period
   (hs_get_start_time_of_next_time_period). *)
let offset_s c = int_of_float (12. *. voting_interval c)
let period_of c t = ((int_of_float t / 60) - (offset_s c / 60)) / period_length c
let current_period (c : Netdoc.consensus) = { num = period_of c c.valid_after; length = period_length c }
let next_period_start c t = float_of_int (((period_of c t + 1) * period_length c * 60) + offset_s c)

(* The start of the current SR protocol run (24 voting intervals), from the
   consensus's valid-after (sr_state_get_start_time_of_current_protocol_run) *)
let srv_run_start (c : Netdoc.consensus) =
  let vi = voting_interval c in
  let slot = int_of_float (c.valid_after /. vi) mod 24 in
  c.valid_after -. (float_of_int slot *. vi)

(* The SRV for fetching (2.2.4.1, as C tor's node_set_hsdir_index): from a
   new time period until the next SRV the current SRV, from a new SRV until
   the next time period the previous one; the disaster SRV when it is
   missing (2.3.1). *)
let srv_for_fetch (c : Netdoc.consensus) (tp : period) =
  let va = c.valid_after in
  let srv_start = srv_run_start c in
  let tp_start = next_period_start c srv_start in
  let srv = if va >= srv_start && va < tp_start then c.srv_previous else c.srv_current in
  match srv with
  | Some v -> v
  | None -> sha3 ("shared-random-disaster" ^ int8 tp.length ^ int8 tp.num)

let relay_index ~ed_id ~srv (tp : period) = sha3 ("node-idx" ^ ed_id ^ srv ^ int8 tp.num ^ int8 tp.length)

let service_index ~blinded ~replica (tp : period) =
  sha3 ("store-at-idx" ^ blinded ^ int8 replica ^ int8 tp.length ^ int8 tp.num)

(* The HSDirs a client may fetch from: for each replica the [spread] relays
   whose index follows the service's, skipping relays chosen already, as C
   tor's hs_get_responsible_hsdirs. [relays]: HSDir relays with their
   Ed25519 identities. *)
let responsible ~(relays : (Netdoc.relay * string) list) ~srv ~(tp : period) ~blinded ~n_replicas ~spread =
  let ring = Array.of_list (List.map (fun (r, ed) -> (relay_index ~ed_id:ed ~srv tp, r)) relays) in
  Array.sort (fun (a, _) (b, _) -> compare a b) ring;
  let n = Array.length ring in
  let chosen = ref [] in
  if n > 0 then
    for replica = 1 to n_replicas do
      let key = service_index ~blinded ~replica tp in
      let rec first i = if i < n && compare (fst ring.(i)) key < 0 then first (i + 1) else i in
      let start = match first 0 with i when i = n -> 0 | i -> i in
      let added = ref 0 and i = ref start and stop = ref false in
      while (not !stop) && !added < spread do
        let r = snd ring.(!i) in
        if not (List.exists (fun (x : Netdoc.relay) -> x.rsa_id = r.rsa_id) !chosen) then begin
          (* bound: n_replicas x spread relays (at most 16 x 128, clamped where Client reads them); transient *)
          chosen := r :: !chosen;
          incr added
        end;
        i := (!i + 1) mod n;
        if !i = start then stop := true
      done
    done;
  List.rev !chosen


(* ---- Descriptors (rend-spec-v3 2.4, 2.5), decoded as C tor decodes them ----

   A client accepts exactly what C tor's client accepts, with the same unit
   of failure: services and HSDirs run C tor, and a descriptor C clients
   accept must work here too. The references are C tor's
   src/feature/hs/hs_descriptor.c (the token tables, desc_decode_*_v3,
   decode_introduction_point), src/feature/dirparse/parsecommon.c (the
   tokenizer), src/lib/encoding/binascii.c (base64), parse_int.c, torcert.c
   and hs_common.c (what a client needs to use an introduction point).
   Failures are of three kinds, as in C: the whole descriptor (an Error:
   the client tries the next HSDir), client authorization needed (the
   Error [need_client_auth]: C stores the descriptor and tries no other
   HSDir), or one introduction point skipped. *)

let ( let* ) = Result.bind

(* HS_DESC_MAX_LEN, the default of HSV3MaxDescriptorSize *)
let max_descriptor_default = 50000

(* The consensus parameters the decoder reads, as C tor reads them
   (hs_cache_get_max_descriptor_size, congestion_control_common.c,
   onion.c should_include_ed25519_id_extend_cells) *)
(* Unlike C tor, which takes the consensus's value up to 2^31 - 1, at most
   128 KB here: a descriptor fetch keeps up to this much of the body, and
   descriptors are 50,000 bytes at most today (the default) *)
let max_descriptor_local = 128 * 1024

let max_descriptor c = min max_descriptor_local (param c "HSV3MaxDescriptorSize" ~default:max_descriptor_default ~min:1 ~max:0x7fff_ffff)
let sendme_inc c = param c "cc_sendme_inc" ~default:31 ~min:1 ~max:254
let extend_by_ed25519 c = param c "ExtendByEd25519ID" ~default:0 ~min:0 ~max:1 = 1

(* base64_decode (binascii.c) of s[off, off + len) into at most [destlen]
   bytes: tab, LF, VT, CR and space are skipped, the first '=' ends the
   data, any other byte outside the alphabet fails, one leftover sextet
   fails, leftover bits are not checked, and the output may not exceed
   [destlen] (checked as C checks it, per group). *)
let c_b64 ?(destlen = max_int) s off len =
  let out = Buffer.create ((len * 3 / 4) + 3) in
  let n = ref 0 and idx = ref 0 and i = ref off and stop = ref false and bad = ref false in
  let room k = destlen >= k && Buffer.length out <= destlen - k in
  while (not !stop) && (not !bad) && !i < off + len do
    let c = String.unsafe_get s !i in
    incr i;
    let v =
      match c with
      | 'A' .. 'Z' -> Char.code c - 65
      | 'a' .. 'z' -> Char.code c - 71
      | '0' .. '9' -> Char.code c + 4
      | '+' -> 62
      | '/' -> 63
      | '=' -> 65
      | '\t' | '\n' | '\011' | '\r' | ' ' -> 64
      | _ -> 255
    in
    if v = 255 then bad := true
    else if v = 65 then stop := true
    else if v < 64 then begin
      n := (!n lsl 6) lor v;
      incr idx;
      if !idx = 4 then
        if not (room 3) then bad := true
        else begin
          (* bound: destlen bytes: room is checked before each add (this line and the next two); transient *)
          Buffer.add_char out (Char.chr ((!n lsr 16) land 255));
          Buffer.add_char out (Char.chr ((!n lsr 8) land 255));
          Buffer.add_char out (Char.chr (!n land 255));
          idx := 0;
          n := 0
        end
    end
  done;
  if !bad then None
  else
    match !idx with
    | 1 -> None
    (* bound: destlen bytes: room is checked before the add; transient *)
    | 2 -> if room 1 then (Buffer.add_char out (Char.chr ((!n lsr 4) land 255)); Some (Buffer.contents out)) else None
    | 3 ->
        if room 2 then begin
          (* bound: destlen bytes: room is checked before each add (this line and the next); transient *)
          Buffer.add_char out (Char.chr ((!n lsr 10) land 255));
          Buffer.add_char out (Char.chr ((!n lsr 2) land 255));
          Some (Buffer.contents out)
        end
        else None
    | _ -> Some (Buffer.contents out)

let c_b64_string ?destlen s = c_b64 ?destlen s 0 (String.length s)

(* strtoull(s, &end, 10) as glibc: leading isspace, an optional sign, at
   least one digit; '-' negates modulo 2^64; overflow is ERANGE. Returns
   the value (unsigned, in an int64) and the index after the digits. *)
let strtou64 s =
  let n = String.length s in
  let i = ref 0 in
  while !i < n && match s.[!i] with ' ' | '\t' | '\n' | '\011' | '\012' | '\r' -> true | _ -> false do incr i done;
  let neg = !i < n && s.[!i] = '-' in
  if !i < n && (s.[!i] = '+' || s.[!i] = '-') then incr i;
  let start = !i and v = ref 0L and over = ref false in
  while !i < n && s.[!i] >= '0' && s.[!i] <= '9' do
    let d = Int64.of_int (Char.code s.[!i] - 48) in
    if not !over then
      if Int64.unsigned_compare !v (Int64.unsigned_div (Int64.sub (-1L) d) 10L) > 0 then over := true
      else v := Int64.add (Int64.mul !v 10L) d;
    incr i
  done;
  if !i = start || !over then None else Some ((if neg then Int64.neg !v else !v), !i)

(* tor_parse_ulong / tor_parse_uint64 (parse_int.c), base 10: the whole
   string, or with [~space] (C's [next] then checked with tor_strisspace)
   only whitespace after the digits; then [min] <= v <= [max], unsigned *)
let parse_u64 ?(space = false) s ~min ~max =
  match strtou64 s with
  | None -> None
  | Some (v, e) ->
      let rest_ok =
        if space then
          String.for_all (function ' ' | '\t' | '\n' | '\011' | '\012' | '\r' -> true | _ -> false)
            (String.sub s e (String.length s - e))
        else e = String.length s
      in
      if rest_ok && Int64.unsigned_compare v min >= 0 && Int64.unsigned_compare v max <= 0 then Some v else None

(* tor_parse_ulong into an int, for bounds within an int *)
let parse_int s ~min ~max = Option.map Int64.to_int (parse_u64 s ~min:(Int64.of_int min) ~max:(Int64.of_int max))

(* the first [needle] in s[i, stop), as tor_memstr *)
let find_sub s i stop needle =
  let m = String.length needle in
  let rec at k j = j = m || (String.unsafe_get s (k + j) = String.unsafe_get needle j && at k (j + 1)) in
  let rec go k = if k + m > stop then None else if at k 0 then Some k else go (k + 1) in
  if m = 0 then Some i else go i

(* C's tokenizer (parsecommon.c tokenize_string, get_next_token) with its
   token tables (parsecommon.h) *)
module Tok = struct
  type objr = No_obj | Need_obj | Need_key_1024 | Obj_ok

  type rule = {
    name : string;
    min_args : int;
    max_args : int;
    concat : bool;
    objr : objr;
    min_cnt : int;
    max_cnt : int;
    at_start : bool;
    at_end : bool;
  }

  let rule ?(concat = false) ?(at_start = false) ?(at_end = false) name (min_args, max_args) objr (min_cnt, max_cnt) =
    { name; min_args; max_args; concat; objr; min_cnt; max_cnt; at_start; at_end }

  (* ARGS, NO_ARGS, GE(n), EQ(n), CONCAT_ARGS; T1, T1N, T01, T0N *)
  let args = (0, max_int)
  let no_args = (0, 0)
  let ge n = (n, max_int)
  let eq n = (n, n)
  let concat_args = (1, 1)
  let t1 = (1, 1)
  let t1n = (1, max_int)
  let t01 = (0, 1)
  let t0n = (0, max_int)

  (* an RSA PUBLIC KEY object: the magnitudes of n and e, big-endian *)
  type rsa = { n : string; e : string }
  type kind = Kw of string | Unknown | Annotation
  type token = { kind : kind; args : string array; obj : (string * string) option; key : rsa option }

  exception Err of string

  let err m = raise (Err m)

  (* crypto_pk_asn1_decode (d2i_RSAPublicKey) leniently: the prefix
     SEQUENCE { INTEGER n, INTEGER e }, any length form (indefinite for
     the SEQUENCE), the INTEGERs' contents unsigned, anything after them
     ignored. What OpenSSL and NSS builds accept differs at the edges;
     this accepts at least all of it, so as not to refuse what a C client
     takes. *)
  let rsa_of_der b =
    let len = String.length b in
    let byte o = if o < len then Char.code b.[o] else raise Exit in
    let length o =
      let c = byte o in
      if c < 0x80 then (Some c, o + 1)
      else if c = 0x80 then (None, o + 1)
      else
        let k = c land 0x7f in
        let v = ref 0 in
        for j = 1 to k do
          if !v > max_int lsr 9 then raise Exit;
          v := (!v lsl 8) lor byte (o + j)
        done;
        (Some !v, o + 1 + k)
    in
    let strip s =
      let i = ref 0 in
      while !i < String.length s && s.[!i] = '\000' do incr i done;
      String.sub s !i (String.length s - !i)
    in
    let integer o =
      if byte o <> 0x02 then raise Exit;
      match length (o + 1) with
      | Some l, o' when l <= len - o' -> (strip (String.sub b o' l), o' + l)
      | _ -> raise Exit
    in
    try
      if byte 0 <> 0x30 then None
      else
        let _, o = length 1 in
        let n, o = integer o in
        let e, _ = integer o in
        Some { n; e }
    with Exit -> None

  let bits s = if s = "" then 0 else ((String.length s - 1) * 8) + (Z.numbits (Z.of_int (Char.code s.[0])))

  (* eat_whitespace_eos: space, tab, LF, CR, and '#' to the end of line *)
  let eat_ws s i eos =
    let rec go i =
      if i >= eos then i
      else
        match String.unsafe_get s i with
        | ' ' | '\t' | '\n' | '\r' -> go (i + 1)
        | '#' ->
            let rec skip i = if i < eos && String.unsafe_get s i <> '\000' && String.unsafe_get s i <> '\n' then skip (i + 1) else i in
            go (skip (i + 1))
        | _ -> i
    in
    go i

  (* eat_whitespace_eos_no_nl *)
  let eat_sp s i eos =
    let rec go i = if i < eos && match String.unsafe_get s i with ' ' | '\t' | '\r' -> true | _ -> false then go (i + 1) else i in
    go i

  (* find_whitespace_eos *)
  let find_ws s i eos =
    let rec go i =
      if i < eos && match String.unsafe_get s i with '\000' | '#' | ' ' | '\r' | '\n' | '\t' -> false | _ -> true then go (i + 1)
      else i
    in
    go i

  let index_nl s i eos = match String.index_from_opt s i '\n' with Some j when j < eos -> Some j | _ -> None
  let at s i p = i >= 0 && i + String.length p <= String.length s && find_sub s i (i + String.length p) p = Some i

  (* get_token_arguments over s[i, eol): split at space, tab, CR and '#';
     after each split, whitespace and a '#' comment are eaten; at most 512 *)
  let arguments s i eol =
    let acc = ref [] and n = ref 0 and cp = ref i in
    while !cp < eol do
      if !n = 512 then err "Far too many arguments";
      let j = find_ws s !cp eol in
      (* bound: 512 arguments a line (checked above), within one descriptor (at most 128 KB, Hs.max_descriptor_local); transient *)
      acc := String.sub s !cp (j - !cp) :: !acc;
      incr n;
      cp := if j >= eol then eol else eat_ws s (j + 1) eol
    done;
    Array.of_list (List.rev !acc)

  let max_line = 128 * 1024
  let max_object = 128 * 1024

  (* get_next_token: the token at [pos] and where it ends *)
  let next_token table s pos eos =
    let p = eat_ws s pos eos in
    let eol = match index_nl s p eos with Some e -> e | None -> eos in
    if eol - p > max_line then err "Line far too long";
    let nx = find_ws s p eol in
    let p, nx =
      if nx - p = 3 && at s p "opt" then
        let p = eat_sp s nx eol in
        (p, find_ws s p eol)
      else if p = eos then err "Unexpected EOF"
      else (p, nx)
    in
    let kw = String.sub s p (nx - p) in
    let kind, args, objr =
      match List.find_opt (fun r -> r.name = kw) table with
      | Some r ->
          let a = eat_sp s nx eol in
          let args = if r.concat then [| String.sub s a (eol - a) |] else arguments s a eol in
          let na = Array.length args in
          if na < r.min_args then err ("Too few arguments to " ^ kw);
          if na > r.max_args then err ("Too many arguments to " ^ kw);
          (Kw kw, args, r.objr)
      | None -> ((if p < eol && s.[p] = '@' then Annotation else Unknown), [||], Obj_ok)
    in
    (* an object: "-----BEGIN TYPE-----" after any whitespace and comments *)
    let q = eat_ws s eol eos in
    let obj, key, after =
      match index_nl s q eos with
      | Some e when e - q >= 11 && at s q "-----BEGIN " ->
          if e - q <= 16 || String.contains (String.sub s (q + 11) (e - q - 16)) '\000' || not (at s (e - 5) "-----") || e - q > max_object
          then err "Malformed object: bad begin line";
          let otype = String.sub s (q + 11) (e - q - 16) in
          let d = e + 1 in
          let en = match find_sub s d eos "-----END " with Some x -> x | None -> err "Malformed object: missing object end line" in
          let e2 = match index_nl s en eos with Some x -> x | None -> eos in
          let tl = String.length otype in
          if e2 - en <> 9 + tl + 5 || not (at s (en + 9) otype) || not (at s (e2 - 5) "-----") then
            (* the type as the HSDir wrote it: escaped and at most 64
               bytes of it, as C's ebuf[128] cuts it *)
            err ("Malformed object: mismatched end tag " ^ String.escaped (if tl > 64 then String.sub otype 0 64 else otype));
          if en - d > max_object then err "Couldn't parse object: missing footer or object much too big.";
          let body = match c_b64 s d (en - d) with Some b -> b | None -> err "Malformed object: bad base64-encoded data" in
          let key =
            if otype <> "RSA PUBLIC KEY" then None
            else begin
              if objr <> Need_key_1024 && objr <> Obj_ok then err "Unexpected public key.";
              match rsa_of_der body with Some k -> Some k | None -> err "Couldn't parse public key."
            end
          in
          (Some (otype, body), key, e2)
      | _ -> (None, None, q)
    in
    (match objr with
    | No_obj -> if obj <> None then err ("Unexpected object for " ^ kw)
    | Need_obj -> if obj = None then err ("Missing object for " ^ kw)
    | Need_key_1024 -> (
        match key with
        | None -> err ("Missing public key for " ^ kw)
        | Some k -> if bits k.n <> 1024 then err ("Wrong size on key for " ^ kw))
    | Obj_ok -> ());
    ({ kind; args; obj; key }, after)

  let is name t = match t.kind with Kw k -> k = name | _ -> false

  (* tokenize_string over s[start, stop): the tokens, then (flags 0) no
     annotations, and each rule's count and position *)
  let tokens table s start stop =
    let toks = ref [] and pos = ref start in
    while !pos < stop do
      let t, after = next_token table s !pos stop in
      (* bound: the tokens of one descriptor layer, at most 128 KB of text (Hs.max_descriptor_local); transient *)
      toks := t :: !toks;
      pos := eat_ws s after stop
    done;
    List.rev !toks

  let check table toks =
    let rev = List.rev toks in
    if List.exists (fun t -> t.kind = Annotation) toks then err "no annotations allowed";
    List.iter
      (fun r ->
        let c = List.fold_left (fun n t -> if is r.name t then n + 1 else n) 0 toks in
        if c < r.min_cnt then err ("missing " ^ r.name);
        if c > r.max_cnt then err ("too many " ^ r.name);
        if r.at_start then (match toks with t :: _ when is r.name t -> () | _ -> err ("first item is not " ^ r.name));
        if r.at_end then match rev with t :: _ when is r.name t -> () | _ -> err ("last item is not " ^ r.name))
      table;
    toks

  let tokenize table s start stop = check table (tokens table s start stop)

  let find toks name = List.find (is name) toks
  let find_opt toks name = List.find_opt (is name) toks
  let find_all toks name = List.filter (is name) toks
end

let outer_table =
  Tok.
    [ rule ~at_start:true "hs-descriptor" (eq 1) No_obj t1;
      rule "descriptor-lifetime" (eq 1) No_obj t1;
      rule "descriptor-signing-key-cert" no_args Need_obj t1;
      rule "revision-counter" (eq 1) No_obj t1;
      rule "superencrypted" no_args Need_obj t1;
      rule ~at_end:true "signature" (eq 1) No_obj t1 ]

let superencrypted_table =
  Tok.
    [ rule ~at_start:true "desc-auth-type" (ge 1) No_obj t1;
      rule "desc-auth-ephemeral-key" (ge 1) No_obj t1;
      rule "auth-client" (ge 3) No_obj t1n;
      rule "encrypted" no_args Need_obj t1 ]

let encrypted_table =
  Tok.
    [ rule ~at_start:true ~concat:true "create2-formats" concat_args No_obj t1;
      rule "intro-auth-required" (ge 1) No_obj t01;
      rule "single-onion-service" args No_obj t01;
      rule "flow-control" (ge 2) No_obj t01;
      rule "pow-params" (ge 1) No_obj t0n ]

let intro_point_table =
  Tok.
    [ rule ~at_start:true "introduction-point" (eq 1) No_obj t1;
      rule "onion-key" (ge 2) Obj_ok t1n;
      rule "auth-key" no_args Need_obj t1;
      rule "enc-key" (ge 2) Obj_ok t1;
      rule "enc-key-cert" args Need_obj t1;
      rule "legacy-key" args Need_key_1024 t01;
      rule "legacy-key-cert" args Need_obj t01 ]

(* The body as C tor sees it: a C string, up to its first NUL *)
let c_string s = match String.index_opt s '\000' with Some i -> String.sub s 0 i | None -> s

(* approx_time(): whole seconds *)
let seconds now = int_of_float (Float.floor now)

(* curve25519_public_from_base64: 43 characters, or 44 (decoded into a
   45-byte buffer), for exactly 32 bytes *)
let curve25519_of_b64 k =
  let n = String.length k in
  let v = if n = 43 then c_b64 ~destlen:32 k 0 43 else if n = 44 then c_b64 ~destlen:45 k 0 44 else None in
  match v with Some v when String.length v = 32 -> Some v | _ -> None

(* encrypted_data_length_is_valid: SALT(16) | at least one byte | MAC(32) *)
let encrypted_length_ok n = n > 16 + 32

type outer = {
  signing_key : string; (* the descriptor signing key: the cert's certified key *)
  revision : string; (* INT_8 *)
  superencrypted : string;
  blinded_included : string; (* the cert's signing key, the layers' secret data *)
  signing_cert : Certs.ed_cert;
}

let revision_int8 v =
  let b = Bytes.create 8 in
  Bytes.set_int64_be b 0 v;
  Bytes.unsafe_to_string b

(* desc_sig_is_valid's decoding: exactly 86 characters, C base64, 64 bytes *)
let signature_of_b64 s = if String.length s <> 86 then None else match c_b64 ~destlen:128 s 0 86 with Some v when String.length v = 64 -> Some v | _ -> None

let sig_prefix = "Tor onion service descriptor sig v3"

(* hs_desc_decode_plaintext and desc_decode_plaintext_v3: the size cap,
   the tokens, the version, the lifetime, the signing-key cert (type 8,
   good under its own included key at [now]), the revision counter, the
   superencrypted blob, and the signature over everything up to the first
   "\nsignature " (its newline included). The binding to the computed
   blinded key comes after the whole decode (check_blinded). *)
let decode_outer ~now ~max_size text =
  let text = c_string text in
  let n = String.length text in
  if n >= max_size then Error (Printf.sprintf "descriptor of %d bytes, the limit is %d" n (max_size - 1))
  else
    let toks = Tok.tokenize outer_table text 0 n in
    let arg name = (Tok.find toks name).args.(0) in
    let* () =
      match parse_u64 (arg "hs-descriptor") ~min:0L ~max:0xFFFF_FFFFL with
      | Some 3L -> Ok ()
      | _ -> Error "not a v3 descriptor"
    in
    let* () =
      match parse_u64 (arg "descriptor-lifetime") ~min:0L ~max:0xFFFF_FFFFL with
      | Some v when (Int64.to_int v * 60) land 0xFFFF_FFFF <= 43200 -> Ok ()
      | _ -> Error "bad descriptor-lifetime"
    in
    let* cert =
      match (Tok.find toks "descriptor-signing-key-cert").obj with
      | Some ("ED25519 CERT", b) -> Option.to_result ~none:"unparseable signing key cert" (Certs.parse_ed_opt b)
      | _ -> Error "signing key cert: wrong object"
    in
    let* () = Certs.is_valid ~now:(seconds now) ~typ:8 cert in
    let blinded_included = Option.get cert.signed_with in
    let* revision =
      match parse_u64 (arg "revision-counter") ~min:0L ~max:(-1L) with
      | Some v -> Ok (revision_int8 v)
      | None -> Error "bad revision-counter"
    in
    let* superencrypted =
      match (Tok.find toks "superencrypted").obj with
      | Some ("MESSAGE", b) when encrypted_length_ok (String.length b) -> Ok b
      | _ -> Error "no superencrypted blob"
    in
    let* sig_ = Option.to_result ~none:"bad signature" (signature_of_b64 (arg "signature")) in
    let* sig_start = match find_sub text 0 n "\nsignature " with Some i -> Ok (i + 1) | None -> Error "Malformed signature line" in
    let* () =
      if Crypto.Ed25519.verify_donna ~key:cert.certified ~msg:(sig_prefix ^ String.sub text 0 sig_start) sig_ then Ok ()
      else Error "bad descriptor signature"
    in
    Ok { signing_key = cert.certified; revision; superencrypted; blinded_included; signing_cert = cert }

(* hs_client_decode_descriptor: the signing-key cert must also verify under
   the blinded key computed from the address, not expired at [now]. A
   signature proves nothing under a key of small order: refused here too,
   whatever computed [blinded] *)
let check_blinded ~now ~blinded o =
  match Certs.checksig ~now:(Some (seconds now)) ~key:blinded o.signing_cert with
  | Ok () -> Result.map_error (( ^ ) "blinded key ") (validate_pubkey blinded)
  | Error _ -> Error "signing key not certified by the blinded key"

let guard f = try f () with Tok.Err m -> Error m | Failure m | Invalid_argument m -> Error m | e -> Error (Printexc.to_string e)

(* The outer document alone, for the tests: decoded, then bound to
   [blinded] *)
let parse_outer ?(max_size = max_descriptor_default) ~now ~blinded text =
  guard (fun () ->
      let* o = decode_outer ~now ~max_size text in
      let* () = check_blinded ~now ~blinded o in
      Ok o)

(* One encryption layer (2.5.3): SALT | ENCRYPTED | MAC, the MAC checked
   before anything is decrypted (decrypt_desc_layer) *)
let decrypt_layer ~secret_data ~subcred ~revision ~constant blob =
  let n = String.length blob in
  if not (encrypted_length_ok n) then Error "encrypted layer too short"
  else
    let salt = String.sub blob 0 16 and enc = String.sub blob 16 (n - 48) and tag = String.sub blob (n - 32) 32 in
    let keys = kdf (secret_data ^ subcred ^ revision ^ salt ^ constant) (32 + 16 + 32) in
    let mac_key = String.sub keys 48 32 in
    if not (Crypto.ct_equal (sha3 (int8 32 ^ mac_key ^ int8 16 ^ salt ^ enc)) tag) then Error "MAC mismatch"
    else
      let module C = Mirage_crypto.AES.CTR in
      let key = C.of_secret (String.sub keys 0 32) in
      Ok (C.decrypt ~key ~ctr:(C.ctr_of_octets (String.sub keys 32 16)) enc)

(* The decrypted plaintext ends at its first NUL; an empty one is a
   failure (decrypt_desc_layer) *)
let layer_text p = match c_string p with "" -> None | t -> Some t

(* desc_decode_superencrypted_v3, after decryption: the encrypted blob *)
let decode_middle text =
  let toks = Tok.tokenize superencrypted_table text 0 (String.length text) in
  let* () = if (Tok.find toks "desc-auth-type").args.(0) = "x25519" then Ok () else Error "unknown desc-auth-type" in
  let* _ =
    Option.to_result ~none:"bad desc-auth-ephemeral-key" (curve25519_of_b64 (Tok.find toks "desc-auth-ephemeral-key").args.(0))
  in
  let sized n a = match c_b64_string ~destlen:n a with Some v -> String.length v = n | None -> false in
  let* () =
    if
      List.for_all
        (fun (t : Tok.token) -> sized 8 t.args.(0) && sized 16 t.args.(1) && sized 16 t.args.(2))
        (Tok.find_all toks "auth-client")
    then Ok ()
    else Error "bad auth-client"
  in
  match (Tok.find toks "encrypted").obj with
  | Some ("MESSAGE", b) when encrypted_length_ok (String.length b) -> Ok b
  | _ -> Error "first layer: no encrypted blob"

(* ---- the inner layer: introduction points ---- *)

type intro_point = {
  lspecs : string; (* the link specifiers as published: NSPEC, then each *)
  ip : Ipaddr.V4.t;
  port : int;
  rsa_id : string;
  ed_id : string option;
  onion_key : string; (* the intro point relay's ntor key *)
  auth_key : string; (* KP_hs_ipt_sid *)
  enc_key : string; (* KP_hss_ntor: B of hs-ntor *)
}

type descriptor = {
  intro_points : intro_point list; (* those a client can use, in order *)
  single_onion : bool;
  pow : Hs_pow.params option; (* the v1 proof-of-work parameters, if published (the service may want PoW when busy) *)
  revision : int64; (* revision-counter, unsigned *)
}

(* An introduction point as decode_introduction_point keeps it *)
type decoded_ip = {
  d_raw : string; (* the link specifiers' bytes *)
  d_lspecs : (int * string) list; (* type, body *)
  d_onion_key : string;
  d_auth_key : string;
  d_enc_key : string;
}

(* link_specifier_list_parse (trunnel), which must take every byte: NSPEC,
   then per specifier type, length, body; the known types need their exact
   length (IPv4 6, IPv6 18, legacy ID 20, ed25519 32) *)
let parse_lspecs raw =
  let n = Wire.u8 raw 0 in
  let o = ref 1 and acc = ref [] in
  for _ = 1 to n do
    let t = Wire.u8 raw !o and l = Wire.u8 raw (!o + 1) in
    let v = Wire.sub raw (!o + 2) l in
    (match (t, l) with
    | 0, 6 | 1, 18 | 2, 20 | 3, 32 -> ()
    | (0 | 1 | 2 | 3), _ -> failwith "link specifier of the wrong length"
    | _ -> ());
    (* bound: n link specifiers, n one byte (at most 255), each inside the field read; transient *)
    acc := (t, v) :: !acc;
    o := !o + 2 + l
  done;
  if !o <> String.length raw then failwith "link specifiers: trailing bytes";
  List.rev !acc

(* tor_addr_is_internal (IPv4) or multicast (224/8 only), the addresses a
   client refuses to extend to unless ExtendAllowPrivateAddresses *)
let private_v4 a =
  let top = a lsr 24 in
  top = 10 || top = 0 || top = 127
  || a land 0xffc00000 = 0x64400000
  || a land 0xffff0000 = 0xa9fe0000
  || a land 0xfff00000 = 0xac100000
  || a land 0xffff0000 = 0xc0a80000
  || top = 0xe0

(* What a client needs to use an introduction point
   (hs_get_extend_info_from_lspecs with direct_conn = 0): a non-zero ntor
   onion key, a specifier, the FIRST IPv4 with a non-zero address and port,
   not private, and a legacy ID (the LAST one); the last ed25519 ID if any
   (a zero one counts as none). The others stay decoded and count toward
   the limit of 20 but are never picked (client_get_random_intro). *)
let usable d =
  if d.d_onion_key = String.make 32 '\000' || d.d_lspecs = [] then None
  else
    let v4 = List.find_map (fun (t, v) -> if t = 0 then Some (Wire.u32 v 0, Wire.u16 v 4) else None) d.d_lspecs in
    let last t = List.fold_left (fun acc (t', v) -> if t' = t then Some v else acc) None d.d_lspecs in
    match (v4, last 2) with
    | Some (a, port), Some rsa_id when a <> 0 && port <> 0 && not (private_v4 a) ->
        let ed_id = match last 3 with Some e when e <> String.make 32 '\000' -> Some e | _ -> None in
        Some
          { lspecs = d.d_raw; ip = Ipaddr.V4.of_int32 (Int32.of_int a); port; rsa_id; ed_id; onion_key = d.d_onion_key;
            auth_key = d.d_auth_key; enc_key = d.d_enc_key }
    | _ -> None

(* rsa_ed25519_crosscert_check (torcert.c) of a legacy-key-cert: the whole
   of ED25519_KEY(32) EXPIRATION(4) SIGLEN(1) SIG, the key the descriptor
   signing key, not expired before [not_before], and SIG a PKCS#1 v1.5
   signature by [key] whose first 32 bytes are SHA256(prefix | the first
   36 bytes) *)
let crosscert_ok ~(key : Tok.rsa) ~signing_key ~not_before cc =
  String.length cc >= 37
  && String.length cc = 37 + Wire.u8 cc 36
  && Crypto.ct_equal (String.sub cc 0 32) signing_key
  && Wire.u32 cc 32 * 3600 >= not_before
  &&
  match Mirage_crypto_pk.Rsa.pub ~e:(Crypto.z_of_be key.e) ~n:(Crypto.z_of_be key.n) with
  | Error _ -> false
  | Ok k ->
      Crypto.Rsa.verify { Crypto.Rsa.key = k; der = "" }
        ~digest:(Crypto.sha256 (Certs.crosscert_prefix ^ String.sub cc 0 36))
        (String.sub cc 37 (String.length cc - 37))

(* decode_introduction_point: the section's own tokens (any failure skips
   this introduction point), the link specifiers, the last ntor onion-key
   (a bad one fails), the auth-key cert (type 9, good under its included
   key at [now], then under the descriptor signing key), the ntor enc-key,
   the enc-key-cert (type 11, the same two checks; the key it certifies is
   compared with nothing, as in C), and a legacy key if present *)
let decode_intro_point ~now ~signing_key section =
  let toks = Tok.tokenize intro_point_table section 0 (String.length section) in
  let fail m = failwith m in
  let raw =
    let a = (Tok.find toks "introduction-point").args.(0) in
    match c_b64 ~destlen:(String.length a) a 0 (String.length a) with Some r -> r | None -> fail "link specifiers: base64"
  in
  let d_lspecs = parse_lspecs raw in
  let d_onion_key =
    match
      List.fold_left
        (fun acc (t : Tok.token) ->
          if t.args.(0) = "ntor" then
            match curve25519_of_b64 t.args.(1) with Some k -> Some k | None -> fail "bad ntor onion-key"
          else acc)
        None (Tok.find_all toks "onion-key")
    with
    | Some k -> k
    | None -> fail "no ntor onion-key"
  in
  let cert name typ =
    match (Tok.find toks name).obj with
    | Some ("ED25519 CERT", b) -> (
        match Certs.parse_ed_opt b with
        | None -> fail (name ^ ": unparseable")
        | Some c -> (
            match Certs.is_valid ~now:(seconds now) ~typ c with
            | Error e -> fail (name ^ ": " ^ e)
            | Ok () -> (
                match Certs.checksig ~now:None ~key:signing_key c with Ok () -> c | Error e -> fail (name ^ ": " ^ e))))
    | _ -> fail (name ^ ": wrong object")
  in
  let d_auth_key = (cert "auth-key" 9).certified in
  let d_enc_key =
    let t = Tok.find toks "enc-key" in
    if t.args.(0) <> "ntor" then fail "enc-key not ntor"
    else match curve25519_of_b64 t.args.(1) with Some k -> k | None -> fail "bad enc-key"
  in
  ignore (cert "enc-key-cert" 11);
  (match Tok.find_opt toks "legacy-key" with
  | None -> ()
  | Some { Tok.key = Some key; _ } ->
      if key.e <> "\001\000\001" then fail "legacy-key: exponent";
      (match Tok.find_opt toks "legacy-key-cert" with
      | Some { Tok.obj = Some ("CROSSCERT", cc); _ } ->
          if not (crosscert_ok ~key ~signing_key ~not_before:(seconds now - (54 * 3600)) cc) then fail "legacy-key-cert"
      | _ -> fail "legacy-key-cert")
  | Some _ -> fail "legacy-key");
  { d_raw = raw; d_lspecs; d_onion_key; d_auth_key; d_enc_key }

(* parse_iso_time_nospace: "%u-%2u-%2uT%2u:%2u:%2u" (tor_sscanf: digits
   only, the 2-wide fields one or two digits) and nothing after; year
   1970 to INT32_MAX - 1, month 1-12, day 1-31 (timegm normalises the rest),
   hour <= 23, minute <= 59, second <= 60 *)
(* days since 1970-01-01 of the first of [m] in [y], proleptic Gregorian *)
let days_from_civil y m d =
  let y = if m <= 2 then y - 1 else y in
  let era = (if y >= 0 then y else y - 399) / 400 in
  let yoe = y - (era * 400) in
  let doy = ((153 * ((m + 9) mod 12)) + 2) / 5 + d - 1 in
  (era * 146097) + (yoe * 365) + (yoe / 4) - (yoe / 100) + doy - 719468

(* The time as seconds since the epoch, as glibc's timegm, which tor_timegm
   calls, normalises it: linearly (31 Feb is 3 March, second 60 the next
   minute) *)
let iso_time_nospace s =
  let n = String.length s and i = ref 0 in
  let num width =
    let start = !i and v = ref 0 in
    while !i < n && !i - start < width && s.[!i] >= '0' && s.[!i] <= '9' && !v < 1_000_000_000_000 do
      v := (!v * 10) + Char.code s.[!i] - 48;
      incr i
    done;
    if !i = start then None else if !i < n && s.[!i] >= '0' && s.[!i] <= '9' && !i - start < width then None else Some !v
  in
  let lit c = if !i < n && s.[!i] = c then (incr i; true) else false in
  match num 9999 with
  | Some y when lit '-' -> (
      match num 2 with
      | Some mo when lit '-' -> (
          match num 2 with
          | Some d when lit 'T' -> (
              match num 2 with
              | Some h when lit ':' -> (
                  match num 2 with
                  | Some mi when lit ':' -> (
                      match num 2 with
                      | Some sec ->
                          if
                            !i = n && y >= 1970 && y < 0x7fff_ffff && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h <= 23
                            && mi <= 59 && sec <= 60
                          then Some (float_of_int ((((days_from_civil y mo 1 + d - 1) * 24 + h) * 60 + mi) * 60 + sec))
                          else None
                      | None -> None)
                  | _ -> None)
              | _ -> None)
          | _ -> None)
      | _ -> None)
  | _ -> None

let iso_time_nospace_ok s = Option.is_some (iso_time_nospace s)

(* decode_pow_params: entries other than v1 are skipped; one v1 at most,
   with a 32-byte seed, an effort (uint32) and an expiration time. Returns
   the v1 entry's parameters, if there is one. *)
let pow_params toks =
  List.fold_left
    (fun acc (t : Tok.token) ->
      let* found = acc in
      if t.args.(0) <> "v1" then Ok found
      else if found <> None then Error "duplicate v1 pow-params"
      else if Array.length t.args < 4 then Error "pow-params v1: too few arguments"
      else
        match c_b64_string ~destlen:32 t.args.(1) with
        | Some seed when String.length seed = 32 -> (
            match parse_u64 t.args.(2) ~min:0L ~max:0xFFFF_FFFFL with
            | None -> Error "pow-params v1: bad effort"
            | Some e -> (
                match iso_time_nospace t.args.(3) with
                | None -> Error "pow-params v1: bad expiration"
                | Some expiration -> Ok (Some { Hs_pow.seed; suggested_effort = Int64.to_int e; expiration })))
        | _ -> Error "pow-params v1: bad seed")
    (Ok None) toks

(* congestion_control_validate_sendme_increment: not 0, and within one of
   the consensus's cc_sendme_inc *)
let sendme_inc_ok ~cc_sendme_inc v = v <> 0 && v <= cc_sendme_inc + 1 && v >= cc_sendme_inc - 1

(* HS_CONFIG_V3_MAX_INTRO_POINTS *)
let max_intro_points = 20

(* The sections, as decode_intro_points splits them: at each
   "\nintroduction-point " (LF, the keyword, one space), the text before
   the first ignored, "introduction-point " put back in front of each *)
let sections text =
  let sep = "\nintroduction-point " in
  let n = String.length text and m = String.length sep in
  let rec go acc i =
    match find_sub text i n sep with
    | None -> List.rev ((i, n) :: acc)
    | Some j -> go ((i, j) :: acc) (j + m)
  in
  match go [] 0 with
  | [] | [ _ ] -> []
  | _ :: chunks -> List.map (fun (i, j) -> "introduction-point " ^ String.sub text i (j - i)) chunks

(* desc_decode_encrypted_v3, after decryption: the first pass over the
   whole plaintext (its failures, and those of the fields, fail the
   descriptor), then each introduction point (its failures skip it); more
   than 20 decoded fails the descriptor. Returns the descriptor (with the
   introduction points a client can use) and the number decoded. *)
let decode_inner ~now ~signing_key ~sendme_inc text =
  let toks = Tok.tokenize encrypted_table text 0 (String.length text) in
  let* () =
    (* bound: the fields of one create2-formats argument, inside a 128 KB descriptor; transient *)
    let pieces = String.split_on_char ' ' (Tok.find toks "create2-formats").args.(0) in
    if List.exists (fun p -> parse_int p ~min:1 ~max:0xffff = Some 2) pieces then Ok ()
    else Error "create2-formats without ntor"
  in
  let* () =
    match Tok.find_opt toks "intro-auth-required" with
    | Some t when not (String.starts_with ~prefix:"ed25519" t.args.(0)) -> Error "unknown intro-auth-required"
    | _ -> Ok ()
  in
  let single_onion = Tok.find_opt toks "single-onion-service" <> None in
  let* () =
    match Tok.find_opt toks "flow-control" with
    | None -> Ok ()
    | Some t -> (
        match parse_int t.args.(1) ~min:0 ~max:255 with
        | Some v when sendme_inc_ok ~cc_sendme_inc:sendme_inc v -> Ok ()
        | _ -> Error "bad flow-control")
  in
  let* pow = pow_params (Tok.find_all toks "pow-params") in
  let rec decode acc n = function
    | [] -> Ok (List.rev acc, n)
    | s :: rest -> (
        match try Some (decode_intro_point ~now ~signing_key s) with _ -> None with
        | None -> decode acc n rest
        | Some d -> if n + 1 > max_intro_points then Error "more than 20 introduction points" else decode (d :: acc) (n + 1) rest)
  in
  let* ips, n = decode [] 0 (sections text) in
  Ok ({ intro_points = List.filter_map usable ips; single_onion; pow; revision = 0L }, n)

(* The inner layer alone, for the tests *)
let parse_inner ?(sendme_inc = 31) ~now ~signing_key text =
  guard (fun () -> Result.map fst (decode_inner ~now ~signing_key ~sendme_inc text))

(* hs_desc_decode_descriptor's NEED_CLIENT_AUTH: the inner layer does not
   decrypt with the blinded key alone (or decrypts to nothing). C tor
   stores such a descriptor and tries no other HSDir. *)
let need_client_auth = "the service requires client authorization (not supported)"

(* A whole descriptor for the service with identity [pubkey], as C tor's
   client decodes one (hs_client_decode_descriptor): the outer document,
   both layers (their secret data is the blinded key the signing-key cert
   includes, the subcredential is from [blinded], the key computed from
   the address), and then the cert checked under [blinded]. [max_size]
   and [sendme_inc]: the consensus parameters HSV3MaxDescriptorSize and
   cc_sendme_inc. Never raises. *)
let decode_descriptor ?(max_size = max_descriptor_default) ?(sendme_inc = 31) ~now ~pubkey ~blinded text =
  guard (fun () ->
      let subcred = subcredential ~pubkey ~blinded in
      let* o = decode_outer ~now ~max_size text in
      let secret_data = o.blinded_included in
      let* l1 =
        decrypt_layer ~secret_data ~subcred ~revision:o.revision ~constant:"hsdir-superencrypted-data" o.superencrypted
        |> Result.map_error (fun e -> "first layer: " ^ e)
      in
      let* l1 = Option.to_result ~none:"first layer: empty" (layer_text l1) in
      let* enc = decode_middle l1 in
      match
        Result.to_option (decrypt_layer ~secret_data ~subcred ~revision:o.revision ~constant:"hsdir-encrypted-data" enc)
        |> Fun.flip Option.bind layer_text
      with
      | None ->
          (* C returns NEED_CLIENT_AUTH before it checks the cert under
             the computed blinded key, and then asks no other HSDir. The
             subcredential is public to whoever knows the address, so an
             HSDir could forge such a descriptor under a blinded key of
             its own and stop the fetch: here that key is checked first,
             and a forgery fails as any bad descriptor does (the next
             HSDir is asked). This never refuses what C accepts. *)
          let* () = check_blinded ~now ~blinded o in
          Error need_client_auth
      | Some l2 ->
          let* d, n = decode_inner ~now ~signing_key:o.signing_key ~sendme_inc l2 in
          let* () = check_blinded ~now ~blinded o in
          Ok ({ d with revision = Bytes.get_int64_be (Bytes.unsafe_of_string o.revision) 0 }, n))

let decrypt_descriptor ?max_size ?sendme_inc ~now ~pubkey ~blinded text =
  Result.map fst (decode_descriptor ?max_size ?sendme_inc ~now ~pubkey ~blinded text)

(* ---- Introduction and rendezvous (rend-spec-v3 3.2, 3.3, 4) ---- *)

let protoid = "tor-hs-ntor-curve25519-sha3-256-1"
let t_hsenc = protoid ^ ":hs_key_extract"
let t_hsverify = protoid ^ ":hs_verify"
let t_hsmac = protoid ^ ":hs_mac"
let m_hsexpand = protoid ^ ":hs_key_expand"
let introduce1_min_size = 246 (* HS_CELL_INTRODUCE1_MIN_SIZE: header and plaintext *)

type intro_state = { x : Mirage_crypto_ec.X25519.secret; xpub : string; auth : string; b : string }

let dh x p =
  match Mirage_crypto_ec.X25519.key_exchange x p with
  | Ok s -> Ok s
  | Error e -> Error (Fmt.str "bad curve25519 key (%a)" Mirage_crypto_ec.pp_error e)

(* The rendezvous point as link specifiers, for the service to extend to *)
let lspecs_of ~ip ~port ~rsa_id ~ed_id =
  let specs =
    [ "\000\006" ^ Ipaddr.V4.to_octets ip ^ Wire.be16 port; "\002\020" ^ rsa_id ]
    @ match ed_id with Some e -> [ "\003\032" ^ e ] | None -> []
  in
  Wire.be8 (List.length specs) ^ String.concat "" specs

(* The INTRODUCE1 body for [ip]: the client's half of hs-ntor; inside, the
   rendezvous cookie and the rendezvous point (its ntor key, its link
   specifiers). ENCRYPTED_DATA is AES-256-CTR with a zero IV, the MAC covers
   the cell from LEGACY_KEY_ID to the end of ENCRYPTED_DATA, and the
   plaintext is padded with zeros so that header and plaintext come to 246
   bytes, all as C tor (hs_cell.c). With [pow], the plaintext's extensions
   (after the cookie) are the proof of work, as C builds them when it sends
   no congestion-control request: one extension, type 2, 41 bytes. [x] is
   for the tests. *)
let introduce1 ?x ?pow ~subcred (ip : intro_point) ~cookie ~rp_onion_key ~rp_lspecs () =
  let x, xpub =
    match x with
    | Some s -> (
        match Mirage_crypto_ec.X25519.secret_of_octets s with Ok kp -> kp | Error _ -> invalid_arg "introduce1: x")
    | None -> Mirage_crypto_ec.X25519.gen_key ()
  in
  let* bx = dh x ip.enc_key in
  let secret = String.concat "" [ bx; ip.auth_key; xpub; ip.enc_key; protoid ] in
  let keys = kdf (secret ^ t_hsenc ^ m_hsexpand ^ subcred) 64 in
  let enc_key = String.sub keys 0 32 and mac_key = String.sub keys 32 32 in
  let header = String.concat "" [ String.make 20 '\000'; "\002"; Wire.be16 32; ip.auth_key; "\000" ] in
  let extensions = match pow with None -> "\000" | Some p -> "\001" ^ Hs_pow.extension p in
  let plain = String.concat "" [ cookie; extensions; "\001"; Wire.be16 32; rp_onion_key; rp_lspecs ] in
  let pad = introduce1_min_size - String.length header - String.length plain in
  (* bound: pad bytes up to introduce1_min_size (246): one cell; transient *)
  let plain = if pad > 0 then plain ^ String.make pad '\000' else plain in
  let module C = Mirage_crypto.AES.CTR in
  let encrypted =
    C.encrypt ~key:(C.of_secret enc_key) ~ctr:(C.ctr_of_octets (String.make 16 '\000')) plain
  in
  let tag = mac ~key:mac_key (header ^ xpub ^ encrypted) in
  Ok ({ x; xpub; auth = ip.auth_key; b = ip.enc_key }, header ^ xpub ^ encrypted ^ tag)

(* RENDEZVOUS2 = SERVER_PK Y | AUTH: checks AUTH, then the keys of the hop
   to the service: SHA3-256 digests and AES-256 (4.2.1, 5). *)
let rendezvous2 st body =
  if String.length body < 64 then Error "RENDEZVOUS2 too short"
  else
    let y = String.sub body 0 32 and auth = String.sub body 32 32 in
    let* yx = dh st.x y in
    let* bx = dh st.x st.b in
    let rend = String.concat "" [ yx; bx; st.auth; st.b; st.xpub; y; protoid ] in
    let seed = mac ~key:rend t_hsenc and verify = mac ~key:rend t_hsverify in
    let auth_input = String.concat "" [ verify; st.auth; st.b; y; st.xpub; protoid; "Server" ] in
    if not (Crypto.ct_equal (mac ~key:auth_input t_hsmac) auth) then Error "RENDEZVOUS2: AUTH mismatch"
    else
      let k = kdf (seed ^ m_hsexpand) 128 in
      Ok
        (Crypto.layer_of_hs_keys ~df:(String.sub k 0 32) ~db:(String.sub k 32 32) ~kf:(String.sub k 64 32)
           ~kb:(String.sub k 96 32))

(* For the tests: the keys hs-ntor derives on the client side. *)
let test_intro_keys ~x ~auth ~b ~subcred =
  match Mirage_crypto_ec.X25519.secret_of_octets x with
  | Error _ -> invalid_arg "test_intro_keys"
  | Ok (x, xpub) ->
      let* bx = dh x b in
      let keys = kdf (String.concat "" [ bx; auth; xpub; b; protoid ] ^ t_hsenc ^ m_hsexpand ^ subcred) 64 in
      Ok (xpub, String.sub keys 0 32, String.sub keys 32 32)

let test_rend ~x ~auth ~b ~y =
  match Mirage_crypto_ec.X25519.secret_of_octets x with
  | Error _ -> invalid_arg "test_rend"
  | Ok (x, xpub) ->
      let* yx = dh x y in
      let* bx = dh x b in
      let rend = String.concat "" [ yx; bx; auth; b; xpub; y; protoid ] in
      let verify = mac ~key:rend t_hsverify in
      let auth_input = String.concat "" [ verify; auth; b; y; xpub; protoid; "Server" ] in
      Ok (mac ~key:rend t_hsenc, mac ~key:auth_input t_hsmac)
