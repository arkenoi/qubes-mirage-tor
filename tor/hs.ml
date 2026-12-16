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

(* A' = h A, the clamped h as an unreduced scalar, as C tor's ref10 does *)
let blind_public ~param pubkey =
  match Point.decode pubkey with
  | None -> None
  | Some a -> Some (Point.encode (Point.mul (Z.of_bits (clamp param)) a))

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
   Refused: another version, a bad checksum, a key that is no point, or a
   key with a torsion component (l A must be the identity: otherwise one
   service would have several addresses). *)
let parse_address host =
  let h = String.lowercase_ascii host in
  let h = if String.ends_with ~suffix:"." h then String.sub h 0 (String.length h - 1) else h in
  match List.rev (String.split_on_char '.' h) with
  | "onion" :: label :: _ when String.length label = 56 -> (
      match base32_decode label with
      | Some raw when String.length raw = 35 ->
          let pubkey = String.sub raw 0 32 and cks = String.sub raw 32 2 in
          if raw.[34] <> '\003' then Error "unsupported onion address version"
          else if not (Crypto.ct_equal cks (String.sub (sha3 (".onion checksum" ^ pubkey ^ "\003")) 0 2)) then
            Error "bad onion address checksum"
          else (
            match Point.decode pubkey with
            | None -> Error "onion address key is not a curve point"
            | Some a when not (Point.is_zero (Point.mul Point.order a)) -> Error "onion address key has a torsion component"
            | Some _ -> Ok pubkey)
      | _ -> Error "bad onion address")
  | "onion" :: _ -> Error "not a v3 onion address (56 characters)"
  | _ -> Error "not an onion address"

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
          chosen := r :: !chosen;
          incr added
        end;
        i := (!i + 1) mod n;
        if !i = start then stop := true
      done
    done;
  List.rev !chosen

(* ---- Descriptors (rend-spec-v3 2.4, 2.5) ---- *)

let max_descriptor = 64 * 1024 (* HSDirs keep up to 50 KB *)

(* A document as items: keyword, arguments, and the object that follows it
   (type, bytes), if any. *)
type item = { kw : string; args : string list; obj : (string * string) option }

let items text =
  let rec go acc n = function
    | [] -> List.rev acc
    | l :: rest ->
        if n > 4000 then failwith "too many lines";
        let l = if String.ends_with ~suffix:"\r" l then String.sub l 0 (String.length l - 1) else l in
        (match List.filter (( <> ) "") (String.split_on_char ' ' l) with
        | [] -> go acc (n + 1) rest
        | kw :: args -> (
            match rest with
            | b :: _ when Wire.starts_with ~prefix:"-----BEGIN " b ->
                let typ =
                  let t = String.sub b 11 (String.length b - 11) in
                  match String.index_opt t '-' with Some i -> String.sub t 0 i | None -> t
                in
                let body, rest = Netdoc.pem_body rest in
                go ({ kw; args; obj = Some (typ, body) } :: acc) (n + 1) rest
            | _ -> go ({ kw; args; obj = None } :: acc) (n + 1) rest))
  in
  go [] 0 (String.split_on_char '\n' text)

let ( let* ) = Result.bind

let one its kw =
  match List.filter (fun i -> i.kw = kw) its with
  | [ i ] -> Ok i
  | [] -> Error ("no " ^ kw)
  | _ -> Error (kw ^ " more than once")

type outer = { signing_key : string; revision : string (* INT_8 *); superencrypted : string }

let revision_int8 s =
  if s = "" || String.length s > 20 || not (String.for_all (fun c -> c >= '0' && c <= '9') s) then
    failwith "bad revision-counter";
  let b = Bytes.create 8 in
  Bytes.set_int64_be b 0 (Int64.of_string ("0u" ^ s));
  Bytes.unsafe_to_string b

(* The outer document: its signing key certified by [blinded], its
   signature good, before anything inside is looked at. *)
let parse_outer ~now ~blinded text =
  try
    let its = items text in
    let* () = match its with { kw = "hs-descriptor"; args = [ "3" ]; _ } :: _ -> Ok () | _ -> Error "not a v3 descriptor" in
    let* cert_i = one its "descriptor-signing-key-cert" in
    let* rc = one its "revision-counter" in
    let* se = one its "superencrypted" in
    let* sg = one its "signature" in
    let* cert = match cert_i.obj with Some ("ED25519 CERT", b) -> Ok (Certs.parse_ed b) | _ -> Error "no signing key cert" in
    let* () =
      if cert.cert_type <> 8 then Error "signing key cert of the wrong type"
      else if cert.signed_with <> Some blinded then Error "signing key not certified by the blinded key"
      else Certs.check_ed ~now ~key:blinded cert
    in
    let signing_key = cert.certified in
    let* sig_end = match Netdoc.find_after text ~from:0 "\nsignature " with Some i -> Ok i | None -> Error "no signature" in
    (* everything up to and including the newline before "signature" *)
    let signed = String.sub text 0 (sig_end - String.length "signature ") in
    let* sig_ = match sg.args with [ s ] -> Ok (b64 s) | _ -> Error "bad signature line" in
    let* () =
      if Crypto.Ed25519.verify ~key:signing_key ~msg:("Tor onion service descriptor sig v3" ^ signed) sig_ then Ok ()
      else Error "bad descriptor signature"
    in
    let* revision = match rc.args with [ r ] -> Ok (revision_int8 r) | _ -> Error "bad revision-counter" in
    let* superencrypted = match se.obj with Some ("MESSAGE", b) -> Ok b | _ -> Error "no superencrypted blob" in
    Ok { signing_key; revision; superencrypted }
  with Failure m | Invalid_argument m -> Error m

(* One encryption layer (2.5.3): SALT | ENCRYPTED | MAC, the MAC checked
   before anything is decrypted. *)
let decrypt_layer ~secret_data ~subcred ~revision ~constant blob =
  let n = String.length blob in
  if n < 16 + 32 then Error "encrypted layer too short"
  else
    let salt = String.sub blob 0 16 and enc = String.sub blob 16 (n - 48) and tag = String.sub blob (n - 32) 32 in
    let keys = kdf (secret_data ^ subcred ^ revision ^ salt ^ constant) (32 + 16 + 32) in
    let mac_key = String.sub keys 48 32 in
    if not (Crypto.ct_equal (sha3 (int8 32 ^ mac_key ^ int8 16 ^ salt ^ enc)) tag) then Error "MAC mismatch"
    else
      let module C = Mirage_crypto.AES.CTR in
      let key = C.of_secret (String.sub keys 0 32) in
      Ok (C.decrypt ~key ~ctr:(C.ctr_of_octets (String.sub keys 32 16)) enc)

let strip_nul s =
  let n = ref (String.length s) in
  while !n > 0 && s.[!n - 1] = '\000' do decr n done;
  String.sub s 0 !n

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
  intro_points : intro_point list;
  single_onion : bool;
  pow : bool; (* proof-of-work parameters published: the service may want PoW when busy *)
  revision : int64; (* revision-counter, unsigned *)
}

(* Link specifiers (tor-spec 5.1.2): an IPv4 address and an RSA identity
   are required (rend-spec-v3 0.4); unknown types are kept as they are. *)
let parse_lspecs raw =
  let n = Wire.u8 raw 0 in
  let o = ref 1 and ip = ref None and rsa = ref None and ed = ref None in
  for _ = 1 to n do
    let t = Wire.u8 raw !o and l = Wire.u8 raw (!o + 1) in
    let v = Wire.sub raw (!o + 2) l in
    (match (t, l) with
    | 0, 6 -> ip := Some (Ipaddr.V4.of_octets_exn (String.sub v 0 4), Wire.u16 v 4)
    | 2, 20 -> rsa := Some v
    | 3, 32 -> ed := Some v
    | _ -> ());
    o := !o + 2 + l
  done;
  if !o <> String.length raw then failwith "link specifiers: trailing bytes";
  match (!ip, !rsa) with
  | Some (ip, port), Some rsa_id -> (ip, port, rsa_id, !ed)
  | _ -> failwith "link specifiers without an IPv4 address or RSA identity"

(* A curve25519 key as curve25519_public_from_base64: 43 characters, or 44
   with the padding, for 32 bytes *)
let key32 k =
  let n = String.length k in
  if not (n = 43 || (n = 44 && k.[43] = '=')) then failwith "bad ntor key";
  let v = b64 k in
  if String.length v <> 32 then failwith "bad ntor key" else v

(* The intro point's keys as C tor's token table (hs_descriptor.c
   hs_desc_intro_point_v3_token_table): "onion-key" T1N and "enc-key" T1,
   both GE(2), so further arguments are accepted. Of the onion keys the last
   "ntor" one is used and a bad "ntor" key drops the introduction point
   (set_intro_point_onion_key); the one enc-key must be "ntor". *)
let onion_key_of (its : item list) =
  if its = [] || List.exists (fun i -> List.length i.args < 2) its then None
  else List.fold_left (fun acc i -> match i.args with "ntor" :: k :: _ -> Some (key32 k) | _ -> acc) None its

let enc_key_of (its : item list) =
  match its with [ { args = "ntor" :: k :: _; _ } ] -> Some (key32 k) | _ -> None

(* The second layer's plaintext: the introduction points. *)
let parse_inner ~now ~signing_key text =
  try
    let its = items text in
    let single_onion = List.exists (fun i -> i.kw = "single-onion-service") its in
    let pow = List.exists (fun i -> i.kw = "pow-params") its in
    (* split at each introduction-point *)
    let rec groups acc cur = function
      | [] -> List.rev (match cur with Some g -> List.rev g :: acc | None -> acc)
      | i :: rest when i.kw = "introduction-point" ->
          groups (match cur with Some g -> List.rev g :: acc | None -> acc) (Some [ i ]) rest
      | i :: rest -> groups acc (match cur with Some g -> Some (i :: g) | None -> None) rest
    in
    let intro g =
      match g with
      | { kw = "introduction-point"; args = [ ls ]; _ } :: rest ->
          let lspecs = b64 ls in
          let ip, port, rsa_id, ed_id = parse_lspecs lspecs in
          let find kw = List.filter (fun i -> i.kw = kw) rest in
          let onion_key = onion_key_of (find "onion-key") in
          let enc_key = enc_key_of (find "enc-key") in
          let auth_key =
            match find "auth-key" with
            | [ { obj = Some ("ED25519 CERT", b); _ } ] ->
                let c = Certs.parse_ed b in
                if c.cert_type <> 9 || c.signed_with <> Some signing_key then None
                else (match Certs.check_ed ~now ~key:signing_key c with Ok () -> Some c.certified | Error _ -> None)
            | _ -> None
          in
          (match (onion_key, enc_key, auth_key) with
          | Some ok, Some ek, Some ak when String.length ok = 32 && String.length ek = 32 ->
              Some { lspecs; ip; port; rsa_id; ed_id; onion_key = ok; auth_key = ak; enc_key = ek }
          | _ -> None)
      | _ -> None
    in
    let gs = groups [] None its in
    if List.length gs > 20 then Error "more than 20 introduction points"
    else
      let ips = List.filter_map (fun g -> try intro g with Failure _ | Invalid_argument _ -> None) gs in
      Ok { intro_points = ips; single_onion; pow; revision = 0L }
  with Failure m | Invalid_argument m -> Error m

(* A whole descriptor for the service with identity [pubkey]: outer
   signature, then the two layers (no client authorization: the second
   layer's secret is the blinded key alone). *)
let decrypt_descriptor ~now ~pubkey ~blinded text =
  let subcred = subcredential ~pubkey ~blinded in
  let* o = parse_outer ~now ~blinded text in
  let* l1 =
    decrypt_layer ~secret_data:blinded ~subcred ~revision:o.revision ~constant:"hsdir-superencrypted-data"
      o.superencrypted
    |> Result.map_error (fun e -> "first layer: " ^ e)
  in
  let* l1_items = try Ok (items (strip_nul l1)) with Failure m | Invalid_argument m -> Error m in
  let* enc =
    match one l1_items "encrypted" with
    | Ok { obj = Some ("MESSAGE", b); _ } -> Ok b
    | _ -> Error "first layer: no encrypted blob"
  in
  let* l2 =
    decrypt_layer ~secret_data:blinded ~subcred ~revision:o.revision ~constant:"hsdir-encrypted-data" enc
    |> Result.map_error (fun _ -> "the service requires client authorization (not supported)")
  in
  parse_inner ~now ~signing_key:o.signing_key (strip_nul l2)
  |> Result.map (fun d -> { d with revision = Bytes.get_int64_be (Bytes.unsafe_of_string o.revision) 0 })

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
   bytes, all as C tor (hs_cell.c). [x] is for the tests. *)
let introduce1 ?x ~subcred (ip : intro_point) ~cookie ~rp_onion_key ~rp_lspecs () =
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
  let plain = String.concat "" [ cookie; "\000"; "\001"; Wire.be16 32; rp_onion_key; rp_lspecs ] in
  let pad = introduce1_min_size - String.length header - String.length plain in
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
