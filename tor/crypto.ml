(* Cryptographic building blocks: relay-cell layer crypto, KDFs, ntor,
   CREATE_FAST, RSA (Tor-style raw PKCS#1 v1.5 signatures), Ed25519. *)

module SHA1 = Digestif.SHA1
module SHA256 = Digestif.SHA256

let sha1 s = SHA1.(to_raw_string (digest_string s))
let sha256 s = SHA256.(to_raw_string (digest_string s))
let hmac_sha256 ~key msg = SHA256.(to_raw_string (hmac_string ~key msg))
let ct_equal a b = Eqaf.equal a b

(* ---- AES-128-CTR keystream with byte granularity ---- *)
module Ctr = struct
  module AES = Mirage_crypto.AES.CTR

  type t = {
    key : AES.key;
    mutable ctr : AES.ctr;
    mutable buf : string;  (* unused keystream *)
    mutable pos : int;
  }

  let create key_bytes =
    { key = AES.of_secret key_bytes; ctr = AES.ctr_of_octets (String.make 16 '\000');
      buf = ""; pos = 0 }

  let blocks = 32 (* 512 bytes of keystream per refill *)

  let keystream t n =
    let out = Buffer.create n in
    let need = ref n in
    while !need > 0 do
      if t.pos >= String.length t.buf then begin
        t.buf <- AES.stream ~key:t.key ~ctr:t.ctr (16 * blocks);
        t.ctr <- AES.add_ctr t.ctr (Int64.of_int blocks);
        t.pos <- 0
      end;
      let take = min !need (String.length t.buf - t.pos) in
      Buffer.add_substring out t.buf t.pos take;
      t.pos <- t.pos + take;
      need := !need - take
    done;
    Buffer.contents out

  let crypt t s = Wire.xor s (keystream t (String.length s))
end

(* ---- One hop's relay-cell crypto state (tor1 relay cell encryption) ---- *)
type layer = {
  fwd : Ctr.t;
  bwd : Ctr.t;
  mutable fdig : SHA1.ctx;
  mutable bdig : SHA1.ctx;
}

let layer_of_keys ~df ~db ~kf ~kb =
  { fwd = Ctr.create kf; bwd = Ctr.create kb;
    fdig = SHA1.feed_string SHA1.empty df; bdig = SHA1.feed_string SHA1.empty db }

let zero_digest_field s =
  String.concat "" [ String.sub s 0 5; "\000\000\000\000"; String.sub s 9 (String.length s - 9) ]

(* Seal a plaintext relay body for hop [target] (index into [layers], 0=first).
   Returns (wire_body, full 20-byte rolling digest after this cell). *)
let seal layers target plain =
  let l = layers.(target) in
  l.fdig <- SHA1.feed_string l.fdig plain;
  let d = SHA1.(to_raw_string (get l.fdig)) in
  let b = Bytes.of_string plain in
  Bytes.blit_string d 0 b 5 4;
  let s = ref (Bytes.unsafe_to_string b) in
  for i = target downto 0 do
    s := Ctr.crypt layers.(i).fwd !s
  done;
  (!s, d)

(* Peel backward layers until a hop recognises the cell.
   Returns Some (hop_index, plaintext, rolling digest) or None. *)
let unseal layers body =
  let n = Array.length layers in
  let rec go i s =
    if i >= n then None
    else
      let l = layers.(i) in
      let s = Ctr.crypt l.bwd s in
      if Wire.u16 s 1 = 0 then begin
        let cand = SHA1.feed_string l.bdig (zero_digest_field s) in
        let d = SHA1.(to_raw_string (get cand)) in
        if String.sub d 0 4 = String.sub s 5 4 then begin
          l.bdig <- cand;
          Some (i, s, d)
        end
        else go (i + 1) s
      end
      else go (i + 1) s
  in
  go 0 body

(* ---- KDFs ---- *)

(* KDF-TOR: SHA1(K0|00) | SHA1(K0|01) | ... *)
let kdf_tor k0 n =
  let b = Buffer.create n in
  let i = ref 0 in
  while Buffer.length b < n do
    Buffer.add_string b (sha1 (k0 ^ Wire.be8 !i));
    incr i
  done;
  Buffer.sub b 0 n

(* KDF-RFC5869 expand step with PRK = key_seed, info = m_expand *)
let hkdf_expand ~prk ~info n =
  let b = Buffer.create n in
  let prev = ref "" in
  let i = ref 1 in
  while Buffer.length b < n do
    prev := hmac_sha256 ~key:prk (!prev ^ info ^ Wire.be8 !i);
    Buffer.add_string b !prev;
    incr i
  done;
  Buffer.sub b 0 n

(* ---- CREATE_FAST (create-created-cells.md#create_fast) ---- *)
module Fast = struct
  let client () = Wire.random 20

  let finish ~x reply =
    let y = Wire.sub reply 0 20 and kh = Wire.sub reply 20 20 in
    let k = kdf_tor (x ^ y) (20 + 20 + 20 + 16 + 16) in
    if not (ct_equal (String.sub k 0 20) kh) then Error "CREATE_FAST: KH mismatch"
    else
      Ok (layer_of_keys ~df:(String.sub k 20 20) ~db:(String.sub k 40 20)
            ~kf:(String.sub k 60 16) ~kb:(String.sub k 76 16))
end

(* ---- ntor (create-created-cells.md#ntor) ---- *)
module Ntor = struct
  let protoid = "ntor-curve25519-sha256-1"
  let t_mac = protoid ^ ":mac"
  let t_key = protoid ^ ":key_extract"
  let t_verify = protoid ^ ":verify"
  let m_expand = protoid ^ ":key_expand"

  type state = { x : Mirage_crypto_ec.X25519.secret; xpub : string; id : string; b : string }

  (* [id] = SHA1(DER(KP_relayid_rsa)), [b] = KP_ntor *)
  let client ~id ~b =
    if String.length id <> 20 || String.length b <> 32 then invalid_arg "Ntor.client";
    let x, xpub = Mirage_crypto_ec.X25519.gen_key () in
    ({ x; xpub; id; b }, id ^ b ^ xpub)

  let finish st reply =
    let ( let* ) = Result.bind in
    let y = Wire.sub reply 0 32 and auth = Wire.sub reply 32 32 in
    let dh p =
      match Mirage_crypto_ec.X25519.key_exchange st.x p with
      | Ok s -> Ok s
      | Error e -> Error (Fmt.str "ntor: bad point (%a)" Mirage_crypto_ec.pp_error e)
    in
    let* yx = dh y in
    let* bx = dh st.b in
    let secret_input = String.concat "" [ yx; bx; st.id; st.b; st.xpub; y; protoid ] in
    let key_seed = hmac_sha256 ~key:t_key secret_input in
    let verify = hmac_sha256 ~key:t_verify secret_input in
    let auth_input = String.concat "" [ verify; st.id; st.b; y; st.xpub; protoid; "Server" ] in
    if not (ct_equal (hmac_sha256 ~key:t_mac auth_input) auth) then Error "ntor: AUTH mismatch"
    else
      let k = hkdf_expand ~prk:key_seed ~info:m_expand (20 + 20 + 16 + 16) in
      Ok (layer_of_keys ~df:(String.sub k 0 20) ~db:(String.sub k 20 20)
            ~kf:(String.sub k 40 16) ~kb:(String.sub k 56 16))
end

(* ---- Minimal DER for PKCS#1 RSAPublicKey ---- *)
module Der = struct
  let read_len s o =
    let b = Wire.u8 s o in
    if b < 0x80 then (b, o + 1)
    else
      let n = b land 0x7f in
      if n = 0 || n > 3 then failwith "DER: bad length";
      let v = ref 0 in
      for i = 1 to n do v := (!v lsl 8) lor Wire.u8 s (o + i) done;
      (!v, o + 1 + n)

  let read_tlv s o tag =
    if Wire.u8 s o <> tag then failwith "DER: unexpected tag";
    let len, o' = read_len s (o + 1) in
    (Wire.sub s o' len, o' + len)

  let enc_len n =
    if n < 0x80 then Wire.be8 n
    else if n < 0x100 then "\x81" ^ Wire.be8 n
    else if n < 0x10000 then "\x82" ^ Wire.be16 n
    else invalid_arg "DER len"

  let tlv tag v = Wire.be8 tag ^ enc_len (String.length v) ^ v

  let strip_zeros s =
    let i = ref 0 in
    while !i < String.length s - 1 && s.[!i] = '\000' do incr i done;
    String.sub s !i (String.length s - !i)

  let int_bytes s =
    let s = strip_zeros s in
    if Char.code s.[0] land 0x80 <> 0 then "\000" ^ s else s
end

let z_of_be s =
  let n = String.length s in
  Z.of_bits (String.init n (fun i -> s.[n - 1 - i]))

let be_of_z z =
  let le = Z.to_bits z in
  let n = String.length le in
  Der.strip_zeros (String.init n (fun i -> le.[n - 1 - i]))

module Rsa = struct
  type t = { key : Mirage_crypto_pk.Rsa.pub; der : string }

  (* DER(key): PKCS#1 RSAPublicKey *)
  let of_der der =
    let seq, _ = Der.read_tlv der 0 0x30 in
    let n, o = Der.read_tlv seq 0 0x02 in
    let e, _ = Der.read_tlv seq o 0x02 in
    match Mirage_crypto_pk.Rsa.pub ~e:(z_of_be e) ~n:(z_of_be n) with
    | Ok key -> { key; der }
    | Error (`Msg m) -> failwith ("RSA key: " ^ m)

  let of_pub (key : Mirage_crypto_pk.Rsa.pub) =
    let n = Der.int_bytes (be_of_z key.n) and e = Der.int_bytes (be_of_z key.e) in
    let der = Der.tlv 0x30 (Der.tlv 0x02 n ^ Der.tlv 0x02 e) in
    { key; der }

  let bits t = Z.numbits t.key.n
  let e_is_65537 t = Z.equal t.key.e (Z.of_int 65537)
  let digest t = sha1 t.der

  (* Tor signatures: PKCS#1 v1.5 type-1 padding over the raw digest,
     no DigestInfo. [verify] accepts if the recovered payload begins
     with the expected digest (dir-spec allows trailing data). *)
  let verify t ~digest sig_ =
    match Mirage_crypto_pk.Rsa.PKCS1.sig_decode ~key:t.key sig_ with
    | Some payload -> Wire.starts_with ~prefix:digest payload && String.length digest > 0
    | None -> false
end

module Ed25519 = struct
  let verify ~key ~msg sig_ =
    match Mirage_crypto_ec.Ed25519.pub_of_octets key with
    | Error _ -> false
    | Ok k -> Mirage_crypto_ec.Ed25519.verify ~key:k sig_ ~msg
end
