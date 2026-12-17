(* Responder CERTS cell validation (tor-spec/negotiating-channels.md,
   cert-spec.md). A client checks:
     type 4  IDENTITY_V_SIGNING   self-signed by KP_relayid_ed (ext 4)
     type 5  SIGNING_V_TLS_CERT   signed by KP_relaysign_ed, subject = SHA256(TLS cert)
     type 2  RSA_ID_X509          1024-bit RSA, e=65537 -> KP_relayid_rsa
     type 7  RSA_ID_V_IDENTITY    RSA-signed cross-cert naming KP_relayid_ed
   and that SHA1(DER(KP_relayid_rsa)) is the identity we meant to reach. *)

type ed_cert = {
  cert_type : int;
  expires_h : int; (* hours since epoch *)
  certified : string;
  signed_with : string option;
  signed_part : string;
  signature : string;
}

let parse_ed s =
  if Wire.u8 s 0 <> 1 then failwith "ed cert: bad version";
  let cert_type = Wire.u8 s 1 in
  let expires_h = Wire.u32 s 2 in
  let certified = Wire.sub s 7 32 in
  let n_ext = Wire.u8 s 39 in
  let signed_with = ref None in
  let o = ref 40 in
  for _ = 1 to n_ext do
    let len = Wire.u16 s !o in
    let typ = Wire.u8 s (!o + 2) and flags = Wire.u8 s (!o + 3) in
    let data = Wire.sub s (!o + 4) len in
    (match typ with
     | 4 ->
         if len <> 32 then failwith "ed cert: bad ext 4"
         else if !signed_with <> None then failwith "ed cert: two signing-key extensions"
         else signed_with := Some data
     | _ -> if flags land 1 <> 0 then failwith "ed cert: unknown critical extension");
    o := !o + 4 + len
  done;
  let signed_part = Wire.sub s 0 !o in
  let signature = Wire.sub s !o 64 in
  (* the cert is the whole of [s], as C tor's tor_cert_parse (torcert.c):
     nothing may follow the signature *)
  if !o + 64 <> String.length s then failwith "ed cert: trailing bytes";
  { cert_type; expires_h; certified; signed_with = !signed_with; signed_part; signature }

let check_ed ~now ~key c =
  if float_of_int c.expires_h *. 3600. < now then Error "ed cert expired"
  else if not (Crypto.Ed25519.verify ~key ~msg:c.signed_part c.signature) then
    Error "ed cert: bad signature"
  else Ok ()

(* ---- Onion-service certs, as C tor checks them (torcert.c,
   hs_descriptor.c) ---- *)

(* tor_cert_parse: None where C tor fails to parse *)
let parse_ed_opt s = try Some (parse_ed s) with _ -> None

(* tor_cert_checksig: [now] is approx_time(), whole seconds; None (C's 0)
   skips the expiry check. Expired when now > valid_until. The signature
   as ed25519-donna checks it. *)
let checksig ~now ~key c =
  match now with
  | Some t when t > c.expires_h * 3600 -> Error "ed cert expired"
  | _ ->
      if Crypto.Ed25519.verify_donna ~key ~msg:c.signed_part c.signature then Ok ()
      else Error "ed cert: bad signature"

(* cert_is_valid: the type, a signing key included, and the signature
   good under that included key and not expired. The included key is
   compared with nothing here: each caller then checks the signature under
   the key it expects (tor_cert_checksig again), as C tor does. *)
let is_valid ~now ~typ c =
  if c.cert_type <> typ then Error (Printf.sprintf "cert of type %d, not %d" c.cert_type typ)
  else match c.signed_with with None -> Error "cert without its signing key" | Some k -> checksig ~now:(Some now) ~key:k c

type identity = { rsa_id : string; (* 20 bytes *) ed_id : string (* 32 bytes *) }

let parse_certs_cell body =
  let n = Wire.u8 body 0 in
  let o = ref 1 in
  let tbl = Hashtbl.create 7 in
  for _ = 1 to n do
    let typ = Wire.u8 body !o in
    let len = Wire.u16 body (!o + 1) in
    let c = Wire.sub body (!o + 3) len in
    if Hashtbl.mem tbl typ then failwith "CERTS: duplicate cert type";
    Hashtbl.add tbl typ c;
    o := !o + 3 + len
  done;
  tbl

let crosscert_prefix = "Tor TLS RSA/Ed25519 cross-certificate"

(* Validate; [tls_cert_der] is the DER of the TLS certificate the peer
   presented. Returns the authenticated identities. *)
let validate ~now ~tls_cert_der body =
  let ( let* ) = Result.bind in
  match parse_certs_cell body with
  | exception Failure m -> Error m
  | exception e -> Error (Printexc.to_string e)
  | tbl -> (
      let get t = match Hashtbl.find_opt tbl t with Some c -> Ok c | None -> Error (Printf.sprintf "CERTS: missing type %d" t) in
      try
        let* c4 = get 4 in
        let* c5 = get 5 in
        let* c2 = get 2 in
        let* c7 = get 7 in
        let id_cert = parse_ed c4 in
        if id_cert.cert_type <> 4 then Error "cert 4: wrong type"
        else
        let* ed_id = Option.to_result ~none:"cert 4: no signing key ext" id_cert.signed_with in
        let* () = check_ed ~now ~key:ed_id id_cert in
        let relaysign = id_cert.certified in
        let tls_cert = parse_ed c5 in
        if tls_cert.cert_type <> 5 then Error "cert 5: wrong type" else
        let* () = check_ed ~now ~key:relaysign tls_cert in
        let* () =
          if Crypto.ct_equal tls_cert.certified (Crypto.sha256 tls_cert_der) then Ok ()
          else Error "cert 5: does not match TLS certificate"
        in
        (* RSA identity *)
        let* x509 =
          Result.map_error (fun (`Msg m) -> "cert 2: " ^ m) (X509.Certificate.decode_der c2)
        in
        let* rsa =
          match X509.Certificate.public_key x509 with
          | `RSA k -> Ok (Crypto.Rsa.of_pub k)
          | _ -> Error "cert 2: not RSA"
        in
        let* () =
          if Crypto.Rsa.bits rsa = 1024 && Crypto.Rsa.e_is_65537 rsa then Ok ()
          else Error "cert 2: identity key must be RSA-1024, e=65537"
        in
        (* type 7: ED25519_KEY(32) EXPIRATION(4) SIGLEN(1) SIG *)
        let ed_key = Wire.sub c7 0 32 in
        let exp_h = Wire.u32 c7 32 in
        let siglen = Wire.u8 c7 36 in
        let sig_ = Wire.sub c7 37 siglen in
        let* () = if float_of_int exp_h *. 3600. < now then Error "cert 7 expired" else Ok () in
        let signed = crosscert_prefix ^ Wire.sub c7 0 36 in
        let* () =
          if Crypto.Rsa.verify rsa ~digest:(Crypto.sha256 signed) sig_ then Ok ()
          else Error "cert 7: bad RSA signature"
        in
        let* () = if Crypto.ct_equal ed_key ed_id then Ok () else Error "cert 7: ed identity mismatch" in
        Ok { rsa_id = Crypto.Rsa.digest rsa; ed_id }
      with Failure m -> Error m | e -> Error (Printexc.to_string e))
