(* Checks of the link handshake with a relay (tor/certs.ml, Channel.connect):
   every way in which its CERTS, AUTH_CHALLENGE and NETINFO cells can be
   wrong is refused, and what C tor lets pass is let pass. Each returns
   (ok, what it saw), and regress.ml reports it. *)

module T = Tor
module Ed = Mirage_crypto_ec.Ed25519
module Rsa = Mirage_crypto_pk.Rsa

let now = 1_800_000_000.
let hour = 3600.
let day = 86400.
let be8 = T.Wire.be8
let be16 = T.Wire.be16
let be32 = T.Wire.be32
let hours t = be32 (int_of_float (t /. hour))

(* an RSA identity certificate as a relay makes it: signed by its own key *)
let x509 ?signer ?digest ?(from = now -. day) ?(until = now +. day) k =
  let ptime f = Option.get (Ptime.of_float_s f) in
  let dn = X509.Distinguished_name.[ Relative_distinguished_name.singleton (CN "www.example.net") ] in
  let csr = Result.get_ok (X509.Signing_request.create dn (`RSA k)) in
  let signer = Option.value signer ~default:k in
  X509.Certificate.encode_der
    (Result.get_ok (X509.Signing_request.sign csr ?digest ~valid_from:(ptime from) ~valid_until:(ptime until) (`RSA signer) dn))

(* an Ed25519 certificate (cert-spec.md) with [exts] = (type, flags, data) *)
let ed_cert ?(exp = now +. day) ?(exts = []) ?(trail = "") ~typ ~certified signer =
  let ext (t, flags, d) = be16 (String.length d) ^ be8 t ^ be8 flags ^ d in
  let body = "\001" ^ be8 typ ^ hours exp ^ "\001" ^ certified ^ be8 (List.length exts) ^ String.concat "" (List.map ext exts) in
  body ^ Ed.sign ~key:signer body ^ trail

let crosscert ?(exp = now +. day) ?(trail = "") k ed =
  let signed = ed ^ hours exp in
  let sg = Rsa.PKCS1.sig_encode ~key:k (T.Crypto.sha256 (T.Certs.crosscert_prefix ^ signed)) in
  signed ^ be8 (String.length sg) ^ sg ^ trail

let certs_cell l = be8 (List.length l) ^ String.concat "" (List.map (fun (t, c) -> be8 t ^ be16 (String.length c) ^ c) l)

(* a relay's keys, and its CERTS cell; [without] leaves a type out *)
let rsa = lazy (Rsa.generate ~bits:1024 ())
let other_rsa = lazy (Rsa.generate ~bits:1024 ())
let ed_pair () = let priv, pub = Ed.generate () in (priv, Ed.pub_to_octets pub)
let id = lazy (ed_pair ())
let signing = lazy (ed_pair ())
let rsa_id_of k = T.Crypto.Rsa.digest (T.Crypto.Rsa.of_pub (Rsa.pub_of_priv k))
let tls_der = "this stands for the DER of the TLS certificate"

let cert4 ?exp ?exts ?trail ?signer () =
  let id_priv, id_pub = Lazy.force id in
  ed_cert ?exp ?trail ~typ:4 ~certified:(snd (Lazy.force signing))
    ~exts:(Option.value exts ~default:[ (4, 0, id_pub) ]) (Option.value signer ~default:id_priv)

let cert5 ?exp ?trail ?signer ?(tls = tls_der) () =
  ed_cert ?exp ?trail ~typ:5 ~certified:(T.Crypto.sha256 tls) (Option.value signer ~default:(fst (Lazy.force signing)))

let certs ?c2 ?c4 ?c5 ?c7 ?without ?(more = []) () =
  let k = Lazy.force rsa in
  let or_ d v = match v with Some v -> v | None -> d () in
  certs_cell
    (List.filter (fun (t, _) -> Some t <> without)
       [ (4, or_ cert4 c4); (5, or_ cert5 c5); (2, or_ (fun () -> x509 k) c2);
         (7, or_ (fun () -> crosscert k (snd (Lazy.force id))) c7) ]
    @ more)

(* [cases]: a name, what is wanted (None: accepted; Some m: refused with
   [m] in the reason), and what came *)
let verdict cases =
  let has s sub =
    let n = String.length sub in
    let rec go i = i + n <= String.length s && (String.sub s i n = sub || go (i + 1)) in
    go 0
  in
  let wrong =
    List.filter_map
      (fun (name, want, got) ->
        match (want, got) with
        | None, Ok () -> None
        | Some m, Error e when has e m -> None
        | _, Ok () -> Some (name ^ ": accepted")
        | _, Error e -> Some (Printf.sprintf "%s: %s" name e))
      cases
  in
  ( wrong = [],
    Printf.sprintf "%d cases, %d to be refused; wrong: %s" (List.length cases)
      (List.length (List.filter (fun (_, w, _) -> w <> None) cases))
      (if wrong = [] then "none" else String.concat "; " wrong) )

(* The certificates themselves. A relay's clock, or ours, may be off: the
   RSA certificate may have ended two days ago or begin in 30, as in C. *)
let link_certs () =
  let k = Lazy.force rsa and k' = Lazy.force other_rsa in
  let id_priv, id_pub = Lazy.force id and sg_priv, sg_pub = Lazy.force signing in
  let v ?(tls = tls_der) body =
    match T.Certs.validate ~now ~tls_cert_der:tls body with
    | Error e -> Error e
    | Ok i -> if i.rsa_id = rsa_id_of k && i.ed_id = id_pub then Ok () else Error "another identity"
  in
  let good = certs () in
  let flip s = String.mapi (fun i c -> if i = String.length s - 1 then Char.chr (Char.code c lxor 1) else c) s in
  verdict
    [ ("a relay's cell", None, v good);
      ("bytes after the last certificate", None, v (good ^ "trailing"));
      ("a certificate of an unknown type beside them", None, v (certs ~more:[ (99, "?") ] ()));
      ("RSA certificate over 47 h ago", None, v (certs ~c2:(x509 ~from:(now -. (300. *. day)) ~until:(now -. (47. *. hour)) k) ()));
      ("RSA certificate from in 29 days", None, v (certs ~c2:(x509 ~from:(now +. (29. *. day)) ~until:(now +. (300. *. day)) k) ()));
      ("RSA certificate signed with SHA-512", None, v (certs ~c2:(x509 ~digest:`SHA512 k) ()));
      ("RSA certificate over 49 h ago", Some "cert 2: expired", v (certs ~c2:(x509 ~from:(now -. (300. *. day)) ~until:(now -. (49. *. hour)) k) ()));
      ("RSA certificate from in 31 days", Some "cert 2: not valid yet", v (certs ~c2:(x509 ~from:(now +. (31. *. day)) ~until:(now +. (300. *. day)) k) ()));
      ("RSA certificate signed by another key", Some "cert 2: bad signature", v (certs ~c2:(x509 ~signer:k' k) ()));
      ("RSA certificate with a bit of its signature changed", Some "cert 2: bad signature", v (certs ~c2:(flip (x509 k)) ()));
      ("RSA certificate with a byte after it", Some "cert 2", v (certs ~c2:(x509 k ^ "\000") ()));
      ( "RSA key of 2048 bits", Some "must be RSA-1024",
        let big = Rsa.generate ~bits:2048 () in
        v (certs ~c2:(x509 big) ~c7:(crosscert big id_pub) ()) );
      ("cross-certificate with a byte after it", Some "cert 7: trailing", v (certs ~c7:(crosscert ~trail:"x" k id_pub) ()));
      ("cross-certificate cut short", Some "truncated", v (certs ~c7:(let c = crosscert k id_pub in String.sub c 0 (String.length c - 1)) ()));
      ("cross-certificate expired", Some "cert 7 expired", v (certs ~c7:(crosscert ~exp:(now -. (2. *. hour)) k id_pub) ()));
      ("cross-certificate by another RSA key", Some "cert 7: bad RSA", v (certs ~c7:(crosscert k' id_pub) ()));
      ("cross-certificate for another Ed25519 identity", Some "cert 7: ed identity", v (certs ~c7:(crosscert k sg_pub) ()));
      ("another relay's chain", Some "another identity", v (certs ~c2:(x509 k') ~c7:(crosscert k' id_pub) ()));
      ("another TLS certificate on the connection", Some "does not match TLS", v ~tls:"another" good);
      ("signing key's certificate expired", Some "expired", v (certs ~c4:(cert4 ~exp:(now -. (2. *. hour)) ()) ()));
      ("signing key's certificate not signed by the identity", Some "bad signature", v (certs ~c4:(cert4 ~signer:sg_priv ()) ()));
      ("signing key's certificate without the identity", Some "no signing key", v (certs ~c4:(cert4 ~exts:[] ()) ()));
      ("signing key's certificate with an unknown critical extension", Some "critical", v (certs ~c4:(cert4 ~exts:[ (4, 0, id_pub); (9, 1, "") ] ()) ()));
      ("signing key's certificate with a byte after it", Some "trailing", v (certs ~c4:(cert4 ~trail:"x" ()) ()));
      ("TLS certificate's expired", Some "expired", v (certs ~c5:(cert5 ~exp:(now -. (2. *. hour)) ()) ()));
      ("TLS certificate's signed by the identity key", Some "bad signature", v (certs ~c5:(cert5 ~signer:id_priv ()) ()));
      ("TLS certificate's with a byte after it", Some "trailing", v (certs ~c5:(cert5 ~trail:"x" ()) ()));
      ("the two Ed25519 certificates exchanged", Some "wrong type", v (certs ~c4:(cert5 ()) ~c5:(cert4 ()) ()));
      ("no signing key's certificate", Some "missing type 4", v (certs ~without:4 ()));
      ("no TLS certificate's", Some "missing type 5", v (certs ~without:5 ()));
      ("no RSA certificate", Some "missing type 2", v (certs ~without:2 ()));
      ("no cross-certificate", Some "missing type 7", v (certs ~without:7 ()));
      ("a type twice", Some "duplicate", v (certs ~more:[ (4, cert4 ()) ] ()));
      ("cut in the last certificate", Some "truncated", v (String.sub good 0 (String.length good - 1)));
      ("one certificate fewer than it says", Some "truncated", v ("\005" ^ String.sub good 1 (String.length good - 1)));
      ("empty", Some "truncated", v "") ]

(* The cells of the handshake, in the order and form a relay sends them *)
let link_handshake () =
  let cell ?(circ = 0l) cmd body = T.Cell.encode ~circid_len:4 { T.Cell.circ; cmd; body } in
  let versions ?(body = be16 3 ^ be16 4 ^ be16 5) () = T.Cell.encode ~circid_len:2 { T.Cell.circ = 0l; cmd = T.Cell.versions; body } in
  let addr t v = be8 t ^ be8 (String.length v) ^ v in
  let v4 = addr 4 "\010\000\000\001" and v6 = addr 6 (String.make 16 '\001') in
  let ni ?circ ?(us = v4) relay = cell ?circ T.Cell.netinfo (be32 1 ^ us ^ be8 (List.length relay) ^ String.concat "" relay) in
  let auth ?circ ?(body = String.make 32 'c' ^ be16 2 ^ be16 1 ^ be16 3) () = cell ?circ T.Cell.auth_challenge body in
  let ce = cell T.Cell.certs (certs ()) in
  let run ?(rsa_id = rsa_id_of (Lazy.force rsa)) ?ed_id ?(cert = Some tls_der) script =
    let left = ref script in
    let flow =
      { T.Io.read = (fun () -> match !left with [] -> fst (Lwt.wait ()) | x :: r -> left := r; Lwt.return (Some x));
        write = (fun _ -> Lwt.return_unit); close = (fun () -> Lwt.return_unit); abort = ignore; peer_cert_der = cert }
    in
    let net = { Mock.net with T.Io.connect_tls = (fun _ _ -> Lwt.return (Ok flow)); now = (fun () -> now) } in
    match Lwt_main.run (T.Channel.connect net ~addr:Ipaddr.V4.localhost ~port:9001 ~rsa_id ?ed_id ()) with
    | Ok c -> T.Channel.close c "test"; Ok ()
    | Error e -> Error e
  in
  let v = versions () and a = auth () and n = ni [ v4 ] in
  let id_pub = snd (Lazy.force id) in
  verdict
    [ ("a relay's cells", None, run [ v; ce; a; n ]);
      ("its Ed25519 identity known", None, run ~ed_id:id_pub [ v; ce; a; n ]);
      ("no AUTH_CHALLENGE", None, run [ v; ce; n ]);
      ("padding between them", None, run [ v; cell T.Cell.vpadding "xx"; ce; a; n ]);
      ("AUTH_CHALLENGE with bytes after it", None, run [ v; ce; auth ~body:(String.make 32 'c' ^ be16 1 ^ be16 3 ^ "more") (); n ]);
      ("NETINFO: IPv6, and an address of an unknown type", None, run [ v; ce; a; ni ~us:v6 [ v4; addr 9 "?"; v6 ] ]);
      ("NETINFO with a circuit id", None, run [ v; ce; a; ni ~circ:7l [ v4 ] ]);
      ("another RSA identity expected", Some "RSA identity mismatch", run ~rsa_id:(String.make 20 'x') [ v; ce; a; n ]);
      ("another Ed25519 identity expected", Some "Ed25519 identity mismatch", run ~ed_id:(String.make 32 'x') [ v; ce; a; n ]);
      ("no TLS certificate", Some "no TLS peer", run ~cert:None [ v; ce; a; n ]);
      ("VERSIONS of an odd length", Some "odd length", run [ versions ~body:(be16 4 ^ "\005") (); ce; a; n ]);
      ("no common version", Some "no common link protocol", run [ versions ~body:(be16 3) (); ce; a; n ]);
      ("CERTS with a circuit id", Some "a CERTS cell with a circuit id", run [ v; cell ~circ:7l T.Cell.certs (certs ()); a; n ]);
      ("a bad CERTS", Some "CERTS: truncated", run [ v; cell T.Cell.certs ""; a; n ]);
      ("two CERTS", Some "a second CERTS", run [ v; ce; ce; a; n ]);
      ("AUTH_CHALLENGE with a circuit id", Some "an AUTH_CHALLENGE cell with a circuit id", run [ v; ce; auth ~circ:7l (); n ]);
      ("AUTH_CHALLENGE before CERTS", Some "AUTH_CHALLENGE before CERTS", run [ v; a; ce; n ]);
      ("two AUTH_CHALLENGE", Some "a second AUTH_CHALLENGE", run [ v; ce; a; a; n ]);
      ("AUTH_CHALLENGE empty", Some "AUTH_CHALLENGE: truncated", run [ v; ce; auth ~body:"" (); n ]);
      ("AUTH_CHALLENGE with a method fewer than it says", Some "AUTH_CHALLENGE: truncated", run [ v; ce; auth ~body:(String.make 32 'c' ^ be16 2 ^ be16 3) (); n ]);
      ("NETINFO without CERTS", Some "NETINFO before CERTS", run [ v; n ]);
      ("NETINFO: our address of type 0", Some "NETINFO: our address", run [ v; ce; a; ni ~us:"" [] ]);
      ("NETINFO: our address a name", Some "NETINFO: our address", run [ v; ce; a; ni ~us:(addr 0 "example") [ v4 ] ]);
      ("NETINFO: IPv4 of 5 bytes", Some "NETINFO: an address", run [ v; ce; a; ni ~us:(addr 4 "12345") [ v4 ] ]);
      ("NETINFO: IPv6 of 4 bytes", Some "NETINFO: an address", run [ v; ce; a; ni ~us:(addr 6 "1234") [ v4 ] ]);
      ("NETINFO: the relay's IPv4 of 16 bytes", Some "NETINFO: an address", run [ v; ce; a; ni [ addr 4 (String.make 16 'x') ] ]);
      ("NETINFO: more addresses than fit", Some "NETINFO: truncated", run [ v; ce; a; cell T.Cell.netinfo (be32 1 ^ v4 ^ be8 255 ^ String.concat "" (List.init 40 (fun _ -> addr 9 "12345678"))) ]);
      ("a CREATED_FAST before NETINFO", Some "unexpected cell 6", run [ v; ce; cell ~circ:0x80000001l T.Cell.created_fast ""; n ]) ]
