(* Offline checks of directory-document handling (Tor.Netdoc), against the
   consensus and authority certificates torcat caches in
   ~/.cache/qubes-mirage-tor. Without a cache, those checks are skipped. *)

let failed = ref 0

let check name ok =
  Printf.printf "%s %s\n" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failed

let read p = try Some (In_channel.with_open_bin p In_channel.input_all) with Sys_error _ -> None
let cache = Filename.concat (Sys.getenv "HOME") ".cache/qubes-mirage-tor"

let raises_with sub f =
  try ignore (f ()); false
  with Failure m ->
    let ls = String.length sub and lm = String.length m in
    let rec go i = i + ls <= lm && (String.sub m i ls = sub || go (i + 1)) in
    go 0

let rec consensus_checks text certs =
  let module N = Tor.Netdoc in
  let c = N.parse_consensus text in
  let now = c.valid_after +. 60. in
  let verify c = N.verify_consensus ~now ~trusted:Tor.Client.trusted ~certs c in
  check "genuine consensus verifies" (match verify c with Ok n -> n >= 5 | Error _ -> false);
  (* the audit's proof of concept: content appended after the signatures *)
  let evil_id = Base64.encode_string ~pad:false (String.make 20 'E') in
  let evil_md = Base64.encode_string ~pad:false (String.make 32 'M') in
  let tail =
    Printf.sprintf
      "valid-until 2099-01-01 00:00:00\nbandwidth-weights Wgg=1 Wee=7\nr EVIL %s 2026-12-13 00:00:00 203.0.113.7 9001 0\ns Exit Fast Guard Running Stable V2Dir Valid\nw Bandwidth=2000000000\nm %s\n"
      evil_id evil_md
  in
  check "lines appended after the signatures are refused"
    (raises_with "unsigned content after the signatures" (fun () -> N.parse_consensus (text ^ tail)));
  (* the same lines between two signatures *)
  let first_end =
    match N.find_after text ~from:0 "-----END SIGNATURE-----\n" with Some i -> i | None -> failwith "no signature"
  in
  let between = String.sub text 0 first_end ^ tail ^ String.sub text first_end (String.length text - first_end) in
  check "lines between signatures are refused"
    (raises_with "unsigned content after the signatures" (fun () -> N.parse_consensus between));
  (* a relay added inside the signed span breaks every signature *)
  let footer = match N.find_after text ~from:0 "\ndirectory-footer" with Some i -> i - 17 | None -> failwith "no footer" in
  let inside = String.sub text 0 footer ^ "\nr EVIL " ^ evil_id ^ " 2026-12-13 00:00:00 203.0.113.7 9001 0" ^ String.sub text footer (String.length text - footer) in
  check "a relay added inside the signed span fails verification"
    (match verify (N.parse_consensus inside) with Ok _ -> false | Error _ -> true);
  check "the validity times come from the signed span"
    (let c' = N.parse_consensus text in c'.valid_until = c.valid_until && c'.valid_until < c.valid_after +. 86400.);
  bypass_checks text certs c

(* The 21 bypass attempts of the Mythos recheck (review and verify lanes)
   against the content-only-from-the-signed-span rule: whatever a variant
   does, it must not yield a verified consensus with other content. *)
and bypass_checks text certs c =
  let module N = Tor.Netdoc in
  let now = c.valid_after +. 60. in
  let evil =
    "r EVIL " ^ Base64.encode_string ~pad:false (String.make 20 'E')
    ^ " 2026-12-13 00:00:00 203.0.113.7 9001 0\ns Exit Fast Guard Running Stable V2Dir Valid\nw Bandwidth=2000000000\nm "
    ^ Base64.encode_string ~pad:false (String.make 32 'M') ^ "\nvalid-until 2099-01-01 00:00:00\n"
  in
  let genuine (c' : N.consensus) =
    c'.valid_until = c.valid_until && Array.length c'.relays = Array.length c.relays
    && not (Array.exists (fun (r : N.relay) -> r.nickname = "EVIL") c'.relays)
  in
  let safe doc =
    match N.parse_consensus doc with
    | exception _ -> true
    | c' -> ( match N.verify_consensus ~now ~trusted:Tor.Client.trusted ~certs c' with Error _ -> true | Ok _ -> genuine c')
  in
  let sig_start = match N.find_after text ~from:0 "\ndirectory-signature " with Some i -> i - 20 | None -> failwith "no signature" in
  let body = String.sub text 0 sig_start and tail = String.sub text sig_start (String.length text - sig_start) in
  let lines_with sep s = String.concat sep (String.split_on_char '\n' s) in
  let first_block = match N.find_after tail ~from:0 "-----END SIGNATURE-----\n" with Some i -> String.sub tail 0 i | None -> "" in
  let relabelled =
    let b = Buffer.create (String.length tail) in
    let rec go i =
      match N.find_after tail ~from:i "directory-signature sha256 " with
      | Some j -> Buffer.add_string b (String.sub tail i (j - i - 7)); go j
      | None -> Buffer.add_string b (String.sub tail i (String.length tail - i))
    in
    go 0; Buffer.contents b
  in
  let block = "\n-----BEGIN SIGNATURE-----\nAAAA\n-----END SIGNATURE-----\n" in
  let variants =
    [ ("CRLF lines after the signatures", text ^ lines_with "\r\n" evil);
      ("tab-prefixed lines after the signatures", text ^ "\t" ^ evil);
      ("space-prefixed lines after the signatures", text ^ " " ^ evil);
      ("lines inside an extra signature object", text ^ "directory-signature sha256 AA BB\n-----BEGIN SIGNATURE-----\n" ^ evil ^ "-----END SIGNATURE-----\n");
      ("an extra junk signature block", text ^ "directory-signature sha256 AA BB" ^ block);
      ("lines after an unterminated signature object", text ^ "directory-signature sha256 AA BB\n-----BEGIN SIGNATURE-----\nAAAA\n" ^ evil);
      ("a 4-argument signature line", text ^ "directory-signature sha256 AA BB CC" ^ block);
      ("a relay inserted before the first signature", body ^ evil ^ tail);
      ("' directory-signature ' inside a line, then lines", body ^ "x directory-signature y\n" ^ evil ^ tail);
      ("a newline before the document", "\n" ^ text);
      ("one authority's signature repeated 9 times", body ^ String.concat "" (List.init 9 (fun _ -> first_block)));
      ("sha256 signatures relabelled as sha1", body ^ relabelled);
      ("an extra block by a trusted identity with an unknown key",
        text ^ "directory-signature sha256 " ^ List.hd Tor.Client.trusted ^ " " ^ String.make 40 'A' ^ block);
      ("lines on the END line of the last signature", String.sub text 0 (String.length text - 1) ^ " " ^ lines_with " " evil ^ "\n");
      ("lines after the signatures separated by CR only", text ^ lines_with "\r" evil);
      ("VT-prefixed lines after the signatures", text ^ "\x0b" ^ evil);
      ("FF-prefixed lines after the signatures", text ^ "\x0c" ^ evil);
      ("NUL-prefixed lines after the signatures", text ^ "\000" ^ evil);
      ("lines appended to a BEGIN SIGNATURE line", text ^ "directory-signature sha256 AA BB\n-----BEGIN SIGNATURE-----" ^ evil ^ "AAAA\n-----END SIGNATURE-----\n");
      ("lines before the first signature joined by CR", body ^ "\r" ^ evil ^ tail);
      ("a second copy of the body after the signatures", text ^ body ^ evil ^ tail);
      ("a tab-separated signature line, then lines", text ^ "directory-signature\tsha256\tAA\tBB\n" ^ evil);
      ("a forged short body before the genuine signatures", "network-status-version 3 microdesc\n" ^ evil ^ tail);
      ("lines, then the whole genuine document", "network-status-version 3 microdesc\n" ^ evil ^ text) ]
  in
  let bad = List.filter (fun (_, doc) -> not (safe doc)) variants in
  check
    (Printf.sprintf "%d bypass variants of the signed-span rule yield nothing but the genuine content%s" (List.length variants)
       (if bad = [] then "" else " (accepted: " ^ String.concat "; " (List.map fst bad) ^ ")"))
    (bad = [])

(* The parser was rewritten (round 2): it must read the genuine documents
   exactly as the one at 3c2841e did. *)
let differential text certs_text =
  let module N = Tor.Netdoc in
  let module O = Netdoc_old in
  let a = O.parse_consensus text and b = N.parse_consensus text in
  let same_relay (x : O.relay) (y : N.relay) =
    x.nickname = y.nickname && x.rsa_id = y.rsa_id && Ipaddr.V4.compare x.ip y.ip = 0 && x.or_port = y.or_port
    && x.dir_port = y.dir_port
    (* the new parser keeps only the flags anything reads *)
    && Array.for_all (fun f -> O.has_flag x f = N.has_flag y f) N.known_flags
    && x.bw = y.bw && x.md_digest = y.md_digest
  in
  let same_sig (x : O.signature) (y : N.signature) =
    x.alg = y.alg && x.identity = y.identity && x.signing_key_digest = y.signing_key_digest && x.sig_ = y.sig_
  in
  check
    (Printf.sprintf "the new consensus parser reads the cached consensus as the old one (%d relays)" (Array.length b.relays))
    (a.valid_after = b.valid_after && a.fresh_until = b.fresh_until && a.valid_until = b.valid_until
    && Array.length a.relays = Array.length b.relays
    && Array.for_all2 same_relay a.relays b.relays
    && a.weights = b.weights && a.params = b.params && a.digest_sha256 = b.digest_sha256 && a.digest_sha1 = b.digest_sha1
    && List.length a.signatures = List.length b.signatures
    && List.for_all2 same_sig a.signatures b.signatures);
  let ca = O.parse_authority_certs certs_text and cb = N.parse_authority_certs certs_text in
  let same_cert (x : O.authority_cert) (y : N.authority_cert) =
    x.fingerprint = y.fingerprint && x.expires = y.expires
    && Tor.Crypto.Rsa.digest x.identity_key = Tor.Crypto.Rsa.digest y.identity_key
    && Tor.Crypto.Rsa.digest x.signing_key = Tor.Crypto.Rsa.digest y.signing_key
  in
  check (Printf.sprintf "the new certificate parser reads the cached certificates as the old one (%d)" (List.length cb))
    (List.length ca = List.length cb && List.for_all2 same_cert ca cb);
  (* the kept certificate texts parse back to the same certificates *)
  let again = N.parse_authority_certs (String.concat "" (List.map (fun (c : N.authority_cert) -> c.text) cb)) in
  check "stored certificate texts parse back to the same set" (List.length again = List.length cb && List.for_all2 (fun (x : N.authority_cert) (y : N.authority_cert) -> x.fingerprint = y.fingerprint && x.expires = y.expires) cb again);
  (* read as it arrives: in pieces of any size, cut anywhere (around the
     end of the signed span too), the same consensus *)
  let now = b.valid_after +. 60. in
  let fed pieces =
    let r = N.consensus_reader () in
    List.iter (fun (o, l) -> r.feed text o l) pieces;
    r.finish ()
  in
  let chunks size =
    let n = String.length text in
    List.init ((n + size - 1) / size) (fun i -> (i * size, min size (n - (i * size))))
  in
  let same (c : N.consensus) =
    Array.length c.relays = Array.length b.relays
    && Array.for_all2 (fun (x : N.relay) (y : N.relay) -> x = y) c.relays b.relays
    && c.digest_sha256 = b.digest_sha256 && c.digest_sha1 = b.digest_sha1 && c.signatures = b.signatures
    && c.valid_after = b.valid_after && c.weights = b.weights && c.params = b.params && c.srv_current = b.srv_current
  in
  let sizes = [ 1; 7; 498; 509; 65536 ] in
  check (Printf.sprintf "the consensus read in pieces of %s bytes is the same" (String.concat ", " (List.map string_of_int sizes)))
    (List.for_all (fun z -> same (fed (chunks z))) sizes);
  let k = match N.find_after text ~from:0 "\ndirectory-signature " with Some k -> k | None -> 0 in
  let cuts = List.init 61 (fun i -> k - 40 + i) in
  check "cut in two at each of 61 offsets around the end of the signed span: the same digests and signatures"
    (k > 0 && List.for_all (fun o -> let c = fed [ (0, o); (o, String.length text - o) ] in
                              c.digest_sha256 = b.digest_sha256 && c.digest_sha1 = b.digest_sha1 && c.signatures = b.signatures) cuts);
  check "read in cell-sized pieces, it verifies"
    (match N.verify_consensus ~now ~trusted:Tor.Client.trusted ~certs:cb (fed (chunks 498)) with Ok _ -> true | Error _ -> false)

let microdesc_differential () =
  let module N = Tor.Netdoc in
  let module O = Netdoc_old in
  let b64 = Base64.encode_string ~pad:false in
  let md i extra =
    Printf.sprintf "onion-key\n-----BEGIN RSA PUBLIC KEY-----\nMIGJAoGB\n-----END RSA PUBLIC KEY-----\nntor-onion-key %s\n%sid ed25519 %s\n"
      (b64 (String.make 32 (Char.chr (65 + i)))) extra (b64 (String.make 32 (Char.chr (97 + i))))
  in
  let docs = [ md 0 "p accept 80,443\n"; md 1 "p reject 1-65535\nfamily $AAAA x\n"; md 2 "family-ids ed25519:abc\n"; "junk\n"; md 3 "" ] in
  let text = String.concat "" docs in
  let a = O.parse_microdescs text and b = N.parse_microdescs text in
  let same (x : O.microdesc) (y : N.microdesc) =
    (* the new parser keeps only the $-fingerprints of a family line, as ids *)
    x.digest = y.digest && x.ntor_key = y.ntor_key && x.ed_id = y.ed_id
    && N.parse_family (String.concat " " ("family" :: x.family)) = Some y.family && x.family_ids = y.family_ids
    && (match x.policy, y.policy with `Accept p, `Accept q | `Reject p, `Reject q -> p = q | _ -> false)
  in
  check (Printf.sprintf "the new microdescriptor parser reads a sample as the old one (%d)" (List.length b))
    (List.length a = List.length b && List.for_all2 same a b);
  let wanted d = d = (List.nth b 1).digest in
  check "only wanted microdescriptors are parsed" (List.map (fun (m : N.microdesc) -> m.digest) (N.parse_microdescs ~wanted text) = [ (List.nth b 1).digest ])

let () =
  (match read (Filename.concat cache "consensus"), read (Filename.concat cache "certs") with
   | Some text, Some certs ->
       differential text certs;
       consensus_checks text (Tor.Netdoc.parse_authority_certs certs)
   | _ -> print_endline "SKIP consensus checks: no cached consensus (run torcat once)");
  microdesc_differential ();
  if !failed > 0 then exit 1
