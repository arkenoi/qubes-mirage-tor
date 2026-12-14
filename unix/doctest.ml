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

let () =
  (match read (Filename.concat cache "consensus"), read (Filename.concat cache "certs") with
   | Some text, Some certs -> consensus_checks text (Tor.Netdoc.parse_authority_certs certs)
   | _ -> print_endline "SKIP consensus checks: no cached consensus (run torcat once)");
  if !failed > 0 then exit 1
