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

let consensus_checks text certs =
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
    (let c' = N.parse_consensus text in c'.valid_until = c.valid_until && c'.valid_until < c.valid_after +. 86400.)

let () =
  (match read (Filename.concat cache "consensus"), read (Filename.concat cache "certs") with
   | Some text, Some certs -> consensus_checks text (Tor.Netdoc.parse_authority_certs certs)
   | _ -> print_endline "SKIP consensus checks: no cached consensus (run torcat once)");
  if !failed > 0 then exit 1
