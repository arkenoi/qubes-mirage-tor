(* tor/netdoc.ml as of 3c2841e, for doctest's differential check of the
   new parser (round 2 of the audit fixes). Do not use elsewhere. *)
open Tor

(* Directory documents: microdescriptor consensus, authority key
   certificates, microdescriptors (dir-spec/). *)

let lines s = String.split_on_char '\n' s
let words l = List.filter (( <> ) "") (String.split_on_char ' ' l)

let parse_time date time =
  (* "YYYY-MM-DD" "HH:MM:SS" -> seconds since epoch *)
  Scanf.sscanf (date ^ " " ^ time) "%d-%d-%d %d:%d:%d" (fun y mo d h mi s ->
      match Ptime.of_date_time ((y, mo, d), ((h, mi, s), 0)) with
      | Some t -> Ptime.to_float_s t
      | None -> failwith "bad time")

(* Find the index just after [needle] starting at [from]. *)
let find_after s ~from needle =
  let nl = String.length needle and sl = String.length s in
  let rec matches i j = j = nl || (s.[i + j] = needle.[j] && matches i (j + 1)) in
  let rec go i =
    if i + nl > sl then None
    else if matches i 0 then Some (i + nl)
    else go (i + 1)
  in
  go (max 0 from)

(* Extract PEM objects following a keyword line. Returns base64-decoded body. *)
let pem_body ls =
  (* ls: lines starting with -----BEGIN *)
  let rec collect acc = function
    | [] -> failwith "unterminated object"
    | l :: rest when Wire.starts_with ~prefix:"-----END" l -> (String.concat "" (List.rev acc), rest)
    | l :: rest -> collect (String.trim l :: acc) rest
  in
  match ls with
  | l :: rest when Wire.starts_with ~prefix:"-----BEGIN" l ->
      let b, rest = collect [] rest in
      (match Base64.decode b with Ok v -> v | Error (`Msg m) -> failwith m), rest
  | _ -> failwith "expected object"

(* ---------------- Consensus (microdesc flavour) ---------------- *)

type relay = {
  nickname : string;
  rsa_id : string; (* 20 raw bytes *)
  ip : Ipaddr.V4.t;
  or_port : int;
  dir_port : int;
  flags : string list;
  bw : int;
  md_digest : string; (* 32 raw bytes *)
}

type signature = { alg : string; identity : string; signing_key_digest : string; sig_ : string }

type consensus = {
  valid_after : float;
  fresh_until : float;
  valid_until : float;
  relays : relay array;
  weights : (string * int) list;
  params : (string * int) list;
  digest_sha256 : string; (* of the signed portion *)
  digest_sha1 : string;
  signatures : signature list;
}

let has_flag r f = List.mem f r.flags

let kv_list ws =
  List.filter_map
    (fun w ->
      match String.index_opt w '=' with
      | Some i -> (
          try Some (String.sub w 0 i, int_of_string (String.sub w (i + 1) (String.length w - i - 1)))
          with _ -> None)
      | None -> None)
    ws

let parse_consensus text =
  if not (Wire.starts_with ~prefix:"network-status-version 3 microdesc" text) then
    failwith "not a microdesc consensus";
  let signed_end =
    match find_after text ~from:0 "\ndirectory-signature " with
    | Some i -> i
    | None -> failwith "no signatures"
  in
  let signed = String.sub text 0 signed_end in
  (* Only the signed span is consensus content. It ends with the keyword of
     the first signature line, so the content is everything before that line;
     after it, nothing but signatures may follow. *)
  let body_end = signed_end - String.length "directory-signature " in
  let body = String.sub text 0 body_end and tail = String.sub text body_end (String.length text - body_end) in
  let va = ref 0. and fu = ref 0. and vu = ref 0. in
  let relays = ref [] and weights = ref [] and params = ref [] and sigs = ref [] in
  let cur = ref None in
  let push () = match !cur with Some r -> relays := r :: !relays; cur := None | None -> () in
  let rec go = function
    | [] -> ()
    | l :: rest -> (
        match words l with
        | "valid-after" :: d :: t :: _ -> va := parse_time d t; go rest
        | "fresh-until" :: d :: t :: _ -> fu := parse_time d t; go rest
        | "valid-until" :: d :: t :: _ -> vu := parse_time d t; go rest
        | "params" :: ws -> params := kv_list ws; go rest
        | "bandwidth-weights" :: ws -> weights := kv_list ws; go rest
        | [ "r"; nick; id; _date; _time; ip; orp; dirp ] ->
            push ();
            cur :=
              Some
                { nickname = nick; rsa_id = Wire.b64_decode id; ip = Ipaddr.V4.of_string_exn ip;
                  or_port = int_of_string orp; dir_port = int_of_string dirp; flags = [];
                  bw = 0; md_digest = "" };
            go rest
        | "s" :: fl -> (match !cur with Some r -> cur := Some { r with flags = fl } | None -> ()); go rest
        | "w" :: ws ->
            (match !cur, List.assoc_opt "Bandwidth" (kv_list ws) with
             | Some r, Some bw -> cur := Some { r with bw }
             | _ -> ());
            go rest
        | [ "m"; d ] -> (match !cur with Some r -> cur := Some { r with md_digest = Wire.b64_decode d } | None -> ()); go rest
        | "directory-footer" :: _ -> push (); go rest
        | _ -> go rest)
  in
  go (lines body);
  push ();
  let rec signatures = function
    | [] -> ()
    | l :: rest -> (
        match words l with
        | [] -> signatures rest
        | "directory-signature" :: args ->
            let alg, identity, skd =
              match args with
              | [ a; i; k ] -> (a, i, k)
              | [ i; k ] -> ("sha1", i, k)
              | _ -> failwith "bad directory-signature"
            in
            let body, rest = pem_body rest in
            sigs := { alg; identity = String.uppercase_ascii identity;
                      signing_key_digest = String.uppercase_ascii skd; sig_ = body } :: !sigs;
            signatures rest
        | _ -> failwith "consensus: unsigned content after the signatures")
  in
  signatures (lines tail);
  { valid_after = !va; fresh_until = !fu; valid_until = !vu;
    relays = Array.of_list (List.rev !relays); weights = !weights; params = !params;
    digest_sha256 = Crypto.sha256 signed; digest_sha1 = Crypto.sha1 signed;
    signatures = List.rev !sigs }

(* ---------------- Authority key certificates ---------------- *)

type authority_cert = {
  fingerprint : string; (* hex, = v3ident *)
  identity_key : Crypto.Rsa.t;
  signing_key : Crypto.Rsa.t;
  expires : float;
}

(* A /tor/keys/... response can contain several certificates. *)
let parse_authority_certs text =
  let starts =
    let rec go from acc =
      match find_after text ~from "dir-key-certificate-version" with
      | Some i -> go i ((i - String.length "dir-key-certificate-version") :: acc)
      | None -> List.rev acc
    in
    go 0 []
  in
  List.filter_map
    (fun st ->
      try
        let cert_end =
          match find_after text ~from:st "\ndir-key-certification\n" with
          | Some i -> i
          | None -> failwith "no certification"
        in
        let signed = String.sub text st (cert_end - st) in
        let fp = ref "" and idk = ref None and sk = ref None and exp = ref 0. in
        let crosscert = ref "" in
        let rec go = function
          | [] -> ()
          | l :: rest -> (
              match words l with
              | [ "fingerprint"; f ] -> fp := String.uppercase_ascii f; go rest
              | "dir-key-expires" :: d :: t :: _ -> exp := parse_time d t; go rest
              | [ "dir-identity-key" ] -> let b, rest = pem_body rest in idk := Some (Crypto.Rsa.of_der b); go rest
              | [ "dir-signing-key" ] -> let b, rest = pem_body rest in sk := Some (Crypto.Rsa.of_der b); go rest
              | [ "dir-key-crosscert" ] -> let b, rest = pem_body rest in crosscert := b; go rest
              | _ -> go rest)
        in
        go (lines signed);
        let cert_sig, _ =
          pem_body (lines (String.sub text cert_end (String.length text - cert_end)))
        in
        match !idk, !sk with
        | Some identity_key, Some signing_key ->
            (* identity key must hash to the fingerprint *)
            if Wire.hex (Crypto.Rsa.digest identity_key) <> !fp then None
            (* certification: identity key signs SHA1 of the cert *)
            else if not (Crypto.Rsa.verify identity_key ~digest:(Crypto.sha1 signed) cert_sig) then None
            (* cross-cert: signing key signs SHA1(DER(identity key)) *)
            else if not (Crypto.Rsa.verify signing_key ~digest:(Crypto.Rsa.digest identity_key) !crosscert) then None
            else Some { fingerprint = !fp; identity_key; signing_key; expires = !exp }
        | _ -> None
      with _ -> None)
    starts

(* Verify consensus signatures. [trusted] = v3ident hex list.
   Requires signatures from more than half of the trusted authorities. *)
let verify_consensus ~now ~trusted ~certs c =
  let good =
    List.filter
      (fun s ->
        List.mem s.identity trusted
        (* the certificate of this authority for the signing key this
           signature names, not just any certificate of the authority *)
        && (match
              List.find_opt
                (fun ac -> ac.fingerprint = s.identity && Wire.hex (Crypto.Rsa.digest ac.signing_key) = s.signing_key_digest)
                certs
            with
            | None -> false
            | Some ac ->
                ac.expires > now
                && Wire.hex (Crypto.Rsa.digest ac.signing_key) = s.signing_key_digest
                && (match s.alg with
                    | "sha256" -> Crypto.Rsa.verify ac.signing_key ~digest:c.digest_sha256 s.sig_
                    | "sha1" -> Crypto.Rsa.verify ac.signing_key ~digest:c.digest_sha1 s.sig_
                    | _ -> false)))
      c.signatures
  in
  let ids = List.sort_uniq compare (List.map (fun s -> s.identity) good) in
  let need = (List.length trusted / 2) + 1 in
  if List.length ids < need then
    Error (Printf.sprintf "consensus: only %d/%d valid authority signatures" (List.length ids) need)
  else if now > c.valid_until +. 3600. then Error "consensus: expired"
  else if now < c.valid_after -. 3600. then Error "consensus: not yet valid (clock?)"
  else Ok (List.length ids)

(* ---------------- Microdescriptors ---------------- *)

type portrange = int * int

type microdesc = {
  digest : string; (* sha256 of text *)
  ntor_key : string; (* 32 bytes *)
  ed_id : string option;
  policy : [ `Accept of portrange list | `Reject of portrange list ];
  family : string list; (* "family": $FINGERPRINTs and nicknames *)
  family_ids : string list; (* "family-ids": shared family keys, e.g. "ed25519:..." *)
}

let parse_ports s =
  List.map
    (fun p ->
      match String.index_opt p '-' with
      | Some i -> (int_of_string (String.sub p 0 i), int_of_string (String.sub p (i + 1) (String.length p - i - 1)))
      | None -> let n = int_of_string p in (n, n))
    (String.split_on_char ',' s)

let policy_allows md port =
  let inr = List.exists (fun (a, b) -> port >= a && port <= b) in
  match md.policy with `Accept l -> inr l | `Reject l -> not (inr l)

(* Split concatenated microdescriptors. Each begins with "onion-key". *)
let parse_microdescs text =
  let rec starts from acc =
    let next =
      if from = 0 && Wire.starts_with ~prefix:"onion-key" text then Some 0
      else Option.map (fun i -> i - String.length "onion-key") (find_after text ~from "\nonion-key")
    in
    match next with
    | Some i when i >= from -> starts (i + 1) (i :: acc)
    | _ -> List.rev acc
  in
  let st = starts 0 [] in
  let bounds l =
    let rec go acc = function
      | a :: (b :: _ as rest) -> go ((a, b) :: acc) rest
      | [ a ] -> List.rev ((a, String.length text) :: acc)
      | [] -> List.rev acc
    in
    go [] l
  in
  List.filter_map
    (fun (a, b) ->
      let t = String.sub text a (b - a) in
      try
        let ntor = ref "" and ed = ref None and pol = ref (`Reject [ (1, 65535) ]) and fam = ref [] and fids = ref [] in
        List.iter
          (fun l ->
            match words l with
            | [ "ntor-onion-key"; k ] -> ntor := Wire.b64_decode k
            | [ "id"; "ed25519"; k ] -> ed := Some (Wire.b64_decode k)
            | [ "p"; "accept"; ps ] -> pol := `Accept (parse_ports ps)
            | [ "p"; "reject"; ps ] -> pol := `Reject (parse_ports ps)
            | "family" :: f -> fam := f
            | "family-ids" :: ids -> fids := ids
            | _ -> ())
          (lines t);
        if String.length !ntor <> 32 then None
        else
          Some { digest = Crypto.sha256 t; ntor_key = !ntor; ed_id = !ed; policy = !pol; family = !fam; family_ids = !fids }
      with _ -> None)
    (bounds st)
