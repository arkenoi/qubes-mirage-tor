(* Directory documents: microdescriptor consensus, authority key
   certificates, microdescriptors (dir-spec/). *)

(* bound: one certificate's signed text, at most max_cert (32 KB, checked by the only caller); transient *)
let lines s = String.split_on_char '\n' s

(* The fields of a line, separated by spaces (runs of them count as one),
   in one scan: at most [max] of them, or the document fails. Splitting
   first and dropping the empty strings after (what this replaced) made a
   16-byte string and a 24-byte list cell of every space: 2 MB of spaces
   on an unauthenticated line was +77 MB (C tor's tokenizer stops at
   MAX_ARGS, 512, too). *)
let max_fields = 512

let fields ?(max = max_fields) l =
  let n = String.length l in
  let rec skip i = if i < n && l.[i] = ' ' then skip (i + 1) else i in
  let rec word j = if j < n && l.[j] <> ' ' then word (j + 1) else j in
  (* bound: at most [max] fields a line, then the document fails *)
  let rec go i k acc =
    let i = skip i in
    if i >= n then List.rev acc
    else if k >= max then failwith "directory document: too many fields on a line"
    else
      let j = word i in
      go j (k + 1) (String.sub l i (j - i) :: acc)
  in
  go 0 0 []

let words l = fields l

(* [f] on each line of [s] from [from] up to [upto], one substring at a
   time: a document is never held as a list of all its lines (an empty
   line costs 40 bytes of heap in such a list: 2 MB of newlines was 80 MB).
   A line longer than [max_line] fails the document before it is copied
   (64 KB: the longest lines served are family lines of about 15 KB). *)
let max_line = 65536

let iter_lines ?(from = 0) ?upto ?(max_line = max_line) s f =
  let upto = match upto with Some u -> u | None -> String.length s in
  let rec go i =
    if i < upto then begin
      let j = match String.index_from_opt s i '\n' with Some j when j < upto -> j | _ -> upto in
      if j - i > max_line then failwith "directory document: line too long";
      f (String.sub s i (j - i));
      go (j + 1)
    end
  in
  go from

(* the lines from [from] up to [upto], as a list, for the small pieces
   (one certificate, one microdescriptor) that are parsed whole *)
let lines_of ?(from = 0) ?upto s =
  let acc = ref [] in
  (* bound: the lines of one certificate's signature, within max_cert (32 KB, checked by the only caller); transient *)
  iter_lines ~from ?upto s (fun l -> acc := l :: !acc);
  List.rev !acc

let sha256_sub s off len = Digestif.SHA256.(to_raw_string (digest_string ~off ~len s))
let sha1_sub s off len = Digestif.SHA1.(to_raw_string (digest_string ~off ~len s))

let parse_time date time =
  (* "YYYY-MM-DD" "HH:MM:SS" -> seconds since epoch *)
  Scanf.sscanf (date ^ " " ^ time) "%d-%d-%d %d:%d:%d" (fun y mo d h mi s ->
      match Ptime.of_date_time ((y, mo, d), ((h, mi, s), 0)) with
      | Some t -> Ptime.to_float_s t
      | None -> failwith "bad time")

(* Find the index just after [needle] starting at [from], in the first
   [upto] bytes of [s] (all of it by default). *)
let find_after ?upto s ~from needle =
  let nl = String.length needle and sl = match upto with Some u -> u | None -> String.length s in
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
  srv_previous : string option; (* shared random values, 32 bytes (rend-spec-v3 2.3) *)
  srv_current : string option;
  digest_sha256 : string; (* of the signed portion *)
  digest_sha1 : string;
  signatures : signature list;
}

(* The flags anything reads. A relay keeps only these of its "s" line, as
   shared constant strings (a list per combination, made once a reader):
   nothing a directory chose is hashed or kept for them. Asking for any
   other flag is a programming error, not a relay without it. *)
let known_flags = [| "BadExit"; "Exit"; "Fast"; "Guard"; "HSDir"; "MiddleOnly"; "Running"; "Stable"; "V2Dir"; "Valid" |]

let flag_bit f =
  let rec go i = if i = Array.length known_flags then None else if known_flags.(i) = f then Some i else go (i + 1) in
  go 0

let has_flag r f =
  if flag_bit f = None then invalid_arg ("Netdoc.has_flag: not a known flag: " ^ f);
  List.mem f r.flags

let kv_list ws =
  List.filter_map
    (fun w ->
      match String.index_opt w '=' with
      | Some i -> (
          try Some (String.sub w 0 i, int_of_string (String.sub w (i + 1) (String.length w - i - 1)))
          with _ -> None)
      | None -> None)
    ws

(* A consensus parameter's value as C tor reads it: tor_parse_long(v, 10,
   INT32_MIN, INT32_MAX), an optional sign and decimal digits only (OCaml's
   int_of_string would also take 0x.., 0o.., 0b.. and 1_000). C tor rejects
   a consensus with such a value (ns_parse.c); here it is only dropped. *)
let int32_dec s =
  let n = String.length s in
  let i = if n > 0 && (s.[0] = '+' || s.[0] = '-') then 1 else 0 in
  if n = i || n - i > 10 || not (String.for_all (fun c -> c >= '0' && c <= '9') (String.sub s i (n - i))) then None
  else
    let v = int_of_string (String.sub s i (n - i)) in
    let v = if s.[0] = '-' then -v else v in
    if v < -0x8000_0000 || v > 0x7fff_ffff then None else Some v

let param_list ws =
  List.filter_map
    (fun w ->
      match String.index_opt w '=' with
      | Some i -> Option.map (fun v -> (String.sub w 0 i, v)) (int32_dec (String.sub w (i + 1) (String.length w - i - 1)))
      | None -> None)
    ws

(* A consensus is read as it arrives, line by line, in pieces of any size
   (Client.fetch_consensus feeds it the reply cell by cell): its text is
   never held. The signed span ends with the keyword of the first
   signature line, so the content is every line before that one; after
   it, nothing but signatures may follow. The digests of the span are
   taken as it goes, the body parsed into a consensus that nothing uses
   until its signatures and times are checked (Client.get_consensus_from):
   an unsigned document costs its parse, bounded by the reply's size
   (Client.max_consensus) and max_relays, and is dropped on the first
   error or bad signature. Reading the text first and parsing it once
   verified kept the whole text (and its reply buffer, an eighth more)
   beside the consensus held and the new parse: 4.7 MB of a refresh's
   peak, the largest there was (regress refresh_peak). *)

let max_signatures = 32 (* 9 authorities, two algorithms each, and room *)
let max_pem = 8192 (* characters in one signature object *)
let max_sig_line = 1024 (* a line of the signature section: 64 base64 characters, or a directory-signature line of about 110 *)
let max_relays = 20_000 (* about 10,000 today *)

(* What a consensus being read may keep, in bytes as charged below (the
   relays' records and strings, the flag lists): a genuine one of 10,000
   relays is about 2 MB, so is charged about that (Obj.reachable_words:
   2.0 MB). The parse runs before the signatures are checked, so this is
   what an unauthenticated cache can make us hold, as the reply's text
   was before it was parsed as it arrived (at most the 6 MB reply). Past
   it the document fails. Without it, flag lines of 400 one-letter flags
   (1.2 KB each) were kept as 20 KB a relay: 76 MB for 3.8 MB of reply
   (regress dir_flags). *)
let max_parsed = 6 lsl 20

(* Values that many microdescriptors repeat are kept once and shared
   (interned): about 200 distinct exit policies serve 9,500 of them; kept
   apart, the policies were 6.3 MB of 8.1 MB. A table is keyed by the line
   as served and holds at most [max_interned] entries; when full it starts
   again (what was shared stays shared). Only microdescriptors whose digest
   a verified consensus lists are parsed, so no unverified line reaches a
   table. The consensus's flag lines are not interned: see [known_flags]. *)
let max_interned = 4096

let interned tbl key make =
  match Hashtbl.find_opt tbl key with
  | Some v -> v
  | None ->
      let v = make () in
      if Hashtbl.length tbl >= max_interned then Hashtbl.reset tbl;
      (* bound: max_interned entries, then the table starts again *)
      Hashtbl.add tbl key v;
      v


type consensus_reader = { feed : string -> int -> int -> unit; finish : unit -> consensus }

let consensus_reader () =
  let prefix = "network-status-version 3 microdesc" and sig_kw = "directory-signature " in
  let sha256 = ref Digestif.SHA256.empty and sha1 = ref Digestif.SHA1.empty in
  let hash s off len =
    sha256 := Digestif.SHA256.feed_string !sha256 ~off ~len s;
    sha1 := Digestif.SHA1.feed_string !sha1 ~off ~len s
  in
  (* the body *)
  let va = ref 0. and fu = ref 0. and vu = ref 0. in
  let relays = ref [] and n = ref 0 and weights = ref [] and params = ref [] in
  (* bound: one list per combination of known_flags (1024), each charged once *)
  let flag_sets = Array.make (1 lsl Array.length known_flags) None in
  let srv_prev = ref None and srv_cur = ref None in
  let srv v = match Base64.decode v with Ok d when String.length d = 32 -> Some d | _ -> None in
  let cur = ref None in
  let parsed = ref 0 in
  let charge k =
    parsed := !parsed + k;
    if !parsed > max_parsed then failwith "consensus: too large once parsed"
  in
  (* a string kept: its bytes and header, rounded to words *)
  let str x = (String.length x + 16) land lnot 7 in
  let push () =
    match !cur with
    | Some r ->
        incr n;
        if !n > max_relays then failwith "consensus: too many relays";
        (* the record (9 words), its address (boxed), the list cell, the array slot *)
        charge (72 + 24 + 24 + 8 + str r.nickname + str r.rsa_id + str r.md_digest);
        (* bound: max_relays (20,000), the consensus failing past it (checked above); becomes the consensus array *)
        relays := r :: !relays;
        cur := None
    | None -> ()
  in
  let body_line l =
    match words l with
    | "valid-after" :: d :: t :: _ -> va := parse_time d t
    | "fresh-until" :: d :: t :: _ -> fu := parse_time d t
    | "valid-until" :: d :: t :: _ -> vu := parse_time d t
    | "params" :: ws -> params := param_list ws
    | [ "shared-rand-previous-value"; _; v ] -> srv_prev := srv v
    | [ "shared-rand-current-value"; _; v ] -> srv_cur := srv v
    | "bandwidth-weights" :: ws -> weights := kv_list ws
    | [ "r"; nick; id; _date; _time; ip; orp; dirp ] ->
        push ();
        cur :=
          Some
            { nickname = nick; rsa_id = Wire.b64_decode id; ip = Ipaddr.V4.of_string_exn ip;
              or_port = int_of_string orp; dir_port = int_of_string dirp; flags = []; bw = 0; md_digest = "" }
    | "s" :: fl -> (
        match !cur with
        (* the known flags of the line, as a mask; a list per mask, its cells charged once *)
        | Some r ->
            let m = List.fold_left (fun m f -> match flag_bit f with Some i -> m lor (1 lsl i) | None -> m) 0 fl in
            let flags =
              match flag_sets.(m) with
              | Some l -> l
              | None ->
                  let l = List.filter (fun f -> match flag_bit f with Some i -> m land (1 lsl i) <> 0 | None -> false) (Array.to_list known_flags) in
                  charge (24 * List.length l);
                  flag_sets.(m) <- Some l;
                  l
            in
            cur := Some { r with flags }
        | None -> ())
    | "w" :: ws -> (
        match !cur, List.assoc_opt "Bandwidth" (kv_list ws) with
        | Some r, Some bw -> cur := Some { r with bw }
        | _ -> ())
    | [ "m"; d ] -> (match !cur with Some r -> cur := Some { r with md_digest = Wire.b64_decode d } | None -> ())
    | "directory-footer" :: _ -> push ()
    | _ -> ()
  in
  (* Lines are parsed before the signatures are checked: what fails here
     fails with a fixed text, never one that carries the directory's bytes
     (an address field is up to 64 KB, and the error reaches the log and
     dom0's status line). The reader's own failures are fixed texts. *)
  let body_line l =
    try body_line l with
    | Failure _ as e -> raise e
    | (Out_of_memory | Stack_overflow) as e -> raise e
    | _ -> failwith "consensus: malformed line"
  in
  (* the signatures; state: expecting a signature line, a BEGIN line, or object lines *)
  let sigs = ref [] and nsig = ref 0 in
  let st = ref `Sig and pending = ref None and obj = Buffer.create 512 in
  let sig_line l =
    if String.length l > max_sig_line then failwith "directory document: line too long";
    match !st with
    | `Sig -> (
        match words l with
        | [] -> ()
        | "directory-signature" :: args ->
            let alg, identity, skd =
              match args with
              | [ a; i; k ] -> (a, i, k)
              | [ i; k ] -> ("sha1", i, k)
              | _ -> failwith "bad directory-signature"
            in
            incr nsig;
            if !nsig > max_signatures then failwith "consensus: too many signatures";
            pending := Some (alg, String.uppercase_ascii identity, String.uppercase_ascii skd);
            st := `Begin
        | _ -> failwith "consensus: unsigned content after the signatures")
    | `Begin ->
        if Wire.starts_with ~prefix:"-----BEGIN" l then (Buffer.clear obj; st := `Obj) else failwith "expected object"
    | `Obj ->
        if Wire.starts_with ~prefix:"-----END" l then begin
          let sig_ = match Base64.decode (Buffer.contents obj) with Ok v -> v | Error (`Msg _) -> failwith "consensus: bad signature object" in
          (match !pending with
           (* bound: max_signatures, checked above *)
           | Some (alg, identity, signing_key_digest) -> sigs := { alg; identity; signing_key_digest; sig_ } :: !sigs
           | None -> ());
          pending := None;
          st := `Sig
        end
        else begin
          let l = String.trim l in
          (* bound: max_pem characters, checked before they are added; the document fails past it *)
          if Buffer.length obj + String.length l > max_pem then failwith "consensus: signature object too long";
          Buffer.add_string obj l
        end
  in
  (* The signed span is hashed in runs of about 4 KB, not twice a line:
     each feed copies both contexts, so 6 MB of newlines allocated 5.7 GB.
     Flushed before the first signature line's keyword. *)
  let hbuf = Buffer.create 4096 in
  let flush () =
    if Buffer.length hbuf > 0 then begin
      let t = Buffer.contents hbuf in
      Buffer.clear hbuf;
      hash t 0 (String.length t)
    end
  in
  let hash_line l =
    if String.length l >= 4096 then begin
      flush ();
      hash l 0 (String.length l);
      hash "\n" 0 1
    end
    else begin
      (* bound: 4 KB, flushed past it *)
      Buffer.add_string hbuf l;
      Buffer.add_char hbuf '\n';
      if Buffer.length hbuf >= 4096 then flush ()
    end
  in
  let phase = ref `First in
  (* a whole line, without its newline *)
  let line l =
    match !phase with
    | `First ->
        if not (Wire.starts_with ~prefix l) then failwith "not a microdesc consensus";
        phase := `Body;
        hash_line l;
        body_line l
    | `Body ->
        if Wire.starts_with ~prefix:sig_kw l then begin
          flush ();
          hash sig_kw 0 (String.length sig_kw);
          phase := `Sigs;
          sig_line l
        end
        else begin
          hash_line l;
          body_line l
        end
    | `Sigs -> sig_line l
  in
  (* the line not ended yet: at most max_line bytes (max_sig_line among the signatures), then the document fails *)
  let carry = Buffer.create 256 in
  let limit () = match !phase with `Sigs -> max_sig_line | `First | `Body -> max_line in
  let too_long () = failwith "directory document: line too long" in
  let feed s off len =
    let stop = off + len in
    let rec go i =
      if i < stop then
        match String.index_from_opt s i '\n' with
        | Some j when j < stop ->
            if Buffer.length carry = 0 then begin
              if j - i > limit () then too_long ();
              line (String.sub s i (j - i))
            end
            else begin
              if Buffer.length carry + (j - i) > limit () then too_long ();
              (* bound: limit (), checked above *)
              Buffer.add_substring carry s i (j - i);
              let l = Buffer.contents carry in
              Buffer.clear carry;
              line l
            end;
            go (j + 1)
        | _ ->
            if Buffer.length carry + (stop - i) > limit () then too_long ();
            (* bound: limit (), checked above *)
            Buffer.add_substring carry s i (stop - i)
    in
    go off
  in
  let finish () =
    if Buffer.length carry > 0 then begin
      let l = Buffer.contents carry in
      Buffer.reset carry;
      line l
    end;
    (match !phase with
     | `First -> failwith "not a microdesc consensus"
     | `Body -> failwith "no signatures"
     | `Sigs -> ());
    (match !st with `Sig -> () | `Begin -> failwith "expected object" | `Obj -> failwith "unterminated object");
    push ();
    { valid_after = !va; fresh_until = !fu; valid_until = !vu; relays = Array.of_list (List.rev !relays);
      weights = !weights; params = !params; srv_previous = !srv_prev; srv_current = !srv_cur;
      digest_sha256 = Digestif.SHA256.(to_raw_string (get !sha256)); digest_sha1 = Digestif.SHA1.(to_raw_string (get !sha1));
      signatures = List.rev !sigs }
  in
  { feed; finish }

(* A whole text at once: for tests and the cached consensus. Nothing in it
   is used before verify_consensus. *)
let parse_consensus text =
  let r = consensus_reader () in
  r.feed text 0 (String.length text);
  r.finish ()

(* ---------------- Authority key certificates ---------------- *)

type authority_cert = {
  fingerprint : string; (* hex, = v3ident *)
  identity_key : Crypto.Rsa.t;
  signing_key : Crypto.Rsa.t;
  expires : float;
  text : string; (* the certificate as served, its certification included *)
}

(* A /tor/keys/... response can contain several certificates. Each starts
   at a line beginning "dir-key-certificate-version" and ends with its own
   certification object, before the next one starts: one pass over the
   reply (the old search from every occurrence of the keyword to the end
   was quadratic: 1 MB took 11 minutes). At most [max_certs] certificates of
   at most [max_cert] bytes each are looked at. *)
let max_certs = 16
let max_cert = 32768
let cert_kw = "dir-key-certificate-version"

let parse_authority_certs text =
  let n = String.length text in
  (* line-anchored starts, in order *)
  let rec starts from acc k =
    if k >= max_certs then List.rev acc
    else
      match find_after text ~from cert_kw with
      | None -> List.rev acc
      | Some e ->
          let i = e - String.length cert_kw in
          if i = 0 || text.[i - 1] = '\n' then starts e (i :: acc) (k + 1) else starts e acc k
  in
  let st = starts 0 [] 0 in
  let rec bounds = function
    | a :: (b :: _ as rest) -> (a, b) :: bounds rest
    | [ a ] -> [ (a, n) ]
    | [] -> []
  in
  List.filter_map
    (fun (st, limit) ->
      try
        if limit - st > max_cert then failwith "certificate too long";
        let cert_end =
          match find_after text ~from:st "\ndir-key-certification\n" with
          | Some i when i <= limit -> i
          | _ -> failwith "no certification"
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
        let sig_lines = lines_of ~from:cert_end ~upto:limit text in
        let cert_sig, rest = pem_body sig_lines in
        (* the text kept: up to the end of the certification object *)
        let consumed = List.fold_left (fun a l -> a + String.length l + 1) 0 sig_lines - List.fold_left (fun a l -> a + String.length l + 1) 0 rest in
        let text_end = min limit (cert_end + consumed) in
        match !idk, !sk with
        | Some identity_key, Some signing_key ->
            (* identity key must hash to the fingerprint *)
            if Wire.hex (Crypto.Rsa.digest identity_key) <> !fp then None
            (* certification: identity key signs SHA1 of the cert *)
            else if not (Crypto.Rsa.verify identity_key ~digest:(Crypto.sha1 signed) cert_sig) then None
            (* cross-cert: signing key signs SHA1(DER(identity key)) *)
            else if not (Crypto.Rsa.verify signing_key ~digest:(Crypto.Rsa.digest identity_key) !crosscert) then None
            else
              Some { fingerprint = !fp; identity_key; signing_key; expires = !exp; text = String.sub text st (text_end - st) }
        | _ -> None
      with _ -> None)
    (bounds st)

(* Consensus signatures: [trusted] = v3ident hex list. Good signatures
   from more than half of the trusted authorities are needed. *)
let check_signatures ~now ~trusted ~certs ~digest_sha256 ~digest_sha1 signatures =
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
                    | "sha256" -> Crypto.Rsa.verify ac.signing_key ~digest:digest_sha256 s.sig_
                    | "sha1" -> Crypto.Rsa.verify ac.signing_key ~digest:digest_sha1 s.sig_
                    | _ -> false)))
      signatures
  in
  let ids = List.sort_uniq compare (List.map (fun s -> s.identity) good) in
  let need = (List.length trusted / 2) + 1 in
  if List.length ids < need then
    Error (Printf.sprintf "consensus: only %d/%d valid authority signatures" (List.length ids) need)
  else Ok (List.length ids)

let check_times ~now c =
  if now > c.valid_until +. 3600. then Error "consensus: expired"
  else if now < c.valid_after -. 3600. then Error "consensus: not yet valid (clock?)"
  else Ok ()

let verify_consensus ~now ~trusted ~certs c =
  match
    check_signatures ~now ~trusted ~certs ~digest_sha256:c.digest_sha256 ~digest_sha1:c.digest_sha1 c.signatures
  with
  | Error e -> Error e
  | Ok n -> ( match check_times ~now c with Error e -> Error e | Ok () -> Ok n)

(* ---------------- Microdescriptors ---------------- *)

type portrange = int * int

type microdesc = {
  digest : string; (* sha256 of text *)
  ntor_key : string; (* 32 bytes *)
  ed_id : string option;
  policy : [ `Accept of portrange list | `Reject of portrange list ];
  policy6 : [ `Accept of portrange list | `Reject of portrange list ]; (* "p6"; none: no IPv6 exit *)
  family : string; (* "family": the RSA ids of its $FINGERPRINTs (20 bytes each), sorted, each once; nicknames dropped *)
  crowded : bool; (* its family line lists more than [max_family] ids: the relay is not used *)
  family_ids : string list; (* "family-ids": shared family keys, e.g. "ed25519:..." *)
}

(* shared by every batch of microdescriptors parsed: policies by their
   line, family-ids lists by theirs, families by the ids they list *)
let policies : (string, [ `Accept of portrange list | `Reject of portrange list ]) Hashtbl.t = Hashtbl.create 512
let id_lists : (string, string list) Hashtbl.t = Hashtbl.create 512
let families : (string, string) Hashtbl.t = Hashtbl.create 512

(* Families are interned by their value (the key is the value: no second
   copy). A family is up to 10 KB, so the table is bounded in bytes too:
   past [max_families_bytes] (about June's distinct families, 2 MB) or
   [max_interned] entries it starts again; what microdescriptors hold
   stays theirs. *)
let max_families_bytes = 2 lsl 20
let families_bytes = ref 0

let intern_family packed =
  match Hashtbl.find_opt families packed with
  | Some v -> v
  | None ->
      if Hashtbl.length families >= max_interned || !families_bytes + String.length packed > max_families_bytes then begin
        Hashtbl.reset families;
        families_bytes := 0
      end;
      (* bound: max_families_bytes and max_interned entries, then the table starts again *)
      Hashtbl.add families packed packed;
      families_bytes := !families_bytes + String.length packed;
      packed

(* A family line: only its $-fingerprints ("$" and 40 hex digits, either
   case) are ever matched (Client.in_family), so they are kept as one
   string of their 20-byte ids, sorted and each once, shared by every line
   that lists the same set (as C tor's nodefamily_t). A list cell and a
   string a member held 67 MB of June's microdescriptors. More than
   [max_family] ids: [None], the relay is not used (its microdescriptor is
   kept, so that it is not fetched again and again). Read in one scan, not
   split: the line is the relay operator's to make long. *)
let max_family = 512

let hex_val c = match c with '0' .. '9' -> Char.code c - 48 | 'a' .. 'f' -> Char.code c - 87 | 'A' .. 'F' -> Char.code c - 55 | _ -> -1

let parse_family l =
  let n = String.length l in
  let is_id i j = j - i = 41 && l.[i] = '$' && (let ok = ref true in for k = i + 1 to j - 1 do if hex_val l.[k] < 0 then ok := false done; !ok) in
  let rec count i k =
    if i >= n then k
    else if l.[i] = ' ' then count (i + 1) k
    else
      let j = match String.index_from_opt l i ' ' with Some j -> j | None -> n in
      count j (if is_id i j then k + 1 else k)
  in
  let k = count (String.length "family") 0 in
  if k > max_family then None
  else begin
    (* bound: max_family ids, checked above *)
    let ids = Array.make k "" in
    let rec fill i m =
      if i < n then
        if l.[i] = ' ' then fill (i + 1) m
        else
          let j = match String.index_from_opt l i ' ' with Some j -> j | None -> n in
          if is_id i j then begin
            ids.(m) <- String.init 20 (fun b -> Char.chr ((hex_val l.[i + 1 + (2 * b)] lsl 4) lor hex_val l.[i + 2 + (2 * b)]));
            fill j (m + 1)
          end
          else fill j m
    in
    fill (String.length "family") 0;
    Array.sort compare ids;
    let b = Buffer.create (20 * k) in
    (* bound: 20 bytes an id, max_family ids *)
    Array.iteri (fun i id -> if i = 0 || id <> ids.(i - 1) then Buffer.add_string b id) ids;
    Some (intern_family (Buffer.contents b))
  end

(* [id] (20 bytes) is in [family] (as parse_family makes it): a binary
   search, nothing allocated *)
let family_has family id =
  let cmp k =
    (* compare id with the k-th 20 bytes of family *)
    let rec go b =
      if b = 20 then 0
      else
        let c = Char.compare id.[b] family.[(20 * k) + b] in
        if c <> 0 then c else go (b + 1)
    in
    go 0
  in
  let rec search lo hi = lo < hi && (let mid = (lo + hi) / 2 in let c = cmp mid in c = 0 || if c < 0 then search lo mid else search (mid + 1) hi) in
  String.length id = 20 && search 0 (String.length family / 20)

let parse_ports s =
  List.map
    (fun p ->
      match String.index_opt p '-' with
      | Some i -> (int_of_string (String.sub p 0 i), int_of_string (String.sub p (i + 1) (String.length p - i - 1)))
      | None -> let n = int_of_string p in (n, n))
    (* bound: the ports of one p or p6 line (a line is at most 64 KB, iter_lines); interned per distinct policy *)
    (String.split_on_char ',' s)

let allows policy port =
  let inr = List.exists (fun (a, b) -> port >= a && port <= b) in
  match policy with `Accept l -> inr l | `Reject l -> not (inr l)

let policy_allows md port = allows md.policy port

(* the exit connects to IPv6 addresses on [port] (C tor's check before it
   tells an exit that IPv6 is fine) *)
let policy6_allows md port = allows md.policy6 port

(* the exit allows some port: C tor sends a RESOLVE only to such an exit
   (connection_ap_can_use_exit: node_exit_policy_rejects_all). A sweep
   over the ranges, not over the ports: path selection asks this of every
   relay in the consensus. *)
let exits_somewhere md =
  let clip (a, b) = (max a 1, min b 65535) in
  match md.policy with
  | `Accept l -> List.exists (fun r -> let a, b = clip r in a <= b) l
  | `Reject l ->
      (* is some port in 1-65535 outside every rejected range? *)
      let rs = List.sort compare (List.filter (fun (a, b) -> a <= b) (List.map clip l)) in
      let rec gap next = function [] -> next <= 65535 | (a, b) :: rest -> a > next || gap (max next (b + 1)) rest in
      gap 1 rs

(* Split concatenated microdescriptors: each begins with a line
   "onion-key". A slice is parsed only if its SHA-256 is [wanted] (a digest
   a verified consensus lists, that we asked for): other bytes are hashed,
   never parsed. *)
let parse_microdescs ?(wanted = fun _ -> true) text =
  let n = String.length text in
  (* each wanted digest parsed once: a reply that repeats one is not parsed
     again for each copy *)
  let seen = Hashtbl.create 64 in
  let next_start from =
    if from = 0 && Wire.starts_with ~prefix:"onion-key" text then Some 0
    else Option.map (fun i -> i - String.length "onion-key") (find_after text ~from:(max 0 (from - 1)) "\nonion-key")
  in
  let parse a b =
    let t = String.sub text a (b - a) in
    try
      let ntor = ref "" and ed = ref None and pol = ref (`Reject [ (1, 65535) ]) and pol6 = ref (`Reject [ (1, 65535) ]) in
      let fam = ref (Some "") and fids = ref [] in
      iter_lines t (fun l ->
          if l = "family" || Wire.starts_with ~prefix:"family " l then fam := parse_family l
          else
          match words l with
          | [ "ntor-onion-key"; k ] -> ntor := Wire.b64_decode k
          | [ "id"; "ed25519"; k ] -> ed := Some (Wire.b64_decode k)
          | [ "p"; "accept"; ps ] -> pol := interned policies l (fun () -> `Accept (parse_ports ps))
          | [ "p"; "reject"; ps ] -> pol := interned policies l (fun () -> `Reject (parse_ports ps))
          | [ "p6"; "accept"; ps ] -> pol6 := interned policies l (fun () -> `Accept (parse_ports ps))
          | [ "p6"; "reject"; ps ] -> pol6 := interned policies l (fun () -> `Reject (parse_ports ps))
          | "family-ids" :: ids -> fids := interned id_lists l (fun () -> ids)
          | _ -> ());
      if String.length !ntor <> 32 then None
      else
        let family, crowded = match !fam with Some f -> (f, false) | None -> ("", true) in
        Some { digest = Crypto.sha256 t; ntor_key = !ntor; ed_id = !ed; policy = !pol; policy6 = !pol6; family; crowded; family_ids = !fids }
    with _ -> None
  in
  let rec go from acc =
    match next_start from with
    | Some a when a >= from || (from = 0 && a = 0) -> (
        let b = match next_start (a + 1) with Some b when b > a -> b | _ -> n in
        let d = sha256_sub text a (b - a) in
        let acc =
          if wanted d && not (Hashtbl.mem seen d) then begin
            (* bound: one entry per wanted digest (a batch asks for at most md_batch) *)
            Hashtbl.replace seen d ();
            match parse a b with Some m -> m :: acc | None -> acc
          end
          else acc
        in
        if b >= n then List.rev acc else go b acc)
    | _ -> List.rev acc
  in
  go 0 []
