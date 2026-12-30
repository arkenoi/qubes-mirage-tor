(* Offline checks of the control port (unikernel/control.ml, symlinked
   here): what stem, the Whonix helpers and Tor Browser send, byte for
   byte, against what onion-grater with Whonix's default profile answers;
   the line rules; the version string against stem's own pattern; the
   date format; the session caps; NEWNYM's rate limit; and a seeded fuzzer.

     controltest                  every check, with a short fuzz run
     controltest fuzz N [SEED]    the fuzzer alone, N inputs
     controltest vectors FILE     compare with vectors from another model
                                  (lines "hex-input hex-output effects") *)

let failed = ref 0
let checks = ref 0

let check name ok fmt =
  Printf.ksprintf
    (fun s ->
      incr checks;
      if not ok then incr failed;
      Printf.printf "%s %s%s\n%!" (if ok then "PASS" else "FAIL") name (if s = "" then "" else ": " ^ s))
    fmt

let v = Control.version
let before = { Control.version = v; circuit_established = false; consensus = None; socks = Control.socks_listeners; now = 0. }

(* a real consensus' times: valid-after 2026-12-17 13:00:00 *)
let va = 1797512400.
let after = { before with circuit_established = true; consensus = Some (va, va +. 3600., va +. 10800.) }

(* Feed [input] in [chunks] (lengths, the rest in one): the replies written
   in order, the effects, and whether the session ended (by Close or QUIT) *)
let run ?(chunks = []) ?(a = before) input =
  let t = Control.create () in
  let out = Buffer.create 256 and effects = ref [] and closed = ref false in
  let rec feed s pos =
    if not !closed then
      match Control.step t a s pos with
      | _, Control.Input -> ()
      | _, Control.Close -> closed := true
      | pos, Control.Reply (r, e) ->
          Buffer.add_string out r;
          (match e with
           | Control.Nothing -> ()
           | Control.Newnym -> effects := "newnym" :: !effects
           | Control.Quit -> effects := "quit" :: !effects; closed := true);
          feed s pos
  in
  let n = String.length input in
  let rec go off cs =
    match cs with
    | k :: rest when off + k < n -> feed (String.sub input off k) 0; go (off + k) rest
    | _ -> feed (String.sub input off (n - off)) 0
  in
  go 0 chunks;
  (Buffer.contents out, List.rev !effects, !closed, t)

let ok = "250 OK\r\n"
let f510 = "510 Command filtered\r\n"
let pinfo = "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"0.4.8.25 (qubes-mirage-tor)\"\r\n250 OK\r\n"
let vinfo = "250-version=0.4.8.25 (qubes-mirage-tor)\r\n250 OK\r\n"
let ce b = Printf.sprintf "250-status/circuit-established=%d\r\n250 OK\r\n" (if b then 1 else 0)

let transcript name ?chunks ?a input want ?(effects = []) ?(closed = false) () =
  let out, eff, cl, _ = run ?chunks ?a input in
  check name (out = want && eff = effects && cl = closed) "%s" (if out = want then "" else Printf.sprintf "got %S, want %S (effects %s, closed %b)" out want (String.concat "," eff) cl)

(* ---- the clients, as their sources send ---- *)

(* stem 1.8.2: connect() -> authenticate() (PROTOCOLINFO 1, AUTHENTICATE),
   Controller(): _post_authentication (SETEVENTS with no events: "SETEVENTS "
   with its trailing space; GETCONF __OwningControllerProcess), then
   add_event_listener three times (GETINFO version once, SETEVENTS growing);
   then the helper's GETINFO. connection.py:1014, 662; control.py:4064,
   4015, 1255-1278, 1076-1099, 3265 *)
let stem_handshake =
  "PROTOCOLINFO 1\r\nAUTHENTICATE\r\nSETEVENTS \r\nGETCONF __OwningControllerProcess\r\nGETINFO version\r\n\
   SETEVENTS SIGNAL\r\nSETEVENTS SIGNAL CONF_CHANGED\r\nSETEVENTS SIGNAL CONF_CHANGED STATUS_SERVER\r\n"

let stem_replies = pinfo ^ ok ^ ok ^ "250 __OwningControllerProcess\r\n" ^ vinfo ^ ok ^ ok ^ ok

let clients () =
  transcript "stem handshake + circuit-established (before Tor is ready)" (stem_handshake ^ "GETINFO status/circuit-established\r\n")
    (stem_replies ^ ce false) ();
  transcript "stem handshake + circuit-established (ready)" ~a:after (stem_handshake ^ "GETINFO status/circuit-established\r\n")
    (stem_replies ^ ce true) ();
  transcript "stem handshake + consensus/valid-after (no consensus: C tor's 551)" (stem_handshake ^ "GETINFO consensus/valid-after\r\n")
    (stem_replies ^ "551 No consensus available\r\n") ();
  transcript "stem handshake + consensus/valid-until" ~a:after (stem_handshake ^ "GETINFO consensus/valid-until\r\n")
    (stem_replies ^ "250-consensus/valid-until=2026-12-17 16:00:00\r\n250 OK\r\n") ();
  transcript "tor-dormant-check: GETINFO dormant is filtered" (stem_handshake ^ "GETINFO dormant\r\n") (stem_replies ^ f510) ();
  (* Tor Browser 15.0: "authenticate " + empty hex (TorControlPort:668-673) *)
  transcript "Tor Browser 15" "authenticate \r\nSETEVENTS CIRC STREAM\r\nGETINFO circuit-status\r\nSIGNAL NEWNYM\r\n"
    (ok ^ ok ^ f510 ^ ok) ~effects:[ "newnym" ] ();
  (* Tor Browser 16.0: bare AUTHENTICATE (TorControlPort:729-737) *)
  transcript "Tor Browser 16" "AUTHENTICATE\r\nSETEVENTS CIRC STREAM\r\nGETINFO circuit-status\r\nSIGNAL NEWNYM\r\nSIGNAL NEWNYM\r\n"
    (ok ^ ok ^ f510 ^ ok ^ ok) ~effects:[ "newnym"; "newnym" ] ();
  transcript "every command before AUTHENTICATE" "GETINFO version\r\nSIGNAL NEWNYM\r\nAUTHENTICATE 00ff\r\n" (vinfo ^ ok ^ ok)
    ~effects:[ "newnym" ] ()

(* ---- every GETINFO the profile allows, before and after a consensus ---- *)

let getinfo () =
  let keys = [ "consensus/valid-after"; "consensus/fresh-until"; "consensus/valid-until" ] in
  List.iter (fun k -> transcript ("before a consensus: " ^ k) ("GETINFO " ^ k ^ "\r\n") "551 No consensus available\r\n" ()) keys;
  List.iter2
    (fun k t -> transcript ("with a consensus: " ^ k) ~a:after ("GETINFO " ^ k ^ "\r\n") (Printf.sprintf "250-%s=%s\r\n250 OK\r\n" k t) ())
    keys [ "2026-12-17 13:00:00"; "2026-12-17 14:00:00"; "2026-12-17 16:00:00" ];
  transcript "circuit-established 0" "GETINFO status/circuit-established\r\n" (ce false) ();
  transcript "circuit-established 1" ~a:after "GETINFO status/circuit-established\r\n" (ce true) ();
  transcript "version" "GETINFO version\r\n" vinfo ();
  transcript "net/listeners/socks, as og's rewrite" "GETINFO net/listeners/socks\r\n"
    "250-net/listeners/socks=\"127.0.0.1:9150\"\r\n250 OK\r\n" ()

(* ---- og's built-ins and its 510 ---- *)

let filtered_set () =
  let lines =
    [ "GETINFO dormant"; "GETINFO status/bootstrap-phase"; "GETINFO circuit-status"; "SIGNAL ACTIVE"; "SIGNAL DORMANT";
      "SIGNAL newnym"; "SIGNAL NEWNYM "; "GETINFO version status/circuit-established"; "GETINFO version "; "GETINFO VERSION";
      "GETINFO"; "GETCONF SocksPort"; "GETCONF __OwningControllerProcess SocksPort"; "SETCONF __OwningControllerProcess=1";
      "SETCONF SocksPort=9050"; "AUTHCHALLENGE SAFECOOKIE 0011"; "ADD_ONION NEW:BEST Port=80"; "DEL_ONION x";
      "ONION_CLIENT_AUTH_ADD x x25519:y"; "ONION_CLIENT_AUTH_VIEW"; "ONION_CLIENT_AUTH_REMOVE x"; "EXTENDCIRCUIT 0";
      "HSFETCH x"; "SAVECONF"; "LOADCONF"; "MAPADDRESS a=b"; "SETEVENTS STATUS_CLIENT"; "SETEVENTS CIRC STREAM NOTICE";
      "SETEVENTS EXTENDED CIRC"; "USEFEATURE VERBOSE_NAMES"; "DROPGUARDS"; "x"; "." ]
  in
  List.iter (fun l -> transcript ("510: " ^ l) (l ^ "\r\n") f510 ()) lines;
  let builtins =
    [ ("PROTOCOLINFO", pinfo); ("protocolinfo 1 2 3", pinfo); ("AUTHENTICATE \"secret\"", ok); ("TAKEOWNERSHIP", ok);
      ("RESETCONF __OwningControllerProcess", ok); ("resetconf anything at all", ok); ("SETEVENTS", ok); ("setevents circ stream", ok);
      ("SETEVENTS circ CIRC Stream", ok); ("GETCONF __owningcontrollerprocess", "250 __OwningControllerProcess\r\n");
      ("getconf __OWNINGCONTROLLERPROCESS", "250 __OwningControllerProcess\r\n"); ("getinfo version", vinfo); ("GetInfo version", vinfo) ]
  in
  List.iter (fun (l, r) -> transcript ("built in / allowed: " ^ l) (l ^ "\r\n") r ()) builtins;
  transcript "QUIT: its reply, then the session ends" "QUIT\r\nGETINFO version\r\n" "250 closing connection\r\n" ~effects:[ "quit" ]
    ~closed:true ();
  transcript "quit with arguments" "quit now please\r\n" "250 closing connection\r\n" ~effects:[ "quit" ] ~closed:true ();
  (* og has no multi-line commands: each line of one is judged on its own *)
  transcript "\"+\" lines: 510 for each" "+LOADCONF\r\nSocksPort 9050\r\n.\r\n" (f510 ^ f510 ^ f510) ();
  transcript "\"+\" lines whose data line is a command of its own" "+LOADCONF\r\nGETINFO version\r\n.\r\n" (f510 ^ vinfo ^ f510) ()

(* ---- line rules ---- *)

let lines () =
  transcript "LF alone" "GETINFO version\n" vinfo ();
  transcript "CR in the separator is whitespace" "GETINFO \rversion\r\n" vinfo ();
  transcript "CR inside the argument: skipped, silently" "GETINFO ver\rsion\r\nGETINFO version\r\n" vinfo ();
  transcript "two CRs at the end: skipped" "GETINFO version\r\r\nGETINFO version\r\n" vinfo ();
  transcript "whitespace-only lines skipped" " \t\r\n\r\n\n\028\031\011\012\nGETINFO version\r\n" vinfo ();
  transcript "a leading space: skipped" " GETINFO version\r\nGETINFO version\r\n" vinfo ();
  transcript "Python's whitespace between SETEVENTS' names (og answers it itself)" "SETEVENTS CIRC\028STREAM\r\nSETEVENTS CIRC\028FOO\r\n"
    (ok ^ f510) ();
  transcript "C tor's whitespace after a command og hands on" "GETINFO\011version\r\nGETINFO\t\012 version\r\nSIGNAL\tNEWNYM\r\n"
    (vinfo ^ vinfo ^ ok) ~effects:[ "newnym" ] ();
  transcript "0x1C-0x1F after a command og hands on: C tor's error, as og's 510" "GETINFO\031version\r\nGETINFO \028version\r\nSIGNAL\030NEWNYM\r\nGETCONF\029__OwningControllerProcess\r\n"
    (f510 ^ f510 ^ f510 ^ f510) ();
  transcript "0x1C-0x1F after a command og answers itself" "PROTOCOLINFO\0281\r\nAUTHENTICATE\031\r\nQUIT\029x\r\n"
    (pinfo ^ ok ^ "250 closing connection\r\n") ~effects:[ "quit" ] ~closed:true ();
  transcript "trailing space after the argument" "GETINFO version \r\n" f510 ();
  transcript "trailing tab after the argument" "GETINFO version\t\r\n" f510 ();
  transcript "case of the argument" "GETINFO Version\r\nSIGNAL Newnym\r\n" (f510 ^ f510) ();
  transcript "a byte >= 0x80 ends the session; earlier lines answered" "GETINFO version\r\nGETINFO vers\xc3\xa9ion\r\nGETINFO version\r\n"
    vinfo ~closed:true ();
  transcript "a byte >= 0x80 in a partial line ends it at once" "GETINFO version\r\nGET\x80" vinfo ~closed:true ();
  transcript "NUL is ASCII: an unknown command" "\000GETINFO version\r\n" f510 ();
  let x n = String.make n 'X' in
  transcript "a 10240-byte line is still a line" (x 10240 ^ "\n" ^ "GETINFO version\r\n") (f510 ^ vinfo) ();
  transcript "a 10241-byte line ends the session" (x 10241 ^ "\nGETINFO version\r\n") "" ~closed:true ();
  transcript "10240 bytes, no LF: still waiting" (x 10240) "" ();
  transcript "10241 bytes, no LF: the session ends" (x 10241) "" ~closed:true ();
  transcript "10240 bytes then LF in another chunk" ~chunks:[ 10240 ] (x 10240 ^ "\n") f510 ();
  transcript "a CR counts: 10240 bytes, CR, LF ends the session" (x 10240 ^ "\r\n") "" ~closed:true ();
  (* the partial line's start is what the 30 s timer runs from *)
  let t = Control.create () in
  let _ = Control.step t { before with now = 5. } "GETIN" 0 in
  let p1 = Control.partial_since t in
  let _ = Control.step t { before with now = 9. } "FO" 0 in
  let p2 = Control.partial_since t in
  let _ = Control.step t { before with now = 12. } " version\r\n" 0 in
  let p3 = Control.partial_since t in
  check "a partial line's start is kept until its LF" (p1 = Some 5. && p2 = Some 5. && p3 = None) "%s %s %s"
    (match p1 with Some f -> string_of_float f | None -> "-") (match p2 with Some f -> string_of_float f | None -> "-")
    (match p3 with Some _ -> "still partial" | None -> "-");
  (* one reply per step: a chunk of many lines gives one at a time *)
  let t = Control.create () in
  let s = String.concat "" (List.init 1000 (fun _ -> "x\n")) in
  let pos, e = Control.step t before s 0 in
  check "one reply per step" (pos = 2 && e = Control.Reply (f510, Control.Nothing)) "stopped at %d" pos

(* ---- the version string ----

   stem's own pattern, copied from stem 1.8.2 version.py:104 (the
   compiled regex there is re.compile(r'<this text>')), and turned into
   Str's syntax character by character: Python's ( ) group, \( \) are
   literal, and \S is any byte but Python's whitespace (0x09-0x0D,
   0x1C-0x1F, space). *)
let stem_version_pattern = {|^([0-9]+)\.([0-9]+)\.([0-9]+)(\.[0-9]+)?(-\S*)?(( \(\S*\))*)$|}

let nows = "[^\t\n\011\012\r\028\029\030\031 ]"

let str_of_python p =
  let b = Buffer.create 64 and n = String.length p in
  let rec go i =
    if i < n then
      match p.[i] with
      | '(' -> Buffer.add_string b "\\("; go (i + 1)
      | ')' -> Buffer.add_string b "\\)"; go (i + 1)
      | '\\' when i + 1 < n -> (
          match p.[i + 1] with
          | '(' | ')' -> Buffer.add_char b p.[i + 1]; go (i + 2)
          | 'S' -> Buffer.add_string b nows; go (i + 2)
          | '.' -> Buffer.add_string b "\\."; go (i + 2)
          | c -> failwith (Printf.sprintf "escape \\%c not translated" c))
      | c -> Buffer.add_char b c; go (i + 1)
  in
  go 0;
  Buffer.contents b

let version_pattern = Str.regexp (str_of_python stem_version_pattern)

let matches_stem s = Str.string_match version_pattern s 0 && Str.match_end () = String.length s

(* stem's Version: major.minor.micro.patch then status, compared as
   version.py:200-230 does (a missing patch is 0, statuses as strings) *)
let stem_version s =
  if not (matches_stem s) then None
  else
    let g i = try Some (Str.matched_group i s) with Not_found -> None in
    let num i = int_of_string (Option.get (g i)) in
    let patch = match g 4 with Some p -> int_of_string (String.sub p 1 (String.length p - 1)) | None -> 0 in
    let status = match g 5 with Some st -> String.sub st 1 (String.length st - 1) | None -> "" in
    Some ((num 1, num 2, num 3, patch), status)

let version () =
  let ok_forms = [ "0.4.8.25"; "0.2.3.3-alpha"; "0.4.8.25 (git-0123456789abcdef)"; v ] in
  let bad_forms = [ "Tor 0.4.8.25"; "0.4.8"; "0.4.8.25 (a b)"; "0.4.8.25 (x) "; "0.4.8.25 qubes"; "0.4.8.25(x)" ] in
  check "the pattern as stem's: its own examples match, malformed ones do not"
    (List.for_all matches_stem [ "0.4.8"; "0.1.4"; "0.2.2.23-alpha (git-7dcd105be34a4f44)" ] && List.for_all matches_stem ok_forms
    && not (List.exists matches_stem (List.filter (( <> ) "0.4.8") bad_forms)))
    "";
  check "<V> matches stem's VERSION_PATTERN" (matches_stem v) "%S" v;
  (* the Requirements on the helpers' paths: add_event_listener for SIGNAL,
     CONF_CHANGED and STATUS_SERVER (events.py:943, 557, 975 -> version.py:369,
     362, 370) *)
  let reqs = [ ("EVENT_SIGNAL", "0.2.3.1-alpha"); ("EVENT_CONF_CHANGED", "0.2.3.3-alpha"); ("EVENT_STATUS", "0.1.2.3-alpha") ] in
  let mine = Option.get (stem_version v) in
  let geq (a, sa) (b, sb) = compare a b > 0 || (a = b && compare sa sb >= 0) in
  check "<V> is at least every stem Requirement used on the helpers' paths"
    (List.for_all (fun (_, r) -> geq mine (Option.get (stem_version r))) reqs)
    "%s" (String.concat ", " (List.map fst reqs));
  check "PROTOCOLINFO and GETINFO version carry the same <V>"
    (let o1, _, _, _ = run "PROTOCOLINFO 1\r\n" and o2, _, _, _ = run "GETINFO version\r\n" in
     o1 = pinfo && o2 = vinfo)
    ""

(* ---- dates: C's format_iso_time, and back through Netdoc's parser ---- *)

let dates () =
  let known =
    [ (0., "1970-01-01 00:00:00"); (951782400., "2000-02-29 00:00:00"); (va, "2026-12-17 13:00:00"); (va +. 0.9, "2026-12-17 13:00:00");
      (4102444799., "2099-12-31 23:59:59"); (1709251199., "2024-02-29 23:59:59"); (1709251200., "2024-03-01 00:00:00") ]
  in
  List.iter (fun (t, s) -> check ("iso_time " ^ s) (Control.iso_time t = s) "%s" (Control.iso_time t)) known;
  let back s = Scanf.sscanf s "%s %s" (fun d t -> Tor.Netdoc.parse_time d t) in
  let rng = Random.State.make [| 42 |] in
  let bad = ref [] in
  for _ = 1 to 100_000 do
    let t = Float.of_int (Random.State.int rng 0x3FFFFFFF * 4 + Random.State.int rng 4) in
    if back (Control.iso_time t) <> t then bad := t :: !bad
  done;
  check "100000 random times round-trip through Tor.Netdoc.parse_time" (!bad = []) "%d differ" (List.length !bad);
  (* the cached consensus, if torcat has run *)
  let cache = Filename.concat (Sys.getenv "HOME") ".cache/qubes-mirage-tor/consensus" in
  match In_channel.with_open_bin cache In_channel.input_all with
  | exception Sys_error _ -> print_endline "SKIP the cached consensus: none (run torcat once)"
  | text ->
      let c = Tor.Netdoc.parse_consensus text in
      let line k = List.find_opt (fun l -> String.starts_with ~prefix:(k ^ " ") l) (String.split_on_char '\n' text) in
      let same k t = match line k with Some l -> l = k ^ " " ^ Control.iso_time t | None -> false in
      check "the cached consensus' times, formatted, are its own lines"
        (same "valid-after" c.valid_after && same "fresh-until" c.fresh_until && same "valid-until" c.valid_until)
        "%s" (Control.iso_time c.valid_after)

(* ---- session caps ---- *)

let caps () =
  let s l = List.mapi (fun i (c, used) -> (c, used, i)) l in
  let full = s (List.concat_map (fun c -> List.init 8 (fun k -> (c, float_of_int ((c * 10) + k)))) [ 1; 2; 3; 4 ]) in
  check "a client at its own cap is refused" (match Control.admit ~sessions:full ~client:1 () with Control.Refuse _ -> true | _ -> false) "";
  check "under the total: admitted" (Control.admit ~sessions:(s [ (1, 0.); (2, 0.) ]) ~client:3 () = Control.Admit) "";
  (* 4 clients x 8 = 32: a fifth client's fair share is 32/5; the holders
     are over it, the longest idle session of the first largest goes *)
  check "full table, a new client: the longest-idle session of a largest holder goes"
    (Control.admit ~sessions:full ~client:5 () = Control.Evict 0) "";
  (* 8 clients x 4 = 32: every one at its share (32/8 = 4); one of them
     asks for a fifth: refused; a ninth client (share 32/9 < 4): admitted *)
  let even = s (List.concat_map (fun c -> List.init 4 (fun k -> (c, float_of_int ((c * 10) + k)))) [ 1; 2; 3; 4; 5; 6; 7; 8 ]) in
  check "full table, all at their share, one asks for more: refused"
    (match Control.admit ~sessions:even ~client:3 () with Control.Refuse _ -> true | _ -> false) "";
  check "full table, all at 4, a ninth client: admitted (evicts)"
    (match Control.admit ~sessions:even ~client:9 () with Control.Evict _ -> true | _ -> false) "";
  (* the property, over random tables: a client whose sessions, the new one
     counted, stay within the fair share is never refused *)
  let rng = Random.State.make [| 7 |] in
  let violations = ref 0 and refused = ref 0 and trials = 200_000 in
  for _ = 1 to trials do
    let nclients = 1 + Random.State.int rng 40 in
    let total = 1 + Random.State.int rng 40 in
    let per_client = 1 + Random.State.int rng 10 in
    (* a random table within the caps *)
    let held = Hashtbl.create 8 in
    let rec fill acc k tries =
      if k >= total || tries = 0 then acc
      else
        let c = Random.State.int rng nclients in
        let n = Option.value ~default:0 (Hashtbl.find_opt held c) in
        if n >= per_client then fill acc k (tries - 1)
        else (Hashtbl.replace held c (n + 1); fill ((c, Random.State.float rng 100., k) :: acc) (k + 1) tries)
    in
    let sessions = fill [] 0 (Random.State.int rng (4 * total) + 1) in
    let client = Random.State.int rng (nclients + 1) in
    let mine = Option.value ~default:0 (Hashtbl.find_opt held client) in
    let n = List.length (List.sort_uniq compare (client :: List.map (fun (c, _, _) -> c) sessions)) in
    match Control.admit ~per_client ~total ~sessions ~client () with
    | Control.Refuse _ ->
        incr refused;
        if mine < per_client && (mine + 1) * n <= total then incr violations
    | Control.Evict k ->
        (* only a session of a client over its share is closed *)
        let c, _, _ = List.find (fun (_, _, k') -> k' = k) sessions in
        let held_c = List.length (List.filter (fun (c', _, _) -> c' = c) sessions) in
        if not (held_c * n > total && List.length sessions >= total) then incr violations
    | Control.Admit -> if List.length sessions >= total || mine >= per_client then incr violations
  done;
  check "fair share: never refused within its share, only an over-share client loses a session (random tables)" (!violations = 0)
    "%d trials, %d refusals, %d violations" trials !refused !violations

(* ---- NEWNYM's rate limit ---- *)

let newnym () =
  let t = Control.Newnym.create () in
  let r1 = Control.Newnym.request t ~now:100. in
  let e1 = t.epoch in
  let r2 = Control.Newnym.request t ~now:103. in
  let r3 = Control.Newnym.request t ~now:104. in
  let r4 = Control.Newnym.request t ~now:109. in
  let e2 = t.epoch in
  Control.Newnym.fire t ~now:110.;
  let e3 = t.epoch in
  Control.Newnym.fire t ~now:110.5;
  let e4 = t.epoch in
  let r5 = Control.Newnym.request t ~now:121. in
  check "NEWNYM: applied, then one deferred for the rest of the 10 s, more fold into it"
    (r1 = `Applied && e1 = 1 && r2 = `Defer 7. && r3 = `Pending && r4 = `Pending && e2 = 1 && e3 = 2 && e4 = 2 && r5 = `Applied && t.epoch = 3)
    "epochs %d %d %d %d %d" e1 e2 e3 e4 t.epoch

(* ---- the fuzzer ---- *)

let replies a =
  let i k vl = Printf.sprintf "250-%s=%s\r\n250 OK\r\n" k vl in
  [ ok; f510; "250 closing connection\r\n"; "551 No consensus available\r\n"; "250 __OwningControllerProcess\r\n"; Control.protocolinfo v;
    i "version" v; i "status/circuit-established" (if a.Control.circuit_established then "1" else "0");
    i "net/listeners/socks" Control.socks_listeners ]
  @
  match a.consensus with
  | Some (x, y, z) ->
      [ i "consensus/valid-after" (Control.iso_time x); i "consensus/fresh-until" (Control.iso_time y);
        i "consensus/valid-until" (Control.iso_time z) ]
  | None -> []

let valid_lines =
  [ "PROTOCOLINFO 1\r\n"; "AUTHENTICATE\r\n"; "authenticate \r\n"; "SETEVENTS \r\n"; "GETCONF __OwningControllerProcess\r\n";
    "GETINFO version\r\n"; "SETEVENTS SIGNAL CONF_CHANGED STATUS_SERVER\r\n"; "GETINFO status/circuit-established\r\n";
    "GETINFO consensus/valid-after\r\n"; "GETINFO consensus/valid-until\r\n"; "GETINFO consensus/fresh-until\r\n";
    "GETINFO net/listeners/socks\r\n"; "SETEVENTS CIRC STREAM\r\n"; "SIGNAL NEWNYM\r\n"; "GETINFO dormant\r\n"; "QUIT\r\n";
    "+LOADCONF\r\n"; ".\r\n"; "TAKEOWNERSHIP\r\n"; "RESETCONF x\r\n" ]

let special = "\r\n \t\011\012\028\031\000\128\255+.=/\"_-"

let gen rng =
  let rb () = Char.chr (Random.State.int rng 256) in
  let pick l = List.nth l (Random.State.int rng (List.length l)) in
  let transcript () = String.concat "" (List.init (1 + Random.State.int rng 12) (fun _ -> pick valid_lines)) in
  let mutate s =
    let b = Buffer.create (String.length s + 16) in
    String.iteri
      (fun _ c ->
        match Random.State.int rng 40 with
        | 0 -> () (* delete *)
        | 1 -> Buffer.add_char b (rb ())
        | 2 -> Buffer.add_char b c; Buffer.add_char b special.[Random.State.int rng (String.length special)]
        | 3 -> Buffer.add_char b (if c >= 'a' && c <= 'z' then Char.uppercase_ascii c else Char.lowercase_ascii c)
        | 4 -> Buffer.add_char b special.[Random.State.int rng (String.length special)]
        | _ -> Buffer.add_char b c)
      s;
    Buffer.contents b
  in
  match Random.State.int rng 7 with
  | 0 -> String.init (Random.State.int rng 200) (fun _ -> rb ())
  | 1 -> String.init (Random.State.int rng 300) (fun _ -> special.[Random.State.int rng (String.length special)])
  | 2 -> transcript ()
  | 3 -> mutate (transcript ())
  | 4 ->
      (* splice two transcripts at random points *)
      let a = transcript () and b = transcript () in
      let i = Random.State.int rng (String.length a + 1) and j = Random.State.int rng (String.length b + 1) in
      String.sub a 0 i ^ String.sub b j (String.length b - j)
  | 5 ->
      (* lines around the length limit *)
      let n = Control.max_line - 3 + Random.State.int rng 7 in
      let body = String.make n (if Random.State.bool rng then 'X' else ' ') in
      transcript () ^ body ^ (if Random.State.bool rng then "\n" ^ transcript () else "")
  | _ -> mutate (mutate (transcript ()))

let chunking rng s =
  let n = String.length s in
  let rec go acc left = if left <= 0 then List.rev acc else let k = 1 + Random.State.int rng (min left 64) in go (k :: acc) (left - k) in
  match Random.State.int rng 3 with 0 -> List.init n (fun _ -> 1) | 1 -> go [] n | _ -> [ Random.State.int rng (n + 1) ]

let fuzz ?(quiet = false) n seed =
  let rng = Random.State.make [| seed |] in
  let bad = ref 0 and exn = ref 0 and max_buf = ref 0 and closed = ref 0 and replies_seen = ref 0 in
  let t0 = Unix.gettimeofday () in
  for k = 1 to n do
    let input = gen rng in
    let a = if Random.State.bool rng then before else after in
    let allowed = replies a in
    try
      (* whole, checking every reply and the buffer after every step *)
      let t = Control.create () in
      let out = Buffer.create 256 in
      let rec feed s pos =
        let r = Control.step t a s pos in
        if Control.buffered t > Control.max_line then (incr bad; Printf.printf "buffer %d > max_line\n%!" (Control.buffered t));
        max_buf := max !max_buf (Control.buffered t);
        match r with
        | _, Control.Input -> false
        | _, Control.Close -> true
        | pos, Control.Reply (rep, e) ->
            incr replies_seen;
            if not (List.mem rep allowed) then (incr bad; Printf.printf "reply not a fixed one: %S\n%!" rep);
            Buffer.add_string out rep;
            if e = Control.Quit then true else feed s pos
      in
      let cl = feed input 0 in
      if cl then incr closed;
      (* the same input in other chunks: the same bytes out *)
      let chunks = chunking rng input in
      let o2, _, cl2, _ = run ~chunks ~a input in
      let o1 = Buffer.contents out in
      if o1 <> o2 || cl <> cl2 then begin
        incr bad;
        if !bad < 5 then Printf.printf "chunking changed the output (input %S)\n%!" (String.sub input 0 (min 80 (String.length input)))
      end
    with e ->
      incr exn;
      if !exn < 5 then Printf.printf "exception %s on input #%d\n%!" (Printexc.to_string e) k
  done;
  if not quiet then
    Printf.printf "fuzz: %d inputs (seed %d) in %.1f s: %d replies, %d sessions ended, largest line buffer %d bytes, %d exceptions, %d bad\n%!"
      n seed (Unix.gettimeofday () -. t0) !replies_seen !closed !max_buf !exn !bad;
  check (Printf.sprintf "fuzz %d inputs, seed %d: no exception, fixed replies only, buffer <= %d, chunking changes nothing" n seed Control.max_line)
    (!bad = 0 && !exn = 0) "%d bad, %d exceptions" !bad !exn

(* ---- vectors from another model (hex input, hex output, effects) ---- *)

let unhex s = if s = "-" then "" else String.init (String.length s / 2) (fun i -> Char.chr (int_of_string ("0x" ^ String.sub s (2 * i) 2)))

(* ---- a model of onion-grater + C tor, frozen ----

   40 inputs and what a python3 model of og's get_client_request() and
   handle() (its own regexes, transcribed from the pinned source) in front
   of a model of C tor's answers gives for them ("after": circuit
   established, a consensus); hex input, hex output, effects;state. The
   model and 200000 more vectors are run with "controltest vectors". *)
let frozen =
  [
    ("474554434f4e46205f5f4f776e696e67436f6e74726f6c6c657250726f636573730d0a7365746576656e747320636972630d0a69736865640d0a5349474e414c204e45574e594d0d0a", "323530205f5f4f776e696e67436f6e74726f6c6c657250726f636573730d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a323530204f4b0d0a", "newnym;open");
    ("5345544556454e5453205349474e414c200d0a4e45574e594d094e45574e594d0d0a515549540b4e45574e594d0d0a", "323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "quit;closed");
    ("5349474e414c204e45574e594d0d0a5345544556454e54532053496f726d616e740d0a5349474e414c204e45574e594d0d0a", "323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a323530204f4b0d0a", "newnym,newnym;open");
    ("5349474e414c204e45574e594d0d0a474554494e464f20636f6e73656e7375732f76616c69642d756e74696c0d0a2b4c4f4144430d0a5349474e414c204e45574e594d0d0a2b4c4f4144434f4e460d0a2e0d0a", "323530204f4b0d0a3235302d636f6e73656e7375732f76616c69642d756e74696c3d323032362d31322d31372031363a30303a30300d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a35313020436f6d6d616e642066696c74657265640d0a", "newnym,newnym;open");
    ("5345544556454e5453200a50524f5407434f4c2b4e462e6f20310d0a4754494e464f967374617475732f20697263756974ff65737461622f6c69536865640d0a5349474e414c204e45574e594d0d0a", "323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a", ";closed");
    ("54414b454f574e4552534849500d0a5245534554434f4e4620780d0a674554494e464f206e65742f69697354656e65721c2f736f636b730d0a", "323530204f4b0d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a", ";open");
    ("505274434f661d4e464f20310d0a09676a5449d2464f2064221d6f722b614e0d180a522d004f430d4c4997664ffd310d0a0d757468656e0d743061746520810a", "35313020436f6d6d616e642066696c74657265640d0a", ";closed");
    ("41555448454e5449434154451c474554434f4e460a474554494e464f0d0d76657273696f6e0d0a676574696e666f0941555448454e5449434154450d0d0a474554434f4e461f5345544556454e54530d0d0a", "323530204f4b0d0a3235302d76657273696f6e3d302e342e382e3235202871756265732d6d69726167652d746f72290d0a323530204f4b0d0a", ";open");
    ("676574696e666f0b43495243200d0a515549540d0d676574696e666f0d0a474554434f4e4609474554434f4e460d0a", "35313020436f6d6d616e642066696c74657265640d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "quit;closed");
    ("50524f544f434f4c494e464f20310d0a474554494e464f20646f726d616e740d0d0a5349474e414c204e45574e594d0d0a", "3235302d50524f544f434f4c494e464f20310d0a3235302d41555448204d4554484f44533d4e554c4c0d0a3235302d56455253494f4e20546f723d22302e342e382e3235202871756265732d6d69726167652d746f7229220d0a323530204f4b0d0a323530204f4b0d0a", "newnym;open");
    ("0b00", "-", ";open");
    ("50524f544f434f4c494e464f204d0d0a41555448454eff69434154450d0a5349474e414c204e45570c594d0d0a5155540d090a474554494e464f20636f4e73656e7375732d66726573682d756e74696c0d0a", "3235302d50524f544f434f4c494e464f20310d0a3235302d41555448204d4554484f44533d4e554c4c0d0a3235302d56455253494f4e20546f723d22302e342e382e3235202871756265732d6d69726167652d746f7229220d0a323530204f4b0d0a", ";closed");
    ("5345544556652b5453200d0a515569540d0a22524591452e46431d4e1e782f0a4745540b494eff4f20436f6e73656e7300732f76616c1e442d616665720d0a", "35313020436f6d6d616e642066696c74657265640d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "quit;closed");
    ("5349474e414c204e45574e594d0d0a4155540d2f4e541f43412945800d0a541f4b454f4572534849500d0a", "323530204f4b0d0a", "newnym;closed");
    ("474554494e464f2076657273696f6e0d0a5345544556454e5453200d6c0d0a", "3235302d76657273696f6e3d302e342e382e3235202871756265732d6d69726167652d746f72290d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a", ";open");
    ("5245534554434f4e4620780d0a5345544556454e5453200d7250726f636573730d0a5349474e414c204e45574e594d0d0a474554494e464f20636f6e73656e7375732f66726573682d756e74696c0d0a", "323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a323530204f4b0d0a3235302d636f6e73656e7375732f66726573682d756e74696c3d323032362d31322d31372031343a30303a30300d0a323530204f4b0d0a", "newnym;open");
    ("2e0d434f4e4620780d0a5349474e414c204e45574e594d0d0a5245534554434f4e4620780d0a676574636f6e66205f5f4f574e494e47636f6e74726f6c6c657270726f636573730d0a515549540d0a", "35313020436f6d6d616e642066696c74657265640d0a323530204f4b0d0a323530204f4b0d0a323530205f5f4f776e696e67436f6e74726f6c6c657250726f636573730d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "newnym,quit;closed");
    ("41555448454e5449434154450c5349474e414c0a41555448454e5449434154450c474554494e464f0d0a", "323530204f4b0d0a323530204f4b0d0a", ";open");
    ("5349474e414c204e45574e594d0d0a5345544556454e5453200d0a5349474e414c204e45574e594d0d0a515549540d0a415554484554415455535f5345525645520d0a", "323530204f4b0d0a323530204f4b0d0a323530204f4b0d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "newnym,newnym,quit;closed");
    ("2b4c4f4144434f4e460d0a534554450956454e5453204349524320535452ff414d0d0a", "35313020436f6d6d616e642066696c74657265640d0a", ";closed");
    ("474554494e464f2020474554494e464f0d0a474554434f4e460c7374617475732f636972637569742d65737461626c69736865640a", "35313020436f6d6d616e642066696c74657265640d0a35313020436f6d6d616e642066696c74657265640d0a", ";open");
    ("5349474e414c204e45574e594d0d0a474554494e2b464f2076657273696f6e1e", "323530204f4b0d0a", "newnym;open");
    ("474554494e464f207374617475732f636972637569742d65737461626c69736865640d0a434952431f51554954200d0a515549540c43495243200d0a515549540b676574696e666f0d0d0a", "3235302d7374617475732f636972637569742d65737461626c69736865643d310d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "quit;closed");
    ("676574696e666f20207374617475732f636972637569742d65737461626c69736865640d0a76657273696f6e0c5349474e414c0d0a", "3235302d7374617475732f636972637569742d65737461626c69736865643d310d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a", ";open");
    ("41555448454e5449434154451f474554494e464f200d0a434952430c474554434f4e460d0d0a", "323530204f4b0d0a", ";open");
    ("50524f544f434f4c494e464f20310d0a0900544556456e5453200d0a50520c4f544f434f4c494e465f0d0a", "3235302d50524f544f434f4c494e464f20310d0a3235302d41555448204d4554484f44533d4e554c4c0d0a3235302d56455253494f4e20546f723d22302e342e382e3235202871756265732d6d69726167652d746f7229220d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a", ";open");
    ("5349474e414c204e45574e594d0d0a51751e540d0add4554494e4622207665727369f66e0d15", "323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a", "newnym;closed");
    ("5349474e414c0b43495243200d0a676574696e666f2020676574696e666f0d0d0a5349474e414c204e45574e594d0d0a515549541f434952430a", "35313020436f6d6d616e642066696c74657265640d0a323530204f4b0d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "newnym,quit;closed");
    ("474554494e464f20636f6e73656e7375732f76616c69642d756e74696c0d0a5345544556454e545320434952432053545245414d0d0a515549540d52534849500d0a", "3235302d636f6e73656e7375732f76616c69642d756e74696c3d323032362d31322d31372031363a30303a30300d0a323530204f4b0d0a323530204f4b0d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "quit;closed");
    ("474554494e464f207374617475732f636972637569742d65737461626c69736865640d0a5349474e414c204e45574e594d0d0a5345544556454e5453200d0a5349474e414c204e45574e594d0d0a470a", "3235302d7374617475732f636972637569742d65737461626c69736865643d310d0a323530204f4b0d0a323530204f4b0d0a323530204f4b0d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a", "newnym,newnym;open");
    ("474554494e464f2076657273696f6e0d0a5349478b414c204e45574e594d0d0a", "3235302d76657273696f6e3d302e342e382e3235202871756265732d6d69726167652d746f72290d0a323530204f4b0d0a", ";closed");
    ("676574636f6e66205f5f4f574e494e47636f6e74726f6c6c657270726f636573730d0a2b780d0a5349474e414c204e45574e594d0d0a5345544556454e545320434952432053545245414d0d0a515549540d0a", "323530205f5f4f776e696e67436f6e74726f6c6c657250726f636573730d0a35313020436f6d6d616e642066696c74657265640d0a323530204f4b0d0a323530204f4b0d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "newnym,quit;closed");
    ("476554494e464f0c76657273696f6e0d0a534554455680454e54205349474e414c20434f4e0d465f43481e4745441f203154415455225f532045525645520d0a", "3235302d76657273696f6e3d302e342e382e3235202871756265732d6d69726167652d746f72290d0a323530204f4b0d0a", ";closed");
    ("7365746576656e747320636972630d0a474554494e464f2076657273696f6e0d0a5349474e414c204e45574e594d0d0a474565200d0a", "323530204f4b0d0a3235302d76657273696f6e3d302e342e382e3235202871756265732d6d69726167652d746f72290d0a323530204f4b0d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a", "newnym;open");
    ("5345544556454e54532043490a5243201f548a45414d0d0b0a474e414c1e204e45574e594d0d", "35313020436f6d6d616e642066696c74657265640d0a", ";closed");
    ("474554494e464f2076657273696f6e0d0a2b4c4f4144434f4e460d0a515549540d0a474554494e464f206e65742f6c697374656e6572732f736f636b730d0a5345544556454e5453200d0a", "3235302d76657273696f6e3d302e342e382e3235202871756265732d6d69726167652d746f72290d0a323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "quit;closed");
    ("50524f544f434f4c490b4e464f20310d0a2f41552f48454e5449430941540a0d0a474554494e464f206574746c1f691b74656e6572732f6f636b732b0d0a", "35313020436f6d6d616e642066696c74657265640d0a35313020436f6d6d616e642066696c74657265640d0a35313020436f6d6d616e642066696c74657265640d0a", ";open");
    ("41555448454e544943415445200d5345544556454e5453200d0a5349474e414c0c43495243200d0a4e45574e594d204e45574e594d0d0d0a515549540b41555448454e5449434154450a", "323530204f4b0d0a35313020436f6d6d616e642066696c74657265640d0a32353020636c6f73696e6720636f6e6e656374696f6e0d0a", "quit;closed");
    ("76657273696f6e200d474554494e464f200d0a474554494e464f0d5345544556454e5453200d0a", "35313020436f6d6d616e642066696c74657265640d0a35313020436f6d6d616e642066696c74657265640d0a", ";open");
    ("54414b454f574e4552534849500d0a5349474e414c20094e45574e594d0d0a4554434f4e46205f5f4f774e69ff67436f6e74726f6c6c65725072df1e657373200d0a", "323530204f4b0d0a323530204f4b0d0a", "newnym;closed");
  ]

let frozen_vectors () =
  let bad =
    List.filter
      (fun (hin, hout, eff) ->
        let out, effects, closed, _ = run ~a:after (unhex hin) in
        out <> unhex hout || String.concat "," effects ^ (if closed then ";closed" else ";open") <> eff)
      frozen
  in
  check (Printf.sprintf "%d frozen vectors of the onion-grater + C tor model" (List.length frozen)) (bad = []) "%d differ" (List.length bad)

let vectors file =
  let n = ref 0 and bad = ref 0 in
  In_channel.with_open_text file (fun ic ->
      let rec go () =
        match In_channel.input_line ic with
        | None -> ()
        | Some l -> (
            match String.split_on_char ' ' l with
            | [ hin; hout; eff ] ->
                incr n;
                let input = unhex hin and want = unhex hout in
                let a = after in
                let out, effects, closed, _ = run ~a input in
                let got = String.concat "," effects ^ (if closed then ";closed" else ";open") in
                if out <> want || got <> eff then begin
                  incr bad;
                  if !bad <= 5 then Printf.printf "differs: input %S\n  model %S %s\n  ours  %S %s\n%!" input want eff out got
                end;
                go ()
            | _ -> go ())
      in
      go ());
  check (Printf.sprintf "%d vectors of %s" !n (Filename.basename file)) (!bad = 0 && !n > 0) "%d differ" !bad

let () =
  match Array.to_list Sys.argv with
  | [ _; "fuzz"; n ] -> fuzz (int_of_string n) 1; exit (if !failed = 0 then 0 else 1)
  | [ _; "fuzz"; n; seed ] -> fuzz (int_of_string n) (int_of_string seed); exit (if !failed = 0 then 0 else 1)
  | [ _; "vectors"; file ] -> vectors file; exit (if !failed = 0 then 0 else 1)
  | _ ->
      clients ();
      getinfo ();
      filtered_set ();
      lines ();
      version ();
      dates ();
      caps ();
      newnym ();
      frozen_vectors ();
      fuzz 20_000 1;
      Printf.printf "%d of %d checks failed\n" !failed !checks;
      exit (if !failed = 0 then 0 else 1)
