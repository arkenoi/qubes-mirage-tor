(* High-level client: directory bootstrap, path selection, circuit pool. *)

open Lwt.Syntax

let src = Logs.Src.create "tor.client" ~doc:"Tor client"

module Log = (val Logs.src_log src : Logs.LOG)

type cache = {
  load : string -> string option Lwt.t;
  store : string -> string -> unit Lwt.t;
}

let no_cache = { load = (fun _ -> Lwt.return_none); store = (fun _ _ -> Lwt.return_unit) }

type pooled = {
  circ : Circuit.t;
  exit_md : Netdoc.microdesc;
  mutable refused : int list; (* ports its exit refused or timed out on *)
  mutable owner : string; (* the client it was built for ("" if none was named) *)
  mutable user : string; (* who may see it on the control port: see [connect] *)
  mutable dirty_at : float; (* new streams go on it for max_dirtiness after this *)
  path : Netdoc.relay list; (* guard, middle, exit *)
  cid : string; (* its name on the control port: random, so it does not tell how many circuits others have *)
}

(* A cached onion-service descriptor *)
type hs_desc = {
  hd_tp : Hs.period; (* fetched for *)
  hd_desc : Hs.descriptor;
  hd_blinded : string;
  hd_at : float; (* fetched, or confirmed the newest, at *)
  hd_failed : bool; (* a rendezvous with it failed: not used again, but its revision stays the floor *)
  hd_pow_retry : float; (* its PoW parameters expired, and a fetch brought none newer: not fetched again for that before *)
}

(* How many new joins with onion services a client may begin (see
   join_allowed): [burst] at once, then [rate] a second *)
type joins = { burst : float; rate : float }

(* An onion-service join under way (see hs_circuit_for): the clients that
   wait for it, the time it may still spend solving proofs of work, a proof
   solved but not sent yet (for a blinded key and seed), and the build slot
   given up while a proof is solved *)
type hs_job = {
  j_owner : string; (* whose shares it counts in *)
  j_user : string; (* what it leaves is remembered for: see [connect] *)
  mutable waiters : int;
  mutable abandoned : unit Lwt.t; (* resolved while no client waits; a new one when a client comes back *)
  mutable abandon : unit Lwt.u;
  mutable pow_left : float;
  mutable spare : (string * Hs_pow.solution) option;
  mutable off_slot : (unit -> Hs_pow.solution option Lwt.t) -> Hs_pow.solution option Lwt.t;
  mutable proofs : string list; (* what each INTRODUCE1 carried, latest first *)
  mutable pow_notes : string list; (* the proof-of-work notes logged for the join, each once *)
  mutable last_rendezvous : string option; (* why the last rendezvous that was tried again failed *)
  mutable forgotten : bool; (* what is remembered of its client was dropped while it ran (forget_user) *)
}

(* Limits for a 96 MB unikernel, totals over all clients. *)
let max_circuits = 64 (* pooled exit circuits *)
let max_streams = 128 (* exit streams held by their users, from the connect until they are done with them *)
let max_building = 4 (* circuits built at the same time *)
let max_waiting = 32 (* circuits queued or being built *)

(* A named client (a qube, by its address: the [owner] of connect) holds at
   most a [client_share]th of the streams, of the pooled circuits and of
   the circuits waiting to be built, so that one qube cannot take them all
   from the others. Qubes behind one firewall arrive with its address and
   are one client. *)
let client_share = Circuit.client_share
let max_streams_per_client = max_streams / client_share
let max_circuits_per_client = max_circuits / client_share
let max_waiting_per_client = max_waiting / client_share
let max_building_per_client = max_building / client_share
let live_grace = 86400. (* a consensus is used until valid-until + 24 h, as in C tor *)
let md_batch = 500 (* microdescriptors per request at most; C tor's limit over BEGIN_DIR *)
let md_batch_bytes = 3 lsl 19 (* what a request's reply is expected to be at most: 1.5 MiB (see md_batch_count) *)
let md_round_deadline = 600. (* one round of microdescriptor fetches *)
let guard_down_after = 3 (* consecutive failed connections that make the guard unreachable *)
let guard_retry = 600. (* an unpinned guard unreachable this long is replaced, until it answers again *)
let max_guards = 3 (* guards used since boot at most, like C tor's three primary guards *)
let build_deadline = 180. (* one circuit build, its retries included, waited for: no attempt begins later; the attempt under way at that time keeps its build slot until it ends (its steps' own deadlines, 60 s each) *)

type t = {
  net : Io.net;
  cache : cache;
  mutable consensus : Netdoc.consensus;
  mutable certs : Netdoc.authority_cert list;
  mds : (string, Netdoc.microdesc) Hashtbl.t; (* by md digest, for relays the consensus lists *)
  mutable paths : float; (* share of paths the held microdescriptors allow (see path_fraction) *)
  mutable guard : Netdoc.relay;
  mutable primary : Netdoc.relay; (* the guard chosen first (or pinned), returned to once it answers again *)
  mutable tried_guards : string list; (* RSA ids of the guards used since boot, or named by --guards, the last first: at most max_guards *)
  mutable layer2 : (string * float) list; (* the relays that follow the guard in onion-service circuits (RSA ids), and until when: at most layer2_size *)
  mutable guard_failures : int; (* consecutive failed connections to the guard *)
  mutable guard_down_since : float; (* 0. while it answers *)
  mutable retry_primary_at : float;
  mutable primary_backoff : float;
  mutable guard_ed : string option; (* the guard's Ed25519 identity, kept while its microdescriptor changes *)
  mutable offline : bool; (* no relay answers, not even a fallback: the network is down, not the guard *)
  connect_channel : addr:Ipaddr.V4.t -> port:int -> rsa_id:string -> ed_id:string option -> (Channel.t, string) result Lwt.t;
  pin : (string, string) result option; (* --guard: Ok fingerprint, or Error for a malformed value *)
  mutable blocked : string option; (* when set, no circuits are built, and this says why *)
  mutable guard_chan : Channel.t option;
  mutable retired : (Channel.t * float) list; (* channels to a guard we left while it worked, and when: closed once nothing is on them, 2 h after, or past [max_retired] *)
  chan_lock : Lwt_mutex.t; (* held by guard_channel while it connects, and while the guard changes *)
  pool : (string, pooled list) Hashtbl.t; (* isolation key -> circuits *)
  inflight : (string, pooled Lwt.t) Hashtbl.t; (* isolation key + port -> build under way *)
  mutable building : int;
  mutable waiting : int;
  mutable open_streams : int; (* stream slots taken, see connect *)
  client_streams : (string, int) Hashtbl.t; (* the same, per named client *)
  client_waiting : (string, int) Hashtbl.t; (* circuits queued or being built, per named client *)
  client_building : (string, int) Hashtbl.t; (* build slots held, per named client *)
  mutable attached : unit -> string list; (* the named clients there are now (set_attached) *)
  slot : unit Lwt_condition.t;
  max_dirtiness : float;
  mutable refresh_failures : int;
  clock_moved : unit Lwt_condition.t; (* the refresher's pauses end ([clock_forward]) *)
  mutable md_failures : int; (* consecutive rounds that left too few microdescriptors *)
  mutable md_retry_at : float;
  (* the guard's own microdescriptor while it is missing (guard_md_round):
     sources asked, rounds that ended without it, when the janitor starts
     the next round, and the next source in gmd_cycle *)
  mutable gmd_asked : int;
  mutable gmd_rounds : int;
  mutable gmd_next : float;
  mutable gmd_pos : int;
  (* onion services: descriptors by user (see [connect]) and service key; joined
     rendezvous circuits by isolation key and service (circuit, first used
     at, owner), every one tracked until destroyed; setups under way *)
  hs_descs : (string, hs_desc) Hashtbl.t; (* by user and service key *)
  hs_asked : (string, (string * float) list) Hashtbl.t; (* by user and blinded key: the HSDirs asked lately, and when, the last first *)
  hs_fetching : (string, (Hs.descriptor * string, exn) result Lwt.t) Hashtbl.t; (* by user and service key: the fetches under way *)
  hs_circs : (string, (Circuit.t * float * string) list) Hashtbl.t;
  hs_inflight : (string, Circuit.t Lwt.t * hs_job) Hashtbl.t;
  hs_joins : (string, float * float * joins) Hashtbl.t; (* by user: the new joins it may still begin, and when that was counted (see join_allowed) *)
  hs_owner_joins : (string, float * float * joins) Hashtbl.t; (* by owner: the same for all its users together *)
  (* proof of work: introduction-circuit failures per client, service and
     introduction point (C's unreachable_count); one solve at a time, and
     per user and per owner one waiting for its turn (pow_turn) *)
  hs_intro : Hs_pow.Intro_state.t;
  pow_lock : Lwt_mutex.t;
  pow_queue : (string, Lwt_mutex.t) Hashtbl.t;
  mutable pow_parked : int; (* onion joins off their build slot for a proof of work (waiting for the solver, or solving) *)
  pow_parked_by : (string, int) Hashtbl.t; (* the same, per named client, and per user of one that has several (its names are longer) *)
  mutable pow_ctx : Equix.ctx option; (* the solver's tables and HashX scratch (2.2 MB), kept while solves follow one another *)
  mutable pow_ctx_used : float; (* last used at *)
  mutable pow_test_effort : int option; (* torcat's --pow-effort only: this effort whenever a descriptor has v1 parameters *)
  mutable pow_test_tamper : bool; (* torcat's --pow-tamper only: each proof sent with its last byte changed *)
  pow_min_effort : int; (* the boot option --pow-min-effort (torcat's too), testing only: the least effort while a descriptor's v1 seed is unexpired; 0: off *)
  mutable dir_busy : int; (* directory work under way (a consensus refresh, a microdescriptor round): see dir_work *)
  mutable on_circuit : [ `Built | `Closed ] -> pooled -> unit; (* for the control port: a circuit came into the pool, or died *)
}

let trusted = List.map (fun (_, v3, _, _, _) -> v3) Dirs_data.authorities

(* ---------- HTTP over BEGIN_DIR ---------- *)

(* Directory replies are capped near the real documents' size (a
   microdesc consensus is about 3.6 MB, a batch of 500 microdescriptors
   well under 1 MB, nine authority certificates about 36 KB), and nothing
   in them is used before it is authenticated (get_consensus_from: the
   consensus parsed as it arrives, its signatures checked at the end;
   fetch_mds_into). *)
let max_consensus = 6 lsl 20 (* 1.7 times today's, 3.6 MB *)
let max_md_batch = 2 lsl 20

(* Microdescriptors per request: as many as [md_batch_bytes] is expected
   to hold at the size seen so far (a running mean of the replies, 1 KB to
   start with; today's are about 900 bytes), md_batch at most. A reply
   over max_md_batch all the same is split (update_mds): batches of 500
   whatever their size failed every round once mds grew past 4 KB. *)
let md_estimate = ref 1024
let md_batch_count () = max 1 (min md_batch (md_batch_bytes / max 256 !md_estimate))

exception Too_large of int

let () = Printexc.register_printer (function Too_large n -> Some (Printf.sprintf "Failure(\"reply larger than %d bytes\")" n) | _ -> None)
let max_certs_reply = 128 lsl 10

(* GET [path] over a directory circuit: at most [max] bytes, [deadline]
   seconds in all, and 30 s at most without data. A failure says only the
   status code: the reply's own text (chosen by the directory) never goes
   into an error, which may end up in the status line. *)
exception Not_modified

(* An HTTP date (RFC 1123), for If-Modified-Since *)
let http_date t =
  match Ptime.of_float_s t with
  | None -> invalid_arg "http_date"
  | Some p ->
      let (y, mo, d), ((h, mi, s), _) = Ptime.to_date_time p in
      let wd = match Ptime.weekday p with `Mon -> "Mon" | `Tue -> "Tue" | `Wed -> "Wed" | `Thu -> "Thu" | `Fri -> "Fri" | `Sat -> "Sat" | `Sun -> "Sun" in
      let mon = [| "Jan"; "Feb"; "Mar"; "Apr"; "May"; "Jun"; "Jul"; "Aug"; "Sep"; "Oct"; "Nov"; "Dec" |].(mo - 1) in
      Printf.sprintf "%s, %02d %s %04d %02d:%02d:%02d GMT" wd d mon y h mi s

(* [ims]: send If-Modified-Since with this time; a 304 reply raises
   Not_modified (nothing newer: no body is sent). The status is checked
   once the head is in: anything but 200 fails before the body is read.
   The body goes to [on_body] as it arrives, piece by piece (each piece
   valid only during the call), after [on_head] with its Content-Length
   if the reply says one (more than [max]: refused at once). *)
let http_get_stream ?(max = 1 lsl 20) ?(deadline = 120.) ?ims ?(on_head = fun _ -> ()) circ path ~on_body =
  let net = circ.Circuit.net in
  let* s = Circuit.begin_dir circ in
  let guard, stop = Io.idle_guard net 30. in
  Lwt.finalize
    (fun () ->
      (* bound: one deadline timer per directory request (deadline, 120 s by default); requests are one at a time per directory circuit *)
      Io.with_timeout net deadline
        (let ims = match ims with Some t -> "If-Modified-Since: " ^ http_date t ^ "\r\n" | None -> "" in
         let* () = Circuit.write s (Printf.sprintf "GET %s HTTP/1.0\r\n%s\r\n" path ims) in
         (* the head until the blank line, then the body to [on_body] *)
         let head = Buffer.create 1024 and total = ref 0 in
         let in_body = ref false in
         let rec loop () =
           let* d = guard (Circuit.read s) in
           match d with
           | None -> Lwt.return_unit
           | Some d ->
               total := !total + String.length d;
               if !total > max then Lwt.fail (Too_large max)
               else begin
                 if !in_body then on_body d 0 (String.length d)
                 else begin
                   (* bound: 16 KB of head, then the reply fails *)
                   Buffer.add_string head d;
                   let h = Buffer.contents head in
                   match Netdoc.find_after h ~from:0 "\r\n\r\n" with
                   | Some i ->
                       in_body := true;
                       let code =
                         (* bound: the first 16 bytes of the head; transient *)
                         match String.split_on_char ' ' (String.sub h 0 (min 16 i)) with
                         | ("HTTP/1.0" | "HTTP/1.1") :: c :: _ when String.length c = 3 && String.for_all (fun ch -> ch >= '0' && ch <= '9') c -> c
                         | _ -> "unreadable"
                       in
                       if code = "304" && ims <> "" then raise Not_modified
                       else if code <> "200" then failwith (Printf.sprintf "%s: HTTP status %s" path code);
                       let clen =
                         match Netdoc.find_after h ~from:0 "\r\nContent-Length: " with
                         | Some p when p < i -> (
                             let e = ref p in
                             while !e < i && h.[!e] >= '0' && h.[!e] <= '9' && !e - p < 10 do incr e done;
                             match int_of_string_opt (String.sub h p (!e - p)) with Some c when !e > p -> Some c | _ -> None)
                         | _ -> None
                       in
                       (match clen with Some c when c > max -> raise (Too_large max) | _ -> ());
                       on_head clen;
                       Buffer.reset head;
                       if String.length h > i then on_body h i (String.length h - i)
                   | None -> if Buffer.length head > 16384 then failwith ("bad HTTP response for " ^ path)
                 end;
                 loop ()
               end
         in
         let* () = loop () in
         if not !in_body then Lwt.fail_with ("bad HTTP response for " ^ path) else Lwt.return_unit))
    (* whatever the exit sent and we did not read goes too (a reply too
       large, a bad status or head, the deadline) *)
    (fun () -> stop (); Circuit.finish s)

(* The body read into one buffer: of its Content-Length if the reply says,
   else of [size_hint] (the caller's guess), else 64 KB, grown by half as
   needed, never past [max]. Returned with its length: the buffer may be
   longer than the body, and is not copied to fit. *)
let http_get_buf ?(max = 1 lsl 20) ?deadline ?ims ?size_hint circ path =
  let buf = ref Bytes.empty and len = ref 0 and first = ref 65536 in
  let on_head clen =
    (* the buffer is made with the first byte of the body (none for a 304) *)
    first := (match clen, size_hint with Some c, _ -> c | None, Some g -> g | None, None -> 65536)
  in
  let on_body d off n =
    if !len + n > Bytes.length !buf then begin
      let grown = if Bytes.length !buf = 0 then !first else Bytes.length !buf + (Bytes.length !buf / 2) in
      let cap = Stdlib.min max (Stdlib.max (!len + n) grown) in
      (* bound: [max] bytes (the reply fails past it), grown by half: the old buffer and the new one at most 2.5 times the body for a moment *)
      let b = Bytes.create cap in
      Bytes.blit !buf 0 b 0 !len;
      buf := b
    end;
    Bytes.blit_string d off !buf !len n;
    len := !len + n
  in
  let* () = http_get_stream ~max ?deadline ?ims ~on_head circ path ~on_body in
  Lwt.return (Bytes.unsafe_to_string !buf, !len)

(* The same, the body as a string of its own length (a copy only when the
   buffer is longer) *)
let http_get ?max ?deadline ?ims circ path =
  let* b, n = http_get_buf ?max ?deadline ?ims circ path in
  Lwt.return (if n = String.length b then b else String.sub b 0 n)

(* An onion-service descriptor fetch, framed as C tor frames it
   (dirclient.c with fetch_from_buf_http, proto_http.c): the head, up to
   and including the first CRLFCRLF, under MAX_HEADERS_SIZE (50000)
   bytes; the body under MAX_DIR_DL_SIZE (2^24 - 1) bytes; no more than
   MAX_DIRECTORY_OBJECT_SIZE (10 MiB) received in all, head and body,
   whatever comes after a NUL or past the Content-Length
   (connection_dir_process_inbuf, directory.c); a
   Content-Length (the first "\r\nContent-Length: ") cuts a longer body
   and fails a shorter one, a malformed one fails. The decoder then sees
   the body up to its first NUL, so only that much is kept, and at most
   [keep] bytes of it: a body without a NUL in its first [keep] bytes is
   past the size cap anyway (and fails at once when no Content-Length can
   cut it shorter). Returns the body as kept. *)
let max_headers_size = 50000
let max_dir_dl_size = (1 lsl 24) - 1
let max_directory_object_size = 10 * (1 lsl 20)

(* parse_http_response (directory.c): leading TOR_ISSPACE skipped, then
   tor_sscanf(headers, "HTTP/1.%u %u"): each %u at least one and at most
   9999 digits, no sign or space, at most UINT_MAX; the rest ignored.
   Good iff the minor version is 0 or 1 and 100 <= code < 600. The head
   as a C string, so up to its first NUL. *)
let http_status h =
  let n = match String.index_opt h '\000' with Some i -> i | None -> String.length h in
  let digit i = i < n && h.[i] >= '0' && h.[i] <= '9' in
  let scan_u i =
    let j = ref i and v = ref 0 and over = ref false in
    while digit !j && !j - i < 9999 do
      if not !over then begin
        v := (!v * 10) + Char.code h.[!j] - 48;
        if !v > 0xffff_ffff then over := true
      end;
      incr j
    done;
    if !j = i || !over then None else Some (!v, !j)
  in
  let i = ref 0 in
  while !i < n && match h.[!i] with ' ' | '\t' | '\n' | '\011' | '\012' | '\r' -> true | _ -> false do incr i done;
  let lit = "HTTP/1." in
  if !i + String.length lit > n || String.sub h !i (String.length lit) <> lit then None
  else
    match scan_u (!i + String.length lit) with
    | Some (n1, j) when j < n && h.[j] = ' ' -> (
        match scan_u (j + 1) with
        | Some (n2, _) when (n1 = 0 || n1 = 1) && n2 >= 100 && n2 < 600 -> Some n2
        | _ -> None)
    | _ -> None

(* The reply as it arrives, cell by cell: pure, so that the tests can feed
   it any split *)
module Desc_reply = struct
  type t = {
    keep : int;
    head : Buffer.t;
    mutable scanned : int; (* no CRLFCRLF starts before this *)
    mutable header : string option;
    kept : Buffer.t;
    mutable total : int; (* body bytes *)
    mutable received : int; (* every byte, head and body *)
    mutable nul : bool;
    mutable clen : int option;
  }

  let create ~keep =
    { keep; head = Buffer.create 1024; scanned = 0; header = None; kept = Buffer.create 4096; total = 0; received = 0; nul = false; clen = None }

  exception Fail of string

  let fail m = raise (Fail m)

  let add_body t d off len =
    t.total <- t.total + len;
    if t.total >= max_dir_dl_size then fail "reply body too large";
    if (not t.nul) && Buffer.length t.kept < t.keep then begin
      let take = min len (t.keep - Buffer.length t.kept) in
      match String.index_from_opt d off '\000' with
      | Some j when j < off + take ->
          (* bound: keep bytes in all (checked above: take is at most keep less what is kept); dropped with the reply *)
          Buffer.add_substring t.kept d off (j - off);
          t.nul <- true
      | _ ->
          (* bound: keep bytes in all (take, computed above); dropped with the reply *)
          Buffer.add_substring t.kept d off take;
          (* no NUL in [keep] bytes, and no Content-Length to cut it
             shorter: over the cap whatever follows *)
          if Buffer.length t.kept >= t.keep && match t.clen with None -> true | Some c -> c >= t.keep then
            fail "descriptor over the size limit"
    end

  (* buf_http_find_content_length: the first "\r\nContent-Length: ", to
     the end of its line, a number up to INT_MAX and then only spaces *)
  let content_length hdr =
    let key = "\r\nContent-Length: " in
    match Hs.find_sub hdr 0 (String.length hdr) key with
    | None -> None
    | Some p -> (
        let p = p + String.length key in
        match String.index_from_opt hdr p '\n' with
        | None -> fail "bad Content-Length"
        | Some nl -> (
            match Hs.parse_u64 ~space:true (String.sub hdr p (nl - p)) ~min:0L ~max:0x7fff_ffffL with
            | Some v -> Some (Int64.to_int v)
            | None -> fail "bad Content-Length"))

  let find_crlf2 t =
    let n = Buffer.length t.head in
    let rec go i =
      if i + 4 > n then None
      else if Buffer.nth t.head i = '\r' && Buffer.nth t.head (i + 1) = '\n' && Buffer.nth t.head (i + 2) = '\r' && Buffer.nth t.head (i + 3) = '\n'
      then Some i
      else go (i + 1)
    in
    let r = go t.scanned in
    t.scanned <- max t.scanned (n - 3);
    r

  let feed_exn t d =
    t.received <- t.received + String.length d;
    if t.received > max_directory_object_size then fail "reply over 10 MiB";
    match t.header with
    | Some _ -> add_body t d 0 (String.length d)
    | None -> (
        (* bound: max_headers_size (50,000) plus one read: past it the reply fails (below); reset once the head is complete *)
        Buffer.add_string t.head d;
        match find_crlf2 t with
        | Some o when o + 4 < max_headers_size ->
            let hdr = Buffer.sub t.head 0 (o + 4) in
            t.header <- Some hdr;
            t.clen <- content_length hdr;
            let rest = Buffer.sub t.head (o + 4) (Buffer.length t.head - o - 4) in
            Buffer.reset t.head;
            add_body t rest 0 (String.length rest)
        | Some _ -> fail "HTTP head too long"
        | None -> if Buffer.length t.head >= max_headers_size then fail "HTTP head too long")

  (* Error: the reply fails whatever follows *)
  let feed t d = try Ok (feed_exn t d) with Fail m -> Error m

  (* at the end of the reply: the status code and the body as the decoder
     sees it *)
  let finish t =
    match t.header with
    | None -> Error "bad HTTP response"
    | Some h -> (
        match http_status h with
        | None -> Error "HTTP status line unparseable"
        | Some code when code <> 200 -> Error (Printf.sprintf "HTTP status %d" code)
        | Some _ ->
          let body = Buffer.contents t.kept in
          match t.clen with
          | Some c when t.total < c -> Error "reply shorter than its Content-Length"
          | Some c when c < String.length body -> Ok (String.sub body 0 c)
          | _ -> Ok body)
end

(* An onion-service descriptor fetch, framed as C tor frames it
   (dirclient.c with fetch_from_buf_http, proto_http.c): the head, up to
   and including the first CRLFCRLF, under MAX_HEADERS_SIZE (50000)
   bytes; the body under MAX_DIR_DL_SIZE (2^24 - 1) bytes; no more than
   MAX_DIRECTORY_OBJECT_SIZE (10 MiB) received in all, head and body,
   whatever comes after a NUL or past the Content-Length
   (connection_dir_process_inbuf, directory.c); a
   Content-Length (the first "\r\nContent-Length: ") cuts a longer body
   and fails a shorter one, a malformed one fails. The decoder then sees
   the body up to its first NUL, so only that much is kept, and at most
   [keep] bytes of it: a body without a NUL in its first [keep] bytes is
   past the size cap anyway (and fails at once when no Content-Length can
   cut it shorter). Returns the body as kept. A failure does not name
   [path], whose blinded key tells the service to who knows its address:
   the text goes into the log at info. *)
let http_get_hsdesc ~keep ?(deadline = 60.) circ path =
  let net = circ.Circuit.net in
  let* s = Circuit.begin_dir circ in
  let guard, stop = Io.idle_guard net 30. in
  Lwt.finalize
    (fun () ->
      (* bound: one deadline timer (60 s by default) per descriptor fetch; fetches are capped by the onion-service join slots *)
      Io.with_timeout net deadline
        (let* () = Circuit.write s (Printf.sprintf "GET %s HTTP/1.0\r\n\r\n" path) in
         let st = Desc_reply.create ~keep in
         let rec loop () =
           let* d = guard (Circuit.read s) in
           match d with
           | None -> Lwt.return_unit
           | Some d -> ( match Desc_reply.feed st d with Ok () -> loop () | Error m -> Lwt.fail_with m)
         in
         let* () = loop () in
         match Desc_reply.finish st with Ok body -> Lwt.return body | Error m -> Lwt.fail_with m))
    (fun () -> stop (); Circuit.finish s)

(* ---------- Path selection (path-spec) ---------- *)

let random_float () =
  let r = Wire.random 8 in
  Int64.(to_float (shift_right_logical (String.get_int64_be r 0) 11)) /. 9007199254740992.

let weight c pos (r : Netdoc.relay) =
  let w k = float_of_int (Option.value ~default:10000 (List.assoc_opt k c.Netdoc.weights)) /. 10000. in
  let g = Netdoc.has_flag r "Guard" and e = Netdoc.has_flag r "Exit" && not (Netdoc.has_flag r "BadExit") in
  let f =
    match pos with
    | `Guard -> if g && e then w "Wgd" else if g then w "Wgg" else 0.
    | `Middle -> if g && e then w "Wmd" else if g then w "Wmg" else if e then w "Wme" else w "Wmm"
    | `Exit -> if g && e then w "Wed" else if e then w "Wee" else 0.
  in
  f *. float_of_int (max r.bw 1)

let usable (r : Netdoc.relay) = List.for_all (Netdoc.has_flag r) [ "Running"; "Valid"; "Fast" ]
let guard_ok r = usable r && List.for_all (Netdoc.has_flag r) [ "Guard"; "Stable"; "V2Dir" ]
let exit_ok r = Netdoc.has_flag r "Exit" && not (Netdoc.has_flag r "BadExit")

let pick c pos ~exclude =
  let cand =
    Array.to_list c.Netdoc.relays
    |> List.filter (fun r ->
           usable r
           && (not (List.exists (fun x -> x r) exclude))
           && (match pos with `Guard -> guard_ok r | `Exit -> exit_ok r | `Middle -> true))
  in
  let ws = List.map (fun r -> (r, weight c pos r)) cand in
  let total = List.fold_left (fun a (_, w) -> a +. w) 0. ws in
  if total <= 0. then None
  else
    let target = random_float () *. total in
    let rec go acc = function
      | [] -> None
      | [ (r, _) ] -> Some r
      | (r, w) :: rest -> if acc +. w >= target then Some r else go (acc +. w) rest
    in
    go 0. ws

let same_16 (a : Netdoc.relay) (b : Netdoc.relay) =
  let oa = Ipaddr.V4.to_octets a.ip and ob = Ipaddr.V4.to_octets b.ip in
  String.sub oa 0 2 = String.sub ob 0 2

let not_ (r : Netdoc.relay) = fun (x : Netdoc.relay) -> x.rsa_id = r.rsa_id || same_16 x r

(* [md]'s family line lists [r] (by its $-fingerprint) *)
let in_family (md : Netdoc.microdesc) (r : Netdoc.relay) = Netdoc.family_has md.family r.rsa_id

(* Same family: each lists the other in "family" (as C tor requires: a
   one-sided listing would let a relay keep us away from relays it names),
   or both carry a common family ID (newer relays declare only "family-ids",
   which are certified). *)
let related (ma : Netdoc.microdesc) (a : Netdoc.relay) (mb : Netdoc.microdesc) (b : Netdoc.relay) =
  (in_family ma b && in_family mb a) || List.exists (fun id -> List.mem id mb.family_ids) ma.family_ids

let md_of t (r : Netdoc.relay) = Hashtbl.find_opt t.mds r.md_digest

(* [r] itself, its /16 and its family (C tor's nodes_in_same_family) *)
let kin t (r : Netdoc.relay) =
  match md_of t r with
  | Some mr when mr.family <> "" || mr.family_ids <> [] ->
      fun x -> not_ r x || (match md_of t x with Some mx -> related mr r mx x | None -> false)
  | _ -> not_ r

(* The same of the relay with identity [id], if the consensus has it *)
let kin_of_id t id =
  match Array.find_opt (fun (r : Netdoc.relay) -> r.rsa_id = id) t.consensus.relays with
  | Some r -> kin t r
  | None -> fun (x : Netdoc.relay) -> x.rsa_id = id

(* no microdescriptor a path may use: none, or one whose family line is
   past Netdoc.max_family (the relay is not used) *)
let no_md t = fun (r : Netdoc.relay) -> match Hashtbl.find_opt t.mds r.md_digest with Some m -> m.Netdoc.crowded | None -> true

(* Bandwidth-weighted share of paths the held microdescriptors allow,
   guard x middle x exit, as C tor's compute_frac_paths_available. *)
let path_fraction t =
  let c = t.consensus in
  let frac pos eligible =
    let tot = ref 0. and have = ref 0. in
    Array.iter
      (fun r ->
        if usable r && eligible r then begin
          let w = weight c pos r in
          tot := !tot +. w;
          if Hashtbl.mem t.mds r.Netdoc.md_digest then have := !have +. w
        end)
      c.relays;
    if !tot <= 0. then 0. else !have /. !tot
  in
  frac `Guard guard_ok *. frac `Middle (fun _ -> true) *. frac `Exit exit_ok

(* C tor's min_paths_for_circs_pct: 60 unless the consensus says otherwise. *)
let paths_needed t =
  float_of_int (max 25 (min 95 (Option.value ~default:60 (List.assoc_opt "min_paths_for_circs_pct" t.consensus.params))))
  /. 100.

(* ---------- Channels ---------- *)

let relay_ed t (r : Netdoc.relay) = Option.bind (md_of t r) (fun (m : Netdoc.microdesc) -> m.ed_id)

(* The guard's Ed25519 identity: from its microdescriptor, or as last seen
   (it does not change when the microdescriptor does). *)
let guard_ed t =
  match relay_ed t t.guard with
  | Some e -> t.guard_ed <- Some e; Some e
  | None -> t.guard_ed

let default_connect net ~addr ~port ~rsa_id ~ed_id = Channel.connect net ~addr ~port ~rsa_id ?ed_id ()

(* The guard channel checks the guard's Ed25519 identity from its
   microdescriptor. Without one, it is opened only for directory requests
   ([dir]), as C tor uses a guard as a directory guard before it has the
   guard's descriptor (entrynodes.c: need_descriptor only for
   GUARD_USAGE_TRAFFIC): checked by RSA identity, as a fallback's link,
   so that the guard can serve its own microdescriptor. Such a link is
   kept once the microdescriptor is known only if the Ed25519 identity
   its CERTS cell proved is the one the microdescriptor names; any other
   is closed, and the next one demands it. Failures are counted: three
   in a row make the guard unreachable (ready, check_guard). *)
let guard_channel ?(dir = false) t =
  (* bound: one waiter per caller wanting the guard's channel: builds (max_waiting, 32), directory fetches and the guard's microdescriptor rounds (one at a time); each holds it for one connect at most (connect_deadline) *)
  Lwt_mutex.with_lock t.chan_lock (fun () ->
      let g = t.guard in
      let ed = guard_ed t in
      if ed = None && not dir then Lwt.fail_with "guard: its microdescriptor is not known yet"
      else
          let matches (c : Channel.t) =
            Crypto.ct_equal c.ident.rsa_id g.rsa_id && match ed with Some e -> Crypto.ct_equal c.ident.ed_id e | None -> true
          in
          match t.guard_chan with
          | Some c when Channel.alive c && matches c ->
              t.guard_failures <- 0;
              t.guard_down_since <- 0.;
              t.offline <- false;
              Lwt.return c
          | old -> (
              (match old with Some c when Channel.alive c -> Channel.close c "guard changed or identity mismatch" | _ -> ());
              t.guard_chan <- None;
              if ed = None then Log.debug (fun m -> m "guard %s: a directory link by RSA identity (no microdescriptor yet)" g.nickname);
              let* r = t.connect_channel ~addr:g.ip ~port:g.or_port ~rsa_id:g.rsa_id ~ed_id:ed in
              match r with
              | Ok c ->
                  t.guard_chan <- Some c;
                  t.guard_failures <- 0;
                  t.guard_down_since <- 0.;
                  t.offline <- false;
                  Lwt.return c
              | Error e ->
                  t.guard_failures <- t.guard_failures + 1;
                  if t.guard_down_since = 0. then t.guard_down_since <- t.net.now ();
                  Lwt.fail_with ("guard: " ^ e)))

(* A one-hop dir circuit through our guard (CREATE_FAST: the TLS link
   already authenticated the guard). *)
let with_dir_circ t f =
  let* ch = guard_channel ~dir:true t in
  let* circ = Circuit.create_fast t.net ch in
  Lwt.finalize (fun () -> f circ) (fun () -> Circuit.destroy circ)

(* A one-hop dir circuit to [addr:port] with these identities ([ed_id]
   None: RSA only), on a link of its own, closed after [f]. *)
let with_source_circ ?(connect = default_connect) net ~addr ~port ~rsa_id ~ed_id f =
  let* ch = connect net ~addr ~port ~rsa_id ~ed_id in
  match ch with
  | Error e -> Lwt.fail_with e
  | Ok ch ->
      Lwt.finalize
        (fun () ->
          let* circ = Circuit.create_fast net ch in
          Lwt.finalize (fun () -> f circ) (fun () -> Circuit.destroy circ))
        (fun () -> Channel.close ch "done"; Lwt.return_unit)

(* A random fallback directory, none of [avoid] (ip, port) while others are left *)
let pick_fallback ?(avoid = []) () =
  let fresh = List.filter (fun (ip, port, _) -> not (List.mem (ip, port) avoid)) Dirs_data.fallbacks in
  let a = Array.of_list (if fresh = [] then Dirs_data.fallbacks else fresh) in
  a.(Wire.random_int (Array.length a))

(* A one-hop dir circuit through a random fallback directory (RSA identity
   only: the fallback list carries no Ed25519 identities). *)
let with_fallback_circ ?connect ?avoid net f =
  let ip, port, id = pick_fallback ?avoid () in
  Log.info (fun m -> m "directory: fallback %s:%d" ip port);
  with_source_circ ?connect net ~addr:(Ipaddr.V4.of_string_exn ip) ~port ~rsa_id:(Wire.of_hex id) ~ed_id:None f

(* ---------- Directory ---------- *)

(* Fetch the microdescriptors with these digests into [tbl]. Only ones whose
   digest was asked for, i.e. listed by a verified consensus, are kept. *)
let fetch_mds_into ?deadline tbl circ digests =
  if digests = [] then Lwt.return_unit
  else
    let path = "/tor/micro/d/" ^ String.concat "-" (List.map Wire.b64_encode_nopad digests) in
    let* body =
      Lwt.catch (fun () -> http_get ?deadline ~max:max_md_batch circ path)
        (function
          | Too_large _ as e ->
              (* each of these is larger than max_md_batch / their number *)
              md_estimate := max !md_estimate (max_md_batch / List.length digests);
              Lwt.fail e
          | e -> Lwt.fail e)
    in
    let asked = Hashtbl.create (List.length digests) in
    (* bound: the digests of one batch (at most max_md_batch's worth, 2 MiB of replies); dropped with the batch *)
    List.iter (fun d -> Hashtbl.replace asked d ()) digests;
    (* a piece is parsed only if its digest is one we asked for *)
    let got = Netdoc.parse_microdescs ~wanted:(Hashtbl.mem asked) body in
    let n = List.length got in
    if n > 0 then md_estimate := ((3 * !md_estimate) + (String.length body / n)) / 4;
    (* bound: only digests asked for (one batch, a reply of at most max_md_batch), each listed by the verified consensus (update_mds drops the others); never refused, an alarm past dir_budget (dir_check) *)
    List.iter (fun (md : Netdoc.microdesc) -> Hashtbl.replace tbl md.digest md) got;
    Log.debug (fun m ->
        m "microdescriptors from %s: %d asked, %d received (%d bytes)" circ.Circuit.name (List.length digests) n
          (String.length body));
    Lwt.return_unit

(* The batches of [l]: as many in each as md_batch_count says now *)
let rec take n = function
  | x :: rest when n > 0 -> let a, b = take (n - 1) rest in (x :: a, b)
  | l -> ([], l)

(* [fetch b] for each batch of [l] while [go ()]; a batch whose reply is
   over max_md_batch is split in two, each fetched in its turn; [failed]
   says whether another failure ends the round *)
let fetch_batches ~go ~fetch ~failed l =
  let rec run pending =
    match pending with
    | [] -> Lwt.return_unit
    | _ when not (go ()) -> Lwt.return_unit
    | b :: rest ->
        let* next =
          Lwt.catch
            (fun () -> let* () = fetch b in Lwt.return rest)
            (function
              | Too_large _ when List.length b > 1 ->
                  let x, y = take (List.length b / 2) b in
                  Lwt.return (x :: y :: rest)
              | e -> if failed e then Lwt.return [] else Lwt.return rest)
        in
        run next
  in
  let rec batches acc l = match take (md_batch_count ()) l with [], _ -> List.rev acc | b, rest -> batches (b :: acc) rest in
  run (batches [] l)

(* The directory held, estimated: a relay of the consensus about 210
   bytes, a microdescriptor about 330 (regress mem_netdoc, and the table's
   bucket), and each distinct family once. Past [dir_budget], an alarm:
   a log line and [dir_alarms] (for the memory line); never a refusal *)
let dir_budget = ref (Membudget.dir_budget (88 lsl 20))
let dir_alarms = ref 0

let dir_bytes t =
  let fams = Hashtbl.create 64 in
  (* bound: one entry per distinct family held, dropped when dir_bytes returns *)
  Hashtbl.iter (fun _ (m : Netdoc.microdesc) -> if m.family <> "" then Hashtbl.replace fams m.family ()) t.mds;
  (Array.length t.consensus.relays * 210) + (Hashtbl.length t.mds * 330) + Hashtbl.fold (fun f () a -> a + String.length f + 24) fams 0

let dir_check t =
  let b = dir_bytes t in
  if b > !dir_budget then begin
    incr dir_alarms;
    Log.warn (fun m -> m "directory: about %d KB held, over its budget of %d KB (all of it is kept)" (b / 1024) (!dir_budget / 1024))
  end

(* Hold the microdescriptor of every relay the consensus lists as usable,
   fetched in bulk before any path is chosen: a directory server then
   learns nothing about our paths and cannot veto one path at a time. *)
let wanted_mds t =
  let wanted = Hashtbl.create 16384 in
  (* bound: one entry per usable relay of the consensus (max_relays, 20,000); transient, one round *)
  Array.iter (fun (r : Netdoc.relay) -> if usable r then Hashtbl.replace wanted r.md_digest ()) t.consensus.relays;
  wanted

(* the missing ones, the guard's own first *)
let missing_mds t wanted =
  let g = t.guard.md_digest in
  let rest = Hashtbl.fold (fun d () acc -> if Hashtbl.mem t.mds d || d = g then acc else d :: acc) wanted [] in
  if Hashtbl.mem t.mds g || not (Hashtbl.mem wanted g) then rest else g :: rest

(* Directory work and the proof-of-work solver keep out of each other's
   way: their memory peaks (a second consensus parsed beside the first,
   microdescriptor replies; the solver's 2.2 MB context) do not add up.
   Directory work waits for a solve under way (pow_quiet: at most its
   budget), then drops the solver's idle context; a solve waits for the
   directory work to end, at most a fraction of its budget, then goes
   anyway (solve_proof). Neither waits holding what the other waits for,
   and both waits are bounded. *)
let dir_work t f =
  t.dir_busy <- t.dir_busy + 1;
  Lwt.finalize f (fun () -> t.dir_busy <- t.dir_busy - 1; Lwt.return_unit)

let pow_solving t = Lwt_mutex.is_locked t.pow_lock

(* busy: no compaction now (the unikernel's insurance compaction) *)
let busy t = pow_solving t || t.dir_busy > 0

let update_mds t = dir_work t @@ fun () ->
  let wanted = wanted_mds t in
  Hashtbl.filter_map_inplace (fun d md -> if Hashtbl.mem wanted d then Some md else None) t.mds;
  let missing = missing_mds t wanted in
  (* A directory that cannot be reached, or is too slow, ends the round
     (the janitor retries later); so does the round's own deadline. A batch
     the directory answers badly is skipped; one too large is split. *)
  let until = t.net.now () +. md_round_deadline in
  let* () =
    fetch_batches missing
      ~go:(fun () -> t.net.now () <= until)
      ~fetch:(fun batch -> with_dir_circ t (fun circ -> fetch_mds_into t.mds circ batch))
      ~failed:(fun e ->
        Log.warn (fun m -> m "microdescriptor fetch failed: %s" (Printexc.to_string e));
        match e with
        | Failure m when Wire.starts_with ~prefix:"guard: " m -> true
        | Channel.Closed _ | Circuit.Circuit_closed _ | Circuit.Stream_error _ | Io.Timeout -> true
        | _ -> false)
  in
  dir_check t;
  t.paths <- path_fraction t;
  Log.info (fun m ->
      m "microdescriptors: %d held (%d fetched); %.0f%% of paths usable" (Hashtbl.length t.mds) (List.length missing)
        (100. *. t.paths));
  Lwt.return_unit

let is_trusted (ac : Netdoc.authority_cert) = List.mem ac.fingerprint trusted
let signing_digest (ac : Netdoc.authority_cert) = Wire.hex (Crypto.Rsa.digest ac.signing_key)

(* The certificates kept: those fetched, each signing key once, before the
   ones held; at most [certs_per_authority] for each authority, those
   fetched first (they were fetched for a signature that names them) and
   then those held, in order (a signing key and the one after it, while
   they rotate). A reply may hold 16 certificates, and a fetch's were all
   kept, repeats included, beside every one held. *)
let certs_per_authority = 2

let merge_certs ~fresh old =
  let seen = Hashtbl.create 16 in
  let firsts =
    List.filter
      (fun ac ->
        let d = signing_digest ac in
        if Hashtbl.mem seen d then false
        else begin
          (* bound: one entry per certificate looked at, at most max_certs (16) fetched and those held *)
          Hashtbl.replace seen d ();
          true
        end)
      (fresh @ old)
  in
  let per = Hashtbl.create 16 in
  List.filter
    (fun (ac : Netdoc.authority_cert) ->
      let n = Option.value ~default:0 (Hashtbl.find_opt per ac.fingerprint) in
      (* bound: one count per authority (the trusted ones only reach here) *)
      Hashtbl.replace per ac.fingerprint (n + 1);
      n < certs_per_authority)
    firsts

(* Fetch and verify the current consensus: read as it arrives
   (Netdoc.consensus_reader), its signatures and times checked before
   anything uses it; on any failure the caller keeps the one it holds.
   Authority certificates are kept only for the trusted authorities,
   matched by signing key, and fetched (by identity and signing key) for
   every signature whose key we lack, so a signing-key rotation is
   followed. [keep_text]: the text too, for a cache (the caller stores
   it once it has taken the consensus); otherwise it is never held. *)
let fetch_consensus ?ims ?(keep_text = false) circ =
  let r = Netdoc.consensus_reader () in
  (* bound: max_consensus bytes (the reply fails past it); only with a cache (torcat) *)
  let text = if keep_text then Some (Buffer.create 65536) else None in
  let on_body d off n = r.feed d off n; Option.iter (fun b -> Buffer.add_substring b d off n) text in
  let* () =
    http_get_stream ?ims ~max:max_consensus ~deadline:300. circ "/tor/status-vote/current/consensus-microdesc" ~on_body
  in
  Lwt.return (r.finish (), Option.map Buffer.contents text)

let get_consensus_from ?ims ?keep_text circ ~certs =
  let net = circ.Circuit.net in
  let now = net.Io.now () in
  let* c, text = fetch_consensus ?ims ?keep_text circ in
  let certs = List.filter (fun (ac : Netdoc.authority_cert) -> is_trusted ac && ac.expires > now) certs in
  let lacking =
    List.filter
      (fun (s : Netdoc.signature) ->
        List.mem s.identity trusted
        && not (List.exists (fun ac -> ac.Netdoc.fingerprint = s.identity && signing_digest ac = s.signing_key_digest) certs))
      c.Netdoc.signatures
  in
  let* certs =
    if lacking = [] then Lwt.return certs
    else
      let path =
        "/tor/keys/fp-sk/"
        ^ String.concat "+" (List.map (fun (s : Netdoc.signature) -> s.identity ^ "-" ^ s.signing_key_digest) lacking)
      in
      let* body = http_get ~max:max_certs_reply circ path in
      let fresh = List.filter (fun (ac : Netdoc.authority_cert) -> is_trusted ac && ac.expires > now) (Netdoc.parse_authority_certs body) in
      Log.info (fun m -> m "fetched %d authority certificates" (List.length fresh));
      Lwt.return (merge_certs ~fresh certs)
  in
  match Netdoc.verify_consensus ~now ~trusted ~certs c with
  | Error e -> Lwt.fail_with e
  | Ok n ->
      Log.info (fun m -> m "consensus verified: %d relays, %d authority signatures" (Array.length c.relays) n);
      Lwt.return (c, certs, text)

(* only a consensus we took goes to the cache, with the certificates it
   was verified with (all of them, not just the ones fetched last) *)
let store_cache cache text certs =
  match text with
  | None -> Lwt.return_unit
  | Some text ->
  Lwt.catch
    (fun () ->
      let* () = cache.store "certs" (String.concat "" (List.map (fun (ac : Netdoc.authority_cert) -> ac.text) certs)) in
      cache.store "consensus" text)
    (fun e -> Log.warn (fun m -> m "cache not written: %s" (Printexc.to_string e)); Lwt.return_unit)

let load_cached net cache =
  let* ct = cache.load "certs" in
  let certs =
    match ct with Some b -> (try List.filter is_trusted (Netdoc.parse_authority_certs b) with _ -> []) | None -> []
  in
  let* cc = cache.load "consensus" in
  match cc with
  | None -> Lwt.return (None, certs)
  | Some text -> (
      try
        let c = Netdoc.parse_consensus text in
        let now = net.Io.now () in
        match Netdoc.verify_consensus ~now ~trusted ~certs c with
        (* as a fetched one: not past its validity, not from the future *)
        | Ok _ when c.valid_until > now -> Lwt.return (Some c, certs)
        | _ -> Lwt.return (None, certs)
      with _ -> Lwt.return (None, certs))

(* A consensus outside the validity window means our clock is wrong; other
   fallbacks would say the same, so give up this round at once. *)
let clock_problem = function
  | Failure m -> Wire.starts_with ~prefix:"consensus: not yet valid" m || Wire.starts_with ~prefix:"consensus: expired" m
  | _ -> false

(* [tries] fallbacks at most. A consensus outside its validity window
   means our clock is wrong, but one fallback can serve a genuinely signed,
   expired consensus: the round ends on the second such answer. *)
let rec bootstrap_dir ?(clock = 0) ?connect net ~cache ~certs ~extra tries =
  Lwt.catch
    (fun () ->
      with_fallback_circ ?connect net (fun circ ->
          let* c, certs, text = get_consensus_from ~keep_text:(cache != no_cache) circ ~certs in
          let* () = store_cache cache text certs in
          let* x = extra c circ in
          Lwt.return (c, certs, x)))
    (fun e ->
      Log.warn (fun m -> m "fallback directory failed: %s" (Printexc.to_string e));
      let clock = if clock_problem e then clock + 1 else clock in
      if tries <= 1 || clock >= 2 then Lwt.fail e else bootstrap_dir ~clock ?connect net ~cache ~certs ~extra (tries - 1))

(* A batch of microdescriptors with [d] somewhere in it, the rest of the
   batch from [pool]: a directory asked for it cannot tell which one we
   need most (at boot, the guard's: RD7). *)
let batch_with d pool =
  let others = Array.of_list (List.filter (fun x -> x <> d) pool) in
  let n = Array.length others in
  for i = n - 1 downto 1 do
    let j = Wire.random_int (i + 1) in
    let x = others.(i) in
    others.(i) <- others.(j);
    others.(j) <- x
  done;
  let k = min (md_batch_count () - 1) n in
  let chosen = Array.sub others 0 k in
  let pos = Wire.random_int (k + 1) in
  Array.to_list (Array.sub chosen 0 pos) @ (d :: Array.to_list (Array.sub chosen pos (k - pos)))

let valid_pin s =
  let s = if String.length s > 0 && s.[0] = '$' then String.sub s 1 (String.length s - 1) else s in
  let s = String.uppercase_ascii s in
  if String.length s = 40 && String.for_all (fun c -> (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) s then Some s
  else None

let find_fp (c : Netdoc.consensus) fp = Array.find_opt (fun (r : Netdoc.relay) -> Wire.hex r.rsa_id = fp) c.relays

let placeholder_guard fp =
  { Netdoc.nickname = "(none)"; rsa_id = (try Wire.of_hex fp with _ -> String.make 20 '\000');
    ip = Ipaddr.V4.any; or_port = 0; dir_port = 0; flags = []; bw = 0; md_digest = "" }

(* The guards of an earlier run (--guards), for --guard's list form: at
   most [max_guards] fingerprints with commas between them, the first one
   preferred; what is no fingerprint is left out, with the one warning to
   log. *)
let guards_of_arg = function
  | None -> ([], None)
  | Some s ->
      (* bound: once, at boot: the names in one option of the command line, which dom0 writes (kernelopts) *)
      let words = List.filter (fun w -> w <> "") (List.map String.trim (String.split_on_char ',' s)) in
      let fps = List.fold_left (fun acc w -> match valid_pin w with Some fp when not (List.mem fp acc) -> fp :: acc | _ -> acc) [] words in
      let kept = List.filteri (fun i _ -> i < max_guards) (List.rev fps) in
      (kept, if List.length kept = List.length words then None
             else Some (Printf.sprintf "option guards: %d of %d names used" (List.length kept) (List.length words)))

(* The guard for consensus [c]: the pinned one if it is usable (else no
   guard: blocked), or the current one while it is still a usable guard,
   or the first usable one of [keep] (hex), or a new one. *)
let resolve_guard ?(keep = []) c ~pinned ~current =
  match pinned with
  | Some (Error raw) -> (placeholder_guard "", Some (Printf.sprintf "invalid --guard value %S" raw))
  | Some (Ok fp) -> (
      match find_fp c fp with
      | Some r when guard_ok r -> (r, None)
      | Some r -> (r, Some ("pinned guard " ^ fp ^ " has lost the Guard, Running, Valid, Fast, Stable or V2Dir flag"))
      | None -> (placeholder_guard fp, Some ("pinned guard " ^ fp ^ " is not in the consensus")))
  | None -> (
      let same = match current with Some (g : Netdoc.relay) -> find_fp c (Wire.hex g.rsa_id) | None -> None in
      match same with
      | Some r when guard_ok r -> (r, None)
      | _ -> (
          (match current with
           | Some g -> Log.warn (fun m -> m "guard %s left the consensus or lost its flags; choosing another" (Wire.hex g.rsa_id))
           | None -> ());
          match List.find_opt guard_ok (List.filter_map (find_fp c) keep) with
          | Some r -> (r, None)
          | None -> (
              match pick c `Guard ~exclude:[] with Some g -> (g, None) | None -> (placeholder_guard "", Some "no guard candidates"))))

let pin_of guard_id = Option.map (fun s -> match valid_pin s with Some fp -> Ok fp | None -> Error s) guard_id

(* ---------- The guard's own microdescriptor ---------- *)

(* No circuit is built before the guard's microdescriptor is held (ready:
   a traffic circuit needs its ntor key, as C tor needs a guard's
   descriptor for GUARD_USAGE_TRAFFIC), so while it is missing it is asked
   for first, from one source after another, as C tor retries a missing
   descriptor at other directory sources: the guard itself (a directory
   link, see guard_channel), random fallback directories, a directory
   cache whose microdescriptor we hold (its Ed25519 identity checked), and
   an authority. Sources other than the guard get it inside a batch of
   others, so they cannot tell which relay is our guard (RD7). A round
   asks at most [gmd_per_round] sources, one at a time, and starts none
   after [gmd_round_time] s; each request has [gmd_deadline] s for its
   reply. Create runs a round at once; the janitor runs the next one 30 s,
   1, 2 and 4 minutes after a round that did not bring it, then every 5
   minutes for as long as it is missing (never given up). *)
let gmd_per_round = 3
let gmd_round_time = 120.
let gmd_deadline = 60.
let gmd_cycle = [| `Guard; `Fallback; `Cache; `Fallback; `Authority; `Fallback |]
let gmd_delay rounds = Float.min 300. (30. *. (2. ** float_of_int (max 0 (rounds - 1))))

(* The status while it is missing: our own words only (no error text from
   a source), as the status line goes to dom0 *)
let guard_md_wait t =
  if t.gmd_rounds = 0 then "waiting for the guard's microdescriptor"
  else
    Printf.sprintf "waiting for the guard's microdescriptor (%d sources asked, none sent it; next round in %.0f s)" t.gmd_asked
      (Float.max 0. (t.gmd_next -. t.net.now ()))

(* One source's request, as a name for the log and a thunk; [avoid]: the
   fallbacks asked in this round *)
let guard_md_source t ~avoid src =
  let d = t.guard.md_digest in
  let into circ ds = fetch_mds_into ~deadline:gmd_deadline t.mds circ ds in
  let batch () = batch_with d (Array.fold_left (fun acc (r : Netdoc.relay) -> if usable r then r.md_digest :: acc else acc) [] t.consensus.relays) in
  let connect _ = t.connect_channel in
  let fallback () =
    let ip, port, id = pick_fallback ~avoid:!avoid () in
    (* bound: gmd_per_round entries, one round's *)
    avoid := (ip, port) :: !avoid;
    ( Printf.sprintf "fallback %s:%d" ip port,
      fun () -> with_source_circ ~connect t.net ~addr:(Ipaddr.V4.of_string_exn ip) ~port ~rsa_id:(Wire.of_hex id) ~ed_id:None (fun circ -> into circ (batch ())) )
  in
  match src with
  | `Guard -> ("the guard", fun () -> with_dir_circ t (fun circ -> into circ [ d ]))
  | `Cache -> (
      let cache_ok (r : Netdoc.relay) = Netdoc.has_flag r "V2Dir" && relay_ed t r <> None in
      match pick t.consensus `Middle ~exclude:[ not_ t.guard; (fun r -> not (cache_ok r)) ] with
      | Some r ->
          ( "directory cache " ^ r.nickname,
            fun () -> with_source_circ ~connect t.net ~addr:r.ip ~port:r.or_port ~rsa_id:r.rsa_id ~ed_id:(relay_ed t r) (fun circ -> into circ (batch ())) )
      | None -> fallback ())
  | `Authority ->
      let auths = Array.of_list Dirs_data.authorities in
      let name, _, ip, port, id = auths.(Wire.random_int (Array.length auths)) in
      ( "authority " ^ name,
        fun () -> with_source_circ ~connect t.net ~addr:(Ipaddr.V4.of_string_exn ip) ~port ~rsa_id:(Wire.of_hex id) ~ed_id:None (fun circ -> into circ (batch ())) )
  | `Fallback -> fallback ()

(* One round (see above). [skip_guard]: the guard was just asked. The
   guard is not asked while it is unreachable either. *)
let guard_md_round ?(skip_guard = false) t =
  let d = t.guard.md_digest in
  let start = t.net.now () and avoid = ref [] in
  let rec go n =
    if Hashtbl.mem t.mds d || n >= gmd_per_round || t.net.now () -. start > gmd_round_time then Lwt.return_unit
    else begin
      let src = gmd_cycle.(t.gmd_pos mod Array.length gmd_cycle) in
      t.gmd_pos <- (t.gmd_pos + 1) mod Array.length gmd_cycle;
      if src = `Guard && (skip_guard || t.guard_failures >= guard_down_after) then go n
      else begin
        let name, run = guard_md_source t ~avoid src in
        t.gmd_asked <- t.gmd_asked + 1;
        let* () = Lwt.catch run (fun e -> Log.info (fun m -> m "the guard's microdescriptor from %s: %s" name (Printexc.to_string e)); Lwt.return_unit) in
        if Hashtbl.mem t.mds d then Log.info (fun m -> m "the guard's microdescriptor: from %s" name)
        else Log.info (fun m -> m "the guard's microdescriptor: not from %s" name);
        go (n + 1)
      end
    end
  in
  let* () = go 0 in
  if Hashtbl.mem t.mds d then begin
    t.gmd_asked <- 0;
    t.gmd_rounds <- 0;
    t.gmd_next <- 0.
  end
  else begin
    t.gmd_rounds <- t.gmd_rounds + 1;
    t.gmd_next <- t.net.now () +. gmd_delay t.gmd_rounds;
    Log.warn (fun m -> m "the guard's microdescriptor: %d sources asked, none sent it; asking again in %.0f s" t.gmd_asked (gmd_delay t.gmd_rounds))
  end;
  t.paths <- path_fraction t;
  Lwt.return_unit

(* [keep]: guards of earlier runs, see guards_of_arg; without effect beside
   [guard_id]. *)
let create ?(cache = no_cache) ?guard_id ?(keep = []) ?(max_dirtiness = 600.) ?(connect = default_connect) ?(pow_min_effort = 0) net =
  let pinned = pin_of guard_id in
  let* cached, certs = load_cached net cache in
  (* At bootstrap the guard's microdescriptor comes from the fallback, so
     the first guard channel already checks its Ed25519 identity; it is
     asked for inside a batch of others, so the fallback cannot tell which
     relay is our guard (RD7). A fallback that does not send it does not
     fail the bootstrap (the consensus is not fetched again for it): the
     guard is asked next (update_mds, through a directory link, see
     guard_channel), then other sources (guard_md_round). *)
  let guard_md (c : Netdoc.consensus) circ =
    let g, problem = resolve_guard ~keep c ~pinned ~current:None in
    let tbl = Hashtbl.create 512 in
    let pool = Array.fold_left (fun acc (r : Netdoc.relay) -> if usable r then r.md_digest :: acc else acc) [] c.relays in
    let* () =
      if problem = None then
        Lwt.catch
          (fun () -> fetch_mds_into ~deadline:gmd_deadline tbl circ (batch_with g.md_digest pool))
          (fun e -> Log.info (fun m -> m "the fallback's microdescriptor batch failed: %s" (Printexc.to_string e)); Lwt.return_unit)
      else Lwt.return_unit
    in
    if problem = None then
      Log.debug (fun m -> m "guard %s's microdescriptor %s: %s" g.nickname (Wire.b64_encode_nopad g.md_digest)
        (if Hashtbl.mem tbl g.md_digest then "received" else "NOT in the reply"));
    Lwt.return (g, problem, tbl)
  in
  let* consensus, certs, (guard, blocked, first_mds) =
    match cached with
    | Some c ->
        Log.info (fun m -> m "using cached consensus");
        (* every microdescriptor from the guard, its own first, as C tor
           does with a cached consensus (update_mds below); no fallback is
           needed (one that did not answer used to leave the guard's
           microdescriptor missing, without a word) *)
        let g, problem = resolve_guard ~keep c ~pinned ~current:None in
        Lwt.return (c, certs, (g, problem, Hashtbl.create 512))
    | None -> bootstrap_dir ~connect net ~cache ~certs ~extra:guard_md 5
  in
  (match blocked with
   | Some why -> Log.warn (fun m -> m "no circuits will be built: %s" why)
   | None -> Log.info (fun m -> m "guard: %s %s (%a)" guard.nickname (Wire.hex guard.rsa_id) Ipaddr.V4.pp guard.ip));
  (* the kept ones that still are guards count as used: one of them takes
     over from a guard that is down, and a new one only when there are none *)
  let others =
    if pinned <> None then []
    else
      List.filter_map (find_fp consensus) keep
      |> List.filter (fun (r : Netdoc.relay) -> guard_ok r && r.rsa_id <> guard.rsa_id)
      |> List.filteri (fun i _ -> i < max_guards - 1)
      |> List.map (fun (r : Netdoc.relay) -> r.rsa_id)
  in
  let t =
    { net; cache; consensus; certs; mds = first_mds; paths = 0.; guard; primary = guard; tried_guards = List.rev (guard.rsa_id :: others); layer2 = [];
      guard_failures = 0; guard_down_since = 0.; retry_primary_at = 0.; primary_backoff = 1800.; guard_ed = None;
      offline = false; connect_channel = connect net; pin = pinned;
      blocked; guard_chan = None; retired = []; chan_lock = Lwt_mutex.create (); pool = Hashtbl.create 7; inflight = Hashtbl.create 7;
      building = 0; waiting = 0; open_streams = 0; client_streams = Hashtbl.create 7; client_waiting = Hashtbl.create 7;
      client_building = Hashtbl.create 7; attached = (fun () -> []);
      slot = Lwt_condition.create (); max_dirtiness; refresh_failures = 0; clock_moved = Lwt_condition.create ();
      md_failures = 0; md_retry_at = 0.; gmd_asked = 0; gmd_rounds = 0; gmd_next = 0.; gmd_pos = 0;
      hs_descs = Hashtbl.create 7; hs_asked = Hashtbl.create 7; hs_fetching = Hashtbl.create 7; hs_circs = Hashtbl.create 7;
      hs_inflight = Hashtbl.create 7; hs_joins = Hashtbl.create 7; hs_owner_joins = Hashtbl.create 7; hs_intro = Hs_pow.Intro_state.create (); pow_lock = Lwt_mutex.create ();
      pow_queue = Hashtbl.create 7; pow_parked = 0; pow_parked_by = Hashtbl.create 7; pow_ctx = None; pow_ctx_used = 0.; pow_test_effort = None; pow_test_tamper = false; dir_busy = 0;
      pow_min_effort = max 0 pow_min_effort; on_circuit = (fun _ _ -> ()) }
  in
  let* () = if blocked = None then update_mds t else Lwt.return_unit in
  (* the guard did not send its own microdescriptor, or did not answer:
     other sources at once (not the guard again), and if one sends it
     while the guard answers, the rest from the guard *)
  let* () =
    if blocked = None && md_of t t.guard = None then
      let* () = guard_md_round ~skip_guard:true t in
      if md_of t t.guard <> None && t.guard_failures = 0 && t.paths < paths_needed t then update_mds t else Lwt.return_unit
    else Lwt.return_unit
  in
  Lwt.return t

let guard_fingerprint t = Wire.hex t.guard.rsa_id

(* ---------- Circuits ---------- *)

(* guard -> [mid] -> [last], with every microdescriptor already held. None,
   without building anything, when one is missing, [last_ok] rejects the
   last hop's, or two of the three hops are in one family. [internal]: the
   first and the last may be (see internal_circuit). *)
let three_hops t ?(last_ok = fun _ -> true) ?(internal = false) (mid : Netdoc.relay) (last : Netdoc.relay) =
  let g = t.guard in
  match md_of t g, md_of t mid, md_of t last with
  | Some mg, Some mm, Some ml
    when last_ok ml && (not (mm.crowded || ml.crowded))
         && not (related mg g mm mid || ((not internal) && related mg g ml last) || related mm mid ml last) ->
      let* ch = guard_channel t in
      let* circ = Circuit.create t.net ch ~rsa_id:g.rsa_id ~ntor_key:mg.ntor_key in
      let* circ =
        Circuit.extend circ ~ip:mid.ip ~port:mid.or_port ~rsa_id:mid.rsa_id ?ed_id:mm.ed_id ~ntor_key:mm.ntor_key ()
      in
      let* circ =
        Circuit.extend circ ~ip:last.ip ~port:last.or_port ~rsa_id:last.rsa_id ?ed_id:ml.ed_id ~ntor_key:ml.ntor_key ()
      in
      Lwt.return (Some (circ, ml))
  | _ -> Lwt.return_none

let ready t =
  match t.blocked with
  | Some why -> Error why
  | None ->
      if t.net.now () > t.consensus.valid_until +. live_grace then Error "the consensus is too old"
      else if t.offline then Error "network down (no relay answers, not even a fallback directory)"
      else if t.guard_failures >= guard_down_after then
        Error (Printf.sprintf "guard unreachable (%d connections in a row failed)" t.guard_failures)
      else if md_of t t.guard = None then Error (guard_md_wait t)
      else if t.paths < paths_needed t then
        Error (Printf.sprintf "not enough directory information (%.0f%% of paths)" (100. *. t.paths))
      else Ok ()

(* The guards to keep for the next run (--guards), the preferred one first:
   none while one is pinned *)
let kept_guards t =
  if t.pin <> None then []
  else
    let ids = t.primary.rsa_id :: List.filter (fun id -> id <> t.primary.rsa_id) (List.rev t.tried_guards) in
    List.filter (fun fp -> match find_fp t.consensus fp with Some r -> guard_ok r | None -> false) (List.map Wire.hex ids)

(* One line for liteqube.TorStatus: ready, BLOCKED (a pin problem: needs
   the user), or NOT READY (waiting for directory information). *)
let status t =
  let tail =
    Printf.sprintf "guard=%s circuits=%d consensus-valid-until=%.0f paths=%.0f%% guards=%s" (guard_fingerprint t)
      (Hashtbl.fold (fun _ ps acc -> acc + List.length ps) t.pool 0) t.consensus.valid_until (100. *. t.paths)
      (String.concat "," (kept_guards t))
  in
  match t.blocked, ready t with
  | Some why, _ -> Printf.sprintf "BLOCKED (%s) %s" why tail
  | None, Error why -> Printf.sprintf "NOT READY (%s) %s" why tail
  | None, Ok () -> "ready " ^ tail

(* Exits are chosen among those whose policy allows the port; port 0 is
   for a RESOLVE, which any exit that allows some port takes (C tor's
   connection_ap_can_use_exit). *)
let exit_takes md port = if port = 0 then Netdoc.exits_somewhere md else Netdoc.policy_allows md port

let random_id () = String.lowercase_ascii (Wire.hex (Wire.random 8))

let build_circuit t ~port =
  let c = t.consensus in
  let g = t.guard in
  let refuses (r : Netdoc.relay) = match md_of t r with Some m -> m.crowded || not (exit_takes m port) | None -> true in
  let rec attempt n =
    if n = 0 then Lwt.fail_with "could not find a path"
    else
      match pick c `Exit ~exclude:[ not_ g; refuses ] with
      | None -> Lwt.fail_with (Printf.sprintf "no exit allows port %d" port)
      | Some ex -> (
          match pick c `Middle ~exclude:[ not_ g; not_ ex; no_md t ] with
          | None -> Lwt.fail_with "no middle candidates"
          | Some mid -> (
              let* r = three_hops t mid ex in
              match r with
              | Some (circ, me) ->
                  Log.info (fun m ->
                      m "circuit built: %s -> %s -> %s (%s)" g.nickname mid.nickname ex.nickname
                        (if port = 0 then "resolve" else Printf.sprintf "port %d" port));
                  Lwt.return
                    { circ; exit_md = me; refused = []; owner = ""; user = ""; dirty_at = circ.Circuit.created_at;
                      path = [ g; mid; ex ]; cid = random_id () }
              | None -> attempt (n - 1)))
  in
  attempt 8

(* guard -> middle -> [last], for a directory request to [last] itself:
   BEGIN_DIR at the last hop, as for onion-service descriptor fetches. *)
let build_circuit_to t (last : Netdoc.relay) =
  match ready t with
  | Error why -> Lwt.fail_with why
  | Ok () ->
      let c = t.consensus in
      let g = t.guard in
      let rec attempt n =
        if n = 0 then Lwt.fail_with ("could not find a path to " ^ last.nickname)
        else
          match pick c `Middle ~exclude:[ not_ g; not_ last; no_md t ] with
          | None -> Lwt.fail_with "no middle candidates"
          | Some mid -> (
              let* r = three_hops t mid last in
              match r with
              | Some (circ, _) ->
                  Log.info (fun m -> m "circuit built: %s -> %s -> %s (directory)" g.nickname mid.nickname last.nickname);
                  Lwt.return circ
              | None -> attempt (n - 1))
      in
      attempt 8

(* ---------- Directory sources the guard does not choose ---------- *)

(* A three-hop circuit to a random directory cache, BEGIN_DIR at its end:
   the guard sees an encrypted circuit and cannot choose what we fetch or
   learn what it is. *)
let with_dir_circ3 t f =
  let cache_ok (r : Netdoc.relay) = Netdoc.has_flag r "V2Dir" in
  match pick t.consensus `Middle ~exclude:[ not_ t.guard; no_md t; (fun r -> not (cache_ok r)) ] with
  | None -> Lwt.fail_with "no directory cache candidates"
  | Some last ->
      let* circ = build_circuit_to t last in
      Lwt.finalize (fun () -> f circ) (fun () -> Circuit.destroy circ)

(* Microdescriptors still missing after the bulk fetch through the guard
   are asked for again and again, from caches it does not choose (C tor
   keeps requesting every missing one too): the guard cannot keep relays
   out of our paths by leaving them out of its replies (RD4). *)
let fetch_missing_elsewhere t missing = dir_work t @@ fun () ->
  (* each batch from its own cache over its own circuit (a cache asked
     twice on one circuit answered the second request with END MISC, seen
     live); three failures in a row end the round; a reply too large is
     split *)
  let fails = ref 0 in
  let* () =
    fetch_batches missing
      ~go:(fun () -> !fails < 3)
      ~fetch:(fun b -> let* () = with_dir_circ3 t (fun circ -> fetch_mds_into t.mds circ b) in fails := 0; Lwt.return_unit)
      ~failed:(fun e ->
        (match e with Too_large _ -> () | _ -> incr fails);
        Log.info (fun m -> m "microdescriptor batch failed: %s" (Printexc.to_string e));
        false)
  in
  dir_check t;
  Lwt.return_unit

(* The janitor's step: the guard's own microdescriptor first while it is
   missing (guard_md_round, on its own schedule); then, while others are
   missing, fetch them every minute while that brings new ones, else after
   1, 2, 4 ... up to 30 minutes. *)
let ensure_mds t =
  if t.blocked <> None then Lwt.return_unit
  else
    let* () = if md_of t t.guard = None && t.net.now () >= t.gmd_next then guard_md_round t else Lwt.return_unit in
    if md_of t t.guard = None || t.net.now () < t.md_retry_at then Lwt.return_unit
    else
    let missing = missing_mds t (wanted_mds t) in
    if missing = [] then (t.md_failures <- 0; Lwt.return_unit)
    else begin
      let before = List.length missing in
      let* () =
        Lwt.catch
          (fun () -> if ready t = Ok () then fetch_missing_elsewhere t missing else update_mds t)
          (fun e -> Log.warn (fun m -> m "microdescriptor fetch failed: %s" (Printexc.to_string e)); Lwt.return_unit)
      in
      t.paths <- path_fraction t;
      let after = List.length (missing_mds t (wanted_mds t)) in
      if after < before then (t.md_failures <- 0; t.md_retry_at <- 0.)
      else begin
        t.md_failures <- t.md_failures + 1;
        t.md_retry_at <- t.net.now () +. Float.min 1800. (60. *. (2. ** float_of_int (t.md_failures - 1)))
      end;
      Lwt.return_unit
    end

(* ---------- The guard ---------- *)

(* The guard and its channel change together, under chan_lock: a
   guard_channel connecting meanwhile (it holds the lock) never stores a
   channel to the guard being left, nor hands one out after. The old
   guard's channel is closed; with [retire] (leaving a guard that works,
   for the first guard) it is kept until no circuit is left on it (sweep),
   so the streams on it go on. *)
let max_retired = 2
let retired_for = 7200.

let switch_guard ?(retire = false) t (g : Netdoc.relay) ~chan =
  (* bound: one waiter per guard switch: from the janitor's guard checks (one at a time) and a consensus update (the refresher, one at a time), so two at most; none waits on the network under the lock *)
  Lwt_mutex.with_lock t.chan_lock (fun () ->
      (match t.guard_chan with
       | Some c when Channel.alive c ->
           if retire then begin
             (* bound: max_retired channels, the oldest closed past it; closed with their last circuit or after retired_for (sweep) *)
             let kept = (c, t.net.now ()) :: t.retired in
             List.iteri (fun i (c, _) -> if i >= max_retired then Channel.close c "a guard we left: more than two kept") kept;
             t.retired <- List.filteri (fun i _ -> i < max_retired) kept
           end
           else Channel.close c "guard changed"
       | _ -> ());
      t.guard <- g;
      t.guard_chan <- chan;
      t.guard_ed <- relay_ed t g;
      t.gmd_asked <- 0;
      t.gmd_rounds <- 0;
      t.gmd_next <- 0.;
      t.guard_failures <- 0;
      t.guard_down_since <- 0.;
      (* it answered, or is taken because something else did; if it does not
         answer after all, check_guard finds out as for any guard *)
      t.offline <- false;
      (* bound: added only when absent, and a new guard is picked only while fewer than max_guards (3) were tried *)
      if not (List.mem g.rsa_id t.tried_guards) then t.tried_guards <- g.rsa_id :: t.tried_guards;
      Lwt.return_unit)

(* The first of these guards (RSA ids) that is still a usable guard and
   answers, with its channel *)
let rec first_answering t = function
  | [] -> Lwt.return_none
  | id :: rest -> (
      match find_fp t.consensus (Wire.hex id) with
      | Some g when guard_ok g -> (
          match relay_ed t g with
          | None -> first_answering t rest
          | Some ed -> (
              let* r = t.connect_channel ~addr:g.ip ~port:g.or_port ~rsa_id:g.rsa_id ~ed_id:(Some ed) in
              match r with Ok c -> Lwt.return (Some (g, c)) | Error _ -> first_answering t rest))
      | _ -> first_answering t rest)

(* The janitor's other step (RD1). An unreachable guard is probed every
   minute; an unpinned one unreachable for [guard_retry] is replaced: by
   another guard used since boot that answers (in the order they were
   taken), else by a new one while fewer than [max_guards] have been used
   (so blocking guards one after the other does not walk us through the
   network), as C tor's primary guards. The first guard is tried again on
   a backoff and taken back once it answers; the streams on the guard we
   leave go on. A pinned guard is never replaced: status says it is
   unreachable. *)
let check_guard t =
  if t.blocked <> None then Lwt.return_unit
  else begin
    let now = t.net.now () in
    let* () =
      if t.pin = None && (not (Crypto.ct_equal t.guard.rsa_id t.primary.rsa_id)) && now >= t.retry_primary_at then begin
        match find_fp t.consensus (Wire.hex t.primary.rsa_id) with
        | Some p when guard_ok p -> (
            match relay_ed t p with
            | None -> t.retry_primary_at <- now +. t.primary_backoff; Lwt.return_unit
            | Some ed -> (
                let* r = t.connect_channel ~addr:p.ip ~port:p.or_port ~rsa_id:p.rsa_id ~ed_id:(Some ed) in
                match r with
                | Ok c ->
                    Log.info (fun m -> m "the first guard %s answers again: back to it" (Wire.hex p.rsa_id));
                    let* () = switch_guard ~retire:true t p ~chan:(Some c) in
                    t.primary_backoff <- 1800.;
                    Lwt.return_unit
                | Error _ ->
                    t.primary_backoff <- Float.min 14400. (2. *. t.primary_backoff);
                    t.retry_primary_at <- now +. t.primary_backoff;
                    Lwt.return_unit))
        | _ ->
            (* gone from the consensus, or not a guard any more: keep the current one *)
            t.primary <- t.guard;
            Lwt.return_unit
      end
      else Lwt.return_unit
    in
    if t.guard_failures < guard_down_after then Lwt.return_unit
    else
      let* up = Lwt.catch (fun () -> let* _ = guard_channel t in Lwt.return_true) (fun _ -> Lwt.return_false) in
      if up then (Log.info (fun m -> m "guard %s answers again" (Wire.hex t.guard.rsa_id)); Lwt.return_unit)
      else if t.pin <> None || now -. t.guard_down_since < guard_retry then Lwt.return_unit
      else
      (* About to replace it: is it the guard, or the network? A fallback
         directory that answers says the network works; if none does, the
         network is down and the guard is kept (asked again 10 minutes
         later): a laptop offline for an hour must not walk through guards.
         C tor does not count failures against guards while it thinks the
         network is down either. *)
      let* net_up =
        Lwt.catch
          (fun () ->
            let* () = with_fallback_circ ~connect:(fun _ -> t.connect_channel) t.net (fun _ -> Lwt.return_unit) in
            Lwt.return_true)
          (fun _ -> Lwt.return_false)
      in
      (* a directory request reached the guard in the meantime *)
      if t.guard_failures < guard_down_after then Lwt.return_unit
      else if not net_up then begin
        if not t.offline then Log.warn (fun m -> m "no relay answers, not even a fallback directory: the network is down; keeping the guard");
        t.offline <- true;
        (* the guard's 10 minutes start again when the network is back *)
        t.guard_down_since <- now;
        Lwt.return_unit
      end
      else begin
      t.offline <- false;
      let others = List.filter (fun id -> not (Crypto.ct_equal id t.guard.rsa_id)) (List.rev t.tried_guards) in
      let* other = first_answering t others in
      let replace (g : Netdoc.relay) ~chan =
        Log.warn (fun m ->
            m "guard %s unreachable for %.0f s; using %s until it answers again" (Wire.hex t.guard.rsa_id)
              (now -. t.guard_down_since) (Wire.hex g.rsa_id));
        let* () = switch_guard t g ~chan in
        if not (Crypto.ct_equal g.rsa_id t.primary.rsa_id) then t.retry_primary_at <- now +. t.primary_backoff;
        Lwt.return_unit
      in
      match other with
      | Some (g, c) -> replace g ~chan:(Some c)
      | None when List.length t.tried_guards >= max_guards ->
          Log.warn (fun m -> m "all %d guards used since boot are unreachable" max_guards);
          (* asked again in [guard_retry]; the current guard every minute *)
          t.guard_down_since <- now;
          Lwt.return_unit
      | None -> (
          match pick t.consensus `Guard ~exclude:[ (fun r -> List.mem r.Netdoc.rsa_id t.tried_guards) ] with
          | None -> Lwt.return_unit
          | Some g -> replace g ~chan:None)
      end
  end

(* The uplink went away or came back (the unikernel's netvm restarted or
   changed): links on it are dead, and failures meanwhile were not the
   guard's. *)
let uplink_changed t =
  (match t.guard_chan with Some c when Channel.alive c -> Channel.close c "uplink changed" | _ -> ());
  t.guard_chan <- None;
  List.iter (fun (c, _) -> if Channel.alive c then Channel.close c "uplink changed") t.retired;
  t.retired <- [];
  t.guard_failures <- 0;
  t.guard_down_since <- 0.;
  t.offline <- false

(* The clock went forward: the computer slept, for a relay closes a link that
   is silent for minutes, and ours do not know. The refresher looks at the
   time again. *)
let clock_forward t =
  uplink_changed t;
  t.refresh_failures <- 0;
  Lwt_condition.broadcast t.clock_moved ()

(* ---------- Consensus refresh ---------- *)

(* Refresh the consensus from a random directory cache over a three-hop
   circuit, so the guard alone cannot hold our view of the network still
   (D-P6); through the guard itself while no such circuit can be built;
   and from a fallback while the guard cannot be used (a pin is BLOCKED, or
   refreshes keep failing and the consensus is past its validity). Only a
   newer consensus is taken (C tor rejects older ones too); the same one
   means nothing new yet while it is valid. Once it is not, a directory that
   has nothing newer cannot help: that is a failure, and another one is
   asked (dirclient.c handle_response_fetch_consensus counts every answer
   but 200 as a failed download). *)
exception Nothing_newer
let () =
  Printexc.register_printer (function
    | Nothing_newer -> Some "the directory has nothing newer than our consensus, which is out of date"
    | _ -> None)

(* If-Modified-Since for a refresh, as C tor sends it
   (dir_consensus_request_set_additional_headers): the consensus held's
   valid-after plus 180 s, or half its voting interval if that is shorter.
   A cache with nothing newer answers 304 and sends nothing: a refresh
   that finds nothing new costs a few cells, not the 3.6 MB consensus. *)
let ims_of (c : Netdoc.consensus) =
  let delay = if c.fresh_until > c.valid_after then Float.min 180. ((c.fresh_until -. c.valid_after) /. 2.) else 180. in
  c.valid_after +. delay

(* a consensus refresh starts once no solve is under way (at most
   pow_quiet_max: a solve ends within its budget, pow_budget); the
   solver's context, idle then, goes *)
let pow_quiet_max = 130.

let rec pow_quiet t until =
  if pow_solving t && t.net.now () < until then
    (* bound: one sleeper: the refresher waiting, a second at a time, until [until] *)
    let* () = t.net.sleep 1. in
    pow_quiet t until
  else begin
    if not (pow_solving t) then t.pow_ctx <- None;
    Lwt.return_unit
  end

let refresh_once t =
  let* () = pow_quiet t (t.net.now () +. pow_quiet_max) in
  dir_work t @@ fun () ->
  let ims = ims_of t.consensus in
  let stale = t.net.now () > t.consensus.valid_until in
  let fetch circ =
    Lwt.catch
      (fun () ->
        let* ((c : Netdoc.consensus), _, _) as got = get_consensus_from ~ims ~keep_text:(t.cache != no_cache) circ ~certs:t.certs in
        if stale && c.valid_after = t.consensus.valid_after then Lwt.fail Nothing_newer else Lwt.return_some got)
      (function Not_modified -> if stale then Lwt.fail Nothing_newer else Lwt.return_none | e -> Lwt.fail e)
  in
  let from_fallback () = with_fallback_circ ~connect:(fun _ -> t.connect_channel) t.net fetch in
  let* got =
    if t.blocked <> None || (stale && t.refresh_failures >= 3) then from_fallback ()
    else if ready t = Ok () then Lwt.catch (fun () -> with_dir_circ3 t fetch) (fun _ -> with_dir_circ t fetch)
    else if t.net.now () > t.consensus.valid_until +. live_grace then
      (* no circuit until there is a newer one: a fallback at once, as C tor
         asks them when it bootstraps *)
      Lwt.catch (fun () -> with_dir_circ t fetch) (fun _ -> from_fallback ())
    else with_dir_circ t fetch
  in
  match got with
  | None -> Log.info (fun m -> m "consensus refresh: not modified (304)"); Lwt.return `Same
  | Some (c, certs, text) ->
  if c.valid_after < t.consensus.valid_after then Lwt.fail_with "directory served an older consensus"
  else if c.valid_after = t.consensus.valid_after then Lwt.return `Same
  else begin
    t.consensus <- c;
    t.certs <- certs;
    let* () = store_cache t.cache text certs in
    let old = t.guard in
    let keep = List.rev_map Wire.hex t.tried_guards in
    let g, problem = resolve_guard ~keep c ~pinned:t.pin ~current:(if t.pin = None then Some old else None) in
    t.blocked <- problem;
    let* () =
      if not (Crypto.ct_equal g.rsa_id old.rsa_id) then begin
        if Crypto.ct_equal old.rsa_id t.primary.rsa_id then t.primary <- g;
        switch_guard t g ~chan:None
      end
      else (t.guard <- g; Lwt.return_unit)
    in
    (* a pin that just became unusable: nothing more goes through it *)
    (if problem <> None then match t.guard_chan with Some ch -> Channel.close ch "pinned guard unusable" | None -> ());
    let* () = if t.blocked = None then update_mds t else Lwt.return_unit in
    Lwt.return `Newer
  end

let refresh_result t =
  Lwt.catch
    (fun () -> refresh_once t)
    (fun e -> Log.warn (fun m -> m "consensus refresh failed: %s" (Printexc.to_string e)); Lwt.return `Failed)

let refresh t = let* _ = refresh_result t in Lwt.return_unit

(* Set by the unikernel (Membudget): true while memory is short. A refresh
   then waits, a minute at a time, while the consensus held is valid: a
   download and parse (a second consensus beside the first, parsed as
   it arrives) is one of the largest bursts of allocation there is. *)
let memory_short = ref (fun () -> false)

let rec wait_for_memory t n =
  if !memory_short () && t.net.now () < t.consensus.valid_until then begin
    if n = 0 then Log.warn (fun m -> m "consensus refresh postponed: memory is short");
    (* bound: one sleeper: the refresher thread waits here alone, a minute at a time *)
    let* () = t.net.sleep 60. in
    wait_for_memory t (n + 1)
  end
  else Lwt.return_unit

(* The refresher's pause of [s] seconds, or until the clock goes forward *)
let pause t s =
  (* bound: one sleeper and one waiter: the refresher's *)
  Lwt.pick [ Lwt.map (fun () -> `Over) (t.net.sleep s); Lwt.map (fun () -> `Clock) (Lwt_condition.wait t.clock_moved) ]

(* Next refresh: after fresh-until when we got a new one; 5 to 10 minutes
   when the directory had nothing newer and ours is valid; backing off up to
   30 minutes after failures, so a failing directory does not cost a full download a minute.
   A malformed pin never refreshes (nothing would change it); another
   BLOCKED pin refreshes through a fallback every 3 hours (RD7).
   A sleep ([clock_forward]) ends the pause. If the consensus went out of
   date meanwhile the next one is a few seconds, which the netvm may need as
   well; and once no circuit can be built without a newer consensus, the
   pauses after failures go up to 5 minutes only. *)
let rec refresher t =
  match t.pin, t.blocked with
  (* bound: one sleeper: the refresher thread, a day at a time *)
  | Some (Error _), _ -> t.net.sleep 86400. |> fun p -> Lwt.bind p (fun () -> refresher t)
  | _ ->
      let now = t.net.now () in
      let c = t.consensus in
      let delay =
        if t.blocked <> None then 10800.
        else if t.refresh_failures > 0 then
          let most = if now > c.valid_until +. live_grace then 300. else 1800. in
          Float.min most (60. *. (2. ** float_of_int (t.refresh_failures - 1))) *. (0.5 +. random_float ())
        else if now > c.valid_until then 5. +. (10. *. random_float ())
        else max 60. (c.fresh_until -. now +. (random_float () *. max 60. ((c.valid_until -. c.fresh_until) *. 0.5)))
      in
      (* bound: one sleeper: the refresher thread, delay at most 3 hours *)
      let* why = pause t delay in
      if why = `Clock then refresher t else
      let* () = wait_for_memory t 0 in
      let* r = refresh_result t in
      (match r with
       | `Newer -> t.refresh_failures <- 0
       | `Same -> t.refresh_failures <- 0; ()
       | `Failed -> t.refresh_failures <- t.refresh_failures + 1);
      (* bound: one sleeper: the refresher thread, at most 10 minutes *)
      let* _ = if r = `Same then pause t (300. +. (300. *. random_float ())) else Lwt.return `Over in
      refresher t

let fresh t p = Circuit.alive p.circ && t.net.now () -. p.dirty_at < t.max_dirtiness
let n_circuits t = Hashtbl.fold (fun _ ps acc -> acc + List.length ps) t.pool 0
let n_streams t = t.open_streams
let n_idle t = Hashtbl.fold (fun _ ps acc -> List.fold_left (fun a p -> if Circuit.n_streams p.circ = 0 then a + 1 else a) acc ps) t.pool 0

(* per-client counters: a missing entry is 0 *)
let count tbl k = Option.value ~default:0 (Hashtbl.find_opt tbl k)
(* bound: one entry per client with a non-zero count, removed at 0; the counts are of builds and circuits, capped per client *)
let bump tbl k d = let n = count tbl k + d in if n <= 0 then Hashtbl.remove tbl k else Hashtbl.replace tbl k n

(* the pooled circuits of [owner], and how many of those carry streams *)
let owned t owner =
  Hashtbl.fold
    (fun _ ps acc ->
      List.fold_left
        (fun (n, busy) p -> if p.owner = owner then (n + 1, if Circuit.n_streams p.circ > 0 then busy + 1 else busy) else (n, busy))
        acc ps)
    t.pool (0, 0)

(* Descriptors are kept for the time period, an hour at most before they
   are fetched again, and for 64 services at most, of which each user has a
   part (Hs_pow.evict_for): a joined circuit needs one only to be built. *)
let hs_desc_ttl = 3600.
let max_hs_descs = 64

(* An HSDir asked for a descriptor is not asked for it again for this long
   (C's REND_HID_SERV_DIR_REQUERY_PERIOD); see fetch_hs_descriptor *)
let hsdir_requery = 900.
let asked_lately ~now (_, at) = now -. at < hsdir_requery && now >= at

(* What is remembered of onion services belongs to a [user] ([connect]):
   an attached qube, or one of the calls that share an owner (Term), which
   could tell from anything they shared what another one visits. The user's
   name is first in the keys of its tables (hs_descs, hs_asked,
   hs_fetching, hs_intro). Shares and limits are the owner's. *)
let user_key user k = user ^ "\000" ^ k

(* A joined onion-service circuit is [user]'s if its isolation key begins
   with that name (Term's keys do; what may follow a name there is never
   part of one) *)
let is_users ~user key =
  let n = String.length user in
  String.length key > n && String.starts_with ~prefix:user key && String.contains " /~" key.[n]

(* The user of [key] in hs_descs has a joined circuit to its service, or
   a join under way *)
let hs_desc_in_use t key =
  (* hs_circs and hs_inflight: the service's key is the last 32 bytes *)
  let its user k = String.length k > 32 && key = user_key user (String.sub k (String.length k - 32) 32) in
  let user = match String.index_opt key '\000' with Some i -> String.sub key 0 i | None -> key in
  Hashtbl.fold (fun k l used -> used || (its user k && (is_users ~user k || List.exists (fun (_, _, owner) -> owner = user) l))) t.hs_circs false
  || Hashtbl.fold (fun k (_, job) used -> used || its job.j_user k) t.hs_inflight false

(* New joins of one [user] ([connect]). A join costs a check of the
   service's key (over 1 ms of the only thread, Hs.check_key) and circuits,
   and the streams of a qrexec call pass no limit on new connections
   (Term.admit_syn is for attached qubes'). Each join also makes circuits
   through middles chosen anew (no vanguards here), so there should be few
   that no one needs. A call is one browser: [call_joins], more at once than
   the circuits kept for a qube (max_hs_circuits_per_client), then two a
   minute. An attached qube may be a gateway for many: [qube_joins].
   Connections that share a circuit, or wait for a join under way, are not
   counted. The users of one owner have [owner_joins] times as much
   together: a new call begins with a full bucket, and a qube gains nothing
   by ending its calls and making new ones. *)
let qube_joins = { burst = 16.; rate = 2. }
let call_joins = { burst = 32.; rate = 1. /. 30. }
let owner_joins = 4.
let joins_together j = { burst = owner_joins *. j.burst; rate = owner_joins *. j.rate }

(* what a bucket holds [now], a wall clock: a step back takes nothing away *)
let join_tokens ~now (tokens, last, j) = Float.min j.burst (tokens +. (Float.max 0. (now -. last) *. j.rate))

let join_allowed t ~owner ~joins user =
  user = ""
  ||
  let now = t.net.now () in
  let held tbl name j =
    match Hashtbl.find_opt tbl name with Some (n, last, _) -> join_tokens ~now (n, last, j) | None -> j.burst in
  let all = joins_together joins in
  let tokens = held t.hs_joins user joins and owners = held t.hs_owner_joins owner all in
  let ok = tokens >= 1. && (owner = "" || owners >= 1.) in
  (* bound: one per owner whose users asked for a new join in the last burst / rate seconds (attached clients 8, the qubes of calls 960); removed by sweep_hs once full again *)
  if owner <> "" then Hashtbl.replace t.hs_owner_joins owner ((if ok then owners -. 1. else owners), now, all);
  (* bound: one per user that asked for a new join in the last burst / rate seconds (as above; a user is an attached client or a call, and each qube's calls began at most owner_joins * burst of them at once); removed by sweep_hs once full again *)
  Hashtbl.replace t.hs_joins user ((if ok then tokens -. 1. else tokens), now, joins);
  ok

(* Destroy circuits past max_dirtiness that carry no streams, and drop dead
   ones, across all isolation keys. *)
(* Joined rendezvous circuits: the dead go, and one past max_dirtiness
   goes once its streams have; until then it stays here, so nothing is left
   open untracked. Descriptors go when their time period is over, or when
   they are older than hs_desc_ttl and not in use; the requests to HSDirs
   once they no longer count. Run by the janitor every minute. *)
(* A solve drops the solver's context when no other waits (solve_proof);
   one left idle anyway goes after this long unused *)
let pow_ctx_idle = 300.

let sweep_hs t =
  let now = t.net.now () in
  Hs_pow.Intro_state.expire t.hs_intro ~now;
  if t.pow_ctx <> None && (not (Lwt_mutex.is_locked t.pow_lock)) && not (now -. t.pow_ctx_used < pow_ctx_idle) then
    t.pow_ctx <- None;
  let keys = Hashtbl.fold (fun k _ acc -> k :: acc) t.hs_circs [] in
  List.iter
    (fun k ->
      let keep, drop =
        List.partition
          (fun (c, first, _) -> Circuit.alive c && (now -. first < t.max_dirtiness || Circuit.n_streams c > 0))
          (Hashtbl.find t.hs_circs k)
      in
      (* bound: one destroy per circuit dropped (this line and the next); the onion-service circuits are max_hs_circuits (32), the table's keys only shrink here *)
      List.iter (fun (c, _, _) -> Lwt.async (fun () -> Circuit.destroy c)) drop;
      if keep = [] then Hashtbl.remove t.hs_circs k else Hashtbl.replace t.hs_circs k keep)
    keys;
  let tp = Hs.current_period t.consensus in
  Hashtbl.filter_map_inplace
    (fun k d -> if d.hd_tp = tp && (now -. d.hd_at < hs_desc_ttl || hs_desc_in_use t k) then Some d else None)
    t.hs_descs;
  Hashtbl.filter_map_inplace
    (fun _ l -> match List.filter (asked_lately ~now) l with [] -> None | l -> Some l)
    t.hs_asked;
  (* a bucket that is full again says nothing (nor does one from the future: the clock was stepped back) *)
  let sweep tbl =
    Hashtbl.filter_map_inplace (fun _ ((_, last, j) as b) -> if last > now || join_tokens ~now b >= j.burst then None else Some b) tbl in
  sweep t.hs_joins;
  sweep t.hs_owner_joins

(* What is remembered of the onion services of [user]: its descriptors,
   its requests to HSDirs and its introduction points' failures *)
let forget_onions t user =
  let forget tbl = Hashtbl.filter_map_inplace (fun k v -> if String.starts_with ~prefix:(user_key user "") k then None else Some v) tbl in
  forget t.hs_descs;
  forget t.hs_asked;
  forget t.hs_intro

(* The same for a client that is gone or sent a NEWNYM (C tor:
   hs_client_purge_state). Its descriptor fetches under way are cancelled
   first (cancel_descriptor_fetches), or a join begun after the NEWNYM would
   take what one of before it had asked for; the joins that wait for them go
   on with new ones (hs_descriptor). A join under way leaves nothing either:
   it drops all this once more when it ends. *)
let forget_user t user =
  let mine = user_key user "" in
  let fetches = Hashtbl.fold (fun k f l -> if String.starts_with ~prefix:mine k then (k, f) :: l else l) t.hs_fetching [] in
  List.iter (fun (k, f) -> Hashtbl.remove t.hs_fetching k; Lwt.cancel f) fetches;
  forget_onions t user;
  Hashtbl.iter (fun _ (_, job) -> if job.j_user = user then job.forgotten <- true) t.hs_inflight

let sweep t =
  sweep_hs t;
  let keys = Hashtbl.fold (fun k _ acc -> k :: acc) t.pool [] in
  List.iter
    (fun k ->
      let ps = Hashtbl.find t.pool k in
      let keep, drop = List.partition (fun p -> Circuit.alive p.circ && (fresh t p || Circuit.n_streams p.circ > 0)) ps in
      (* bound: one destroy per circuit dropped (this line and the next); the pool is max_circuits (64), the table's keys only shrink here *)
      List.iter (fun p -> Lwt.async (fun () -> Circuit.destroy p.circ)) drop;
      if keep = [] then Hashtbl.remove t.pool k else Hashtbl.replace t.pool k keep)
    keys;
  (* a guard we left while it worked: its channel goes with its last
     circuit, or 2 hours after we left it *)
  let now = t.net.now () in
  t.retired <-
    List.filter
      (fun ((c : Channel.t), at) ->
        if not (Channel.alive c) then false
        else if Hashtbl.length c.circs = 0 then (Channel.close c "a guard we left: nothing left on it"; false)
        else if now -. at >= retired_for then (Channel.close c "a guard we left 2 hours ago"; false)
        else true)
      t.retired

(* Destroy the oldest circuit without streams among those [mine] accepts;
   false if there is none. *)
let drop_oldest_idle t mine =
  let idle =
    Hashtbl.fold
      (fun k ps acc -> List.fold_left (fun a p -> if mine p && Circuit.n_streams p.circ = 0 then (k, p) :: a else a) acc ps)
      t.pool []
    |> List.sort (fun (_, a) (_, b) -> compare a.circ.Circuit.created_at b.circ.Circuit.created_at)
  in
  match idle with
  | (k, p) :: _ ->
      (* bound: one destroy for the one circuit evicted (this line and the next two); the entry only shrinks *)
      Lwt.async (fun () -> Circuit.destroy p.circ);
      let rest = List.filter (fun q -> q != p) (Option.value ~default:[] (Hashtbl.find_opt t.pool k)) in
      if rest = [] then Hashtbl.remove t.pool k else Hashtbl.replace t.pool k rest;
      true
  | [] -> false

(* Memory is short (the unikernel's Membudget): every pooled or joined
   rendezvous circuit that carries no stream is closed; the pool builds
   again when asked. The proof-of-work solver's context (3.4 MB, see
   [solve_proof]) goes too unless a solve holds it (that solve stops at
   its next yield and drops it). The guard's channel stays. Returns how
   many circuits.
   bounds: one destroy per circuit closed, each within the channel's 60 s
   write deadline *)
let shed_idle t =
  sweep t;
  if not (Lwt_mutex.is_locked t.pow_lock) then t.pow_ctx <- None;
  let n = ref 0 in
  let idle c = Circuit.n_streams c = 0 in
  Hashtbl.filter_map_inplace
    (fun _ ps ->
      let keep, drop = List.partition (fun p -> not (idle p.circ)) ps in
      List.iter (fun p -> incr n; Lwt.async (fun () -> Circuit.destroy p.circ)) drop;
      if keep = [] then None else Some keep)
    t.pool;
  Hashtbl.filter_map_inplace
    (fun _ cs ->
      let keep, drop = List.partition (fun (c, _, _) -> not (idle c)) cs in
      List.iter (fun (c, _, _) -> incr n; Lwt.async (fun () -> Circuit.destroy c)) drop;
      if keep = [] then None else Some keep)
    t.hs_circs;
  !n

(* for the memory line: onion-service descriptors cached, joined
   rendezvous circuits held *)
let n_onion t = (Hashtbl.length t.hs_descs, Hashtbl.fold (fun _ cs acc -> acc + List.length cs) t.hs_circs 0)

(* for the memory line: whether the proof-of-work solver's context is held
   (3.4 MB), and the onion joins parked for the solver *)
let pow_state t = (t.pow_ctx <> None, t.pow_parked)

(* The named clients attached now (Term: the qubes whose vif is up, by
   their [owner] names), for [reserved]. Until it is set, none. *)
let set_attached t f = t.attached <- f

(* What a named client must leave free of a [limit] for the others: each
   other client attached keeps a reserve of [limit] / (2 x clients
   attached), less what it holds already ([tbl], or [held]), so that at most
   half of the [limit] is ever reserved; for streams, circuit waits and
   pooled circuits that carry streams. The half share alone let two clients
   that filled theirs (with RESOLVEs the exit never answers, say: 120 s
   each) lock every other client out; now a third keeps its reserve (21
   streams of 128 with three attached, 8 with eight). A client alone, or
   one with none attached (the unix harness), reserves nothing: its share
   is half, as before. *)
let reserved_by t ~held ~limit owner =
  if owner = "" then 0
  else
    let others = List.filter (fun o -> o <> owner) (t.attached ()) in
    let r = limit / (2 * (List.length others + 1)) in
    List.fold_left (fun acc o -> acc + max 0 (r - held o)) 0 others

let reserved t tbl ~limit owner = reserved_by t ~held:(count tbl) ~limit owner

(* Make room for one more circuit of [owner]: drop dead ones; then, if the
   owner holds its share, its own oldest idle one; then, if the pool is
   full, the oldest idle one of anyone. *)
let make_room ?(owner = "") t =
  sweep t;
  let own_room =
    owner = "" || fst (owned t owner) < max_circuits_per_client || drop_oldest_idle t (fun p -> p.owner = owner)
  in
  own_room && (n_circuits t < max_circuits || (ignore (drop_oldest_idle t (fun _ -> true)); n_circuits t < max_circuits))

(* A build slot: one of [max_building], and for a named owner one of its
   share, so that one client's queued builds cannot hold every slot while
   another client's build waits. A freed slot wakes every waiter: the first
   that may take it does. *)
let rec acquire_slot ?(owner = "") t =
  if t.building < max_building && (owner = "" || count t.client_building owner < max_building_per_client) then begin
    t.building <- t.building + 1;
    if owner <> "" then bump t.client_building owner 1;
    Lwt.return_unit
  end
  (* bound: one waiter per build waiting for a slot: max_waiting (32) builds, each waited for build_deadline at most *)
  else let* () = Lwt_condition.wait t.slot in acquire_slot ~owner t

let release_slot ?(owner = "") t =
  t.building <- t.building - 1;
  if owner <> "" then bump t.client_building owner (-1);
  Lwt_condition.broadcast t.slot ()

(* Up to three attempts, none begun at or after [deadline] (an absolute
   time): whoever waited for the build has gone by then *)
let build_with_retries t ~port ~deadline =
  let rec retry n =
    if t.net.now () >= deadline then Lwt.fail Io.Timeout
    else
      Lwt.catch (fun () -> build_circuit t ~port)
        (fun e ->
          Log.warn (fun m -> m "circuit build failed: %s" (Printexc.to_string e));
          if n <= 1 then Lwt.fail e else retry (n - 1))
  in
  retry 3

let usable_for t p port = fresh t p && exit_takes p.exit_md port && not (List.mem port p.refused)

(* [port] refused on [p] (or timed out, or 0: a resolve that failed): not
   asked of it again; each port once, at most [max_refused], and at that
   many the circuit takes no new stream (made dirty) *)
let max_refused = 8

let refuse t p port =
  if not (List.mem port p.refused) then
    if List.length p.refused >= max_refused then p.dirty_at <- t.net.now () -. t.max_dirtiness
    else
      (* bound: max_refused ports, each once; then the circuit is dirty *)
      p.refused <- port :: p.refused

(* Get (or build) a circuit for [isolation] whose exit allows [port] (0:
   a resolve, see [exit_takes]).
   Lookups never wait for builds; builds for the same key and port are
   shared; at most [max_building] run at once and [max_waiting] wait. A
   named [owner] (every key it uses is its own) has its share of the
   pool and of the builds; [user]: see [connect]. *)
let circuit_for ?(owner = "") ?(user = owner) t ~isolation ~port =
  match ready t with
  | Error why -> Lwt.fail_with why
  | Ok () -> (
      let existing = Option.value ~default:[] (Hashtbl.find_opt t.pool isolation) in
      match List.find_opt (fun p -> usable_for t p port) existing with
      | Some p -> Lwt.return p
      | None -> (
          let key = isolation ^ "\000" ^ string_of_int port in
          match Hashtbl.find_opt t.inflight key with
          | Some pending -> pending
          | None ->
              if t.waiting >= max_waiting then Lwt.fail_with "too many circuits waiting to be built"
              else if owner <> "" && count t.client_waiting owner >= max_waiting_per_client then
                Lwt.fail_with "too many circuits waiting to be built for this client"
              else if t.waiting + 1 + reserved t t.client_waiting ~limit:max_waiting owner > max_waiting then
                Lwt.fail_with "too many circuits waiting to be built (the rest is kept for other clients)"
              else if n_circuits t - n_idle t + t.waiting >= max_circuits then
                (* every circuit carries streams: no room, so no build *)
                Lwt.fail_with "too many circuits"
              else if
                n_circuits t - n_idle t + t.waiting + 1
                + reserved_by t ~held:(fun o -> snd (owned t o) + count t.client_waiting o) ~limit:max_circuits owner
                > max_circuits
              then
                (* the same, the other clients' reserves of circuits that
                   carry streams or wait to be built kept *)
                Lwt.fail_with "too many circuits (the rest is kept for other clients)"
              else if owner <> "" && snd (owned t owner) + count t.client_waiting owner >= max_circuits_per_client then
                (* the same for this client's share *)
                Lwt.fail_with "too many circuits for this client"
              else begin
                (* bound: one per build waiting (this line and the next): max_waiting (32) in all, max_waiting_per_client a client (checked above); removed from inflight in the finaliser below *)
                let result, u = Lwt.wait () in
                Hashtbl.replace t.inflight key result;
                t.waiting <- t.waiting + 1;
                if owner <> "" then bump t.client_waiting owner 1;
                (* bound: one thread per build waiting: max_waiting (32), checked above; it ends with the build or its deadline (build_deadline) *)
                Lwt.async (fun () ->
                    Lwt.finalize
                      (fun () ->
                        Lwt.catch
                          (fun () ->
                            (* the wait for a slot is bounded too: whoever waits gets an answer *)
                            (* bound: one timer per build waiting (max_waiting), build_deadline at most *)
                            let* () = Io.with_timeout t.net build_deadline (acquire_slot ~owner t) in
                            (* The build is not cancelled at the deadline (a
                               cancel only half stops it: its retries took it
                               as a failure): it begins no attempt after the
                               deadline, holds its slot until it ends, and a
                               circuit it builds after the waiter left is
                               destroyed *)
                            let work = build_with_retries t ~port ~deadline:(t.net.now () +. build_deadline) in
                            Lwt.on_termination work (fun () -> release_slot ~owner t);
                            let abandoned = ref false in
                            (* bound: one destroy per build whose waiter left (builds: max_building at once), ending within the channel's write deadline *)
                            Lwt.on_success work (fun p -> if !abandoned then Lwt.async (fun () -> Circuit.destroy p.circ));
                            let* p =
                              Lwt.catch
                                (* bound: one timer per build waited for (max_waiting), build_deadline at most *)
                                (fun () -> Io.with_timeout t.net build_deadline (Lwt.protected work))
                                (fun e -> abandoned := true; Lwt.fail e)
                            in
                            p.owner <- owner;
                            p.user <- user;
                            if make_room ~owner t then begin
                              let live = List.filter (fun q -> Circuit.alive q.circ) (Option.value ~default:[] (Hashtbl.find_opt t.pool isolation)) in
                              (* bound: make_room just above keeps the pool within max_circuits and the client's share; the dead are filtered out *)
                              Hashtbl.replace t.pool isolation (p :: live);
                              if Circuit.alive p.circ then begin
                                p.circ.on_dead <- (fun () -> t.on_circuit `Closed p);
                                t.on_circuit `Built p
                              end;
                              Lwt.wakeup_later u p
                            end
                            else begin
                              (* bound: one destroy for the one circuit with no room *)
                              Lwt.async (fun () -> Circuit.destroy p.circ);
                              Lwt.wakeup_later_exn u (Failure "too many circuits")
                            end;
                            Lwt.return_unit)
                          (fun e -> Lwt.wakeup_later_exn u e; Lwt.return_unit))
                      (fun () ->
                        t.waiting <- t.waiting - 1;
                        if owner <> "" then bump t.client_waiting owner (-1);
                        Hashtbl.remove t.inflight key;
                        Lwt.return_unit));
                result
              end))

(* The circuits [user] sees on the control port, oldest first. *)
let circuits t ~user =
  Hashtbl.fold
    (fun _ ps acc -> List.fold_left (fun a p -> if p.user = user && Circuit.alive p.circ then p :: a else a) acc ps)
    t.pool []
  |> List.sort (fun a b -> compare a.circ.Circuit.created_at b.circ.Circuit.created_at)

(* No new stream goes on a circuit [user] has now: those without streams
   are closed, the others once their streams have ended. *)
let retire_circuits t ~user =
  Hashtbl.filter_map_inplace
    (fun k l -> Some (if is_users ~user k then List.map (fun (c, _, owner) -> (c, neg_infinity, owner)) l else l))
    t.hs_circs;
  Hashtbl.iter (fun _ ps -> List.iter (fun p -> if p.user = user then p.dirty_at <- neg_infinity) ps) t.pool;
  sweep t

let rec janitor t =
  (* bound: one sleep at a time, the janitor's only *)
  let* () = t.net.sleep 60. in
  sweep t;
  let* () = Lwt.catch (fun () -> check_guard t) (fun _ -> Lwt.return_unit) in
  let* () = Lwt.catch (fun () -> ensure_mds t) (fun _ -> Lwt.return_unit) in
  janitor t

(* An exit's answer to BEGIN that C tor retries on another circuit (its
   connection_ap_process_end_not_open), and our own 60 s timeout. *)
let retry_reasons =
  [ "END EXITPOLICY"; "END RESOLVEFAILED"; "END TIMEOUT"; "END MISC"; "END NOROUTE"; "END HIBERNATING";
    "END RESOURCELIMIT"; "timeout" ]

(* A stream to [host:port]. Its slot is taken here, before any wait, and
   given back when the caller is done with the stream: when it closes it
   (Circuit.close or finish) or has read it to its end, so a stream that
   still holds data for its reader still counts. A named [owner] (the
   client, by its address) has its share of the slots and of the circuits.
   [keepalive] (C tor's KeepAliveIsolateSOCKSAuth, for a stream with SOCKS
   credentials) keeps the circuit taking new streams for max_dirtiness
   after this one, as C tor's link_apconn_to_circ does. [flags] go in the
   BEGIN cell (tor-spec 6.2: 1 IPv6 okay, 4 IPv6 preferred). *)
(* ---------- Onion services v3 (rend-spec-v3), client side ---------- *)

(* Our own failure to build an internal circuit at all: not ready (see
   ready), or no path. C launches no circuit then, so nothing is noted
   against the relay the circuit was for. Shown as the Failure it was. *)
exception Not_ready of string

let () = Printexc.register_printer (function Not_ready m -> Some (Printf.sprintf "Failure(%S)" m) | _ -> None)

(* The relays that stand between the guard and the rest of an
   onion-service circuit, as C tor's vanguards-lite (proposal 333): four,
   by their weight, each for 1 to 12 days. Whoever makes a client build
   circuits again and again and sees the relay before its own then learns
   these four, and not the guard behind them; with a new one each time, the
   guard shows itself as soon as one of them is hostile. Kept in memory
   only, as there. One that leaves the consensus or stops being usable is
   replaced. Unlike there they are no relatives of the guard. *)
let layer2_size = 4
let layer2_days = (1., 12.)

let layer2 t =
  let now = t.net.now () in
  let find id = Array.find_opt (fun (r : Netdoc.relay) -> r.rsa_id = id) t.consensus.relays in
  let good (id, until) = now < until && (match find id with Some r -> usable r | None -> false) in
  let rec fill held =
    (* bound: layer2_size entries *)
    if List.length held >= layer2_size then held
    else
      let candidate also =
        pick t.consensus `Middle ~exclude:([ (fun (r : Netdoc.relay) -> List.mem_assoc r.rsa_id held); no_md t; kin t t.guard ] @ also)
      in
      let r = match candidate [ (fun r -> not (Netdoc.has_flag r "Stable")) ] with Some r -> Some r | None -> candidate [] in
      match r with
      | None -> held
      | Some r ->
          let least, most = layer2_days in
          fill ((r.rsa_id, now +. (86400. *. (least +. ((most -. least) *. random_float ())))) :: held)
  in
  t.layer2 <- fill (List.filter good t.layer2);
  List.filter_map (fun (id, _) -> find id) t.layer2

(* guard -> m1 -> m2, all three ours: m2 is a rendezvous point, or the
   circuit is extended to a hop someone else chose (an HSDir the ring
   names, an introduction point the service names), as C tor's internal
   circuits. [avoid]: relays not to use as m1 or m2.
   m2 is chosen first, and by its weight alone, as C tor does for its
   onion-service circuits (choose_good_exit_server): a service that makes
   us build many circuits learns which relays are never its rendezvous
   point, so the guard's /16 and family must be among those that are (C
   leaves the guard unrestricted there, guards_choose_guard). Not the guard
   itself: a relay does not extend back to the one before it (C chooses it
   now and then, and that circuit fails). Nor a MiddleOnly relay
   (router_can_choose_node with CRN_FOR_HS). m1 is one of a few relays that
   stay the same for days (layer2), and unrelated to both its neighbours. *)
let internal_circuit ?(avoid = []) t =
  match ready t with
  | Error why -> Lwt.fail (Not_ready why)
  | Ok () ->
      let c = t.consensus and g = t.guard in
      let not_last (x : Netdoc.relay) = x.rsa_id = g.rsa_id || Netdoc.has_flag x "MiddleOnly" in
      let near = layer2 t in
      let one_of m2 =
        let out = [ no_md t; kin t g; kin t m2 ] @ avoid in
        match List.filter (fun r -> not (List.exists (fun f -> f r) out)) near with
        | [] -> None
        | l -> Some (List.nth l (Wire.random_int (List.length l)))
      in
      let rec attempt n =
        match pick c `Middle ~exclude:([ not_last; no_md t ] @ avoid) with
        | None -> Lwt.fail (Not_ready "no middle candidates")
        | Some m2 -> (
            match one_of m2 with
            | None when n > 1 -> attempt (n - 1)
            | None -> Lwt.fail (Not_ready "no middle candidates")
            | Some m1 -> (
                let* r = three_hops t ~internal:true m1 m2 in
                match r with
                | Some (circ, md2) -> Lwt.return (circ, m2, md2)
                | None when n > 1 -> attempt (n - 1)
                | None -> Lwt.fail (Not_ready "could not find a path")))
      in
      attempt 8

(* An internal circuit extended to [r], a relay of the consensus, for [f];
   destroyed afterwards. *)
let with_circuit_to t (r : Netdoc.relay) f =
  match md_of t r with
  | None -> Lwt.fail_with "no microdescriptor for it"
  | Some m ->
      let* circ, _, _ = internal_circuit ~avoid:[ kin t r ] t in
      Lwt.finalize
        (fun () ->
          let* circ = Circuit.extend circ ~ip:r.ip ~port:r.or_port ~rsa_id:r.rsa_id ?ed_id:m.ed_id ~ntor_key:m.ntor_key () in
          f circ)
        (fun () -> Circuit.destroy circ)

(* The ring as C tor builds it: every relay with the HSDir flag whose
   Ed25519 identity we know, usable or not, or our ring would differ from
   the service's. *)
let hsdir_ring t =
  Array.fold_left
    (fun acc (r : Netdoc.relay) ->
      if Netdoc.has_flag r "HSDir" then match relay_ed t r with Some ed -> (r, ed) :: acc | None -> acc else acc)
    [] t.consensus.relays

let shuffle l =
  let a = Array.of_list l in
  for i = Array.length a - 1 downto 1 do
    let j = Wire.random_int (i + 1) in
    let x = a.(i) in
    a.(i) <- a.(j);
    a.(j) <- x
  done;
  Array.to_list a

(* The descriptor of the service with identity key [pubkey]: from the HSDirs
   responsible for it in this time period, in random order, each over a
   fresh circuit. Returns the descriptor and the blinded key. A descriptor
   [accept] refuses counts as that HSDir's failure. *)
(* Text an HSDir may have chosen, as the console and the joined error
   show it: escaped (the console is read in dom0) and at most 200 bytes
   of it *)
let printable s = String.escaped (if String.length s > 200 then String.sub s 0 200 ^ "..." else s)

(* What [who], an HSDir or introduction point asked for a service, said:
   [who] at debug only, for which ones are asked tells the service to who
   knows its address (C tor scrubs them, too: directory_launch_v3_desc_fetch
   and handle_introduce_ack_bad in hs_client.c) *)
let log_said what who said =
  Log.debug (fun m -> m "%s %s: %s" what who said);
  Log.info (fun m -> m "%s: %s" what said)

(* A time as "YYYY-MM-DD HH:MM:SS UTC" (a descriptor's may lie past what
   Ptime takes, year 9999) *)
let utc_time f =
  match Ptime.of_float_s f with
  | Some p ->
      let (y, mo, d), ((h, mi, s), _) = Ptime.to_date_time p in
      Printf.sprintf "%04d-%02d-%02d %02d:%02d:%02d UTC" y mo d h mi s
  | None -> "after 9999-12-31 23:59:59 UTC"

(* What a descriptor's proof-of-work parameters say, for the console: our
   own words and numbers only (no text of the descriptor, which the
   service chose: the console is read in dom0) *)
let pow_params_note = function
  | None -> "no pow-params"
  | Some (p : Hs_pow.params) ->
      Printf.sprintf "pow-params v1: suggested effort %d, seed expires %s" p.suggested_effort (utc_time p.expiration)

(* A join that has run past its deadline ([late] in fetch_hs_descriptor,
   hs_rendezvous, join_rounds): nothing more is begun for it *)
exception Late

(* As C tor (hs_pick_hsdir), an HSDir asked for a blinded key in the last
   15 minutes is not asked for it again, whatever it answered. C tor
   forgets a service's requests, and so do we, when none of its HSDirs is
   left to ask (hs_client_refetch_hsdesc: this connection fails, the next
   one asks them all again), when it was connected to, and when a new
   descriptor had no introduction point that answers
   (note_connection_attempt_succeeded: hs_join). [key]: user_key of the
   user and the blinded key. *)
let hsdirs_left t key dirs =
  let now = t.net.now () in
  let asked = List.filter (asked_lately ~now) (Option.value ~default:[] (Hashtbl.find_opt t.hs_asked key)) in
  List.filter (fun (d : Netdoc.relay) -> not (List.mem_assoc d.rsa_id asked)) dirs

let note_asked t key (d : Netdoc.relay) =
  let l = Option.value ~default:[] (Hashtbl.find_opt t.hs_asked key) in
  let last = function (_, at) :: _ -> at | [] -> 0. in
  if l = [] then Hs_pow.evict_for t.hs_asked ~most:max_hs_descs ~at:last key;
  (* bound: max_hs_descs (64) keys, one evicted just above for one more (by when each was last asked for); each the service's responsible HSDirs (6 with the consensus's usual parameters), once each (hsdirs_left); swept after hsdir_requery *)
  Hashtbl.replace t.hs_asked key ((d.rsa_id, t.net.now ()) :: List.remove_assoc d.rsa_id l)

(* [user]: the client it is for, whose requests are remembered; without
   one, every HSDir is asked *)
let fetch_hs_descriptor ?(accept = fun _ -> Ok ()) ?(on_body = fun _ _ -> ()) ?(late = fun () -> false) ?user t ~pubkey =
  let c = t.consensus in
  let max_size = Hs.max_descriptor c and sendme_inc = Hs.sendme_inc c in
  let tp = Hs.current_period c in
  match Hs.blind_public ~param:(Hs.blind_param ~pubkey ~period:tp.num ~length:tp.length) pubkey with
  | None -> Lwt.fail_with "onion address key is not usable"
  | Some blinded ->
      let dirs =
        Hs.responsible ~relays:(hsdir_ring t) ~srv:(Hs.srv_for_fetch c tp) ~tp ~blinded
          ~n_replicas:(Hs.param c "hsdir_n_replicas" ~default:2 ~min:1 ~max:16)
          ~spread:(Hs.param c "hsdir_spread_fetch" ~default:3 ~min:1 ~max:128)
      in
      let path = "/tor/hs/3/" ^ Wire.b64_encode_nopad blinded in
      let key = Option.map (fun user -> user_key user blinded) user in
      let none_left () = Option.iter (Hashtbl.remove t.hs_asked) key in
      let rec go errs = function
        | [] ->
            none_left ();
            Lwt.fail_with ("no usable descriptor (" ^ String.concat "; " (List.rev errs) ^ ")")
        | _ when late () -> Lwt.fail Late
        | (d : Netdoc.relay) :: rest -> (
            Option.iter (fun key -> note_asked t key d) key;
            let* r =
              Lwt.catch
                (fun () ->
                  let* text =
                    with_circuit_to t d (fun circ ->
                        (* bound: at most 128 KB of the body kept (Hs.max_descriptor_local), whatever the consensus says *)
                        http_get_hsdesc ~keep:(min (min max_size max_dir_dl_size) Hs.max_descriptor_local) ~deadline:60. circ path)
                  in
                  on_body d text;
                  Lwt.return
                    (Result.bind (Hs.decrypt_descriptor ~max_size ~sendme_inc ~now:(t.net.now ()) ~pubkey ~blinded text) (fun d ->
                         Result.map (fun () -> d) (accept d))))
                (function
                  | (Lwt.Canceled | Late) as e ->
                      if rest = [] then none_left ();
                      Lwt.fail e
                  | e -> Lwt.return (Error (Printexc.to_string e)))
            in
            match r with
            | Ok desc ->
                log_said "HSDir" (printable d.nickname)
                  (Printf.sprintf "a descriptor with %d introduction points; %s" (List.length desc.Hs.intro_points) (pow_params_note desc.pow));
                Lwt.return (desc, blinded)
            | Error e when e = Hs.need_client_auth ->
                (* C tor stores such a descriptor and asks no other HSDir *)
                log_said "HSDir" (printable d.nickname) e;
                Lwt.fail_with e
            | Error e ->
                let who = printable d.nickname and e = printable e in
                log_said "HSDir" who e;
                go ((who ^ ": " ^ e) :: errs) rest)
      in
      if dirs = [] then Lwt.fail_with "no HSDirs known"
      else
        match (match key with Some key -> hsdirs_left t key dirs | None -> dirs) with
        | [] ->
            none_left ();
            Lwt.fail_with "no usable descriptor: each HSDir was asked in the last 15 minutes"
        | left -> go [] (shuffle left)

(* ---------- Proof of work for onion services (hs_pow.c, hs_client.c) ----------

   As C tor's client: a proof is attached only when the descriptor has v1
   parameters (a C service refuses an unsolicited one), at the effort C
   would choose for that introduction point (the suggested effort, raised
   after failures of its introduction circuits), none at effort 0. Unlike
   C, which solves on a worker thread with no limit up to effort 10000:
   - the effort is capped at [pow_max_effort], and a join spends at most
     [pow_budget] seconds solving (its waits for its turn included); a
     request whose proof is not done in time goes without one, which a C
     service queues at effort 0, last;
   - one proof is solved at a time, each client waiting its turn in a queue
     of its own, and in that each of its users (the calls of a qube), so the
     joins of one cannot hold the solver for others;
   - the solve yields every millisecond or so: everything else goes on
     between slices;
   - the join gives up its build slot while it waits for its turn and
     solves, and that time does not count toward its build deadline;
   - the solve stops when no client waits for the join any more;
   - a proof is solved before the circuits that will carry it are built;
     one that was not sent (its introduction circuit failed first) is used
     for the next introduction point at the same effort. *)

(* 800: the largest effort whose solve ends within pow_budget 95% of the
   time at the speed measured on the unix harness (0.09 s per Equi-X
   challenge, about 2 solutions each: E/2 challenges on average, and the
   time is close to exponential, so 95% end within 3 times the mean,
   3 x 400 x 0.09 = 108 s). C's own cap, 10000, would take 7.5 minutes on
   average here. *)
let pow_max_effort = 800
let pow_budget = 120.
let pow_dir_wait = 30. (* at most this long (half the budget left, if less) waiting for directory work *)

(* Joins parked for a proof (off their build slot, waiting for the solver
   or solving) leave the build-wait counts that exit circuits share
   (max_waiting, max_waiting_per_client) and count here instead: at most 8,
   4 per client. Past that, a request goes without a proof at once (the
   solver could not get to it within the budget anyway: one solve at
   effort 800 takes 36 s on average, 400 x 0.09 s). A user that has one
   parked gets another only while less than half of the 8 are taken, and,
   if its client may have more users (a call's), of the client's 4: the
   rest is for users that have none (pow_no_room). *)
let max_pow_parked = 8
let max_pow_parked_per_client = max_pow_parked / Circuit.client_share

exception Abandoned

let new_job ?user owner =
  (* bound: one per onion setup (hs_inflight: max_waiting), dropped with its job *)
  let abandoned, abandon = Lwt.wait () in
  { j_owner = owner; j_user = Option.value ~default:owner user; waiters = 0; abandoned; abandon; pow_left = pow_budget; spare = None; off_slot = (fun f -> f ()); proofs = [];
    pow_notes = []; last_rendezvous = None; forgotten = false }

(* A proof-of-work note for a join, at info: each one once per join (the
   console reporter rate-limits them further) *)
let pow_note job note =
  if not (List.mem note job.pow_notes) then begin
    (* bound: one per distinct note of the join, at most one per call of proof (one per introduction point tried and one before each rendezvous round: (Hs.max_intro_points + 1) x rendezvous_rounds, twice with a fresh descriptor) plus the one of solve_proof *)
    job.pow_notes <- note :: job.pow_notes;
    Log.info (fun m -> m "proof of work: %s" note)
  end

let intro_key ~user ~pubkey (ip : Hs.intro_point) = String.concat "\000" [ user; pubkey; ip.auth_key ]

(* The boot option --pow-min-effort (unikernel.ml; torcat's too): decimal
   digits only, at most 2^32 - 1 (an effort is a u32); capped at
   pow_max_effort where it is used *)
let pow_min_effort_of_string s =
  if s = "" || String.length s > 10 || not (String.for_all (fun c -> c >= '0' && c <= '9') s) then
    Error "expected a decimal number from 0 to 4294967295"
  else
    let v = int_of_string s in
    if v > 0xFFFF_FFFF then Error "expected a decimal number from 0 to 4294967295" else Ok v

(* The unikernel's boot option, taken as a string as --guard is: the
   effort and the one warning to log at boot. A value that does not parse
   is ignored (0, off) with a warning that never repeats it (kernelopts
   text reaches the console dom0 reads); a parse error in Cmdliner would
   stop the unikernel at boot instead. *)
let pow_min_effort_of_arg = function
  | None -> (0, None)
  | Some s -> (
      match pow_min_effort_of_string s with
      | Ok 0 -> (0, None)
      | Ok n -> (n, Some (Printf.sprintf "proof of work: test option pow-min-effort=%d (testing only)" n))
      | Error e -> (0, Some ("proof of work: ignoring the test option pow-min-effort, " ^ e ^ "; proof of work as without it")))

(* The effort for a request through [ip] and why, as a note: none without
   v1 parameters; else C's (or torcat's forced one), raised to the test
   option pow_min_effort while the seed is unexpired, within our cap; 0
   means no proof *)
let pow_decision t ~user ~pubkey (params : Hs_pow.params option) ip =
  match params with
  | None -> (0, "none (the descriptor has no pow-params)")
  | Some params ->
      let capped e = if e > pow_max_effort then Printf.sprintf ", capped at %d" pow_max_effort else "" in
      let say e why = ((if e = 0 then "none (" else Printf.sprintf "effort %d (" e) ^ why ^ ")") in
      let expired = Hs_pow.expired ~now:(t.net.now ()) params in
      let seed = if expired then "; the seed has expired" else "" in
      let suggested = params.suggested_effort in
      match t.pow_test_effort with
      | Some e ->
          let f = min e pow_max_effort in
          (f, say f (Printf.sprintf "forced by torcat's --pow-effort %d%s; suggested effort %d%s" e (capped e) suggested seed))
      | None ->
          let n = Hs_pow.Intro_state.unreachable t.hs_intro ~now:(t.net.now ()) (intro_key ~user ~pubkey ip) in
          let raw = Hs_pow.client_effort ~suggested ~unreachable:n in
          let c = min raw pow_max_effort in
          let computed =
            if raw > min suggested Hs_pow.client_max_effort then
              Printf.sprintf "suggested effort %d, raised by %d failures of this introduction point%s" suggested n (capped raw)
            else Printf.sprintf "suggested effort %d%s" suggested (capped raw)
          in
          let m = t.pow_min_effort in
          if m = 0 then (c, say c (computed ^ seed))
          else if expired then (c, say c (computed ^ seed ^ ": the test option pow-min-effort does not apply"))
          else
            let e = min (max c m) pow_max_effort in
            if e > c then (e, say e (Printf.sprintf "test option pow-min-effort=%d%s; %s" m (capped m) computed))
            else (c, say c (Printf.sprintf "%s; at least the test option pow-min-effort=%d" computed m))

let pow_effort t ~user ~pubkey (params : Hs_pow.params) ip = fst (pow_decision t ~user ~pubkey (Some params) ip)

(* The solver's turn: one solve at a time; the next request of a [user] for
   a turn waits behind its own first, then the first of each user of a
   client in the client's queue, then the first of each client. Returns the
   release. *)
let pow_turn ?user t owner =
  let rec take release = function
    | [] ->
        (* bound: one waiter per client (the head of its own queue), max_pow_parked in all *)
        let* () = Lwt_mutex.lock t.pow_lock in
        Lwt.return (fun () -> Lwt_mutex.unlock t.pow_lock; release ())
    | name :: rest ->
        (* bound: one entry per client waiting for the solver, and one per user (twice max_pow_parked in all), removed when its queue is empty (forget) *)
        let m = match Hashtbl.find_opt t.pow_queue name with Some m -> m | None -> let m = Lwt_mutex.create () in Hashtbl.replace t.pow_queue name m; m in
        let forget () = if (not (Lwt_mutex.is_locked m)) && Lwt_mutex.is_empty m then Hashtbl.remove t.pow_queue name in
        Lwt.catch
          (fun () ->
            (* bound: waiters: the user's joins parked for the solver, or one for each of the client's users (max_pow_parked_per_client) *)
            let* () = Lwt_mutex.lock m in
            Lwt.catch
              (fun () -> take (fun () -> Lwt_mutex.unlock m; forget (); release ()) rest)
              (fun e -> Lwt_mutex.unlock m; forget (); Lwt.fail e))
          (fun e -> forget (); Lwt.fail e)
  in
  take ignore (match user with Some user when user <> owner -> [ user; owner ] | _ -> [ owner ])

(* Whether no more joins of [user] may be parked for a proof: see
   [max_pow_parked] *)
let pow_no_room t ~owner user =
  let first = count t.pow_parked_by user = 0 in
  let full n limit = n >= (if first then limit else limit / 2) in
  full t.pow_parked max_pow_parked
  || owner <> ""
     &&
     let n = count t.pow_parked_by owner in
     if user = owner then n >= max_pow_parked_per_client else full n max_pow_parked_per_client

(* A proof at [effort], within what is left of the job's budget; None if
   it ran out. Fails with Abandoned when no client waits any more. While
   memory is short (the unikernel's Membudget at its high or critical
   level, [memory_short]) no solve starts and one under way stops at its
   next yield: the request goes without a proof, as when the budget runs
   out, and the solver's context (2.2 MB) is dropped (see shed_idle).
   It waits for directory work under way, at most pow_dir_wait (dir_work).
   bounds: one solve at a time (pow_lock), joins parked at most
   max_pow_parked; per solve one budget timer (at most pow_budget,
   cancelled at its end), two asyncs that end after one pause, one choose
   over protected views ending with the turn, the timer or the join *)
let solve_proof t ~job ~blinded (params : Hs_pow.params) ~effort =
  let owner = job.j_owner in
  if job.pow_left <= 0. then begin
    pow_note job "no solving time left for this connection; the request goes without a proof";
    Lwt.return_none
  end
  else if !memory_short () then begin
    Log.info (fun m -> m "proof of work: memory is short; the request goes without a proof");
    Lwt.return_none
  end
  else if pow_no_room t ~owner job.j_user then begin
    Log.info (fun m ->
        m "proof of work: %d connections already wait for the solver (%d of this client); the request goes without a proof"
          t.pow_parked (count t.pow_parked_by owner));
    Lwt.return_none
  end
  else
    job.off_slot (fun () ->
        let t0 = t.net.now () in
        let over = ref false in
        let timer = t.net.sleep job.pow_left in
        Lwt.on_success timer (fun () -> over := true);
        (* the cancels here are made later, never from inside a cancellation
           in progress (a cancelled join): Lwt 5.9 recurses without end
           when a promise is cancelled while a cancellation goes through a
           protected view of it *)
        let later f = Lwt.async (fun () -> let* () = Lwt.pause () in f (); Lwt.return_unit) in
        Lwt.finalize
          (fun () ->
            (* directory work under way: wait for its end, at most a
               fraction of the budget (dir_work), then solve anyway *)
            let* () =
              if t.dir_busy = 0 then Lwt.return_unit
              else begin
                let until = t0 +. Float.min pow_dir_wait (job.pow_left /. 2.) in
                let rec quiet () =
                  if t.dir_busy > 0 && t.net.now () < until && job.waiters > 0 then
                    (* bound: one sleeper per parked join (max_pow_parked), half a second at a time, until [until] *)
                    let* () = t.net.sleep 0.5 in
                    quiet ()
                  else Lwt.return_unit
                in
                let* () = quiet () in
                Log.info (fun m ->
                    m "proof of work: %s (%.1f s waited)"
                      (if t.dir_busy > 0 then "directory work still under way; solving anyway" else "directory work over; solving")
                      (t.net.now () -. t0));
                Lwt.return_unit
              end
            in
            (* the turn, unless the budget runs out or the clients go first;
               a turn granted as the wait is given up is released at once *)
            let wait = pow_turn ~user:job.j_user t job.j_owner in
            (* a turn given up: released if it is granted anyway *)
            let give_up () = Lwt.on_success wait (fun release -> release ()); later (fun () -> Lwt.cancel wait) in
            let rec await_turn () =
              let* () =
                Lwt.catch
                  (fun () -> Lwt.choose [ Lwt.map ignore (Lwt.protected wait); Lwt.protected timer; Lwt.protected job.abandoned ])
                  (function
                    | Lwt.Canceled -> give_up (); Lwt.fail Lwt.Canceled
                    | _ -> Lwt.return_unit)
              in
              let expired = !over || not (Lwt.is_sleeping timer) in
              match Lwt.state wait with
              | Lwt.Return release when (not expired) && job.waiters > 0 -> Lwt.return_some release
              | Lwt.Return release -> release (); Lwt.return_none
              | Lwt.Fail _ -> Lwt.return_none
              | Lwt.Sleep when (not expired) && job.waiters > 0 && Lwt.is_sleeping job.abandoned ->
                  await_turn () (* the clients went, and one came back *)
              | Lwt.Sleep ->
                  give_up ();
                  Lwt.return_none
            in
            let* turn = await_turn () in
            match turn with
            | None when job.waiters <= 0 -> Lwt.fail Abandoned
            | None ->
                Log.info (fun m -> m "proof of work: no turn to solve within %.0f s; the request goes without a proof" pow_budget);
                Lwt.return_none
            | Some release ->
                Lwt.finalize
                  (fun () ->
                    (* one context for every solve (they take turns): a
                       solve then leaves next to nothing on the major heap *)
                    let ctx = match t.pow_ctx with Some c -> c | None -> let c = Equix.create () in t.pow_ctx <- Some c; c in
                    let stats = Hs_pow.new_stats () in
                    let started = t.net.now () in
                    t.pow_ctx_used <- started;
                    let last = ref started and longest = ref 0. in
                    let check () =
                      let now = t.net.now () in
                      longest := Float.max !longest (now -. !last);
                      if job.waiters <= 0 then Some "abandoned"
                      else if !over then Some "budget"
                      else if !memory_short () then Some "memory"
                      else None
                    in
                    let yield () = let* () = Lwt.pause () in last := t.net.now (); Lwt.return_unit in
                    Lwt.catch
                      (fun () ->
                        let* s =
                          Hs_pow.solve ~ctx ~stats ~yield ~check ~blinded_id:blinded ~seed:params.seed ~effort
                            ~nonce:(Wire.random Hs_pow.nonce_len) ()
                        in
                        (* checked as the service will check it (a few hashes) *)
                        match Hs_pow.verify ~blinded_id:blinded ~seed:params.seed s with
                        | Hs_pow.Valid ->
                            Log.info (fun m ->
                                m "proof of work: effort %d solved in %.1f s (%d Equi-X challenges; longest stretch without yielding %.0f ms; OCaml heap %.1f MB)"
                                  effort (t.net.now () -. started) stats.challenges (!longest *. 1000.)
                                  (float (Gc.quick_stat ()).heap_words *. 8. /. 1e6));
                            Lwt.return_some s
                        | _ ->
                            Log.warn (fun m -> m "proof of work: a solution at effort %d does not verify; the request goes without a proof" effort);
                            Lwt.return_none)
                      (function
                        | Hs_pow.Stopped "budget" ->
                            Log.info (fun m ->
                                m "proof of work: effort %d not reached in %.1f s (%d Equi-X challenges); the request goes without a proof" effort
                                  (t.net.now () -. started) stats.challenges);
                            Lwt.return_none
                        | Hs_pow.Stopped "memory" ->
                            Log.info (fun m ->
                                m "proof of work: effort %d stopped after %.1f s (%d Equi-X challenges): memory is short; the request goes without a proof"
                                  effort (t.net.now () -. started) stats.challenges);
                            Lwt.return_none
                        | Hs_pow.Stopped _ -> Lwt.fail Abandoned
                        | e -> Lwt.fail e))
                  (fun () ->
                    t.pow_ctx_used <- t.net.now ();
                    (* the context stays only for a solve that waits for
                       its turn (another client's at the solver, or this
                       client's next) *)
                    let next = (not (Lwt_mutex.is_empty t.pow_lock)) || Hashtbl.fold (fun _ m acc -> acc || not (Lwt_mutex.is_empty m)) t.pow_queue false in
                    if !memory_short () || not next then t.pow_ctx <- None;
                    release ();
                    Lwt.return_unit))
          (fun () ->
            later (fun () -> Lwt.cancel timer);
            job.pow_left <- (if !over then 0. else Float.max 0. (job.pow_left -. Float.max 0. (t.net.now () -. t0)));
            Lwt.return_unit))

(* The proof for a request through [ip], if the descriptor asks for one;
   the decision noted once per join *)
let proof t ~job ~pubkey ~blinded (desc : Hs.descriptor) ip =
  let effort, note = pow_decision t ~user:job.j_user ~pubkey desc.pow ip in
  pow_note job note;
  match desc.pow with
  | None -> Lwt.return_none
  | Some params -> (
      if effort <= 0 then Lwt.return_none
      else
        let key = blinded ^ params.seed in
        match job.spare with
        | Some (k, s) when k = key && s.Hs_pow.effort = effort -> Lwt.return_some s
        | _ ->
            let* s = solve_proof t ~job ~blinded params ~effort in
            job.spare <- Option.map (fun s -> (key, s)) s;
            Lwt.return s)

(* What C notes for an introduction point whose introduction circuit
   failed with [e] (hs_client_circuit_cleanup_on_free), [sent] telling
   whether INTRODUCE1 went out (C's ACK_WAIT purpose): a timeout only once
   it did (one while the circuit is built is not noted), any other failure
   as unreachable. A NACK (Generic) is noted where it is read. Our own
   failure to build any circuit (Not_ready) is not the point's. *)
let intro_failure ~sent = function
  | Circuit.Circuit_closed "timeout" | Io.Timeout -> if sent then Some Hs_pow.Intro_state.Timeout else None
  | Not_ready _ -> None
  | _ -> Some Hs_pow.Intro_state.Unreachable

(* Failures that end a join at once: no other introduction point, no second
   round with a fresh descriptor *)
let final_failure = function Lwt.Canceled | Abandoned | Late | Hs_pow.Stopped _ -> true | _ -> false

(* One request through the introduction point [ip]: [attempt ~sent] builds
   its circuit and sends INTRODUCE1 (calling [sent] just before), and gives
   the introduction keys and the INTRODUCE_ACK status, or an error of ours
   before anything was sent (C notes nothing for that: its introduction
   circuit is not the one closed). The point's failures are noted as C
   notes them; a NACK (or a status C cannot read, handle_introduce_ack_bad)
   as Generic. *)
let introduce_through t ~user ~pubkey ip attempt =
  let sent = ref false in
  let note f = Hs_pow.Intro_state.note t.hs_intro ~now:(t.net.now ()) (intro_key ~user ~pubkey ip) f in
  Lwt.catch
    (fun () ->
      let* r = attempt ~sent:(fun () -> sent := true) in
      match r with
      | Error e -> Lwt.return (Error e)
      | Ok (st, 0) -> Lwt.return (Ok st)
      | Ok (_, status) ->
          note Hs_pow.Intro_state.Generic;
          Lwt.return (Error (Printf.sprintf "INTRODUCE_ACK status %d" status)))
    (fun e ->
      if final_failure e then Lwt.fail e
      else begin
        Option.iter note (intro_failure ~sent:!sent e);
        Lwt.return (Error (Printexc.to_string e))
      end)

(* A failure on the rendezvous side of a join: the rendezvous circuit
   could not be built or died, ESTABLISH_RENDEZVOUS failed, or no good
   RENDEZVOUS2 came. Not the descriptor's: C tor builds another rendezvous
   circuit and introduces again with the same descriptor. *)
exception Rendezvous_failed of string

let () = Printexc.register_printer (function Rendezvous_failed m -> Some (Printf.sprintf "Failure(%S)" m) | _ -> None)

let reason = function
  | Failure m | Not_ready m | Rendezvous_failed m | Circuit.Circuit_closed m -> m
  | Io.Timeout -> "timeout"
  | e -> Printexc.to_string e

(* [f], its failures as Rendezvous_failed (with [what]), except a join's
   end (final_failure) and our own not being ready *)
let rendezvous_side what f =
  Lwt.catch f (fun e ->
      match e with
      | Not_ready _ | Rendezvous_failed _ -> Lwt.fail e
      | e when final_failure e -> Lwt.fail e
      | e -> Lwt.fail (Rendezvous_failed (what ^ ": " ^ reason e)))

(* A joined rendezvous circuit to the onion service with identity key
   [pubkey] and its descriptor: an internal circuit whose last hop is the
   rendezvous point, ESTABLISH_RENDEZVOUS with a fresh cookie; INTRODUCE1
   through the introduction points in random order (those C would not use:
   a NACK or an ACK timeout, or 5 other failures, in the last 2 minutes;
   see Intro_state), each over its own
   internal circuit extended to it, until one acknowledges; RENDEZVOUS2
   completes hs-ntor and the hop to the service is added. With proof of
   work, each INTRODUCE1 carries a proof (see above), the first solved
   before any circuit is built. Every wait has a deadline; on failure
   every circuit built here is destroyed. No client authorization. *)
let hs_rendezvous ?(late = fun () -> false) t ~job ~pubkey ~(desc : Hs.descriptor) ~blinded =
  let user = job.j_user in
  let now = t.net.now () in
  let ips = List.filter (fun ip -> Hs_pow.Intro_state.usable t.hs_intro ~now (intro_key ~user ~pubkey ip)) desc.intro_points in
  if desc.intro_points = [] then Lwt.fail_with "the service publishes no introduction points"
  else if ips = [] then Lwt.fail_with "no usable introduction point (each failed in the last 2 minutes)"
  else
    let ips = shuffle ips in
    let subcred = Hs.subcredential ~pubkey ~blinded in
    let* _ = proof t ~job ~pubkey ~blinded desc (List.hd ips) in
    let* () = if late () then Lwt.fail Late else Lwt.return_unit in
    let* rcirc, rp, rp_md = rendezvous_side "rendezvous circuit" (fun () -> internal_circuit t) in
    let joined = ref false in
    Lwt.finalize
      (fun () ->
        let cookie = Wire.random 20 in
        let rp_hop = Circuit.last rcirc in
        let* _ =
          rendezvous_side "ESTABLISH_RENDEZVOUS" (fun () ->
              Circuit.control_exchange rcirc ~hop:rp_hop ~rcmd:Cell.Relay.establish_rendezvous ~data:cookie
                ~expect:[ Cell.Relay.rendezvous_established ] ~deadline:30.)
        in
        let rend2 = Circuit.await_control rcirc ~hop:rp_hop ~expect:[ Cell.Relay.rendezvous2 ] in
        let rp_lspecs = Hs.lspecs_of ~ip:rp.ip ~port:rp.or_port ~rsa_id:rp.rsa_id ~ed_id:rp_md.ed_id in
        let try_intro (ip : Hs.intro_point) =
          let* pow = proof t ~job ~pubkey ~blinded desc ip in
          introduce_through t ~user ~pubkey ip (fun ~sent ->
              let* icirc, _, _ = internal_circuit ~avoid:[ kin_of_id t ip.rsa_id ] t in
              Lwt.finalize
                (fun () ->
                  (* not the published specifiers: as C tor
                     (extend_cell_format), the IPv4 address and the legacy
                     ID, and the ed25519 ID only when the consensus has
                     ExtendByEd25519ID=1 *)
                  let lspecs =
                    Hs.lspecs_of ~ip:ip.ip ~port:ip.port ~rsa_id:ip.rsa_id
                      ~ed_id:(if Hs.extend_by_ed25519 t.consensus then ip.ed_id else None)
                  in
                  let* icirc = Circuit.extend_lspecs icirc ~lspecs ~rsa_id:ip.rsa_id ~ntor_key:ip.onion_key in
                  let pow =
                    if not t.pow_test_tamper then pow
                    else
                      Option.map
                        (fun (s : Hs_pow.solution) ->
                          let b = Bytes.of_string s.equix in
                          Bytes.set_uint8 b 15 (Bytes.get_uint8 b 15 lxor 1);
                          { s with equix = Bytes.to_string b })
                        pow
                  in
                  match Hs.introduce1 ?pow ~subcred ip ~cookie ~rp_onion_key:rp_md.ntor_key ~rp_lspecs () with
                  | Error e -> Lwt.return (Error e)
                  | Ok (st, body) ->
                      (* once sent, the service may have seen the proof: it
                         is never sent again (its replay cache) *)
                      job.spare <- None;
                      if desc.pow <> None then
                        (* bound: one entry per INTRODUCE1 sent for the join: its introduction points (Hs.max_intro_points, 20) times rendezvous_rounds (3), twice with a fresh descriptor *)
                        job.proofs <- (match pow with Some s -> Printf.sprintf "effort %d" s.effort | None -> "none") :: job.proofs;
                      sent ();
                      let* ack =
                        Circuit.control_exchange icirc ~hop:(Circuit.last icirc) ~rcmd:Cell.Relay.introduce1 ~data:body
                          ~expect:[ Cell.Relay.introduce_ack ] ~deadline:30.
                      in
                      Lwt.return (Ok (st, if String.length ack.data >= 2 then Wire.u16 ack.data 0 else -1)))
                (fun () -> Circuit.destroy icirc))
        in
        let rec introduce errs = function
          | _ when not (Circuit.alive rcirc) ->
              (* not through a dead rendezvous circuit (nor its proof) *)
              Lwt.fail (Rendezvous_failed "the rendezvous circuit closed")
          | [] -> Lwt.fail_with ("no introduction point took the request (" ^ String.concat "; " (List.rev errs) ^ ")")
          | _ when late () -> Lwt.fail Late
          | (ip : Hs.intro_point) :: rest -> (
              let* r = try_intro ip in
              match r with
              | Ok st -> Lwt.return st
              | Error e ->
                  let who = Ipaddr.V4.to_string ip.ip in
                  log_said "introduction point" who e;
                  introduce ((who ^ ": " ^ e) :: errs) rest)
        in
        let* st = introduce [] ips in
        (* bound: one timer per rendezvous round (60 s), a few per join *)
        let* m = rendezvous_side "no RENDEZVOUS2" (fun () -> Io.with_timeout t.net 60. rend2) in
        match Hs.rendezvous2 st m.data with
        | Error e -> Lwt.fail (Rendezvous_failed e)
        | Ok layer ->
            Circuit.add_hop rcirc layer;
            joined := true;
            Log.info (fun m -> m "rendezvous with an onion service through %s" rp.nickname);
            Lwt.return rcirc)
      (fun () -> if !joined then Lwt.return_unit else Circuit.destroy rcirc)

(* A descriptor whose PoW parameters have expired is fetched again, as C
   does; when that brings nothing newer, not again for 15 minutes (C asks
   each HSDir at most once in that time, REND_HID_SERV_DIR_REQUERY_PERIOD),
   and the expired parameters are used meanwhile (a C service still takes a
   proof for its previous seed) *)
let pow_refetch_backoff = 900.

(* As C tor's client cache (hs_cache.c cache_store_as_client): a fetched
   descriptor never replaces a cached one of the same time period whose
   revision counter (unsigned) is higher; an equal one does. *)
let hs_revision_ok ~(floor : int64 option) (rev : int64) =
  match floor with None -> true | Some f -> Int64.unsigned_compare rev f >= 0

(* The descriptor cache [tbl] at [key], for time period [tp]: a cached
   descriptor while it is fresh and has not failed, otherwise one from
   [fetch], which must refuse (as that HSDir's failure) a revision below the
   cached one's. When a refetch of a good cached descriptor finds nothing
   as new, the cached one stays in use, as C tor would never have dropped
   it. Returns the descriptor, the blinded key, and whether it came from
   the cache. *)
let pow_expired ~now (d : Hs.descriptor) = match d.pow with Some p -> Hs_pow.expired ~now p | None -> false

(* when a descriptor at hand after a fetch still has expired parameters *)
let pow_retry ~now d = if pow_expired ~now d then now +. pow_refetch_backoff else 0.

let hs_cached_descriptor ~now ~(tp : Hs.period) ~fresh ~fetch tbl key =
  let entry = Hashtbl.find_opt tbl key in
  match entry with
  | Some e
    when (not fresh) && (not e.hd_failed) && e.hd_tp = tp && now -. e.hd_at < hs_desc_ttl
         && ((not (pow_expired ~now e.hd_desc)) || now < e.hd_pow_retry) ->
      Lwt.return (e.hd_desc, e.hd_blinded, true)
  | _ -> (
      (* compared with the cache as it is now, at each HSDir's answer and at
         the store, as C tor: another fetch for the same key may have stored
         a newer one meanwhile, or a NEWNYM dropped the one that was there *)
      let floor () = match Hashtbl.find_opt tbl key with Some e when e.hd_tp = tp -> Some e.hd_desc.Hs.revision | _ -> None in
      let accept (d : Hs.descriptor) =
        let floor = floor () in
        if hs_revision_ok ~floor d.revision then Ok ()
        else
          Error
            (Printf.sprintf "revision %Lu older than the cached %Lu" d.revision
               (match floor with Some f -> f | None -> 0L))
      in
      let* r = Lwt.catch (fun () -> Lwt.map Result.ok (fetch ~accept)) (fun e -> Lwt.return (Error e)) in
      let usable = match Hashtbl.find_opt tbl key with Some e when e.hd_tp = tp && not e.hd_failed -> Some e | _ -> None in
      match (r, usable) with
      | Ok (d, b), _ when hs_revision_ok ~floor:(floor ()) d.Hs.revision ->
          if not (Hashtbl.mem tbl key) then Hs_pow.evict_for tbl ~most:max_hs_descs ~at:(fun e -> e.hd_at) key;
          (* bound: max_hs_descs (64), one evicted just above for one more; replaced, never added, below *)
          Hashtbl.replace tbl key { hd_tp = tp; hd_desc = d; hd_blinded = b; hd_at = now; hd_failed = false; hd_pow_retry = pow_retry ~now d };
          Lwt.return (d, b, false)
      | Ok _, Some e ->
          (* bound: replaces the entry found for [key] (max_hs_descs) *)
          Hashtbl.replace tbl key { e with hd_pow_retry = pow_retry ~now e.hd_desc };
          Lwt.return (e.hd_desc, e.hd_blinded, true)
      | Ok _, None -> Lwt.fail_with "the HSDir's descriptor is older than the cached one"
      | Error _, Some e ->
          (* bound: replaces the entry found for [key] (max_hs_descs) *)
          Hashtbl.replace tbl key { e with hd_at = now; hd_pow_retry = pow_retry ~now e.hd_desc };
          Lwt.return (e.hd_desc, e.hd_blinded, true)
      | Error e, None -> Lwt.fail e)

(* A rendezvous with the cached descriptor at [key] failed *)
let hs_descriptor_failed tbl key =
  (* bound: replaces the entry found for [key]: the table keeps max_hs_descs (64) *)
  match Hashtbl.find_opt tbl key with Some e -> Hashtbl.replace tbl key { e with hd_failed = true } | None -> ()

let hs_descriptor ?(fresh = false) ?(late = fun () -> false) t ~user ~pubkey =
  (* per user: a shared cache would let one qube, or one browser of a
     qube, time whether another visited a service lately *)
  let key = user_key user pubkey in
  (* one fetch at a time for a user and service, as C tor
     (directory_request_is_pending): joins of other isolation keys wait for
     its result, or they would find its HSDirs asked already and fail while
     it goes on. One that ended with its own join (its deadline) is no
     result: the next takes over. Nor is one that forget_user cancelled,
     whatever it still brings: its own join and those that waited for it go
     on with a new one, which joins begun since share, as C tor's streams do
     when their fetch is cancelled (hs_client_refetch_hsdesc); the
     application is told nothing of it. *)
  let forgotten under_way = match Lwt.state under_way with Lwt.Fail _ -> true | _ -> false in
  let rec fetch ~accept =
    (* not before forget_user is done, which cancels first, and the
       connections of a client that is gone have left their joins (late) *)
    let again () =
      let* () = Lwt.pause () in
      if late () then Lwt.fail Late else fetch ~accept
    in
    match Hashtbl.find_opt t.hs_fetching key with
    | Some under_way ->
        Lwt.try_bind
          (fun () -> Lwt.protected under_way)
          (function
            | Ok d -> Lwt.return d
            | Error e when not (final_failure e) -> Lwt.fail e
            | Error _ -> again ())
          (fun e -> if forgotten under_way then again () else Lwt.fail e)
    | None ->
        (* bound: this and the next: one per user and service, removed when the fetch ends or is cancelled: at most one per join under way (hs_inflight: max_waiting) *)
        let under_way, u = Lwt.task () in
        Hashtbl.replace t.hs_fetching key under_way;
        let ended r = Hashtbl.remove t.hs_fetching key; Lwt.wakeup_later u r in
        Lwt.try_bind
          (fun () ->
            let fetched = fetch_hs_descriptor ~accept ~late:(fun () -> late () || forgotten under_way) ~user t ~pubkey in
            Lwt.on_cancel under_way (fun () -> Lwt.cancel fetched);
            fetched)
          (fun d -> if forgotten under_way then again () else (ended (Ok d); Lwt.return d))
          (fun e -> if forgotten under_way then again () else (ended (Error e); Lwt.fail e))
  in
  hs_cached_descriptor ~now:(t.net.now ()) ~tp:(Hs.current_period t.consensus) ~fresh ~fetch t.hs_descs key

(* Rendezvous attempts with one descriptor: C tor never gives a stream up
   for a failed rendezvous circuit, it builds another (within its
   SocksTimeout, which it does not apply to a service with proof of work);
   here three in all, within the join's deadline *)
let rendezvous_rounds = 3

(* The rounds of a join, [attempt d] for a descriptor [d]: again with the
   same one while its rendezvous side fails, [rendezvous_rounds] in all;
   on any other failure but a join's end or our own not being ready, the
   descriptor counts as failed ([failed ()]), and if it came from the cache
   ([cached]) a fresh one ([fresh ()]) gets the same rounds. A rendezvous
   failure never counts against the descriptor. *)
let join_rounds ?(on_retry = ignore) ?(late = fun () -> false) ~cached ~failed ~fresh attempt d =
  let rounds d =
    let rec go n =
      Lwt.catch
        (fun () -> if late () then Lwt.fail Late else attempt d)
        (function
          | Rendezvous_failed why when n < rendezvous_rounds ->
              Log.info (fun m -> m "onion service: %s; another rendezvous (%d of %d)" why (n + 1) rendezvous_rounds);
              on_retry why;
              go (n + 1)
          | e -> Lwt.fail e)
    in
    go 1
  in
  Lwt.catch
    (fun () -> rounds d)
    (fun e ->
      match e with
      | Not_ready _ | Rendezvous_failed _ -> Lwt.fail e
      | e when final_failure e -> Lwt.fail e
      | e ->
          failed ();
          if not cached then Lwt.fail e
          else if late () then Lwt.fail Late
          else
            let* d = fresh () in
            rounds d)

(* A joined circuit for [pubkey]: with a cached descriptor first, and if
   that fails (other than on the rendezvous side), once more with a fresh
   one (the service may have moved its introduction points), never older
   than the one that failed; each descriptor gets up to three rendezvous
   (join_rounds). A cached descriptor whose proof-of-work parameters have
   expired is fetched again first, as C does. A join that is cancelled, or
   that no client waits for any more, ends at once. *)
let shown_failure job e =
  let e = match e with Rendezvous_failed m | Not_ready m -> Failure m | e -> e in
  match e with
  | Failure m when job.proofs <> [] -> Failure (m ^ " (proof of work sent: " ^ String.concat ", " (List.rev job.proofs) ^ ")")
  | e -> e

let hs_join ?late t ~job ~pubkey =
  let user = job.j_user in
  let* ((_, _, cached) as d) = hs_descriptor ?late t ~user ~pubkey in
  let shown = shown_failure job in
  let attempt (desc, blinded, cached) =
    let forget_requests () = Hashtbl.remove t.hs_asked (user_key user blinded) in
    Lwt.try_bind
      (fun () -> hs_rendezvous ?late t ~job ~pubkey ~desc ~blinded)
      (fun c -> forget_requests (); Lwt.return c)
      (fun e ->
        (match e with
        | Not_ready _ | Rendezvous_failed _ -> ()
        | e -> if not (cached || final_failure e) then forget_requests ());
        Lwt.fail e)
  in
  Lwt.catch
    (fun () ->
      join_rounds ~on_retry:(fun why -> job.last_rendezvous <- Some why) ?late ~cached
        ~failed:(fun () -> hs_descriptor_failed t.hs_descs (user_key user pubkey))
        ~fresh:(fun () -> hs_descriptor ~fresh:true ?late t ~user ~pubkey)
        attempt d)
    (fun e -> Lwt.fail (shown e))

let max_hs_circuits = 32 (* joined rendezvous circuits held *)
let max_hs_circuits_per_client = max_hs_circuits / Circuit.client_share / 2

(* A joined circuit is listed before its caller opens the first stream on
   it (microseconds later): none younger than this is taken for room *)
let hs_evict_grace = 5.

(* Destroy the oldest joined rendezvous circuit that carries no stream
   (and is past [hs_evict_grace]) among those whose owner [mine] accepts,
   one of theirs already closed first (it serves nothing; sweep_hs would
   drop it within a minute); false if there is none. As drop_oldest_idle
   for the pool. *)
let drop_oldest_idle_hs t mine =
  let now = t.net.now () in
  let idle =
    Hashtbl.fold
      (fun k l acc ->
        List.fold_left
          (fun a ((c, first, o) as e) ->
            if mine o && ((not (Circuit.alive c)) || (Circuit.n_streams c = 0 && now -. first >= hs_evict_grace)) then
              (Circuit.alive c, k, e) :: a
            else a)
          acc l)
      t.hs_circs []
    |> List.sort (fun (la, _, (_, a, _)) (lb, _, (_, b, _)) -> compare (la, a) (lb, b))
  in
  match idle with
  | (_, k, ((c, _, _) as e)) :: _ ->
      (* bound: one destroy per circuit closed, within the channel's 60 s write deadline *)
      Lwt.async (fun () -> Circuit.destroy c);
      let rest = List.filter (fun x -> x != e) (Option.value ~default:[] (Hashtbl.find_opt t.hs_circs k)) in
      (* bound: a key already listed, one circuit fewer *)
      if rest = [] then Hashtbl.remove t.hs_circs k else Hashtbl.replace t.hs_circs k rest;
      true
  | [] -> false

(* Keep the joined circuit [c] for [key]. Admission (hs_circuit_for) makes
   room for the setups under way but refuses only for circuits held, and
   setups that end together could hold more than the caps, so they are
   checked again here: past the owner's share or the total, the oldest
   joined circuit without streams goes (the owner's own first; never one
   joined within [hs_evict_grace], whose caller is about to open its
   first stream: drop_oldest_idle_hs); if there is none, [c] is not kept
   (false: the caller destroys it). An older one for this key stays listed
   until its streams are done (sweep_hs). *)
let hs_hold t ~key ~owner c =
  let total () = Hashtbl.fold (fun _ l acc -> acc + List.length l) t.hs_circs 0 in
  let held_by o = Hashtbl.fold (fun _ l acc -> acc + List.length (List.filter (fun (_, _, o') -> o' = o) l)) t.hs_circs 0 in
  let owner_over () = owner <> "" && held_by owner >= max_hs_circuits_per_client in
  let mine o = o = owner in
  (* each step closes one held circuit, or ends *)
  let rec room () =
    if owner_over () then drop_oldest_idle_hs t mine && room ()
    else if total () >= max_hs_circuits then (drop_oldest_idle_hs t mine || drop_oldest_idle_hs t (fun _ -> true)) && room ()
    else true
  in
  if room () then begin
    (* bound: max_hs_circuits in all, max_hs_circuits_per_client each, checked just above *)
    Hashtbl.replace t.hs_circs key ((c, t.net.now (), owner) :: Option.value ~default:[] (Hashtbl.find_opt t.hs_circs key));
    true
  end
  else false

(* A join's build slot while it may solve proofs of work: whether it holds
   it, whether it is solving now, and the time spent solving so far *)
type slot_state = { mutable holding : bool; mutable solving : bool; mutable excluded : float }

(* Run [f] (a proof's solve) without the build slot, then take it back,
   unless the join is ending anyway; the time [f] takes is excluded from
   the build deadline (bounded, against a clock step). Meanwhile the join
   is parked: out of the build-wait counts, in pow_parked. *)
let off_slot ?user t ~owner st f =
  let park d =
    t.pow_parked <- t.pow_parked + d;
    if owner <> "" then begin
      bump t.pow_parked_by owner d;
      (* bound: one more entry per user with a join parked, max_pow_parked of them at most; bump drops it at 0 *)
      match user with Some user when user <> owner -> bump t.pow_parked_by user d | _ -> ()
    end
  in
  if not st.holding then f ()
  else begin
    release_slot ~owner t;
    st.holding <- false;
    st.solving <- true;
    t.waiting <- t.waiting - 1;
    if owner <> "" then bump t.client_waiting owner (-1);
    park 1;
    let t0 = t.net.now () in
    let back () =
      st.solving <- false;
      t.waiting <- t.waiting + 1;
      if owner <> "" then bump t.client_waiting owner 1;
      park (-1);
      st.excluded <- st.excluded +. Float.min (pow_budget +. 10.) (Float.max 0. (t.net.now () -. t0))
    in
    let regain () = let* () = acquire_slot ~owner t in st.holding <- true; Lwt.return_unit in
    Lwt.try_bind f
      (fun v -> back (); let* () = regain () in Lwt.return v)
      (fun e -> back (); if final_failure e then Lwt.fail e else let* () = regain () in Lwt.fail e)
  end

(* Fails with Io.Timeout once the join has taken build_deadline seconds
   outside its solves.
   bounds: one sleep at a time per join (1 s while it solves, at most 10 s
   otherwise), never one per cell or read; the join's Lwt.pick cancels it,
   so on Xen a cancelled one stays queued 10 s at most *)
let rec join_deadline t ~start st =
  if st.solving then let* () = t.net.sleep 1. in join_deadline t ~start st
  else
    let left = build_deadline +. st.excluded -. (t.net.now () -. start) in
    if left <= 0. then Lwt.fail Io.Timeout else let* () = t.net.sleep (Float.min left 10.) in join_deadline t ~start st

(* A waiter for the join [job] (whose result is [result]): it leaves when
   the join is done or when [gone] resolves (its client went away), and
   the last to leave abandons the join's proof of work.
   bounds: one abandon promise per job at a time (a new one only once the
   last waiter left); one choose per waiter, ending with the join (itself
   within its deadlines) or the waiter's client going *)
let wait_join job result ?gone () =
  if job.waiters <= 0 && not (Lwt.is_sleeping job.abandoned) then begin
    let p, u = Lwt.wait () in
    job.abandoned <- p;
    job.abandon <- u
  end;
  job.waiters <- job.waiters + 1;
  let leave () =
    job.waiters <- job.waiters - 1;
    if job.waiters <= 0 && Lwt.is_sleeping job.abandoned then Lwt.wakeup_later job.abandon ()
  in
  match gone with
  | None -> Lwt.finalize (fun () -> result) (fun () -> leave (); Lwt.return_unit)
  | Some gone -> (
      let done_ = Lwt.catch (fun () -> Lwt.map (fun c -> `Done (Ok c)) result) (fun e -> Lwt.return (`Done (Error e))) in
      let* r = Lwt.choose [ done_; Lwt.map (fun () -> `Gone) gone ] in
      leave ();
      match r with `Done (Ok c) -> Lwt.return c | `Done (Error e) -> Lwt.fail e | `Gone -> Lwt.fail_with "the client went away")

(* A joined circuit for [isolation] and [pubkey], as circuit_for for exit
   circuits: one in use and not dirtier than max_dirtiness is shared; a
   setup under way for the same key is waited for; at most [max_waiting]
   (and the owner's share) wait, a setup holds one build slot, and the
   joined circuits held are capped, for each owner too (at a cap, the
   oldest one without streams is closed to make room). A setup gives its
   slot up while it solves a proof of work, and that time does not count
   toward its build deadline (the solve has its own, pow_budget). [gone]:
   resolved if the caller's client goes away (see wait_join). [pubkey] may
   be any 32 bytes: it is checked here, once, when a setup is about to begin
   and nothing else refuses it (Hs.check_key: over 1 ms), so only checked
   keys come into the tables, and one that is none finds nothing there.
   Before that, the user's rate of new joins, and its owner's (join_allowed).
   bounds: one setup per key in hs_inflight, at most max_waiting at once
   (the owner's share each), removed when it ends; its waits: the slot
   within build_deadline, the join within build_deadline + pow_budget + 10 s *)
let hs_circuit_for ?(owner = "") ?(user = owner) ?(joins = qube_joins) ?gone t ~isolation ~pubkey =
  match ready t with
  | Error why -> Lwt.fail_with why
  | Ok () -> (
      sweep_hs t;
      let key = isolation ^ "\000onion\000" ^ pubkey in
      let held = Option.value ~default:[] (Hashtbl.find_opt t.hs_circs key) in
      match List.find_opt (fun (c, first, _) -> Circuit.alive c && t.net.now () -. first < t.max_dirtiness) held with
      | Some (c, _, _) -> Lwt.return c
      | None -> (
          match Hashtbl.find_opt t.hs_inflight key with
          | Some (pending, job) -> wait_join job pending ?gone ()
          | None ->
              let total () = Hashtbl.fold (fun _ l acc -> acc + List.length l) t.hs_circs 0 in
              let held_by o =
                Hashtbl.fold (fun _ l acc -> acc + List.length (List.filter (fun (_, _, o') -> o' = o) l)) t.hs_circs 0
              in
              let inflight_by o = Hashtbl.fold (fun _ (_, j) n -> if j.j_owner = o then n + 1 else n) t.hs_inflight 0 in
              (* Room for one more: at a cap, the oldest held circuit that
                 carries no stream goes, as the pool makes room
                 (make_room). Before, an idle one stayed for max_dirtiness
                 (10 minutes) and every new onion key was refused
                 meanwhile. The owner's own go when its joins under way
                 would fill its share or the total (they will be held);
                 another owner's only when the circuits held fill the
                 total, so that joins under way (which may never be held)
                 close nobody else's. A refusal is only for circuits
                 actually held, as before. *)
              let own_full () = owner <> "" && held_by owner >= max_hs_circuits_per_client in
              let all_full () = total () >= max_hs_circuits in
              let room () =
                let mine o = o = owner in
                if owner <> "" && held_by owner + inflight_by owner >= max_hs_circuits_per_client then
                  ignore (drop_oldest_idle_hs t mine);
                if not (own_full ()) then begin
                  if total () + Hashtbl.length t.hs_inflight >= max_hs_circuits then ignore (drop_oldest_idle_hs t mine);
                  if all_full () then ignore (drop_oldest_idle_hs t (fun _ -> true))
                end
              in
              if t.waiting >= max_waiting then Lwt.fail_with "too many circuits waiting to be built"
              else if owner <> "" && count t.client_waiting owner >= max_waiting_per_client then
                Lwt.fail_with "too many circuits waiting to be built for this client"
              else if t.waiting + 1 + reserved t t.client_waiting ~limit:max_waiting owner > max_waiting then
                Lwt.fail_with "too many circuits waiting to be built (the rest is kept for other clients)"
              else if not (join_allowed t ~owner ~joins user) then Lwt.fail_with "too many new onion-service connections from this client just now"
              else if (room (); all_full ()) then Lwt.fail_with "too many onion-service circuits"
              else if own_full () then Lwt.fail_with "too many onion-service circuits for this client"
              else match Hs.check_key pubkey with
              | Error why -> Lwt.fail (Circuit.Stream_error why)
              | Ok () -> begin
                let result, u = Lwt.wait () in
                let job = new_job ~user owner in
                Hashtbl.replace t.hs_inflight key (result, job);
                t.waiting <- t.waiting + 1;
                if owner <> "" then bump t.client_waiting owner 1;
                (* the caller waits from now: the join may reach its solve
                   before it first waits (a cached descriptor, a free slot
                   and a free solver), and the solve stops when nobody waits *)
                let waiter = wait_join job result ?gone () in
                Lwt.async (fun () ->
                    Lwt.finalize
                      (fun () ->
                        Lwt.catch
                          (fun () ->
                            let* () = Io.with_timeout t.net build_deadline (acquire_slot ~owner t) in
                            let st = { holding = true; solving = false; excluded = 0. } in
                            let start = t.net.now () in
                            job.off_slot <- off_slot ~user t ~owner st;
                            (* past the deadlines join_deadline and the
                               timeout below keep: checked before each
                               HSDir, introduction point and round, as a
                               cancel may be taken by a step for one more
                               failure. Or nobody waits for the join any
                               more and its client is gone or had a NEWNYM
                               (forget_user) *)
                            let late () =
                              let ran = t.net.now () -. start in
                              (job.forgotten && job.waiters <= 0)
                              || ((not st.solving) && build_deadline +. st.excluded -. ran <= 0.)
                              || ran >= build_deadline +. pow_budget +. 10.
                            in
                            let join = hs_join ~late t ~job ~pubkey in
                            (* the slot goes when the join ends, not when
                               its waiter stops waiting; a circuit joined
                               after that goes too *)
                            Lwt.on_termination join (fun () ->
                                if st.holding then (st.holding <- false; release_slot ~owner t);
                                if job.forgotten then forget_onions t user);
                            let abandoned = ref false in
                            Lwt.on_success join (fun c -> if !abandoned then Lwt.async (fun () -> Circuit.destroy c));
                            let* c =
                              Lwt.catch
                                (fun () ->
                                  Io.with_timeout t.net (build_deadline +. pow_budget +. 10.)
                                    (Lwt.pick [ join; join_deadline t ~start st ]))
                                (fun e -> abandoned := true; Lwt.fail (match e with Late -> Io.Timeout | e -> e))
                            in
                            if hs_hold t ~key ~owner c then (Lwt.wakeup_later u c; Lwt.return_unit)
                            else begin
                              Lwt.async (fun () -> Circuit.destroy c);
                              Lwt.fail_with "too many onion-service circuits"
                            end)
                          (fun e ->
                            let e =
                              match (e, job.last_rendezvous) with
                              | Abandoned, _ -> Failure "no client waits for this connection any more"
                              | Io.Timeout, Some why ->
                                  (* the deadline, during a rendezvous tried again: say why *)
                                  shown_failure job (Failure ("timeout, after a failed rendezvous: " ^ why))
                              | e, _ -> e
                            in
                            Lwt.wakeup_later_exn u e;
                            Lwt.return_unit))
                      (fun () ->
                        t.waiting <- t.waiting - 1;
                        if owner <> "" then bump t.client_waiting owner (-1);
                        Hashtbl.remove t.hs_inflight key;
                        Lwt.return_unit));
                waiter
              end))

(* A stream to [port] on an onion service; a joined circuit that died
   meanwhile is replaced once. Never anything through an exit. *)
let onion_stream ?gone ?joins t ~owner ~user ~isolation ~pubkey ~port =
  (* not for a client that is gone: the new join would leave a descriptor
     after forget_user *)
  let gone_now () = match gone with Some g -> not (Lwt.is_sleeping g) | None -> false in
  let rec go n =
    let* circ = hs_circuit_for ~owner ~user ?joins ?gone t ~isolation ~pubkey in
    Lwt.catch
      (fun () -> Circuit.connect_onion ~owner circ ~port)
      (function Circuit.Circuit_closed _ when n > 1 && not (gone_now ()) -> go (n - 1) | e -> Lwt.fail e)
  in
  go 2

(* [gone]: resolved when the caller's client goes away; a connection to
   an onion service then stops waiting for its circuit (and its proof of
   work, if no other client waits for the same), and one through an exit
   stops at once. A connection through an exit ends within
   [connect_deadline], its circuit waits and retries included (C tor's
   SocksTimeout); an onion connection has its join's deadlines. *)
let connect_deadline = 120.

(* With [counted] false the stream takes no slot: its caller has a limit of
   its own (Term's, for the streams of a qrexec call, which cost no TCP
   connection). [user] is who sees the stream's circuit on the control port
   (Browserctl), where one owner's clients are told apart, and whose is what
   is remembered of the onion services it goes to: every key it uses is its
   own. [on_attach] is called with the circuit before each BEGIN
   (never for an onion service). *)
let connect t ?(owner = "") ?(user = owner) ?(counted = true) ?joins ?(on_attach = fun (_ : pooled) -> ()) ?(keepalive = false)
    ?(flags = 0) ?(isolation = "") ?gone ~host ~port () =
  if counted && t.open_streams >= max_streams then Lwt.fail_with "too many open streams"
  else if counted && owner <> "" && count t.client_streams owner >= max_streams_per_client then
    Lwt.fail_with "too many open streams for this client"
  else if counted && t.open_streams + 1 + reserved t t.client_streams ~limit:max_streams owner > max_streams then
    Lwt.fail_with "too many open streams (the rest is kept for other clients)"
  else begin
    if counted then begin
      t.open_streams <- t.open_streams + 1;
      if owner <> "" then bump t.client_streams owner 1
    end;
    let released = ref false in
    let release () =
      if counted && not !released then begin
        released := true;
        t.open_streams <- t.open_streams - 1;
        if owner <> "" then bump t.client_streams owner (-1)
      end
    in
    let until = t.net.now () +. connect_deadline in
    let left () = until -. t.net.now () in
    let gone_now () = match gone with Some g -> not (Lwt.is_sleeping g) | None -> false in
    let stop () =
      if gone_now () then Lwt.fail_with "the client went away" else Lwt.fail (Circuit.Stream_error "no answer in time")
    in
    let rec go n =
      if gone_now () || left () <= 0. then stop ()
      else
      (* a build is shared and not cancelled: not waited for past the
         deadline (a timer only while it is under way) *)
      let pending = circuit_for ~owner ~user t ~isolation ~port in
      let* p =
        if not (Lwt.is_sleeping pending) then pending
        else
          Lwt.catch
            (* bound: one timer per try (3 at most), each within connect_deadline *)
            (fun () -> Io.with_timeout t.net (left ()) pending)
            (function Io.Timeout -> stop () | e -> Lwt.fail e)
      in
      (* the client may have gone, or the time run out, while it waited *)
      if gone_now () || left () <= 0. then stop ()
      else begin
      if keepalive then p.dirty_at <- Float.max p.dirty_at (t.net.now ());
      (* as C tor's connection_ap_get_begincell_flags: IPv6 is offered (and
         preferred) only to an exit whose IPv6 policy allows the port *)
      let flags = if flags land 1 <> 0 && not (Netdoc.policy6_allows p.exit_md port) then flags land lnot 5 else flags in
      on_attach p;
      Lwt.catch (fun () -> Circuit.connect ~flags ~owner ~timeout:(Float.min 60. (left ())) p.circ ~host ~port)
        (fun e ->
          match e with
          | Circuit.Circuit_closed _ when n > 1 -> go (n - 1)
          | Circuit.Stream_error r when n > 1 && List.mem r retry_reasons ->
              (* not this circuit again for this port: the retry gets another exit *)
              refuse t p port;
              go (n - 1)
          | e -> Lwt.fail e)
      end
    in
    (* the client going ends the connect at once: what is under way is
       cancelled (a stream being opened is ended), and a stream opened
       anyway is finished *)
    let exit_stream () =
      match gone with
      | None -> go 3
      | Some g ->
          let work = go 3 in
          (* bound: one finish per stream opened after its client went (one connect, one stream) *)
          Lwt.on_success work (fun s -> if gone_now () then Lwt.async (fun () -> Circuit.finish s));
          (* bound: one pick per connect (stream slots: max_streams), ending with the connect or its client; no timer *)
          Lwt.pick [ work; Lwt.bind (Lwt.protected g) (fun () -> Lwt.fail_with "the client went away") ]
    in
    (* .onion never goes to an exit: its own path, no fallback *)
    let open_stream () =
      if Hs.is_onion host then
        (* the key itself is checked where a join begins (hs_circuit_for) *)
        match Hs.parse_spelling host with
        | Error e -> Lwt.fail (Circuit.Stream_error e)
        | Ok pubkey -> onion_stream ?gone ?joins t ~owner ~user ~isolation ~pubkey ~port
      else exit_stream ()
    in
    Lwt.catch
      (fun () ->
        let* s = open_stream () in
        s.Circuit.on_done <- Some release;
        Lwt.return s)
      (fun e -> release (); Lwt.fail e)
  end

(* RELAY_RESOLVE as C tor's client sends it for a SOCKS RESOLVE or
   RESOLVE_PTR ([name] is then an in-addr.arpa / ip6.arpa name): the parsed
   RESOLVED (Circuit.parse_resolved), for the caller to choose from. Like a
   stream, it takes one of the stream slots ([owner]'s share of them) from
   the start until it is answered, and it goes on a circuit of [isolation]
   (any exit that allows some port will do); [keepalive] as for connect.
   As C tor (connection_ap_expire_beginning, connection_ap_process_end_not_open):
   no answer within 10 s (15 s from the third try) is tried again on another
   circuit; so is an END for a retriable reason (RESOLVEFAILED, MISC and
   NOROUTE at most 3 times);
   the circuit dying before the RESOLVE went out is a retry. An ERROR
   answer is an answer, never retried. All of it, waits for a circuit
   included, ends within [deadline] (C's SocksTimeout), and the slot goes
   back then at the latest; cancelling it gives the slot back too. *)
let resolve_retry = [ "END EXITPOLICY"; "END HIBERNATING"; "END RESOURCELIMIT" ]
let resolve_retry_counted = [ "END RESOLVEFAILED"; "END MISC"; "END NOROUTE" ]
let max_resolve_failures = 3
let max_resolve_tries = 12

let lookup t ?(owner = "") ?(user = owner) ?(keepalive = false) ?(isolation = "") ?(deadline = 120.) name =
  if Hs.is_onion name then Lwt.fail (Circuit.Stream_error "onion names are not resolved")
  else if t.open_streams >= max_streams then Lwt.fail_with "too many open streams"
  else if owner <> "" && count t.client_streams owner >= max_streams_per_client then
    Lwt.fail_with "too many open streams for this client"
  else if t.open_streams + 1 + reserved t t.client_streams ~limit:max_streams owner > max_streams then
    Lwt.fail_with "too many open streams (the rest is kept for other clients)"
  else begin
    t.open_streams <- t.open_streams + 1;
    if owner <> "" then bump t.client_streams owner 1;
    let until = t.net.now () +. deadline in
    let left () = until -. t.net.now () in
    let late = Circuit.Stream_error "no answer in time" in
    let rec go tries failures =
      if left () <= 0. then Lwt.fail late
      else
      (* a build cannot be cancelled (others may wait for it): not waited
         for past the deadline *)
      let* p =
        Lwt.catch
          (* bound: one timer per try (at most max_resolve_tries, each at most [deadline]); none per cell *)
          (fun () -> Io.with_timeout t.net (left ()) (circuit_for ~owner ~user t ~isolation ~port:0))
          (function Io.Timeout -> Lwt.fail late | e -> Lwt.fail e)
      in
      if keepalive then p.dirty_at <- Float.max p.dirty_at (t.net.now ());
      let timeout = Float.max 0.01 (Float.min (if tries < 2 then 10. else 15.) (left ())) in
      let again ~failed =
        (* not this circuit again for a resolve *)
        refuse t p 0;
        if tries + 1 >= max_resolve_tries then Lwt.fail (Circuit.Stream_error "no answer")
        else go (tries + 1) (if failed then failures + 1 else failures)
      in
      Lwt.catch
        (fun () -> Circuit.resolve_cell ~owner ~timeout p.circ name)
        (function
          | Circuit.Circuit_closed _ when tries + 1 < max_resolve_tries -> go (tries + 1) failures
          | Circuit.Stream_error "timeout" -> again ~failed:false
          | Circuit.Stream_error r when List.mem r resolve_retry -> again ~failed:false
          | Circuit.Stream_error r when List.mem r resolve_retry_counted && failures + 1 < max_resolve_failures -> again ~failed:true
          | e -> Lwt.fail e)
    in
    Lwt.finalize
      (fun () -> go 0 0)
      (fun () ->
        t.open_streams <- t.open_streams - 1;
        if owner <> "" then bump t.client_streams owner (-1);
        Lwt.return_unit)
  end

(* The addresses of [host] (torcat): an error answer fails *)
let resolve t ?(isolation = "") host =
  let* answers, err = lookup t ~isolation host in
  if err <> 0 then Lwt.fail (Circuit.Stream_error "resolve failed")
  else
    Lwt.return
      (List.filter_map
         (function Circuit.Ipv4 a, _ -> Some (Ipaddr.V4 a) | Circuit.Ipv6 a, _ -> Some (Ipaddr.V6 a) | Circuit.Hostname _, _ -> None)
         answers)
