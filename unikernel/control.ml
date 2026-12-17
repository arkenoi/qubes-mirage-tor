(* Tor's control port for Whonix workstations, as they get it from
   liteqube's core-tor today: not C tor's control port, but onion-grater
   (Whonix/onion-grater 347c8f0, liteqube's pin) with Whonix's default
   profile (anon-gw-anonymizer-config d498a4a,
   onion-grater-merger.d/30_whonix-default.yml). The same lines are
   accepted and the same bytes answered: what stem (sdwdate's pre-script,
   systemcheck, tb-updater) and Tor Browser send, and 510 for the rest. No
   event is ever sent, there is no authentication and no state shared
   between clients but the epoch a NEWNYM moves (in Term).

   Pure: bytes and a snapshot of the answers go in, one reply and what to
   do next come out. No Lwt, no network; Term runs a session, and
   unix/controltest checks it on its own. "og:N" is a line of the pinned
   onion-grater (usr/lib/onion-grater in Whonix/onion-grater 347c8f0); a
   .c file's line is C tor 0.4.8.25's (control_cmd.c, control_getinfo.c,
   networkstatus.c, mainloop.c), version.py's is stem 1.8.2's. *)

let port = 9051

(* What PROTOCOLINFO and GETINFO version say. stem parses it with
   VERSION_PATTERN (stem/version.py:104) and compares it with the versions
   its event listeners need (at most 0.2.3.3-alpha on the helpers' paths) *)
let version = "0.4.8.25 (qubes-mirage-tor)"

(* og's rewrite of every net/listeners/socks answer (the profile's
   response pattern) *)
let socks_listeners = "\"127.0.0.1:9150\""

(* og's MAX_LINESIZE: a line of more than this many bytes ends the session *)
let max_line = 10240

(* A line must be complete this long after its first byte; a reply must be
   taken by the TCP stack, and the client must acknowledge enough of what
   it was sent (see [max_unacked]), within [write_timeout]. Neither is in
   og; an honest client needs milliseconds. There is no idle timeout: Tor
   Browser keeps one session for its whole life. *)
let line_timeout = 30.
let write_timeout = 60.

(* The next line is answered only once the client has acknowledged all
   but this many bytes of the replies it was sent: what a session holds in
   the TCP stack is at most this plus one reply, whatever window the
   client advertises (without it, a client that never acknowledges and
   advertises a scaled window gets every reply sent and kept for
   retransmission). stem and Tor Browser wait for each reply, so they
   never come near it; nor does a client that sends a few lines at once. *)
let max_unacked = 1024

(* Sessions at once, from one client (a qube attached here: qubes behind a
   firewall are one client) and in all. Real use is Tor Browser's one
   session, plus stem helpers that come one after another (4 per
   pre-script run). *)
let max_sessions_per_client = 8
let max_sessions = 32

(* C tor's MAX_SIGNEWNYM_RATE (mainloop.c:153) *)
let newnym_interval = 10.

(* ---- replies: fixed bytes, never a byte of the client's ---- *)

let ok = "250 OK\r\n"
let filtered = "510 Command filtered\r\n" (* og:356-358 *)
let closing = "250 closing connection\r\n" (* og:631-633 *)
let no_consensus = "551 No consensus available\r\n" (* networkstatus.c:2715, control_getinfo.c:1765 *)
let owning = "250 __OwningControllerProcess\r\n" (* C: an unset option, its canonical name (control_cmd.c:297-301) *)

let protocolinfo v = "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"" ^ v ^ "\"\r\n250 OK\r\n"
let info key value = "250-" ^ key ^ "=" ^ value ^ "\r\n250 OK\r\n"

(* "YYYY-MM-DD HH:MM:SS", UTC, as C's format_iso_time; whole seconds
   (days to a civil date: H. Hinnant's days_from_civil, inverted) *)
let iso_time t =
  let s = if Float.is_finite t then Float.to_int (Float.floor t) else 0 in
  let fdiv a b = if a >= 0 then a / b else -((b - 1 - a) / b) in
  let days = fdiv s 86400 in
  let secs = s - (days * 86400) in
  let z = days + 719468 in
  let era = fdiv z 146097 in
  let doe = z - (era * 146097) in
  let yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365 in
  let doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100)) in
  let mp = ((5 * doy) + 2) / 153 in
  let d = doy - (((153 * mp) + 2) / 5) + 1 in
  let m = if mp < 10 then mp + 3 else mp - 9 in
  let y = yoe + (era * 400) + if m <= 2 then 1 else 0 in
  Printf.sprintf "%04d-%02d-%02d %02d:%02d:%02d" y m d (secs / 3600) (secs mod 3600 / 60) (secs mod 60)

(* ---- the answers of the moment ---- *)

type answers = {
  version : string;
  circuit_established : bool; (* Tor is up and Tor.Client.ready *)
  consensus : (float * float * float) option; (* valid-after, fresh-until, valid-until (Unix time); None: no consensus yet *)
  socks : string; (* net/listeners/socks *)
  now : float; (* monotonic: when a partial line started *)
}

(* ---- a session ---- *)

type action = Nothing | Newnym | Quit

type event =
  | Input (* all the input is taken; a partial line may be held (see [partial_since]) *)
  | Reply of string * action (* one command answered: write this, then do that, then step again *)
  | Close (* the session ends now, nothing more is written: a line over [max_line], a byte that is not ASCII *)

type t = {
  mutable buf : Bytes.t; (* bound: max_line bytes, grown by doubling; held while a line is partial *)
  mutable len : int;
  mutable since : float; (* when the partial line's first byte came; nan when none *)
  mutable over : bool; (* closed: nothing more is read or answered *)
  mutable commands : int; (* lines answered *)
  mutable filtered : int; (* of them, 510s *)
}

let create () = { buf = Bytes.create 128; len = 0; since = Float.nan; over = false; commands = 0; filtered = 0 }
let partial_since t = if t.len > 0 && not t.over then Some t.since else None
let commands t = t.commands
let filtered_count t = t.filtered
let buffered t = Bytes.length t.buf

(* Python's whitespace on ASCII (\s, str.isspace, str.split): 0x09-0x0D,
   0x1C-0x1F and space *)
let is_ws c = (c >= '\t' && c <= '\r') || (c >= '\028' && c <= ' ')

(* SETEVENTS: the profile's events, every one suppressed (never sent) *)
let events = [ "STREAM"; "SIGNAL"; "CONF_CHANGED"; "STATUS_SERVER"; "CIRC" ]

let split_ws s =
  let n = String.length s in
  let rec go i acc =
    if i >= n then List.rev acc
    else if is_ws s.[i] then go (i + 1) acc
    else
      let j = ref i in
      while !j < n && not (is_ws s.[!j]) do incr j done;
      go !j (String.sub s i (!j - i) :: acc)
  in
  go 0 []

let getinfo a arg =
  match arg with
  | "status/circuit-established" -> Some (info arg (if a.circuit_established then "1" else "0"))
  | "version" -> Some (info arg a.version)
  | "net/listeners/socks" -> Some (info arg a.socks)
  | "consensus/valid-after" | "consensus/fresh-until" | "consensus/valid-until" -> (
      match a.consensus with
      | None -> Some no_consensus
      | Some (va, fu, vu) ->
          Some (info arg (iso_time (match arg with "consensus/valid-after" -> va | "consensus/fresh-until" -> fu | _ -> vu))))
  | _ -> None

(* One complete line (without its LF): None to skip it, as og does with a
   whitespace-only line (og:585) and one its regex does not match
   (og:588-597); else the reply. The regex
   {|(\S+)(\s*)([^\r\n]*)\r?\n$|} matches exactly when, after the command word
   and the whitespace that follows it, no CR is left but one at the very
   end; the argument is what is left without that CR. *)
let answer a line =
  let n = String.length line in
  if String.for_all is_ws line || is_ws line.[0] then None
  else
    let c = ref 0 in
    while !c < n && not (is_ws line.[!c]) do incr c done;
    let r = ref !c in
    while !r < n && is_ws line.[!r] do incr r done;
    (* og hands SIGNAL, GETINFO and GETCONF on to C tor, whose whitespace
       (TOR_ISSPACE: 0x09-0x0D, space) lacks Python's 0x1C-0x1F: with one
       of those between the command and its argument, C answers an error
       that quotes the line (510 Unrecognized command, 552 Unrecognized
       key); we answer og's 510 *)
    let c_sep = ref true in
    for i = !c to !r - 1 do if line.[i] >= '\028' && line.[i] <= '\031' then c_sep := false done;
    let rest = String.sub line !r (n - !r) in
    let k = String.length rest in
    match String.index_opt rest '\r' with
    | Some i when i <> k - 1 -> None
    | cr ->
        let arg = if cr = None then rest else String.sub rest 0 (k - 1) in
        let cmd = String.uppercase_ascii (String.sub line 0 !c) in
        Some
          (match cmd with
          | "PROTOCOLINFO" -> (protocolinfo a.version, Nothing) (* og:605-613 *)
          | "AUTHENTICATE" | "TAKEOWNERSHIP" | "RESETCONF" -> (ok, Nothing) (* og:615-629 *)
          | "QUIT" -> (closing, Quit)
          | "SETEVENTS" ->
              (* og:635-645 *)
              if List.for_all (fun e -> List.mem (String.uppercase_ascii e) events) (split_ws arg) then (ok, Nothing)
              else (filtered, Nothing)
          | ("SIGNAL" | "GETINFO" | "GETCONF") when not !c_sep -> (filtered, Nothing)
          | "SIGNAL" -> if arg = "NEWNYM" then (ok, Newnym) else (filtered, Nothing)
          | "GETINFO" -> (match getinfo a arg with Some r -> (r, Nothing) | None -> (filtered, Nothing))
          | "GETCONF" ->
              (* the profile's confs: GETCONF of the key, in any case (og:787-827) *)
              if String.lowercase_ascii arg = "__owningcontrollerprocess" then (owning, Nothing) else (filtered, Nothing)
          | _ -> (filtered, Nothing))

let take t s pos n =
  let need = t.len + n in
  if need > Bytes.length t.buf then begin
    (* bound: max_line bytes (step closes the session before a line is longer) *)
    let b = Bytes.create (min max_line (max need (2 * Bytes.length t.buf))) in
    Bytes.blit t.buf 0 b 0 t.len;
    t.buf <- b
  end;
  Bytes.blit_string s pos t.buf t.len n;
  t.len <- need

(* Takes [s] from [pos] on: up to and including the first line that gets a
   reply, or all of it. Returns where it stopped and what happened. Bytes
   are judged in order, so the same input cut into other chunks gives the
   same replies. *)
let rec step t a s pos =
  let n = String.length s in
  if t.over then (pos, Close)
  else if pos >= n then (n, Input)
  else
    let stop = match String.index_from_opt s pos '\n' with Some i -> i | None -> n in
    let room = max_line - t.len in
    let look = min (stop - pos) (room + 1) in
    let bad = ref (-1) and i = ref pos in
    while !bad < 0 && !i < pos + look do
      if Char.code s.[!i] >= 0x80 then bad := !i;
      incr i
    done;
    if !bad >= 0 || stop - pos > room then begin
      (* og:584 (not ASCII), og:558-562 and 574-575 (too long) *)
      t.over <- true;
      t.len <- 0;
      (n, Close)
    end
    else begin
      if stop > pos then begin
        if t.len = 0 then t.since <- a.now;
        take t s pos (stop - pos)
      end;
      if stop >= n then (n, Input)
      else begin
        let line = Bytes.sub_string t.buf 0 t.len in
        t.len <- 0;
        t.since <- Float.nan;
        (* a long line's buffer goes once the line is done *)
        if Bytes.length t.buf > 1024 then t.buf <- Bytes.create 128;
        match answer a line with
        | None -> step t a s (stop + 1)
        | Some (reply, eff) ->
            t.commands <- t.commands + 1;
            if reply == filtered then t.filtered <- t.filtered + 1;
            if eff = Quit then t.over <- true;
            (stop + 1, Reply (reply, eff))
      end
    end

(* ---- session caps ---- *)

type 'k admission = Admit | Evict of 'k | Refuse of string

(* A new session from [client], with [sessions] held now as (client, last
   used, handle). A client at its own cap is refused. Under the total cap
   it gets in. At the total cap the client holding the most sessions (on a
   tie, the one whose least recently used session is the oldest) loses that
   session, if it holds more than its fair share: the total over the
   number of clients holding sessions, the newcomer counted. Otherwise the
   newcomer is refused. So a client whose sessions, the new one included,
   stay within the fair share is never refused because of others: the
   others then hold more than theirs. With more clients than [total], every
   holder is over its share, and a newcomer takes an idle session from one
   of the largest holders. *)
let admit ?(per_client = max_sessions_per_client) ?(total = max_sessions) ~sessions ~client () =
  let count c = List.length (List.filter (fun (c', _, _) -> c' = c) sessions) in
  if count client >= per_client then Refuse "this client's sessions are at their cap"
  else if List.length sessions < total then Admit
  else
    let clients = List.sort_uniq compare (client :: List.map (fun (c, _, _) -> c) sessions) in
    let n = List.length clients in
    (* a client's least recently used session *)
    let lru c =
      List.fold_left
        (fun acc (c', used, k) -> if c' <> c then acc else match acc with Some (u, _) when u <= used -> acc | _ -> Some (used, k))
        None sessions
    in
    let holders = List.filter_map (fun c -> Option.map (fun (u, k) -> (count c, u, c, k)) (lru c)) clients in
    (* the most sessions first; on a tie the oldest least recently used one *)
    match List.sort (fun (n1, u1, c1, _) (n2, u2, c2, _) -> compare (n2, u1, c1) (n1, u2, c2)) holders with
    | (k, _, _, victim) :: _ when k * n > total -> Evict victim
    | _ -> Refuse "the session table is full and no client holds more than its share"

(* ---- NEWNYM, per client, as C tor's do_signewnym (mainloop.c:1324-1345) ---- *)

module Newnym = struct
  type t = { mutable epoch : int; mutable last : float; mutable pending : bool }

  let create () = { epoch = 0; last = Float.neg_infinity; pending = false }

  (* A SIGNAL NEWNYM at [now]: applied (the epoch moves), or deferred until
   [newnym_interval] after the last one (then the caller arms one timer to
     [fire]), or folded into the one already deferred. *)
  let request t ~now =
    if t.last +. newnym_interval > now then
      if t.pending then `Pending
      else begin
        t.pending <- true;
        `Defer (t.last +. newnym_interval -. now)
      end
    else begin
      t.epoch <- t.epoch + 1;
      t.last <- now;
      `Applied
    end

  (* the deferred one is due *)
  let fire t ~now =
    if t.pending then begin
      t.pending <- false;
      t.epoch <- t.epoch + 1;
      t.last <- now
    end
end
