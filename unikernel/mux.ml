(* The server side of qtb's stream multiplexing (service qtb.SocksMux,
   protocol version 1): many connections over the one pair of pipes that a
   qrexec call is. The browser's side is qtb-socks. Nothing in here knows
   about Xen, SOCKS or Tor: tested by unix/regress and unix/muxtest.py.

   Each side sends the greeting, then frames, little-endian:

     u32 stream | u8 type | u8 flags (0) | u16 length | payload

     1 OPEN    from the caller only, no payload; ids are not 0 and go up
     2 DATA    at most 16384 bytes
     3 EOF     the sender has no more data on this stream
     4 RESET   the stream is over, both ways
     5 WINDOW  u32: so many more bytes may be sent

   Each side may have [window] bytes on a stream that the other has not
   given back with WINDOW. A frame for a stream that is over is ignored
   (it may have been on its way); any other violation ends the call. *)

open Lwt.Syntax

let src = Logs.Src.create "mux" ~doc:"SOCKS streams over qrexec"

module Log = (val Logs.src_log src : Logs.LOG)

let greeting = "QTBMUX1\n"
let window = 262144
let credit_step = window / 4 (* credit goes back in steps of this *)
let max_payload = 16384
let max_streams = 256 (* per call; the browser's side opens at most 240 *)
let greeting_timeout = 10.
let linger = 60. (* a stream we have ended waits this long for the caller to end it too *)

(* Frames waiting for a caller that does not take them: writers of data
   wait above [out_data], and no more input is read above [out_max] (every
   frame we read can cost one or two small ones). *)
let out_data = 128 lsl 10
let out_max = 256 lsl 10

(* What callers sent and Tor has not taken yet, for all calls of one qube.
   A caller may send a whole window on each of its streams without asking,
   which would be 64 MB, so above this no more is read from a call that
   holds more than [held_floor] of it: all its streams wait. When nothing
   of that call moves for [stall_timeout], its stream that holds most is
   reset, so an upload that an exit does not take cannot stop a browser for
   good. A call that holds [held_floor] or less is always read: what the
   other calls of its qube hold neither stops it nor costs it a stream. So
   a qube holds [held_max], and for each of its calls [held_floor] and what
   one read brings, at most. *)
let held_max = 2 lsl 20
let held_floor = 8 lsl 10
let stall_timeout = 30.

(* What all calls hold beside their streams' uploads: frames on their way to
   the callers, and the piece of a frame each call has read so far. Past
   [out_total] (Term: an eighth of the clients' stack budget) data waits,
   past twice that input does; but never for a call that has nothing on its
   way, so callers that take nothing slow the others down and no more. *)
type pool = {
  mutable beside : int;
  mutable out_total : unit -> int;
  mutable took : int -> unit; (* told of every upload's bytes, once they are held (Term.wrote) *)
  room : unit Lwt_condition.t; (* something was taken, from any call *)
}

let new_pool () = { beside = 0; out_total = (fun () -> 704 lsl 10); took = ignore; room = Lwt_condition.create () }

type frame = Open | Data | Eof | Reset | Window

exception Violation of string

let violation fmt = Printf.ksprintf (fun s -> raise (Violation s)) fmt

type stream = {
  id : int;
  full : string Queue.t; (* from the caller, for our reader *)
  tail : Buffer.t; (* the newest of it: small frames are collected here *)
  mutable taken : int; (* what our reader took last, and may still be busy with *)
  mutable held : int; (* bytes in [full] and [tail], and [taken] *)
  mutable rwin : int; (* what the caller may still send *)
  mutable credit : int; (* taken by our reader, not given back yet *)
  mutable swin : int; (* what we may still send *)
  mutable peer_eof : bool;
  mutable our_eof : bool;
  mutable over : bool;
  changed : unit Lwt_condition.t;
  gone : unit Lwt.t;
  gone_u : unit Lwt.u;
}

(* the calls of one qube *)
type share = { mutable calls : int; mutable bytes : int; pool : pool }

let new_share pool = { calls = 0; bytes = 0; pool }

type t = {
  streams : (int, stream) Hashtbl.t;
  mutable last_id : int;
  out : Buffer.t; (* frames on their way to the caller *)
  out_new : unit Lwt_condition.t;
  mutable queued : int; (* bytes in [out], and those being written *)
  mutable partial : int; (* of a frame that is not whole yet *)
  mutable ended : bool;
  mutable t_held : int; (* the sum of the streams' [held] *)
  mutable taken_total : int; (* bytes our readers have finished with, ever *)
  share : share;
  sleep : float -> unit Lwt.t;
}

let code = function Open -> 1 | Data -> 2 | Eof -> 3 | Reset -> 4 | Window -> 5

(* [n] bytes more (or less) on their way to the caller; nothing once the
   call has ended: serve has given all back then *)
let queue t n =
  if not t.ended then begin
    t.queued <- t.queued + n;
    t.share.pool.beside <- t.share.pool.beside + n
  end

let pool_full t times = t.queued > 0 && t.share.pool.beside >= times * t.share.pool.out_total ()

(* bounds: [out] is one per call (Term.max_calls). Data is not added above
   out_data or the pool's out_total (write), and above out_max or twice that no more input is read (wait_room),
   each frame of which costs at most a RESET or a WINDOW; writer empties it *)
let push t id kind payload =
  if not t.ended then begin
    Buffer.add_int32_le t.out (Int32.of_int id);
    Buffer.add_uint8 t.out (code kind);
    Buffer.add_uint8 t.out 0;
    Buffer.add_uint16_le t.out (String.length payload);
    Buffer.add_string t.out payload;
    queue t (8 + String.length payload);
    Lwt_condition.broadcast t.out_new ()
  end

let u32 n =
  let b = Bytes.create 4 in
  Bytes.set_int32_le b 0 (Int32.of_int n);
  Bytes.unsafe_to_string b

(* [n] bytes more (or less) are held for [s] *)
let hold t s n =
  s.held <- s.held + n;
  t.t_held <- t.t_held + n;
  t.share.bytes <- t.share.bytes + n;
  if n < 0 then Lwt_condition.broadcast t.share.pool.room ()

(* The stream is over: its id is forgotten and what it holds is dropped. *)
let retire t s =
  if not s.over then begin
    s.over <- true;
    Hashtbl.remove t.streams s.id;
    Queue.clear s.full;
    Buffer.reset s.tail;
    s.taken <- 0;
    hold t s (-s.held);
    Lwt_condition.broadcast s.changed ();
    Lwt.wakeup_later s.gone_u ()
  end

let reset t s = if not s.over then (push t s.id Reset ""; retire t s)

(* Our reader has finished with what it took before: only now is it
   forgotten, and credit given back for it. *)
let release_taken t s =
  let n = s.taken in
  if n > 0 then begin
    s.taken <- 0;
    hold t s (-n);
    t.taken_total <- t.taken_total + n;
    s.credit <- s.credit + n;
    if s.credit >= credit_step && not s.peer_eof then begin
      push t s.id Window (u32 s.credit);
      s.rwin <- s.rwin + s.credit;
      s.credit <- 0
    end
  end

(* bounds: one wait per stream (its one reader); retire and every frame for the stream end it *)
let read t s =
  release_taken t s;
  let rec next () =
    if s.over || s.our_eof then Lwt.return_none
    else
      let d =
        match Queue.take_opt s.full with
        | Some d -> d
        | None ->
            let d = Buffer.contents s.tail in
            Buffer.reset s.tail;
            d
      in
      if d <> "" then (s.taken <- String.length d; Lwt.return_some d)
      else if s.peer_eof then Lwt.return_none
      else let* () = Lwt_condition.wait s.changed in next ()
  in
  next ()

(* bounds: one wait per stream (its one writer); credit, room or retire ends it *)
let write t s d =
  let n = String.length d in
  let rec go o =
    if s.over || s.our_eof then Lwt.fail Conn.Gone
    else if o >= n then Lwt.return_unit
    else if s.swin = 0 then let* () = Lwt_condition.wait s.changed in go o
    else if Buffer.length t.out >= out_data || pool_full t 1 then
      let* () = Lwt.pick [ Lwt_condition.wait t.share.pool.room; Lwt_condition.wait s.changed ] in
      go o
    else begin
      let k = min (n - o) (min s.swin max_payload) in
      s.swin <- s.swin - k;
      push t s.id Data (String.sub d o k);
      go (o + k)
    end
  in
  go 0

let close t s =
  if not (s.over || s.our_eof) then begin
    s.our_eof <- true;
    push t s.id Eof "";
    if s.peer_eof then retire t s
    else begin
      (* nobody reads any more: what comes until the caller's EOF is dropped *)
      Queue.clear s.full;
      Buffer.reset s.tail;
      s.taken <- 0;
      hold t s (-s.held);
      Lwt_condition.broadcast s.changed ();
      (* bound: one per stream, only once (our_eof), for [linger] at most; retire ends it *)
      Lwt.async (fun () ->
          let* () = Lwt.pick [ t.sleep linger; Lwt.protected s.gone ] in
          reset t s;
          Lwt.return_unit)
    end
  end;
  Lwt.return_unit

let conn t s =
  { Conn.read = (fun () -> read t s); write = write t s; close = (fun () -> close t s); abort = (fun () -> reset t s);
    gone = s.gone; held = (fun () -> s.held); unacked = (fun () -> 0) }

(* ---- what the caller sends ---- *)

(* bounds: max_streams a call, past which the stream is refused with a RESET;
   removed by retire, for every stream when the call ends *)
let open_stream t id ~on_stream =
  if id = 0 || id <= t.last_id then violation "OPEN with id %d after %d" id t.last_id;
  t.last_id <- id;
  if Hashtbl.length t.streams >= max_streams then push t id Reset ""
  else begin
    let gone, gone_u = Lwt.wait () in
    let s =
      { id; full = Queue.create (); tail = Buffer.create 1; taken = 0; held = 0; rwin = window; credit = 0; swin = window;
        peer_eof = false; our_eof = false; over = false; changed = Lwt_condition.create (); gone; gone_u }
    in
    Hashtbl.replace t.streams id s;
    Lwt.async (fun () ->
        Lwt.catch (fun () -> on_stream (conn t s)) (fun e ->
            Log.debug (fun f -> f "stream %d: %s" id (Printexc.to_string e));
            reset t s;
            Lwt.return_unit))
  end

(* bounds: the stream's window (rwin; more ends the call), and with all calls of
   the qube held_max, and held_floor and one read each (wait_room); emptied by read, retire, close *)
let on_data t s payload =
  let n = String.length payload in
  if s.peer_eof then violation "DATA after EOF on stream %d" s.id;
  if n > s.rwin then violation "DATA beyond the window on stream %d" s.id;
  s.rwin <- s.rwin - n;
  if n > 0 && not s.our_eof then begin
    hold t s n;
    Buffer.add_string s.tail payload;
    if Buffer.length s.tail >= max_payload then begin
      Queue.push (Buffer.contents s.tail) s.full;
      Buffer.reset s.tail
    end;
    Lwt_condition.broadcast s.changed ();
    (* last: it may reset this very stream (Term.shed_stack) *)
    t.share.pool.took n
  end

let on_frame t id kind payload ~on_stream =
  match kind with
  | Open -> open_stream t id ~on_stream
  | _ when id = 0 || id > t.last_id -> violation "frame for stream %d, which was never opened" id
  | _ -> (
      match Hashtbl.find_opt t.streams id with
      | None -> () (* over: the frame was on its way *)
      | Some s -> (
          match kind with
          | Open -> ()
          | Data -> on_data t s payload
          | Eof ->
              if s.peer_eof then violation "second EOF on stream %d" id;
              s.peer_eof <- true;
              if s.our_eof then retire t s else Lwt_condition.broadcast s.changed ()
          | Reset -> retire t s
          | Window ->
              let credit = Int32.to_int (String.get_int32_le payload 0) land 0xFFFFFFFF in
              if credit > window - s.swin then violation "credit for more than was sent on stream %d" id;
              s.swin <- s.swin + credit;
              Lwt_condition.broadcast s.changed ()))

(* Handles the whole frames at the start of [buf]; what is left of it. *)
let parse t buf ~on_stream =
  let len = String.length buf in
  let rec go o =
    if len - o < 8 then o
    else begin
      let id = Int32.to_int (String.get_int32_le buf o) land 0xFFFFFFFF in
      let n = String.get_uint16_le buf (o + 6) in
      let kind =
        match String.get_uint8 buf (o + 4) with
        | 1 when n = 0 -> Open
        | 2 when n <= max_payload -> Data
        | 3 when n = 0 -> Eof
        | 4 when n = 0 -> Reset
        | 5 when n = 4 -> Window
        | c -> violation "frame of type %d with length %d" c n
      in
      if String.get_uint8 buf (o + 5) <> 0 then violation "frame with flags";
      if len - o - 8 < n then o
      else begin
        on_frame t id kind (String.sub buf (o + 8) n) ~on_stream;
        go (o + 8 + n)
      end
    end
  in
  let o = go 0 in
  String.sub buf o (len - o)

(* Until there is room for more input: see [out_max] and [held_max]. A call
   that holds no more than [held_floor] may always read, whatever the qube's
   other calls hold.
   bounds: one wait and one stall_timeout timer per call, cancelled when there is room *)
let wait_room t =
  let out_full () = Buffer.length t.out >= out_max || pool_full t 2 in
  let held_full () = t.t_held > held_floor && t.share.bytes >= held_max in
  let rec wait ~taken timer =
    if not (out_full () || held_full ()) then (Lwt.cancel timer; Lwt.return_unit)
    else
      let* () = Lwt.pick [ Lwt_condition.wait t.share.pool.room; Lwt.protected timer ] in
      if Lwt.is_sleeping timer then wait ~taken timer
      else begin
        if held_full () && t.taken_total = taken then begin
          let most = Hashtbl.fold (fun _ s m -> match m with Some m when m.held >= s.held -> Some m | _ -> Some s) t.streams None in
          Option.iter (fun s -> Log.info (fun f -> f "stream %d reset: %d bytes that nobody takes" s.id s.held); reset t s) most
        end;
        start ()
      end
  and start () = wait ~taken:t.taken_total (t.sleep stall_timeout) in
  if out_full () || held_full () then start () else Lwt.return_unit

(* Each round lets everything else run once: while the caller has more for
   us, [read] and wait_room return at once, and frames for streams that are
   over cost it nothing, so one call could keep the only thread for good. *)
let rec reader t ~read ~on_stream buf =
  let buf = parse t buf ~on_stream in
  let left = String.length buf in
  t.share.pool.beside <- t.share.pool.beside + left - t.partial;
  t.partial <- left;
  let* () = Lwt.pause () in
  let* () = wait_room t in
  let* d = read () in
  match d with None -> Lwt.return_unit | Some d -> reader t ~read ~on_stream (buf ^ d)

(* bounds: one per call, ended with it (serve's Lwt.pick) *)
let rec writer t ~write =
  if Buffer.length t.out = 0 then let* () = Lwt_condition.wait t.out_new in writer t ~write
  else begin
    let d = Buffer.contents t.out in
    Buffer.reset t.out;
    let* () = write d in
    queue t (-String.length d);
    Lwt_condition.broadcast t.share.pool.room ();
    writer t ~write
  end

let rec greet ~read buf =
  let n = String.length greeting in
  let k = min n (String.length buf) in
  if String.sub buf 0 k <> String.sub greeting 0 k then violation "no greeting"
  else if k = n then Lwt.return_some (String.sub buf n (String.length buf - n))
  else
    let* d = read () in
    match d with None -> Lwt.return_none | Some d -> greet ~read (buf ^ d)

(* One call, until the caller ends it or breaks the protocol (Error). Each
   stream it opens goes to [on_stream] as a connection; when the call ends
   they are all gone.
   bounds: one greeting and its timer per call (Term.max_calls), and what the
   call has: see push, open_stream, on_data *)
let serve ~share ~sleep ~read ~write on_stream =
  let t =
    { streams = Hashtbl.create 16; last_id = 0; out = Buffer.create 256; out_new = Lwt_condition.create (); queued = 0; partial = 0; ended = false;
      t_held = 0; taken_total = 0; share; sleep }
  in
  Buffer.add_string t.out greeting;
  queue t (String.length greeting);
  let input () =
    let* rest =
      Lwt.pick
        [ Lwt.catch (fun () -> greet ~read "") Lwt.fail; (let* () = sleep greeting_timeout in Lwt.fail (Violation "no greeting in time")) ]
    in
    match rest with None -> Lwt.return_unit | Some rest -> reader t ~read ~on_stream rest
  in
  Lwt.finalize
    (fun () ->
      Lwt.catch
        (fun () -> let* () = Lwt.pick [ input (); writer t ~write ] in Lwt.return (Ok ()))
        (fun e -> Lwt.return (Error (match e with Violation why -> why | e -> Printexc.to_string e))))
    (fun () ->
      queue t (-t.queued);
      t.share.pool.beside <- t.share.pool.beside - t.partial;
      t.partial <- 0;
      t.ended <- true;
      List.iter (retire t) (Hashtbl.fold (fun _ s l -> s :: l) t.streams []);
      Lwt_condition.broadcast share.pool.room ();
      Lwt.return_unit)
