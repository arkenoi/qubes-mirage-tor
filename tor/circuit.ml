(* Circuits and streams (tor-spec: create-created-cells, relay-cells,
   flow-control, opening-streams, closing-streams, remote-hostname-lookup).
   Legacy (fixed-window) flow control with authenticated v1 SENDMEs. *)

open Lwt.Syntax
module R = Cell.Relay

let src = Logs.Src.create "tor.circuit" ~doc:"Tor circuits"

module Log = (val Logs.src_log src : Logs.LOG)

exception Circuit_closed of string
exception Stream_error of string

let circ_window = 1000
let circ_increment = 100
let stream_window = 500
let stream_increment = 50

type kind = [ `Connect | `Dir | `Resolve ]

type stream = {
  sid : int;
  uid : int; (* unique over all circuits, for [backlog] *)
  circ : t;
  kind : kind;
  data : string Queue.t;
  cond : unit Lwt_condition.t; (* data arrived / state changed / window opened *)
  mutable deliver : int;
  mutable sendmes : int; (* stream SENDMEs spawned and not yet encoded (see [read]) *)
  mutable package : int;
  mutable state : [ `Opening | `Open | `Eof of string | `Failed of string ];
  mutable reply : string option; (* CONNECTED / RESOLVED body *)
  mutable queued : int; (* bytes in [data], each cell's overhead included (cell_overhead) *)
  mutable since : float; (* when its reader last took data, or data began to wait *)
  mutable on_done : (unit -> unit) option; (* run once, when the stream is closed or read to its end *)
  owner : string; (* the client it is for, "" if none was named: see [queued_by] *)
}

and t = {
  net : Io.net;
  chan : Channel.t;
  id : int32;
  mutable layers : Crypto.layer array;
  (* One-shot waiters: a CREATED or EXTENDED2 is accepted only while one is
     pending (and EXTENDED2 only from the hop that was asked); anything else
     is dropped or kills the circuit, so nothing queues up. *)
  mutable handshake : Cell.t Lwt.u option;
  mutable extending : (int * R.msg Lwt.u) option;
  (* an onion-service reply awaited: the commands accepted, from which hop *)
  mutable control : (int list * int * R.msg Lwt.u) option;
  streams : (int, stream) Hashtbl.t;
  mutable dead : string option;
  mutable cdeliver : int;
  mutable csendmes : int; (* circuit SENDMEs spawned and not yet encoded (see [on_relay]) *)
  mutable unknown_left : int; (* DATA cells to streams not open here still taken (see [forget]) *)
  mutable late_left : int; (* the same for other cells *)
  mutable cpackage : int;
  ccond : unit Lwt_condition.t;
  sent_digests : string Queue.t;
  mutable data_sent : int; (* DATA cells sent; every 100th one's digest is kept *)
  mutable early_left : int;
  mutable next_sid : int;
  created_at : float;
  name : string;
  mutable on_dead : unit -> unit; (* run once, when the circuit is closed for whatever reason *)
}

let hops t = Array.length t.layers
let alive t = t.dead = None && Channel.alive t.chan

(* ---- What streams hold for their readers ----

   A stream may hold up to 500 cells (its window) for a reader that does
   not take them, also after its END. All streams together may hold
   [max_queued] bytes; above that, the streams whose readers have waited
   longest without taking anything are dropped, as C tor's OOM handler
   drops the circuits with the oldest queued cells. *)
let max_queued = ref (8 lsl 20)
let queued_total = ref 0

(* What a cell held for a reader costs beside its payload: the string's
   header and padding (about 16 bytes) and its queue cell (32): charged
   with it, so that 500 cells of one byte count 24 KB, not 500 bytes *)
let cell_overhead = 48

(* A named client (Client.connect's owner, a qube) holds at most a
   [client_share]th of [max_queued] before it gives first: past the total,
   the streams of a client over its share are dropped before anyone else's.
   Client's shares of streams and circuits use the same divisor. *)
let client_share = 2
let queued_by : (string, int) Hashtbl.t = Hashtbl.create 7 (* bytes queued per named owner *)

let owner_add s n =
  if s.owner <> "" then begin
    let v = n + Option.value ~default:0 (Hashtbl.find_opt queued_by s.owner) in
    (* bound: one entry per owner (a client) with data queued, removed at 0; the bytes are max_queued in all *)
    if v <= 0 then Hashtbl.remove queued_by s.owner else Hashtbl.replace queued_by s.owner v
  end
let backlog : (int, stream) Hashtbl.t = Hashtbl.create 64 (* streams holding data, by uid *)
let next_uid = ref 0

(* bounds: the stream window (500 cells) a stream, and all of them [max_queued] bytes with each cell's overhead: shed_to drops the longest-stalled reader's stream *)
let queue_push s d now =
  if s.queued = 0 then (s.since <- now; Hashtbl.replace backlog s.uid s);
  let n = String.length d + cell_overhead in
  Queue.push d s.data;
  s.queued <- s.queued + n;
  owner_add s n;
  queued_total := !queued_total + n

let queue_take s now =
  match Queue.take_opt s.data with
  | None -> None
  | Some d ->
      let n = String.length d + cell_overhead in
      s.queued <- s.queued - n;
      owner_add s (- n);
      queued_total := !queued_total - n;
      if s.queued = 0 then Hashtbl.remove backlog s.uid else s.since <- now;
      Some d

let queue_clear s =
  queued_total := !queued_total - s.queued;
  owner_add s (- s.queued);
  s.queued <- 0;
  Queue.clear s.data;
  Hashtbl.remove backlog s.uid

(* the stream's holder is done with it: give back what it holds *)
let release s = match s.on_done with Some f -> s.on_done <- None; f () | None -> ()

(* Mark dead, fail the streams, wake every waiter. Unless the circuit died
   because of the other side (DESTROY, TRUNCATED, channel closed), tell the
   guard with a DESTROY; origin circuits give no reason (NONE). *)
let kill ?(destroy = true) t reason =
  if t.dead = None then begin
    t.dead <- Some reason;
    Log.info (fun m -> m "%s: circuit closed: %s" t.name reason);
    Channel.unregister t.chan t.id;
    Hashtbl.iter (fun _ s ->
        (match s.state with `Opening | `Open -> s.state <- `Failed reason | _ -> ());
        Lwt_condition.broadcast s.cond ()) t.streams;
    Lwt_condition.broadcast t.ccond ();
    (match t.handshake with Some u -> t.handshake <- None; Lwt.wakeup_later_exn u (Circuit_closed reason) | None -> ());
    (match t.extending with Some (_, u) -> t.extending <- None; Lwt.wakeup_later_exn u (Circuit_closed reason) | None -> ());
    (match t.control with Some (_, _, u) -> t.control <- None; Lwt.wakeup_later_exn u (Circuit_closed reason) | None -> ());
    if destroy && Channel.alive t.chan then
      (* bound: one DESTROY per circuit: kill runs once (t.dead is set first) *)
      Lwt.async (fun () ->
          Lwt.catch (fun () -> Channel.send t.chan { Cell.circ = t.id; cmd = Cell.destroy; body = "\000" })
            (fun _ -> Lwt.return_unit));
    let f = t.on_dead in
    t.on_dead <- ignore;
    f ()
  end

(* [sent] is set once the cell is encoded and on its way (under the
   channel's write lock); a caller cancelled before that sent nothing. *)
let shed_hook = ref (fun () -> ())

(* [on_encode]: run as the cell is encoded (a SENDME's credit, see
   [on_relay] and [read]) *)
let send_relay ?(early = false) ?sent ?(on_encode = ignore) t ~hop (msg : R.msg) =
  match t.dead with
  | Some r -> Lwt.fail (Circuit_closed r)
  | None ->
      Channel.send_with t.chan (fun () ->
          Option.iter (fun r -> r := true) sent;
          on_encode ();
          let plain = R.encode_plain msg in
          let body, digest = Crypto.seal t.layers hop plain in
          if msg.rcmd = R.data then begin
            (* the exit answers every 100th DATA cell with a SENDME carrying
               that cell's digest; cells leave in this order *)
            t.data_sent <- t.data_sent + 1;
            (* bound: one digest per 100 DATA cells sent; the package window (1,000 cells) keeps at most 10 waiting, and each SENDME takes one *)
            if t.data_sent mod circ_increment = 0 then Queue.push digest t.sent_digests
          end;
          let cmd = if early && t.early_left > 0 then (t.early_left <- t.early_left - 1; Cell.relay_early) else Cell.relay in
          { Cell.circ = t.id; cmd; body })

let last t = hops t - 1

let destroy t =
  if alive t then kill t "closed by us";
  Lwt.return_unit

let end_stream t s reason =
  Hashtbl.remove t.streams s.sid;
  (* a writer may be waiting for the circuit window *)
  Lwt_condition.broadcast t.ccond ();
  ignore reason

(* We end a stream the exit has not ended: what it may still send on it
   (the rest of its window, and what each SENDME on its way allows) is
   owed, and taken as DATA to a stream that is not open (see on_relay).
   Besides DATA: its answer and its END, and a SENDME for each 50 of our
   cells it has not acknowledged. *)
let forget t s =
  t.unknown_left <- t.unknown_left + max 0 s.deliver + (stream_increment * s.sendmes);
  t.late_left <- t.late_left + 2 + ((stream_window - s.package) / stream_increment)

(* The END we send to an exit, whatever our reason (done, a timeout, a
   stalled reader): MISC, as C tor's client sends on every client circuit
   (connection_edge_end: "don't send the server an informative reason
   code"). Every circuit here is a client circuit. *)
let end_reason_misc = "\001"

let send_end t s =
  Lwt.catch
    (fun () -> send_relay t ~hop:(last t) { R.rcmd = R.end_; stream = s.sid; data = end_reason_misc })
    (fun _ -> Lwt.return_unit)

(* Drop a stream whose reader stalled: its data goes, its reader gets an
   error (and resets its client), the exit gets an END (MISC). *)
let drop s why =
  let t = s.circ in
  queue_clear s;
  (match s.state with
   | `Open | `Opening | `Eof _ -> s.state <- `Failed why
   | `Failed _ -> ());
  if Hashtbl.mem t.streams s.sid then begin
    Hashtbl.remove t.streams s.sid;
    forget t s;
    (* bound: one END per stream, sent once (the stream just left t.streams); ends when the cell is written or the channel's 60 s write deadline fails it *)
    if alive t then Lwt.async (fun () -> send_end t s)
  end;
  Lwt_condition.broadcast s.cond ();
  Lwt_condition.broadcast t.ccond ()

(* Bring the total down to [target] bytes, dropping the streams whose
   readers have waited longest: those of the owner holding the most, while
   it holds more than its share; then anyone's. *)
let shed_to target =
  let share = !max_queued / client_share in
  let rec go () =
    if !queued_total > target then
      let hog = Hashtbl.fold (fun o n acc -> match acc with Some (_, m) when m >= n -> acc | _ -> Some (o, n)) queued_by None in
      let first = match hog with Some (o, n) when n > share -> (fun s -> s.owner = o) | _ -> fun _ -> true in
      let oldest =
        Hashtbl.fold (fun _ s acc -> if not (first s) then acc else match acc with Some v when v.since <= s.since -> acc | _ -> Some s)
          backlog None
      in
      match oldest with
      | Some s ->
          Log.warn (fun m -> m "%s: stream dropped: its reader stalled the longest (%d KB queued in all)" s.circ.name (!queued_total / 1024));
          drop s "dropped: memory for queued data is full";
          go ()
      | None -> ()
  in
  go ()

let () = shed_hook := fun () -> shed_to (!max_queued * 9 / 10)

(* Incoming relay message for stream [s] *)
let stream_msg t s (m : R.msg) =
  if m.rcmd = R.data && s.kind = `Resolve then
    (* a RESOLVE stream never opens. C tor drops the cell; no exit sends one
       of its own accord (see on_relay) *)
    kill t "DATA on a RESOLVE stream"
  else if m.rcmd = R.data then begin
    s.deliver <- s.deliver - 1;
    if s.deliver < 0 then kill t "stream deliver window violated"
    else begin
      queue_push s m.data (t.net.Io.now ());
      if !queued_total > !max_queued then !shed_hook ()
    end
  end
  else if m.rcmd = R.connected then begin
    match s.kind, s.state with
    | (`Connect | `Dir), `Opening -> s.reply <- Some m.data; s.state <- `Open
    | _ ->
        (* CONNECTED on a RESOLVE, or twice: the stream is unusable *)
        s.state <- `Failed "unexpected CONNECTED";
        end_stream t s "unexpected CONNECTED"
  end
  else if m.rcmd = R.resolved then begin
    if s.kind = `Resolve then (s.reply <- Some m.data; s.state <- `Eof "resolved")
    else s.state <- `Failed "unexpected RESOLVED";
    (* the exit may end the stream it has answered *)
    t.late_left <- t.late_left + 1;
    end_stream t s "resolved"
  end
  else if m.rcmd = R.end_ then begin
    let reason = if String.length m.data > 0 then R.end_reason_to_string (Wire.u8 m.data 0) else "MISC" in
    (match s.state with
     (* bound: a short string: a fixed END reason name *)
     | `Opening -> s.state <- `Failed ("END " ^ reason)
     | _ -> s.state <- `Eof reason);
    end_stream t s reason
  end
  else if m.rcmd = R.sendme then begin
    if s.package + stream_increment > stream_window then kill t "stream package window overflow"
    else s.package <- s.package + stream_increment
  end
  else kill t (Printf.sprintf "relay command %d on a stream" m.rcmd);
  Lwt_condition.broadcast s.cond ()

(* A circuit-level SENDME must come from the last hop and be version 1,
   carrying the digest of the cell it acknowledges (the network requires v1:
   consensus parameter sendme_accept_min_version=1). *)
let circuit_sendme t ~hop (m : R.msg) =
  if hop <> last t then kill t "SENDME from an unexpected hop"
  else
    match Queue.take_opt t.sent_digests with
    | None -> kill t "SENDME with nothing to acknowledge"
    | Some d ->
        if String.length m.data < 23 || Wire.u8 m.data 0 <> 1 || Wire.u16 m.data 1 <> 20
           || not (Crypto.ct_equal d (String.sub m.data 3 20))
        then kill t "SENDME not authenticated"
        else if t.cpackage + circ_increment > circ_window then kill t "circuit package window overflow"
        else begin
          Log.debug (fun f -> f "%s: circuit SENDME accepted" t.name);
          t.cpackage <- t.cpackage + circ_increment;
          Lwt_condition.broadcast t.ccond ()
        end

(* Every cell of a circuit is one we asked for or its protocol owes us; any
   other closes it. C tor drops many of them and goes on, padding (DROP)
   among them, so that a relay could mark a circuit with cells which its
   user never notices, and a relay at the other end recognise it by them.
   We negotiate no padding: nobody has a reason to send it to us. *)
let on_relay t body =
  match Crypto.unseal t.layers body with
  | None -> kill t "unrecognised relay cell"
  | Some (hop, plain, digest) -> (
      match R.decode_plain plain with
      | Error e -> kill t e
      | Ok m ->
          if m.rcmd = R.data && hop = last t then begin
            (* The window is credited when the SENDME is encoded, not when
               it is spawned: an exit that sends past it (1000 cells we
               have not acknowledged) is caught here, and a guard that
               reads our cells slowly holds at most [owed] SENDMEs (10)
               of a circuit, not one per 100 cells for ever. A SENDME is
               spawned for each 100th cell (owed goes up by one), with that
               cell's digest. *)
            t.cdeliver <- t.cdeliver - 1;
            if t.cdeliver < 0 then kill t "circuit deliver window violated"
            else
              let owed = (circ_window - t.cdeliver) / circ_increment in
              if t.csendmes < owed then begin
                t.csendmes <- t.csendmes + 1;
                (* authenticated SENDME v1: VERSION=1, DATA_LEN=20, DIGEST *)
                let data = "\001" ^ Wire.be16 20 ^ digest in
                let sent = ref false in
                let on_encode () = t.csendmes <- t.csendmes - 1; t.cdeliver <- t.cdeliver + circ_increment in
                (* bound: owed <= circ_window / circ_increment (10) pending a circuit; each ends when written, or with the channel (its 60 s write deadline) *)
                Lwt.async (fun () ->
                    Lwt.catch (fun () -> send_relay ~sent ~on_encode t ~hop { R.rcmd = R.sendme; stream = 0; data })
                      (fun _ -> if not !sent then t.csendmes <- t.csendmes - 1; Lwt.return_unit))
              end
          end;
          if t.dead <> None then ()
          else if m.stream = 0 then begin
            if m.rcmd = R.data then kill t "DATA on stream 0"
            else if m.rcmd = R.sendme then circuit_sendme t ~hop m
            else if m.rcmd = R.truncated then kill t "TRUNCATED"
            else if m.rcmd = R.extended2 then
              match t.extending with
              | Some (from, u) when from = hop -> t.extending <- None; Lwt.wakeup_later u m
              | _ -> kill t "unexpected EXTENDED2"
            else if List.mem m.rcmd R.hs_replies then
              match t.control with
              | Some (cmds, from, u) when from = hop && List.mem m.rcmd cmds -> t.control <- None; Lwt.wakeup_later u m
              | _ -> kill t (Printf.sprintf "unexpected onion-service reply (relay command %d)" m.rcmd)
            else (* DROP and commands we do not use *)
              kill t (Printf.sprintf "unexpected relay command %d" m.rcmd)
          end
          else
            match Hashtbl.find_opt t.streams m.stream with
            | Some s when hop = last t -> stream_msg t s m
            | None when hop = last t ->
                (* Late cells for a stream we ended are owed (forget), no others *)
                if m.rcmd = R.data then begin
                  t.unknown_left <- t.unknown_left - 1;
                  if t.unknown_left < 0 then kill t "DATA to streams that are not open"
                end
                else if List.mem m.rcmd [ R.end_; R.connected; R.resolved; R.sendme ] then begin
                  t.late_left <- t.late_left - 1;
                  if t.late_left < 0 then kill t "cells to streams that are not open"
                end
                else kill t (Printf.sprintf "relay command %d on a stream" m.rcmd)
            | _ -> kill t "stream message from wrong hop")

let handle t (c : Cell.t) =
  if c.cmd = Cell.relay then on_relay t c.body
  else if c.cmd = Cell.relay_early then
    (* never sent towards a client; C tor closes the circuit too *)
    kill t "inbound RELAY_EARLY"
  else if c.cmd = Cell.destroy then
    kill ~destroy:false t ("DESTROY " ^ Cell.destroy_reason_to_string (if c.body = "" then 0 else Wire.u8 c.body 0))
  else if c.cmd = Cell.created2 || c.cmd = Cell.created_fast then
    match t.handshake with
    | Some u -> t.handshake <- None; Lwt.wakeup_later u c
    | None -> kill t "unexpected CREATED"

(* Any exception while handling a cell ends this circuit only. *)
let handler t c = try handle t c with e -> kill t ("bad cell: " ^ Printexc.to_string e)

(* Not registered on its channel yet: its first handshake step does that
   (step ~first), so that whatever fails from then on kills it and nothing
   stays registered half built *)
let make net chan name =
  let t =
    { net; chan; id = Channel.alloc_circ_id chan; layers = [||]; handshake = None; extending = None; control = None;
      streams = Hashtbl.create 7; dead = None; cdeliver = circ_window; csendmes = 0; unknown_left = 0; late_left = 0; cpackage = circ_window;
      ccond = Lwt_condition.create (); sent_digests = Queue.create (); data_sent = 0; early_left = 8;
      next_sid = 1 + Wire.random_int 0xffff; created_at = net.Io.now (); name; on_dead = ignore }
  in
  t

(* A cancel (the caller's deadline) stays a cancel: made a Circuit_closed,
   it looked like one more failure to catch-alls that retry, and the work
   went on with nobody waiting for it *)
let wait_or_die t p =
  Lwt.catch
    (* bound: one 60 s timer per handshake step of this circuit *)
    (fun () -> Io.with_timeout t.net 60. p)
    (fun e ->
      match e with
      | Lwt.Canceled -> kill t "cancelled"; Lwt.fail e
      | e ->
          let r = match e with Io.Timeout -> "timeout" | Circuit_closed r -> r | e -> Printexc.to_string e in
          kill t r;
          Lwt.fail (Circuit_closed r))

let await_handshake t =
  (* bound: one handshake at a time per circuit (t.handshake, one slot); woken or failed by kill *)
  let p, u = Lwt.wait () in
  t.handshake <- Some u;
  p

(* Every reply is parsed here, so a malformed one ends the circuit through
   kill (and a DESTROY) instead of leaving it half built. *)
let finish t f =
  match (try f () with e -> Error ("bad reply: " ^ Printexc.to_string e)) with
  (* bound: one layer per hop: a path of 3 hops, plus the service's on an onion circuit *)
  | Ok layer -> t.layers <- Array.append t.layers [| layer |]; Lwt.return t
  | Error e -> kill t e; Lwt.fail (Circuit_closed e)

(* A handshake step that fails in any way, cancellation included, takes
   the circuit with it: nothing stays registered half built. The first
   step registers the circuit on its channel (a key that makes the
   handshake raise used to leave it registered, outside any step). *)
let step ?(first = false) t f =
  Lwt.catch
    (fun () ->
      if first && t.dead = None then Channel.register t.chan t.id (handler t);
      f ())
    (fun e ->
      kill t (match e with Circuit_closed r -> r | Lwt.Canceled -> "cancelled" | e -> Printexc.to_string e);
      Lwt.fail e)

(* One-hop circuit without public-key crypto; only for directory fetches. *)
let create_fast net chan =
  let t = make net chan (chan.Channel.name ^ "/fast") in
  let x = Crypto.Fast.client () in
  let reply = await_handshake t in
  step ~first:true t (fun () ->
      let* () = Channel.send chan { Cell.circ = t.id; cmd = Cell.create_fast; body = x } in
      let* c = wait_or_die t reply in
      if c.cmd <> Cell.created_fast then (kill t "expected CREATED_FAST"; Lwt.fail (Circuit_closed "handshake"))
      else finish t (fun () -> Crypto.Fast.finish ~x c.body))

let ntor_hdata ~rsa_id ~ntor_key = Crypto.Ntor.client ~id:rsa_id ~b:ntor_key

let create net chan ~rsa_id ~ntor_key =
  let t = make net chan chan.Channel.name in
  let reply = await_handshake t in
  step ~first:true t (fun () ->
      let st, hdata = ntor_hdata ~rsa_id ~ntor_key in
      let body = Wire.be16 2 ^ Wire.be16 (String.length hdata) ^ hdata in
      let* () = Channel.send chan { Cell.circ = t.id; cmd = Cell.create2; body } in
      let* c = wait_or_die t reply in
      if c.cmd <> Cell.created2 then (kill t "expected CREATED2"; Lwt.fail (Circuit_closed "handshake"))
      else finish t (fun () -> Crypto.Ntor.finish st (Wire.sub c.body 2 (Wire.u16 c.body 0))))

let extend t ~ip ~port ~rsa_id ?ed_id ~ntor_key () =
  let st, hdata = ntor_hdata ~rsa_id ~ntor_key in
  let specs =
    [ "\000\006" ^ Ipaddr.V4.to_octets ip ^ Wire.be16 port; "\002\020" ^ rsa_id ]
    @ match ed_id with Some e -> [ "\003\032" ^ e ] | None -> []
  in
  let data =
    String.concat ""
      ([ Wire.be8 (List.length specs) ] @ specs @ [ Wire.be16 2; Wire.be16 (String.length hdata); hdata ])
  in
  (* bound: one extend at a time per circuit (t.extending, one slot); woken or failed by kill *)
  let reply, u = Lwt.wait () in
  t.extending <- Some (last t, u);
  step t (fun () ->
      let* () = send_relay ~early:true t ~hop:(last t) { R.rcmd = R.extend2; stream = 0; data } in
      let* m = wait_or_die t reply in
      finish t (fun () -> Crypto.Ntor.finish st (Wire.sub m.data 2 (Wire.u16 m.data 0))))

(* EXTEND2 to a hop given as link specifiers, sent as they were published
   (an introduction point, from its service's descriptor): [lspecs] is
   NSPEC followed by the specifiers. *)
let extend_lspecs t ~lspecs ~rsa_id ~ntor_key =
  let st, hdata = ntor_hdata ~rsa_id ~ntor_key in
  let data = String.concat "" [ lspecs; Wire.be16 2; Wire.be16 (String.length hdata); hdata ] in
  (* bound: one extend at a time per circuit (t.extending, one slot); woken or failed by kill *)
  let reply, u = Lwt.wait () in
  t.extending <- Some (last t, u);
  step t (fun () ->
      let* () = send_relay ~early:true t ~hop:(last t) { R.rcmd = R.extend2; stream = 0; data } in
      let* m = wait_or_die t reply in
      finish t (fun () -> Crypto.Ntor.finish st (Wire.sub m.data 2 (Wire.u16 m.data 0))))

(* ---- Onion services: control cells and the hop to the service ---- *)

(* The next onion-service reply from [hop], one of [expect]: anything else
   on stream 0 kills the circuit (on_relay). Registered before the request
   that causes it is sent. *)
let await_control t ~hop ~expect =
  (* bound: one control exchange at a time per circuit (t.control, one slot); woken or failed by kill *)
  let p, u = Lwt.wait () in
  t.control <- Some (expect, hop, u);
  p

(* Send [rcmd] with [data] to [hop] and wait for one of [expect] from it,
   at most [deadline] seconds; the circuit dies otherwise. *)
let control_exchange t ~hop ~rcmd ~data ~expect ~deadline =
  let reply = await_control t ~hop ~expect in
  step t (fun () ->
      let* () = send_relay t ~hop { R.rcmd; stream = 0; data } in
      Lwt.catch
        (* bound: one timer per control exchange (deadline seconds), one exchange at a time per circuit *)
        (fun () -> Io.with_timeout t.net deadline reply)
        (function
          | Io.Timeout -> kill t "no onion-service reply in time"; Lwt.fail (Circuit_closed "timeout")
          | e -> Lwt.fail e))

(* The hop to the service, after RENDEZVOUS2: last, beyond the rendezvous
   point, which only relays its cells. *)
(* bound: one hop added once, after RENDEZVOUS2: 4 layers at most *)
let add_hop t layer = t.layers <- Array.append t.layers [| layer |]

(* ---- Streams ---- *)

(* Ids go up from a random start and wrap, skipping ids in use, so a closed
   stream's id comes back only after the other 65534 have been used. *)
let new_stream ?(owner = "") t kind =
  let rec pick n =
    if n = 0 then failwith "no free stream ids"
    else
      let sid = t.next_sid in
      t.next_sid <- (t.next_sid mod 0xffff) + 1;
      if Hashtbl.mem t.streams sid then pick (n - 1) else sid
  in
  let sid = pick 0xffff in
  incr next_uid;
  let s =
    { sid; uid = !next_uid; circ = t; kind; data = Queue.create (); cond = Lwt_condition.create (); deliver = stream_window;
      sendmes = 0; package = stream_window; state = `Opening; reply = None; queued = 0; since = 0.; on_done = None; owner }
  in
  (* bound: one entry per stream; the client's stream slots (max_streams, 128) bound them; removed when the stream ends (end_stream, kill) *)
  Hashtbl.replace t.streams sid s;
  s

let rec wait_state s =
  match s.state with
  (* bound: one waiter per opener of a stream, woken by every state change (broadcast) and by kill *)
  | `Opening -> let* () = Lwt_condition.wait s.cond in wait_state s
  | `Open | `Eof _ -> Lwt.return_unit
  | `Failed r -> Lwt.fail (Stream_error r)

(* Our side ends the stream: END to the exit if it is still open. What the
   exit sent before stays readable; [release] is for a holder done with it. *)
let close s =
  let t = s.circ in
  match s.state with
  | `Open | `Opening ->
      s.state <- `Eof "closed by us";
      if Hashtbl.mem t.streams s.sid then forget t s;
      end_stream t s "closed by us";
      Lwt_condition.broadcast s.cond () (* wake a reader/writer blocked on this stream *);
      send_end t s
  | _ -> Lwt.return_unit

(* The holder is done: the stream is ended (END if still open), its data
   dropped, its slot given back. *)
let finish s =
  let* () = close s in
  queue_clear s;
  release s;
  Lwt.return_unit

let open_with ?owner ?(timeout = 60.) t kind rcmd data =
  let s = new_stream ?owner t kind in
  Lwt.catch
    (fun () ->
      let* () = send_relay t ~hop:(last t) { R.rcmd; stream = s.sid; data } in
      (* bound: one timer per stream opened (at most [timeout], 60 s); streams bounded by Client.max_streams and the reserves *)
      let* () = Io.with_timeout t.net timeout (wait_state s) in
      Lwt.return s)
    (fun e ->
      (* never handed to anyone: END if it is still open, and whatever the
         exit sent while it was opening goes *)
      let* () = finish s in
      Lwt.fail (match e with Io.Timeout -> Stream_error "timeout" | e -> e))

(* A host for BEGIN/RESOLVE: a DNS name (letters, digits, '-', '_', '.'),
   an IPv4 literal, or a bracketed IPv6 literal. No NUL, no ':' outside
   brackets, so the exit connects to exactly the port we name. *)
let host_ok h =
  let n = String.length h in
  let name_char c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c = '-' || c = '_' || c = '.' in
  let v6_char c = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c = ':' || c = '.' in
  n > 0 && n <= 255
  && (if h.[0] = '[' then n > 2 && h.[n - 1] = ']' && String.for_all v6_char (String.sub h 1 (n - 2))
      else String.for_all name_char h)

(* [flags]: the BEGIN cell's FLAGS (tor-spec 6.2), sent only when not 0;
   [owner]: the client the stream is for (see [queued_by]) *)
(* An onion address never goes into BEGIN or RESOLVE at an exit: the exit
   would learn it. Client.connect sends .onion to the service instead. *)
let onion_name h =
  let h = String.lowercase_ascii h in
  let h = if String.ends_with ~suffix:"." h then String.sub h 0 (String.length h - 1) else h in
  h = "onion" || String.ends_with ~suffix:".onion" h

let connect ?(flags = 0) ?owner ?timeout t ~host ~port =
  if onion_name host then Lwt.fail (Stream_error "onion names are never sent to an exit")
  else if not (host_ok host) || port < 1 || port > 65535 then Lwt.fail (Stream_error "invalid host or port")
  else
    let addrport = Printf.sprintf "%s:%d\000" (String.lowercase_ascii host) port in
    open_with ?owner ?timeout t `Connect R.begin_ (if flags = 0 then addrport else addrport ^ Wire.be32 flags)

(* A stream to [port] on the onion service at the end of a joined
   rendezvous circuit: BEGIN with an empty address (":port"), as C tor *)
let connect_onion ?owner t ~port =
  if port < 1 || port > 65535 then Lwt.fail (Stream_error "invalid port")
  else open_with ?owner t `Connect R.begin_ (Printf.sprintf ":%d\000" port)

let begin_dir t = open_with t `Dir R.begin_dir ""

(* ---- RELAY_RESOLVE (tor-spec 6.4) ---- *)

(* One answer of a RESOLVED cell, with its TTL *)
type answer = Ipv4 of Ipaddr.V4.t | Ipv6 of Ipaddr.V6.t | Hostname of string

(* C tor's name_is_valid_for_dns: labels of 1-63 letters, digits and '-',
   not starting or ending with '-', at most 255 bytes encoded; one trailing
   dot allowed *)
let dns_name_ok name =
  let alnum c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') in
  let label_ok ~final l =
    let n = String.length l in
    if n = 0 then final
    else n <= 63 && alnum l.[0] && alnum l.[n - 1] && String.for_all (fun c -> alnum c || c = '-') l
  in
  (* bound: a name of at most 255 bytes (the caller's host_ok), so at most 128 labels *)
  let labels = String.split_on_char '.' name in
  let k = List.length labels in
  let encoded = String.length name + if String.ends_with ~suffix:"." name then 1 else 2 in
  name <> "" && encoded <= 255 && List.for_all Fun.id (List.mapi (fun i l -> label_ok ~final:(i = k - 1) l) labels)

(* A RESOLVED body as C tor's resolved_cell_parse reads it: Some (answers in
   order, error) where error is 0, or 0xF0 / 0xF1 when there is no answer;
   None when the cell is malformed (a record past the end, a wrong length,
   an empty or invalid hostname), which C treats as a protocol error *)
let parse_resolved body =
  let n = String.length body in
  let rec go o acc err =
    if o = n then Some (List.rev acc, if acc = [] then err else 0)
    else if o + 2 > n then None
    else
      let typ = Wire.u8 body o and len = Wire.u8 body (o + 1) in
      if o + 2 + len + 4 > n then None
      else
        let v = String.sub body (o + 2) len and ttl = Wire.u32 body (o + 2 + len) in
        let next = o + 2 + len + 4 in
        match typ with
        | 4 -> if len <> 4 then None else go next ((Ipv4 (Ipaddr.V4.of_octets_exn v), ttl) :: acc) err
        | 6 -> if len <> 16 then None else go next ((Ipv6 (Ipaddr.V6.of_octets_exn v), ttl) :: acc) err
        | 0 ->
            (* C copies the name as a C string: it ends at a NUL *)
            let v = match String.index_opt v '\000' with Some i -> String.sub v 0 i | None -> v in
            if len = 0 || not (dns_name_ok v) then None else go next ((Hostname v, ttl) :: acc) err
        | 0xF0 | 0xF1 -> go next acc typ
        | _ -> go next acc err
  in
  if n > R.max_data then None else go 0 [] 0

(* RELAY_RESOLVE of [name] (a host name, or an in-addr.arpa / ip6.arpa name
   for a reverse lookup) on the last hop: the parsed RESOLVED, waiting at
   most [timeout] seconds. *)
let resolve_cell ?owner ?timeout t name =
  if onion_name name then Lwt.fail (Stream_error "onion names are never sent to an exit")
  else if not (host_ok name) then Lwt.fail (Stream_error "invalid host")
  else
    let* s = open_with ?owner ?timeout t `Resolve R.resolve (String.lowercase_ascii name ^ "\000") in
    match parse_resolved (Option.value ~default:"" s.reply) with
    | Some r -> Lwt.return r
    | None -> Lwt.fail (Stream_error "malformed RESOLVED")

(* Read: None at EOF. Sends stream-level SENDMEs as the consumer drains
   (while fewer than 10 cells wait for it), one for each 50 cells taken
   that no SENDME has answered yet; as for the circuit's, the window is
   credited when the SENDME is encoded, so at most 10 are pending.
   Once it returns None or fails with nothing left, the stream is released. *)
let rec read s =
  match queue_take s (s.circ.net.Io.now ()) with
  | Some d ->
      let t = s.circ in
      (* owed is read again each time: a SENDME may be encoded (and
         credited) at once, when the channel's lock is free *)
      let owed () = (stream_window - s.deliver) / stream_increment in
      while s.sendmes < owed () && Queue.length s.data < 10 && alive t do
        s.sendmes <- s.sendmes + 1;
        let sent = ref false in
        let on_encode () = s.sendmes <- s.sendmes - 1; s.deliver <- s.deliver + stream_increment in
        (* bound: owed () <= stream_window / stream_increment (10) pending a stream; each ends when written, or with the channel *)
        Lwt.async (fun () ->
            Lwt.catch
              (fun () -> send_relay ~sent ~on_encode t ~hop:(last t) { R.rcmd = R.sendme; stream = s.sid; data = "" })
              (fun _ -> if not !sent then s.sendmes <- s.sendmes - 1; Lwt.return_unit))
      done;
      Lwt.return (Some d)
  | None -> (
      match s.state with
      | `Eof _ -> release s; Lwt.return None
      | `Failed r -> release s; Lwt.fail (Stream_error r)
      (* bound: one reader per stream, woken by data, the end of the stream and kill *)
      | `Opening | `Open -> let* () = Lwt_condition.wait s.cond in read s)

let write s str =
  let t = s.circ in
  let rec chunk o =
    if o >= String.length str then Lwt.return_unit
    else
      let rec wait () =
        match s.state with
        | `Failed r -> Lwt.fail (Stream_error r)
        | `Eof r -> Lwt.fail (Stream_error ("closed: " ^ r))
        | _ when not (alive t) -> Lwt.fail (Circuit_closed "dead")
        (* bound: one writer per stream (this line and the next): woken by a SENDME, the end of the stream and kill *)
        | _ when s.package <= 0 -> let* () = Lwt_condition.wait s.cond in wait ()
        | _ when t.cpackage <= 0 -> let* () = Lwt_condition.wait t.ccond in wait ()
        | _ -> Lwt.return_unit
      in
      let* () = wait () in
      let n = min R.max_data (String.length str - o) in
      (* take both window slots now, before yielding, so concurrent writers
         cannot all pass the check on the same last slot; give them back if
         the cell never left (the writer was cancelled while it waited for
         the channel's write lock) *)
      s.package <- s.package - 1;
      t.cpackage <- t.cpackage - 1;
      let sent = ref false in
      let* () =
        Lwt.catch
          (fun () -> send_relay ~sent t ~hop:(last t) { R.rcmd = R.data; stream = s.sid; data = String.sub str o n })
          (fun e ->
            if not !sent then begin
              s.package <- s.package + 1;
              t.cpackage <- t.cpackage + 1;
              Lwt_condition.broadcast s.cond ();
              Lwt_condition.broadcast t.ccond ()
            end;
            Lwt.fail e)
      in
      chunk (o + n)
  in
  chunk 0

let n_streams t = Hashtbl.length t.streams

(* For a debug line when a stream has had no data for a while
   (Term.splice): its windows and its circuit's, what waits for its reader,
   and its channel's write state. *)
let flow_state s =
  let c = s.circ in
  Printf.sprintf
    "stream %d %s: deliver %d package %d, %d bytes (%d cells) for its reader; circuit %08lx (%d hops, %d streams%s): deliver %d package %d; channel %s"
    s.sid
    (match s.state with `Opening -> "opening" | `Open -> "open" | `Eof r -> "ended (" ^ r ^ ")" | `Failed r -> "failed (" ^ r ^ ")")
    s.deliver s.package s.queued (Queue.length s.data) c.id (hops c) (Hashtbl.length c.streams)
    (match c.dead with None -> "" | Some r -> ", dead: " ^ r)
    c.cdeliver c.cpackage (Channel.write_state c.chan)
