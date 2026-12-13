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

type stream = {
  sid : int;
  circ : t;
  data : string Queue.t;
  cond : unit Lwt_condition.t; (* data arrived / state changed / window opened *)
  mutable deliver : int;
  mutable package : int;
  mutable state : [ `Opening | `Open | `Eof of string | `Failed of string ];
  mutable reply : string option; (* CONNECTED / RESOLVED body *)
}

and t = {
  net : Io.net;
  chan : Channel.t;
  id : int32;
  mutable layers : Crypto.layer array;
  handshake : Cell.t Lwt_mvar.t;
  ctrl : R.msg Lwt_mvar.t;
  streams : (int, stream) Hashtbl.t;
  mutable dead : string option;
  mutable cdeliver : int;
  mutable cpackage : int;
  ccond : unit Lwt_condition.t;
  sent_digests : string Queue.t;
  mutable early_left : int;
  created_at : float;
  name : string;
}

let hops t = Array.length t.layers
let alive t = t.dead = None && Channel.alive t.chan

let kill t reason =
  if t.dead = None then begin
    t.dead <- Some reason;
    Log.info (fun m -> m "%s: circuit closed: %s" t.name reason);
    Channel.unregister t.chan t.id;
    Hashtbl.iter (fun _ s ->
        (match s.state with `Opening | `Open -> s.state <- `Failed reason | _ -> ());
        Lwt_condition.broadcast s.cond ()) t.streams;
    Lwt_condition.broadcast t.ccond ()
  end

let send_relay ?(early = false) t ~hop (msg : R.msg) =
  match t.dead with
  | Some r -> Lwt.fail (Circuit_closed r)
  | None ->
      Channel.send_with t.chan (fun () ->
          let plain = R.encode_plain msg in
          let body, digest = Crypto.seal t.layers hop plain in
          if msg.rcmd = R.data then begin
            (* remember digest of each cell that will trigger a SENDME *)
            if (t.cpackage - 1) mod circ_increment = 0 then Queue.push digest t.sent_digests;
            t.cpackage <- t.cpackage - 1
          end;
          let cmd = if early && t.early_left > 0 then (t.early_left <- t.early_left - 1; Cell.relay_early) else Cell.relay in
          { Cell.circ = t.id; cmd; body })

let last t = hops t - 1

let destroy t =
  if alive t then begin
    let id = t.id in
    kill t "closed by us";
    Lwt.catch (fun () -> Channel.send t.chan { Cell.circ = id; cmd = Cell.destroy; body = "\000" })
      (fun _ -> Lwt.return_unit)
  end
  else Lwt.return_unit

(* Incoming relay message for stream [s] *)
let stream_msg t s (m : R.msg) =
  if m.rcmd = R.data then begin
    s.deliver <- s.deliver - 1;
    if s.deliver < 0 then kill t "stream deliver window violated"
    else Queue.push m.data s.data
  end
  else if m.rcmd = R.connected then begin
    s.reply <- Some m.data;
    s.state <- `Open
  end
  else if m.rcmd = R.resolved then begin
    s.reply <- Some m.data;
    s.state <- `Eof "resolved";
    Hashtbl.remove t.streams s.sid
  end
  else if m.rcmd = R.end_ then begin
    let reason = if String.length m.data > 0 then R.end_reason_to_string (Wire.u8 m.data 0) else "MISC" in
    (match s.state with
     | `Opening -> s.state <- `Failed ("END " ^ reason)
     | _ -> s.state <- `Eof reason);
    Hashtbl.remove t.streams s.sid
  end
  else if m.rcmd = R.sendme then s.package <- s.package + stream_increment;
  Lwt_condition.broadcast s.cond ()

let on_relay t body =
  match Crypto.unseal t.layers body with
  | None -> kill t "unrecognised relay cell"
  | Some (hop, plain, digest) -> (
      match R.decode_plain plain with
      | Error e -> kill t e
      | Ok m ->
          if m.rcmd = R.data && hop = last t then begin
            t.cdeliver <- t.cdeliver - 1;
            if t.cdeliver < 0 then kill t "circuit deliver window violated"
            else if t.cdeliver <= circ_window - circ_increment then begin
              t.cdeliver <- t.cdeliver + circ_increment;
              (* authenticated SENDME v1: VERSION=1, DATA_LEN=20, DIGEST *)
              let data = "\001" ^ Wire.be16 20 ^ digest in
              Lwt.async (fun () ->
                  Lwt.catch (fun () -> send_relay t ~hop { R.rcmd = R.sendme; stream = 0; data })
                    (fun _ -> Lwt.return_unit))
            end
          end;
          if m.stream = 0 then begin
            if m.rcmd = R.sendme then begin
              (match Queue.take_opt t.sent_digests with
               | Some d when String.length m.data >= 23 && Wire.u8 m.data 0 = 1 ->
                   if not (Crypto.ct_equal d (String.sub m.data 3 20)) then kill t "SENDME digest mismatch"
               | _ -> ());
              t.cpackage <- t.cpackage + circ_increment;
              Lwt_condition.broadcast t.ccond ()
            end
            else if m.rcmd = R.drop then ()
            else if m.rcmd = R.truncated then kill t "TRUNCATED"
            else Lwt.async (fun () -> Lwt_mvar.put t.ctrl m)
          end
          else
            match Hashtbl.find_opt t.streams m.stream with
            | Some s when hop = last t -> stream_msg t s m
            | Some _ -> kill t "stream message from wrong hop"
            | None -> () (* late cells for a closed stream *))

let handler t (c : Cell.t) =
  if c.cmd = Cell.relay || c.cmd = Cell.relay_early then on_relay t c.body
  else if c.cmd = Cell.destroy then
    kill t ("DESTROY " ^ Cell.destroy_reason_to_string (if c.body = "" then 0 else Wire.u8 c.body 0))
  else if c.cmd = Cell.created2 || c.cmd = Cell.created_fast then
    Lwt.async (fun () -> Lwt_mvar.put t.handshake c)

let make net chan name =
  let t =
    { net; chan; id = Channel.alloc_circ_id chan; layers = [||]; handshake = Lwt_mvar.create_empty ();
      ctrl = Lwt_mvar.create_empty (); streams = Hashtbl.create 7; dead = None;
      cdeliver = circ_window; cpackage = circ_window; ccond = Lwt_condition.create ();
      sent_digests = Queue.create (); early_left = 8; created_at = net.Io.now (); name }
  in
  Channel.register chan t.id (handler t);
  t

let wait_or_die t p =
  Lwt.catch
    (fun () -> Io.with_timeout t.net 60. p)
    (fun e ->
      let r = match e with Io.Timeout -> "timeout" | e -> Printexc.to_string e in
      kill t r;
      Lwt.fail (Circuit_closed r))

let finish_or_kill t = function
  | Ok layer -> t.layers <- Array.append t.layers [| layer |]; Lwt.return t
  | Error e -> kill t e; Lwt.fail (Circuit_closed e)

(* One-hop circuit without public-key crypto; only for directory fetches. *)
let create_fast net chan =
  let t = make net chan (chan.Channel.name ^ "/fast") in
  let x = Crypto.Fast.client () in
  let* () = Channel.send chan { Cell.circ = t.id; cmd = Cell.create_fast; body = x } in
  let* c = wait_or_die t (Lwt_mvar.take t.handshake) in
  if c.cmd <> Cell.created_fast then (kill t "expected CREATED_FAST"; Lwt.fail (Circuit_closed "handshake"))
  else finish_or_kill t (Crypto.Fast.finish ~x c.body)

let ntor_hdata ~rsa_id ~ntor_key = Crypto.Ntor.client ~id:rsa_id ~b:ntor_key

let create net chan ~rsa_id ~ntor_key =
  let t = make net chan chan.Channel.name in
  let st, hdata = ntor_hdata ~rsa_id ~ntor_key in
  let body = Wire.be16 2 ^ Wire.be16 (String.length hdata) ^ hdata in
  let* () = Channel.send chan { Cell.circ = t.id; cmd = Cell.create2; body } in
  let* c = wait_or_die t (Lwt_mvar.take t.handshake) in
  if c.cmd <> Cell.created2 then (kill t "expected CREATED2"; Lwt.fail (Circuit_closed "handshake"))
  else
    let hlen = Wire.u16 c.body 0 in
    finish_or_kill t (Crypto.Ntor.finish st (Wire.sub c.body 2 hlen))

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
  let* () = send_relay ~early:true t ~hop:(last t) { R.rcmd = R.extend2; stream = 0; data } in
  let* m = wait_or_die t (Lwt_mvar.take t.ctrl) in
  if m.rcmd <> R.extended2 then (kill t "expected EXTENDED2"; Lwt.fail (Circuit_closed "extend"))
  else
    let hlen = Wire.u16 m.data 0 in
    finish_or_kill t (Crypto.Ntor.finish st (Wire.sub m.data 2 hlen))

(* ---- Streams ---- *)

let new_stream t =
  let rec pick n =
    let sid = 1 + Wire.random_int 0xfffe in
    if Hashtbl.mem t.streams sid && n > 0 then pick (n - 1) else sid
  in
  let sid = pick 100 in
  let s =
    { sid; circ = t; data = Queue.create (); cond = Lwt_condition.create (); deliver = stream_window;
      package = stream_window; state = `Opening; reply = None }
  in
  Hashtbl.replace t.streams sid s;
  s

let rec wait_state s =
  match s.state with
  | `Opening -> let* () = Lwt_condition.wait s.cond in wait_state s
  | `Open | `Eof _ -> Lwt.return_unit
  | `Failed r -> Lwt.fail (Stream_error r)

let open_with t rcmd data =
  let s = new_stream t in
  let* () = send_relay t ~hop:(last t) { R.rcmd; stream = s.sid; data } in
  let* () =
    Lwt.catch (fun () -> Io.with_timeout t.net 60. (wait_state s))
      (function
        | Io.Timeout -> Hashtbl.remove t.streams s.sid; Lwt.fail (Stream_error "timeout")
        | e -> Lwt.fail e)
  in
  Lwt.return s

let connect t ~host ~port =
  open_with t R.begin_ (Printf.sprintf "%s:%d\000" (String.lowercase_ascii host) port)

let begin_dir t = open_with t R.begin_dir ""

let resolve t host =
  let* s = open_with t R.resolve (String.lowercase_ascii host ^ "\000") in
  let body = Option.value ~default:"" s.reply in
  let rec parse o acc =
    if o + 2 > String.length body then List.rev acc
    else
      let typ = Wire.u8 body o and len = Wire.u8 body (o + 1) in
      if o + 2 + len + 4 > String.length body then List.rev acc
      else
        let v = String.sub body (o + 2) len in
        let acc =
          match typ with
          | 4 when len = 4 -> `Ip (Ipaddr.V4 (Ipaddr.V4.of_octets_exn v)) :: acc
          | 6 when len = 16 -> `Ip (Ipaddr.V6 (Ipaddr.V6.of_octets_exn v)) :: acc
          | 0xF0 | 0xF1 -> `Error :: acc
          | _ -> acc
        in
        parse (o + 2 + len + 4) acc
  in
  let answers = parse 0 [] in
  if List.mem `Error answers then Lwt.fail (Stream_error "resolve failed")
  else Lwt.return (List.filter_map (function `Ip ip -> Some ip | `Error -> None) answers)

(* Read: None at EOF. Sends stream-level SENDMEs as the consumer drains. *)
let rec read s =
  match Queue.take_opt s.data with
  | Some d ->
      let t = s.circ in
      while s.deliver <= stream_window - stream_increment && Queue.length s.data < 10 && alive t do
        s.deliver <- s.deliver + stream_increment;
        Lwt.async (fun () ->
            Lwt.catch
              (fun () -> send_relay t ~hop:(last t) { R.rcmd = R.sendme; stream = s.sid; data = "" })
              (fun _ -> Lwt.return_unit))
      done;
      Lwt.return (Some d)
  | None -> (
      match s.state with
      | `Eof _ -> Lwt.return None
      | `Failed r -> Lwt.fail (Stream_error r)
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
        | _ when s.package <= 0 -> let* () = Lwt_condition.wait s.cond in wait ()
        | _ when t.cpackage <= 0 -> let* () = Lwt_condition.wait t.ccond in wait ()
        | _ -> Lwt.return_unit
      in
      let* () = wait () in
      let n = min R.max_data (String.length str - o) in
      s.package <- s.package - 1;
      let* () = send_relay t ~hop:(last t) { R.rcmd = R.data; stream = s.sid; data = String.sub str o n } in
      chunk (o + n)
  in
  chunk 0

let close s =
  let t = s.circ in
  match s.state with
  | `Open | `Opening ->
      s.state <- `Eof "closed by us";
      Hashtbl.remove t.streams s.sid;
      Lwt_condition.broadcast s.cond () (* wake a reader/writer blocked on this stream *);
      Lwt.catch
        (fun () -> send_relay t ~hop:(last t) { R.rcmd = R.end_; stream = s.sid; data = "\006" })
        (fun _ -> Lwt.return_unit)
  | _ -> Lwt.return_unit

let n_streams t = Hashtbl.length t.streams
