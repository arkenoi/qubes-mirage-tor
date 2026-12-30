(* A channel: one TLS connection to a relay (tor-spec/negotiating-channels.md). *)

open Lwt.Syntax

let src = Logs.Src.create "tor.channel" ~doc:"Tor channels"

module Log = (val Logs.src_log src : Logs.LOG)

exception Closed of string

type t = {
  net : Io.net;
  flow : Io.flow;
  name : string;
  ident : Certs.identity;
  wlock : Lwt_mutex.t;
  circs : (int32, Cell.t -> unit) Hashtbl.t;
  mutable closed : string option;
  (* the write under way (see [send_with]): how many were begun, whether
     one is under way, and how to fail it; whether the watchdog runs *)
  mutable writes : int;
  mutable writing : unit Lwt.u option;
  mutable watched : bool;
}

let rec read_cell flow st ~circid_len =
  let buf, off = !st in
  match Cell.decode ~circid_len buf off with
  | Some (c, off') ->
      st := (buf, off');
      Lwt.return c
  | None ->
      (* Collect all the bytes this cell needs before copying, so a cell
         trickled in tiny TLS records costs linear rather than quadratic
         copying. Until the header is complete, one more read at a time. *)
      let have = String.length buf - off in
      let want = match Cell.wanted ~circid_len buf off with Some w -> w | None -> have + 1 in
      let b = Buffer.create (max want 64) in
      (* bound: one cell (this line and the fill below): want is at most a variable cell's 65,535 + 7 bytes (Cell.wanted); transient, one cell at a time per channel *)
      Buffer.add_substring b buf off have;
      let rec fill () =
        if Buffer.length b >= want then Lwt.return_unit
        else
          let* d = flow.Io.read () in
          (* bound: reads only while the cell is short of want (at most 64 KB + 7); transient *)
          match d with None -> Lwt.fail (Closed "EOF") | Some d -> Buffer.add_string b d; fill ()
      in
      let* () = fill () in
      st := (Buffer.contents b, 0);
      read_cell flow st ~circid_len

(* The link protocol to speak: the highest of 4 and 5 that a VERSIONS
   body (two bytes a version, up to 65,535 bytes from a relay not yet
   authenticated) offers, 0 if neither; read in place, not made into a
   list first (786 KB for the largest body) *)
let link_version body =
  let rec go i best =
    if i + 2 > String.length body then best
    else
      let x = Wire.u16 body i in
      go (i + 2) (if (x = 4 || x = 5) && x > best then x else best)
  in
  go 0 0

let netinfo_body peer =
  (* TIME = 0 (clients), OTHERADDR = peer IPv4, no addresses of our own *)
  String.concat ""
    [ "\000\000\000\000"; "\004\004"; Ipaddr.V4.to_octets peer; "\000" ]

(* What a relay's AUTH_CHALLENGE and NETINFO must look like, as C tor reads
   them (channel_tls_process_auth_challenge_cell and _netinfo_cell,
   channeltls.c): a client uses neither, but one cut short, or a NETINFO
   that does not say at which IPv4 or IPv6 address it sees us, ends the
   link. Bytes after the last field are ignored. *)
let check_auth_challenge b =
  (* CHALLENGE(32) N(2) METHODS(2 each) *)
  Wire.check b 34 (2 * Wire.u16 b 32)

let check_netinfo b =
  (* TIME(4) OTHERADDR N(1) MYADDRS, an address TYPE(1) LEN(1) VALUE *)
  let addr o =
    let typ = Wire.u8 b o and len = Wire.u8 b (o + 1) in
    Wire.check b (o + 2) len;
    if (typ = 4 && len <> 4) || (typ = 6 && len <> 16) then failwith "an address of the wrong length";
    (typ, o + 2 + len)
  in
  let typ, o = addr 4 in
  if typ <> 4 && typ <> 6 then failwith "our address of an unknown type";
  let next = ref (o + 1) in
  for _ = 1 to Wire.u8 b o do next := snd (addr !next) done

let alive t = t.closed = None

(* A cell write that has not completed after this long means the link is
   gone (the TCP send window stays shut, or the connection died without a
   word): the channel is torn down, so nothing waits on it for ever.
   One watchdog per channel looks every [write_deadline / watch_ticks]
   seconds; a write still under way after [watch_ticks] looks has stalled
   (so between 60 and 70 s). Not a timer per cell: on the Xen and solo5
   runtimes a cancelled timer stays queued until it would have fired, so a
   60 s timer per cell sent kept about 112 bytes per cell for a minute
   (13 MB at 1 MB/s of upload). *)
let write_deadline = 60.
let watch_ticks = 6

(* Tell every circuit, then end the connection: gracefully if the relay
   lets us within 5 s, aborted in any case. *)
let close t reason =
  if t.closed = None then begin
    t.closed <- Some reason;
    Log.info (fun m -> m "%s: channel closed: %s" t.name reason);
    let hs = Hashtbl.fold (fun _ h acc -> h :: acc) t.circs [] in
    Hashtbl.reset t.circs;
    (* synthetic DESTROY, reason 8 = CHANNEL_CLOSED *)
    List.iter (fun h -> h { Cell.circ = 0l; cmd = Cell.destroy; body = "\008" }) hs;
    (* bound: one close per channel (t.closed is set first); ends within 5 s, then aborts *)
    Lwt.async (fun () -> Io.close_within t.net 5. t.flow)
  end

(* The watchdog: runs while the channel is open, from its first write. A
   write seen under way at [watch_ticks] looks in a row (the same one: the
   count of writes begun has not moved) has stalled: it fails, and the
   channel closes. Counting looks, not reading the clock: a wall clock
   that steps must not end a healthy link. *)
let watch t =
  let tick = write_deadline /. float_of_int watch_ticks in
  let rec go seen n =
    (* bound: one sleep at a time per channel (write_deadline / watch_ticks), ending when the channel closes *)
    let* () = t.net.Io.sleep tick in
    if t.closed <> None then Lwt.return_unit
    else
      match t.writing with
      | Some u when t.writes = seen ->
          if n + 1 >= watch_ticks then begin
            t.writing <- None;
            Lwt.wakeup_later_exn u Io.Timeout;
            Lwt.return_unit
          end
          else go seen (n + 1)
      | _ -> go t.writes 0
  in
  go (-1) 0

(* Cells handed to a channel and not written yet (waiting for its lock,
   or being written), over every channel: for the memory line and
   regress. Each writer waits for its own cell, a SENDME is pending only
   while its window owes it (Circuit: at most 10 a circuit and 10 a
   stream), so this is bounded by the circuits and streams there are
   (regress drip_guard: a guard that takes one cell a second). *)
let sends_pending = ref 0

let send_with t mk =
  match t.closed with
  | Some r -> Lwt.fail (Closed r)
  | None ->
      if not t.watched then begin
        t.watched <- true;
        (* bound: one watchdog per channel, from its first write until it closes *)
        Lwt.async (fun () -> watch t)
      end;
      (* A writer cancelled (its client's connection went, a deadline, a
         Lwt.pick) gives up at once, but its cell is not cut: while it
         waits for the lock the write is cancelled, and once it has the
         lock the cell goes whole (or the link has failed) while the
         writer has its Canceled already. A write cancelled half way used
         to fail as if the link had, and close the channel with every
         circuit of every client on it; a write that ignored the cancel
         left its caller (a RESOLVE whose client had gone) holding its
         stream slot and sending more cells (regress retire_inflight). *)
      let started = ref false in
      let inner =
      (* bound: one waiter per writer, each with its own cell: at most 10 pending SENDMEs a circuit and a stream, one END a stream, one DESTROY a circuit (Channel.sends_pending; 74 measured behind a drip-reading guard); a waiter leaves on cancel, close fails them all *)
      Lwt_mutex.with_lock t.wlock (fun () ->
          started := true;
          Lwt.no_cancel
            (match t.closed with
             | Some r -> Lwt.fail (Closed r) (* closed while we waited for the lock *)
             | None ->
                 let c = mk () in
                 (* bound: one per write under way (one at a time: the write lock), resolved by the watchdog or dropped with the write *)
                 let stalled, u = Lwt.wait () in
                 t.writes <- t.writes + 1;
                 t.writing <- Some u;
                 Lwt.catch
                   (fun () ->
                     (* bound: one pick per write under way (one at a time), ending with the write or the watchdog at 60-70 s *)
                     let* () = Lwt.pick [ t.flow.write (Cell.encode ~circid_len:4 c); stalled ] in
                     t.writing <- None;
                     Lwt.return_unit)
                   (fun e ->
                     t.writing <- None;
                     match e with
                     | Lwt.Canceled -> Lwt.fail e (* not the link's doing: the channel stays *)
                     | e ->
                         let why = match e with Io.Timeout -> "write stalled" | e -> Printexc.to_string e in
                         close t why;
                         Lwt.fail (Closed why))))
      in
      incr sends_pending;
      Lwt.on_termination inner (fun () -> decr sends_pending);
      (* bound: one promise per cell written, resolved when its write ends *)
      let w, u = Lwt.task () in
      Lwt.on_cancel w (fun () -> if not !started then Lwt.cancel inner);
      (* resolving [w] once it is cancelled does nothing *)
      Lwt.on_any inner (fun () -> Lwt.wakeup_later u ()) (fun e -> Lwt.wakeup_later_exn u e);
      w

let send t c = send_with t (fun () -> c)

(* For a debug line (Circuit.flow_state): writes begun, whether one is
   under way and others wait for the lock, and whether it is closed *)
let write_state t =
  Printf.sprintf "%s: %d writes, %s%s%s" t.name t.writes
    (if t.writing <> None then "one under way" else "none under way")
    (if Lwt_mutex.is_locked t.wlock && not (Lwt_mutex.is_empty t.wlock) then ", writers waiting" else "")
    (match t.closed with None -> "" | Some r -> ", closed: " ^ r)

(* bound: one entry per circuit on this channel, the circuits capped by Client (pool, onion-service and build caps); removed by unregister (Circuit.kill) and reset on close *)
let register t id h = Hashtbl.replace t.circs id h
let unregister t id = Hashtbl.remove t.circs id

let rec reader t st =
  Lwt.catch
    (fun () ->
      let* c = read_cell t.flow st ~circid_len:4 in
      (if c.circ = 0l then ()
       else
         match Hashtbl.find_opt t.circs c.circ with
         | Some h -> (
             (* A cell that breaks its circuit's handler ends that circuit
                only, never the channel and the other circuits on it.
                (Circuit.handler kills its circuit itself; this is the
                backstop.) Origin circuits send DESTROY with reason NONE. *)
             try h c
             with e ->
               Log.warn (fun m -> m "%s: circuit %08lx: %s" t.name c.circ (Printexc.to_string e));
               unregister t c.circ;
               (* bound: one DESTROY per failing circuit (unregistered just above, so once); the write is bounded by the channel's write deadline *)
               Lwt.async (fun () ->
                   Lwt.catch (fun () -> send t { Cell.circ = c.circ; cmd = Cell.destroy; body = "\000" })
                     (fun _ -> Lwt.return_unit)))
         | None -> ());
      Lwt.return_true)
    (fun e ->
      close t (match e with Closed r -> r | e -> Printexc.to_string e);
      Lwt.return_false)
  |> fun p -> Lwt.bind p (fun continue -> if continue then reader t st else Lwt.return_unit)

let alloc_circ_id t =
  let rec go n =
    if n = 0 then failwith "no free circuit ids"
    else
      let id = Int32.logor 0x8000_0000l (String.get_int32_be (Wire.random 4) 0) in
      if Hashtbl.mem t.circs id then go (n - 1) else id
  in
  go 64

(* Open a channel to [addr:port] and authenticate the responder.
   [rsa_id] is the expected SHA1(DER(KP_relayid_rsa)). *)
let connect (net : Io.net) ~addr ~port ~rsa_id ?ed_id () =
  let name = Fmt.str "%a:%d" Ipaddr.V4.pp addr port in
  (* connect_tls keeps its own deadline and cleans up after itself; this
     one only guards against a platform that does not *)
  let* r =
    (* bound: one per channel connect (connect_deadline + 10 s); connects are capped by Client's build slots *)
    Lwt.catch (fun () -> Io.with_timeout net (Io.connect_deadline +. 10.) (net.connect_tls addr port))
      (fun e -> Lwt.return (Error (Printexc.to_string e)))
  in
  match r with
  | Error e -> Lwt.return (Error (name ^ ": " ^ e))
  | Ok flow -> (
      (* a failed handshake never waits on the peer: abort, not close *)
      let fail m =
        flow.abort ();
        Lwt.return (Error (name ^ ": " ^ m))
      in
      match flow.peer_cert_der with
      | None -> fail "no TLS peer certificate"
      | Some tls_cert_der ->
          Lwt.catch
            (fun () ->
              let st = ref ("", 0) in
              (* The whole handshake, from VERSIONS to NETINFO, has one
                 deadline; each CERTS and AUTH_CHALLENGE may come once, and
                 padding is limited. *)
              let negotiate () =
                let* () =
                  flow.write
                    (Cell.encode ~circid_len:2
                       { Cell.circ = 0l; cmd = Cell.versions; body = Wire.be16 4 ^ Wire.be16 5 })
                in
                let* v = read_cell flow st ~circid_len:2 in
                if v.cmd <> Cell.versions then Lwt.return (Error "expected VERSIONS")
                else if String.length v.body land 1 = 1 then Lwt.return (Error "a VERSIONS cell of an odd length")
                else
                  let version = link_version v.body in
                  if version < 4 then Lwt.return (Error "no common link protocol")
                  else
                    let rec handshake ident ~auth ~pads =
                      let* c = read_cell flow st ~circid_len:4 in
                      let wrong name check = match check c.Cell.body with () -> None | exception Failure m -> Some (name ^ ": " ^ m) in
                      if c.cmd = Cell.vpadding || c.cmd = Cell.padding then
                        if pads >= 32 then Lwt.return (Error "too much padding in the handshake")
                        else handshake ident ~auth ~pads:(pads + 1)
                      else if c.cmd = Cell.certs then
                        if ident <> None then Lwt.return (Error "a second CERTS cell")
                        else if c.circ <> 0l then Lwt.return (Error "a CERTS cell with a circuit id")
                        else
                          match Certs.validate ~now:(net.now ()) ~tls_cert_der c.body with
                          | Error e -> Lwt.return (Error ("CERTS: " ^ e))
                          | Ok id -> handshake (Some id) ~auth ~pads
                      else if c.cmd = Cell.auth_challenge then
                        if auth then Lwt.return (Error "a second AUTH_CHALLENGE cell")
                        else if ident = None then Lwt.return (Error "AUTH_CHALLENGE before CERTS")
                        else if c.circ <> 0l then Lwt.return (Error "an AUTH_CHALLENGE cell with a circuit id")
                        else
                          match wrong "AUTH_CHALLENGE" check_auth_challenge with
                          | Some e -> Lwt.return (Error e)
                          | None -> handshake ident ~auth:true ~pads
                      else if c.cmd = Cell.netinfo then
                        match (ident, wrong "NETINFO" check_netinfo) with
                        | None, _ -> Lwt.return (Error "NETINFO before CERTS")
                        | Some _, Some e -> Lwt.return (Error e)
                        | Some id, None -> Lwt.return (Ok (id, version))
                      else Lwt.return (Error (Printf.sprintf "unexpected cell %d in handshake" c.cmd))
                    in
                    handshake None ~auth:false ~pads:0
              in
              (* bound: one 30 s timer per link handshake *)
              let* h = Io.with_timeout net 30. (negotiate ()) in
              match h with
              | Error e -> fail e
              | Ok (ident, version) ->
                      if not (Crypto.ct_equal ident.rsa_id rsa_id) then fail "RSA identity mismatch"
                      else if (match ed_id with Some e -> not (Crypto.ct_equal e ident.ed_id) | None -> false)
                      then fail "Ed25519 identity mismatch"
                      else
                        let* () =
                          (* bound: one write_deadline timer for the NETINFO cell, once per channel *)
                          Io.with_timeout net write_deadline
                            (flow.write
                               (Cell.encode ~circid_len:4
                                  { Cell.circ = 0l; cmd = Cell.netinfo; body = netinfo_body addr }))
                        in
                        let t =
                          { net; flow; name; ident; wlock = Lwt_mutex.create ();
                            circs = Hashtbl.create 7; closed = None; writes = 0; writing = None; watched = false }
                        in
                        Log.info (fun m -> m "%s: channel open (link v%d)" name version);
                        (* bound: one reader thread per open channel; it ends when the channel closes *)
                        Lwt.async (fun () -> reader t st);
                        Lwt.return (Ok t))
            (fun e -> fail (Printexc.to_string e)))
