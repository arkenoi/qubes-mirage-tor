(* The uplink's decisions that need no Xen, so that unix/regress can check
   them (unix/regress/relink.ml is a link to this file): how long to wait
   before rebuilding an uplink that went, the rebuild's attempts and their
   deadline, when a netvm that refuses frames is one to leave, and the
   bookkeeping of Tor's connections to relays on one uplink
   (Uplink.connect_tls). *)

(* ---- rebuilding the uplink ---- *)

(* A netvm that keeps coming and going (a restart loop, or one that drops
   our vif as soon as it is up) made us rebuild the netfront once every
   10 s at most, each time with a full Tor reconnect behind it. An uplink
   that lasted under [short] seconds now waits [first] seconds before the
   next one, twice that after another short one, up to [longest]; one that
   lasted [short] or more resets it. While a netvm flaps that is 12
   rebuilds an hour once at [longest]. *)
let short = 60.
let first = 10.
let longest = 300.

type backoff = { mutable delay : float; mutable rebuilds : int }

let backoff () = { delay = 0.; rebuilds = 0 }

(* The wait before rebuilding an uplink that lasted [lasted] seconds; counts
   the rebuild. *)
let next_wait b ~lasted =
  b.rebuilds <- b.rebuilds + 1;
  if lasted >= short then begin
    b.delay <- 0.;
    0.
  end
  else begin
    b.delay <- (if b.delay <= 0. then first else Float.min longest (2. *. b.delay));
    b.delay
  end

(* Each attempt at a new uplink has [connect_deadline] seconds. Netif's
   connect waits for the netvm's backend to be Connected, a wait with no
   end of its own: right after a netvm went, the vif's xenstore entry may
   still name the old netvm's backend, which never comes back, and the
   rebuild waited for good, the uplink down with nothing in the log. (The
   uplink also gives an attempt up once the vif names another backend.) *)
let connect_deadline = 60.

(* [within ~deadline ~late attempt]: [Ok x] if [attempt ()] gives [x]
   before [deadline ()] resolves; [Error `Timeout] if the deadline comes
   first, the attempt then cancelled (the net-xen patch's Netif.connect
   gives back what it had made). A deadline that fails (a xenstore watch
   in it) counts as come: an attempt never goes on without one. An
   attempt that cannot be cancelled and gives [x] after the deadline hands
   it to [late], never to the caller. *)
let within ~deadline ~late attempt =
  (* bound: one waiter, the caller's *)
  let result, resolver = Lwt.wait () in
  let settled = ref false in
  let a = attempt () in
  let d = deadline () in
  Lwt.on_any a
    (fun x ->
      if !settled then late x
      else begin
        settled := true;
        Lwt.cancel d;
        Lwt.wakeup_later resolver (Ok x)
      end)
    (fun e ->
      if not !settled then begin
        settled := true;
        Lwt.cancel d;
        Lwt.wakeup_later_exn resolver e
      end);
  let expire () =
    if not !settled then begin
      settled := true;
      Lwt.cancel a;
      Lwt.wakeup_later resolver (Error `Timeout)
    end
  in
  Lwt.on_any d expire (function Lwt.Canceled -> () | _ -> expire ());
  result

(* An uplink again, after one went: [config ()] (the netvm's addresses,
   which may wait for QubesDB to give them), then [connect config] within
   [deadline ()], until one gives an uplink. Each failure or timeout is a
   [warn] line, and a wait of 5 s, 10 s, ... up to 60 s ([sleep] seconds)
   before the next. *)
let rebuild ~config ~connect ~deadline ~late ~sleep ~warn =
  let rec again n =
    Lwt.bind
      (Lwt.catch
         (fun () ->
           Lwt.bind (config ()) (fun c ->
               Lwt.map
                 (function
                   | Ok t -> Ok (c, t)
                   | Error `Timeout ->
                       Error
                         (Printf.sprintf
                            "attempt given up at its deadline (%.0f s, or the vif naming another backend): the netvm's backend did not become Connected"
                            connect_deadline))
                 (within ~deadline ~late (fun () -> connect c))))
         (fun e -> Lwt.return (Error (Printexc.to_string e))))
      (function
        | Ok r -> Lwt.return r
        | Error why ->
            warn why;
            Lwt.bind (sleep (min 60 (5 * n))) (fun () -> again (n + 1)))
  in
  again 1

(* The netvm answers a frame it cannot take with an error, and the frame is
   lost. A few are nothing: TCP sends the segment again. A netvm that
   refuses all of them stays Connected, so nothing else says that this
   uplink is dead. [refuses_all] resolves then, and the uplink is made
   again: at a look, one every [look] seconds, that finds [refusals] frames
   or more refused and none accepted since a look that found one accepted.
   So an uplink is given up for this once a minute at most, an idle one
   never. [answers ()] is what the netvm accepted and refused since the
   uplink was made. *)
let look = 60
let refusals = 10

let refuses_all ~sleep ~answers =
  let rec again (accepted, refused) =
    Lwt.bind (sleep look) (fun () ->
        let (a, r) as now = answers () in
        if a > accepted then again now else if r - refused >= refusals then Lwt.return_unit else again (accepted, refused))
  in
  again (0, 0)

(* ---- relay connections on one uplink ---- *)

(* At most [limit] connections to relays at once, counted from the moment
   one is asked for until it is closed, aborted or has failed: Tor needs a
   few (the guard, a directory fetch, a fallback while bootstrapping), and
   nothing else may make more. *)
let max_relay_connections = 32

type 'fl flows = {
  table : (int, 'fl) Hashtbl.t; (* TCP connections, aborted when the uplink goes *)
  mutable next_id : int;
  mutable admitted : int; (* asked for and not yet over, connected or not *)
  limit : int;
}

let flows ?(limit = max_relay_connections) () = { table = Hashtbl.create 8; next_id = 0; admitted = 0; limit }
let n_flows f = Hashtbl.length f.table
let n_admitted f = f.admitted

(* the uplink goes: every connection aborted *)
let abort_all f abort =
  Hashtbl.iter (fun _ fl -> abort fl) f.table;
  Hashtbl.reset f.table

(* A TLS connection to a relay within [deadline ()]: [tcp_connect] makes
   the TCP connection, [tls] the TLS one over it (either may fail or raise),
   [ready ~forget fl tls] what the caller gets, whose close and abort must
   call [forget]. Whatever goes wrong (the TCP connect or the TLS handshake
   failing or raising, the deadline passing, a connect that completes only
   after it) the TCP connection is aborted and forgotten, never left open
   with nobody to close it. *)
let connect f ~deadline ~tcp_connect ~tls ~abort ~ready =
  if f.admitted >= f.limit then Lwt.return (Error (Printf.sprintf "%d relay connections already" f.admitted))
  else begin
    (* bound: f.limit (32) admitted at once; released once, on every exit *)
    f.admitted <- f.admitted + 1;
    let released = ref false in
    let release () =
      if not !released then begin
        released := true;
        f.admitted <- f.admitted - 1
      end
    in
    let id = f.next_id in
    f.next_id <- f.next_id + 1;
    let forget () =
      Hashtbl.remove f.table id;
      release ()
    in
    let timed_out = ref false and tcp_flow = ref None in
    let give_up fl e =
      forget ();
      abort fl;
      Lwt.return (Error e)
    in
    let attempt () =
      Lwt.bind (tcp_connect ()) (function
        | Error e ->
            release ();
            Lwt.return (Error e)
        | Ok fl when !timed_out -> give_up fl "timeout"
        | Ok fl ->
            tcp_flow := Some fl;
            (* bound: f.limit entries (admitted above); removed by forget *)
            Hashtbl.replace f.table id fl;
            Lwt.bind
              (Lwt.catch (fun () -> tls fl) (fun e -> Lwt.return (Error ("TLS: " ^ Printexc.to_string e))))
              (function
                | Error e -> give_up fl e
                | Ok _ when !timed_out -> give_up fl "timeout"
                | Ok t -> Lwt.return (Ok (ready ~forget fl t))))
    in
    (* a raise anywhere above (the TCP connect, or [ready]) is a failure
       like any other *)
    let attempt =
      Lwt.catch attempt (fun e ->
          match !tcp_flow with
          | Some fl -> give_up fl (Printexc.to_string e)
          | None ->
              release ();
              Lwt.return (Error (Printexc.to_string e)))
    in
    (* the timer may outlive a successful attempt (if it cannot be
       cancelled): then it does nothing *)
    let finished = ref false in
    let attempt = Lwt.map (fun r -> finished := true; r) attempt in
    let deadline =
      Lwt.bind (deadline ()) (fun () ->
          if not !finished then begin
            timed_out := true;
            Option.iter abort !tcp_flow
          end;
          Lwt.return (Error "timeout"))
    in
    (* bound: one deadline per admitted attempt, cancelled with the pick *)
    let p = Lwt.pick [ attempt; deadline ] in
    (* A caller that gives up first (its own deadline cancels this) counts
       as the deadline passing. The attempt cannot be cancelled (TCP connect
       and reads wait on Lwt.wait), and the deadline's timer is cancelled
       with the pick: without this, a connection completed afterwards would
       go to nobody and stay open. *)
    Lwt.on_cancel p (fun () ->
        if not !finished then begin
          timed_out := true;
          Option.iter abort !tcp_flow
        end);
    p
  end
