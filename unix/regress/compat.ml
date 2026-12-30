(* Records of the code under test built by hand (their fields change with
   the code; keep this the only place that knows them). *)

module T = Tor

(* a channel to the mock guard r1 (its RSA and Ed25519 identities) *)
let mk_chan ?(reader = true) ?(rsa_id = Printf.sprintf "%020d" 1) ?(ed_id = T.Crypto.sha256 "1") flow =
  let chan =
    { T.Channel.net = Mock.net; flow; name = "guard"; ident = { T.Certs.rsa_id; ed_id }; wlock = Lwt_mutex.create ();
      circs = Hashtbl.create 7; closed = None; writes = 0; writing = None; watched = false }
  in
  if reader then Lwt.async (fun () -> T.Channel.reader chan (ref ("", 0)));
  chan

(* A client whose consensus is [relays] (default Mock.relays ()) and that
   holds the microdescriptors [have] says it holds (default: all). *)
let no_channel ~addr:_ ~port:_ ~rsa_id:_ ~ed_id:_ = Lwt.return (Error "no network in this test")

let mk_client ?(net = Mock.net) ?chan ?relays ?(have = fun _ -> true) ?(connect = no_channel) ?pin ?(pow_min_effort = 0) () =
  let relays = match relays with Some r -> r | None -> Mock.relays () in
  let mds = Hashtbl.create 16 in
  Array.iter (fun (r : T.Netdoc.relay) -> if have r then Hashtbl.replace mds r.md_digest (Mock.md_of_relay r)) relays;
  let t =
    { T.Client.net; cache = T.Client.no_cache; consensus = Mock.consensus_of relays; certs = []; mds; paths = 1.;
      guard = relays.(0); primary = relays.(0); tried_guards = [ relays.(0).rsa_id ]; layer2 = []; guard_failures = 0;
      guard_down_since = 0.; retry_primary_at = 0.; primary_backoff = 1800.; guard_ed = None; offline = false;
      connect_channel = connect;
      pin = Option.map (fun p -> Ok p) pin; blocked = None; guard_chan = chan; retired = []; chan_lock = Lwt_mutex.create ();
      pool = Hashtbl.create 7; inflight = Hashtbl.create 7; building = 0; waiting = 0; open_streams = 0; client_streams = Hashtbl.create 7; client_waiting = Hashtbl.create 7; client_building = Hashtbl.create 7;
      slot = Lwt_condition.create ();
      max_dirtiness = 600.; refresh_failures = 0; clock_moved = Lwt_condition.create (); md_failures = 0; md_retry_at = 0.;
      gmd_asked = 0; gmd_rounds = 0; gmd_next = 0.; gmd_pos = 0;
      hs_descs = Hashtbl.create 7; hs_asked = Hashtbl.create 7; hs_fetching = Hashtbl.create 7; hs_circs = Hashtbl.create 7; hs_inflight = Hashtbl.create 7; hs_joins = Hashtbl.create 7; hs_owner_joins = Hashtbl.create 7;
      hs_intro = T.Hs_pow.Intro_state.create (); pow_lock = Lwt_mutex.create (); pow_queue = Hashtbl.create 7;
      pow_parked = 0; pow_parked_by = Hashtbl.create 7; pow_ctx = None; pow_ctx_used = 0.; pow_test_effort = None; pow_test_tamper = false; pow_min_effort; dir_busy = 0;
      attached = (fun () -> []); on_circuit = (fun _ _ -> ()) }
  in
  t.paths <- T.Client.path_fraction t;
  t

(* the requests to HSDirs remembered, by client and blinded key *)
let hs_asked (t : T.Client.t) = t.hs_asked

(* the streams the client counts against max_streams *)
let n_streams t = T.Client.n_streams t

(* Socks.handshake's result and its exceptions, each as one line, so that a
   check compares strings (the request record is the code's own). *)
let show_request (r : Socks.request) =
  Printf.sprintf "%s auth=%S host=%S port=%d leftover=%S"
    (match r.command with Socks.Connect -> "CONNECT" | Socks.Resolve -> "RESOLVE" | Socks.Resolve_ptr -> "RESOLVE_PTR")
    r.auth r.host r.port r.leftover

let show_error = function
  | Socks.Http_request _ -> "HTTP request: C's 501 page written"
  | Socks.Error_reply _ -> "error reply written, then a FIN"
  | e -> "failed: " ^ Printexc.to_string e
