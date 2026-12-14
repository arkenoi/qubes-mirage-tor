(* Records of the code under test built by hand (their fields change with
   the code; keep this the only place that knows them). *)

module T = Tor

(* a channel to the mock guard r1 (its RSA and Ed25519 identities) *)
let mk_chan ?(reader = true) ?(rsa_id = Printf.sprintf "%020d" 1) ?(ed_id = T.Crypto.sha256 "1") flow =
  let chan =
    { T.Channel.net = Mock.net; flow; name = "guard"; ident = { T.Certs.rsa_id; ed_id }; wlock = Lwt_mutex.create ();
      circs = Hashtbl.create 7; closed = None }
  in
  if reader then Lwt.async (fun () -> T.Channel.reader chan (ref ("", 0)));
  chan

(* A client whose consensus is [relays] (default Mock.relays ()) and that
   holds the microdescriptors [have] says it holds (default: all). *)
let mk_client ?(net = Mock.net) ?chan ?relays ?(have = fun _ -> true) () =
  let relays = match relays with Some r -> r | None -> Mock.relays () in
  let mds = Hashtbl.create 16 in
  Array.iter (fun (r : T.Netdoc.relay) -> if have r then Hashtbl.replace mds r.md_digest (Mock.md_of_relay r)) relays;
  let t =
    { T.Client.net; cache = T.Client.no_cache; consensus = Mock.consensus_of relays; certs = []; mds; paths = 1.;
      guard = relays.(0); pin = None; blocked = None; guard_chan = chan; chan_lock = Lwt_mutex.create ();
      pool = Hashtbl.create 7; inflight = Hashtbl.create 7; building = 0; waiting = 0; open_streams = 0; slot = Lwt_condition.create ();
      max_dirtiness = 600.; refresh_failures = 0; md_failures = 0; md_retry_at = 0. }
  in
  t.paths <- T.Client.path_fraction t;
  t

(* the streams the client counts against max_streams *)
let n_streams t = T.Client.n_streams t
