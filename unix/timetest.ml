(* Offline checks of Tor.Timesync: the Date: parser and the verdict. *)

let failed = ref 0

let check name ok =
  Printf.printf "%s %s\n" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failed

let relay =
  { Tor.Netdoc.nickname = "r"; rsa_id = String.make 20 '\000'; ip = Ipaddr.V4.localhost; or_port = 9001;
    dir_port = 0; flags = []; bw = 1; md_digest = "" }

let samples offsets = List.map (fun o -> { Tor.Timesync.relay; result = Ok (o, 0.3) }) offsets

let () =
  let module T = Tor.Timesync in
  check "Date: IMF-fixdate" (T.parse_http_date " Sun, 06 Nov 1994 08:49:37 GMT\r" = Some 784111777.);
  check "Date: unknown month" (T.parse_http_date "Sun, 06 Foo 1994 08:49:37 GMT" = None);
  check "Date: garbage" (T.parse_http_date "yesterday" = None);
  check "Date: impossible day" (T.parse_http_date "Sun, 31 Feb 1994 08:49:37 GMT" = None);
  let resp = "HTTP/1.0 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Type: text/plain\r\n\r\nonion-key" in
  check "Date: from a reply head" (T.date_of_response resp = Some 784111777.);
  check "Date: header name in any case" (T.date_of_response "HTTP/1.0 404 Not found\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n" = Some 784111777.);
  check "Date: not taken from the body" (T.date_of_response "HTTP/1.0 200 OK\r\n\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n" = None);
  let now = 1000. and window = (0., 2000.) in
  let v = T.judge ~quorum:5 ~tolerance:2. ~max_rtt:4. ~now ~window (samples [ 0.1; 0.3; -0.2; 0.4; 0.0; 50.; -30. ]) in
  check "quorum: 5 of 7 agree, two liars ignored" (v.agreeing = 5 && v.offset = Some 0.1 && v.in_window);
  let v = T.judge ~quorum:5 ~tolerance:2. ~max_rtt:4. ~now ~window (samples [ 0.1; 0.3; -0.2; 0.4; 50.; 51.; -30. ]) in
  check "quorum: 4 of 7 is not enough" (v.agreeing = 4 && v.offset = None && not v.in_window);
  let v = T.judge ~quorum:5 ~tolerance:2. ~max_rtt:4. ~now ~window (samples [ 3600.; 3600.5; 3601.; 3599.; 3600.2 ]) in
  check "window: an agreed time outside it is flagged and not offered" (v.raw_offset = Some 3600.2 && v.offset = None && not v.in_window);
  let failures = [ { T.relay; result = Error "timeout" }; { T.relay; result = Error "timeout" } ] in
  let v = T.judge ~quorum:5 ~tolerance:2. ~max_rtt:4. ~now ~window (samples [ 0.; 0.1; 0.2; 0.3; 0.4 ] @ failures) in
  check "failed relays do not count" (v.agreeing = 5 && v.offset = Some 0.2);
  check "no answers" ((T.judge ~quorum:5 ~tolerance:2. ~max_rtt:4. ~now ~window failures).median = None);
  let six_failed = List.init 6 (fun _ -> { T.relay; result = Error "timeout" }) in
  let v = T.judge ~quorum:5 ~tolerance:2. ~max_rtt:4. ~now ~window (samples [ 0.; 0.1; 0.2; 0.3; 0.4 ] @ six_failed) in
  check "a quorum that is not a majority of the chosen relays is not enough" (v.agreeing = 5 && v.offset = None && v.raw_offset = None);
  let slow = List.map (fun o -> { T.relay; result = Ok (o, 9.) }) [ 30.; 30.; 30. ] in
  let v = T.judge ~quorum:5 ~tolerance:2. ~max_rtt:4. ~now ~window (samples [ 0.; 0.1; 0.2; 0.3; 0.4 ] @ slow) in
  check "round trips over the cap do not count" (v.agreeing = 5 && v.offset = Some 0.2);
  let v = T.judge ~quorum:5 ~tolerance:2. ~max_rtt:4. ~now ~window slow in
  check "only slow samples: no verdict" (v.median = None && v.offset = None);
  let md ?(family = []) ?(ids = []) () =
    { Tor.Netdoc.digest = ""; ntor_key = String.make 32 'k'; ed_id = None; policy = `Reject [ (1, 65535) ];
      policy6 = `Reject [ (1, 65535) ]; family = Option.get (Tor.Netdoc.parse_family (String.concat " " ("family" :: family)));
      crowded = false; family_ids = ids }
  in
  let ra = { relay with rsa_id = String.make 20 'a' } and rb = { relay with rsa_id = String.make 20 'b' } in
  let rel = Tor.Client.related in
  check "family: a shared family ID relates two relays" (rel (md ~ids:[ "ed25519:X" ] ()) ra (md ~ids:[ "ed25519:Y"; "ed25519:X" ] ()) rb);
  check "family: different family IDs do not" (not (rel (md ~ids:[ "ed25519:X" ] ()) ra (md ~ids:[ "ed25519:Y" ] ()) rb));
  check "family: a one-sided \"family\" listing does not (C tor needs both)" (not (rel (md ()) ra (md ~family:[ "$" ^ Tor.Wire.hex ra.rsa_id ] ()) rb));
  check "family: a mutual \"family\" listing does"
    (rel (md ~family:[ "$" ^ Tor.Wire.hex rb.rsa_id ] ()) ra (md ~family:[ "$" ^ Tor.Wire.hex ra.rsa_id ] ()) rb);
  check "family: no declarations, no relation" (not (rel (md ()) ra (md ()) rb));
  if !failed > 0 then exit 1
