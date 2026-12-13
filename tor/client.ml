(* High-level client: directory bootstrap, path selection, circuit pool. *)

open Lwt.Syntax

let src = Logs.Src.create "tor.client" ~doc:"Tor client"

module Log = (val Logs.src_log src : Logs.LOG)

type cache = {
  load : string -> string option Lwt.t;
  store : string -> string -> unit Lwt.t;
}

let no_cache = { load = (fun _ -> Lwt.return_none); store = (fun _ _ -> Lwt.return_unit) }

type pooled = { circ : Circuit.t; exit_md : Netdoc.microdesc }

type t = {
  net : Io.net;
  cache : cache;
  mutable consensus : Netdoc.consensus;
  mutable certs : Netdoc.authority_cert list;
  mds : (string, Netdoc.microdesc) Hashtbl.t; (* by md digest *)
  mutable guard : Netdoc.relay;
  mutable guard_chan : Channel.t option;
  chan_lock : Lwt_mutex.t;
  pool : (string, pooled list) Hashtbl.t; (* isolation key -> circuits *)
  build_lock : Lwt_mutex.t;
  max_dirtiness : float;
}

let trusted = List.map (fun (_, v3, _, _, _) -> v3) Dirs_data.authorities

(* ---------- HTTP over BEGIN_DIR ---------- *)

let http_get circ path =
  let* s = Circuit.begin_dir circ in
  let* () = Circuit.write s (Printf.sprintf "GET %s HTTP/1.0\r\n\r\n" path) in
  let b = Buffer.create 65536 in
  let rec loop () =
    let* d = Circuit.read s in
    match d with Some d -> Buffer.add_string b d; loop () | None -> Lwt.return_unit
  in
  let* () = loop () in
  let resp = Buffer.contents b in
  match Netdoc.find_after resp ~from:0 "\r\n\r\n" with
  | None -> Lwt.fail_with ("bad HTTP response for " ^ path)
  | Some i ->
      let status = String.sub resp 0 (min (String.length resp) 15) in
      if not (Wire.starts_with ~prefix:"HTTP/1.0 200" status || Wire.starts_with ~prefix:"HTTP/1.1 200" status)
      then Lwt.fail_with (Printf.sprintf "%s: %s" path (String.trim (String.sub resp 0 (min 60 (String.length resp)))))
      else Lwt.return (String.sub resp i (String.length resp - i))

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

let pick c pos ~exclude =
  let cand =
    Array.to_list c.Netdoc.relays
    |> List.filter (fun r ->
           usable r
           && (not (List.exists (fun x -> x r) exclude))
           && (match pos with
               | `Guard -> Netdoc.has_flag r "Guard" && Netdoc.has_flag r "Stable" && Netdoc.has_flag r "V2Dir"
               | `Exit -> Netdoc.has_flag r "Exit" && not (Netdoc.has_flag r "BadExit")
               | `Middle -> true))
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

let in_family (md : Netdoc.microdesc) (r : Netdoc.relay) =
  List.exists (fun f -> String.uppercase_ascii f = "$" ^ Wire.hex r.rsa_id) md.family

(* Same family: either lists the other in "family", or both carry a common
   family ID (newer relays may declare only "family-ids"). *)
let related (ma : Netdoc.microdesc) (a : Netdoc.relay) (mb : Netdoc.microdesc) (b : Netdoc.relay) =
  in_family ma b || in_family mb a || List.exists (fun id -> List.mem id mb.family_ids) ma.family_ids

(* ---------- Channels ---------- *)

let relay_ed t (r : Netdoc.relay) =
  Option.bind (Hashtbl.find_opt t.mds r.md_digest) (fun (m : Netdoc.microdesc) -> m.ed_id)

let guard_channel t =
  Lwt_mutex.with_lock t.chan_lock (fun () ->
      match t.guard_chan with
      | Some c when Channel.alive c -> Lwt.return c
      | _ -> (
          let g = t.guard in
          let* r = Channel.connect t.net ~addr:g.ip ~port:g.or_port ~rsa_id:g.rsa_id ?ed_id:(relay_ed t g) () in
          match r with
          | Ok c -> t.guard_chan <- Some c; Lwt.return c
          | Error e -> Lwt.fail_with ("guard: " ^ e)))

(* ---------- Directory ---------- *)

let fetch_mds t circ (relays : Netdoc.relay list) =
  let missing = List.filter (fun (r : Netdoc.relay) -> not (Hashtbl.mem t.mds r.md_digest)) relays in
  if missing = [] then Lwt.return_unit
  else
    let path =
      "/tor/micro/d/" ^ String.concat "-" (List.map (fun (r : Netdoc.relay) -> Wire.b64_encode_nopad r.md_digest) missing)
    in
    let* body = http_get circ path in
    let parsed = Netdoc.parse_microdescs body in
    Log.debug (fun m -> m "microdescs: asked %d, got %d bytes, parsed %d, matched %d" (List.length missing)
      (String.length body) (List.length parsed)
      (List.length (List.filter (fun (md : Netdoc.microdesc) -> List.exists (fun (r : Netdoc.relay) -> r.md_digest = md.digest) missing) parsed)));
    if parsed = [] then Log.debug (fun m -> m "body: %S" (String.sub body 0 (min 600 (String.length body))));
    List.iter
      (fun (md : Netdoc.microdesc) ->
        (* only accept microdescs whose digest a verified consensus lists *)
        if List.exists (fun (r : Netdoc.relay) -> r.md_digest = md.digest) missing then
          Hashtbl.replace t.mds md.digest md)
      parsed;
    Lwt.return_unit

let get_consensus_from net circ ~cache ~certs =
  let now = net.Io.now () in
  let* certs =
    let valid = List.filter (fun (c : Netdoc.authority_cert) -> c.expires > now) certs in
    if List.length valid >= List.length trusted / 2 + 1 then Lwt.return valid
    else
      let* body = http_get circ ("/tor/keys/fp/" ^ String.concat "+" trusted) in
      let cs = Netdoc.parse_authority_certs body in
      Log.info (fun m -> m "fetched %d valid authority certificates" (List.length cs));
      let* () = cache.store "certs" body in
      Lwt.return cs
  in
  let* text = http_get circ "/tor/status-vote/current/consensus-microdesc" in
  let c = Netdoc.parse_consensus text in
  match Netdoc.verify_consensus ~now ~trusted ~certs c with
  | Error e -> Lwt.fail_with e
  | Ok n ->
      Log.info (fun m -> m "consensus verified: %d relays, %d authority signatures" (Array.length c.relays) n);
      let* () = cache.store "consensus" text in
      Lwt.return (c, certs)

let load_cached net cache =
  let* ct = cache.load "certs" in
  let certs = match ct with Some b -> (try Netdoc.parse_authority_certs b with _ -> []) | None -> [] in
  let* cc = cache.load "consensus" in
  match cc with
  | None -> Lwt.return (None, certs)
  | Some text -> (
      try
        let c = Netdoc.parse_consensus text in
        match Netdoc.verify_consensus ~now:(net.Io.now ()) ~trusted ~certs c with
        | Ok _ when c.valid_until > net.now () -> Lwt.return (Some c, certs)
        | _ -> Lwt.return (None, certs)
      with _ -> Lwt.return (None, certs))

let rec bootstrap_dir net ~cache ~certs tries =
  let fallbacks = Array.of_list Dirs_data.fallbacks in
  let ip, port, id = fallbacks.(Wire.random_int (Array.length fallbacks)) in
  Log.info (fun m -> m "bootstrapping from fallback %s:%d" ip port);
  Lwt.catch
    (fun () ->
      let* ch = Channel.connect net ~addr:(Ipaddr.V4.of_string_exn ip) ~port ~rsa_id:(Wire.of_hex id) () in
      match ch with
      | Error e -> Lwt.fail_with e
      | Ok ch ->
          let* circ = Circuit.create_fast net ch in
          let* r = get_consensus_from net circ ~cache ~certs in
          let* () = Circuit.destroy circ in
          Channel.close ch "done";
          Lwt.return r)
    (fun e ->
      Log.warn (fun m -> m "fallback %s failed: %s" ip (Printexc.to_string e));
      if tries <= 1 then Lwt.fail e else bootstrap_dir net ~cache ~certs (tries - 1))

let choose_guard c ~exclude =
  match pick c `Guard ~exclude with Some g -> g | None -> failwith "no guard candidates"

(* A one-hop dir circuit through our guard (CREATE_FAST: the TLS link
   already authenticated the guard). *)
let with_dir_circ t f =
  let* ch = guard_channel t in
  let* circ = Circuit.create_fast t.net ch in
  Lwt.finalize (fun () -> f circ) (fun () -> Circuit.destroy circ)

let create ?(cache = no_cache) ?guard_id ?(max_dirtiness = 600.) net =
  let* cached, certs = load_cached net cache in
  let* consensus, certs =
    match cached with
    | Some c -> Log.info (fun m -> m "using cached consensus"); Lwt.return (c, certs)
    | None -> bootstrap_dir net ~cache ~certs 5
  in
  let guard =
    match guard_id with
    | Some id -> (
        match Array.find_opt (fun (r : Netdoc.relay) -> Wire.hex r.rsa_id = String.uppercase_ascii id) consensus.relays with
        | Some g -> g
        | None -> Log.warn (fun m -> m "configured guard %s not in consensus" id); choose_guard consensus ~exclude:[])
    | None -> choose_guard consensus ~exclude:[]
  in
  Log.info (fun m -> m "guard: %s %s (%a)" guard.nickname (Wire.hex guard.rsa_id) Ipaddr.V4.pp guard.ip);
  let t =
    { net; cache; consensus; certs; mds = Hashtbl.create 64; guard; guard_chan = None;
      chan_lock = Lwt_mutex.create (); pool = Hashtbl.create 7; build_lock = Lwt_mutex.create ();
      max_dirtiness }
  in
  Lwt.return t

let guard_fingerprint t = Wire.hex t.guard.rsa_id

(* Background consensus refresh via the guard. *)
let refresh t =
  let* r =
    Lwt.catch
      (fun () -> Lwt.map Option.some (with_dir_circ t (fun circ -> get_consensus_from t.net circ ~cache:t.cache ~certs:t.certs)))
      (fun e -> Log.warn (fun m -> m "consensus refresh failed: %s" (Printexc.to_string e)); Lwt.return_none)
  in
  (match r with Some (c, certs) -> t.consensus <- c; t.certs <- certs | None -> ());
  Lwt.return_unit

let rec refresher t =
  let now = t.net.now () in
  let c = t.consensus in
  let delay = max 60. (c.fresh_until -. now +. random_float () *. max 60. ((c.valid_until -. c.fresh_until) *. 0.5)) in
  let* () = t.net.sleep delay in
  let* () = refresh t in
  refresher t

(* ---------- Circuits ---------- *)

(* guard -> [mid] -> [last]. None, without building anything, when a
   microdescriptor is missing, [last_ok] rejects the last hop's, or two of
   the three hops are in one family. *)
let three_hops t ?(last_ok = fun _ -> true) (mid : Netdoc.relay) (last : Netdoc.relay) =
  let g = t.guard in
  let* () = with_dir_circ t (fun circ -> fetch_mds t circ [ g; mid; last ]) in
  let md r = Hashtbl.find_opt t.mds r.Netdoc.md_digest in
  match md g, md mid, md last with
  | Some mg, Some mm, Some ml
    when last_ok ml
         && not (related mg g mm mid || related mg g ml last || related mm mid ml last) ->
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

let build_circuit t ~port =
  let c = t.consensus in
  let g = t.guard in
  let rec attempt n =
    if n = 0 then Lwt.fail_with "could not find a path"
    else
      match pick c `Exit ~exclude:[ not_ g ] with
      | None -> Lwt.fail_with "no exit candidates"
      | Some ex -> (
          match pick c `Middle ~exclude:[ not_ g; not_ ex ] with
          | None -> Lwt.fail_with "no middle candidates"
          | Some mid -> (
              let* r = three_hops t ~last_ok:(fun me -> Netdoc.policy_allows me port) mid ex in
              match r with
              | Some (circ, me) ->
                  Log.info (fun m -> m "circuit built: %s -> %s -> %s (port %d)" g.nickname mid.nickname ex.nickname port);
                  Lwt.return { circ; exit_md = me }
              | None -> attempt (n - 1)))
  in
  attempt 8

(* guard -> middle -> [last], for a directory request to [last] itself:
   BEGIN_DIR at the last hop, as for onion-service descriptor fetches. *)
let build_circuit_to t (last : Netdoc.relay) =
  let c = t.consensus in
  let g = t.guard in
  let rec attempt n =
    if n = 0 then Lwt.fail_with ("could not find a path to " ^ last.nickname)
    else
      match pick c `Middle ~exclude:[ not_ g; not_ last ] with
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

let fresh t p =
  Circuit.alive p.circ && t.net.now () -. p.circ.Circuit.created_at < t.max_dirtiness

(* Get (or build) a circuit for [isolation] whose exit allows [port]. *)
let circuit_for t ~isolation ~port =
  Lwt_mutex.with_lock t.build_lock (fun () ->
      let existing = Option.value ~default:[] (Hashtbl.find_opt t.pool isolation) in
      let live = List.filter (fun p -> Circuit.alive p.circ) existing in
      (* retire dirty circuits with no streams left *)
      List.iter (fun p -> if not (fresh t p) && Circuit.n_streams p.circ = 0 then Lwt.async (fun () -> Circuit.destroy p.circ)) live;
      let live = List.filter (fun p -> Circuit.alive p.circ) live in
      Hashtbl.replace t.pool isolation live;
      match List.find_opt (fun p -> fresh t p && Netdoc.policy_allows p.exit_md port) live with
      | Some p -> Lwt.return p.circ
      | None ->
          let rec retry n =
            Lwt.catch (fun () -> build_circuit t ~port)
              (fun e ->
                Log.warn (fun m -> m "circuit build failed: %s" (Printexc.to_string e));
                if n <= 1 then Lwt.fail e else retry (n - 1))
          in
          let* p = retry 3 in
          Hashtbl.replace t.pool isolation (p :: live);
          Lwt.return p.circ)

(* Destroy circuits past max_dirtiness that carry no streams, and drop dead
   ones, across all isolation keys (keys are per client/port, so many are
   never looked up again). *)
let sweep t =
  let keys = Hashtbl.fold (fun k _ acc -> k :: acc) t.pool [] in
  List.iter
    (fun k ->
      let ps = Hashtbl.find t.pool k in
      let keep, drop = List.partition (fun p -> Circuit.alive p.circ && (fresh t p || Circuit.n_streams p.circ > 0)) ps in
      List.iter (fun p -> Lwt.async (fun () -> Circuit.destroy p.circ)) drop;
      if keep = [] then Hashtbl.remove t.pool k else Hashtbl.replace t.pool k keep)
    keys

let n_circuits t = Hashtbl.fold (fun _ ps acc -> acc + List.length ps) t.pool 0

let rec janitor t =
  let* () = t.net.sleep 60. in
  sweep t;
  janitor t

let connect t ?(isolation = "") ~host ~port () =
  let rec go n =
    let* circ = circuit_for t ~isolation ~port in
    Lwt.catch (fun () -> Circuit.connect circ ~host ~port)
      (fun e ->
        match e with
        | Circuit.Circuit_closed _ when n > 1 -> go (n - 1)
        | Circuit.Stream_error r when n > 1 && (r = "END EXITPOLICY" || r = "timeout") -> go (n - 1)
        | e -> Lwt.fail e)
  in
  go 3

let resolve t ?(isolation = "") host =
  let* circ = circuit_for t ~isolation ~port:443 in
  Circuit.resolve circ host
