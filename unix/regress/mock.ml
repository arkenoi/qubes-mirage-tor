(* A mock Tor network for the regression tests, after the recheck's
   pooltest/prototest: one in-memory guard link, behind which every hop of
   every circuit is simulated (real ntor and CREATE_FAST handshakes, relay
   crypto, EXTEND2, BEGIN, BEGIN_DIR with a small HTTP server). The real
   Channel, Circuit and Client code runs on top. *)

open Lwt.Syntax
module T = Tor
module R = T.Cell.Relay
module X = Mirage_crypto_ec.X25519

(* Time for the code under test: [scale] times faster than real time, like
   the fast mirage-sleep/mirage-mtime the TCP stack is linked with. *)
let scale () = match Sys.getenv_opt "TIME_SCALE" with Some s -> float_of_string s | None -> 1.
let t0 = Unix.gettimeofday ()
let now () = t0 +. ((Unix.gettimeofday () -. t0) *. scale ())
let sleep s = Lwt_unix.sleep (s /. scale ())

(* real seconds, for the test's own waiting *)
let real_sleep = Lwt_unix.sleep

let net = { T.Io.connect_tls = (fun _ _ -> Lwt.return (Error "no network in this test")); now; sleep }

let () = Mirage_crypto_rng_unix.use_default ()
let b_secret, b_pub = X.gen_key ()

let ntor_server hdata =
  let open T.Crypto in
  let id = String.sub hdata 0 20 and b = String.sub hdata 20 32 and x = String.sub hdata 52 32 in
  let y, ypub = X.gen_key () in
  let dh s p = match X.key_exchange s p with Ok v -> v | Error _ -> failwith "dh" in
  let secret_input = String.concat "" [ dh y x; dh b_secret x; id; b; x; ypub; Ntor.protoid ] in
  let key_seed = hmac_sha256 ~key:Ntor.t_key secret_input in
  let verify = hmac_sha256 ~key:Ntor.t_verify secret_input in
  let auth = hmac_sha256 ~key:Ntor.t_mac (String.concat "" [ verify; id; b; ypub; x; Ntor.protoid; "Server" ]) in
  let k = hkdf_expand ~prk:key_seed ~info:Ntor.m_expand 72 in
  (layer_of_keys ~df:(String.sub k 20 20) ~db:(String.sub k 0 20) ~kf:(String.sub k 56 16) ~kb:(String.sub k 40 16), ypub ^ auth)

type circ = {
  mutable layers : T.Crypto.layer array;
  dirs : (int, Buffer.t) Hashtbl.t; (* BEGIN_DIR streams: request so far *)
  (* the exit's side of the circuit's flow control: its package window
     (honoured only when the relay's [windowed] is set), the DATA cells it
     sent, and the digest of every 100th one, which the client's next
     circuit SENDME must carry *)
  mutable cpackage : int;
  mutable data_sent : int;
  digests : string Queue.t;
}

type relay = {
  circs : (int32, circ) Hashtbl.t;
  to_client : string -> unit;
  mutable creates : int;
  mutable destroys : int;
  mutable begins : int;
  mutable begin_data : (int32 * string) list; (* BEGIN cells: circuit id and body, newest first *)
  mutable ends_from_client : int;
  mutable end_reasons : (int32 * int * int) list; (* ENDs from the client: circuit, stream, reason byte (-1: none), newest first *)
  mutable data_from_client : int;
  client_bytes : Buffer.t; (* what DATA cells to exit streams (not BEGIN_DIR) carried, in order *)
  (* what a BEGIN gets: [`Connected], [`End reason] or [`Silent]; [n] counts BEGINs on this circuit *)
  mutable on_begin : circ:int32 -> n:int -> [ `Connected | `End of int | `Silent ];
  begins_per_circ : (int32, int) Hashtbl.t;
  mutable fill : int; (* after CONNECTED: this many DATA cells of 498 bytes, 500 at once, then 50 per stream SENDME *)
  sent_cells : (int32 * int, int) Hashtbl.t; (* (circuit, stream) -> DATA cells sent *)
  mutable fill_end : bool; (* ... and then END *)
  mutable last_begin : (int32 * circ * int * int) option; (* circuit id, circuit, hop, stream of the last CONNECTED *)
  (* BEGIN_DIR: [serve ~hop path] is the HTTP response body (None: 404) *)
  mutable serve : hop:int -> string -> string option;
  mutable dir_requests : (int * string) list; (* (hop, path), newest first *)
  mutable trickle : float option; (* seconds between bytes of a directory reply *)
  mutable not_modified : bool; (* a directory request with If-Modified-Since gets 304, as C tor's caches answer one for the consensus they hold *)
  mutable dir_bytes : int; (* bytes of directory replies sent *)
  mutable dir_heads : string list; (* directory requests as sent (head), newest first *)
  mutable error_status : string; (* the status line when [serve] has nothing *)
  (* what a RESOLVE gets: [`Resolved body] (a RESOLVED cell), [`End reason]
     or [`Silent]; [name] as the cell carried it, without its NUL *)
  mutable on_resolve : circ:int32 -> name:string -> [ `Resolved of string | `End of int | `Silent ];
  mutable resolves : (int32 * string) list; (* RESOLVE cells: circuit id and body, newest first *)
  mutable resolve_data : int; (* DATA cells of 498 bytes the exit sends on a RESOLVE stream before its RESOLVED *)
  (* flow control: with [windowed], the exit sends no more DATA on a
     circuit than its window (1000, and 100 more a SENDME) allows, as a
     real exit; stream fills are always held to the stream window *)
  mutable windowed : bool;
  credit : (int32 * int, int) Hashtbl.t; (* (circuit, stream) -> DATA cells the stream window still allows *)
  mutable circ_sendmes : int; (* circuit SENDMEs from the client *)
  mutable sendme_bad : int; (* ... whose digest was not the one expected, or that came with nothing to acknowledge *)
  mutable stream_sendmes : int; (* stream SENDMEs from the client *)
  (* handshakes: how the [n]th CREATE2 or CREATE_FAST ([create]) or EXTEND2
     (arriving at hop [hop]) is answered: at once, after a delay, or by a
     DESTROY after a delay (a hop that is black-holed, or refuses) *)
  mutable answer : create:bool -> n:int -> hop:int -> [ `Now | `After of float | `Destroy_after of float ];
  mutable extends : int;
  mutable extended : (int32 * string) list; (* EXTEND2s: circuit id and the RSA identity named, newest first *)
  mutable handshakes_at : (float * bool * int) list; (* CREATEs (true) and EXTEND2s: when, at which hop; newest first *)
  mutable dir_delay : float; (* each directory reply waits this long *)
  dir_out : (int32 * int, string array * int ref * int ref) Hashtbl.t; (* with [windowed]: a directory reply's parts, and how far each was sent *)
  mutable dir_at : float list; (* when each directory request came, newest first *)
  (* when set, an exit of its own: it gets every BEGIN, DATA, END and SENDME
     (circuit id, circuit, hop, the cell's digest), see exitsim.ml *)
  mutable exit : (int32 -> circ -> hop:int -> digest:string -> R.msg -> unit) option;
}

(* a RESOLVED record: type, value, TTL *)
let rr typ v ttl = String.make 1 (Char.chr typ) ^ String.make 1 (Char.chr (String.length v)) ^ v ^ T.Wire.be32 ttl

let send_cell r c = r.to_client (T.Cell.encode ~circid_len:4 c)

let reply r id (c : circ) ~hop (m : R.msg) =
  let body, digest = T.Crypto.seal (Array.sub c.layers 0 (hop + 1)) hop (R.encode_plain m) in
  if m.rcmd = R.data && hop = Array.length c.layers - 1 then begin
    c.cpackage <- c.cpackage - 1;
    c.data_sent <- c.data_sent + 1;
    if c.data_sent mod 100 = 0 then Queue.push digest c.digests
  end;
  send_cell r { T.Cell.circ = id; cmd = T.Cell.relay; body }

(* [n] DATA cells from the last hop of circuit [id] to stream [sid],
   whatever the windows: a hostile exit *)
let flood ?(data = String.make 498 'F') r ~circ:id ~stream:sid n =
  match Hashtbl.find_opt r.circs id with
  | None -> ()
  | Some ci ->
      let hop = Array.length ci.layers - 1 in
      for _ = 1 to n do
        reply r id ci ~hop { R.rcmd = R.data; stream = sid; data }
      done

(* up to [n] more cells of a directory reply held back by the stream
   window, then its END *)
let dir_send r id c ~hop sid n =
  match Hashtbl.find_opt r.dir_out (id, sid) with
  | None -> ()
  | Some (parts, i, o) ->
      let k = ref n in
      while !k > 0 && !i < Array.length parts do
        let p = parts.(!i) in
        if !o >= String.length p then (incr i; o := 0)
        else begin
          let m = min R.max_data (String.length p - !o) in
          reply r id c ~hop { R.rcmd = R.data; stream = sid; data = String.sub p !o m };
          o := !o + m;
          decr k
        end
      done;
      if !i >= Array.length parts || (!i = Array.length parts - 1 && !o >= String.length parts.(!i)) then begin
        Hashtbl.remove r.dir_out (id, sid);
        reply r id c ~hop { R.rcmd = R.end_; stream = sid; data = "\006" }
      end

let rec http_reply ?(req = "") ?(delayed = false) r id c ~hop sid path =
  if not delayed then r.dir_at <- now () :: r.dir_at;
  if r.dir_delay > 0. && not delayed then
    Lwt.async (fun () -> let* () = sleep r.dir_delay in http_reply ~req ~delayed:true r id c ~hop sid path; Lwt.return_unit)
  else begin
  r.dir_requests <- (hop, path) :: r.dir_requests;
  r.dir_heads <- req :: r.dir_heads;
  let ims = T.Netdoc.find_after req ~from:0 "\r\nIf-Modified-Since: " <> None in
  let served = if ims && r.not_modified then None else r.serve ~hop path in
  let head =
    if ims && r.not_modified then "HTTP/1.0 304 Not modified\r\n\r\n"
    else match served with Some _ -> "HTTP/1.0 200 OK\r\n\r\n" | None -> r.error_status ^ "\r\n\r\n"
  in
  let body = Option.value ~default:"" served in
  r.dir_bytes <- r.dir_bytes + String.length head + String.length body;
  let send_data s =
    let rec go o =
      if o < String.length s then begin
        let n = min R.max_data (String.length s - o) in
        reply r id c ~hop { R.rcmd = R.data; stream = sid; data = String.sub s o n };
        go (o + n)
      end
    in
    go 0
  in
  match r.trickle with
  | None when r.windowed ->
      (* as the stream window allows: 500 cells, then 50 a SENDME; the
         body is not copied into one response first *)
      Hashtbl.replace r.dir_out (id, sid) ([| head; body |], ref 0, ref 0);
      dir_send r id c ~hop sid 500
  | _ ->
  let resp = head ^ body in
  match r.trickle with
  | None ->
      send_data resp;
      reply r id c ~hop { R.rcmd = R.end_; stream = sid; data = "\006" }
  | Some gap ->
      Lwt.async (fun () ->
          let rec go i =
            if i >= String.length resp then Lwt.return_unit
            else (
              send_data (String.make 1 resp.[i]);
              let* () = sleep gap in
              go (i + 1))
          in
          go 0)
  end

(* [n] more DATA cells of credit for a stream, and as many sent as the
   windows allow, until [r.fill] in all; then END if [fill_end] *)
let send_fill r id ci ~hop sid n =
  match Hashtbl.find_opt r.sent_cells (id, sid) with
  | None -> ()
  | Some sent ->
      let credit = n + Option.value ~default:0 (Hashtbl.find_opt r.credit (id, sid)) in
      let k = min credit (r.fill - sent) in
      let k = if r.windowed then max 0 (min k ci.cpackage) else k in
      Hashtbl.replace r.credit (id, sid) (credit - k);
      for _ = 1 to k do
        reply r id ci ~hop { R.rcmd = R.data; stream = sid; data = String.make 498 'D' }
      done;
      Hashtbl.replace r.sent_cells (id, sid) (sent + k);
      if sent + k >= r.fill && k > 0 || (r.fill = 0 && sent = 0) then
        if r.fill_end then (Hashtbl.remove r.sent_cells (id, sid); reply r id ci ~hop { R.rcmd = R.end_; stream = sid; data = "\006" })

(* a handshake's answer, as [r.answer] says *)
let answering r ~create ~n ~hop id f =
  r.handshakes_at <- (now (), create, hop) :: r.handshakes_at;
  let destroy () = Hashtbl.remove r.circs id; send_cell r { T.Cell.circ = id; cmd = T.Cell.destroy; body = "\000" } in
  match r.answer ~create ~n ~hop with
  | `Now -> f ()
  | `After d -> Lwt.async (fun () -> let* () = sleep d in if Hashtbl.mem r.circs id then f (); Lwt.return_unit)
  | `Destroy_after d -> Lwt.async (fun () -> let* () = sleep d in destroy (); Lwt.return_unit)

let on_cell r (c : T.Cell.t) =
  if c.cmd = T.Cell.create2 then begin
    r.creates <- r.creates + 1;
    let layer, rep = ntor_server (String.sub c.body 4 84) in
    Hashtbl.replace r.circs c.circ { layers = [| layer |]; dirs = Hashtbl.create 1; cpackage = 1000; data_sent = 0; digests = Queue.create () };
    answering r ~create:true ~n:r.creates ~hop:0 c.circ (fun () ->
        send_cell r { T.Cell.circ = c.circ; cmd = T.Cell.created2; body = T.Wire.be16 64 ^ rep })
  end
  else if c.cmd = T.Cell.create_fast then begin
    r.creates <- r.creates + 1;
    let x = String.sub c.body 0 20 in
    let y = T.Wire.random 20 in
    let k = T.Crypto.kdf_tor (x ^ y) 92 in
    let kh = String.sub k 0 20 and df = String.sub k 20 20 and db = String.sub k 40 20
    and kf = String.sub k 60 16 and kb = String.sub k 76 16 in
    Hashtbl.replace r.circs c.circ
      { layers = [| T.Crypto.layer_of_keys ~df:db ~db:df ~kf:kb ~kb:kf |]; dirs = Hashtbl.create 1; cpackage = 1000; data_sent = 0;
        digests = Queue.create () };
    send_cell r { T.Cell.circ = c.circ; cmd = T.Cell.created_fast; body = y ^ kh }
  end
  else if c.cmd = T.Cell.destroy then (r.destroys <- r.destroys + 1; Hashtbl.remove r.circs c.circ)
  else if c.cmd = T.Cell.relay || c.cmd = T.Cell.relay_early then
    match Hashtbl.find_opt r.circs c.circ with
    | None -> ()
    | Some ci -> (
        match T.Crypto.unseal ci.layers c.body with
        | None -> prerr_endline "mock: unrecognised relay cell"
        | Some (hop, plain, digest) -> (
            match R.decode_plain plain with
            | Error _ -> ()
            | Ok m when r.exit <> None && List.mem m.rcmd [ R.begin_; R.data; R.end_; R.sendme ] && not (Hashtbl.mem ci.dirs m.stream) ->
                if m.rcmd = R.begin_ then (r.begins <- r.begins + 1; r.begin_data <- (c.circ, m.data) :: r.begin_data);
                Option.iter (fun f -> f c.circ ci ~hop ~digest m) r.exit
            | Ok m ->
                if m.rcmd = R.extend2 then begin
                  let n = String.length m.data in
                  let layer, rep = ntor_server (String.sub m.data (n - 84) 84) in
                  r.extends <- r.extends + 1;
                  (* the link specifier of type 2 *)
                  let rec rsa i = if i + 2 > n then "" else if m.data.[i] = '\002' then String.sub m.data (i + 2) 20 else rsa (i + 2 + Char.code m.data.[i + 1]) in
                  r.extended <- (c.circ, rsa 1) :: r.extended;
                  ci.layers <- Array.append ci.layers [| layer |];
                  answering r ~create:false ~n:r.extends ~hop c.circ (fun () ->
                      reply r c.circ ci ~hop { R.rcmd = R.extended2; stream = 0; data = T.Wire.be16 64 ^ rep })
                end
                else if m.rcmd = R.establish_rendezvous then
                  reply r c.circ ci ~hop { R.rcmd = R.rendezvous_established; stream = 0; data = "" }
                else if m.rcmd = R.begin_ then begin
                  r.begins <- r.begins + 1;
                  r.begin_data <- (c.circ, m.data) :: r.begin_data;
                  let n = 1 + Option.value ~default:0 (Hashtbl.find_opt r.begins_per_circ c.circ) in
                  Hashtbl.replace r.begins_per_circ c.circ n;
                  match r.on_begin ~circ:c.circ ~n with
                  | `Silent -> ()
                  | `End reason -> reply r c.circ ci ~hop { R.rcmd = R.end_; stream = m.stream; data = T.Wire.be8 reason }
                  | `Connected ->
                      reply r c.circ ci ~hop { R.rcmd = R.connected; stream = m.stream; data = "" };
                      r.last_begin <- Some (c.circ, ci, hop, m.stream);
                      Hashtbl.replace r.sent_cells (c.circ, m.stream) 0;
                      send_fill r c.circ ci ~hop m.stream 500
                end
                else if m.rcmd = R.resolve then begin
                  r.resolves <- (c.circ, m.data) :: r.resolves;
                  let name = match String.index_opt m.data '\000' with Some i -> String.sub m.data 0 i | None -> m.data in
                  match r.on_resolve ~circ:c.circ ~name with
                  | `Silent -> ()
                  | `End reason -> reply r c.circ ci ~hop { R.rcmd = R.end_; stream = m.stream; data = T.Wire.be8 reason }
                  | `Resolved body ->
                      for _ = 1 to r.resolve_data do
                        reply r c.circ ci ~hop { R.rcmd = R.data; stream = m.stream; data = String.make 498 'D' }
                      done;
                      reply r c.circ ci ~hop { R.rcmd = R.resolved; stream = m.stream; data = body }
                end
                else if m.rcmd = R.begin_dir then begin
                  Hashtbl.replace ci.dirs m.stream (Buffer.create 64);
                  reply r c.circ ci ~hop { R.rcmd = R.connected; stream = m.stream; data = "" }
                end
                else if m.rcmd = R.data then begin
                  r.data_from_client <- r.data_from_client + 1;
                  match Hashtbl.find_opt ci.dirs m.stream with
                  | None -> Buffer.add_string r.client_bytes m.data
                  | Some b ->
                      Buffer.add_string b m.data;
                      let req = Buffer.contents b in
                      if T.Netdoc.find_after req ~from:0 "\r\n\r\n" <> None then begin
                        Hashtbl.remove ci.dirs m.stream;
                        let path = match String.split_on_char ' ' req with _ :: p :: _ -> p | _ -> "" in
                        http_reply ~req r c.circ ci ~hop m.stream path
                      end
                end
                else if m.rcmd = R.sendme && m.stream <> 0 then begin
                  r.stream_sendmes <- r.stream_sendmes + 1;
                  if Hashtbl.mem r.dir_out (c.circ, m.stream) then dir_send r c.circ ci ~hop m.stream 50
                  else send_fill r c.circ ci ~hop m.stream 50
                end
                else if m.rcmd = R.sendme then begin
                  (* authenticated v1: the digest of the 100th DATA cell
                     since the last one *)
                  r.circ_sendmes <- r.circ_sendmes + 1;
                  (match Queue.take_opt ci.digests with
                   | Some d when String.length m.data >= 23 && String.sub m.data 0 3 = "\001\000\020" && String.sub m.data 3 20 = d -> ()
                   | _ -> r.sendme_bad <- r.sendme_bad + 1);
                  ci.cpackage <- ci.cpackage + 100;
                  if r.windowed then
                    Hashtbl.iter (fun (cid, sid) _ -> if cid = c.circ then send_fill r c.circ ci ~hop sid 0) (Hashtbl.copy r.sent_cells)
                end
                else if m.rcmd = R.end_ then begin
                  r.ends_from_client <- r.ends_from_client + 1;
                  (* bound: one entry per END of one test's streams; freed with the mock at exit *)
                  r.end_reasons <- (c.circ, m.stream, if m.data = "" then -1 else Char.code m.data.[0]) :: r.end_reasons
                end))

(* the exit ends the last stream it connected *)
let end_last r =
  match r.last_begin with
  | Some (id, ci, hop, sid) -> reply r id ci ~hop { R.rcmd = R.end_; stream = sid; data = "\006" }
  | None -> ()

(* [stall]: when set, writes on the link never return (a TCP write blocked
   for good); [gate]: what each write waits for first (a guard that reads
   slowly, a stall that ends) *)
let mk_link ?(stall = ref false) ?(gate = fun () -> Lwt.return_unit) () =
  let c2r, c2r_push = Lwt_stream.create () and r2c, r2c_push = Lwt_stream.create () in
  let write s = if !stall then fst (Lwt.wait ()) else Lwt.map (fun () -> c2r_push (Some s)) (gate ()) in
  let flow =
    { T.Io.read = (fun () -> let* d = Lwt_stream.get r2c in let* () = Lwt.pause () in Lwt.return d);
      write; close = (fun () -> r2c_push None; Lwt.return_unit); abort = (fun () -> try r2c_push None with _ -> ());
      peer_cert_der = None }
  in
  let r =
    { circs = Hashtbl.create 7; to_client = (fun s -> r2c_push (Some s)); creates = 0; destroys = 0; begins = 0; begin_data = [];
      ends_from_client = 0; end_reasons = []; data_from_client = 0; client_bytes = Buffer.create 64; on_begin = (fun ~circ:_ ~n:_ -> `Connected);
      begins_per_circ = Hashtbl.create 7; fill = 0; sent_cells = Hashtbl.create 7; fill_end = false; last_begin = None; serve = (fun ~hop:_ _ -> None); dir_requests = [];
      trickle = None; error_status = "HTTP/1.0 404 Not found"; not_modified = false; dir_bytes = 0; dir_heads = [];
      on_resolve = (fun ~circ:_ ~name:_ -> `Silent); resolves = []; resolve_data = 0; windowed = false; credit = Hashtbl.create 7;
      circ_sendmes = 0; sendme_bad = 0; stream_sendmes = 0; answer = (fun ~create:_ ~n:_ ~hop:_ -> `Now); extends = 0; extended = [];
      handshakes_at = []; dir_delay = 0.; dir_at = []; dir_out = Hashtbl.create 7; exit = None }
  in
  let buf = ref "" in
  let rec loop () =
    let* d = Lwt_stream.get c2r in
    let* () = Lwt.pause () in
    match d with
    | None -> Lwt.return_unit
    | Some d ->
        buf := !buf ^ d;
        let rec cells off =
          match T.Cell.decode ~circid_len:4 !buf off with
          | Some (c, off') -> on_cell r c; cells off'
          | None -> buf := String.sub !buf off (String.length !buf - off)
        in
        cells 0;
        loop ()
  in
  Lwt.async loop;
  (flow, r)

(* Each relay's microdescriptor text; its digest is the real SHA-256, so the
   client keeps what the mock serves. *)
let b64 = Base64.encode_string ~pad:false
let md_text i = Printf.sprintf "onion-key\nntor-onion-key %s\nid ed25519 %s\np accept 1-65535\n" (b64 b_pub) (b64 (T.Crypto.sha256 (string_of_int i)))
let md_texts : (string, string) Hashtbl.t = Hashtbl.create 64 (* digest -> text *)

let relay_rec i flags =
  let text = md_text i in
  let digest = T.Crypto.sha256 text in
  Hashtbl.replace md_texts digest text;
  { T.Netdoc.nickname = Printf.sprintf "r%d" i; rsa_id = Printf.sprintf "%020d" i;
    ip = Ipaddr.V4.of_string_exn (Printf.sprintf "%d.%d.%d.1" (10 + (i mod 200)) (i / 200) (i mod 256)); or_port = 9001;
    dir_port = 0; flags = [ "Running"; "Valid"; "Fast" ] @ flags; bw = 1000; md_digest = digest }

let md_of_relay (r : T.Netdoc.relay) =
  match T.Netdoc.parse_microdescs (Hashtbl.find md_texts r.md_digest) with
  | [ m ] -> m
  | _ -> failwith "mock microdescriptor"

(* guard r1 (the client's), [guards] more guards from r500, [middles]
   middles from r2, five exits r1000-r1004 *)
let relays ?(guards = 0) ?(middles = 5) () =
  let gf = [ "Guard"; "Stable"; "V2Dir" ] in
  Array.of_list
    ((relay_rec 1 gf :: List.init guards (fun i -> relay_rec (500 + i) gf))
    @ List.init middles (fun i -> relay_rec (2 + i) [ "V2Dir" ])
    @ List.init 5 (fun i -> relay_rec (1000 + i) [ "Exit"; "V2Dir" ]))

(* serve /tor/micro/d/<digests> from [md_texts] (what an honest cache does) *)
let serve_mds ?(withhold = fun _ -> false) path =
  let pre = "/tor/micro/d/" in
  if not (T.Wire.starts_with ~prefix:pre path) then None
  else
    let ds = String.split_on_char '-' (String.sub path (String.length pre) (String.length path - String.length pre)) in
    Some
      (String.concat ""
         (List.filter_map
            (fun d ->
              let d = T.Wire.b64_decode d in
              if withhold d then None else Hashtbl.find_opt md_texts d)
            ds))

let consensus_of relays =
  let now = now () in
  { T.Netdoc.valid_after = now -. 60.; fresh_until = now +. 3600.; valid_until = now +. 7200.; relays; weights = [];
    params = []; srv_previous = None; srv_current = None; digest_sha256 = ""; digest_sha1 = ""; signatures = [] }
