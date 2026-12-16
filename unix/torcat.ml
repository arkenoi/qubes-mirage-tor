(* Host-side test harness for the OCaml Tor client.
     torcat fetch HOST PORT [PATH]  - plain HTTP GET through Tor
     torcat resolve HOST            - RELAY_RESOLVE
     torcat hsdesc ADDR.onion       - fetch, check and decrypt an onion service's descriptor
     torcat onion ADDR.onion PORT [PATH] - plain HTTP GET from an onion service
     torcat socks [PORT]            - SOCKS5 proxy on 127.0.0.1 (IsolateSOCKSAuth)
     torcat time [N]                - this machine's clock against the Date: of N relays
     torcat time-of RELAY...        - the same, from relays given by nickname, IP or fingerprint
     torcat mdretry | mdretry3      - drop microdescriptors, let the janitor's step fetch them again
     torcat refresh                 - one consensus refresh
   Consensus and authority certs are cached in ~/.cache/qubes-mirage-tor. *)

open Lwt.Syntax

open Hostnet

let read_all s =
  let b = Buffer.create 4096 in
  let rec go () =
    let* d = Tor.Circuit.read s in
    match d with Some d -> Buffer.add_string b d; go () | None -> Lwt.return (Buffer.contents b)
  in
  go ()

let fetch host port path =
  let* c = client () in
  let* s = Tor.Client.connect c ~host ~port () in
  let* () = Tor.Circuit.write s (Printf.sprintf "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: torcat\r\n\r\n" path host) in
  let* body = read_all s in
  print_string body;
  print_newline ();
  Lwt.return_unit

(* Stage 1 of onion services: fetch, check and decrypt a descriptor *)
let hsdesc addr =
  match Tor.Hs.parse_address addr with
  | Error e -> prerr_endline e; exit 2
  | Ok pubkey ->
      let* c = client () in
      let* desc, blinded = Tor.Client.fetch_hs_descriptor c ~pubkey in
      Printf.printf "blinded key %s: %d introduction points%s%s\n" (Tor.Wire.hex blinded)
        (List.length desc.Tor.Hs.intro_points)
        (if desc.single_onion then ", single onion service" else "")
        (if desc.pow then ", proof-of-work parameters" else "");
      List.iter
        (fun (ip : Tor.Hs.intro_point) ->
          Printf.printf "  %s:%d %s%s\n" (Ipaddr.V4.to_string ip.ip) ip.port (Tor.Wire.hex ip.rsa_id)
            (if ip.ed_id = None then "" else " (ed25519)"))
        desc.intro_points;
      Lwt.return_unit

(* Stage 2: a GET over an onion service *)
let onion addr port path =
  match Tor.Hs.parse_address addr with
  | Error e -> prerr_endline e; exit 2
  | Ok pubkey ->
      ignore pubkey;
      let* c = client () in
      let* s = Tor.Client.connect c ~host:addr ~port () in
      let* () =
        Tor.Circuit.write s (Printf.sprintf "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: torcat\r\n\r\n" path addr)
      in
      let* body = read_all s in
      print_string body;
      print_newline ();
      Lwt.return_unit

(* Flow control over the hop to a service: [n] GETs of [path], all on one
   joined circuit (more than its 1000-cell window in all: the service must
   accept our authenticated SENDMEs), then a POST of [up_kb] KB (the
   service's SENDMEs to us are checked; DEBUG=1 shows them). *)
let onionload addr port path n up_kb =
  let* c = client () in
  let first = ref None and same = ref true in
  let rec loop i total =
    if i > n then Lwt.return total
    else
      let* s = Tor.Client.connect c ~host:addr ~port () in
      (match !first with None -> first := Some s.Tor.Circuit.circ | Some f -> if f != s.Tor.Circuit.circ then same := false);
      let* () = Tor.Circuit.write s (Printf.sprintf "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n" path addr) in
      let* body = read_all s in
      Printf.printf "fetch %d: %d bytes\n%!" i (String.length body);
      loop (i + 1) (total + String.length body)
  in
  let* total = loop 1 0 in
  Printf.printf "%d bytes in %d fetches, %s\n%!" total n
    (if !same then "all on one joined circuit" else "NOT all on one circuit");
  let* s = Tor.Client.connect c ~host:addr ~port () in
  let body = String.make (up_kb * 1024) 'x' in
  let* () =
    Tor.Circuit.write s (Printf.sprintf "POST / HTTP/1.0\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s" addr (String.length body) body)
  in
  let* reply = read_all s in
  Printf.printf "uploaded %d bytes; reply: %S\n" (String.length body) (String.sub reply 0 (min 60 (String.length reply)));
  Lwt.return_unit

let resolve host =
  let* c = client () in
  let* ips = Tor.Client.resolve c host in
  List.iter (fun ip -> print_endline (Ipaddr.to_string ip)) ips;
  Lwt.return_unit

(* Relay clocks minus ours, per relay and agreed (Tor.Timesync). *)
let mono () = Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9
let tolerance = 2.
let max_rtt = 2. *. tolerance

let print_sample (c : Tor.Client.t) (s : Tor.Timesync.sample) =
  let r = s.relay in
  let fam =
    match Hashtbl.find_opt c.mds r.md_digest with
    | Some md -> Printf.sprintf "family: %d listed, %d IDs" (List.length md.family) (List.length md.family_ids)
    | None -> "no microdescriptor"
  in
  match s.result with
  | Ok (off, rtt) ->
      Printf.printf "  %-19s %-15s %+9.3f s   round trip %.2f s%s   %s\n" r.nickname (Ipaddr.V4.to_string r.ip) off rtt
        (if rtt > max_rtt then " (too long: ignored)" else "") fam
  | Error e -> Printf.printf "  %-19s %-15s failed: %s   %s\n" r.nickname (Ipaddr.V4.to_string r.ip) e fam

let time n =
  let* c = client () in
  let* v = Tor.Timesync.measure ~n ~tolerance ~max_rtt ~mono c in
  List.iter (print_sample c) v.samples;
  let n = List.length v.samples in
  (match v.raw_offset with
   | Some o ->
       Printf.printf "%d of %d agree within %.0f s: relay clocks minus this machine's = %+.3f s (%s the consensus window)\n"
         v.agreeing n tolerance o (if v.in_window then "inside" else "OUTSIDE")
   | None ->
       Printf.printf "no quorum: %d of %d agree within %.0f s of the median (%s)\n" v.agreeing n tolerance
         (match v.median with Some m -> Printf.sprintf "%+.3f s" m | None -> "no answers"));
  Lwt.return_unit

(* The same sample from relays given by nickname, IPv4 address or fingerprint, e.g. to recheck an outlier. *)
let time_of nicks =
  let* c = client () in
  Lwt_list.iter_s
    (fun nick ->
      let is (r : Tor.Netdoc.relay) =
        r.nickname = nick || Ipaddr.V4.to_string r.ip = nick || Tor.Wire.hex r.rsa_id = String.uppercase_ascii nick
      in
      match Array.find_opt is c.consensus.relays with
      | None -> Printf.printf "  %-19s not in the consensus\n" nick; Lwt.return_unit
      | Some relay ->
          let* result =
            Lwt.catch
              (fun () -> Lwt.map Result.ok (Tor.Io.with_timeout c.net 90. (Tor.Timesync.sample c ~mono relay)))
              (fun e -> Lwt.return (Error (match e with Failure m -> m | e -> Printexc.to_string e)))
          in
          print_sample c { Tor.Timesync.relay; result };
          Lwt.return_unit)
    nicks

(* Recovery when too few microdescriptors are held: drop two thirds of
   them, then run the janitor's retry step once. *)
let mdretry () =
  let* c = client () in
  let n = ref 0 in
  Hashtbl.filter_map_inplace (fun _ md -> incr n; if !n mod 3 = 0 then Some md else None) c.mds;
  c.paths <- Tor.Client.path_fraction c;
  print_endline ("after dropping: " ^ Tor.Client.status c);
  let* () = Tor.Client.ensure_mds c in
  print_endline ("after ensure_mds: " ^ Tor.Client.status c);
  Lwt.return_unit

(* The same while enough are held: drop every tenth (not the guard's) and
   run the janitor's step, which then fetches them from a random cache over
   a three-hop circuit, not from the guard. *)
let mdretry3 () =
  let* c = client () in
  let n = ref 0 and g = c.guard.md_digest in
  Hashtbl.filter_map_inplace (fun d md -> incr n; if !n mod 10 = 0 && d <> g then None else Some md) c.mds;
  c.paths <- Tor.Client.path_fraction c;
  Printf.printf "after dropping: %d held; %s\n%!" (Hashtbl.length c.mds) (Tor.Client.status c);
  let* () = Tor.Client.ensure_mds c in
  Printf.printf "after ensure_mds: %d held; %s\n%!" (Hashtbl.length c.mds) (Tor.Client.status c);
  Lwt.return_unit

(* One consensus refresh now (from a random cache over three hops when
   ready), and what came of it. *)
let refresh () =
  let* c = client () in
  let* r = Tor.Client.refresh_result c in
  print_endline
    (match r with `Newer -> "refresh: newer consensus" | `Same -> "refresh: the same consensus" | `Failed -> "refresh: failed");
  Lwt.return_unit

(* ---- minimal SOCKS5 (RFC 1928/1929), CONNECT only ---- *)
let socks c port =
  let handle (ic, oc) =
    let rd n = let b = Bytes.create n in let* () = Lwt_io.read_into_exactly ic b 0 n in Lwt.return (Bytes.to_string b) in
    let* hdr = rd 2 in
    let* methods = rd (Char.code hdr.[1]) in
    let* isolation =
      if String.contains methods '\002' then
        let* () = Lwt_io.write oc "\005\002" in
        let* v = rd 2 in
        let* user = rd (Char.code v.[1]) in
        let* pl = rd 1 in
        let* pass = rd (Char.code pl.[0]) in
        let* () = Lwt_io.write oc "\001\000" in
        Lwt.return (user ^ ":" ^ pass)
      else let* () = Lwt_io.write oc "\005\000" in Lwt.return ""
    in
    let* req = rd 4 in
    let* host =
      match req.[3] with
      | '\001' -> let* a = rd 4 in Lwt.return (Ipaddr.V4.to_string (Ipaddr.V4.of_octets_exn a))
      | '\003' -> let* l = rd 1 in rd (Char.code l.[0])
      | _ -> Lwt.fail_with "unsupported address type"
    in
    let* p = rd 2 in
    let port = String.get_uint16_be p 0 in
    Lwt.catch
      (fun () ->
        let* s = Tor.Client.connect c ~isolation ~host ~port () in
        let* () = Lwt_io.write oc "\005\000\000\001\000\000\000\000\000\000" in
        let* () = Lwt_io.flush oc in
        let up =
          let buf = Bytes.create 4096 in
          let rec go () =
            let* n = Lwt_io.read_into ic buf 0 4096 in
            if n = 0 then Tor.Circuit.close s
            else let* () = Tor.Circuit.write s (Bytes.sub_string buf 0 n) in go ()
          in
          go ()
        in
        let down =
          let rec go () =
            let* d = Tor.Circuit.read s in
            match d with
            | Some d -> let* () = Lwt_io.write oc d in let* () = Lwt_io.flush oc in go ()
            | None -> Lwt_io.close oc
          in
          go ()
        in
        Lwt.finalize
          (fun () -> Lwt.catch (fun () -> Lwt.join [ up; down ]) (fun _ -> Tor.Circuit.close s))
          (fun () -> Tor.Circuit.finish s))
      (fun e ->
        Logs.warn (fun m -> m "socks %s:%d: %s" host port (Printexc.to_string e));
        Lwt_io.write oc "\005\001\000\001\000\000\000\000\000\000")
  in
  let addr = Unix.ADDR_INET (Unix.inet_addr_loopback, port) in
  let* _srv =
    Lwt_io.establish_server_with_client_address addr (fun _ chans ->
        Lwt.catch (fun () -> handle chans) (fun e -> Logs.warn (fun m -> m "socks: %s" (Printexc.to_string e)); Lwt.return_unit))
  in
  Logs.app (fun m -> m "SOCKS5 listening on 127.0.0.1:%d" port);
  fst (Lwt.wait ())

(* Memory profile: cold bootstrap (no cache), one circuit, N parallel HTTPS-sized fetches. *)
let vm_status key =
  try
    In_channel.with_open_text "/proc/self/status" (fun ic ->
        let rec go () =
          match In_channel.input_line ic with
          | None -> "?"
          | Some l when String.starts_with ~prefix:key l -> String.trim (String.sub l (String.length key) (String.length l - String.length key))
          | Some _ -> go ()
        in
        go ())
  with _ -> "?"

let report label =
  let st = Gc.quick_stat () in
  let mb w = float_of_int (w * (Sys.word_size / 8)) /. 1048576. in
  Logs.app (fun m -> m "%-28s heap=%.1fMB top_heap=%.1fMB  RSS=%s HWM=%s" label (mb st.heap_words) (mb st.top_heap_words)
    (vm_status "VmRSS:") (vm_status "VmHWM:"))

let mem streams =
  report "start";
  let* c = Tor.Client.create net in
  report "after bootstrap";
  Gc.full_major ();
  let st = Gc.stat () in
  Logs.app (fun m -> m "live after bootstrap (full_major): %.1fMB" (float_of_int (st.live_words * 8) /. 1048576.));
  let one i =
    let* s = Tor.Client.connect c ~isolation:(string_of_int (i mod 3)) ~host:"archive.torproject.org" ~port:80 () in
    let* () = Tor.Circuit.write s "GET /tor-package-archive/tor-0.4.8.10.tar.gz HTTP/1.0\r\nHost: archive.torproject.org\r\n\r\n" in
    let* body = read_all s in
    Lwt.return (String.length body)
  in
  let* sizes = Lwt_list.map_p one (List.init streams Fun.id) in
  Logs.app (fun m -> m "fetched %s bytes" (String.concat "+" (List.map string_of_int sizes)));
  report "after streams";
  Gc.full_major ();
  let st = Gc.stat () in
  Logs.app (fun m -> m "live at end (full_major): %.1fMB" (float_of_int (st.live_words * 8) /. 1048576.));
  Lwt.return_unit

let () =
  Mirage_crypto_rng_unix.use_default ();
  Fmt_tty.setup_std_outputs ();
  Logs.set_reporter (Logs_fmt.reporter ~dst:Fmt.stderr ());
  Logs.set_level (Some Logs.Info);
  if Sys.getenv_opt "DEBUG" <> None then
    List.iter (fun s -> if String.starts_with ~prefix:"tor." (Logs.Src.name s) then Logs.Src.set_level s (Some Logs.Debug))
      (Logs.Src.list ());
  let main =
    match Array.to_list Sys.argv |> List.tl with
    | [ "fetch"; host; port ] -> fetch host (int_of_string port) "/"
    | [ "fetch"; host; port; path ] -> fetch host (int_of_string port) path
    | [ "resolve"; host ] -> resolve host
    | [ "hsdesc"; addr ] -> hsdesc addr
    | [ "onion"; addr; port ] -> onion addr (int_of_string port) "/"
    | [ "onion"; addr; port; path ] -> onion addr (int_of_string port) path
    | [ "onionload"; addr; port; path; n; up ] -> onionload addr (int_of_string port) path (int_of_string n) (int_of_string up)
    | [ "mem"; n ] -> mem (int_of_string n)
    | [ "socks" ] -> let* c = client () in socks c 9150
    | [ "socks"; p ] -> let* c = client () in socks c (int_of_string p)
    | [ "time" ] -> time 7
    | [ "time"; n ] -> time (int_of_string n)
    | "time-of" :: (_ :: _ as nicks) -> time_of nicks
    | [ "mdretry" ] -> mdretry ()
    | [ "mdretry3" ] -> mdretry3 ()
    | [ "refresh" ] -> refresh ()
    | _ -> prerr_endline "usage: torcat fetch HOST PORT [PATH] | resolve HOST | socks [PORT] | time [N] | time-of RELAY..."; exit 2
  in
  Lwt_main.run main
