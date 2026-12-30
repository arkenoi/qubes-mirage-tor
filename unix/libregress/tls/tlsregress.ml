(* Checks of patches/tls-2.0.3.patch and patches/asn1-combinators-0.3.2.patch,
   on the libraries dune builds from vendor/ (scripts/vendor-tls.sh; with
   --pristine, the same libraries unpatched, on which every check here
   fails). The client is configured as unikernel/uplink.ml configures it
   (an authenticator that accepts any certificate: Tor authenticates the
   relay itself, from its CERTS cell), and the peer is the hostile relay or
   a netvm in the middle.

     tlsregress                every check, each in a child process
     tlsregress NAME...        those checks
     tlsregress list           the checks' names
     tlsregress bench [MB]     the record path's throughput (not a check)

   A check prints PASS or FAIL and a line of what it measured. Sizes are
   measured with Obj.reachable_words (state held) and Gc counters (bytes
   allocated), a process's peak with VmHWM, each check in a process of its
   own. *)

let failed = ref 0

let check name ok fmt =
  Printf.ksprintf
    (fun s ->
      if not ok then incr failed;
      Printf.printf "%s %s: %s\n%!" (if ok then "PASS" else "FAIL") name s)
    fmt

let ok_exn = function Ok x -> x | Error _ -> failwith "unexpected error"
let words x = Obj.reachable_words (Obj.repr x) * (Sys.word_size / 8)
let allocated () = Gc.minor_words () +. (Gc.quick_stat ()).major_words -. (Gc.quick_stat ()).promoted_words
let alloc_bytes f =
  let a0 = allocated () in
  let r = f () in
  (r, (allocated () -. a0) *. float_of_int (Sys.word_size / 8))

let hwm_kb () =
  let ic = open_in "/proc/self/status" in
  let rec go () =
    match input_line ic with
    | l when String.length l > 6 && String.sub l 0 6 = "VmHWM:" ->
        close_in ic;
        Scanf.sscanf (String.sub l 6 (String.length l - 6)) " %d" Fun.id
    | _ -> go ()
    | exception End_of_file -> close_in ic; 0
  in
  go ()

let u24 n = String.init 3 (fun i -> Char.chr ((n lsr (8 * (2 - i))) land 255))
let u16 n = String.init 2 (fun i -> Char.chr ((n lsr (8 * (1 - i))) land 255))

(* a plaintext record: content type, TLS 1.2, payload *)
let record ty payload = String.make 1 (Char.chr ty) ^ "\003\003" ^ u16 (String.length payload) ^ payload
let handshake_ty = 22

let failure_s f = Fmt.str "%a" Tls.Engine.pp_failure f

let contains s sub =
  let n = String.length s and m = String.length sub in
  let rec at i = i + m <= n && (String.sub s i m = sub || at (i + 1)) in
  at 0

(* ---- certificates and configurations ---- *)

let now () = Ptime_clock.now ()

let self_signed ?(bits = 2048) kind =
  let key =
    match kind with
    | `RSA -> X509.Private_key.generate ~bits `RSA
    | `ED25519 -> X509.Private_key.generate `ED25519
  in
  let dn = X509.Distinguished_name.[ Relative_distinguished_name.singleton (CN "relay") ] in
  let csr = ok_exn (X509.Signing_request.create dn key) in
  let n = now () in
  let later = Option.get (Ptime.add_span n (Ptime.Span.of_int_s 86400)) in
  let valid_from = Option.get (Ptime.sub_span n (Ptime.Span.of_int_s 60)) in
  let cert = ok_exn (X509.Signing_request.sign csr ~valid_from ~valid_until:later key dn) in
  ([ cert ], key)

let accept_any ?ip:_ ~host:_ _ = Ok None

(* the uplink's: an authenticator that takes any certificate, no
   finite-field DHE (relay_tls.ml is a link to unikernel/relay_tls.ml) *)
let client_cfg ?version () = Relay_tls.client ?version ()

let server_cfg ?version ?(cert = self_signed `ED25519) () =
  let chain, key = cert in
  ok_exn (Tls.Config.server ?version ~certificates:(`Single (chain, key)) ())

(* hand [buf] to the engine: the new state, what it answers, what it
   delivers *)
let feed st buf =
  match Tls.Engine.handle_tls st buf with
  | Ok (st, _, `Response r, `Data d) -> Ok (st, Option.value ~default:"" r, Option.value ~default:"" d)
  | Error (f, _) -> Error f

let feed_exn st buf = match feed st buf with Ok x -> x | Error f -> failwith ("tls failure: " ^ failure_s f)

(* a client and a server engine that completed their handshake *)
let handshake ?version ?cert () =
  let c, ch = Tls.Engine.client (client_cfg ?version ()) in
  let s = Tls.Engine.server (server_cfg ?version ?cert ()) in
  let rec pump c s to_s n =
    if n > 20 then failwith "the handshake did not finish";
    let s, to_c, _ = if to_s = "" then (s, "", "") else feed_exn s to_s in
    let c, to_s, _ = if to_c = "" then (c, "", "") else feed_exn c to_c in
    if (not (Tls.Engine.handshake_in_progress c)) && (not (Tls.Engine.handshake_in_progress s)) && to_s = "" then (c, s)
    else pump c s to_s (n + 1)
  in
  pump c s ch 0

(* ---- an in-memory flow for Tls_mirage ---- *)

(* The client's side of a connection whose other end is [peer]: what the
   client writes goes to [peer], which answers with what the client reads
   next, one read per string *)
module Mem = struct
  type error = unit
  let pp_error ppf () = Fmt.string ppf "mem"
  type write_error = Mirage_flow.write_error
  let pp_write_error = Mirage_flow.pp_write_error
  type flow = { inbox : string Queue.t; mutable peer : string -> string list; mutable closed : bool }

  let create peer = { inbox = Queue.create (); peer; closed = false }

  let read f =
    match Queue.take_opt f.inbox with
    | Some s -> Lwt.return (Ok (`Data (Cstruct.of_string s)))
    | None -> Lwt.return (Ok `Eof)

  let writev f bufs =
    if f.closed then Lwt.return (Error `Closed)
    else begin
      let s = Cstruct.concat bufs |> Cstruct.to_string in
      List.iter (fun r -> if r <> "" then Queue.push r f.inbox) (f.peer s);
      Lwt.return (Ok ())
    end

  let write f b = writev f [ b ]
  let shutdown _ _ = Lwt.return_unit
  let close f = f.closed <- true; Lwt.return_unit
end

module T = Tls_mirage.Make (Mem)

(* A server engine behind a Mem flow: [first] may add to (or replace) the
   server's first flight, as one read *)
let mem_server ?(first = fun flight _ -> [ flight ]) ?version ?cert () =
  let s = ref (Tls.Engine.server (server_cfg ?version ?cert ())) in
  let n = ref 0 in
  let peer buf =
    let st, out, _ = feed_exn !s buf in
    s := st;
    incr n;
    if !n = 1 then first out s else [ out ]
  in
  (Mem.create peer, s)

let run p = Lwt_main.run p

(* ---- F6: handshake messages, certificate lists, KeyUpdate, DER ---- *)

(* LB10: a ServerHello announced at 2^24 - 1 bytes and streamed in 16 KB
   records was kept, all of it, waiting for the rest (16.7 MB a
   connection), each record copying all that came before. Now an announced
   length over 64 KB is a fatal alert as soon as the header is in. *)
let tls_hs_len () =
  let c, _ = Tls.Engine.client (client_cfg ()) in
  let first = "\002\255\255\255" ^ String.make (16384 - 4) 'A' in
  let filler = record handshake_ty (String.make 16384 'A') in
  let limit = 4 lsl 20 in
  let rec go c sent peak =
    if sent >= limit then (sent, peak, "none")
    else
      match feed c filler with
      | Ok (c, _, _) -> go c (sent + 16384) (max peak (words c))
      | Error f -> (sent, peak, failure_s f)
  in
  let sent, peak, err =
    match feed c (record handshake_ty first) with
    | Error f -> (16384, words c, failure_s f)
    | Ok (c, _, _) -> go c 16384 (words c)
  in
  check "tls_hs_len" (sent <= 65536 + 16384 && peak <= 128 * 1024 && err <> "none")
    "a handshake message announced at 2^24-1 bytes, streamed in 16 KB records: %d KB taken before an error (%s), the client state at most %d KB (at most 64 KB and a record)"
    (sent / 1024) err (peak / 1024)

(* the same message in one-byte handshake records, a read each: each
   record copied what came before (quadratic in the message); now the
   records wait in pieces and are joined once. Linear: twice the records cost about twice as much
   (quadratic: four times), and a record costs a few KB at most (each goes
   through the record layer whatever its size). *)
let tls_hs_pieces () =
  let one n =
    let c, _ = Tls.Engine.client (client_cfg ()) in
    (* a ServerHello announced at n + 1 bytes, its body one byte a record,
       each record a read of its own (so that only the handshake layer
       keeps them) *)
    let head = List.init 4 (fun i -> record handshake_ty (String.make 1 ("\002" ^ u24 (n + 1)).[i])) in
    let one = record handshake_ty "A" in
    let r, bytes =
      alloc_bytes (fun () ->
          let c = List.fold_left (fun c r -> match c with Ok (c, _, _) -> feed c r | e -> e) (Ok (c, "", "")) head in
          let rec go c i = if i = 0 then c else match c with Ok (c, _, _) -> go (feed c one) (i - 1) | e -> e in
          go c n)
    in
    let still = match r with Ok (c, _, _) -> Tls.Engine.handshake_in_progress c | Error _ -> false in
    (bytes, still)
  in
  let b1, s1 = one 30_000 and b2, s2 = one 60_000 in
  let per = b2 /. 60_004. and ratio = b2 /. b1 in
  check "tls_hs_pieces" (per <= 4096. && ratio <= 2.5 && s1 && s2)
    "a handshake message of 30,000 and 60,000 bytes (one short), one byte a record and a read: %.1f MB and %.1f MB allocated (x%.2f for twice the records; at most 2.5), %.0f bytes a record (at most 4 KB); still waiting for the rest: %b"
    (b1 /. 1048576.) (b2 /. 1048576.) ratio per (s1 && s2)

(* CR-M3: a Certificate message of empty entries was split by re-copying
   the rest of it per entry (2 MB: 305 s and 115 MB). Now more than 4
   entries, an entry over 8 KB, or a message over 64 KB is refused before
   any of it is split; a chain of 4 still parses. *)
let tls_certlist () =
  let len = 512 * 1024 in
  let n13 = len / 5 in
  let body13 = "\000" ^ u24 (n13 * 5) ^ String.concat "" (List.init n13 (fun _ -> "\000\000\000\000\000")) in
  let n12 = len / 3 in
  let body12 = u24 (n12 * 3) ^ String.concat "" (List.init n12 (fun _ -> "\000\000\000")) in
  let timed f = let t0 = Unix.gettimeofday () in let r = f () in (r, Unix.gettimeofday () -. t0) in
  let r13, t13 = timed (fun () -> Tls.Reader.parse_certificates_1_3 body13) in
  let r12, t12 = timed (fun () -> Tls.Reader.parse_certificates body12) in
  let entries13 = match r13 with Ok (_, l) -> List.length l | Error _ -> -1 in
  let entries12 = match r12 with Ok l -> List.length l | Error _ -> -1 in
  (* well-formed lists: 4 certificates of 1 KB, 5 of them, one of 9 KB *)
  let cert n = String.make n 'c' in
  let l13 certs = let es = String.concat "" (List.map (fun c -> u24 (String.length c) ^ c ^ "\000\000") certs) in "\000" ^ u24 (String.length es) ^ es in
  let l12 certs = let es = String.concat "" (List.map (fun c -> u24 (String.length c) ^ c) certs) in u24 (String.length es) ^ es in
  let n13 l = match Tls.Reader.parse_certificates_1_3 l with Ok (_, l) -> List.length l | Error _ -> -1 in
  let n12 l = match Tls.Reader.parse_certificates l with Ok l -> List.length l | Error _ -> -1 in
  let four = List.init 4 (fun _ -> cert 1024) and five = List.init 5 (fun _ -> cert 1024) and big = [ cert 9000 ] in
  let shapes = (n13 (l13 four), n12 (l12 four), n13 (l13 five), n12 (l12 five), n13 (l13 big), n12 (l12 big)) in
  let a, b, c, d, e, f = shapes in
  check "tls_certlist"
    (entries13 = -1 && entries12 = -1 && t13 < 0.01 && t12 < 0.01 && a = 4 && b = 4 && c = -1 && d = -1 && e = -1 && f = -1)
    "a 512 KB Certificate of empty entries: TLS 1.3 %d entries in %.3f s, TLS 1.2 %d in %.3f s (-1: refused, in under 10 ms); 4 certificates of 1 KB: %d, %d; 5: %d, %d; one of 9,000 bytes: %d, %d"
    entries13 t13 entries12 t12 a b c d e f

(* LB11: each KeyUpdate a TLS 1.3 client received put another session in
   front of the list (+176 B each, kept for the connection's life) and moved
   the client onto the server's state machine, where the next KeyUpdate
   updated the wrong key. Now the head is replaced, the client stays a
   client, and Tls_mirage closes a connection whose peer sends more than 10
   KeyUpdates a minute (Mirage_mtime's clock; mirage-mtime.mock's here). *)
let tls_keyupdate () =
  (* the engine: 1,000 KeyUpdates. Each part reports what it measured or
     the error it ended with, so that the pristine library shows what it
     does: it takes two KeyUpdates, 176 bytes of state each, and fails the
     third with a MAC mismatch (the client, now on the server's state
     machine, updated the wrong key), so 1,000 are never reached there *)
  let c, s = handshake () in
  let w0 = words c in
  let rec go c s i =
    if i = 1000 then (c, s, i, None)
    else
      match
        let s', r = ok_exn (Tls.Engine.key_update ~request:false s) in
        let c', _, _ = feed_exn c r in
        (c', s')
      with
      | c', s' -> go c' s' (i + 1)
      | exception e -> (c, s, i, Some (Printexc.to_string e))
  in
  let c, s, taken, ku_err = go c s 0 in
  let w1 = words c in
  let data_ok =
    match Tls.Engine.send_application_data s [ "hello" ] with
    | None -> "no data"
    | Some (_, d) -> ( match feed c d with Ok (_, _, "hello") -> "ok" | Ok _ -> "wrong data" | Error f -> failure_s f)
    | exception e -> Printexc.to_string e
  in
  (* Tls_mirage: KeyUpdates in one read, as many as [n], at minute [m] *)
  let mirage_run batches =
    Mirage_mtime_set.now := 0L;
    let srv = ref None in
    let first flight s = srv := Some s; [ flight ] in
    let mem, _ = mem_server ~first () in
    let flow = ok_exn (run (T.client_of_flow (client_cfg ()) mem)) in
    let s = Option.get !srv in
    let result = ref "ok" in
    List.iter
      (fun (at_s, n) ->
        if !result = "ok" then begin
          Mirage_mtime_set.now := Int64.mul (Int64.of_int at_s) 1_000_000_000L;
          let kus = List.init n (fun _ -> let st, r = ok_exn (Tls.Engine.key_update ~request:false !s) in s := st; r) in
          let st, d = Option.get (Tls.Engine.send_application_data !s [ "x" ]) in
          s := st;
          Queue.push (String.concat "" kus ^ d) mem.Mem.inbox;
          match run (T.read flow) with
          | Ok (`Data _) -> ()
          | Ok `Eof -> result := "eof"
          | Error e -> result := Fmt.str "%a" T.pp_error e
        end)
      batches;
    !result
  in
  let mirage_run b = try mirage_run b with e -> "exception " ^ Printexc.to_string e in
  let flood = mirage_run [ (0, 5); (10, 5); (20, 5) ] in
  let honest = mirage_run [ (0, 9); (61, 9); (122, 9) ] in
  (* the flood must be refused by the cap, not by an error of the engine *)
  let flood_capped = contains flood "KeyUpdate" in
  check "tls_keyupdate"
    (taken = 1000 && ku_err = None && w1 <= w0 + 256 && data_ok = "ok" && flood_capped && honest = "ok")
    "1,000 KeyUpdates: %d taken%s, the client's state %d -> %d bytes (at most +256 for all), data after them: %s; through Tls_mirage, 15 KeyUpdates within 20 s: %s (closed after 10 a minute); 9 a minute for 3 minutes: %s"
    taken (match ku_err with None -> "" | Some e -> " (then " ^ e ^ ")") w0 w1 data_ok flood honest

(* CR-M2: DER nested deeper and deeper (an AlgorithmIdentifier whose
   parameters hold another, x509's recursive grammar): 23,829 bytes of it
   took 79.5 MB to decode, its parse copying the rest at every level. Now
   asn1-combinators refuses nesting deeper than 16 before anything past it
   is parsed. A real certificate still decodes. *)
let der_len n =
  if n < 128 then String.make 1 (Char.chr n)
  else if n < 256 then "\x81" ^ String.make 1 (Char.chr n)
  else if n < 65536 then "\x82" ^ u16 n
  else "\x83" ^ u24 n

let tlv t v = String.make 1 (Char.chr t) ^ der_len (String.length v) ^ v

(* written back to front into one buffer, so that making it costs no more
   memory than it is (the peak measured is the decoder's) *)
let nested_der depth =
  let oid = "\x06\x03\x2a\x03\x04" in
  let hdr n = 1 + String.length (der_len n) in
  (* the AlgorithmIdentifier's size at each depth, innermost first *)
  let inner0 = hdr 5 + 5 in
  let sizes = Array.make (depth + 1) inner0 in
  for d = 1 to depth do
    let a = sizes.(d - 1) in
    let body = 5 + hdr a + a in
    sizes.(d) <- hdr body + body
  done;
  let algid = sizes.(depth) in
  let pre = tlv 0xa0 (tlv 0x02 "\x02") ^ tlv 0x02 "\x01" in
  let tbs_body = String.length pre + algid in
  let post = tlv 0x30 oid ^ tlv 0x03 "\x00" in
  let cert_body = hdr tbs_body + tbs_body + String.length post in
  let total = hdr cert_body + cert_body in
  let b = Bytes.create total in
  let pos = ref total in
  let prepend s = pos := !pos - String.length s; Bytes.blit_string s 0 b !pos (String.length s) in
  let header n = prepend ("\x30" ^ der_len n) in
  prepend post;
  prepend (tlv 0x30 oid);
  for d = 1 to depth do
    let a = sizes.(d - 1) in
    header a;
    prepend oid;
    header (5 + hdr a + a)
  done;
  prepend pre;
  header tbs_body;
  header cert_body;
  assert (!pos = 0);
  Bytes.unsafe_to_string b

let der_depth () =
  (* the depth whose certificate is 23,829 bytes (the audit's measurement) *)
  let rec find d = let c = nested_der d in if String.length c >= 23_829 then c else find (d + 10) in
  let cert = find 1700 in
  Gc.compact ();
  let h0 = hwm_kb () in
  let t0 = Unix.gettimeofday () in
  let r =
    match X509.Certificate.decode_der cert with
    | Ok _ -> "decoded"
    | Error (`Msg m) -> "error: " ^ if String.length m > 50 then String.sub m 0 50 else m
    | exception Stack_overflow -> "Stack_overflow"
  in
  let dt = Unix.gettimeofday () -. t0 in
  let grew = hwm_kb () - h0 in
  let real =
    let chain, _ = self_signed `RSA in
    match X509.Certificate.decode_der (X509.Certificate.encode_der (List.hd chain)) with Ok _ -> true | Error _ -> false
  in
  check "der_depth" (r <> "decoded" && r <> "Stack_overflow" && grew < 8 * 1024 && dt < 0.1 && real)
    "%d bytes of nested DER: %s in %.3f s, peak memory +%.1f MB (under 8 MB); a real certificate decodes: %b"
    (String.length cert) r dt (float_of_int grew /. 1024.) real

(* ---- F16: linger, record splitting, RSA key size ---- *)

(* LB43: what a server sends after its handshake messages, in the read
   that finishes the handshake, was kept whole for the first [read]
   (Tls_mirage's linger). A read from the image's TCP stack is at most a
   segment (64 KB), so it was bounded there; Tls_mirage now bounds it
   itself: more than 64 KB is an error. *)
let tls_linger () =
  let extra = 1024 * 1024 in
  let first flight s =
    let st, d = Option.get (Tls.Engine.send_application_data !s [ String.make extra 'd' ]) in
    s := st;
    [ flight ^ d ]
  in
  let mem, _ = mem_server ~first () in
  let held =
    match run (T.client_of_flow (client_cfg ()) mem) with
    | Error e -> Fmt.str "error: %a" T.pp_write_error e
    | Ok flow -> (
        match run (T.read flow) with
        | Ok (`Data b) -> Printf.sprintf "first read %d KB" (Cstruct.length b / 1024)
        | Ok `Eof -> "eof"
        | Error e -> Fmt.str "read error: %a" T.pp_error e)
  in
  (* an honest server's data after its handshake: 60 KB *)
  let small = 60 * 1024 in
  let first flight s =
    let st, d = Option.get (Tls.Engine.send_application_data !s [ String.make small 'd' ]) in
    s := st;
    [ flight ^ d ]
  in
  let mem, _ = mem_server ~first () in
  let honest =
    match run (T.client_of_flow (client_cfg ()) mem) with
    | Error _ -> -1
    | Ok flow -> ( match run (T.read flow) with Ok (`Data b) -> Cstruct.length b | _ -> -1)
  in
  check "tls_linger" (String.length held >= 5 && String.sub held 0 5 = "error" && honest = small)
    "1 MB of data in the read that ends the handshake: %s (an error past 64 KB); 60 KB: the first read %d bytes"
    held honest

(* CR-S2: one read of many records was split by copying the rest of the
   read once per record, and the data of each record joined to the rest by
   another copy (both quadratic): empty handshake records, and one-byte
   data records. Linear: twice the records cost about twice as much, and a
   record a few KB at most (the record layer's own; decryption included). *)
let tls_records_fold () =
  let empties n =
    let c, _ = Tls.Engine.client (client_cfg ()) in
    let input = String.concat "" (List.init n (fun _ -> record handshake_ty "")) in
    let r, b = alloc_bytes (fun () -> feed c input) in
    ((match r with Ok _ -> true | Error _ -> false), b)
  in
  let datas size =
    let c, s = handshake () in
    let rec recs s acc n = if n >= size then String.concat "" (List.rev acc) else
        let s, d = Option.get (Tls.Engine.send_application_data s [ "x" ]) in recs s (d :: acc) (n + String.length d) in
    let input = recs s [] 0 in
    let r, b = alloc_bytes (fun () -> feed c input) in
    ((match r with Ok (_, _, d) -> String.length d | Error _ -> -1), String.length input / 23, b)
  in
  let ok1, e1 = empties 13_107 and ok2, e2 = empties 26_214 in
  let got1, n1, d1 = datas (128 * 1024) and got2, n2, d2 = datas (256 * 1024) in
  let ok =
    ok1 && ok2 && e2 /. e1 <= 2.5 && e2 /. 26_214. <= 4096.
    && got1 = n1 && got2 = n2 && d2 /. d1 <= 2.5 && d2 /. float_of_int n2 <= 4096.
  in
  check "tls_records_fold" ok
    "empty handshake records in one read, 13,107 and 26,214 of them: %.1f and %.1f MB allocated (x%.2f; at most 2.5), %.0f bytes a record (at most 4 KB); one-byte data records, %d and %d: %.1f and %.1f MB (x%.2f), %.0f bytes a record, data delivered whole: %b"
    (e1 /. 1048576.) (e2 /. 1048576.) (e2 /. e1) (e2 /. 26_214.) n1 n2 (d1 /. 1048576.) (d2 /. 1048576.) (d2 /. d1)
    (d2 /. float_of_int n2) (got1 = n1 && got2 = n2)

(* CR-S4: a relay's RSA key of any size was taken (its signature checked
   with it); now over 4096 bits is refused *)
let tls_rsa_big () =
  let try_bits ?version bits =
    let cert = self_signed ~bits `RSA in
    match handshake ?version ~cert () with
    | _ -> "connected"
    | exception Failure m -> if String.length m > 60 then String.sub m 0 60 else m
  in
  let big = try_bits 4160 and big12 = try_bits ~version:(`TLS_1_2, `TLS_1_2) 4160 in
  let ok4096 = try_bits 4096 and ok2048 = try_bits 2048 in
  check "tls_rsa_big" (big <> "connected" && big12 <> "connected" && ok4096 = "connected" && ok2048 = "connected")
    "a relay's RSA key of 4160 bits: TLS 1.3 %s, TLS 1.2 %s (refused past 4096); 4096 bits: %s; 2048: %s" big big12 ok4096 ok2048

(* ---- a TLS 1.2 server's DH modulus ---- *)

(* The cipher suites a ClientHello (the client's first flight, one record)
   offers, as the numbers on the wire *)
let offered flight =
  let hs = String.sub flight 5 (String.get_uint16_be flight 3) in
  (* type, length (4), version (2), random (32), session id *)
  let sid = Char.code hs.[38] in
  let at = 39 + sid in
  let n = String.get_uint16_be hs at / 2 in
  List.init n (fun i -> String.get_uint16_be hs (at + 2 + (2 * i)))

let code cs = Tls.Packet.any_ciphersuite_to_int (Tls.Ciphersuite.ciphersuite_to_any_ciphersuite cs)

(* The server's first flight with the ServerKeyExchange's p replaced by
   [p] (big-endian), its handshake messages framed again in 16 KB records.
   The signature no longer matches, which a client finds only after it has
   checked the group. *)
let with_dh_p flight p =
  let hs = Buffer.create 4096 in
  let rec recs off =
    if off < String.length flight then begin
      let l = String.get_uint16_be flight (off + 3) in
      Buffer.add_string hs (String.sub flight (off + 5) l);
      recs (off + 5 + l)
    end
  in
  recs 0;
  let hs = Buffer.contents hs in
  let out = Buffer.create 8192 and seen = ref false in
  let rec msgs off =
    if off < String.length hs then begin
      let ty = Char.code hs.[off] in
      let l = (Char.code hs.[off + 1] lsl 16) lor (Char.code hs.[off + 2] lsl 8) lor Char.code hs.[off + 3] in
      let body = String.sub hs (off + 4) l in
      let body =
        if ty <> 12 then body
        else begin
          seen := true;
          let pl = String.get_uint16_be body 0 in
          u16 (String.length p) ^ p ^ String.sub body (2 + pl) (String.length body - 2 - pl)
        end
      in
      Buffer.add_string out (String.make 1 (Char.chr ty) ^ u24 (String.length body) ^ body);
      msgs (off + 4 + l)
    end
  in
  msgs 0;
  let all = Buffer.contents out in
  let rec frame off acc =
    if off >= String.length all then String.concat "" (List.rev acc)
    else
      let l = min 16384 (String.length all - off) in
      frame (off + l) (record handshake_ty (String.sub all off l) :: acc)
  in
  (frame 0 [], !seen)

(* 2^k - 1, big-endian: a Mersenne prime for k = 21701 *)
let mersenne k =
  let n = (k + 7) / 8 in
  String.init n (fun i -> if i = 0 && k mod 8 <> 0 then Char.chr ((1 lsl (k mod 8)) - 1) else '\255')

(* A TLS 1.2 server that picks DHE chooses the group's modulus p, and
   ocaml-tls checked it (Dh.group's primality test) before the server's
   signature, in one handle_tls: 2.6 s of CPU for a 2.7 KB p, 18 s for
   5.6 KB, and a handshake message may be 64 KB. The uplink's client no
   longer offers DHE (relay_tls.ml), and the tls patch refuses a p over
   8192 bits (Config.max_dh_size) before checking it. Parts: the uplink's
   ClientHello; a client with ocaml-tls's default suites (DHE offered)
   against a DHE server whose p is 2^21701 - 1, refused at once for its
   size; the same client and an honest DHE server (a 2048-bit group); and
   the uplink's client against TLS 1.3 and TLS 1.2 ECDHE servers. *)
let tls_dhe () =
  let rsa = self_signed `RSA in
  let dhe_server () =
    Tls.Engine.server
      (ok_exn
         (Tls.Config.server ~version:(`TLS_1_2, `TLS_1_2) ~ciphers:[ `DHE_RSA_WITH_AES_128_GCM_SHA256 ]
            ~certificates:(`Single rsa) ()))
  in
  let default_client () = ok_exn (Tls.Config.client ~authenticator:accept_any ~ciphers:Tls.Config.Ciphers.default ()) in
  (* 1: no FFDHE suite in the uplink's ClientHello *)
  let _, ch = Tls.Engine.client (client_cfg ()) in
  let dhe_codes = List.map code (List.filter Tls.Ciphersuite.dhe_only Tls.Config.Ciphers.supported) in
  let offers = offered ch in
  let dhe_offered = List.length (List.filter (fun c -> List.mem c dhe_codes) offers) in
  (* 2: a default client, a DHE server's flight with p = 2^21701 - 1 *)
  let c, ch2 = Tls.Engine.client (default_client ()) in
  let _, flight, _ = feed_exn (dhe_server ()) ch2 in
  let wire, seen = with_dh_p flight (mersenne 21701) in
  let t0 = Unix.gettimeofday () in
  let big = match feed c wire with Ok _ -> "accepted" | Error f -> failure_s f in
  let dt = Unix.gettimeofday () -. t0 in
  (* the same flight to the uplink's client: refused at the ServerHello,
     for a suite it did not offer, before any DH parameter is read *)
  let u, _ = Tls.Engine.client (client_cfg ()) in
  let t1 = Unix.gettimeofday () in
  let uplink_big = match feed u wire with Ok _ -> "accepted" | Error f -> failure_s f in
  let dt_uplink = Unix.gettimeofday () -. t1 in
  (* 3 and 4: whole handshakes *)
  let complete cfg s =
    let c, ch = Tls.Engine.client cfg in
    let rec pump c s to_s n =
      if n > 20 then Error "the handshake did not finish"
      else
        match feed s to_s with
        | Error f -> Error ("server: " ^ failure_s f)
        | Ok (s, to_c, _) -> (
            match if to_c = "" then Ok (c, "", "") else feed c to_c with
            | Error f -> Error (failure_s f)
            | Ok (c, to_s, _) ->
                if (not (Tls.Engine.handshake_in_progress c)) && not (Tls.Engine.handshake_in_progress s) then
                  Ok (match Tls.Engine.epoch c with Ok e -> Fmt.str "%a" Tls.Ciphersuite.pp_ciphersuite e.Tls.Core.ciphersuite | Error () -> "?")
                else if to_s = "" then Error "stalled"
                else pump c s to_s (n + 1))
    in
    match pump c s ch 0 with Ok cs -> "connected (" ^ cs ^ ")" | Error e -> "failed: " ^ e
  in
  let honest_dhe = complete (default_client ()) (dhe_server ()) in
  let tls13 = complete (client_cfg ()) (Tls.Engine.server (server_cfg ~cert:rsa ())) in
  let ecdhe12 =
    complete (client_cfg ())
      (Tls.Engine.server
         (ok_exn
            (Tls.Config.server ~version:(`TLS_1_2, `TLS_1_2) ~ciphers:[ `ECDHE_RSA_WITH_AES_128_GCM_SHA256 ]
               ~certificates:(`Single rsa) ())))
  in
  let uplink_to_dhe = complete (client_cfg ()) (dhe_server ()) in
  let connected s = String.starts_with ~prefix:"connected" s in
  check "tls_dhe"
    (dhe_offered = 0 && List.length offers > 0 && seen && dt < 0.01 && contains big "too large"
     && contains uplink_big "ciphersuite" && (not (contains uplink_big "bad DH")) && dt_uplink < 0.01 && connected honest_dhe
     && connected tls13 && connected ecdhe12 && not (connected uplink_to_dhe))
    "the uplink's ClientHello offers %d suites, %d of them FFDHE; a client offering DHE, a server's p of 2^21701-1 (2,713 bytes; ServerKeyExchange found %b): %s after %.4f s (at most 0.01, for its size); the same flight to the uplink's client: %s after %.4f s (before any DH parameter); the client offering DHE and an honest DHE server: %s; the uplink's client and a TLS 1.3 server: %s, a TLS 1.2 ECDHE server: %s, a DHE-only server: %s"
    (List.length offers) dhe_offered seen big dt uplink_big dt_uplink honest_dhe tls13 ecdhe12 uplink_to_dhe

(* ---- the record path's throughput (not a check) ---- *)

(* [mb] MB from a server to a client, one cell (514 bytes) a write as the
   uplink's channel writes them, handed to the client in reads of up to 64 KB
   (a segment); MB/s of the client's handle_tls *)
let bench mb =
  let c, s = handshake () in
  let total = mb * 1024 * 1024 in
  let cell = String.make 514 'c' in
  let rec chunk s acc size = if size >= 65536 - 600 then (s, String.concat "" (List.rev acc)) else
      let s, d = Option.get (Tls.Engine.send_application_data s [ cell ]) in chunk s (d :: acc) (size + String.length d) in
  (* one read's worth, encrypted once: the client's sequence numbers must
     match, so encrypt as many as needed up front, in rounds *)
  let rounds = total / (65536 - 600) + 1 in
  let rec make s n acc = if n = 0 then List.rev acc else let s, r = chunk s [] 0 in make s (n - 1) (r :: acc) in
  let reads = make s rounds [] in
  Gc.compact ();
  let t0 = Unix.gettimeofday () in
  let got = ref 0 in
  ignore (List.fold_left (fun c r -> let c, _, d = feed_exn c r in got := !got + String.length d; c) c reads);
  let dt = Unix.gettimeofday () -. t0 in
  Printf.printf "bench: %d MB of 514-byte records in %d reads: %.3f s, %.1f MB/s\n%!" (!got / 1048576) rounds dt
    (float_of_int !got /. 1048576. /. dt)

let tests =
  [ ("tls_hs_len", tls_hs_len); ("tls_hs_pieces", tls_hs_pieces); ("tls_certlist", tls_certlist);
    ("tls_keyupdate", tls_keyupdate); ("der_depth", der_depth); ("tls_linger", tls_linger);
    ("tls_records_fold", tls_records_fold); ("tls_rsa_big", tls_rsa_big); ("tls_dhe", tls_dhe) ]

let () =
  Mirage_crypto_rng_unix.use_default ();
  match Array.to_list Sys.argv with
  | [ _; "list" ] -> List.iter (fun (n, _) -> print_endline n) tests
  | [ _; "bench" ] -> bench 64
  | [ _; "bench"; mb ] -> bench (int_of_string mb)
  | [ _; name ] when Sys.getenv_opt "TLSREGRESS_CHILD" = Some "1" ->
      let f = List.assoc name tests in
      (try f () with e -> check name false "exception %s" (Printexc.to_string e));
      exit (if !failed > 0 then 1 else 0)
  | _ :: names ->
      let names = if names = [] then List.map fst tests else names in
      Unix.putenv "TLSREGRESS_CHILD" "1";
      let bad =
        List.filter
          (fun n ->
            let pid = Unix.create_process Sys.executable_name [| Sys.executable_name; n |] Unix.stdin Unix.stdout Unix.stderr in
            match snd (Unix.waitpid [] pid) with Unix.WEXITED 0 -> false | _ -> true)
          names
      in
      Printf.printf "%d of %d checks failed%s\n" (List.length bad) (List.length names)
        (if bad = [] then "" else ": " ^ String.concat " " bad);
      exit (if bad = [] then 0 else 1)
  | [] -> ()
