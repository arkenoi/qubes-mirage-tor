(* Checks of the client-side stack, TLS input and app fixes of the
   unbounded-growth audit (F6, F10, F15 UK11): each returns (ok, what it
   saw), and regress.ml reports it. *)

module T = Tor

let allocated () =
  let s = Gc.quick_stat () in
  (s.minor_words +. s.major_words -. s.promoted_words) *. float_of_int (Sys.word_size / 8)

(* ---- F6: the RSA identity certificate in a CERTS cell ---- *)

let u16 n = String.init 2 (fun i -> Char.chr ((n lsr (8 * (1 - i))) land 255))
let u24 n = String.init 3 (fun i -> Char.chr ((n lsr (8 * (2 - i))) land 255))
let u32 n = String.init 4 (fun i -> Char.chr ((n lsr (8 * (3 - i))) land 255))

let der_len n =
  if n < 128 then String.make 1 (Char.chr n)
  else if n < 256 then "\x81" ^ String.make 1 (Char.chr n)
  else if n < 65536 then "\x82" ^ u16 n
  else "\x83" ^ u24 n

let tlv t v = String.make 1 (Char.chr t) ^ der_len (String.length v) ^ v

(* a certificate whose signature AlgorithmIdentifier nests another in its
   parameters [depth] times (x509's recursive grammar), as the critic's *)
let nested_cert depth =
  let oid = "\x06\x03\x2a\x03\x04" in
  let rec build d acc = if d = 0 then acc else build (d - 1) (tlv 0x30 (oid ^ tlv 0x30 acc)) in
  let algid = build depth (tlv 0x30 oid) in
  let tbs = tlv 0x30 (tlv 0xa0 (tlv 0x02 "\x02") ^ tlv 0x02 "\x01" ^ algid) in
  tlv 0x30 (tbs ^ tlv 0x30 oid ^ tlv 0x03 "\x00")

let ed_pair () =
  let priv, pub = Mirage_crypto_ec.Ed25519.generate () in
  (priv, Mirage_crypto_ec.Ed25519.pub_to_octets pub)

(* an Ed25519 certificate (cert-spec.md): [certified] signed by [priv],
   with the signing key's extension when [with_key] *)
let ed_cert ~typ ~certified ?with_key priv =
  let exp_h = 1_000_000 (* hours: the year 2084 *) in
  let ext = match with_key with Some k -> "\001" ^ u16 32 ^ "\004\000" ^ k | None -> "\000" in
  let body = "\001" ^ String.make 1 (Char.chr typ) ^ u32 exp_h ^ "\001" ^ certified ^ ext in
  body ^ Mirage_crypto_ec.Ed25519.sign ~key:priv body

(* A CERTS cell's body as a relay sends it, with [c2] as its RSA identity
   certificate (type 2), and the TLS certificate it names *)
let certs_cell ?c2 () =
  let id_priv, id_pub = ed_pair () and sign_priv, sign_pub = ed_pair () in
  let tls_der = "a TLS certificate" in
  let c4 = ed_cert ~typ:4 ~certified:sign_pub ~with_key:id_pub id_priv in
  let c5 = ed_cert ~typ:5 ~certified:(T.Crypto.sha256 tls_der) sign_priv in
  let rsa = Mirage_crypto_pk.Rsa.generate ~bits:1024 () in
  let real_c2 =
    let key = `RSA rsa in
    let dn = X509.Distinguished_name.[ Relative_distinguished_name.singleton (CN "www.example.net") ] in
    let csr = Result.get_ok (X509.Signing_request.create dn key) in
    let from = Ptime.epoch and until = Option.get (Ptime.of_date (2084, 1, 1)) in
    X509.Certificate.encode_der (Result.get_ok (X509.Signing_request.sign csr ~valid_from:from ~valid_until:until key dn))
  in
  let c7 =
    let head = id_pub ^ u32 1_000_000 in
    let sig_ = Mirage_crypto_pk.Rsa.PKCS1.sig_encode ~key:rsa (T.Crypto.sha256 (T.Certs.crosscert_prefix ^ head)) in
    head ^ String.make 1 (Char.chr (String.length sig_)) ^ sig_
  in
  let c2 = Option.value ~default:real_c2 c2 in
  let entry t c = String.make 1 (Char.chr t) ^ u16 (String.length c) ^ c in
  ("\004" ^ entry 4 c4 ^ entry 5 c5 ^ entry 2 c2 ^ entry 7 c7, tls_der)

(* CR-M2b: a relay's CERTS cell whose RSA identity certificate is DER
   nested a thousand deep (the critic's 23,829 bytes) went to
   X509.Certificate.decode_der as it was. Now certs.ml refuses DER over
   8 KB or nested deeper than 16 before decoding it; a relay's real cell
   still validates. *)
let certs_der () =
  let now = Unix.gettimeofday () in
  let validate c2 =
    let body, tls_cert_der = certs_cell ?c2 () in
    Gc.full_major ();
    let a0 = allocated () in
    let r = T.Certs.validate ~now ~tls_cert_der body in
    let a = allocated () -. a0 in
    ((match r with Ok _ -> "valid" | Error m -> m), a)
  in
  let rec find d = let c = nested_cert d in if String.length c >= 23_829 then c else find (d + 10) in
  let big = find 1700 in
  let deep = nested_cert 40 in
  let r_big, a_big = validate (Some big) in
  let r_deep, a_deep = validate (Some deep) in
  let r_real, _ = validate None in
  let starts p s = String.length s >= String.length p && String.sub s 0 (String.length p) = p in
  let ok =
    starts "cert 2: 23" r_big && a_big < 1_048_576.
    && r_deep = "cert 2: DER nested deeper than 16" && a_deep < 1_048_576.
    && r_real = "valid"
  in
  ( ok,
    Printf.sprintf
      "a CERTS cell whose RSA certificate is %d bytes of nested DER: %s, %.1f MB allocated; %d bytes nested 40 deep: %s, %.2f MB (each refused before decoding: under 1 MB); a relay's real cell: %s"
      (String.length big) r_big (a_big /. 1048576.) (String.length deep) r_deep (a_deep /. 1048576.) r_real )

(* ---- F10: the TCP stack's pcbs that went ---- *)

let live_words () = Gc.full_major (); Gc.full_major (); (Gc.stat ()).live_words
let count p l = List.length (List.filter p l)

(* wait [secs] of the stack's time *)
let wait secs = Raw.settle (secs /. Mock.scale ())

(* LB12: a SYN, then a reset (RST|ACK) while the connection was in
   SYN-RECEIVED. The stack dropped it from its table of half-open
   connections but never ran its close (state.ml: Syn_rcvd + Recv_rst ->
   Closed, without on_close), so nothing stopped its keep-alive timer
   (started in SYN-RECEIVED) or its retransmission of the SYN-ACK: the pcb
   stayed reachable for the keep-alive's 5 minutes and its probes, and the
   SYN-ACK went out again after the reset. Now the reset closes it, and
   keep-alive starts only once a connection is established. *)
let synrcvd_rst () =
  let t = Raw.create ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  let ports = List.init 100 (fun i -> 47000 + i) in
  Raw.settle 0.1;
  let w0 = live_words () in
  List.iter (fun sport -> Raw.seg ~admit:(fun () -> true) t ~sport ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "") ports;
  Raw.settle 0.1;
  let answered = count (fun p -> Raw.any t p (fun o -> o.flags land Raw.syn <> 0)) ports in
  List.iter
    (fun sport -> Raw.seg t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t sport)) ~flags:(Raw.rst lor Raw.ack) "")
    ports;
  Raw.settle 0.1;
  let half = Term.TT.half_open t.tcp in
  (* what Raw recorded is not the stack's *)
  Hashtbl.reset t.sent;
  let held = (live_words () - w0) * (Sys.word_size / 8) / List.length ports in
  (* the keep-alive's 5 minutes, its probes a minute apart and its end *)
  wait 700.;
  let after = List.fold_left (fun n p -> n + List.length (Raw.outs t p)) 0 ports in
  let ok = answered = 100 && half = 0 && held <= 256 && after = 0 in
  ( ok,
    Printf.sprintf
      "100 SYNs answered %d, then a reset each in SYN-RECEIVED: half-open %d, %d bytes of heap still held per connection (at most 256); segments sent to them in the 700 s after the resets (SYN-ACKs again, keep-alive probes): %d"
      answered half held after )

(* LB14: connections Term has closed whose FIN the client never
   acknowledges stay in the stack (FIN-WAIT-1, retransmitting about 85 s)
   after Term has let go of them (untrack): counted nowhere, bounded only
   by the client's SYN rate times that time. Here one client, admitted at
   its own rate, sends a request to the SOCKS port that Term answers with
   C tor's 501 page and a FIN, then never acknowledges anything, for
   [secs] of the stack's time: the most such connections at any time.
   Now, past [Term.max_lingering] (the half-open limit, scaled with the
   arena alike) or a client's share of it, Term resets instead of closing;
   another client's connection still gets its FIN. *)
let closing_cap () =
  let t = Raw.create () in
  let secs = 120 in
  let get = "GET / HTTP/1.0\r\n\r\n" in
  let peak = ref 0 and opened = ref 0 and port = ref 40000 in
  let lingering () = Raw.channels t - t.ctx.n_flows in
  let t0 = Mock.now () in
  let w0 = live_words () in
  let peak_words = ref 0 in
  for s = 1 to secs do
    let ports = List.init 12 (fun _ -> incr port; !port) in
    List.iter (fun sport -> Raw.seg t ~sport ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "") ports;
    Raw.settle 0.01;
    List.iter
      (fun sport ->
        match List.find_opt (fun (o : Raw.out) -> o.flags land Raw.syn <> 0) (Raw.outs t sport) with
        | None -> ()
        | Some o ->
            incr opened;
            Raw.seg t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ o.seq) ~flags:Raw.ack "";
            Raw.seg t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ o.seq) ~flags:(Raw.ack lor Raw.psh) get)
      ports;
    (* the rest of this second of the stack's time *)
    let until = t0 +. float_of_int s in
    while Mock.now () < until do Raw.settle 0.005 done;
    let l = lingering () in
    if l > !peak then begin
      peak := l;
      (* what Raw recorded is not the stack's *)
      Hashtbl.filter_map_inplace (fun _ l -> Some (List.filter (fun (o : Raw.out) -> o.flags land Raw.syn <> 0) l)) t.sent;
      peak_words := max !peak_words (live_words () - w0)
    end
  done;
  (* (measuring only) how long the last of them stay *)
  (match Sys.getenv_opt "CLOSING_TAIL" with
   | Some tail ->
       let until = Mock.now () +. float_of_string tail in
       let rec go last =
         let l = lingering () in
         if l <> last then Printf.printf "  %.0f s: %d lingering\n%!" (Mock.now () -. t0) l;
         if l > 0 && Mock.now () < until then (Raw.settle 0.05; go l)
       in
       go (-1)
   | None -> ());
  let per = if !peak = 0 then 0 else !peak_words * (Sys.word_size / 8) / !peak in
  let resets = List.length (List.filter (fun p -> Raw.any t p (fun o -> o.flags land Raw.rst <> 0)) (List.init (!port - 40000) (fun i -> 40001 + i))) in
  (* another client, while the first one's are still there *)
  let other = Raw.cli_ip |> fun _ -> Ipaddr.V4.of_string_exn "10.137.0.51" in
  let sport = 39000 in
  let fin =
    if not (Raw.handshake ~cli:other t ~sport) then "no handshake"
    else begin
      Raw.seg ~cli:other t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ (Raw.isn t sport)) ~flags:(Raw.ack lor Raw.psh) get;
      Raw.settle 0.2;
      if Raw.any t sport (fun o -> o.flags land Raw.rst <> 0) then "reset"
      else if Raw.any t sport (fun o -> o.flags land Raw.fin <> 0) then "FIN"
      else "nothing"
    end
  in
  let ok = !peak <= Term.max_lingering t.ctx && !opened >= 600 && fin = "FIN" in
  ( ok,
    Printf.sprintf
      "%d connections over %d s from one client, each answered with the 501 page and a FIN it never acknowledges: at most %d lingering after Term let go of them (at most %d), about %d bytes of heap each at the peak; %d of them reset instead; another client's then: %s"
      !opened secs !peak (Term.max_lingering t.ctx) per resets fin )

(* ---- F15 UK11: the DNS rate bucket of a client that went ---- *)

(* Automap keeps a token bucket per client address for its rate of new
   names; Term.drop_client (a qube's vif gone) forgot the client's names
   but not its bucket, so each address ever seen kept one. 1,000 clients
   that each mapped a name and went: buckets left. *)
let buckets_forget () =
  let ctx = Term.make_ctx ~gw:Raw.gw ~tor:(fst (Lwt.wait ())) ~now:Mock.now ~sleep:Mock.sleep () in
  let ip i = Ipaddr.V4.of_int32 (Int32.add (Ipaddr.V4.to_int32 (Ipaddr.V4.of_string_exn "10.137.10.0")) (Int32.of_int i)) in
  let mapped = ref 0 in
  for i = 1 to 1000 do
    if Term.Automap.map ctx.automap ~client:(ip i) (Printf.sprintf "n%d.example.com" i) <> None then incr mapped
  done;
  let during = Hashtbl.length ctx.automap.buckets in
  for i = 1 to 1000 do Lwt_main.run (Term.drop_client ctx (ip i)) done;
  let left = Hashtbl.length ctx.automap.buckets and names = Term.Automap.length ctx.automap in
  (* a client that stays keeps its bucket *)
  ignore (Term.Automap.map ctx.automap ~client:(ip 1) "a.example.com");
  ignore (Term.Automap.map ctx.automap ~client:(ip 2) "b.example.com");
  Lwt_main.run (Term.drop_client ctx (ip 2));
  let kept = Hashtbl.mem ctx.automap.buckets (ip 1) && not (Hashtbl.mem ctx.automap.buckets (ip 2)) in
  ( !mapped = 1000 && during = 1000 && left = 0 && names = 0 && kept,
    Printf.sprintf
      "1,000 clients mapped a name each (%d answered): %d rate buckets; all dropped: %d buckets and %d names left; a client that stays keeps its bucket, one dropped loses it: %b"
      !mapped during left names kept )
