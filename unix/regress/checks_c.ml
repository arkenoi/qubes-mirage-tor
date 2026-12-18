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
   parameters [depth] times (x509's recursive grammar), as in the audit *)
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
   nested a thousand deep (the audit's 23,829 bytes) went to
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
   acknowledges stay in the stack (FIN-WAIT-1, retransmitting about 180 s)
   after Term has let go of them (untrack): counted nowhere, bounded only
   by the client's SYN rate times that time. Here one client, admitted at
   its own rate, sends a request to the SOCKS port that Term answers with
   C tor's 501 page and a FIN, then never acknowledges anything, for
   [secs] of the stack's time: the most such connections at any time.
   Now, past [Term.max_lingering] or its share, the client's own oldest is
   reset (never the one being closed, nor one closed within
   [Term.lingering_grace]); another client's connection still gets its
   FIN. And with 12 clients attached (shares of 64 / 13), an
   honest client that acknowledges everything, closing at its full rate,
   some of its connections half-closed (FIN acknowledged, its own never
   sent): none reset, every page whole. *)

(* the 501 page's connection on [sport] of [cli]: SYN, ACK, the request *)
let get = "GET / HTTP/1.0\r\n\r\n"

let open_get ?cli t sport =
  Raw.seg ?cli t ~sport ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts ""

let send_get ?cli t sport =
  match List.find_opt (fun (o : Raw.out) -> o.flags land Raw.syn <> 0) (Raw.outs t sport) with
  | None -> false
  | Some o ->
      Raw.seg ?cli t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ o.seq) ~flags:Raw.ack "";
      Raw.seg ?cli t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ o.seq) ~flags:(Raw.ack lor Raw.psh) get;
      true

(* one second of the stack's time at a time, Term.shed_stack after each
   (as the unikernel calls it every second) *)
let seconds_with_shed (t : Raw.t) n =
  for _ = 1 to n do
    let until = Mock.now () +. 1. in
    while Mock.now () < until do Raw.settle 0.005 done;
    Term.shed_stack t.ctx
  done

(* Connections closed at the same instant: none is old enough to be reset
   when it closes, and nothing else may close afterwards; the periodic
   pass (shed_stack) brings them down once the grace is over. [n] closed
   together, those left [grace + 3] s later. *)
let mass_close () =
  let t = Raw.create () in
  let cli = Ipaddr.V4.of_string_exn "10.137.0.52" in
  let ports = List.init 220 (fun i -> 41000 + i) in
  List.iter (fun sport -> Raw.seg ~cli ~admit:(fun () -> true) t ~sport ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:Raw.syn_opts "") ports;
  Raw.settle 0.1;
  let n = List.length (List.filter (fun sport -> send_get ~cli t sport) ports) in
  Raw.settle 0.2;
  let grace = Int64.to_int (Int64.div Term.lingering_grace 1_000_000_000L) in
  seconds_with_shed t (grace + 3);
  (n, fst (t.ctx.lingering None `Count))

(* a client's download on port 80 through the mock Tor network: SYN, the
   request, and then an ACK of all that came each time something comes,
   until the FIN (acknowledged too), or until [until] bytes have been
   acknowledged: then nothing more *)
let req80 = "GET / HTTP/1.0\r\n\r\n"

let download ?(cli = Raw.cli_ip) ?(until = max_int) (t : Raw.t) sport =
  Raw.seg ~cli t ~sport ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180\001\003\003\006" "";
  Raw.settle 0.05;
  let isn = Raw.isn t sport in
  let cseq = Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length req80)) in
  Raw.seg ~cli t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req80;
  let sent = ref 0 and last = ref (Int32.succ isn) and idle = ref 0 in
  let top () =
    List.fold_left
      (fun a (o : Raw.out) ->
        let e = Int32.add o.seq (Int32.of_int (String.length o.data + if o.flags land Raw.fin <> 0 then 1 else 0)) in
        if Int32.compare (Int32.sub e a) 0l > 0 then e else a)
      (Int32.succ isn) (List.filter (fun (o : Raw.out) -> o.flags land Raw.syn = 0) (Raw.outs t sport))
  in
  let acked () = Int32.to_int (Int32.sub !last (Int32.succ isn)) in
  while acked () < until && !idle < 200 && not (Raw.any t sport (fun o -> o.flags land (Raw.fin lor Raw.rst) <> 0 && Int32.compare (top ()) !last = 0)) do
    (* each new segment acknowledged on its own (each grows the window by
       a segment) *)
    let ends =
      List.sort_uniq compare
        (List.filter_map
           (fun (o : Raw.out) ->
             let e = Int32.add o.seq (Int32.of_int (String.length o.data + if o.flags land Raw.fin <> 0 then 1 else 0)) in
             let d = Int32.to_int (Int32.sub e !last) in
             if o.flags land Raw.syn = 0 && d > 0 then Some d else None)
           (Raw.outs t sport))
    in
    if ends = [] then incr idle else idle := 0;
    let base = !last in
    List.iter
      (fun d ->
        if acked () < until then begin
          incr sent;
          last := Int32.add base (Int32.of_int d);
          Raw.seg ~cli t ~sport ~seq:cseq ~ack:!last ~flags:Raw.ack ~win:(65535 - (!sent land 1)) ""
        end)
      ends;
    Raw.settle 0.002
  done;
  (isn, Int32.to_int (Int32.sub (top ()) (Int32.succ isn)))

(* [download] for several ports of one client at once *)
let download_many ?(cli = Raw.cli_ip) ?(until = max_int) (t : Raw.t) ports =
  List.iter (fun sport -> Raw.seg ~cli t ~sport ~seq:Raw.c0 ~ack:0l ~flags:Raw.syn ~opts:"\002\004\005\180\001\003\003\006" "") ports;
  Raw.settle 0.05;
  let cseq = Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length req80)) in
  let st =
    List.map
      (fun sport ->
        let isn = Raw.isn t sport in
        Raw.seg ~cli t ~sport ~seq:(Int32.succ Raw.c0) ~ack:(Int32.succ isn) ~flags:(Raw.ack lor Raw.psh) req80;
        (sport, isn, ref (Int32.succ isn), ref 0, ref 0))
      ports
  in
  let acked (_, isn, last, _, _) = Int32.to_int (Int32.sub !last (Int32.succ isn)) in
  let fin_acked (sport, _, last, _, _) =
    Raw.any t sport (fun o -> o.flags land Raw.fin <> 0 && Int32.compare (Int32.add o.seq (Int32.of_int (String.length o.data + 1))) !last = 0)
  in
  let live c = let _, _, _, idle, _ = c in acked c < until && !idle < 200 && not (fin_acked c) in
  let step ((sport, _, last, idle, sent) as c) =
    let ends =
      List.sort_uniq compare
        (List.filter_map
           (fun (o : Raw.out) ->
             let e = Int32.add o.seq (Int32.of_int (String.length o.data + if o.flags land Raw.fin <> 0 then 1 else 0)) in
             let d = Int32.to_int (Int32.sub e !last) in
             if o.flags land Raw.syn = 0 && d > 0 then Some d else None)
           (Raw.outs t sport))
    in
    if ends = [] then incr idle else idle := 0;
    let base = !last in
    List.iter
      (fun d ->
        if acked c < until then begin
          incr sent;
          last := Int32.add base (Int32.of_int d);
          Raw.seg ~cli t ~sport ~seq:cseq ~ack:!last ~flags:Raw.ack ~win:(65535 - (!sent land 1)) ""
        end)
      ends
  in
  let rec go () = match List.filter live st with [] -> () | l -> List.iter step l; Raw.settle 0.002; go () in
  go ();
  List.map (fun c -> acked c) st

(* LB14's bytes within the grace: four batches of 8 downloads of a client
   that stop being acknowledged half way and then end, one batch after the
   other within a few seconds (so none is past the grace), with a stack
   budget of 768 KB; then another client's whole download; then
   Term.shed_stack once. What the stack holds then, tracked flows and
   lingering connections together, against the budget; whether the other
   download was reset or came whole. *)
let closing_bytes () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 240;
  r.fill_end <- true;
  let budget = 768 * 1024 in
  let t = Raw.create ~stack_budget:budget ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  Raw.settle 0.1;
  let t0 = Mock.now () in
  List.iter (fun b -> ignore (download_many ~until:(60 * 1024) t (List.init 8 (fun i -> 43000 + (10 * b) + i)))) [ 0; 1; 2; 3 ];
  Raw.settle 0.3;
  let lingering0 = snd (t.ctx.lingering None `Count) in
  let other = Ipaddr.V4.of_string_exn "10.137.0.54" in
  let got = download_many ~cli:other t [ 43100 ] in
  Term.shed_stack t.ctx;
  let elapsed = Mock.now () -. t0 in
  let held = Term.stack_held t.ctx + snd (t.ctx.lingering None `Count) in
  let b_reset = Raw.any t 43100 (fun o -> o.flags land Raw.rst <> 0) in
  let whole = got = [ 240 * 498 + 1 ] in
  let ok = elapsed < Int64.to_float Term.lingering_grace /. 1e9 && lingering0 > budget && held <= budget && (not b_reset) && whole in
  ( ok,
    Printf.sprintf
      "32 downloads that stopped being acknowledged half way and ended, within %.1f s (the grace: %.0f s): %d KB lingering; another client's download, then shed_stack: tracked and lingering %d KB (budget %d KB); the other download reset %b, whole %b"
      elapsed (Int64.to_float Term.lingering_grace /. 1e9) (lingering0 / 1024) (held / 1024) (budget / 1024) b_reset whole )

(* Downloads of a client that stop being acknowledged half way (60 KB of
   120) and then end (the exit's END): Term closes each with the rest
   unacknowledged, which stays. Their bytes come down to
   [Term.lingering_budget] once the grace is over (the periodic pass),
   while another client's download meanwhile is never reset. The bytes
   lingering just after, after [grace + 3] s, the budget, and whether the
   other download was reset, and came whole. *)
let lingering_bytes () =
  let flow, r = Mock.mk_link () in
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  r.fill <- 240;
  r.fill_end <- true;
  let t = Raw.create ~tor:(Lwt.return tor) ~dst:(Ipaddr.V4.of_string_exn "93.184.216.34") ~dport:80 () in
  Raw.settle 0.1;
  List.iter (fun i -> ignore (download ~until:(60 * 1024) t (42000 + i))) (List.init 16 Fun.id);
  Raw.settle 0.5;
  let held0 = snd (t.ctx.lingering None `Count) in
  let other = Ipaddr.V4.of_string_exn "10.137.0.53" in
  let _, got = download ~cli:other t 42100 in
  let grace = Int64.to_int (Int64.div Term.lingering_grace 1_000_000_000L) in
  seconds_with_shed t (grace + 3);
  let b_reset = Raw.any t 42100 (fun o -> o.flags land Raw.rst <> 0) in
  (held0, snd (t.ctx.lingering None `Count), Term.lingering_budget t.ctx, b_reset, got >= 240 * 498)

let closing_cap () =
  let t = Raw.create () in
  let secs = 120 in
  let peak = ref 0 and peak_held = ref 0 and opened = ref 0 and port = ref 40000 in
  (* the stack's count: these are tracked flows too while they close
     (Term.linger), so connections in the stack less the tracked flows
     is no measure of them *)
  let lingering () = fst (t.ctx.lingering None `Count) in
  let t0 = Mock.now () in
  let w0 = live_words () in
  let peak_words = ref 0 in
  for s = 1 to secs do
    let ports = List.init 12 (fun _ -> incr port; !port) in
    List.iter (fun sport -> open_get t sport) ports;
    Raw.settle 0.01;
    List.iter (fun sport -> if send_get t sport then incr opened) ports;
    (* the rest of this second of the stack's time *)
    let until = t0 +. float_of_int s in
    while Mock.now () < until do Raw.settle 0.005 done;
    let l = lingering () in
    (* as the unikernel does every second *)
    Term.shed_stack t.ctx;
    peak_held := max !peak_held (snd (t.ctx.lingering None `Count));
    if l > !peak then begin
      peak := l;
      (* what Raw recorded is not the stack's *)
      Hashtbl.filter_map_inplace (fun _ l -> Some (List.filter (fun (o : Raw.out) -> o.flags land Raw.syn <> 0) l)) t.sent;
      peak_words := max !peak_words (live_words () - w0)
    end
  done;
  let per = if !peak = 0 then 0 else !peak_words * (Sys.word_size / 8) / !peak in
  (* those closed within the grace are not reset: 12 a second here *)
  let grace = Int64.to_int (Int64.div Term.lingering_grace 1_000_000_000L) in
  let resets = List.length (List.filter (fun p -> Raw.any t p (fun o -> o.flags land Raw.rst <> 0)) (List.init (!port - 40000) (fun i -> 40001 + i))) in
  (* another client, while the first one's are still there *)
  let other = Ipaddr.V4.of_string_exn "10.137.0.51" in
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
  (* an honest client among 12 attached ones, at its full rate *)
  let h = Raw.create () in
  List.iter (fun i -> Hashtbl.replace h.ctx.client_gen (Ipaddr.V4.of_string_exn (Printf.sprintf "10.137.0.%d" (60 + i))) i) (List.init 12 Fun.id);
  let hcli = Ipaddr.V4.of_string_exn "10.137.0.60" in
  let hport = ref 50000 and hopened = ref 0 and hbad = ref 0 and hreset = ref 0 in
  let h0 = Mock.now () in
  for s = 1 to 60 do
    let ports = List.init 12 (fun _ -> incr hport; !hport) in
    List.iter (fun sport -> open_get ~cli:hcli h sport) ports;
    Raw.settle 0.01;
    let ports = List.filter (fun sport -> send_get ~cli:hcli h sport) ports in
    hopened := !hopened + List.length ports;
    Raw.settle 0.02;
    (* everything acknowledged, the FIN too; every other one closes its side *)
    List.iteri
      (fun k sport ->
        let isn = Raw.isn h sport in
        (* the page's length: the end of the furthest segment *)
        let len =
          List.fold_left (fun a (o : Raw.out) -> max a (Int32.to_int (Int32.sub o.seq (Int32.succ isn)) + String.length o.data)) 0
            (List.filter (fun (o : Raw.out) -> o.flags land Raw.syn = 0 && o.data <> "") (Raw.outs h sport))
        in
        let fin = Raw.any h sport (fun o -> o.flags land Raw.fin <> 0) in
        let top = Int32.add (Int32.succ isn) (Int32.of_int (len + if fin then 1 else 0)) in
        let cseq = Int32.add (Int32.succ Raw.c0) (Int32.of_int (String.length get)) in
        if len <> 730 || not fin then incr hbad;
        Raw.seg ~cli:hcli h ~sport ~seq:cseq ~ack:top ~flags:Raw.ack "";
        if k mod 2 = 0 then Raw.seg ~cli:hcli h ~sport ~seq:cseq ~ack:top ~flags:(Raw.ack lor Raw.fin) "")
      ports;
    let until = h0 +. float_of_int s in
    while Mock.now () < until do Raw.settle 0.005 done
  done;
  Raw.settle 0.2;
  for p = 50001 to !hport do if Raw.any h p (fun o -> o.flags land Raw.rst <> 0) then incr hreset done;
  let mass_n, mass_left = mass_close () in
  let held0, held_left, budget, b_reset, b_got = lingering_bytes () in
  let ok =
    !peak <= Term.max_lingering t.ctx + (12 * grace) && !opened >= 600 && fin = "FIN" && resets > 0
    && !hopened >= 300 && !hreset = 0 && !hbad = 0
    && mass_n >= 200 && mass_left <= 64
    && held0 > budget && held_left <= budget && (not b_reset) && b_got
  in
  ( ok,
    Printf.sprintf
      "%d connections over %d s from one client, each answered with the 501 page and a FIN it never acknowledges: at most %d lingering after Term let go of them (at most %d, and those closed in the last %d s), holding at most %d bytes, about %d bytes of heap each at the peak; %d of them reset (its oldest); another client's then: %s; an honest client among 12 attached, %d connections at its full rate, each acknowledged, half of them half-closed: %d reset, %d without the whole page and a FIN; %d closed at the same instant, never acknowledged: %d left after %d s (at most 64); downloads that stopped acknowledging, then ended: %d KB lingering, %d KB after %d s (budget %d KB), another client's download meanwhile: reset %b, whole %b"
      !opened secs !peak (Term.max_lingering t.ctx) grace !peak_held per resets fin !hopened !hreset !hbad mass_n mass_left (grace + 3)
      (held0 / 1024) (held_left / 1024) (grace + 3) (budget / 1024) b_reset b_got )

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
