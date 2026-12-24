(* Uplink: netfront to our netvm (e.g. liteqube fw-net), a regular
   TCP/IP stack on it, and TLS for Tor channels. Only Tor's own
   connections to relays ever leave through here.

   When the netvm restarts or is replaced, the stack is rebuilt on the new
   one (serve): mirage-net-xen's netfront never notices its backend going,
   so a restarted netvm used to leave the uplink dead until a reboot. *)

open Lwt.Syntax

let src = Logs.Src.create "uplink" ~doc:"Uplink to netvm"

module Log = (val Logs.src_log src : Logs.LOG)

(* The ethernet package's layer, which refuses a frame longer than the
   link (Exceeds_mtu), with one difference: a frame up to what the
   netfront carries (Netif.max_frame_size: with --uplink-tx-gso=on, 65,535
   bytes to a backend that writes feature-gso-tcpv4; the link otherwise,
   and then nothing differs) is written, its header here, so that the IPv4
   layer's aggregated TCP (Static_ipv4.set_tso) reaches the netfront, which
   sends it with a GSO descriptor and the netvm cuts it at the MSS. *)
module Eth = struct
  module E = Ethernet.Make (Netif)

  type error = [ `Exceeds_mtu | `Netif of Netif.error | `Eth of E.error ]

  let pp_error ppf = function
    | `Exceeds_mtu -> Fmt.string ppf "exceeds MTU"
    | `Netif e -> Netif.pp_error ppf e
    | `Eth e -> E.pp_error ppf e

  type t = { e : E.t; net : Netif.t }

  let connect net = Lwt.map (fun e -> { e; net }) (E.connect net)
  let disconnect t = E.disconnect t.e
  let mac t = E.mac t.e
  let mtu t = E.mtu t.e
  let input ~arpv4 ~ipv4 ~ipv6 t frame = E.input ~arpv4 ~ipv4 ~ipv6 t.e frame

  let write t ?src destination ethertype ?size payload =
    let hl = Ethernet.Packet.sizeof_ethernet in
    match size with
    | Some s when s > mtu t ->
        if s + hl > Netif.max_frame_size t.net then Lwt.return (Error `Exceeds_mtu)
        else begin
          let source = match src with None -> mac t | Some x -> x in
          let hdr = { Ethernet.Packet.source; destination; ethertype } in
          let fill frame =
            match Ethernet.Packet.into_cstruct hdr frame with
            | Error _ -> 0
            | Ok () -> hl + payload (Cstruct.shift frame hl)
          in
          let+ r = Netif.write t.net ~size:(s + hl) fill in
          Result.map_error (fun e -> `Netif e) r
        end
    | _ ->
        let+ r = E.write t.e ?src destination ethertype ?size payload in
        Result.map_error (fun e -> `Eth e) r
end

module A = Arp.Make (Eth)
module I = Static_ipv4.Make (Eth) (A)
module T = Tcp.Flow.Make (I)
module Tls_t = Tls_mirage.Make (T)

type t = {
  net : Netif.t;
  eth : Eth.t;
  arp : A.t;
  ip : I.t;
  tcp : T.t;
  backend : string; (* xenstore path of our vif's backend, in the netvm *)
  flows : T.flow Relink.flows; (* TCP connections of Tor's, aborted when the uplink goes (at most 32) *)
  mutable big_seen : bool; (* a frame longer than the link has come (logged once) *)
  dropped : (string, int) Hashtbl.t; (* frames Frames.check dropped, by reason *)
}

let vif = "device/vif/0" (* relative to our domain's xenstore home *)

let read_backend () =
  let* xs = Xen_os.Xs.make () in
  Xen_os.Xs.(immediate xs (fun h -> read h (vif ^ "/backend")))

(* What the two ends advertised, for one log line per uplink. Receiving
   aggregated frames needs our feature-gso-tcpv4 (mirage-net-xen 2.1.9
   always offers it, with feature-sg); the backend's own feature-gso-tcpv4
   is about what it accepts from us: where it is 1 (a Linux netback always;
   a mirage firewall only if told to take such frames) and tx_gso is on, the
   net-xen patch's netfront sends aggregated frames, and the stack is told
   to make them (connect: Static_ipv4.set_tso, Tcp.set_tso). With no
   feature-no-csum-offload from us, a Linux backend may hand us TCP with a
   blank checksum (see frames.ml). *)
let negotiated ~tx_gso net backend =
  let* xs = Xen_os.Xs.make () in
  Xen_os.Xs.(
    immediate xs (fun h ->
        let get path = Lwt.catch (fun () -> read h path) (fun _ -> Lwt.return "-") in
        let* our_sg = get (vif ^ "/feature-sg") in
        let* our_gso = get (vif ^ "/feature-gso-tcpv4") in
        let* our_nocsum = get (vif ^ "/feature-no-csum-offload") in
        let* be_sg = get (backend ^ "/feature-sg") in
        let* be_gso = get (backend ^ "/feature-gso-tcpv4") in
        Lwt.return
          (Printf.sprintf
             "uplink netfront: mtu %d; we offer feature-sg=%s feature-gso-tcpv4=%s feature-no-csum-offload=%s; backend feature-sg=%s feature-gso-tcpv4=%s; we send %s; RX flags (csum_blank, data_validated, gso_size) are not passed up by mirage-net-xen 2.1.9: IPv4 header checksums verified here, TCP checksums not"
             (Netif.mtu net) our_sg our_gso our_nocsum be_sg be_gso
             (if Netif.max_frame_size net > Netif.mtu net + Ethernet.Packet.sizeof_ethernet
              then Printf.sprintf "aggregated TCP, frames of up to %d bytes" (Netif.max_frame_size net)
              else if tx_gso then "a frame for each MSS (the backend takes no aggregated TCP)"
              else "a frame for each MSS (--uplink-tx-gso is off)"))))

(* Set at boot (Unikernel.start: --uplink-tx-gso, off by default): whether
   an uplink sends aggregated TCP to a backend that takes it *)
let tx_gso = ref false

(* Set at boot (Unikernel.start, from Memory_pressure): the receive window
   offered to relays, and the gate on frames in flight (one for every
   uplink the VM has, so its counts go on across a rebuild). *)
let window = ref (256 * 1024)
let gate = Tor.Membudget.Gate.create (8 lsl 20)
let on_bytes = ref (fun (_ : int) -> ())

let connect (config : Dao.network_config) =
  let tx_gso = !tx_gso in
  Netif.set_frontend_tx_gso tx_gso;
  let* net = Netif.connect "0" in
  let* eth = Eth.connect net in
  let* arp = A.connect eth in
  (* /32 + gateway: every destination is routed via the netvm *)
  let cidr = Ipaddr.V4.Prefix.make 32 config.our_ip in
  let* ip = I.connect ~cidr ~gateway:config.netvm_ip eth arp in
  let* tcp = T.connect ip in
  (* a fast guard link's bandwidth-delay product, where memory allows
     (Membudget.uplink_window): 256 KB was 21 Mbit/s at 100 ms *)
  T.set_rx_window tcp !window;
  (* and as much sent and unacknowledged, at most: the same product the
     other way (uploads), while a relay that stops acknowledging keeps no
     more than that in our retransmission queue *)
  T.set_tx_window tcp !window;
  (* aggregated TCP (TSO) where the netfront sends aggregated frames (told
     to, and its backend writes feature-gso-tcpv4): IPv4 writes such a
     segment whole, TCP makes segments of a whole number of MSS (only while
     a connection's MSS is the link's: the netvm cuts at the MTU less the
     headers) and sends what is lost of one again an MSS a segment.
     Otherwise neither is told anything, and no segment is longer than an
     MSS. *)
  let agg = Netif.max_frame_size net - Ethernet.Packet.sizeof_ethernet in
  if agg > Netif.mtu net then begin
    I.set_tso ip agg;
    T.set_tso tcp (agg - 40)
  end;
  let* backend = Lwt.catch read_backend (fun _ -> Lwt.return "") in
  Log.info (fun f -> f "uplink connected (backend %s)" backend);
  let* line = Lwt.catch (fun () -> negotiated ~tx_gso net backend) (fun e -> Lwt.return ("uplink netfront: " ^ Printexc.to_string e)) in
  Log.info (fun f -> f "%s" line);
  Lwt.return
    { net; eth; arp; ip; tcp; backend; flows = Relink.flows (); big_seen = false;
      dropped = Hashtbl.create 4 }

(* Resolves once the netvm behind our vif is gone or replaced: the vif's
   backend path changes (a restarted netvm is a new domain, so a new path,
   even with the same IP), or the backend is no longer Connected, or either
   is gone from xenstore. *)
let backend_gone t =
  let* xs = Xen_os.Xs.make () in
  Xen_os.Xs.wait xs (fun h ->
      Lwt.catch
        (fun () ->
          let* be = Xen_os.Xs.read h (vif ^ "/backend") in
          if be <> t.backend then Lwt.return_unit
          else
            let* st = Xen_os.Xs.read h (be ^ "/state") in
            match Xen_os.Device_state.of_string st with
            | Xen_os.Device_state.Connected -> Lwt.fail Xs_protocol.Eagain
            | _ -> Lwt.return_unit)
        (function Xs_protocol.Enoent _ -> Lwt.return_unit | e -> Lwt.fail e))

(* Resolves once the vif names a backend other than [from] (a new netvm's
   vif): an attempt still waiting on the old one is given up then. While
   the vif has no backend, or had none at first (Netif.connect waits for
   one), it waits. A watch that fails waits too, with a line: the attempt's
   timer still bounds it (a failure here must not end every attempt at
   once, Relink.within taking a failed deadline as come). *)
let backend_moved ~from =
  (* bound: one per attempt (its deadline), cancelled when it ends *)
  if from = "" then fst (Lwt.task ())
  else
    Lwt.catch
      (fun () ->
        let* xs = Xen_os.Xs.make () in
        Xen_os.Xs.wait xs (fun h ->
            Lwt.catch
              (fun () ->
                let* be = Xen_os.Xs.read h (vif ^ "/backend") in
                if be <> from then Lwt.return_unit else Lwt.fail Xs_protocol.Eagain)
              (function Xs_protocol.Enoent _ -> Lwt.fail Xs_protocol.Eagain | e -> Lwt.fail e)))
      (function
        | Lwt.Canceled as e -> Lwt.fail e
        | e ->
            Log.warn (fun f -> f "uplink: watching the vif's backend: %s; the attempt keeps its timer" (Printexc.to_string e));
            (* bound: one per attempt (its deadline), cancelled when it ends *)
            fst (Lwt.task ()))

(* Resolves when QubesDB gives us another netvm (gateway) or our own
   address changes, or they are removed (netvm set to none): as
   qubes-mirage-firewall's uplink_wait_update. *)
let config_changed qubesDB (config : Dao.network_config) =
  let same db =
    let is key v = match Qubes.DB.KeyMap.find_opt key db with Some x -> x = Ipaddr.V4.to_string v | None -> false in
    is "/qubes-gateway" config.netvm_ip && is "/qubes-ip" config.our_ip
  in
  let rec aux db = let* db = Qubes.DB.after qubesDB db in if same db then aux db else Lwt.return_unit in
  aux (Qubes.DB.bindings qubesDB)

(* The uplink in use, if any: Tor's connections go through [current] at
   the time they are made. *)
type holder = { mutable current : t option }

let holder () = { current = None }

(* Tor's TCP connections on the uplink in use, for the memory line *)
let n_flows holder = match holder.current with Some t -> Relink.n_flows t.flows | None -> 0

(* Frames Frames.check dropped: the first of each reason is logged, the
   rest only counted (the count is logged when the uplink goes). *)
let drop t why =
  let n = Option.value ~default:0 (Hashtbl.find_opt t.dropped why) in
  (* bound: one counter per drop reason: Frames.check's fixed set of strings *)
  Hashtbl.replace t.dropped why (n + 1);
  if n = 0 then Log.warn (fun f -> f "uplink frame dropped: %s (logged once; further ones are counted)" why)

let dropped t = Hashtbl.fold (fun why n acc -> Printf.sprintf "%d %s" n why :: acc) t.dropped [] |> String.concat ", "

(* Each frame gets a thread of its own, as mirage-net-xen 2.1.6 gave it:
   2.1.9's listen waits for the callback before it reads the next frame,
   and a segment for a connection whose reader is behind waits in the TCP
   stack, which would stall the whole uplink. Those threads hold their
   frames, so they pass the gate (Membudget.Gate): past its budget a frame
   is dropped, as a NIC drops what it has no buffer for, and TCP sends it
   again. While the stack keeps up, the gate holds about one ring batch. *)
let listen t =
  let noop ~src:_ ~dst:_ _ = Lwt.return_unit in
  let link = Netif.mtu t.net + Ethernet.Packet.sizeof_ethernet in
  let* r =
    Netif.listen t.net ~header_size:Ethernet.Packet.sizeof_ethernet (fun frame ->
        let n = Cstruct.length frame in
        !on_bytes n;
        (* one bad frame is logged, never fatal *)
        if not (Tor.Membudget.Gate.run gate n (fun () ->
        Lwt.catch
          (fun () ->
            match Frames.check frame with
            | Frames.Drop why -> drop t why; Lwt.return_unit
            | Frames.Pass frame ->
                if Cstruct.length frame > link && not t.big_seen then begin
                  t.big_seen <- true;
                  Log.info (fun f ->
                      f "first frame longer than the link (%d) from the netvm: %s" link
                        (Frames.describe ~mtu:(Netif.mtu t.net) frame))
                end;
                Eth.input t.eth ~arpv4:(A.input t.arp)
                  ~ipv4:(I.input t.ip ~tcp:(T.input t.tcp) ~udp:noop ~default:(fun ~proto:_ -> noop))
                  ~ipv6:(fun _ -> Lwt.return_unit)
                  frame)
          (fun e -> Tor.Membudget.saw_exn e; Log.warn (fun f -> f "uplink frame: %s" (Printexc.to_string e)); Lwt.return_unit)))
        then drop t "frames in flight past their budget (the stack is behind)";
        Lwt.return_unit)
  in
  match r with
  | Ok () -> Lwt.return_unit
  | Error e -> Log.err (fun f -> f "uplink listen: %a" Netif.pp_error e); Lwt.return_unit

(* any certificate (Tor authenticates the relay from its CERTS cell), and
   no finite-field DHE: see relay_tls.ml *)
let tls_config = Relay_tls.config

(* A TLS connection to a relay within Io.connect_deadline (Relink.connect:
   whatever goes wrong, a TLS handshake that raises included, the TCP
   connection is aborted and forgotten; at most 32 at once). *)
let connect_tls t ip port =
  Relink.connect t.flows
    (* bound: one timer per connection attempt (32 at most), cancelled with the pick *)
    ~deadline:(fun () -> Mirage_sleep.ns (Duration.of_f Tor.Io.connect_deadline))
    ~tcp_connect:(fun () ->
      let* r = T.create_connection t.tcp (ip, port) in
      Lwt.return (Result.map_error (Fmt.str "%a" T.pp_error) r))
    ~tls:(fun fl ->
      let* r = Tls_t.client_of_flow tls_config fl in
      Lwt.return (Result.map_error (Fmt.str "%a" Tls_t.pp_write_error) r))
    ~abort:T.abort
    ~ready:(fun ~forget fl tls ->
      let peer_cert_der =
        match Tls_t.epoch tls with
        | Ok e -> Option.map X509.Certificate.encode_der e.Tls.Core.peer_certificate
        | Error () -> None
      in
      let read () =
        let* r = Tls_t.read tls in
        match r with
        | Ok (`Data b) -> Lwt.return (Some (Cstruct.to_string b))
        | Ok `Eof | Error _ -> Lwt.return_none
      in
      let write s =
        let* r = Tls_t.write tls (Cstruct.of_string s) in
        match r with Ok () -> Lwt.return_unit | Error e -> Lwt.fail_with (Fmt.str "%a" Tls_t.pp_write_error e)
      in
      { Tor.Io.read; write;
        close = (fun () -> Lwt.finalize (fun () -> Tls_t.close tls) (fun () -> forget (); Lwt.return_unit));
        abort = (fun () -> forget (); T.abort fl); peer_cert_der })

(* Take an uplink down: every Tor connection on it aborted first (their
   timers stop; on a shut-down netfront they would raise), then the
   netfront, so that the next Netif.connect makes a new one. *)
let teardown t =
  Relink.abort_all t.flows T.abort;
  (* top down, as qubes-mirage-firewall does on a netvm change: the layers'
     timers stop before the netfront is gone *)
  let quietly f = Lwt.catch f (fun _ -> Lwt.return_unit) in
  let* () = quietly (fun () -> T.disconnect t.tcp) in
  let* () = quietly (fun () -> I.disconnect t.ip) in
  let* () = quietly (fun () -> A.disconnect t.arp) in
  let* () = quietly (fun () -> Eth.disconnect t.eth) in
  quietly (fun () -> Netif.disconnect t.net)

(* Rebuilds since boot, and the wait before the next (Relink.next_wait) *)
let rebuilds = Relink.backoff ()

(* frames and bytes on the uplink since boot (the [net] line): those of
   uplinks taken down, and the current netfront's counters *)
let gone_count = Netstat.zero ()

let driver_count t =
  let s = Netif.get_stats_counters t.net in
  Netstat.of_driver ~rx_pkts:s.Mirage_net.rx_pkts ~rx_bytes:s.rx_bytes ~tx_pkts:s.tx_pkts ~tx_bytes:s.tx_bytes

let net_count holder =
  let c = Netstat.copy gone_count in
  Option.iter (fun t -> Netstat.add c (driver_count t)) holder.current;
  c

(* Serve [t] until its netvm goes or changes; then take it down, wait for
   the next netvm (QubesDB config, then a Connected backend) and serve
   that. [on_change] runs when the uplink goes and when a new one is up.
   Never returns. *)
let rec serve holder qubesDB ~on_change (config, t) =
  holder.current <- Some t;
  let since = Mirage_mtime.elapsed_ns () in
  let* why =
    Lwt.catch
      (fun () ->
        (* bound: one per uplink served: one uplink at a time, the pick ends with it *)
        Lwt.pick
          [ Lwt.map (fun () -> "the netvm's network device went away") (backend_gone t);
            Lwt.map (fun () -> "the netvm changed") (config_changed qubesDB config);
            (* bound: one sleeper per uplink served, a minute at a time *)
            Lwt.map (fun () -> "the netvm refused every frame sent for a minute or more")
              (Relink.refuses_all ~sleep:(fun s -> Mirage_sleep.ns (Duration.of_sec s)) ~answers:(fun () -> Netif.tx_answers t.net));
            Lwt.map (fun () -> "the uplink listener ended") (listen t) ])
      (fun e -> Lwt.return (Printexc.to_string e))
  in
  (* an uplink that lasted under a minute: 10 s before the next, doubling
     to 5 minutes while they keep going as soon (Relink.next_wait) *)
  let lasted = Int64.to_float (Int64.sub (Mirage_mtime.elapsed_ns ()) since) /. 1e9 in
  let wait = Relink.next_wait rebuilds ~lasted in
  Log.warn (fun f ->
      f "uplink lost after %.0f s: %s; rebuild %d%s, waiting for the netvm%s" lasted why rebuilds.Relink.rebuilds
        (if wait > 0. then Printf.sprintf " in %.0f s" wait else "")
        (if Hashtbl.length t.dropped = 0 then "" else " (frames dropped on it: " ^ dropped t ^ ")"));
  holder.current <- None;
  Netstat.add gone_count (driver_count t);
  on_change ();
  let* () = teardown t in
  (* bound: one timer, 5 minutes at most, while no uplink is up *)
  let* () = if wait > 0. then Mirage_sleep.ns (Duration.of_f wait) else Lwt.return_unit in
  (* each attempt within Relink.connect_deadline, and given up sooner if
     the vif names another backend: a netfront whose backend never becomes
     Connected is given up (and gives back what it made), and the next
     attempt reads the vif's backend again *)
  let* next =
    Relink.rebuild
      ~config:(fun () -> Dao.read_network_config qubesDB)
      ~connect
      ~deadline:(fun () ->
        let* from = Lwt.catch read_backend (fun _ -> Lwt.return "") in
        (* bound: one timer and one xenstore watch per attempt, one attempt
           at a time, both cancelled when it ends *)
        Lwt.pick [ Mirage_sleep.ns (Duration.of_f Relink.connect_deadline); backend_moved ~from ])
      (* an attempt that could not be cancelled and made an uplink after
         its deadline: taken down at once *)
      ~late:(fun t ->
        Log.warn (fun f -> f "uplink: an attempt past its deadline made an uplink; taking it down");
        (* bound: one per late attempt, each attempt late at most once *)
        Lwt.async (fun () -> teardown t))
      (* bound: one sleeper: the reconnect loop waits here alone, 60 s at most *)
      ~sleep:(fun s -> Mirage_sleep.ns (Duration.of_sec s))
      ~warn:(fun why -> Log.warn (fun f -> f "uplink: %s; trying again" why))
  in
  Dao.print_network_config (fst next);
  holder.current <- Some (snd next);
  on_change ();
  serve holder qubesDB ~on_change next

let tor_net holder =
  { Tor.Io.connect_tls =
      (fun ip port ->
        match holder.current with
        | Some t -> connect_tls t ip port
        | None -> Lwt.return (Error "no uplink (the netvm is down or changing)"));
    now = (fun () -> Ptime.to_float_s (Mirage_ptime.now ()));
    (* bound: the sleep given to Tor (Tor.Io.net), whose callers bound their own timers *)
    sleep = (fun s -> Mirage_sleep.ns (Int64.of_float (s *. 1e9))) }
