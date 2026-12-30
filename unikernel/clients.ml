(* Client side: we are the netvm for downstream qubes. Each client vif
   gets a netback; from its traffic we accept exactly two things:
     - TCP to any address/port: terminated locally by a mirage-tcpip stack
       running over a fake IP layer, then spliced into a Tor stream
       (isolated per client IP and destination port, like liteqube's
       torrc TransPort IsolateClientAddr IsolateDestPort);
     - UDP/53 to the Qubes DNS addresses: answered locally by mapping the
       name to a virtual address (10.192.0.0/10); the hostname is later
       handed to the exit in RELAY_BEGIN, so no DNS leaves except via Tor.
   Plus SOCKS5 on <our IP>:9050 (Socks), for liteqube's existing users of
   core-tor's SocksPort, and on Whonix's per-application SOCKS ports, at
   our IP and at Whonix's gateway address 10.152.152.10, each port with
   core-tor's isolation flags (Socks.listeners).
   Each client has its share of every limit (Term, Tor.Client): a qube
   attached here directly is one client; qubes behind a firewall share its
   address, and so its circuits and its share.
   Everything else (UDP, ICMP, IPv6, fragments, spoofed sources) is dropped:
   fail closed. *)

open Lwt.Syntax

let src = Logs.Src.create "clients" ~doc:"Downstream qubes"

module Log = (val Logs.src_log src : Logs.LOG)

let ip_eq a b = Ipaddr.V4.compare a b = 0

(* mirage-net-xen 2.1.9: one Netif for both ends of a channel; this is
   its backend end (make_backend). It never invites a client to send
   aggregated frames (feature-gso-tcpv4=0 is hard-coded in make_backend,
   and nothing here would need it: we terminate TCP, and our stack sends at
   most one MSS a segment). feature-sg stays on, so a client can still put
   up to 64 KB in one frame: [on_frame] drops any frame longer than the
   link's, which no honest client sends without GSO.
   Two more differences from 2.1.6:
   - Netback.mtu is no longer 1500: 2.1.9 reads it from the client's own
     frontend directory in xenstore, which the client can write. So the
     link is 1500 bytes here, whatever it says (Term_ip.mtu assumes that
     too), and every write asks for its size: Ethernet.write would
     otherwise take the client's number for its buffer.
   - 2.1.9's listen waits for each frame's callback before it reads the
     next, where 2.1.6 started each one in a thread of its own. A segment
     of a connection nobody reads waits in the TCP stack (Segment.input
     hands it to the receive thread), so waiting here would stall every
     other connection of that client: each frame gets its thread again. *)
module Netback = Client_vif.Netback
module ClientEth = Ethernet.Make (Netback)

let link_mtu = 1500

type client = {
  ip : Ipaddr.V4.t;
  came : int; (* when its vif came, among the others *)
  mutable has_address : bool; (* it is the one in [t.clients] *)
  mac : Macaddr.t;
  eth : ClientEth.t;
  name : string;
  gate : Tor.Membudget.Gate.t; (* its frames in flight (see add_client) *)
  gone : unit Lwt.t; (* resolved when the client's connection ends *)
  stats : Mirage_net.stats; (* its vif's counters (the driver's, live) *)
}

(* A write used to wait for the client to post receive requests (the
   mirage-net-xen patch now queues the frame instead, within its bounds,
   and drops what does not fit: the memory line's client-frames-queued and
   client-frames-starved); a client that is gone never would, so the write
   also ends when the client goes. *)
let send_ipv4 client fill =
  Lwt.catch
    (fun () ->
      (* the write no longer waits for the client (mirage-net-xen patch: a
         frame with no receive request posted waits in the vif's backlog,
         or is dropped once that is full) *)
      (* bound: one wait per gated frame or DNS reply, no timer; ends with the write or the client *)
      Lwt.pick
        [ (let* r = ClientEth.write client.eth client.mac `IPv4 ~size:link_mtu fill in
           match r with
           | Ok () -> Lwt.return_unit
           | Error e -> Log.warn (fun f -> f "%s: write: %a" client.name ClientEth.pp_error e); Lwt.return_unit);
          client.gone ])
    (function
      | Lwt.Canceled -> Lwt.return_unit
      | e -> Log.warn (fun f -> f "%s: write: %s" client.name (Printexc.to_string e)); Lwt.return_unit)

type t = {
  gw : Ipaddr.V4.t;
  dns_ips : Ipaddr.V4.t list;
  mutable clients : client Ipaddr.V4.Map.t; (* the one that has the address *)
  mutable others : client list; (* connected too, but a newer vif has their address *)
  mutable vifs_came : int; (* so many vifs have had a connection *)
  term : Term.Term_ip.t;
  tcp : Term.TT.t;
  listening : (int, unit) Hashtbl.t;
  ctx : Term.ctx;
  client_gate : Tor.Membudget.Gate.t; (* all clients' frames in flight; each client a share: limit / (clients + 1) *)
}

(* frames and bytes with the clients since boot (the [net] line): rx is
   what they sent us; those of clients gone, and the live vifs' counters *)
let gone_count = Netstat.zero ()

let count c =
  let s = c.stats in
  (* the driver's rx is what the vif received from the client *)
  Netstat.of_driver ~rx_pkts:s.Mirage_net.rx_pkts ~rx_bytes:s.rx_bytes ~tx_pkts:s.tx_pkts ~tx_bytes:s.tx_bytes

let net_count t =
  let c = Netstat.copy gone_count in
  Ipaddr.V4.Map.iter (fun _ client -> Netstat.add c (count client)) t.clients;
  List.iter (fun client -> Netstat.add c (count client)) t.others;
  c

let status t =
  Printf.sprintf "clients=%d open-streams=%d open-flows=%d mapped-names=%d" (Ipaddr.V4.Map.cardinal t.clients)
    t.ctx.n_streams t.ctx.n_flows (Term.Automap.length t.ctx.automap)

let n_flows t = t.ctx.n_flows

(* control-port sessions open (Term.control_flow) *)
let control_sessions t = Hashtbl.length t.ctx.control.sessions

(* frames of all clients in flight: bytes charged, and frames dropped at
   the gates since boot (the shared gate counts its shares' drops too, so
   a client that leaves does not take its count with it) *)
let inflight t = (t.client_gate.Tor.Membudget.Gate.held, t.client_gate.Tor.Membudget.Gate.dropped)

(* what client connections hold in the TCP stack, its budget, and the
   connections reset for it *)
let stack t = (Term.stack_held t.ctx, t.ctx.stack_budget, t.ctx.stack_shed)

(* connections closed here whose FIN is not acknowledged yet: how many,
   and what they hold (Term.lingering_room). Each is a tracked flow too
   while it closes (Term.linger), its unacknowledged bytes counted here,
   not in [stack]'s. *)
let lingering t = t.ctx.lingering None `Count

(* Each client may hold at most limit / (clients + 1) of the shared gate
   (Gate.share). *)
let reshare t =
  let share = Tor.Membudget.Gate.share t.client_gate (Ipaddr.V4.Map.cardinal t.clients) in
  Ipaddr.V4.Map.iter (fun _ c -> c.gate.Tor.Membudget.Gate.limit <- share) t.clients

let tcp_input t ~src ~dst seg =
  Term.tcp_input ~admit:(fun () -> Term.admit_syn ~tcp:t.tcp t.ctx ~cli:src) t.tcp t.listening ~on_flow:(Term.on_flow t.ctx) ~src ~dst seg

let udp_input t client (ip : Ipv4_packet.t) seg =
  match Udp_packet.Unmarshal.of_cstruct seg with
  | Error _ -> Lwt.return_unit
  | Ok (udp, payload) ->
      if udp.dst_port = 53 && List.exists (ip_eq ip.dst) t.dns_ips then
        match Term.dns_reply t.ctx.automap ~ip ~udp (Cstruct.to_string payload) with
        | None -> Lwt.return_unit
        | Some fill -> send_ipv4 client fill
      else Lwt.return_unit

(* ---- per-client plumbing ---- *)

(* Memory is checked when a connection is admitted (Term.admit_syn), not
   here: packets of existing connections always get through. *)
let ipv4_input t client payload =
  match Ipv4_packet.Unmarshal.of_cstruct payload with
  | Error _ -> Lwt.return_unit
  | Ok (ip, seg) ->
      if not (ip_eq ip.src client.ip) then Lwt.return_unit (* spoofed *)
      else if ip.off land 0x3fff <> 0 then Lwt.return_unit (* fragments: unsupported *)
      else if Cstruct.length ip.options > 0 then Lwt.return_unit (* IP options: not accepted *)
      else if ip.proto = 6 then tcp_input t ~src:ip.src ~dst:ip.dst seg
      else if ip.proto = 17 then udp_input t client ip seg
      else Lwt.return_unit

let arp_input client payload =
  match Arp_packet.decode payload with
  | Error _ -> Lwt.return_unit
  | Ok arp when arp.Arp_packet.operation = Arp_packet.Request && not (ip_eq arp.target_ip client.ip) ->
      (* point-to-point link: answer for anything but the client itself *)
      let reply =
        { Arp_packet.operation = Arp_packet.Reply; source_mac = ClientEth.mac client.eth; source_ip = arp.target_ip;
          target_mac = arp.source_mac; target_ip = arp.source_ip }
      in
      (* as send_ipv4: the write ends when the client goes (its frame's
         thread is never cancelled: Gate.retire) *)
      Lwt.catch
        (fun () ->
          (* bound: one wait per ARP request frame (gated), no timer: ends with the write or the client *)
          Lwt.pick
            [ (let* _ = ClientEth.write client.eth client.mac `ARP ~size:Arp_packet.size (fun b -> Arp_packet.encode_into reply b; Arp_packet.size) in
               Lwt.return_unit);
              client.gone ])
        (fun _ -> Lwt.return_unit)
  | Ok _ -> Lwt.return_unit

(* Several vifs can have one address: an HVM's and its stub domain's, or a
   qube's that is started again before its old vif is gone. Of those that are
   connected, the one that came last has it: it is the client there, and the
   others' frames are dropped. A vif comes with its first connection, so an
   old one that connects again takes nothing from a newer one. When the last
   goes, the one before it has the address again, as a new client. *)
let gets_address t client =
  client.has_address <- true;
  (* bound: one entry per client vif; dom0 decides the vifs (trusted); removed when its connection ends (gone_from) *)
  t.clients <- Ipaddr.V4.Map.add client.ip client t.clients;
  reshare t;
  Term.new_client t.ctx client.ip

let loses_address t client =
  client.has_address <- false;
  t.clients <- Ipaddr.V4.Map.remove client.ip t.clients;
  reshare t;
  (* bound: one drop each time a client loses its address *)
  Lwt.async (fun () -> Term.drop_client t.ctx client.ip)

let connected_to t client =
  match Ipaddr.V4.Map.find_opt client.ip t.clients with
  | Some now when now.came > client.came ->
      Log.info (fun f -> f "client %s connected, but %s came later and has the address" client.name now.name);
      (* bound: one per client vif, as in [gets_address] *)
      t.others <- client :: t.others
  | before ->
      Log.info (fun f -> f "client %s connected" client.name);
      Option.iter
        (fun c ->
          Log.info (fun f -> f "client %s no longer has the address" c.name);
          loses_address t c;
          (* bound: as above *)
          t.others <- c :: t.others)
        before;
      gets_address t client

let gone_from t client =
  Log.info (fun f -> f "client %s gone" client.name);
  if not client.has_address then t.others <- List.filter (( != ) client) t.others
  else begin
    loses_address t client;
    match List.sort (fun a b -> compare b.came a.came) (List.filter (fun c -> ip_eq c.ip client.ip) t.others) with
    | [] -> ()
    | next :: _ ->
        Log.info (fun f -> f "client %s has the address again" next.name);
        t.others <- List.filter (( != ) next) t.others;
        gets_address t next
  end

(* A client's vif is connected (Client_vif): one who comes back after it has
   closed is a new client, as a qube that is started again is. Ends with the
   connection. The cleanup is registered before anything is awaited, so a
   vif that goes away meanwhile is not added afterwards. [ip]: the
   vif's address as dom0 said last. [came]: 0 until the vif's first
   connection. *)
let add_client t (vif : Dao.ClientVif.t) ~ip ~came backend cleanup =
  let gone = ref false and added = ref None and listener = ref None in
  (* bound: one per connection of a client vif, woken by its cleanup *)
  let gone_p, gone_u = Lwt.wait () in
  Cleanup.on_cleanup cleanup (fun () ->
      gone := true;
      Option.iter Lwt.cancel !listener;
      (match !added with
       | Some client ->
           gone_from t client;
           (* its writes end (send_ipv4), and its frames' threads give
              their share of the shared gate back now; they are not
              cancelled (Gate.retire) *)
           if Lwt.is_sleeping gone_p then Lwt.wakeup_later gone_u ();
           Tor.Membudget.Gate.retire ~within:t.client_gate client.gate;
           Netstat.add gone_count (count client)
       | None -> ()));
  let* eth = ClientEth.connect backend in
  if !gone then Lwt.return_unit
  else begin
    (* Each frame gets a thread of its own (see the top of this file), and
       a thread that waits in the TCP stack holds its segment: a client that
       keeps sending while it takes nothing back (its receive ring never
       refilled, so every reply waits) would pile them up without end. The
       gate turns its frames away past its budget, as a NIC would: its
       share of what all clients' frames may hold together (t.client_gate;
       see [reshare]), so no client, nor all but one, can take it all. *)
    let gate = Tor.Membudget.Gate.create 0 in
    if !came = 0 then begin
      t.vifs_came <- t.vifs_came + 1;
      came := t.vifs_came
    end;
    let client =
      { ip = !ip; came = !came; has_address = false; mac = Netback.frontend_mac backend; eth;
        name = Fmt.str "dom%d:%a" vif.domid Ipaddr.V4.pp !ip; gate; gone = gone_p; stats = Netback.get_stats_counters backend }
    in
    connected_to t client;
    added := Some client;
    (* one bad frame must not end the listener or the VM *)
    let max_frame = link_mtu + Ethernet.Packet.sizeof_ethernet and oversized = ref false in
    let on_frame frame =
      Lwt.catch
        (fun () ->
          if Cstruct.length frame > max_frame then begin
            (* we never offer GSO: a frame longer than the link is not
               from an honest client *)
            if not !oversized then begin
              oversized := true;
              Log.warn (fun f ->
                  f "%s: a %d-byte frame, longer than the link's %d: dropped (and every other such frame, unlogged)"
                    client.name (Cstruct.length frame) max_frame)
            end;
            Lwt.return_unit
          end
          else
          match Ethernet.Packet.of_cstruct frame with
          | Error _ -> Lwt.return_unit
          | Ok (eth, payload) -> (
              match eth.Ethernet.Packet.ethertype with
              | `ARP -> arp_input client payload
              | `IPv4 -> ipv4_input t client payload
              | `IPv6 -> Lwt.return_unit))
        (function
          | Lwt.Canceled -> Lwt.return_unit
          | e -> Tor.Membudget.saw_exn e; Log.warn (fun f -> f "%s: frame: %s" client.name (Printexc.to_string e)); Lwt.return_unit)
    in
    let listening =
      Lwt.catch
        (fun () ->
          let* _ =
            Netback.listen backend ~header_size:Ethernet.Packet.sizeof_ethernet (fun frame ->
                let n = Cstruct.length frame in
                Tor.Membudget.tick (Memory_pressure.get ()) n;
                if
                  client.has_address
                  && (not (Tor.Membudget.Gate.run ~within:t.client_gate gate n (fun () -> on_frame frame)))
                  && gate.dropped = 1
                then
                  Log.warn (fun f ->
                      f "%s: frames in flight past the client's budget (%d KB, its share of all clients' %d KB): dropped (logged once; counted in the memory line)"
                        client.name (gate.limit / 1024) (t.client_gate.limit / 1024));
                Lwt.return_unit)
          in
          Lwt.return_unit)
        (function Lwt.Canceled -> Lwt.return_unit | e -> Lwt.fail e)
    in
    listener := Some listening;
    listening
  end

let watch t =
  (* the vifs served, each with its address *)
  let known : (Client_vif.t * Ipaddr.V4.t ref) Dao.VifMap.t ref = ref Dao.VifMap.empty in
  let rec serve k ip =
    let c, served = Client_vif.serve k (add_client t k ~ip ~came:(ref 0)) in
    (* bound: one entry per vif in xenstore (dom0's, trusted); removed when it goes *)
    known := Dao.VifMap.add k (c, ip) !known;
    Lwt.on_success served (fun made_again ->
        match Dao.VifMap.find k !known with
        | Some (now, ip) when now == c ->
            (* dom0 can make the vif again before we have seen that it was
               gone: with the address last seen, not the old one *)
            if made_again then serve k ip else known := Dao.VifMap.remove k !known
        | _ -> ())
  in
  Dao.watch_clients @@ fun ~unsure current ->
  Dao.VifMap.iter
    (fun (k : Dao.ClientVif.t) (c, _) ->
      if not (Dao.VifMap.mem k current || unsure k.domid) then (known := Dao.VifMap.remove k !known; Client_vif.stop c))
    !known;
  Dao.VifMap.iter
    (fun k address ->
      match Dao.VifMap.find k !known with
      | Some (_, ip) -> ip := address
      | None -> serve k (ref address))
    current;
  Lwt.return_unit

let serve_call t = Term.serve_call t.ctx

let create ~gw ~dns_ips ~control_port ~tor =
  let term = { Term.Term_ip.gw; lookup = (fun _ -> None) } in
  let* tcp = Term.connect_stack term in
  let arena = (Memory_pressure.get ()).arena in
  let t =
    { gw; dns_ips; clients = Ipaddr.V4.Map.empty; others = []; vifs_came = 0; term; tcp; listening = Hashtbl.create 16;
      client_gate = Tor.Membudget.(Gate.create (client_inflight_budget arena));
      ctx =
        Term.make_ctx ~gw ~tor ~control_port
          ~max_flows:(Tor.Membudget.max_flows arena) ~max_half_open:(Tor.Membudget.max_half_open arena)
          ~stack_budget:(Tor.Membudget.client_stack_budget arena) ~automap_cap:(Tor.Membudget.automap_cap arena)
          ~memory:(fun () -> match Memory_pressure.status () with `Ok -> `Ok | `Memory_critical -> `Critical)
          ~mono:(fun () -> Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9)
          ~now:(fun () -> Wallclock.now (Ptime.to_float_s (Mirage_ptime.now ())))
          (* bound: the sleep given to Term, which bounds its own timers (one watchdog per flow, max_flows) *)
          ~sleep:(fun s -> Mirage_sleep.ns (Duration.of_f s)) () }
  in
  term.lookup <- (fun ip -> Option.map (fun c -> send_ipv4 c) (Ipaddr.V4.Map.find_opt ip t.clients));
  Lwt.return t
