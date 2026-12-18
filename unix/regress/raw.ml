(* A raw "attacker qube" for the terminating TCP stack: hand-made TCP
   segments straight into Term.tcp_input, as clients.ml does with what comes
   off the vif, and every segment the stack sends back recorded. *)

let gw = Ipaddr.V4.of_string_exn "10.137.0.99"
let cli_ip = Ipaddr.V4.of_string_exn "10.137.0.50"

type out = { flags : int; seq : int32; ack : int32; win : int; data : string; sport : int; opts : string }

let fin = 0x01 and syn = 0x02 and rst = 0x04 and psh = 0x08 and ack = 0x10

type t = {
  ctx : Term.ctx;
  tcp : Term.TT.t;
  listening : (int, unit) Hashtbl.t;
  sent : (int, out list) Hashtbl.t; (* client port -> what the stack sent it, newest first *)
  mutable dst : Ipaddr.V4.t; (* address the client dials *)
  mutable dport : int;
}

(* [stall]: while it is true, every segment the stack sends waits (a client
   that takes nothing back), until [gone] resolves (the client went: its
   writes end, as Clients.send_ipv4's do); [stalled] counts the writes
   that so wait *)
let create ?(tor = fst (Lwt.wait ())) ?(dst = gw) ?(dport = Socks.port) ?max_flows ?max_half_open ?stack_budget ?memory ?refuse ?(stall = ref false) ?(stalled = ref 0) ?gone () =
  let term = { Term.Term_ip.gw; lookup = (fun _ -> None) } in
  let tcp = Lwt_main.run (Term.connect_stack term) in
  let ctx = Term.make_ctx ?max_flows ?max_half_open ?stack_budget ?memory ?refuse ~gw ~tor ~now:Mock.now ~sleep:Mock.sleep () in
  let t = { ctx; tcp; listening = Hashtbl.create 4; sent = Hashtbl.create 64; dst; dport } in
  term.lookup <-
    (fun _ ->
      Some
        (fun fill ->
          (* cancelable, as a netback write waiting for the client's ring is *)
          if !stall then (incr stalled; match gone with Some g -> Lwt.pick [ fst (Lwt.task ()); Lwt.protected g ] | None -> fst (Lwt.task ())) else
          let buf = Cstruct.create 2048 in
          let n = fill buf in
          let s = Cstruct.shift buf 20 in
          let hl = (Cstruct.get_uint8 s 12 lsr 4) * 4 in
          let o =
            { flags = Cstruct.get_uint8 s 13; seq = Cstruct.BE.get_uint32 s 4; ack = Cstruct.BE.get_uint32 s 8;
              win = Cstruct.BE.get_uint16 s 14; data = Cstruct.to_string (Cstruct.sub s hl (n - 20 - hl));
              sport = Cstruct.BE.get_uint16 s 0; opts = Cstruct.to_string (Cstruct.sub s 20 (hl - 20)) }
          in
          let port = Cstruct.BE.get_uint16 s 2 in
          Hashtbl.replace t.sent port (o :: Option.value ~default:[] (Hashtbl.find_opt t.sent port));
          Lwt.return_unit));
  t

let outs t port = Option.value ~default:[] (Hashtbl.find_opt t.sent port)
let last t port = match outs t port with o :: _ -> Some o | [] -> None
let any t port f = List.exists f (outs t port)

(* the server's ISN, from its SYN-ACK *)
let isn t port =
  match List.find_opt (fun o -> o.flags land syn <> 0) (outs t port) with
  | Some o -> o.seq
  | None -> failwith (Printf.sprintf "no SYN-ACK for port %d" port)

let c0 = 1000l (* every raw client starts its sequence here *)

(* one segment from the client, handled like a netback frame (its own thread) *)
let pending = ref [] (* tcp_input threads still running, when [track] *)

(* [dispatch]: how the segment's thread is run, given the frame's length
   (as clients.ml runs each frame through its client's gate); by default a
   thread of its own *)
let seg ?(track = false) ?(cli = cli_ip) ?(on_flow : (Term.TT.flow -> unit Lwt.t) option) ?admit ?dispatch t ~sport ~seq ~ack:a ~flags ?(win = 65535) ?(opts = "") data =
  let hl = 20 + String.length opts in
  let frame = Cstruct.create (34 + hl + String.length data) in
  let s = Cstruct.shift frame 34 in
  Cstruct.BE.set_uint16 s 0 sport;
  Cstruct.BE.set_uint16 s 2 t.dport;
  Cstruct.BE.set_uint32 s 4 seq;
  Cstruct.BE.set_uint32 s 8 a;
  Cstruct.set_uint8 s 12 ((hl / 4) lsl 4);
  Cstruct.set_uint8 s 13 flags;
  Cstruct.BE.set_uint16 s 14 win;
  Cstruct.blit_from_string opts 0 s 20 (String.length opts);
  Cstruct.blit_from_string data 0 s hl (String.length data);
  let on_flow = match on_flow with Some f -> f | None -> Term.on_flow t.ctx in
  let admit = match admit with Some a -> a | None -> fun () -> Term.admit_syn ~tcp:t.tcp t.ctx ~cli in
  let run () = Term.tcp_input ~admit t.tcp t.listening ~on_flow ~src:cli ~dst:t.dst s in
  match dispatch with
  | Some d -> d (Cstruct.length frame) run
  | None ->
      let p = run () in
      if track then pending := p :: !pending;
      Lwt.async (fun () -> p)

let settle s = Lwt_main.run (Lwt_unix.sleep s)

(* MSS 1460, window scale 3 (as Linux), so the stack may offer a scaled window *)
let syn_opts = "\002\004\005\180\001\003\003\003"

(* SYN (sequence number [isn]), wait for the SYN-ACK, ACK it: true if the
   handshake completed *)
let handshake ?cli ?on_flow ?admit ?dispatch ?(pause = 0.05) ?(win = 65535) ?(isn = c0) t ~sport =
  seg ?cli ?on_flow ?admit ?dispatch t ~sport ~seq:isn ~ack:0l ~flags:syn ~opts:syn_opts "";
  settle pause;
  match List.find_opt (fun o -> o.flags land syn <> 0) (outs t sport) with
  | None -> false
  | Some o ->
      seg ?cli ?on_flow ?dispatch t ~sport ~seq:(Int32.succ isn) ~ack:(Int32.succ o.seq) ~flags:ack ~win "";
      true

let channels t = Term.TT.num_open_channels t.tcp

(* The client side of an honest close of [sport]'s connection: acknowledge
   everything the stack sent (its FIN too) and send our FIN, at the
   sequence number the stack last acknowledged. The stack's side is then
   in TIME_WAIT (2 s) and gone after it. [fin:false]: our FIN was sent
   already, only the acknowledgment. *)
let close_peer ?(cli = cli_ip) ?(fin : bool = true) t ~sport =
  let with_fin = fin and fin = 0x01 in
  match outs t sport with
  | [] -> ()
  | os ->
      let top =
        List.fold_left
          (fun a o ->
            let e = Int32.add o.seq (Int32.of_int (String.length o.data + (if o.flags land fin <> 0 then 1 else 0) + if o.flags land syn <> 0 then 1 else 0)) in
            if Int32.compare (Int32.sub e a) 0l > 0 then e else a)
          (List.hd os).seq os
      in
      let last = List.hd os in
      seg ~cli t ~sport ~seq:last.ack ~ack:top ~flags:(if with_fin then ack lor fin else ack) ""
