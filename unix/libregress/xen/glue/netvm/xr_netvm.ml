(* The uplink's netvm, played by the checks of mirage-net-xen's netfront
   over glue/xen_os. *)

module Nx = Mirage_net_xen
module Xg = Xen_os.Xen

(* What netif asks of xenstore, answered here. [backend_closed] counts the
   backends closed (a vif's switch turned off), each by [backend_close].
   The uplink's
   netvm as the checks play it: [frontends_closed] counts the times it was
   told a netfront closed (close_frontend: frontend state Closed); with
   [honest_close] it then unmaps that netfront's two rings, as Linux's
   netback does;
   [backend_wait] is its wait to be Connected, [backend_domid] its domain. *)
let backend_closed = ref 0
let backend_close : (unit -> unit Lwt.t) ref = ref (fun () -> Lwt.return_unit)
let frontend_conf = ref None
let frontends_closed = ref 0
let honest_close = ref false
let backend_wait : (unit -> unit Lwt.t) ref = ref (fun () -> Lwt.return_unit)
let backend_domid = ref 1
let close_wait : (unit -> unit Lwt.t) ref = ref (fun () -> Lwt.return_unit)
(* whether the netvm's backend writes feature-gso-tcpv4 (Linux's does) *)
let backend_gso = ref false

module Conf = struct
  open Nx.S

  let mac = Macaddr.of_string_exn "00:16:3e:00:00:01"
  let read_frontend_mac _ = Lwt.return mac
  let read_backend_mac _ = Lwt.return mac
  let read_mtu _ = Lwt.return 1500
  let features = { Nx.Features.supported with gso_tcpv4 = false }

  (* the frontend's grants for its rings, and its event channel *)
  let peer = ref { tx_ring_ref = 1l; rx_ring_ref = 2l; event_channel = "5"; feature_requests = features }
  let read_frontend_configuration _ = Lwt.return !peer
  let write_frontend_configuration _ c = frontend_conf := Some c; Lwt.return_unit
  let enumerate () = Lwt.return [ "0" ]
  let connect _ = Lwt.return_unit
  let disconnect_frontend _ = Lwt.return_unit
  let close_frontend _ ~backend:_ =
    incr frontends_closed;
    (if !honest_close then
       match !frontend_conf with
       | Some c -> Xg.Export.unmap (Int32.to_int c.tx_ring_ref); Xg.Export.unmap (Int32.to_int c.rx_ring_ref)
       | None -> ());
    !close_wait ()
  let release_backend _ = Lwt.return_unit
  let wait_frontend_ready _ = Lwt.return_unit
  let wait_removed _ = fst (Lwt.wait ())
  let disconnect_backend _ = incr backend_closed; !backend_close ()
  let wait_until_backend_connected _ = !backend_wait ()
  let read_backend _ = Lwt.return { frontend_id = 0; backend_id = !backend_domid; backend = "backend/vif/0/0"; features_available = { features with gso_tcpv4 = !backend_gso } }
  let init_backend _ _ = read_backend ()
  let description = "the library checks"
  let wait_for_frontend_closing _ = fst (Lwt.wait ())
  let wait_for_backend_closing _ = fst (Lwt.wait ())
end

module N = Nx.Netif.Make (Conf)

(* ---------- the receive ring ---------- *)

(* The uplink's netvm, played on the netfront's receive ring: it takes the
   receive requests posted, writes a frame into their pages as fw-net's
   backend (mirage-net-xen's fragment_data) and Linux's netback
   (xen-netback/rx.c) write one, and pushes its responses once the frame
   is whole, as both do. Each slot is filled to its 4 KB page; a frame
   longer than the link has its first response flagged extra_info, and the
   GSO descriptor in the next slot (spending that slot's request, whose
   page carries nothing). fw-net flags every response data_validated,
   Linux an aggregated (CHECKSUM_PARTIAL) one csum_blank|data_validated. *)
type netvm = {
  back : (unit, int) Ring.Rpc.Back.t;
  reqs : (int * int) Queue.t; (* id, grant *)
  ev : int;
  mutable slots : int; (* responses written *)
  mutable fires : int; (* events sent *)
}

let netvm (conf : Nx.S.frontend_configuration) =
  let buf = Io_page.to_cstruct (Hashtbl.find Xg.Export.granted (Int32.to_int conf.Nx.S.rx_ring_ref)) in
  let back = Ring.Rpc.Back.init ~sring:(Ring.Rpc.of_buf_no_init ~buf ~idx_size:Nx.RX.total_size ~name:"netvm RX") in
  { back; reqs = Queue.create (); ev = int_of_string conf.Nx.S.event_channel; slots = 0; fires = 0 }

let take_reqs v =
  Ring.Rpc.Back.ack_requests v.back (fun slot ->
      let r = Nx.RX.Request.read slot in
      Queue.push (r.Nx.RX.Request.id, Int32.to_int r.Nx.RX.Request.gref) v.reqs)

(* the requests posted and not yet answered *)
let outstanding v = take_reqs v; Queue.length v.reqs

let push v =
  ignore (Ring.Rpc.Back.push_responses_and_check_notify v.back);
  v.fires <- v.fires + 1;
  Xen_os.Activations.fire v.ev

(* the slots a frame of [size] bytes takes: one a page, one more for the
   descriptor of a frame longer than the link *)
let slots_of size = max 1 ((size + 4095) / 4096) + if size > 1514 then 1 else 0

(* Write [data] as one frame. [linux]: Linux's flags; [err]: the data slot
   whose response is NETIF_RSP_ERROR (a failed grant copy); [cut]: the
   data slots written (fewer than the frame's: a chain the netvm never
   ends); [push]: push and notify after it; [mss]: the size of the
   segments it stands for, in the descriptor of one longer than the link.
   false, writing nothing: too few requests posted. *)
let send ?(linux = false) ?err ?cut ?(push_it = true) ?(mss = 1448) v data =
  take_reqs v;
  let size = Cstruct.length data in
  let pages = max 1 ((size + 4095) / 4096) in
  let gso = size > 1514 in
  if Queue.length v.reqs < slots_of size then false
  else begin
    let last = match cut with Some c -> c - 1 | None -> pages - 1 in
    for k = 0 to last do
      let id, gref = Queue.pop v.reqs in
      let len = min 4096 (size - (k * 4096)) in
      let page = Hashtbl.find Xg.Export.granted gref in
      Cstruct.blit data (k * 4096) (Io_page.to_cstruct page) 0 len;
      let flags =
        Nx.Flags.(
          (if linux && gso then rx_checksum_blank ++ rx_data_validated else rx_data_validated)
          ++ (if k < pages - 1 then more_data else empty)
          ++ if k = 0 && gso then extra_info else empty)
      in
      let rsize = if err = Some k then Error (-1) else Ok len in
      Nx.RX.Response.write { Nx.RX.Response.id; offset = 0; flags; size = rsize; extras = [] }
        Ring.Rpc.Back.(slot v.back (next_res_id v.back));
      v.slots <- v.slots + 1;
      if k = 0 && gso then begin
        let _spent = Queue.pop v.reqs in
        Nx.Extra.write
          { Nx.Extra.typ = Nx.Extra.type_gso; flags = 0; gso_size = mss; gso_type = Nx.Extra.gso_type_tcpv4; gso_pad = 0 }
          Ring.Rpc.Back.(slot v.back (next_res_id v.back));
        v.slots <- v.slots + 1
      end
    done;
    if push_it then push v;
    true
  end

(* ---------- what is in a frame ---------- *)

let le16 s o = Char.code s.[o] lor (Char.code s.[o + 1] lsl 8)
let be16 s o = (Char.code s.[o] lsl 8) lor Char.code s.[o + 1]

let sum16 ?(init = 0) s off len =
  let acc = ref init and i = ref off in
  while !i + 1 < off + len do acc := !acc + be16 s !i; i := !i + 2 done;
  if !i < off + len then acc := !acc + (Char.code s.[!i] lsl 8);
  let a = ref !acc in
  while !a > 0xffff do a := (!a land 0xffff) + (!a lsr 16) done;
  !a

(* the IPv4 header and the TCP segment with its pseudo-header sum to 0xffff;
   the total length is the frame's *)
let ipv4_tcp_ok d =
  String.length d >= 54 && be16 d 12 = 0x0800 && Char.code d.[23] = 6
  && be16 d 16 = String.length d - 14
  &&
  let ihl = (Char.code d.[14] land 0xf) * 4 in
  let tl = be16 d 16 - ihl in
  sum16 d 14 ihl = 0xffff && sum16 ~init:(sum16 d 26 8 + 6 + tl) d (14 + ihl) tl = 0xffff

(* ---------- the transmit ring ---------- *)

(* The netvm on the netfront's transmit ring: it takes the requests
   posted (each with the page behind its grant) and answers them as it
   chooses. *)
type txvm = {
  tback : (unit, int) Ring.Rpc.Back.t;
  treqs : (Nx.TX.Request.t * Cstruct.t) Queue.t; (* request, the slot's raw bytes *)
  tev : int;
}

let txvm (conf : Nx.S.frontend_configuration) =
  let buf = Io_page.to_cstruct (Hashtbl.find Xg.Export.granted (Int32.to_int conf.Nx.S.tx_ring_ref)) in
  let tback = Ring.Rpc.Back.init ~sring:(Ring.Rpc.of_buf_no_init ~buf ~idx_size:Nx.TX.total_size ~name:"netvm TX") in
  { tback; treqs = Queue.create (); tev = int_of_string conf.Nx.S.event_channel }

let take_tx v =
  Ring.Rpc.Back.ack_requests v.tback (fun slot ->
      let raw = Cstruct.of_string (Cstruct.to_string (Cstruct.sub slot 0 12)) in
      match Nx.TX.Request.read slot with
      | Ok r -> Queue.push (r, raw) v.treqs
      | Error m -> failwith m)

(* answer with [status] and [id], in the next response slot *)
let tx_answer v ~id status =
  Nx.TX.Response.write { Nx.TX.Response.id; status } Ring.Rpc.Back.(slot v.tback (next_res_id v.tback))

let tx_push v =
  ignore (Ring.Rpc.Back.push_responses_and_check_notify v.tback);
  Xen_os.Activations.fire v.tev

(* The netvm as Linux's netback reads the transmit ring
   (xen-netback/netback.c, xenvif_tx_build_gops, xenvif_get_extras and
   xenvif_count_requests), on what one push published: a request; its
   extra-info slots while their flag says more (type 0, or one past the
   last netback knows, 5, is fatal; a GSO descriptor of size 0 or of a type
   other than TCPv4 or TCPv6 fatal); then the more_data chain, fatal past
   fatal_skb_slots (20) or past what was published, dropped from 18 slots
   after the first, or with a slot longer than what the first's size
   leaves; a slot crossing its page fatal, the first included (its own
   part: the frame's size less the others'); a first part under 14 bytes
   dropped. The netvm then forwards the frame (net/ipv4/ip_forward.c,
   ip_exceeds_mtu): one longer than the link without a GSO descriptor, DF
   set, is lost there, with an ICMP error the uplink's stack does not read;
   [over_mtu] counts those. [frames] gets the others, their bytes read
   through the grants, with the GSO size and the first request's flags. *)
type linuxtx = {
  lv : txvm;
  mutable frames : (Cstruct.t * int option * Nx.Flags.t) list; (* newest first *)
  mutable over_mtu : int;
  mutable fatal : string list;
  mutable dropped : int;
  mutable slots_seen : int;
  mutable most_slots : int;
  mutable rewritten : int; (* requests whose page changed before their answer *)
}

let linuxtx v =
  { lv = v; frames = []; over_mtu = 0; fatal = []; dropped = 0; slots_seen = 0; most_slots = 0; rewritten = 0 }

(* A frame's answers to give: its requests, each with its id, the part of
   our page the netvm maps until it answers and what that held when it read
   it; the extra-info slots after the first; the status of all. *)
type answer = { requests : (int * Cstruct.t * string) list; n_extras : int; st : Nx.TX.Response.status }

(* what one push published, frame by frame, as answers to give; none once
   something was fatal *)
let linux_tx_read l =
  let v = l.lv in
  let slots = Queue.create () in
  Ring.Rpc.Back.ack_requests v.tback (fun slot -> Queue.push (Cstruct.of_string (Cstruct.to_string slot)) slots);
  let all = Array.of_seq (Queue.to_seq slots) in
  let n = Array.length all in
  l.slots_seen <- l.slots_seen + n;
  let req i = match Nx.TX.Request.read all.(i) with Ok r -> r | Error m -> failwith m in
  let page_of (r : Nx.TX.Request.t) = Io_page.to_cstruct (Hashtbl.find Xg.Export.granted (Int32.to_int r.Nx.TX.Request.gref)) in
  let answers = ref [] in
  let fatal fmt = Printf.ksprintf (fun m -> l.fatal <- m :: l.fatal; raise Exit) fmt in
  let i = ref 0 in
  (try
     while !i < n do
       let first = req !i in
       incr i;
       let fl = first.Nx.TX.Request.flags in
       let extras = ref 0 and gso = ref None in
       if Nx.Flags.(mem extra_info fl) then begin
         let more = ref true in
         while !more do
           if !i >= n then fatal "Missing extra info";
           let e = all.(!i) in
           incr i; incr extras;
           let typ = Cstruct.get_uint8 e 0 and eflags = Cstruct.get_uint8 e 1 in
           if typ = 0 || typ >= 6 then fatal "Invalid extra type: %d" typ;
           if typ = 1 then begin
             let size = Cstruct.LE.get_uint16 e 2 and gtype = Cstruct.get_uint8 e 4 in
             if size = 0 then fatal "GSO size must not be zero";
             if gtype <> 1 && gtype <> 2 then fatal "Bad GSO type %d" gtype;
             gso := Some size
           end;
           more := eflags land 1 <> 0
         done
       end;
       (* the chain *)
       let rest = ref [] and remaining = ref first.Nx.TX.Request.size and drop = ref false in
       let more = ref (Nx.Flags.(mem more_data fl)) in
       let count = ref 0 in
       while !more do
         if !i >= n then fatal "Asked for %d slots but exceeds this limit" !count;
         if !count >= 20 then fatal "Malicious frontend using %d slots" !count;
         if !count >= 18 then drop := true;
         let r = req !i in
         incr i;
         if r.Nx.TX.Request.size > !remaining then drop := true;
         remaining := !remaining - r.Nx.TX.Request.size;
         incr count;
         if r.Nx.TX.Request.offset + r.Nx.TX.Request.size > 4096 then fatal "Cross page boundary";
         rest := r :: !rest;
         more := Nx.Flags.(mem more_data r.Nx.TX.Request.flags)
       done;
       let rest = List.rev !rest in
       l.most_slots <- max l.most_slots (1 + !extras + !count);
       let first_len = !remaining in
       if (not !drop) && first_len < 14 then drop := true;
       if (not !drop) && first.Nx.TX.Request.offset + first_len > 4096 then fatal "Cross page boundary, the first slot";
       let part (r : Nx.TX.Request.t) len =
         let view = if !drop then Cstruct.empty else Cstruct.sub (page_of r) r.Nx.TX.Request.offset len in
         (r.Nx.TX.Request.id, view, Cstruct.to_string view)
       in
       let requests = part first first_len :: List.map (fun (r : Nx.TX.Request.t) -> part r r.Nx.TX.Request.size) rest in
       let bytes = String.concat "" (List.map (fun (_, _, was) -> was) requests) in
       if !drop then l.dropped <- l.dropped + 1
       else if String.length bytes > 1514 && !gso = None then l.over_mtu <- l.over_mtu + 1
       else l.frames <- (Cstruct.of_string bytes, !gso, fl) :: l.frames;
       answers := { requests; n_extras = !extras; st = (if !drop then Nx.TX.Response.ERROR else Nx.TX.Response.OKAY) } :: !answers
     done
   with Exit -> ());
  if l.fatal = [] then List.rev !answers else []

(* The answers as netback writes them: a request's response, and after a
   frame's first the NETIF_RSP_NULL of each of its extra-info slots, the
   status alone (_make_tx_response), the id left as the descriptor's
   bytes. The pages a request named are the netvm's until then. *)
let answer_request l a (id, view, was) =
  if Cstruct.to_string view <> was then l.rewritten <- l.rewritten + 1;
  tx_answer l.lv ~id a.st

let answer_first l a =
  answer_request l a (List.hd a.requests);
  for _ = 1 to a.n_extras do
    Cstruct.LE.set_uint16 Ring.Rpc.Back.(slot l.lv.tback (next_res_id l.lv.tback)) 2 1
  done

let answer_rest ?(order = Fun.id) l a = List.iter (answer_request l a) (order (List.tl a.requests))

(* everything published read, and answered at once, in order, in one push *)
let linux_tx_poll l =
  let answers = linux_tx_read l in
  if l.fatal = [] then begin
    List.iter (fun a -> answer_first l a; answer_rest l a) answers;
    tx_push l.lv
  end

let verdict l = match l.fatal with [] -> "disabled nothing" | m :: _ -> "disabled the vif (" ^ m ^ "), nothing sent after"
