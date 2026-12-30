(* Vchan_xen with no Xen: a pair of byte queues per connection. The
   checks write what the peer (dom0) sends with [peer_write], read what
   the agent sent with [peer_read], and count what is open. *)

type port = Vchan.Port.t

type t = {
  port : string;
  domid : int;
  inbox : Cstruct.t Queue.t; (* from the peer *)
  arrived : unit Lwt_condition.t;
  mutable outbox : Cstruct.t list; (* to the peer, newest first *)
  mutable closed : bool;
  mutable peer_eof : bool;
  mutable on_write : unit -> unit Lwt.t; (* before each write of ours: what the peer does to it *)
}

type flow = t
type error = [ `Closed ]
type write_error = Mirage_flow.write_error

let pp_error f `Closed = Fmt.string f "closed"
let pp_write_error = Mirage_flow.pp_write_error

(* every connection made, and how many are open *)
let all : t list ref = ref []
let opened = ref 0
let open_now () = List.length (List.filter (fun t -> not t.closed) !all)

let make ~domid ~port =
  let t =
    { port = Vchan.Port.to_string port; domid; inbox = Queue.create (); arrived = Lwt_condition.create (); outbox = [];
      closed = false; peer_eof = false; on_write = (fun () -> Lwt.return_unit) }
  in
  all := t :: !all;
  incr opened;
  t

let server ~domid ~port ?read_size:_ ?write_size:_ () = Lwt.return (make ~domid ~port)

(* while [connect_gate] is a pending promise, a client connects only once
   it resolves, as one whose server has not written its nodes yet *)
let connect_gate : unit Lwt.t option ref = ref None

let client ~domid ~port () =
  match !connect_gate with
  | None -> Lwt.return (make ~domid ~port)
  | Some gate -> Lwt.map (fun () -> make ~domid ~port) gate

let rec read t =
  if t.closed then Lwt.return (Ok `Eof)
  else
    match Queue.take_opt t.inbox with
    | Some b -> Lwt.return (Ok (`Data b))
    | None when t.peer_eof -> Lwt.return (Ok `Eof)
    | None -> Lwt.bind (Lwt_condition.wait t.arrived) (fun () -> read t)

let writev t bufs =
  if t.closed then Lwt.return (Error `Closed)
  else
    Lwt.map
      (fun () ->
        List.iter (fun b -> t.outbox <- Cstruct.of_string (Cstruct.to_string b) :: t.outbox) bufs;
        Ok ())
      (t.on_write ())

let write t buf = writev t [ buf ]
let shutdown _ _ = Lwt.return_unit

(* while [close_gate] is a pending promise, a close takes until it
   resolves, as a server end's close waits until the peer has unmapped its
   page *)
let close_gate : unit Lwt.t option ref = ref None

let close t =
  let finish () =
    t.closed <- true;
    Lwt_condition.broadcast t.arrived ()
  in
  match !close_gate with
  | None -> finish (); Lwt.return_unit
  | Some gate -> Lwt.map finish gate

(* the checks' side *)
let find ~port = List.find_opt (fun t -> t.port = port) !all

let peer_write t s =
  Queue.push (Cstruct.of_string s) t.inbox;
  Lwt_condition.broadcast t.arrived ()

let peer_eof t =
  t.peer_eof <- true;
  Lwt_condition.broadcast t.arrived ()

let peer_read t =
  let s = String.concat "" (List.rev_map Cstruct.to_string t.outbox) in
  t.outbox <- [];
  s
