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
      closed = false; peer_eof = false }
  in
  all := t :: !all;
  incr opened;
  t

let server ~domid ~port ?read_size:_ ?write_size:_ () = Lwt.return (make ~domid ~port)
let client ~domid ~port () = Lwt.return (make ~domid ~port)

let rec read t =
  if t.closed then Lwt.return (Ok `Eof)
  else
    match Queue.take_opt t.inbox with
    | Some b -> Lwt.return (Ok (`Data b))
    | None when t.peer_eof -> Lwt.return (Ok `Eof)
    | None -> Lwt.bind (Lwt_condition.wait t.arrived) (fun () -> read t)

let writev t bufs =
  if t.closed then Lwt.return (Error `Closed)
  else begin
    List.iter (fun b -> t.outbox <- Cstruct.of_string (Cstruct.to_string b) :: t.outbox) bufs;
    Lwt.return (Ok ())
  end

let write t buf = writev t [ buf ]
let shutdown _ _ = Lwt.return_unit

let close t =
  t.closed <- true;
  Lwt_condition.broadcast t.arrived ();
  Lwt.return_unit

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
