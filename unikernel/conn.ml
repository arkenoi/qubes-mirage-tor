(* A client's connection, whatever carries it: TCP from an attached qube
   (Term.of_tcp) or a stream of a qrexec call (Mux). *)

exception Gone

type t = {
  read : unit -> string option Lwt.t; (* None: the client ended its side, or is gone *)
  write : string -> unit Lwt.t; (* waits while the client does not take data; fails once it is gone *)
  close : unit -> unit Lwt.t; (* no more data from us; what was written still arrives *)
  abort : unit -> unit; (* a reset *)
  gone : unit Lwt.t; (* resolves when the connection is over, for whatever reason *)
}

(* [c] with [first], which was read from it already, in front *)
let unread first c =
  let first = ref (Some first) in
  { c with read = (fun () -> match !first with Some d -> first := None; Lwt.return_some d | None -> c.read ()) }
