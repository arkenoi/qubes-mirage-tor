(* A xenstored in memory, behind ocaml-xenstore's transport interface (IO),
   for the library checks: as far as netfront, netback, the uplink and Dao
   need one. Paths without a leading slash are under this qube's own
   directory. As Xen's: a write makes the directories above it; a watch
   answers with one event at once, then with one for every change at or
   below its path, also when the value stays the same; removing a directory
   also tells the watches below it. A transaction's changes are there when it
   ends, also for itself, and not at all (EAGAIN) if what it has read or
   written was changed meanwhile. The answer to every request is on its way before the write that
   sent it returns; the checks play the other domains with [write] and
   [rm], or from [changed]. *)
module P = Xs_protocol

type 'a t = 'a Lwt.t

let return = Lwt.return
let ( >>= ) = Lwt.( >>= )

type backend = [ `xen | `unix ]

let backend = `xen (* one client for everyone, as in the unikernel *)
let home = "/local/domain/3/"
let absolute p = if p <> "" && p.[0] = '/' then p else home ^ p
let nodes : (string, string) Hashtbl.t = Hashtbl.create 64
let watches : (string * string) list ref = ref [] (* path as it was asked for, token *)
let max_watches = ref 0 (* the most there were at one time *)

(* Called with each request before it is answered, so that the test can
   change the store between two of a caller's requests *)
let before : (P.Request.payload -> unit) ref = ref ignore

(* Called after each change, with its path: the domains the checks play
   answer from here *)
let changed : (string -> unit) list ref = ref []

(* An error for this request instead of its answer *)
let refuse : (P.Request.payload -> string option) ref = ref (fun _ -> None)

type channel = { inbuf : Buffer.t; mutable inpos : int; cond : unit Lwt_condition.t; mutable parser : P.Parser.parse }

let the = { inbuf = Buffer.create 4096; inpos = 0; cond = Lwt_condition.create (); parser = P.Parser.start () }
let create () = Lwt.return the
let destroy _ = Lwt.return_unit

let push pkt =
  Buffer.add_bytes the.inbuf (P.to_bytes pkt);
  Lwt_condition.broadcast the.cond ()

let event path token = push (P.Response.print (P.Response.Watchevent (path, token)) 0l 0l)

let below ~dir p = p = dir || String.starts_with ~prefix:(dir ^ "/") p

(* The event names the changed path the way the watch named its own *)
let fire path =
  List.iter
    (fun (w, token) ->
      if below ~dir:(absolute w) path then
        event (w ^ String.sub path (String.length (absolute w)) (String.length path - String.length (absolute w))) token)
    !watches

let rec add_parents path =
  match String.rindex_opt path '/' with
  | Some i when i > 0 ->
      let dir = String.sub path 0 i in
      if not (Hashtbl.mem nodes dir) then Hashtbl.replace nodes dir "";
      add_parents dir
  | _ -> ()

let write path value =
  let path = absolute path in
  add_parents path;
  Hashtbl.replace nodes path value;
  fire path;
  List.iter (fun f -> f path) !changed

let rm path =
  let path = absolute path in
  if Hashtbl.mem nodes path then begin
    let gone = Hashtbl.fold (fun p _ l -> if below ~dir:path p then p :: l else l) nodes [] in
    List.iter (Hashtbl.remove nodes) gone;
    fire path;
    List.iter (fun (w, token) -> let a = absolute w in if a <> path && List.mem a gone then event w token) !watches;
    List.iter (fun f -> f path) !changed
  end

let read_opt path = Hashtbl.find_opt nodes (absolute path)

let children path =
  let dir = absolute path ^ "/" in
  let n = String.length dir in
  Hashtbl.fold
    (fun p _ l ->
      if String.starts_with ~prefix:dir p && not (String.contains_from p n '/') then
        String.sub p n (String.length p - n) :: l
      else l)
    nodes []
  |> List.sort compare

(* The error for a path that is not there: xenstored asks the nearest
   directory above it that is. Of another domain's we may read a vif's
   directory, at either end of it, and nothing above that. *)
let missing p =
  let p = absolute p in
  let vif = function
    | "device" :: "vif" :: n :: _ -> Some [ "device"; "vif"; n ]
    | "backend" :: "vif" :: d :: n :: _ -> Some [ "backend"; "vif"; d; n ]
    | _ -> None
  in
  if String.starts_with ~prefix:home p then "ENOENT"
  else
    match String.split_on_char '/' p with
    | "" :: "local" :: "domain" :: d :: rest -> (
        match vif rest with
        | Some v when Hashtbl.mem nodes (String.concat "/" ("" :: "local" :: "domain" :: d :: v)) -> "ENOENT"
        | _ -> "EACCES")
    | _ -> "EACCES"

let transactions = ref 0l

(* Those not ended: the values they found, and their changes, the last first *)
let open_transactions : (int32, (string * string option) list * P.Request.payload list) Hashtbl.t = Hashtbl.create 7

let rec answer tid (r : P.Request.payload) : P.Response.payload =
  match (r, Hashtbl.find_opt open_transactions tid) with
  | PathOp (p, op), Some (found, changes) ->
      let p = absolute p in
      let found = if List.mem_assoc p found then found else (p, read_opt p) :: found in
      let later, answer =
        match op with
        | Write _ -> ([ r ], P.Response.Write)
        | Mkdir -> ([ r ], Mkdir)
        | Rm -> ([ r ], Rm)
        | _ -> ([], answer 0l r)
      in
      Hashtbl.replace open_transactions tid (found, later @ changes);
      answer
  | Transaction_end commit, Some (found, changes) ->
      Hashtbl.remove open_transactions tid;
      if commit && List.exists (fun (p, v) -> read_opt p <> v) found then Error "EAGAIN"
      else begin
        if commit then List.iter (fun r -> ignore (answer 0l r)) (List.rev changes);
        Transaction_end
      end
  | _ -> answer_now r

and answer_now = function
  | PathOp (p, Read) -> ( match read_opt p with Some v -> Read v | None -> Error (missing p))
  | PathOp (p, Directory) -> if read_opt p = None then Error (missing p) else Directory (children p)
  | PathOp (p, Write v) -> write p v; Write
  | PathOp (p, Mkdir) -> if read_opt p = None then write p ""; Mkdir
  | PathOp (p, Rm) -> rm p; Rm
  | Watch (p, token) ->
      watches := (p, token) :: !watches;
      max_watches := max !max_watches (List.length !watches);
      Watch
  | Unwatch (p, token) ->
      if List.mem (p, token) !watches then begin
        watches := List.filter (( <> ) (p, token)) !watches;
        Unwatch
      end
      else Error "ENOENT"
  | Transaction_start ->
      transactions := Int32.succ !transactions;
      Hashtbl.replace open_transactions !transactions ([], []);
      Transaction_start !transactions
  | _ -> Error "EINVAL"

let handle pkt =
  let reply p = push (P.Response.print p (P.get_tid pkt) (P.get_rid pkt)) in
  match P.Request.parse pkt with
  | None -> reply (P.Response.Error "EINVAL")
  | Some r -> (
      !before r;
      match !refuse r with
      | Some e ->
          (match r with Transaction_end _ -> Hashtbl.remove open_transactions (P.get_tid pkt) | _ -> ());
          reply (P.Response.Error e)
      | None -> (
          reply (answer (P.get_tid pkt) r);
          match r with Watch (p, token) -> event p token | _ -> ()))

let rec read c buf ofs len =
  let avail = Buffer.length c.inbuf - c.inpos in
  if avail = 0 then Lwt_condition.wait c.cond >>= fun () -> read c buf ofs len
  else begin
    let n = min avail len in
    Buffer.blit c.inbuf c.inpos buf ofs n;
    c.inpos <- c.inpos + n;
    if c.inpos = Buffer.length c.inbuf then (Buffer.clear c.inbuf; c.inpos <- 0);
    Lwt.return n
  end

let write_bytes c buf ofs len =
  let rec feed s =
    if s <> "" then
      match P.Parser.state c.parser with
      | P.Parser.Need_more_data n ->
          let k = min n (String.length s) in
          c.parser <- P.Parser.input c.parser (String.sub s 0 k);
          (match P.Parser.state c.parser with
          | P.Parser.Packet p -> c.parser <- P.Parser.start (); handle p
          | _ -> ());
          feed (String.sub s k (String.length s - k))
      | _ -> failwith "Xr_store: a request that does not parse"
  in
  feed (Bytes.sub_string buf ofs len);
  Lwt.return_unit

(* the transport ocaml-xenstore's client is built on *)
module IO = struct
  type 'a t = 'a Lwt.t
  type nonrec backend = backend
  type nonrec channel = channel

  let return = return
  let ( >>= ) = ( >>= )
  let backend = backend
  let create = create
  let destroy = destroy
  let read = read
  let write = write_bytes
end
