(* A small part of tor's control port (control-spec), for what a browser
   behind us does with it: show the circuit of a page, and ask for new
   circuits. Every client sees its own circuits and streams only, and
   changes nothing but them. What it can never get:

   - our guard, which is the same for every circuit for weeks, so it would
     tell one disposable qube from the next that both are the same user. It
     is shown as [hidden_guard], a relay that does not exist;
   - other clients: ids are random, so not even their number shows;
   - our configuration and addresses: nothing can be read or set.

   The commands are those that Tor Browser 16 sends to a tor it did not
   start (AUTHENTICATE, SETEVENTS CIRC STREAM, SIGNAL NEWNYM and four
   questions), and what sdwdate asks (bootstrap state, consensus times). *)

open Lwt.Syntax

let port = 9051 (* on the addresses SOCKS answers on *)
let max_line = 4096
let auth_timeout = 60.
let max_connections = 4 (* per client *)
let out_wait = 16 lsl 10 (* the next command waits until less than this is on its way *)
let out_max = 64 lsl 10 (* a client that takes no more events is dropped here *)
let out_total = 512 lsl 10 (* and past this for all of them, one that has more than [out_wait] on its way *)
let max_keys = 16 (* of one GETINFO: a line has room for 270 circuit-status, each the whole list *)

(* Replies name a version; this is no tor release. *)
let version = "0.0.0-qubes-mirage-tor"

type sub = { mutable events : string list; push : string -> unit }

(* the control connections, by client *)
type hub = { subs : (string, sub list) Hashtbl.t; mutable out : int (* bytes on their way, all connections *) }

let create_hub () = { subs = Hashtbl.create 7; out = 0 }
let clients hub = Hashtbl.length hub.subs
let subs (hub : hub) id = Option.value ~default:[] (Hashtbl.find_opt hub.subs id)

let publish hub ~id kind line =
  List.iter (fun s -> if List.mem kind s.events then s.push (Printf.sprintf "650 %s %s\r\n" kind (line ()))) (subs hub id)

(* ---- what it says about circuits and streams ---- *)

let hidden_fp = String.make 40 '0'
let hidden_name = "guard"

let time ~sep t =
  match Ptime.of_float_s t with
  | None -> "1970-01-01" ^ sep ^ "00:00:00"
  | Some t ->
      let (y, m, d), ((hh, mm, ss), _) = Ptime.to_date_time t in
      Printf.sprintf "%04d-%02d-%02d%s%02d:%02d:%02d" y m d sep hh mm ss

let path (p : Tor.Client.pooled) =
  List.mapi
    (fun i (r : Tor.Netdoc.relay) ->
      if i = 0 then Printf.sprintf "$%s~%s" hidden_fp hidden_name else Printf.sprintf "$%s~%s" (Tor.Wire.hex r.rsa_id) r.nickname)
    p.path
  |> String.concat ","

let circuit_line (p : Tor.Client.pooled) state =
  Printf.sprintf "%s %s %s PURPOSE=GENERAL TIME_CREATED=%s%s" p.cid
    (match state with `Built -> "BUILT" | `Closed -> "CLOSED")
    (path p)
    (time ~sep:"T" p.circ.Tor.Circuit.created_at)
    (match state with `Built -> "" | `Closed -> " REASON=FINISHED")

(* a quoted string, as tor's esc_for_log writes it.
   bounds: four times [s], a SOCKS credential (255 bytes) or an [echo]; transient *)
let quote s =
  let b = Buffer.create (String.length s + 2) in
  Buffer.add_char b '"';
  String.iter
    (function
      | ('"' | '\\') as c -> Buffer.add_char b '\\'; Buffer.add_char b c
      | ' ' .. '~' as c -> Buffer.add_char b c
      | c -> Buffer.add_string b (Printf.sprintf "\\%03o" (Char.code c)))
    s;
  Buffer.add_char b '"';
  Buffer.contents b

(* [state]: SENTCONNECT when the exit is asked (what Tor Browser waits for:
   it names the circuit and the credentials), then SUCCEEDED, then CLOSED;
   or FAILED. *)
let stream_line ~sid ~(circ : Tor.Client.pooled option) ~host ~port ~credentials state =
  Printf.sprintf "%s %s %s %s:%d%s" sid state
    (match circ with Some p -> p.cid | None -> "0")
    host port
    (match credentials with
     | Some (user, pass) -> Printf.sprintf " SOCKS_USERNAME=%s SOCKS_PASSWORD=%s CLIENT_PROTOCOL=SOCKS5" (quote user) (quote pass)
     | None -> "")

(* A relay as "GETINFO ns/id/" tells it. Our consensus has no descriptor
   digests (all zero here), nor publication times (since consensus method
   33 they are all this one). *)
let router_status tor fp =
  let entry ~name ~id ~ip ~orport ~dirport ~flags ~bw =
    Printf.sprintf "r %s %s %s 2038-01-01 00:00:00 %s %d %d\r\ns %s\r\nw Bandwidth=%d" name (Tor.Wire.b64_encode_nopad id)
      (Tor.Wire.b64_encode_nopad (String.make 20 '\000')) ip orport dirport (String.concat " " flags) bw
  in
  let fp = String.uppercase_ascii (if String.length fp = 41 && fp.[0] = '$' then String.sub fp 1 40 else fp) in
  let hex c = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') in
  if String.length fp <> 40 || not (String.for_all hex fp) then None
  else if fp = hidden_fp then
    Some (entry ~name:hidden_name ~id:(Tor.Wire.of_hex fp) ~ip:"0.0.0.0" ~orport:0 ~dirport:0 ~flags:[ "Guard"; "Running"; "Valid" ] ~bw:0)
  else
    let id = Tor.Wire.of_hex fp in
    Array.find_opt (fun (r : Tor.Netdoc.relay) -> String.equal r.rsa_id id) tor.Tor.Client.consensus.relays
    |> Option.map (fun (r : Tor.Netdoc.relay) ->
           entry ~name:r.nickname ~id ~ip:(Ipaddr.V4.to_string r.ip) ~orport:r.or_port ~dirport:r.dir_port ~flags:r.flags ~bw:r.bw)

(* ---- commands ---- *)

type client = {
  id : string; (* whose circuits: Tor.Client.connect's [user] *)
  tor : unit -> Tor.Client.t option; (* None until it is ready *)
  newnym : unit -> unit;
}

let after ~prefix s =
  if String.starts_with ~prefix s then Some (String.sub s (String.length prefix) (String.length s - String.length prefix)) else None

(* One value: `Line, or `Lines (sent as a multi-line value). *)
let getinfo c key =
  let consensus f = Option.map (fun (t : Tor.Client.t) -> `Line (time ~sep:" " (f t.consensus))) (c.tor ()) in
  let ready = match c.tor () with Some t -> Tor.Client.ready t = Ok () | None -> false in
  match key with
  | "version" -> Some (`Line version)
  | "circuit-status" -> (
      match c.tor () with
      | None -> Some (`Line "")
      | Some t -> (
          match Tor.Client.circuits t ~user:c.id with
          | [] -> Some (`Line "")
          | ps -> Some (`Lines (String.concat "\r\n" (List.map (fun p -> circuit_line p `Built) ps)))))
  | "status/circuit-established" -> Some (`Line (if ready then "1" else "0"))
  | "status/bootstrap-phase" ->
      Some
        (`Line
          (if ready then {|NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"|}
           else {|NOTICE BOOTSTRAP PROGRESS=0 TAG=starting SUMMARY="Starting"|}))
  | "consensus/valid-after" -> consensus (fun k -> k.valid_after)
  | "consensus/fresh-until" -> consensus (fun k -> k.fresh_until)
  | "consensus/valid-until" -> consensus (fun k -> k.valid_until)
  | _ -> (
      match after ~prefix:"ns/id/" key, after ~prefix:"ip-to-country/" key with
      | Some fp, _ -> Option.bind (c.tor ()) (fun t -> Option.map (fun s -> `Lines s) (router_status t fp))
      | _, Some _ -> Some (`Line "??") (* no database here *)
      | None, None -> None)

let known_events = [ "CIRC"; "STREAM" ]

let ok = "250 OK\r\n"

(* printable, and not longer than a line's worth *)
let echo s = quote (if String.length s > 100 then String.sub s 0 100 else s)

(* The reply to one command, and whether the connection goes on. *)
let command c sub ~authenticated line =
  (* bound: the words of one line (max_line, or one read of the connection); transient *)
  let words = List.filter (( <> ) "") (String.split_on_char ' ' line) in
  let name, args = match words with [] -> ("", []) | w :: args -> (String.uppercase_ascii w, args) in
  match name, args with
  | "QUIT", _ -> ("250 closing connection\r\n", `Close)
  | "PROTOCOLINFO", _ ->
      (Printf.sprintf "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"%s\"\r\n%s" version ok, `Go_on)
  (* who may connect is decided by who can reach us, not by a password; so,
     like a tor without one, take whatever comes *)
  | "AUTHENTICATE", _ -> authenticated := true; (ok, `Go_on)
  | _ when not !authenticated -> ("514 Authentication required.\r\n", `Close)
  | "SETEVENTS", _ -> (
      let events = List.map String.uppercase_ascii args |> List.filter (( <> ) "EXTENDED") in
      match List.find_opt (fun e -> not (List.mem e known_events)) events with
      | Some e -> (Printf.sprintf "552 Unrecognized event %s\r\n" (echo e), `Go_on)
      | None -> sub.events <- events; (ok, `Go_on))
  | "SIGNAL", [ s ] when String.uppercase_ascii s = "NEWNYM" -> c.newnym (); (ok, `Go_on)
  | "SIGNAL", _ -> ("552 Unrecognized signal code\r\n", `Go_on)
  | "GETINFO", _ when List.length args > max_keys -> ("552 Too many keys\r\n", `Go_on)
  | "GETINFO", _ -> (
      let values = List.map (fun k -> (k, getinfo c k)) args in
      match List.find_opt (fun (_, v) -> v = None) values with
      | Some (k, _) -> (Printf.sprintf "552 Unrecognized key %s\r\n" (echo k), `Go_on)
      | None ->
          let one = function
            | k, Some (`Line v) -> Printf.sprintf "250-%s=%s\r\n" k v
            | k, Some (`Lines v) -> Printf.sprintf "250+%s=\r\n%s\r\n.\r\n" k v
            | _, None -> ""
          in
          (String.concat "" (List.map one values) ^ ok, `Go_on))
  (* "not set": Tor Browser asks which bridges are in use *)
  | "GETCONF", [ k ] when String.uppercase_ascii k = "BRIDGE" -> ("250 Bridge\r\n", `Go_on)
  | "GETCONF", _ -> ("552 Unrecognized configuration key\r\n", `Go_on)
  | _ ->
      (* what follows a "+COMMAND" is its data, not commands *)
      (Printf.sprintf "510 Unrecognized command %s\r\n" (echo name), if String.starts_with ~prefix:"+" name then `Close else `Go_on)

(* ---- one connection ----

   bounds: [out] with what is being written at most out_max, past which the
   connection is aborted, and out_total for all (then out_wait each); one entry in the hub per connection,
   max_connections a client, removed when it ends; a line of max_line and
   one read; one auth_timeout timer until AUTHENTICATE; each wait ends with
   the connection (Lwt.pick with its reader) *)

let serve (hub : hub) ~sleep (conn : Conn.t) c =
  if List.length (subs hub c.id) >= max_connections then (conn.abort (); Lwt.return_unit)
  else begin
    let out = Buffer.create 256 and changed = Lwt_condition.create () in
    let writing = ref 0 and ended = ref false in
    let push s =
      let n = String.length s in
      let own = !writing + Buffer.length out + n in
      if !ended then ()
      else if own > out_max || (hub.out + n > out_total && own > out_wait) then conn.abort ()
      else begin
        Buffer.add_string out s;
        hub.out <- hub.out + n;
        Lwt_condition.broadcast changed ()
      end
    in
    let sub = { events = []; push } in
    Hashtbl.replace hub.subs c.id (sub :: subs hub c.id);
    let rec writer () =
      if Buffer.length out = 0 then let* () = Lwt_condition.wait changed in writer ()
      else begin
        let s = Buffer.contents out in
        Buffer.clear out;
        writing := String.length s;
        let* () = conn.write s in
        if not !ended then hub.out <- hub.out - !writing;
        writing := 0;
        Lwt_condition.broadcast changed ();
        writer ()
      end
    in
    let rec drained limit =
      if !writing + Buffer.length out <= limit then Lwt.return_unit else let* () = Lwt_condition.wait changed in drained limit
    in
    let authenticated = ref false in
    (* [buf] from [o] on: not cut after each line, or a chunk of empty lines
       would cost its length squared *)
    let rec lines ?(o = 0) buf =
      match String.index_from_opt buf o '\n' with
      | Some i -> (
          let line = String.sub buf o ((if i > o && buf.[i - 1] = '\r' then i - 1 else i) - o) in
          let reply, next = command c sub ~authenticated line in
          push reply;
          match next with `Close -> drained 0 | `Go_on -> let* () = drained out_wait in lines ~o:(i + 1) buf)
      | None ->
          let buf = String.sub buf o (String.length buf - o) in
          if String.length buf > max_line then (push "500 Line too long\r\n"; drained 0)
          else
            let read = conn.read () in
            let* d =
              if !authenticated then read
              else Lwt.pick [ read; (let* () = sleep auth_timeout in Lwt.return_none) ]
            in
            (match d with None -> Lwt.return_unit | Some d -> lines (buf ^ d))
    in
    Lwt.finalize
      (fun () ->
        let* () = Lwt.pick [ lines ""; writer () ] in
        conn.close ())
      (fun () ->
        (match List.filter (fun s -> s != sub) (subs hub c.id) with
         | [] -> Hashtbl.remove hub.subs c.id
         | l -> Hashtbl.replace hub.subs c.id l);
        hub.out <- hub.out - !writing - Buffer.length out;
        ended := true;
        Lwt.return_unit)
  end
