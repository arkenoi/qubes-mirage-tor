(* Host (unix) implementations of Tor.Io.net and Tor.Client.cache, shared by
   torcat and termtest. TLS certificates are not authenticated: Tor
   authenticates relays itself, from the CERTS cell (Tor.Certs). *)

open Lwt.Syntax

(* the unikernel's (relay_tls.ml is a link to ../unikernel/relay_tls.ml) *)
let tls_config = Relay_tls.config

(* Like the unikernel's: within Io.connect_deadline, and the socket closed
   whenever the attempt fails or comes too late. *)
let connect_tls ip port =
  let timed_out = ref false and sock = ref None in
  let shut fd = Lwt.async (fun () -> Lwt.catch (fun () -> Lwt_unix.close fd) (fun _ -> Lwt.return_unit)) in
  let attempt =
    Lwt.catch
      (fun () ->
        let fd = Lwt_unix.socket Lwt_unix.PF_INET Lwt_unix.SOCK_STREAM 0 in
        sock := Some fd;
        let* () = Lwt_unix.connect fd (Lwt_unix.ADDR_INET (Unix.inet_addr_of_string (Ipaddr.V4.to_string ip), port)) in
        let* t = Tls_lwt.Unix.client_of_fd tls_config fd in
        if !timed_out then (shut fd; Lwt.return (Error "timeout"))
        else
          let peer_cert_der =
            match Tls_lwt.Unix.epoch t with
            | Ok e -> Option.map X509.Certificate.encode_der e.Tls.Core.peer_certificate
            | Error () -> None
          in
          let buf = Bytes.create 16384 in
          let read () =
            Lwt.catch
              (fun () ->
                let* n = Tls_lwt.Unix.read t buf in
                Lwt.return (if n = 0 then None else Some (Bytes.sub_string buf 0 n)))
              (fun _ -> Lwt.return_none)
          in
          Lwt.return
            (Ok { Tor.Io.read; write = Tls_lwt.Unix.write t; close = (fun () -> Tls_lwt.Unix.close t);
                  abort = (fun () -> shut fd); peer_cert_der }))
      (fun e -> Option.iter shut !sock; Lwt.return (Error (Printexc.to_string e)))
  in
  let finished = ref false in
  let attempt = Lwt.map (fun r -> finished := true; r) attempt in
  let deadline =
    let* () = Lwt_unix.sleep Tor.Io.connect_deadline in
    if not !finished then begin
      timed_out := true;
      Option.iter shut !sock
    end;
    Lwt.return (Error "timeout")
  in
  Lwt.pick [ attempt; deadline ]

let net =
  { Tor.Io.connect_tls; now = Unix.gettimeofday; sleep = Lwt_unix.sleep }

let cache_dir = Filename.concat (Sys.getenv "HOME") ".cache/qubes-mirage-tor"

let cache =
  let path k = Filename.concat cache_dir k in
  { Tor.Client.load =
      (fun k ->
        Lwt.return
          (try Some (In_channel.with_open_bin (path k) In_channel.input_all) with _ -> None));
    store =
      (fun k v ->
        List.iter
          (fun d -> try Unix.mkdir d 0o700 with Unix.Unix_error (Unix.EEXIST, _, _) -> ())
          [ Filename.dirname cache_dir; cache_dir ];
        Out_channel.with_open_bin (path k) (fun oc -> Out_channel.output_string oc v);
        Lwt.return_unit) }

let client ?pow_min_effort () =
  let guard_id = Sys.getenv_opt "TOR_GUARD" in
  let keep, _ = Tor.Client.guards_of_arg (Sys.getenv_opt "TOR_GUARDS") in
  Tor.Client.create ~cache ?guard_id ~keep ?pow_min_effort net
