(* Host (unix) implementations of Tor.Io.net and Tor.Client.cache, shared by
   torcat and termtest. TLS certificates are not authenticated: Tor
   authenticates relays itself, from the CERTS cell (Tor.Certs). *)

open Lwt.Syntax

let tls_config =
  match Tls.Config.client ~authenticator:(fun ?ip:_ ~host:_ _ -> Ok None) () with
  | Ok c -> c
  | Error (`Msg m) -> failwith m

let connect_tls ip port =
  Lwt.catch
    (fun () ->
      let fd = Lwt_unix.socket Lwt_unix.PF_INET Lwt_unix.SOCK_STREAM 0 in
      let* () = Lwt_unix.connect fd (Lwt_unix.ADDR_INET (Unix.inet_addr_of_string (Ipaddr.V4.to_string ip), port)) in
      let* t = Tls_lwt.Unix.client_of_fd tls_config fd in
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
        (Ok { Tor.Io.read; write = Tls_lwt.Unix.write t; close = (fun () -> Tls_lwt.Unix.close t); peer_cert_der }))
    (fun e -> Lwt.return (Error (Printexc.to_string e)))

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
        (try Unix.mkdir cache_dir 0o700 with Unix.Unix_error (Unix.EEXIST, _, _) -> ());
        Out_channel.with_open_bin (path k) (fun oc -> Out_channel.output_string oc v);
        Lwt.return_unit) }

let client () =
  let guard_id = Sys.getenv_opt "TOR_GUARD" in
  Tor.Client.create ~cache ?guard_id net
