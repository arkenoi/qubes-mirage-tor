(* The TLS client configuration for connections to relays: the uplink's
   (Uplink.connect_tls), and the unix harness's (unix/hostnet.ml,
   unix/libregress/tls, which link this file).

   Relay TLS certificates are self-signed and meaningless on their own;
   identity is established by the CERTS cell (Tor.Certs). So any
   certificate is taken here, and the peer can be any relay or the netvm
   in the middle.

   Ciphers: TLS 1.3, and TLS 1.2 with ECDHE; no finite-field DHE. With a
   DHE suite offered, a TLS 1.2 server picks the group's modulus, and
   ocaml-tls checks it (a primality test) before the server's signature,
   in one call on the one event loop: 18 s of CPU for a 5.6 KB modulus,
   and the handshake's 64 KB lets it be ten times longer. C tor relays
   speak TLS 1.3, or TLS 1.2 with ECDHE. The tls patch also refuses a
   modulus over 8192 bits (Tls.Config.max_dh_size), for any client
   configured with DHE. *)
let ciphers = List.filter (fun c -> not (Tls.Ciphersuite.dhe_only c)) Tls.Config.Ciphers.default

(* [version] only for the harness's checks; the uplink takes the default *)
let client ?version () =
  match Tls.Config.client ?version ~ciphers ~authenticator:(fun ?ip:_ ~host:_ _ -> Ok None) () with
  | Ok c -> c
  | Error (`Msg m) -> failwith m

let config = client ()
