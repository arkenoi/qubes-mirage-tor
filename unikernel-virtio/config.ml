(* mirage >= 4.9.0 & < 4.11.0 *)
(* Test target: the same Tor client inside a solo5 unikernel, exposing
   SOCKS5 on :9050. Bootable under QEMU (virtio) without Xen, so the Tor
   code can be exercised in a real unikernel runtime from an AppVM. *)
open Mirage

let main =
  main
    ~packages:
      [
        package "tls"; package "tls-mirage"; package "x509"; package "mirage-crypto";
        package "mirage-crypto-ec"; package "mirage-crypto-pk"; package "mirage-crypto-rng";
        package "digestif"; package "base64"; package "eqaf"; package "ptime"; package "zarith";
        package "duration";
      ]
    "Unikernel.Main" (network @-> stackv4v6 @-> job)

(* the network device twice: to the stack, and to the unikernel for its
   counters (the [net] line); the build's dune also needs
   (foreign_stubs (language c) (names manifest memstat_stubs)) *)
let () = register "tor-socks" [ main $ default_network $ generic_stackv4v6 default_network ]
