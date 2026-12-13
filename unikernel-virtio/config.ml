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
    "Unikernel.Main" (stackv4v6 @-> job)

let () = register "tor-socks" [ main $ generic_stackv4v6 default_network ]
