(* mirage >= 4.9.0 & < 4.11.0 *)
(* qubes-mirage-tor -- derived from qubes-mirage-firewall's config.ml *)

open Mirage

let main =
  main
    ~packages:
      [
        package "vchan" ~min:"4.0.2";
        package "cstruct";
        package "tcpip" ~min:"3.7.0" ~sublibs:[ "ipv4"; "tcp"; "udp" ];
        package ~min:"2.3.0" ~sublibs:[ "mirage" ] "arp";
        package ~min:"3.0.0" "ethernet";
        package "shared-memory-ring" ~min:"3.0.0";
        (* 2.1.9: one Netif for both ends (Backend.Make is gone), and the
           netfront accepts aggregated TCP (feature-gso-tcpv4), which
           fw-net's backend needs from us. Neither it nor mirage-xen 9.0.1,
           which it requires (grant copy), is in the pinned opam-repository:
           both are pinned to their release tarballs, whose sha256/sha512
           the lock records (mirage/qubes-tor-xen.opam.locked). *)
        package "mirage-net-xen" ~min:"2.1.9" ~pin_version:"2.1.9"
          ~pin:"https://github.com/mirage/mirage-net-xen/releases/download/v2.1.9/mirage-net-xen-2.1.9.tbz";
        package "ipaddr" ~min:"5.2.0";
        (* 2.1.0 is not in the pinned opam-repository yet. Before it, calls
           the unikernel makes (the dom0 status notices) were broken: the
           protocol-3 request carried the request id as the service name,
           and the reply raised in start_connection. 2.1.0 speaks qrexec
           protocol 4 only (Qubes 4.3). *)
        package "mirage-qubes" ~min:"2.1.0" ~pin_version:"2.1.0"
          ~pin:"git+https://github.com/mirage/mirage-qubes.git#9196ab92f6d7cf9bf981d9afe6d32323eb0f8d15";
        package "mirage-logs";
        package "mirage-xen" ~min:"9.0.1" ~pin_version:"9.0.1"
          ~pin:"https://github.com/mirage/mirage-xen/releases/download/v9.0.1/mirage-xen-9.0.1.tbz";
        package "dns";
        package "domain-name";
        package "duration";
        (* Tor client (tor.ml) *)
        package "tls";
        package "tls-mirage";
        package "x509";
        package "mirage-crypto";
        package "mirage-crypto-ec";
        package "mirage-crypto-pk";
        package "mirage-crypto-rng";
        package "digestif";
        package "base64";
        package "eqaf";
        package "ptime";
        package "zarith";
      ]
    "Unikernel" job

let () = register "qubes-tor" [ main ]
