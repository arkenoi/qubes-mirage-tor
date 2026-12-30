(* What the uplink lets through from the netvm before its TCP/IP stack sees
   a frame. Xen-independent, so unix/regress can check it.

   Since the netfront accepts aggregated TCP (mirage-net-xen 2.1.9,
   feature-gso-tcpv4), a frame from the netvm is up to an IPv4 packet's
   65535 bytes, not 1514. Three things follow:

   - Nothing in the ring protocol caps the slots of one frame: a netvm can
     chain the whole receive ring into one. 2.1.9 assembled it into one
     buffer first (1 MB, every slot holding at most its 4 KB page with
     patches/mirage-net-xen-2.1.9.patch; unpatched, an error status read
     as a size of up to 65535 bytes made it up to 16 MB). The patched
     library now drops a frame longer than 65,549 bytes (an IPv4 packet's
     65,535 and the Ethernet header) before it assembles it, its pages
     back in the ring (Netif.rx_oversize counts them; libregress/xen
     netfront_rx_oversize), so a frame here is at most that; the length
     is checked again below all the same.
   - The stack keeps every queued segment as a view of the frame it came
     in. A frame padded far past its IPv4 packet would pin all of it for
     the few bytes the stack charges, so such a packet is copied out first
     (as Term.tcp_input does for client segments).
   - Checksums. mirage-tcpip 9.0.1 verifies neither the IPv4 header
     checksum nor TCP's on input. The IPv4 header checksum is always
     complete (Linux and mirage-net-xen backends alike, GRO included), so
     it is verified here. The TCP checksum is not: a Linux netvm hands a
     GSO frontend its aggregated (GRO) segments with NETRXF_csum_blank, the
     checksum field holding only the pseudo-header sum, and 2.1.9 passes no
     flags up, so a blank checksum cannot be told from a corrupted one.
     Nothing between the netvm and us can corrupt a frame (a grant copy is
     not a wire); the netvm itself could forge any checksum, or set either
     flag; and every byte the uplink carries is TLS to a relay, so a
     segment corrupted upstream of the netvm (one that no NIC and no GRO
     checked) costs at worst the TLS connection it is in, never its data.
     Behind a mirage firewall (fw-net) every TCP checksum is complete: its
     NAT recomputes it.
   - Fragments are dropped. Tor's TCP to relays never needs them (Linux
     relays set DF; fw-net and Linux netvms reassemble before they forward),
     and mirage-tcpip's reassembly cache charges a fragment only its payload:
     a 1-byte fragment keeps its frame and about 0.46 KB of bookkeeping
     (40,000 kept 18 MB, unix/regress mem_fragments), and the 256 KB cache
     takes 262,144 of them, over 100 MB. Linux charges the real buffer size
     (ipfrag_high_thresh, 4 MB). *)

let ethernet = 14
let max_ipv4 = 65535
let max_frame = ethernet + max_ipv4

(* bytes past the IPv4 packet that are not worth a copy: Ethernet pads a
   frame to 60 bytes *)
let slack = 64

type verdict = Pass of Cstruct.t | Drop of string

(* An IPv4 frame: header sane and its checksum right; copied out if padded *)
let check frame =
  let n = Cstruct.length frame in
  if n > max_frame then Drop "longer than any IPv4 packet"
  else if n < ethernet then Drop "shorter than an Ethernet header"
  else if Cstruct.BE.get_uint16 frame 12 <> 0x0800 then Pass frame (* ARP; IPv6 is dropped by the stack *)
  else
    let ip = Cstruct.shift frame ethernet in
    if Cstruct.length ip < 20 then Drop "IPv4 header truncated"
    else
      let vihl = Cstruct.get_uint8 ip 0 in
      let ihl = (vihl land 0x0f) * 4 and len = Cstruct.BE.get_uint16 ip 2 in
      if vihl lsr 4 <> 4 || ihl < 20 || len < ihl || len > Cstruct.length ip then Drop "IPv4 header malformed"
      else if Tcpip_checksum.ones_complement (Cstruct.sub ip 0 ihl) <> 0 then Drop "IPv4 header checksum wrong"
      else if Cstruct.BE.get_uint16 ip 6 land 0x3fff <> 0 then Drop "IPv4 fragment"
      (* bound: one IPv4 packet, len at most 65,535 (checked above against the frame); replaces the frame *)
      else if Cstruct.length ip - len > slack then Pass (Cstruct.sub_copy frame 0 (ethernet + len))
      else Pass frame

(* For the one log line about the first frame longer than the link: what it
   carries. mirage-net-xen 2.1.9 passes no gso_size up, so the number of
   segments is estimated from our MSS. *)
let describe ~mtu frame =
  let n = Cstruct.length frame in
  if n < ethernet + 20 || Cstruct.BE.get_uint16 frame 12 <> 0x0800 then Printf.sprintf "%d bytes, not IPv4" n
  else
    let ip = Cstruct.shift frame ethernet in
    let ihl = (Cstruct.get_uint8 ip 0 land 0x0f) * 4 and len = Cstruct.BE.get_uint16 ip 2 in
    if Cstruct.get_uint8 ip 9 <> 6 || Cstruct.length ip < ihl + 20 then Printf.sprintf "%d bytes, IPv4 length %d, not TCP" n len
    else
      let thl = (Cstruct.get_uint8 ip (ihl + 12) lsr 4) * 4 in
      let payload = len - ihl - thl and mss = mtu - 40 in
      Printf.sprintf "%d bytes, IPv4 length %d, TCP payload %d (%d segments of our %d-byte MSS; gso_size not passed up by mirage-net-xen 2.1.9)"
        n len payload ((payload + mss - 1) / max 1 mss) mss
