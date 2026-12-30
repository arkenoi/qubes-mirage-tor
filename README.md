# qubes-mirage-tor (prototype)

A Tor client written in OCaml, packaged as a MirageOS unikernel that runs as
a Qubes **netvm**. It is meant to replace liteqube's `core-tor` (a 256 MB
Debian qube running C tor) as the netvm of torified qubes:

    torified AppVMs -> core-tor-u (this) -> fw-net -> sys-net

Each qube attached to it directly gets its own circuits. Qubes that may
share circuits can go through a firewall in front of it (`fw-tor`); see
[Isolation](#isolation-each-qube-or-a-shared-firewall) for what that trades.

> **EXPERIMENTAL. Do not rely on it for anonymity.** It is a from-scratch
> client that no one has reviewed. Its traffic is distinguishable from C tor's
> (see [Fingerprinting](#what-it-does-not-do--fingerprinting)). It is fit for
> testing the integration, not for protecting anyone.

## Status (2026-12-29: `qtb.SocksMux` and a control port for browsers, merged into the hardened branch)

| what | state |
|---|---|
| Tor client library (`tor/`) | works against the live network (evidence below) |
| client side of the unikernel (`unikernel/term.ml`: TCP termination, DNS, SOCKS, splice) | tested on unix by `unix/termtest.ml`, including against the live network |
| the same Tor client in a solo5 unikernel (`unikernel-virtio/`, QEMU) | boots, bootstraps, serves SOCKS, passes `IsTor:true`; used for the memory measurements; rebuilt and rerun after the audit fixes (bulk microdescriptors, 8 MB download, consensus refresh) |
| Xen/Qubes unikernel (`unikernel/`, `dist/qubes-tor.xen`) | boots on Xen 4.17 in an emulator (QEMU without KVM) with R4.3's qrexec and qubesdb, and answers `qtb.SocksMux` there; runs as `core-tor-u` on one real Qubes R4.3 system with live Tor, for Whonix and for Tor Browser through `qtb.SocksMux`, onion sites included |
| liteqube integration (`liteqube/lq-mirage-tor.sh`, branch `feat/mirage-tor`) | written and syntax-checked (`bash -n`); **never run in dom0** |
| clock measurement (`tor/timesync.ml`, `torcat time`) | works against the live network (see [Clock](#clock)); measures only, nothing sets or serves time yet; not in the Xen image |
| security audit (2026-12-14) | 52 findings, including one critical; fixed on branch `fix/mythos-audit`; a recheck found 37 more and 19 of the 40 earlier issues only partly fixed: fixed on branch `fix/mythos-recheck`; an independent review of that round found 9 more, fixed there too; see [Audit](#audit-2026-12-14) |
| TCP stack | mirage-tcpip 9.0.1 with a patch (`patches/`): its waits never ended when a connection died, and some of its queues were unbounded (see [Audit](#audit-2026-12-14)) |
| per-qube limits, Whonix's SOCKS ports (2026-12-15, branch `feat/per-qube-isolation`) | tested on unix (`unix/regress`: each new check fails without the change); an audit of the change found 2 medium and 5 lower issues, fixed in `637c1de` and checked the same way |
| GSO on the uplink (2026-12-17, branch `feat/gso`): mirage-net-xen 2.1.9 with a patch, the TCP stack bounded for 64 KB segments and ordering sequence numbers modulo 2^32 | the stack tested on unix (`unix/regress`, `gso_*`, `wrap_*`); the netfront patch's slot reading tested off-tree, its netif.ml part only compiled; the image builds and links; **never booted**: the netfront and the checksum handling need a Xen test behind fw-net and behind a Linux netvm (see [GSO](#gso-aggregated-frames-on-the-uplink)) |
| memory budget (2026-12-17, branch `feat/mem-bound`): GC pacing and every data bound from the domain's memory, gates on frames in flight, no timer per cell, a larger uplink window, a `[mem]` line | after the out-of-memory crash on Xen (see [Memory](#memory)); the QEMU load that killed a 96 MB VM three times in three runs now leaves it more than half free; 20 new checks in `unix/regress`: the first round's 10 (`mem_*`) each failing on `96c8196`, as their commit (`6a43d04`) says (`unix/regress/memshim_96c8196.ml.in`), the second round's 9 (`cwnd_pin`, `stack_budget`, `half_open`, `listeners`, `gate_leak`, `gate_share`, `gate_batch`, `mem_latch`, `client_bounds`) each failing with its fix turned off, as its commit (`866292a`) says, and `refresh_304_streams`, which checks behaviour kept; **the image is not booted yet** |
| SOCKS `RESOLVE` / `RESOLVE_PTR` as C tor, and a FIN after every SOCKS error reply (2026-12-17, branch `feat/socks-resolve`) | tested on unix (`unix/regress`: 4 new checks, each failing at `96c8196`; `termtest`, offline and live), and with the Fedora package of torsocks 2.4.0 through `termtest bridge`; not booted on Xen |
| control port for Whonix workstations (2026-12-17, branch `feat/control-port`): onion-grater's Whonix profile at 9051, NEWNYM per client | tested on unix (`unix/controltest`: 114 checks with a fuzzer, and a model of onion-grater + C tor, 1,000,000 inputs, the same bytes; `unix/regress`: 16 new checks, the first 13 each failing at `a18016d`; the 3 from its review each shown failing against the commit before its fix, `180bea2` (`control_inflight`, `newnym_drop_race`) or `5fc7328` (`control_shared`); `termtest`), and with emulations of stem's helpers, sdwdate's pre-script and Tor Browser 15 and 16 through `termtest bridge`, offline and live; not booted on Xen, never tried with a real workstation (see [Control port](#control-port-whonix-workstations)) |
| onion services v3, client side (2026-12-16, branch `feat/onion-client`) | works against the live network from the unix harness (see [Onion services](#onion-services)); cross-checked against C tor's source and unit tests; since 2026-12-17 a descriptor is decoded as C tor's client decodes it (certificates, token tables, link specifiers, size cap); 388 offline checks (`unix/hstest`); **unaudited**, not yet in a released image |
| onion-service proof of work v1, client side (2026-12-17, branch `feat/onion-pow`) | BLAKE2b, HashX, Equi-X and C tor's client policy in OCaml, byte-exact on every applicable C tor and Arti test vector (`unix/powtest`, 265 checks); solves accepted by two live PoW services (see [Proof of work](#proof-of-work-onion-services)); bounded where C is not; **unaudited, never run on Xen**, not in any image |
| the four together (2026-12-17, branch `feat/integrated`: `feat/mem-bound` with `feat/socks-resolve`, `feat/onion-pow` and `feat/control-port` merged) | every unix suite passes (`unix/regress` 139, `hstest` 388, `powtest` 265, `controltest` 114, `termtest` offline and live, `timetest`, `doctest`); what the merged branches hold or wait for put under the memory budget, 3 new checks each failing before its fix (see [The merged branches under the budget](#the-merged-branches-under-the-budget-2026-12-17-branch-featintegrated)); throughput as `feat/mem-bound`'s; the Xen image builds and links (15.2 MB); **never booted** |
| the memory budget's open issues, on the four together (2026-12-17, branch `feat/integrated`) | 7 new `unix/regress` checks: `gate_latch`, `retire_inflight`, `half_open_three`, `ack_flood` and `cwnd_rule` each failing on the commit before its fix, `tcp_keepalive` showing keep-alive unchanged and `stall_note` a debug line; `mem_latch` rewritten, failing before its fix; every unix suite passes (`unix/regress` 146, `hstest` 388, `powtest` 265, `controltest` 114, `termtest` offline and live, `timetest`, `doctest`); throughput as before, uploads ramp faster; the Xen image builds and links (15.2 MB); **never booted** (see [The memory budget's open issues](#the-memory-budgets-open-issues-fixed-2026-12-17-branch-featintegrated)) |
| the review of those fixes (2026-12-17, branch `feat/integrated`) | segments of at least 536 bytes whatever MSS a client gives, a reserve of Tor streams, circuit waits and pooled circuits for each attached client, a real fast-recovery case in `ack_flood`, comments and counts made true; 2 new `unix/regress` checks (`small_mss`, `stream_reserve`), each failing before its fix, and `ack_flood`'s new case failing with the patch's guard taken out; every unix suite passes (`unix/regress` 148, twice, `hstest` 388, `powtest` 265, `controltest` 114, `termtest` offline and live, `timetest`, `doctest`); throughput as before; the Xen image builds and links (15.2 MB); **never booted** (see [The review of the fixes](#the-review-of-the-fixes-2026-12-17-branch-featintegrated)) |
| the guard's microdescriptor at bootstrap (2026-12-17, branch `feat/integrated`) | the live failures "waiting for the guard's microdescriptor" found and fixed: the guard serves its own microdescriptor over a directory link checked by RSA identity (as C tor uses a directory guard without its descriptor), other sources in turn on a bounded schedule that never gives up, a status that says what it waits for; 2 new `unix/regress` checks (`guard_md_sources`, `guard_dir_link`), each failing at `660c9c7`; 80 live bootstraps with `torcat boot` (20 cold and 20 warm before, the same after): every one ready, warm ones no longer stall on a dead fallback; every unix suite passes (`unix/regress` 150, `hstest` 388, `powtest` 265, `controltest` 114, `termtest` offline, `timetest`, `doctest`); `termtest live` passed all 18 in 3 of 6 runs; the other 3 stopped at the transparent TLS step (`attempted to write to a closed flow`), as the binary from before the change did in 3 of 4 runs alongside them; the Xen image not rebuilt; **never booted** (see [The guard's microdescriptor at bootstrap](#the-guards-microdescriptor-at-bootstrap-2026-12-17-branch-featintegrated)) |
| a review of the release candidate (2026-12-18, branch `feat/integrated`) | a client that never acknowledges our reply and FIN no longer leaves connections in the stack that no bound counts (3,486 and 26 MB from two clients at the SYN rate, now at most the flow table, all counted); onion-service circuits idle after use make room at a cap instead of refusing new onion keys for 10 minutes; `termtest bridge` admits connections as the unikernel does (its unbounded flood was the harness's); 3 new `unix/regress` checks (`refuse_flood`, `linger_end`, `hs_room`), each failing at `71a6e4f`; every unix suite passes (`unix/regress` 153, twice, `hstest` 388, `powtest` 265, `controltest` 114, `termtest` offline 8, `timetest` 20, `doctest` 12); `termtest live`, 28 runs alternating with `71a6e4f`'s binary: all 18 in 19 (`71a6e4f`: 24), and with a fresh home each, 11 of 12 against 10 of 12; every failure, on both, at a TLS step to check.torproject.org:443 (in the one failure examined, the exit ended the stream with CONNRESET just after the ClientHello): no regression shown, none excluded; throughput as before; the Xen image not rebuilt; **never booted** (see [A review of the release candidate](#a-review-of-the-release-candidate-2026-12-18-branch-featintegrated)) |
| the growth audit's fixes and its enforcement (2026-12-18, branch `feat/hygiene`: `feat/hyg-a`, `-b` and `-c` merged into `feat/integrated`) | new patches for shared-memory-ring, xenstore, vchan, mirage-qubes, tls and asn1-combinators, more in the mirage-xen, mirage-net-xen and tcpip patches, and `tor/` and `unikernel/` fixes; each fix with a check that fails before it (`unix/regress` 181, twice; new `unix/libregress/xen`, 19, and `unix/libregress/tls`, 9, each failing in full on the old libraries); every growth site in the image's code with a bound note, checked by `dune runtest` and by `scripts/pack-tor.sh` before every Xen build; then no finite-field DHE to relays, netfronts that say they closed, uplink rebuilds with a deadline and a bounded backlog for client frames; the 96 MB worst case recomputed (62.5 MB, 71%); throughput as before; the Xen image builds and links (16.1 MB); **never booted** (see [Bounded growth](#bounded-growth-2026-12-18-branch-feathygiene)) |
| the release candidate with the growth audit (2026-12-18, branch `feat/integrated2`: `feat/hygiene` merged into `feat/integrated` at `e127245`) | the two sides joined where they meet: the guard's microdescriptor rounds with the byte-sized directory batches, one eviction for joined onion circuits (the 5 s grace now also when a join completes), and closing flows tracked until gone with their unacknowledged bytes counted once (at the merge they were counted twice and the stack budget was reached at half of it: `closing_bytes` failed, fixed in `9cc4316`); a `client-stack-lingering` field in the `[mem]` line; every unix suite passes (`unix/regress` 186, twice, `libregress/xen` 19, `libregress/tls` 9, `hstest` 388, `powtest` 265, `controltest` 114, `termtest` offline 8 and live, `timetest` 20, `doctest` 12, `dune runtest`); live bootstraps ready, cold and warm; the 96 MB worst case 62.6 MB, 71% (65.9 MB with the solver, 0.1 MB under the high level); throughput as `e127245`'s; the Xen image builds and links (16.2 MB); **never booted** (see [The release candidate with the growth audit](#the-release-candidate-with-the-growth-audit-2026-12-18-branch-featintegrated2)) |
| proof-of-work diagnostics and the test option `--pow-min-effort` (2026-12-18, branch `feat/pow-diag`, from `feat/integrated2`) | the HSDir line says whether a descriptor asks for proof of work (suggested effort, seed expiry), each onion connection says once what it solved at and why; `--pow-min-effort=N` (kernelopts, testing only) makes the unikernel solve for services with v1 parameters, and a value that is not a number is ignored with a warning; `lq-mirage-tor.sh pin-guard` keeps it, and now passes its value to qvm-prefs after `--` (before, qvm-prefs refused `--guard=FP`); 4 new `unix/regress` checks and 1 `hstest` check, each failing with the change taken out; every unix suite passes; live against the Whonix forum and securedrop.org at efforts 20 to 800, all HTTP 200; **never booted** (see [Diagnostics](#diagnostics-and-the-test-option-pow-min-effort-2026-12-18-branch-featpow-diag)) |
| memory peaks, kept pools, notices (2026-12-20, branch `feat/mem-peaks`, from `feat/pow-diag`) | the consensus parsed as it arrives (the refresh's large blocks 12.1 -> 6.8 MB under the unix heavy load, the heap's high-water mark 26.2 -> 19.5 MB); the proof-of-work context 3.4 -> 2.2 MB, dropped after a solve, kept apart from directory work; a compaction when OCaml's kept pools (the runtime's counts) pass 8 MB, at most every 30 minutes; malloc's footprint and the kept pools in the `[mem]` line; a `[net]` line; dom0 notices for memory trouble and for the compaction (through liteqube's `liteqube.Error` and `liteqube.Message`); the netvm rebuild's EACCES lines at info; dom0's dnf proxy moved by `switch` and `rollback`; `--pow-min-effort` bare or twice no longer stops the boot; every unix suite passes (`unix/regress` 201, twice on the final code (seven passes in all: on a loaded machine three each had one timing check fail, `pow_dir` (since made to wait for the solve), `tcp_keepalive`, `closing_bytes`, the last two passing alone, here and at `c1fb1a3`), `libregress/xen` 20, `libregress/tls` 9, `hstest` 389, `powtest` 266, `controltest` 114, `termtest` offline 8 and live (one run of two failing at a TLS step to check.torproject.org, as on earlier commits), `timetest` 20, `doctest` 14, `dune runtest`; torcat cold and warm); throughput as `c1fb1a3`'s; the Xen image builds and links (16.3 MB); **never booted** (see [Memory peaks](#memory-peaks-2026-12-20-branch-featmem-peaks)) |
| receiving aggregated frames, checked and measured (2026-12-22, branch `perf/rx-gso`, from `feat/mem-peaks`) | what was there: the netfront has taken fw-net's 64 KB frames since `feat/gso`; now its receive path is driven in `unix/libregress/xen` (6 new checks; `netfront_rx_oversize`, and a form of `netfront_rx_forms`, fail before the fix), and a frame longer than an IPv4 packet is dropped before it is assembled (a netvm could make it assemble 1 MB); per MB, 64 KB frames take 43 times fewer frames and events and 6.8 times fewer words in the netfront than 1514-byte ones; the worst case unchanged by it (62.5 MB, 71%); sending aggregated frames, on our side, **off by default** (`--uplink-tx-gso=on`; without it the uplink writes byte for byte what it wrote before): to a backend that writes `feature-gso-tcpv4` (a Linux netvm; fw-net only where told to) the netfront sends TCPv4 frames of up to 65,535 bytes, each one longer than the link with a GSO descriptor, in 17 slots at most, the ring skips the NULL response for the descriptor's slot, and the uplink's TCP stack makes segments of a whole number of MSS while the connection's MSS is the link's and sends what one loses again in slow start, an MSS a segment; about 7 times fewer segments a MB on a simulated upload, the rate unchanged; the worst case 62.8 MB (71%; the transmit pages' 192 KB, made only with the option on, and about 110 bytes more a connection); `unix/regress` 213 (8 new), `libregress/xen` 34 (8 new for sending, all but the one that shows the option's off failing before; `netfront_rx_oversize` now bounds what the netfront allocates), `libregress/uplink` 5 (new: the image's own uplink code, aggregated frames both ways), `doctest` 14, `dune runtest`; the Xen image builds and links; **never booted**, and the sending path has never met a real netback (see [Sending aggregated frames](#sending-aggregated-frames-2026-12-22-branch-perfrx-gso)) |
| `qtb.SocksMux`, control port (2026-12-29, branch `feat/socks-mux-control`) | tested on unix on a mock Tor network: 21 checks in `unix/regress` (one of them random frames), qtb's real client (`unix/muxtest.py`), and Tor Browser 16.0.4 in gvpool's sandbox (circuit display, new circuit, New Identity); on emulated Xen the call itself; **not with the live network** |

Test images (not releases) of branch `feat/onion-gso`, which merges
`feat/onion-client` into `feat/gso`, are built from its head: the onion
client on the GSO uplink (mirage-net-xen 2.1.9 and mirage-tcpip 9.0.1,
both patched, mirage-xen 9.0.1). As on `feat/gso`, their hashes go with
the build, not into this file. The merged image is untested on Xen:
never booted. Do not boot the first `feat/gso` image, `41b6c597…`
(`ddbdb7a`): its netfront lost receive pages for good on an error status
from the netvm, and its stack kept old segments without limit once a
connection's sequence numbers passed 2^31.

Release v0.2.0 is the Xen image `unikernel/dist/qubes-tor.xen`, 15.2 MB
on disk (with debug info), built from `637c1de` with the patched
mirage-tcpip, sha256
`f76c36516aea00773c4790f98bd10e18e837352f28ef8b6b0966d923b5fdbe1c`. Later
commits change the image's sources (onion services, GSO, the SOCKS
changes, `qtb.SocksMux`), so an image built from any of them is a different one. The
previous image, release v0.1.0 (`82ff8c67…`, built
from `0c180ca`), has every limit as a total over all qubes and SOCKS on
9050 only.
Do not boot the earlier images: `5bd3aedb…` (`4cb2acd`) has what the
independent review of round 2 found, `4661c700…` (branch
`fix/mythos-audit`) the latches the recheck found, and `27ee5e56…`
predates the first audit's fixes. For comparison, the qubes-mirage-firewall 0.9.5 build is
4.4 MB.

## What it does

**For downstream qubes** (`unikernel/clients.ml`, `unikernel/term.ml`), it is the
netvm of the torified qubes:

- **TCP to any address and port** is terminated locally. A mirage-tcpip stack
  runs over a fake IP layer that answers as whatever address the client dialled.
  Each connection becomes a Tor stream (`RELAY_BEGIN host:port`).
  - Streams are isolated per (client IP, destination port), like liteqube's
    `TransPort ... IsolateClientAddr IsolateDestPort`.
  - A qube attached directly is a client of its own, so its streams never
    share a circuit with another qube's. Qubes behind a firewall (`fw-tor`)
    arrive with the firewall's address, so among them isolation is per
    destination port only. See
    [Isolation](#isolation-each-qube-or-a-shared-firewall).
  - Destinations that are private, loopback, link-local, CGNAT, multicast,
    reserved or documentation addresses are refused locally and never sent to
    an exit (C tor's default `ClientRejectInternalAddresses`). One check runs
    on the final host of every path (dialled address, name that DNS mapped,
    SOCKS host): internal IPv4 and IPv6 ranges, IPv4 inside IPv6 (mapped,
    compatible, SIIT, NAT64, 6to4), local-use NAT64 (`64:ff9b:1::/48`) and
    Teredo outright, numeric spellings other than a plain dotted quad
    (`127.1`, `0x7f.0.0.1`, `2130706433`), `localhost`,
    `localhost.localdomain`, `local` and `*.local` (mDNS and LAN names, which
    C tor refuses too), `.exit` names, and `.virtual` names (C tor's own
    virtual names, which it never sends to an exit and refuses unless it
    mapped them; we map none).
- **DNS (UDP/53) to the Qubes DNS addresses** is answered locally, never forwarded.
  - A records map the name to a virtual address in `10.192.0.0/10`, like
    `VirtualAddrNetwork` + `AutomapHostsOnResolve`. The exit receives the
    hostname in `RELAY_BEGIN`.
  - Mappings are per client, drawn at random as C tor does, and at most
    8192. A full table evicts its least recently used entry, one per new
    name, and only one unused for longer than the answers' TTL (60 s); new
    names are limited to 20 a second (burst 300) per client address; past
    either limit the answer is SERVFAIL. A name asked for again is always
    answered, but counts as used only within that rate, so one client
    cannot keep the whole table in use. An evicted address is not handed
    out again for 10 minutes, so a client that still has it cached is
    refused rather than sent to another name. Qubes behind a firewall
    arrive with its address, so they share mappings. Every client's
    mappings are in the one table: a qube can learn that its own oldest
    name was evicted, which tells it that some client asked for new names.
  - Names must be letters, digits, `-` and `_`; anything else (NUL, `:`)
    gets NXDOMAIN. AAAA gets NODATA. A v3 `.onion` name is mapped like any
    name and the connection goes to the onion service; any other `.onion`
    name (v2, a bad checksum) gets NXDOMAIN.
  - A question costs a few microseconds, whatever is in the packet
    (`regress dns_cost`): only its header and its question are read, not by
    the `dns` library, which took 3 ms for a name of 127 labels or a packet
    of records. The key of an onion name is checked (over 1 ms) when a
    connection to the name begins a new join with the service, once, and
    those are limited (below): a name with the right checksum and a key that
    is none has an address, and its connections are refused.
- **SOCKS5** supports CONNECT with domain, IPv4 or IPv6 addresses, Tor's
  `RESOLVE` (0xF0) and `RESOLVE_PTR` (0xF1), and user/password isolation
  (`IsolateSOCKSAuth`). It answers on the ports liteqube's `core-tor`
  serves (`unikernel/socks.ml`), at its own address and at Whonix's
  gateway address `10.152.152.10`:
  - 9050, for liteqube's existing users: the dom0 `dnf` proxy and Tor
    Browser in an AppVM;
  - Whonix's 59 per-application ports (9100 to 9189), with their torrc
    flags: `IsolateDestAddr`, `IsolateDestPort`, `IPv6Traffic` and
    `PreferIPv6`, and `KeepAliveIsolateSOCKSAuth` on 9150, Tor Browser's
    port. As in C tor, the BEGIN cell says IPv6 is fine (and preferred)
    only to an exit whose IPv6 policy (`p6`) allows the port.

  An HTTP request on a SOCKS port gets C tor's 501 reply (Whonix's uwt
  wrappers probe for it).

  `RESOLVE` and `RESOLVE_PTR` behave as in C tor's client
  (`proto_socks.c`, `connection_ap_handshake_rewrite_and_attach`,
  `connection_ap_handshake_socks_resolved`, `relay.c`'s
  `resolved_cell_parse`). torsocks uses them for every host name (Whonix's
  uwtwrapper runs git, wget, ssh and others under it) and fails the lookup
  on anything but success:
  - the request is parsed and judged as C tor's `proto_socks.c` does: an
    unknown command, a reserved octet that is not 0, an unknown address
    type, or a malformed name gets `05 01`; BIND and UDP ASSOCIATE get
    `05 07` once the whole request is in; `RESOLVE_PTR` of anything but
    an IP address gets `05 08`. IP addresses are read as C's
    `tor_inet_pton` and `tor_inet_aton` read them (`lib/net/inaddr.c`):
    `00001::` is no address, `::ffff:01.2.3.4` is `::ffff:1.2.3.4`,
    `01.2.3.4` is a host name;
  - an IP literal is answered with itself, without an exit; any other name
    goes in `RELAY_RESOLVE` to an exit, on a circuit of the key the same
    request would have as a CONNECT (the port's isolation, with the
    address and DST.PORT as sent, so torsocks' lookup and its following
    CONNECT share a circuit), and holds a stream slot like a stream;
    `RESOLVE_PTR` asks for the `in-addr.arpa` or `ip6.arpa` name;
  - the answer: `05 00 00 01` + IPv4 + `00 00`, `05 00 00 04` + IPv6 +
    `00 00`, or for `RESOLVE_PTR` `05 00 00 03` + length + name + `00 00`.
    A client that goes away while its lookup waits (its end of file, a
    reset, its connection going) ends the lookup, which gives its stream
    slot back at once, as C tor's `connection_edge_reached_eof` closes such
    a connection; what it sends after its request is never read.
    Internal addresses are dropped from answers
    (`ClientDNSRejectInternalAddresses`); the first IPv4 answer goes back,
    an IPv6 one only when there is none, the other way round on 9150
    (`PreferIPv6`). The TTL is not sent (SOCKS has no field for it);
  - every failure, whether the exit's error, no usable answer, a malformed
    `RESOLVED`, no answer within C tor's `SocksTimeout` (120 s; an exit
    silent for 10 s, 15 s from the third try, is replaced, and an `END` is
    retried as C does), or a name refused without asking an exit (`.exit`,
    an unmapped `.virtual` name or virtual address, a reverse lookup of an
    internal address, as in C; and the refusals listed below, which C does
    not make here), gets C tor's `05 04 00 00 00 00 00 00 00 00` (the
    address type is 0 there too). What a qube looks up, and where a
    connection of it that failed was to go, is logged at debug level only:
    the console's log has the qube's address, the port and the reason
    (check `log_names`), and of an onion service's failure not which
    directories and introduction points were asked, for these tell the
    service to who knows its address (C tor scrubs them, too). What each
    of them said is there in the Tor client's own lines, without its name
    and without the qube's; the names are at debug.
  - Differences:
    - a `.onion` name is answered with the client's own virtual IPv4
      address from `10.192.0.0/10` (the DNS responder's map, which a SOCKS
      CONNECT maps back), where C tor, with `PreferIPv6Automap` on by
      default, answers with one from `FE80::/10`;
    - on 9050 the BEGIN cell still does not say that IPv6 is fine, while C
      tor turns `IPv6Traffic` on for every SOCKS port since 0.3.0 (a
      `RESOLVE` there does take IPv6 answers, as in C);
    - names the host gate refuses (`localhost`, `*.local`, numeric
      spellings such as `127.1`, names that are not clean host names) get
      `05 04` here without asking anyone; C sends them to an exit in
      `RELAY_RESOLVE` (`address_is_invalid_destination` refuses only odd
      characters, and `tor_addr_hostname_is_local` is checked for CONNECT
      only), so the client sees the same failure only if the exit fails
      them too;
    - while Tor is not ready, a `RESOLVE` gets `05 04` at once; C holds it,
      waiting for a circuit, for up to `SocksTimeout` (120 s);
    - after a `RESOLVE` that failed on a circuit we bar only that
      circuit, and only for resolves. C does more, by cause: after a
      timeout or an `END` RESOLVEFAILED, MISC or NOROUTE it marks the
      circuit unusable for every new stream
      (`mark_circuit_unusable_for_new_conns`); after HIBERNATING or
      RESOURCELIMIT it treats the exit as rejecting everything
      (`policies_set_node_exitpolicy_to_reject_all`); after EXITPOLICY
      it calls `adjust_exit_policy_from_exitpolicy_failure`. C also counts
      the `MAX_RESOLVE_FAILURES` (3) per address across requests
      (`client_dns_incr_failures`); we count them per request;
    - no adaptive circuit build timeout: each hop of a build may take
      60 s, where C learns a timeout from the builds it has seen and
      abandons a slow build within seconds. This affects every stream,
      not only resolves (see "What it does not do"): a `RESOLVE` that
      needs a new circuit (torsocks' `IsolatePID` gives every process its
      own) can spend the whole 120 s on two slow hops and get `05 04`
      before it is sent;
    - CONNECT does not apply `string_is_valid_dest`: a CONNECT to a name
      such as `_x.example` is sent on, where C answers `05 01`;
    - SOCKS4 and SOCKS4a are not served (a first octet of 4 is reset),
      and C's re-dispatch on the
      version byte of a request after the method negotiation (1, 4, or an
      HTTP method's first letter, which C answers with its 501 page) is
      not done: such a request gets `05 01`;
    - in the user/password sub-negotiation, C refuses a version byte other
      than 1 and a username starting with `<torS0X>` other than
      `<torS0X>0` (SOCKS extended parameters); we check neither, and take
      the username as part of the isolation key.

  Every SOCKS error reply (`05 01`, `05 07`, `05 08`, `05 FF`, a failed
  lookup) is sent whole and followed by a FIN, as C tor's
  `connection_mark_and_flush` does; so is every lookup's answer. An empty
  method list gets no reply, then a FIN, as in C; a connection with an
  unknown first octet, or a handshake that stalls, is still reset (C
  closes those with a FIN too).

  As in C tor, streams from different ports never share a circuit. Not
  served: Whonix's 40 HTTP CONNECT ports (`HTTPTunnelPort`). The control
  port is: see [Control port](#control-port-whonix-workstations). A v3
  `.onion` host goes to its onion service, never to an exit; other
  `.onion` hosts are refused. At `10.152.152.10` a port that is neither a
  SOCKS port nor 9051 is refused like any private address.
- **`qtb.SocksMux`** (`unikernel/mux.ml`) is a qrexec service for browsers in
  qubes without a network: one call carries up to 256 SOCKS connections, each
  with flow control of its own. It is the service of qtb's `qtb-muxd`, so
  qtb's launcher and gvpool can use this qube in place of `sys-whonix`. dom0's
  policy says who may call.
  - Every call is a client of its own: two calls never share a circuit, not
    even from one qube. In gvpool that means one browser window, one call.
    When the call ends, its circuits are closed. What is remembered of the
    onion services it visited (descriptors, fetches under way, the HSDirs
    asked, introduction points that failed) is its own as well, and is
    forgotten then.
  - The limits below count all calls of a qube as one client, but for new
    onion-service joins, which each call has a limit of its own for. Its
    streams count as open connections, not as Tor streams, and not in the
    limit on new connections a second: a browser opens many at once. A call
    has at most 256 open. 64 calls, 32 per qube.
  - Uploads that Tor does not take yet are held up to 2 MB per qube, then
    its calls that hold more than 8 KB of that are not read until some of
    it is gone; after 30 s without progress the largest stream of such a
    call is reset. A call that holds 8 KB or less is always read, so what
    one browser uploads neither stops another nor costs it a stream
    (`regress mux_stall`).
  - After each read of a call everything else gets a turn, so a caller that
    never stops sending cannot keep the only thread (`regress mux_yields`).
  - All that calls hold, both ways, is inside the budget the clients'
    connections have in the TCP stack (5.5 MB at 96 MB): past it, streams
    of the qube that holds most are reset; downloads on their way to
    callers have an eighth of it together. While memory is critical, calls
    get no new connections, as attached qubes do not.
  - A connection that comes before Tor is ready waits for it, 2 minutes at
    most: the call can be what starts this qube.
  - Port flags are those of 9150, Tor Browser's port.
- **Control port for browsers** (`unikernel/browserctl.ml`): the part of C tor's
  that Tor Browser and sdwdate use. A connection inside `qtb.SocksMux` that begins with
  a letter instead of a SOCKS version is one. On TCP port 9051
  attached qubes get Whonix's (see [Control port](#control-port-whonix-workstations)),
  and this one in its place only with `--control-port` in the kernelopts:
  qubes behind one firewall are one client here and would see each other's
  sites.
  - Commands: `PROTOCOLINFO`, `AUTHENTICATE` (anything is accepted: what a
    client sees is its own), `SETEVENTS CIRC STREAM`, `SIGNAL NEWNYM`, `QUIT`,
    `GETCONF BRIDGE`, and `GETINFO` for `version`, `circuit-status`,
    `status/circuit-established`, `status/bootstrap-phase`,
    `consensus/valid-after`, `-fresh-until`, `-valid-until`, `ns/id/…` and
    `ip-to-country/…` (always unknown). Everything else is refused: no
    settings, no onion services, no other client's circuits.
  - The guard is not shown (`$000…0~guard`, address 0.0.0.0): it stays the
    same for months, so a disposable browser that knows it can be linked to
    the one before. Tor Browser shows "Unknown region (guard) 0.0.0.0".
  - `NEWNYM` is per client: its circuits take no new streams, and new ones are
    built; what is remembered of its onion services goes. Open streams go on.
    One per 10 s, as on Whonix's port: one within that time is deferred to its
    end, any more fold into that one.
- **Limits**, totals over all clients. Each client gets at most half of
  each, so one qube cannot take them all from the others (two together
  still can). A client is a qube attached directly, or a firewall with
  every qube behind it. A qube that comes later with the same address (Qubes
  hands out a deleted qube's address again) is a new client: it never gets
  the circuits of the one before. Without a share: the DNS name table (see
  above: one table, a rate per client) and the TCP stack's out-of-order
  total (below).
  - 20 new connections a second (burst 100), 10 (burst 50) per client, of
    attached qubes; streams of `qtb.SocksMux` calls are not limited in this
    way; no new ones of either while memory is short;
  - new joins with onion services: 32 at once and then 2 a minute for each
    call (a browser), four times that for all calls of one qube together;
    16 at once and then 2 a second for an attached client, which may be a
    gateway for many. Past that a connection that needs one is refused, before the service's
    key is checked. One that finds a circuit, or a join under way, is not
    counted (`regress onion_join_rate`, `onion_key_once`);
  - open connections: a share of the memory (512 in a 96 MB VM, 325 at
    64 MB; see [Memory](#memory)), half per client; a full table, or a
    client at its share, makes room by resetting a SOCKS handshake older
    than a second (the client's own, if it is at its share); control-port
    sessions count here too, and have caps of their own (32, 8 per
    client; see [Control port](#control-port-whonix-workstations));
  - 128 Tor streams, 64 per client, each counted from the connect until its
    user is done with it (closed, or read to its end), so a stream holding
    data for a reader still counts; a SOCKS `RESOLVE` takes one until it
    is answered;
  - onion-service proof of work: one solve at a time, at most 8
    connections waiting for the solver or solving, 4 per client, half of
    each kept for clients and calls that have none waiting, and none while
    memory is short (see [Proof of work](#proof-of-work-onion-services));
  - data queued in Tor streams for readers that do not take it: a share
    of the memory (7.3 MB in a 96 MB VM, 4.7 MB at 64 MB; see
    [Memory](#memory)); above that the streams whose readers waited
    longest are dropped (C tor's OOM handler does the same for cells),
    first those of a client that holds more than half;
  - 64 pooled circuits, 32 per client; 4 built at once, 2 per client, and
    a build waits at most 3 minutes for a slot; 32 waiting to be built, 16
    per client. A key whose circuits all carry streams is refused before
    anything is built, and so is a client whose circuits all do;
  - per connection: a 16 KB receive window, at most 11 out-of-order
    segments and a window's worth of their bytes (1024 segments and 2 MB
    in the stack, with no share per
    client: one qube can fill it, and then other qubes' out-of-order
    segments are dropped and sent again) and 32 batches waiting
    for a reader that stopped; every queued segment costs its payload plus
    256 bytes, and holds no more than that: each client segment is copied
    out of the frame it came in (a client can pad a frame to 64 KB around
    one byte). A segment is cut at the window's right edge. A client frame
    longer than 1514 bytes is dropped: we never offer GSO to clients.

  Every connection ends: a refusal at once (a reset; while Tor is not
  ready, connections are refused, not parked), a SOCKS handshake within
  10 s and each reply within 10 s more (a `RESOLVE` waits up to 120 s for
  its answer, C tor's `SocksTimeout`), a client that is gone through TCP
  (retransmission timeout, or keep-alive: 5 minutes idle, then 5 probes a
  minute apart, the first at 6 minutes, gone at 11), and a stream that is over (the exit's END, or the
  client's EOF) within 60 s of the client's last progress. A stream that
  is open is never timed out: a paused download stays. The limits that
  hold data in bytes, and the connection, half-open and name tables,
  follow the domain's memory (see [Memory](#memory)); the counts of
  streams, circuits, builds, solver waits and control sessions are fixed
  first guesses for a 96 MB VM, to tune after the first boot (each costs
  little, and the memory's worst case counts them at these numbers).
- **Everything else is dropped** (other UDP, ICMP, IPv6, IP fragments, spoofed
  source addresses). It fails closed.

**Upstream** (`unikernel/uplink.ml`): a static IPv4 stack on its netfront, with
all traffic sent via the netvm (`fw-net`). TLS comes from ocaml-tls.
mirage-net-xen's netfront never notices its backend going away, so a
netvm that restarted used to leave the uplink dead until the unikernel was
restarted (qubes-mirage-firewall still has this problem for a netvm that
restarts with the same IP). Here the uplink watches its vif's backend in
xenstore (a restarted netvm is a new domain, so a new backend path) and
QubesDB's `/qubes-gateway` and `/qubes-ip` (another netvm, or none); on a
change it aborts Tor's connections, takes the stack down, waits for the
next netvm and rebuilds it, and the Tor client drops its old links.
**Written by reading only: it needs a Xen test** (restart `fw-net`, and
change `core-tor-u`'s netvm, while it runs). The net-xen patch gives the
old netfront's grants, pages and event channel back on disconnect, and
makes no new netfront while the netvm still maps more than 256 KB of the
old ones' pages (see [Bounded growth](#bounded-growth-2026-12-18-branch-feathygiene)). The netfront accepts aggregated TCP frames of up to
64 KB (GSO, see [GSO](#gso-aggregated-frames-on-the-uplink)).

**Tor client** (`tor/`, about 7,500 lines in the image, a third of them
the onion-service client and its proof of work). Nothing uses C tor's code or a C crypto
library beyond mirage-crypto.

| module | what it does |
|---|---|
| `wire`, `cell` | cell encode and decode for link protocol 4/5; relay cells |
| `crypto` | relay crypto: AES-128-CTR plus running SHA-1 digests. Also CREATE_FAST/KDF-TOR, ntor (curve25519), Tor's raw PKCS#1 RSA, and Ed25519 |
| `certs` | the CERTS cell chain (types 4, 5, 2, 7, including the RSA→Ed25519 crosscert), bound to the TLS certificate. Every signature, date and length as C tor checks them, with its allowance for clocks on the RSA certificate (ended up to 2 days ago, or beginning in up to 30). TLS certificates themselves are not checked; Tor authenticates relays through this chain |
| `netdoc` | microdesc consensus with signature quorum (≥5 of 9 authorities, certificates matched by signing key), content read only from the signed span, and nothing of the body parsed before the signatures are good; authority key certificates (one pass, at most 16); microdescriptors parsed only when their digest is one we asked for (family and family-ids); exit-policy summaries |
| `channel` | TLS link; VERSIONS, CERTS, AUTH_CHALLENGE (not answered), NETINFO handshake (30 s), a malformed cell of it refused where C tor refuses it (`link_certs`, `link_handshake` in regress); a cell write that does not complete in 60 s tears the link down; circuit ID allocation; demultiplexing |
| `circuit` | CREATE2 (ntor) and EXTEND2 in RELAY_EARLY; streams; SENDME v1 required (authenticated, from the last hop; the consensus sets `sendme_accept_min_version=1`); BEGIN, BEGIN_DIR, RESOLVE; every END we send says MISC, as C tor's client (`connection_edge_end`) |
| `hs`, `keccak` | onion services v3, client side: addresses, blinding, descriptors, hs-ntor, introduction and rendezvous (see [Onion services](#onion-services)) |
| `blake2b`, `siphash`, `hashx`, `equix`, `hs_pow` | onion-service proof of work v1, the client's side (see [Proof of work](#proof-of-work-onion-services)) |
| `membudget` | the unikernels' memory budget: every bound in bytes from the arena, the GC's pacing, levels and what they shed, gates on frames in flight, the `[mem]` line (see [Memory](#memory)) |
| `client` | bootstrap from fallback directories; consensus refresh (newer only, with backoff) from a random cache over three hops, and once ours is out of date also from the guard and then a fallback, when the one asked has nothing newer; all microdescriptors fetched in bulk before paths are chosen, no circuits below 60% of usable paths, and every missing one requested again from random caches over three hops; guard choice, re-resolved with every consensus, replaced when unreachable (see Guards); bandwidth-weighted path selection (distinct /16, mutual family, exit policy); a circuit pool keyed by isolation key with 10-minute dirtiness and the limits above, builds bounded to 180 s; a janitor that destroys idle expired circuits, probes the guard and fetches missing microdescriptors |

## GSO: aggregated frames on the uplink

**Why.** `fw-net` (the mirage firewall, on a mirage-net-xen 2.1.8 with
GSO) takes aggregated TCP from `core-net` (Linux GRO) and hands it on in
frames of up to 64 KB. v0.2.0 (mirage-net-xen 2.1.6) did not advertise
`feature-gso-tcpv4`, and for such a frontend fw-net wrote empty frames:
core-tor-u's bulk downloads never arrived (`[ipv4] error buffer sent to
IPv4 parser had size < 20` at TCP backoff intervals, `fallback directory
failed: Timeout`). The fix is ours, not the firewall's.

**The library.** mirage-net-xen **2.1.9** (2026-10-28), the release
tarball (`config.ml` pins it, and mirage-xen 9.0.1, which it needs for
grant copies; the lock, `unikernel/mirage/qubes-tor-xen.opam.locked`,
records both with the sha256/sha512 that opam-repository publishes), with
`patches/mirage-net-xen-2.1.9.patch` (`scripts/patch-netxen.sh`,
which `Makefile.user` runs before every build). Its
netfront advertises `feature-sg` and `feature-gso-tcpv4`, posts 256 receive
pages, reads the extra-info slot that follows the first response of an
aggregated frame (`NETRXF_extra_info`, GSO type and size) and assembles
the frame from its slots (`NETRXF_more_data`); the page behind the
extra-info slot is returned by ring position. That is what both peers
write:
- fw-net's backend (2.1.8 + 4 backend commits): first response
  `extra_info|more_data`, then the GSO descriptor (`gso_size` = MTU less
  the frame's own IPv4 and TCP headers), then one response per 4 KB
  page; no checksum flags. Its NAT recomputes every TCP checksum (a
  later fw-net updates it instead: see [Receiving aggregated frames](#receiving-aggregated-frames-checked-and-measured-2026-12-22-branch-perfrx-gso)).
- a Linux netback (`drivers/net/xen-netback/rx.c`): the same layout, a
  GSO descriptor only for a frontend with `feature-gso-tcpv4`, slots
  filled to 4 KB, and `NETRXF_csum_blank|NETRXF_data_validated` for
  `CHECKSUM_PARTIAL` (GRO'd) segments, `NETRXF_data_validated` for
  verified ones. We do not write `feature-no-csum-offload`: Linux drops
  TSO from a device without checksum offload (`net/core/dev.c`), and
  there would be no GSO.

**The patch to 2.1.9** (receive side; for sending see [Sending
aggregated frames](#sending-aggregated-frames-2026-12-22-branch-perfrx-gso)). 2.1.9 read a response's status
unsigned: an error status (`NETIF_RSP_ERROR`, -1, which fw-net writes when
its copy fails; a negative `GNTST_*`, which Linux writes when its grant
copy into our page fails) became a size of up to 65,535 bytes. Assembling
that frame from 4 KB pages raised, and the catch in `rx_poll` swallowed it
with the frame's pages still out of the ring: up to 18 with GSO, for good.
Nothing ended `listen`, so the uplink was never rebuilt (2.1.6 let the
exception end `listen`, and the uplink came back); enough such frames and
the ring was dry and Tor timed out. Now the status is read signed, a slot
whose data leaves its page is an error (as in xen-netfront), and every page
and descriptor slot of a dropped frame goes back: of an error frame, of a
truncated one, of one that fails to assemble (the pages after the failing
fragment), and the failing page itself. The slot reading (`rX.ml`,
`assemble.ml`) was checked off-tree on ring slots as fw-net and Linux
write them, errors included; the `netif.ml` part was only compiled until
`unix/libregress/xen` drove it (2026-12-22, see [Receiving aggregated
frames, checked and measured](#receiving-aggregated-frames-checked-and-measured-2026-12-22-branch-perfrx-gso)).

**What the uplink does with a frame** (`unikernel/frames.ml`, tested by
`gso_frames`): drops one longer than an IPv4 packet (65,549 bytes; since
2026-12-22 the patched library drops such a frame before it assembles it,
`Netif.rx_oversize`; before, it assembled up to 1 MB, the whole ring,
first), verifies the IPv4 header
checksum (complete from both peers; mirage-tcpip checks none), and copies
an IPv4 packet out of a frame padded past it, so that a queued segment
does not pin the frame. It does **not** verify TCP checksums, and nothing
did before: mirage-tcpip 9.0.1 never does on input, and 2.1.9 passes no
receive flags up, so a Linux netvm's blank checksum (GRO) cannot be told
from a wrong one. Linux's netfront trusts the same flags (and treats any
GSO frame as `CHECKSUM_PARTIAL`). Nothing between the netvm and us can
corrupt a frame (a grant copy), the netvm could forge any checksum, and
everything on the uplink is TLS to a relay: a segment corrupted before
the netvm, one no NIC and no GRO checked, costs the TLS connection, not
its data. What we send carries complete checksums (2.1.9 marks it
`data_validated`).

**Logs.** Once per uplink: what both ends advertised (`uplink netfront:
mtu ..., we offer feature-sg=1 feature-gso-tcpv4=1
feature-no-csum-offload=-; backend ...`), and the first frame longer than
the link, with its IPv4 length and TCP payload (2.1.9 does not pass
`gso_size` up, so the line estimates segments from our MSS). The first
frame dropped for each reason; the counts when the uplink goes.

**Clients.** 2.1.9 merged the backend into `Netif` (`Netif.Make(...)
.make_backend`). It never offers clients GSO (`feature-gso-tcpv4=0` is
hard-coded) and we do not need it: we terminate their TCP and our stack
sends one MSS a segment. `feature-sg` stays on, so a client could still
send 64 KB in one frame: frames longer than 1514 bytes and TCP segments
longer than the link are dropped. Client checksums are not verified
either (as before): a Linux client sends its TCP with blank checksums,
and a client can make any checksum right. Two library changes needed
handling: 2.1.9's `listen` waits for each frame's callback (2.1.6 started
a thread per frame; one unread connection would have stalled all of a
client's, or the uplink), so each frame gets its thread again; and the
backend's MTU comes from the client's own xenstore directory, so the
client link is fixed at 1500 bytes and every write gives its size.

**The TCP stack with large segments** (`patches/mirage-tcpip-9.0.1.patch`,
`unix/regress` `gso_*`, 16,384, 32,768 and 65,495-byte segments, the
uplink's 256 KB window and the client side's 16 KB). mirage-tcpip checks
only a segment's first byte against the window, and the out-of-order caps
were counts. On b3a8bd6, a 64 KB segment into a 16 KB window was taken
whole; an unread connection held 191 KB of frames; 40 connections with 8
out-of-order 64 KB segments each held 20 MB (the 1024-segment cap allowed
64 MB); a retransmission aggregated with new data was dropped whole. Now a
segment is cut at the window's right edge and what we already have is cut
from its front (what is left is copied, so it no longer pins its frame),
and out-of-order data is charged in bytes, payload + 256: a window's
worth (plus overheads) per connection, 2 MB per stack, besides the counts.
The rest holds as it was: the receive buffer is charged per byte
(+256 per segment) against the window, 32 parked batches cannot exceed
the window once segments are cut at its edge, and the 8 MB budget, the
memory policy and the flow and stream limits count streams, cells and
connections, not segments.

**Sequence numbers past 2^31.** The out-of-order set, and the walk that
takes ready segments from it, ordered sequence numbers with a signed
comparison (mirage-tcpip's `Sequence.compare` is `Int32.compare`), while the
new caps asked "is it in the future" modulo 2^32. Once a connection's
receive sequence passed 0x7FFFFFFF (the peer picks its ISN, so it can get
there at once), an old segment counted as future data, passed no cap, and
stayed until the connection closed: a client could pin memory with 1400-byte
segments, a relay with 64 KB frames; and honest out-of-order data beyond
the crossing was dropped. b3a8bd6 had the same hole in its count caps. Now
both order modulo 2^32, and a segment wholly received before is not queued
(`wrap_client`, `wrap_uplink`, `wrap_honest`, each across 2^31, 2^32 and
neither; all three fail on the code before).

**Memory** (computed, not measured): the netfront's 256 receive pages
(1 MB, as in 2.1.6); each frame is assembled into one buffer of its size,
up to 64 KB (a longer one is dropped before it is assembled), held only
as long as the stack keeps its segments; per
uplink connection (one guard link, a few during bootstrap) at most about
a receive window (2.75 MB in a 96 MB VM since the memory budget; 256 KB
before), a window of parked batches and a window of out-of-order data;
out-of-order data per stack: the window and a quarter, at least 2 MB;
each client vif two scratch pages (8 KB) and its mapped rings. Frames
whose threads wait in the stack pass a gate with a budget in bytes (see
[Memory](#memory)). A Xen measurement is still to do.

### Receiving aggregated frames, checked and measured (2026-12-22, branch `perf/rx-gso`)

**What was there already.** Every image since `feat/gso` takes aggregated
frames from fw-net: the netfront writes `feature-sg` and
`feature-gso-tcpv4`, reads the GSO descriptor and assembles a frame from
its slots; mirage-tcpip takes segments longer than the MSS (the `gso_*`
checks); the gate on frames in flight charges each frame its length. fw-net
(qubes-mirage-firewall with its mirage-net-xen patches) hands a client
whose frontend writes `feature-gso-tcpv4` a frame of up to 65,549 bytes
whole (its backend's `max_frame_size`), with the netvm's `gso_size` in
the descriptor, and cuts segments only for a client without it
(`segment.ml`). Since its fast path no longer sums the payload
(`fast_path.ml`), it updates a full TCP checksum for what its NAT
rewrites (a wrong one stays wrong) and passes a blank one on blank only to
a peer that writes `feature-ipv6-csum-offload`, which we do not: for us it
completes it. So the TCP checksums we get from fw-net are complete, but
no longer recomputed (we verify none either way, see above). What was missing: any test of the netfront's receive path
itself (`netif.ml` was only compiled), and a bound on what it assembles.

**The fix** (`patches/mirage-net-xen-2.1.9.patch`). Nothing in the ring
protocol caps the slots of one received frame, and 2.1.9 allocated a
buffer of the frame's size and copied every slot into it before anything
looked at it: a netvm chaining the whole receive ring into one frame had
the netfront allocate and copy 1 MB, which `Frames.check` then dropped. A
frame longer than 65,549 bytes is now dropped before it is assembled, its
pages and descriptor slots back in the ring, as xen-netfront drops a
frame of more slots than it takes; `Netif.rx_oversize` counts them, with
a warning at 1, 10, 100, ... Honest backends fill each slot to its page
(Linux's `xenvif_rx_skb`, mirage-net-xen's `fragment_data`), so a 64 KB
frame takes 17 data slots and its descriptor.

**The checks** (`unix/libregress/xen`, the netvm played on the receive
ring as fw-net's backend and Linux's netback write it, pushing once a
frame is whole, as both do):

| check | what | before the fix (`b48a138`) |
|---|---|---|
| `netfront_gso_rx` | 1,800 frames of 60 to 65,549 bytes, both peers' flags: each handed up intact and in order, the 256 receive requests posted again, every grant ended, no warning | passes (the behaviour was there) |
| `netfront_gso_errors` | an error status in a data slot and in the first, a chain the netvm never ends: each dropped, every page back, the good frames between them handed up | passes |
| `netfront_rx_oversize` | frames of 64 and 255 slots between honest ones: neither handed up, `Netif.rx_oversize` counts both, and no buffer the netfront makes is longer than 65,549 bytes (`glue/alloc` counts its `Cstruct.create`, so a netfront that assembles such a frame and drops it after fails too) | **fails**: both handed up, the longest 1,044,480 bytes; passes after |
| `netfront_gso_wrap` | 14,000 frames in 147,000 slots: the 16-bit request ids pass 0xffff twice, the descriptor's page found by position | passes |
| `netfront_gro_replay` | the receive slots fw-net's netback wrote in its packet-path test (`data/fwnet-gro.cap`, from qubes-mirage-firewall's `test/unit/gro_replay.ml -out`) for the frames qubes-mirage-net's software GRO wrote to fw-net's uplink: 18 streams (bulk with and without GRO, path MSS 1380, segments of 600, 536 and 200 bytes, the last not merged, PSH boundaries, three connections, a retransmission, a segment out of order, no DF, a FIN, two SACK blocks, the longest packet), 266 frames, 42 aggregated, up to 65,549 bytes, each slot written as it was but for the id: each handed up whole and in order, every page and grant back; and, mirage-tcpip checking no TCP checksum on receive and the netfront nothing a descriptor says, both checked here: each frame's IPv4 and TCP checksums and length, and a descriptor on each frame longer than the link and on no other, its protocol TCPv4, its segment one that fits the link; each connection's bytes covering its stream | a new check of what was there |
| `netfront_rx_forms` | the forms of a frame the ring allows and the rows above never use, each with an ordinary frame behind it, then all in one batch: data from byte 2 of its page, and from a different byte in each slot; a descriptor after the second data slot, after the first and the last, two chained after the first; the longest frame taken, 65,549 bytes, and one a byte longer, dropped before it is assembled; data said to run past its page: each handed up whole, or dropped, every page and grant back | **fails** on the 65,550-byte frame, assembled and handed up; the other forms pass |

A netfront that takes every slot's data from the start of its page, reads
descriptors after the first slot only, stops at a chain's first one, or
takes a frame a byte longer than it should, fails `netfront_rx_forms` and
none of the others.

**What a MB costs the netfront** (`xenregress.exe bench netfront 512`,
pinned to one CPU, four runs, two before the fix and two after, on a
shared machine (the times are noisy, the counts exact); the netvm's writing is in the time, its own
allocation counted apart):

| frame (bytes) | frames | ring slots | grants made = ended | events to the netvm | OCaml words, the netfront's | ms |
|---|---|---|---|---|---|---|
| 1,514 | 692.6 | 692.6 | 692.6 | 692.6 | 559,700 (808 a frame) | 1.03-1.44 |
| 9,014 | 116.3 | 465.3 | 465.3 | 116.3 | 172,500 (1,483 a frame) | 0.43-0.60 |
| 32,768 | 32.0 | 288.0 | 288.0 | 32.0 | 89,200 (2,788 a frame) | 0.24-0.36 |
| 65,549 | 16.0 | 287.9 | 287.9 | 16.0 | 82,100 (5,135 a frame) | 0.22-0.40 |

Per MB, 64 KB frames take 43 times fewer frames, events and wake-ups than
1514-byte ones, 2.4 times fewer slots and grants (the descriptor costs a
slot a frame), 6.8 times fewer words and about a quarter of the time.
From the four rows: about 250 words a slot (the response's record, the
fragment, the grant's end and renewal under Lwt) and about 550 a frame.
With the fix every count is the same (an honest frame takes one
comparison more); alternated with the binary before it, pinned, 64 KB
frames took 0.30-0.49 ms a MB against 0.35-0.48 (medians 0.38 and 0.37,
five pairs), 1514-byte frames 1.33-1.40 against 1.20-1.65 (three pairs).

**What a MB costs the stack** (`regress bulk uplink 100 100 0 5`, the
relay simulated in the same process; `SEG=1448` is a netvm that does not
aggregate):

| frames | frames in | our segments out (ACKs) | CPU, ms | OCaml words | Mbit/s |
|---|---|---|---|---|---|
| 1,448-byte payload | 724.1 | 128.5 | 22.7 | 1,348,000 | 57.6 (the simulated relay, one timer a frame, is the limit) |
| 65,495-byte payload | 16.0 | 16.0 | 6.8 | 44,300 | 95.3 |

**Memory.** Nothing the budget counts changes: the gate, the windows and
the out-of-order caps are in bytes. What the netfront can be made to
allocate for one frame before the gate sees it falls from 1 MB to 64 KB.
`client_bounds` gives what it gave: 62.5 MB at 96 MB (71%), 64.7 MB
(74%, the high level at 75%) with the solver (62.8 and 65.0 MB with the
sending of aggregated frames, below). The uplink's code on unix
is the same as `b48a138`'s, and so is its throughput (`bulk uplink 100
100 0 5`: 95.3 and 95.5 Mbit/s).

### Sending aggregated frames (2026-12-22, branch `perf/rx-gso`)

**Off by default: `--uplink-tx-gso=on`** (since 2026-12-23). Without the
option the uplink sends a frame for each MSS, byte for byte what it sent
before any of this was written (see "With the option off" below). With
it, and a netvm whose backend takes aggregated TCP, what waited for the
congestion window goes out in one frame of up to 16 KB, and the netvm (or
its NIC) cuts it at the MSS. **Nothing of it has run on Xen.** In dom0
(the value begins with `-`, so it goes after `--`):

    qvm-prefs core-tor-u kernelopts                         # what is set now
    qvm-prefs core-tor-u kernelopts -- '--uplink-tx-gso=on'
    qvm-prefs core-tor-u kernelopts -- '--guard=FP --uplink-tx-gso=on'   # with a pinned guard: both in one string
    qvm-shutdown --wait core-tor-u; qvm-start core-tor-u    # kernelopts take effect at the next start
                                                            # (shut down the qubes attached to it first)

`on` turns it on; `off`, or no option, is off; anything else is off too,
with a warning (`uplink: ignoring the option uplink-tx-gso, ...`).
`lq-mirage-tor.sh pin-guard` keeps it. An image built before the option
stops at boot on it (exit 64, as on any option it does not know): take it
out before going back to such an image. Once per uplink the log says what
came of it, in the line with what both ends advertised: `we send
aggregated TCP, frames of up to 65535 bytes`, `we send a frame for each
MSS (the backend takes no aggregated TCP)`, or `we send a frame for each
MSS (--uplink-tx-gso is off)`.

**Who takes them.** A Linux netvm (`sys-net`, or a Linux firewall as
core-tor-u's netvm) writes `feature-gso-tcpv4=1` whatever lies behind it
(`drivers/net/xen-netback/xenbus.c`), so its word alone does not turn
this on. fw-net's client backend writes 0 unless it was told to take such
frames: against it the option changes nothing. Where they are not sent,
the netfront refuses a frame longer than the link (`Invalid_length`) and
the stack sends one MSS a segment. A long frame that is not TCPv4 is
refused everywhere: only TCPv4 is segmented.

**The ring** (`patches/shared-memory-ring-3.2.1.patch`). The backend
answers the slot of each extra-info request (a GSO descriptor) with
`NETIF_RSP_NULL`, its id left as the descriptor's first bytes (Linux's
netback: 1 for a TCPv4 descriptor). `Lwt_ring.Front.poll` woke whichever
request had that id: its write failed ("Netif: NULL response", at Lwt's
async hook, which ends a unikernel) and its block went back to the pool
unanswered. `Lwt_ring.Front.poll_filtered` lets the netfront skip such a
slot, as xen-netfront does.

**The netfront** (`patches/mirage-net-xen-2.1.9.patch`;
`Netif.set_frontend_tx_gso`, false unless called, read when a frontend
connects). To a backend that writes `feature-gso-tcpv4`, **every** TCPv4
frame longer than the link (1,514 bytes) carries a GSO descriptor, in the
slots of xen-netfront's: the first request (the frame's size,
`extra_info`, and `more_data` if pieces follow), the descriptor in the next
slot (`gso_size` the MTU less the frame's IPv4 and TCP headers), then a
request for each further piece.
- That holds for a frame of 1,515 to 2,048 bytes as well, which fits one
  half-page block of the transmit pool. Three cells written one by one
  make such a segment (1,629 bytes, don't-fragment set), and a Linux netvm
  that forwards it without a descriptor drops it for its length
  (`net/ipv4/ip_forward.c`) with an ICMP error, which the uplink does not
  read: uploads all but stopped (on the simulated link below 22.6 Mbit/s,
  after nothing at all in the first second, where 97.2 go through with a
  descriptor).
- In half-page blocks 64 KB would take 33 slots, and Linux's netback drops
  a frame of more than 18 and disables the vif past 20. So aggregated
  frames take whole pages from a pool of their own: 32 pages (two frames
  of 64 KB in flight, 128 KB, made as they are needed), ids from 256, at
  most 16 pages and 17 slots a frame, at most 65,535 bytes (the first
  request's size is 16 bits).
- While those pages wait for their answers, a frame of up to 32,768 bytes
  goes in half-page blocks (16 and the descriptor), so that it waits for
  ring slots only, as every frame does. A longer one waits for its pages,
  and the frames after it go first; the stack makes none (its segments end
  at 16 KB, below).
- Every page and slot is there before the first request is written, and
  the frame is pushed whole (netback disables the vif on a descriptor or
  slot it is told of and cannot see). A frame still waiting for its pages
  when the netvm goes fails, as one written after that.
- Checksums stay complete and the frame `data_validated`, as in every
  frame we send. xen-netfront marks such a frame `csum_blank` as well,
  with only the pseudo-header's sum in it; Linux's netback takes ours
  too: it makes the frame `CHECKSUM_PARTIAL` and writes that sum itself
  (`checksum_setup`, counted in the vif's `rx_gso_checksum_fixup`).

`Netif.tx_aggregated` counts them; `Netif.max_frame_size` is 65,535 where
they are sent.

**The stack** (`patches/mirage-tcpip-9.0.1.patch`, `unikernel/uplink.ml`).
- `Tcp.Flow.set_tso` (the uplink: 65,481 bytes, so 64,240 at MSS
  1,460): segments of a whole number of MSS, **only while the
  connection's MSS is the link's** (MTU less 40): the netvm cuts at the
  MTU less the frame's headers, which must not exceed the relay's MSS; a
  relay that offers less (1,400, say) gets one MSS a segment. Writes
  reach the transmit buffer an MSS at a time and it holds 16 KB, so what
  goes out aggregated is what waited for the congestion window: at most
  16 KB a segment, in practice.
- What such a segment loses is sent again an MSS a segment, in slow start:
  one MSS at the third duplicate ACK or the timeout; twice as much for
  each ACK of just what was resent, up to `ssthresh`; one MSS again where
  an ACK shows the next hole. (A netvm that drops a frame before it is cut
  loses 11 MSS at once: one MSS a round trip took 11 round trips.) A
  partial ACK trims the segment it lands in, and any ACK that moves ends
  the timeout's backoff, in fast recovery too: with each doubling kept,
  a long segment and what follows it, both lost, ran out of timeouts.
- That is so on every connection, aggregated segments or not. Without
  them it is one segment for each ACK, as in 9.0.1; what differs from it is
  the partial ACK. 9.0.1 leaves the segment whole and sends it again from
  its first byte, and in fast recovery under the sequence number of the
  ACK: a peer that acknowledged a part of the segment just resent got its
  first bytes in place of the ones it lacked (`regress rexmit_inside`).
- `Static_ipv4.set_tso`: a TCP packet past the MTU that may not be
  fragmented is written as one frame, DF set (default: `Would_fragment`).
- `uplink.ml`: the ethernet package refuses a frame longer than the link,
  so `Eth` wraps it and writes such a frame itself, up to
  `Netif.max_frame_size`; `connect` tells the netfront what the option
  says before it connects, and calls both `set_tso` only when the netfront
  then takes aggregated frames. `libregress/uplink` runs this code on unix
  (below), all but what asks xenstore something (the log line above, and
  `serve`, which makes a new uplink when the netvm goes) and TLS.

**With the option off** the ring and the wire carry what they did. Two
checks hold that to digests recorded from the code before any of this
(`39f880a`): `libregress/xen netfront_tx_gso_off_wire`, every request and
every byte the netfront writes for 2,010 frames to a backend that takes
aggregated ones; `regress stack_off_wire`, every packet of a scripted
connection (records of one cell, flights of many MSS, timeouts, a fast
retransmission and what follows it, a FIN sent again: 243 packets at MSS
1,460, 283 at 1,220), but for what is drawn at random (our port and first
sequence number). What differs is the answer to an ACK inside a segment
(above), and, which nothing here does, that a frame longer than
the link given to the netfront is refused, where 2.1.9 wrote it as a chain
of half pages without a descriptor; the ethernet layer above refuses such
a frame first.

**The checks** ("before": without what the row's change brought).

| check | what | before |
|---|---|---|
| `libregress/xen netfront_tx_null` | four frames in flight answered OKAY, NULL with the second's id, OKAY, OKAY: nothing raised, no warning | **fails** (the second's write fails at the async hook) |
| `libregress/xen netfront_tx_gso` | 2,250 TCP frames of 60 to 65,535 bytes, 1,515 to 2,048 among them, the netvm reading the ring as Linux's netback does (its fatal conditions and drops) and dropping, as a forwarding Linux does, a frame longer than the link without a descriptor: all intact and in order, a TCPv4 descriptor of 1,460 on each one longer than the link, at most 17 slots; UDP frames of 1,683 and 9,014 bytes refused, nothing on the ring | **fails**: the first 64 KB frame is a "malicious frontend" (20 slots); with a descriptor on whole-page frames only, the 750 of 1,515 to 2,048 bytes lost in the netvm, and the UDP frames sent |
| `libregress/xen netfront_tx_gso_ooo` | the same, answered three frames late, the newest first, a frame's first slot last: no page written again before its answer | **fails** in the same way |
| `libregress/xen netfront_tx_gso_error` | a 64 KB frame answered ERROR in every slot: counted once, one warning, nothing raised, its pages back; the netvm gone with two in flight and a third waiting for pages: the third fails, everything is held until the netvm unmaps it, then nothing | **fails**: the third was written on the shut ring and called sent, its 32 pages neither freed nor counted as held |
| `libregress/xen netfront_tx_gso_hol` | 64,294, 64,294, 16,438, 60, 64,294 and 60 bytes, nothing answered yet: only the third long one waits | **fails**: everything after the second waited |
| `libregress/xen netfront_tx_nogso` | to a backend without GSO, the switch on: 1,515, 1,683, 9,014 and 65,535 bytes refused, nothing longer than 1,514 on the ring | **fails** (a 9,014-byte chain of 5 slots) |
| `libregress/xen netfront_tx_gso_off` | to a backend that takes GSO, the switch untouched, and once more turned on with the netfront up: the same refusals | **fails**: frames of up to 65,535 bytes on the ring |
| `libregress/xen netfront_tx_gso_off_wire`, `regress stack_off_wire` | with the option off, the digests of the code before (above) | both pass on every version |
| `libregress/uplink` (5) | the image's `uplink.ml` itself (`connect`, `Eth`, `listen`, `teardown`) over the patched netfront and TCP; at the rings a netvm that reads them as Linux's netback does, cuts what is aggregated and sends it on to a relay, a second stack, whose segments it merges on the way back; 2 MB up and 1 MB down, every byte. With the option, to a backend that takes GSO: 101 of 721 frames up aggregated, the longest 16,114 bytes, with a descriptor of 1,460 each, 75 of 160 down; `Eth.write` takes a packet of 65,521 bytes, one frame on the ring, and none a byte longer. No frame longer than the link without the option, to a backend without GSO (1,500 bytes the most `Eth.write` takes in both), or to a relay with an MSS of 1,380. The same again on a new uplink | new; **fails** without each of the steps above: the netfront, IPv4 or TCP not told, the ethernet package's limit left in the way, the frame's header not counted, the option not read |
| `regress bootopts`, `uplink_tx_gso_arg` | what the option takes: `on`, `off`, neither, given twice, without a value, any other text (off, one warning, the text not repeated) | new |
| `regress tcp_partial_ack` | not told to aggregate, or told to and no such segment sent yet, 700 bytes of a segment acknowledged, then nothing: the timeout resends it from 700 | **fails** (the whole segment again, from 0) |
| `regress rexmit_inside` | not told to aggregate, a segment lost and resent, 500 bytes of it acknowledged: nothing at once, at the timeout the 960 bytes from 500 | **fails**: 1,460 bytes at 500 at once, the segment's from its first |
| `regress tso_rexmit` | a flight of one 5,840-byte segment (4 MSS), 2,000 bytes of it acknowledged: one MSS retransmitted from there; to a relay with an MSS of 1,400 no segment is longer | fails with `set_tso` compiled out (one MSS a segment) |
| `regress tso_frame_loss` | a flight of 36,500 bytes whose first segment (16,060 bytes, 11 MSS) is lost whole: 1, 2, 4 and 4 MSS sent again, each for the ACK of the last; the same with one 10,220-byte segment in flight: 1, 2, 3 and 1; then new data | **fails**: one MSS for each ACK |
| `regress tso_backoff` | one MSS more acknowledged after each timeout of one recovery, all that follows it lost: nine timeouts answered in under 30 s | **fails**: each wait twice the last, six answered in 167 s, then the connection was given up |
| `regress tso_upload` | up a 100 Mbit/s, 10 ms link that cuts at the MSS: aggregated with a segment lost, with a whole frame lost, with records of one cell; the same with the frames of 1,515 to 2,048 bytes dropped as if not marked; and one MSS a segment: every byte right, every loss recovered, half the segments a MB or fewer (times and rates printed, not compared: on a loaded machine two runs differ more than aggregation does) | new (`set_tso` is new) |
| `regress ipv4_tso` | `Static_ipv4` over a played Ethernet: `Would_fragment` without `set_tso`; one frame, DF, right lengths and checksum with it; UDP and fragmentable TCP fragmented as before | new |

**What a MB costs the netfront to send** (`xenregress.exe bench
netfront_tx 128`, pinned, the netvm answering every 8 frames; grants are
the pools' and made once):

| frame (bytes) | frames | ring slots | events to the netvm | OCaml words (a frame) |
|---|---|---|---|---|
| 1,514 | 692.6 | 692.6 | 86.6 | 358,000 (517) |
| 1,683 | 623.0 | 1,246.1 | 77.9 | 416,200 (668) |
| 9,014 | 116.3 | 465.3 | 14.5 | 138,300 (1,189) |
| 16,438 | 63.8 | 446.5 | 8.0 | 125,500 (1,968) |
| 32,768 | 32.0 | 416.0 | 4.0 | 112,800 (3,525) |
| 64,294 | 16.3 | 277.3 | 8.2 | 49,700 (3,049) |

A frame just past the link costs a slot more than the link's; the
32,768-byte frames take 13 slots on average, not 9, because every other
one finds the pages in flight and goes in half pages.

**What a MB costs the stack to send** (`regress bulk upload 100 10 4
[tso]`, our stack to a relay simulated in the same process, which checks
every byte and acknowledges every second segment; pinned, alternated):

| | our segments a MB | the relay's a MB | the longest | Mbit/s | CPU ms a MB | OCaml words a MB |
|---|---|---|---|---|---|---|
| one MSS a segment | 768.0 | 768.0 | 1,460 | 97.2, 97.2, 97.2 | 25.3-30.1 | 657,000 |
| aggregated (`tso`) | 101.0-117.7 | 732.1-735.6 | 16,384 | 97.3, 97.4, 97.3 | 26.3-29.1 | 379,000 |
| a loss at 1 MB, one MSS | 768.0 | 768.0 | 1,460 | 83.8, 87.5, 87.5 | 27.8-31.9 | 689,000 |
| a loss at 1 MB, aggregated | 110.1-115.9 | 725.2-726.5 | 16,384 (the retransmission 1,460) | 86.5, 87.3, 86.3 | 29.1-29.9 | 410,000 |

About 7 times fewer segments and 42% fewer words; the relay gets fewer
short ones too, since a segment ends short where it empties the buffer, not
at the end of each write. The CPU time is the same here because the
simulated relay, which handles every MSS, is most of it.

**A loss.** What is lost at 1 MB, at 100 Mbit/s, and how long until the
relay had it all (retransmissions); several runs each:

| lost | round trip 10 ms | round trip 100 ms |
|---|---|---|
| one MSS, not aggregated | 0.012-0.014 s (1) | 0.102-0.106 s (1) |
| one MSS of an aggregated segment, after the netvm cut it | 0.013-0.014 s (1) | |
| a whole aggregated segment | 0.052-0.054 s (8 to 11) | 0.456-0.460 s |
| the same at one MSS a round trip | 0.129-0.140 s (11, 12) | 0.759-0.960 s |

Behind a queue of 32 KB, which 16 KB frames overrun (100 Mbit/s, 10 ms, 4
s, 24 runs): 18.4 MB on average (11.7-24.9), 14.6 (6.5-21.7) at one MSS a
round trip; not aggregated 14.3 (8 runs, 10.2-17.8). With 64 KB: 28.2
against 27.1; with 128 and 512 KB the link's rate, all three.

**With the option off nothing got slower**: the same harness over the
libraries as they were before any of this (`39f880a`, in brackets),
alternated, pinned, three pairs unless noted; times are noisy.
- `bulk upload 100 10 4`: 97.2 Mbit/s in every run of both; 25.3-30.1 ms
  a MB (25.9-28.2), 657,000 words (656,000). With a loss at 1 MB:
  83.8-87.5 Mbit/s (85.0-88.0), recovered in 0.013-0.014 s (0.014).
- `bulk uplink 100 100 0 5`, down: 95.4, 95.2 and 94.7 Mbit/s (95.3, 95.3
  and 94.7), 7.7-8.3 ms a MB (7.4-8.1), 44,200 words (44,100).
- `bulk term 64`, on to a client, nine pairs: 27.8 MB/s on average,
  24.4-29.4 (27.9, 25.7-30.1).
- `bench netfront_tx 128` with `NETFRONT_TX_GSO=off`: the same frames, slots
  and events, 517 words a frame (516), at 1,514 bytes 0.41-0.47 ms a MB
  (0.39-0.44). `bench netfront 512`, receiving: the same words a frame,
  1.02-1.11 ms a MB at 1,514 bytes (1.01-1.19).

**Memory.** The pool's 32 pages and the frame being copied into them
(one at a time, under the netfront's `tx_mutex`): 192 KB, only once the
netfront sends aggregated frames, so none without the option. A
connection's state is about 110 bytes larger with or without it (10,660
where it was 10,550). `client_bounds` counts both always: 62.8 MB at 96 MB
(71%, against the 72% check; 62.5 before), 65.0 MB with the solver (74%,
the high level at 75%; 64.7 before). The transmit buffer stays at 16 KB a
connection and the sent-and-unacknowledged cap at the window
(`set_tx_window`), as before; an aggregated segment's bookkeeping is one
segment's for up to 11 MSS of payload.

**The image's hash.** Its DWARF carries the build tree's path, so the
sha256 of `dist/qubes-tor.xen` reproduces only from the same path with no
`_build` left from another tree; `objcopy --strip-debug` of it gives a
hash of the code alone, which a rebuild elsewhere reproduces.

## Isolation: each qube, or a shared firewall

The unikernel tells clients apart by their address. A qube attached to it
directly is a client of its own. A firewall in front of it (liteqube's
`fw-tor`, a mirage firewall) NATs every qube behind it to its own address,
so the unikernel sees all of those qubes as one client.

| | attached directly | behind a firewall |
|---|---|---|
| circuits | its own | shared with every qube behind the firewall, per destination port: two of them opening port 443 within 10 minutes can share a circuit, and its exit can link them |
| SOCKS streams | isolated by qube, port and credentials | by port and credentials only: qubes with no credentials, or the same ones, share circuits whatever the destination port |
| DNS names | its own names and name rate, in one table with the other clients' | one set of names and one name rate for all of them |
| limits | its own share | one share for all of them |
| qvm-firewall rules | not applied: the unikernel has none | applied by the firewall |
| a compromised qube | talks to the unikernel's netback, Ethernet and IP layers | talks to the firewall's; the unikernel sees only the TCP and DNS the firewall passes |
| a compromised unikernel | is the backend of the qube's network device, and can open connections to it | reaches the qube only through the firewall, with replies to the qube's own connections |

A firewall cannot shield what it has to pass: every connection the qubes
open, which the unikernel terminates (transparent or SOCKS), and DNS.
What it would drop, the unikernel already drops itself (other protocols,
spoofed sources, IP options, fragments), and the unikernel never forwards
between clients, since it refuses private destinations. What a firewall
adds is the last row, which only matters once the unikernel is
compromised, and by then anonymity is gone anyway: it sees every
destination and can send traffic around Tor. NAT adds nothing to that
shield; a stateful firewall without NAT would give the same, but
mirage-firewall always NATs. What NAT does is hide which qube a
connection comes from, and that is what joins their circuits.

So attach qubes that must not be linked directly, and put behind a
firewall only qubes that may share circuits and want its rules.

## Control port (Whonix workstations)

Whonix workstations need a control port: sdwdate's pre-script, systemcheck
and tb-updater ask it whether Tor has a circuit, and Tor Browser
authenticates to it and sends New Identity's `SIGNAL NEWNYM` there. On
liteqube's `core-tor` they never reach C tor's control port: they talk to
onion-grater (liteqube's pin, Whonix/onion-grater `347c8f0`) with Whonix's
default profile (`30_whonix-default.yml`), which lets a handful of
commands through and answers the rest with `510`. The unikernel answers
that same surface itself, byte for byte (`unikernel/control.ml`); it is
not C tor's control port.

**Where.** TCP 9051 at the unikernel's own address (the workstation's
`/qubes-gateway`) and at `10.152.152.10`, the address Whonix forwards its
local `127.0.0.1:9051`, `127.0.0.1:9151`, `/run/tor/control` and Tor
Browser's socket to. Only from qubes attached here: the uplink's TCP stack
has no listener, and only `clients.ml` feeds the terminating stack, after
dropping spoofed sources. It answers from boot on, before Tor is ready, so
the helpers report "busy" rather than "unreachable". Other ports at
`10.152.152.10` are refused as before. The workstations' IPv6 forwards
(`[::1]:9051` → `fd19:c33d:88bc::10:9051`) are not served: the unikernel
drops IPv6, so a client using them waits until it times out; no default
Whonix client does.

**What is answered** (onion-grater's built-ins and the profile's rules,
with C tor's answers to what onion-grater hands on):

| request | reply |
|---|---|
| `PROTOCOLINFO` (any argument) | `250-PROTOCOLINFO 1`, `250-AUTH METHODS=NULL`, `250-VERSION Tor="0.4.8.25 (qubes-mirage-tor)"`, `250 OK` |
| `AUTHENTICATE` with any argument or none, in any case (stem's and Tor Browser 16's `AUTHENTICATE`, Tor Browser 15's `authenticate `) | `250 OK`; every command also works before it |
| `TAKEOWNERSHIP`, `RESETCONF …` | `250 OK`, nothing done |
| `SETEVENTS` with names only from STREAM, SIGNAL, CONF_CHANGED, STATUS_SERVER, CIRC (any case; none at all too) | `250 OK`; no event is ever sent |
| `GETCONF __OwningControllerProcess` (the key in any case) | `250 __OwningControllerProcess` |
| `GETINFO version` | `250-version=0.4.8.25 (qubes-mirage-tor)`, `250 OK` |
| `GETINFO status/circuit-established` | `=1` when Tor has bootstrapped and is ready, else `=0` |
| `GETINFO consensus/valid-after`, `…/valid-until`, `…/fresh-until` | `YYYY-MM-DD HH:MM:SS` (UTC) of the current consensus; before there is one C tor's `551 No consensus available` |
| `GETINFO net/listeners/socks` | `250-net/listeners/socks="127.0.0.1:9150"` (onion-grater's rewrite) |
| `SIGNAL NEWNYM` | `250 OK`, then a NEWNYM for that client (below) |
| `QUIT` | `250 closing connection`, then a FIN |
| anything else (`GETINFO dormant`, `status/bootstrap-phase`, `circuit-status`, `SIGNAL ACTIVE`, `SIGNAL newnym`, two keys in one GETINFO, a trailing space, `SETCONF`, `AUTHCHALLENGE`, `ADD_ONION`, `ONION_CLIENT_AUTH_*`, `+` lines, unknown words) | `510 Command filtered` |

Lines are read as onion-grater reads them: up to LF, an optional CR; a
line of more than 10240 bytes, or a byte that is not ASCII, ends the
session (after a FIN for what was answered); whitespace-only lines and
lines its pattern does not match are skipped without a reply; the command
word is upper-cased, the argument compared whole and case-sensitively;
whitespace is Python's (`\x1c`-`\x1f` included). Replies never contain a
byte of the client's: where onion-grater would hand a line on to C tor and
C would answer an error that quotes it, the answer is onion-grater's
`510`. Workstations never ask for `status/bootstrap-phase` (the pre-script
skips it on a workstation, and so does systemcheck).

**`<V>` = `0.4.8.25 (qubes-mirage-tor)`**, the same in PROTOCOLINFO and
GETINFO: it matches stem's `VERSION_PATTERN` and is above every version
stem requires on the helpers' paths (0.2.3.3-alpha); it says which tor
release this follows, and that it is not C tor.

**`status/circuit-established`** is 1 exactly when the Tor client has
bootstrapped and `Tor.Client.ready` holds (a live consensus, the guard
reachable with its microdescriptor, enough directory information for
paths): what the SOCKS and transparent paths need. It is not C tor's latch
on a circuit actually built; nothing builds an exit circuit on its own
after bootstrap, and Whonix treats the flag as "worth trying" anyway:
sdwdate's fetch is the real probe.

**NEWNYM, per client.** A client is an address, as everywhere here: a qube
attached directly, or a firewall with every qube behind it (those share
one NEWNYM, as they share circuits). `SIGNAL NEWNYM` moves the client's
epoch, and the epoch is part of every isolation key its traffic builds
(each SOCKS port's CONNECT, RESOLVE and RESOLVE_PTR, the transparent path
to addresses and to names our DNS mapped, onion services either way): its
new streams never join a circuit of its old ones. The owner Tor.Client
counts the client's streams and circuits by does not change, so its shares
do not reset. As in C tor, `250 OK` comes first, and NEWNYMs are rate
limited to one per 10 s (`MAX_SIGNEWNYM_RATE`), per client: one within the
window is deferred to its end, any more fold into that one (one timer per
client). Unlike C tor, whose NEWNYM is global (on `core-tor` any qube
renews circuits for every qube, and holds off every other qube's NEWNYM
for 10 s), it touches that client only. Not done yet: the client's old
circuits are not closed; they take no new streams, and leave the pool
once idle past the 10-minute dirtiness or when the client's share needs
room (they count in its share until then). Its joined onion-service
circuits likewise: at the client's 8 (or all clients' 32), the oldest
one without streams is closed for a new onion key (since 2026-12-18;
before, every new key was refused for up to 10 minutes). Streams already
open go on. What is remembered of the client's onion services goes when the
NEWNYM takes effect, as in C tor (`hs_client_purge_state`; since
2026-12-24, before it was kept): their descriptors, the record of the
HSDirs asked, and the introduction points' recent failures, which raise a
proof of work's effort for 2 minutes. The descriptor fetches under way are
cancelled first, as there (`cancel_descriptor_fetches`); before, a
connection made after the NEWNYM took the result of one begun before it.
The connections that wait for one go on with a new fetch, which may ask
every HSDir again and which those made since share; as with C tor
(`hs_client_refetch_hsdesc`), the application is told nothing of it. A
join under way leaves nothing of all this either. The virtual addresses of
names stay, as C's automapped ones do; what its NEWNYM clears there
(`addressmap_clear_transient`: exits' DNS answers, tracked exits) is never
kept here. `drop_client` takes the epoch, a deferred NEWNYM's timer and all
that is remembered of the client's onion services
(`Tor.Client.forget_user`) with it, and nothing more is asked for a client
that is gone; a qube attached later with the address starts afresh.

**Caps.** 8 sessions per client and 32 in all (`Control.max_sessions_per_client`,
`Control.max_sessions`). Real use is Tor Browser's one session for the
browser's life plus stem helpers, one at a time (four per pre-script run).
A client at its own cap gets a FIN for a new session. At the total, the
longest-idle session of the client holding the most is reset, if that
client holds more than its fair share (32 over the number of clients
holding sessions, the newcomer counted); otherwise the newcomer gets the
FIN. So a client whose sessions stay within its fair share is never
refused because of others. With more than 32 clients every holder is over
its share and newcomers take idle sessions in turn. Sessions are also
connections: they count in the client's share of the flow table, the SYN
rate and memory admission, and are never taken for stale SOCKS
handshakes.

**Timers.** No idle timeout: Tor Browser keeps its session, and TCP
keep-alive and `drop_client` end a session of a qube that is gone. A
line must be complete 30 s after its first byte, and within 60 s of a
reply the TCP stack must have taken it and the client must have
acknowledged all but 1 KB (`Control.max_unacked`) of what it was sent;
one line is read and answered at a time. One watchdog per session, alive
only while either applies, resets the connection within a second of the
deadline.

**Memory.** No per-packet or per-stream cost on the data path: a new
stream looks its client's epoch up once. Per session: a line buffer that
grows to 10240 bytes only while a long line is partial (128 bytes
otherwise), the TCP read in hand (one segment), a few hundred bytes of
state, and its TCP connection: a 16 KB receive window, and replies the
client has not acknowledged. Those are at most 1 KB plus one reply,
whatever window the client advertises: the next line is answered only
once the client has acknowledged the rest (`TT.unacked`, a patch to
mirage-tcpip). Without that, a client that never acknowledges and
advertises a scaled window was sent every reply, each kept for
retransmission: at window scale 14 one session held 893 KB of replies
after 600 segments of lines, more with every segment, and four sessions
of one qube could pass 96 MB within seconds (the stack grew its
congestion window on every segment that carried an ACK, moving or not,
until `feat/integrated`'s fixes: `regress cwnd_rule`). `regress control_inflight` checks the bound at
window scales 0, 3 and 14. Measured (`regress control_memory`): 32
sessions each holding a 10240-byte partial line, heap +0.73 MB and RSS
+1.76 MB; 32 sessions each with replies piled up (a client that takes
none) and its input unread, heap +0.63 MB and RSS +1.52 MB; the same with
the consensus times, the only replies made per write (every other reply
is one buffer all sessions share), heap +0.35 MB and RSS +0.91 MB: about
55 KB per session and under 2 MB at the caps, about 2% of the 96 MB VM,
for what the control port itself holds; the stack's cost per segment a
client floods in (below) comes on top, as for any connection. These
are measurements of the worst states found, on unix, not a proof; the
arithmetic behind them is 10240 bytes of line, one 1460-byte segment in
hand, up to 16 KB unread in the receive window and 1 KB of replies plus
one. A client that floods a connection with segments that never advance
its ACK left about 340 bytes of heap in mirage-tcpip per segment, on any
connection (7.3 MB for 21,740 segments sent in 0.9 s, 29 MB over 4
connections): each segment started a new keep-alive timer. Fixed in the
stack on `feat/integrated` (`regress ack_flood`: +0.02 MB; see [The
review's open issues](#the-memory-budgets-open-issues-fixed-2026-12-17-branch-featintegrated)). An idle Tor Browser session
costs its TCP connection and well under 1 KB more.

**Logs.** One line per session when it ends (client address, duration,
commands, how many got 510), rate limited with the other connection
lines; never what the client sent.

**Left out.** Events of any kind; Tor Browser's circuit display (its
circuit panel stays empty, as on Whonix workstations today); `GETINFO
dormant`, `status/bootstrap-phase` and `circuit-status`, `SIGNAL
ACTIVE`/`DORMANT`, onion client authorization, `ADD_ONION`, cookie and
password authentication: all `510`, as from onion-grater. Closing a
client's old circuits on NEWNYM, and a circuit-established latched on a
probe circuit, come later.

## Evidence

All of this ran on 2026-12-13 from a Qubes AppVM against the live Tor network.

1. **`unix/torcat`** is the library on Lwt.Unix.
   - The consensus verified with 9/9 authority signatures and about 9,950 relays.
   - It built 3-hop ntor circuits and resolved names with `RELAY_RESOLVE`.
   - Through its SOCKS port, `curl https://check.torproject.org/api/ip` returned `{"IsTor":true}`.
   - An 8.27 MB tarball downloaded intact (it passed `gzip -t`), which exercises SENDME flow control well past one window.
   - Six parallel 8 MB downloads ran over 3 circuits.
   - Stream isolation by SOCKS user and password works.

2. **`unix/termtest live`** runs the unikernel's actual `term.ml`. A client qube's
   TCP stack is wired to the tor-qube side, and every packet's IPv4 and TCP
   checksums are checked:

       PASS dns automap (example.com -> 10.219.154.55, AAAA NODATA, v3 .onion mapped, others NXDOMAIN)
       PASS dns reply packet (IPv4 + UDP checksums valid, from the queried address, id echoed)
       PASS tcp termination (any dst ip:port answered as itself, 300 KB + 50 KB echoed intact)
       PASS unmapped virtual and internal addresses (RFC1918, loopback, link-local, CGNAT; SOCKS too) refused without touching Tor
       PASS transparent HTTP: client dials 10.229.207.15:80 -> Tor BEGIN example.com:80 (888 bytes)
       PASS transparent TLS: check.torproject.org/api/ip says IsTor:true
       PASS SOCKS5 on gw:9050 (user/pass auth, domain CONNECT)
       PASS all splices finished: a client that never closes, and one that closes first (0.5 s); 3 circuits pooled
       2050 packets on the wire, 0 failed checksum/parse checks

   This test found two bugs, both now fixed:
   - A splice leaked forever when a client ignored our FIN.
   - `Circuit.close` did not wake a reader that was blocked on the stream.

   The DNS reply packet builder moved from `clients.ml` into `term.ml` so it
   could be tested here.

3. **`unikernel-virtio`** is the same Tor code plus SOCKS, in a solo5 unikernel
   under QEMU (TCG, user-mode networking).
   - It bootstrapped in about 5 s.
   - `curl` through it returned `"IsTor":true`.
   - The 8.27 MB download passed `gzip -t` at about 1 MB/s.
   - With a forced consensus refresh after the first download, a second
     8 MB download also passed (`scripts/memrefresh.sh`).

4. **`unix/regress`** (round 2, 2026-12-14) holds 45 checks built from the
   recheck's proofs of concept: the TCP stack with its timers running fast
   (`unix/regress/fastclock`), raw client segments, and a mock Tor network
   (real ntor, CREATE_FAST, EXTEND2, BEGIN, BEGIN_DIR) behind an in-memory
   guard link, with the real Channel, Circuit, Client and Term code on top.
   The first 25 were run on the unfixed tree and all failed, and the 9
   for the independent review's findings failed at `ee95b23`; all 45 pass.
   `doctest` checks the rewritten directory parsers against the old ones
   on a genuine consensus (every field of 9,965 relays, the digests and
   signatures, the 9 certificates) and keeps the audit's 24 attempts to
   smuggle content past the signed span failing. Live, after the round-2
   fixes: a cold bootstrap from a fallback, `IsTor:true`, 2 MB down and
   600 KB up through `torcat`, `termtest live`, 957 dropped
   microdescriptors fetched again from two random caches over three hops,
   and a consensus refresh over three hops (also under QEMU).

5. **SOCKS `RESOLVE` and `RESOLVE_PTR`** (2026-12-17, this AppVM, branch
   `feat/socks-resolve`). `termtest live`: `RESOLVE` of
   check.torproject.org, then a CONNECT to the address it gave with the
   same torsocks credentials, TLS by name: `IsTor:true`; `RESOLVE` of
   www.torproject.org; `RESOLVE_PTR` of 1.1.1.1: `one.one.one.one`; each
   answer followed by a FIN. Through `termtest bridge PORT N live`, the
   Fedora package of torsocks (2.4.0; it calls itself 2.3.0) with
   `IsolatePID 1`: `torsocks curl` and `torsocks wget` of
   `https://check.torproject.org/api/ip` gave `IsTor:true` (torsocks' debug
   log shows its `RESOLVE`, then its CONNECT to the address), and a name
   that does not exist gave torsocks `05 04` and curl "Could not resolve
   host"; a script sending torsocks' exact bytes got the `RESOLVE_PTR` of
   `2606:4700:4700::1111` (`one.one.one.one`). Some live runs got `05 04`
   for a `RESOLVE_PTR`, for two known reasons: (a) building the fresh
   circuit (each `IsolatePID` process has its own isolation key) hit two
   60 s hop timeouts in a row, which used the whole 120 s before any
   `RESOLVE` was sent (C tor's adaptive build timeout would usually have
   dropped the slow build within seconds; see "What it does not do");
   (b) an exit answered `RESOLVED` ERROR (0xF1), for which C also
   answers `05 04`. The 4 new `unix/regress`
   checks (`socks_resolve_parse`, `socks_resolve`, `socks_resolve_fail`,
   `socks_error_fin`) and the new offline `termtest` check fail at
   `96c8196`. Not booted on Xen.

6. **Control port** (2026-12-17, this AppVM, branch `feat/control-port`).
   Clients emulated in Python from their sources (stem 1.8.2's
   `connect()` and `get_info()` with its reply parsing and version checks,
   sdwdate's pre-script on a workstation, Tor Browser 15.0's and 16.0's
   `TorControlPort`), through `termtest bridge` to `10.152.152.10:9051` and
   `gw:9051` of one terminating stack, SOCKS on the same client. Offline
   (Tor never ready): the helpers get `0` and C tor's `551`, the pre-script
   exits 2 (busy), both Tor Browsers authenticate and send NEWNYM; a hostile
   client gets fixed replies only, a FIN after a 10241-byte line or a
   non-ASCII byte, a reset 30 s into a partial line, and a FIN for a 9th
   session. Live: `status/circuit-established` went from 0 to 1 six seconds
   after start (cached consensus); the consensus times were the cached
   consensus' own (`2026-12-17 12:00:00`, `15:00:00`), and the pre-script
   exited 0. A SOCKS stream to example.com ran on circuit key
   `10.137.0.50#0 socks9050`; after Tor Browser 16's NEWNYM the next one
   built a new circuit for `10.137.0.50#0~1 socks9050` (another middle and
   exit); Tor Browser 15's NEWNYM 4 s later was deferred by 7 s, and a
   stream 12 s later got `…#0~2` and a third circuit (from the bridge's
   circuit log, not from exit addresses). `unix/controltest`'s transcripts
   and the 1,000,000 inputs of the onion-grater + C tor model give the same
   bytes; a fuzzer run of 20,000,000 inputs found no exception, no reply
   but the fixed ones, no line buffer over 10240 bytes, and no difference
   between chunkings. The first 13 of its 16 new `unix/regress` checks,
   built against `a18016d`'s `term.ml` with stubs for the names they use,
   all fail there; the 3 that came with its review were each shown failing
   against the commit before their fix: `control_inflight` and
   `newnym_drop_race` against `180bea2`, `control_shared` against
   `5fc7328`.
   Not booted on Xen.

Not exercised anywhere yet:
- the control port with a real Whonix workstation (stem, sdwdate, systemcheck, Tor Browser)
- Xen netfront and netback
- QubesDB
- qrexec
- the Xen clock
- the `--guard` kernel option
- the `--pow-min-effort` kernel option (testing only)
- the `--uplink-tx-gso` kernel option, and with it every aggregated frame we send
- multiple client qubes
- the liteqube install

## Memory

### Memory peaks (2026-12-20, branch `feat/mem-peaks`)

On `c1fb1a3` (`feat/pow-diag`). An investigation of the memory under
heavy load (unix harness and QEMU, 96 MB) found no fragmentation and no
creep: the peaks are set by the hourly consensus refresh (about 6 MB of
large blocks: the reply's buffer) and the proof-of-work solver's context
(3.4 MB, kept 5 minutes after a solve); OCaml's kept pools stay at 1-3
MB under the measured loads, but a spike leaves them for good. This
branch lowers the two peaks, gives kept pools back after a spike, and
says more about memory and the network.

**The consensus is parsed as it arrives** (`Netdoc.consensus_reader`).
The reply was read into one buffer (an eighth larger than the last
consensus) and parsed in place once its signatures were good, so a
refresh held the old consensus, the whole text and the new parse at
once. Now each cell's bytes go to the reader: the signed span's SHA-256
and SHA-1 are taken as it goes, and the body is parsed into a consensus
that nothing uses until `verify_consensus` has checked its signatures
and times; on any failure (a reply cut short, a malformed line, a bad
signature) the consensus held stays as it was, the very value
(`refresh_keeps_old`). The rule was "verified before parsed"; it is now
"never used before verified": an unsigned document costs its parse,
bounded by the reply's cap (6 MB) and 20,000 relays, and a line by 64 KB
(1 KB among the signatures), as before, and what the parse keeps by
6 MB (each relay's record and strings, charged as they are kept: a
genuine consensus about 2 MB). Without that bound, flag lines of 400
one-letter flags kept 76 MB for 3.8 MB of unsigned reply (`regress
dir_flags`). Work done before the signatures are checked must not depend
on what a directory chose to send, beyond its size:
- a relay keeps only the flags anything reads (`Netdoc.known_flags`,
  nine), one shared list of constant strings per combination: no flag
  line is hashed or kept. Flag lines were interned by their text in an
  unseeded `Hashtbl`; 3 MB of lines chosen to collide took 13 s of CPU
  against 0.07 s (`regress dir_flag_collide`), and the keys were not
  charged, so a reply held twice the reader's bound;
- what fails there fails with a fixed text: an address field (up to
  64 KB) or a time no longer reaches the log and dom0's status line in a
  parse error (`regress dir_unverified_text`, a marker in each field).
The text is kept only for a cache (torcat). The HTTP status is checked
once the head is in.
- `regress refresh_peak`, the same method as before (high-water mark
  above the cell traffic's own floor): 1.37 times the text at `c1fb1a3`,
  0.54 now (0.87 while each line went to both digests on its own, each
  feed copying both contexts); its bound goes from 1.75 to 1.1.
- `doctest`: the cached genuine consensus read in pieces of 1, 7, 498,
  509 and 65,536 bytes, and cut in two at each of 61 offsets around the
  end of its signed span, is the same (relays, digests, signatures) and
  verifies.
- Under load, on unix (the Tor side with the unikernel's budget and
  pacing, a Tor-Browser-like heavy load through SOCKS, no disk cache as
  the unikernel has none), `c1fb1a3` and this branch side by side, each across a new
  consensus: large blocks at most 12.1 MB before, 6.8 MB after; the
  OCaml heap's high-water mark 26.2 MB before, 19.5 MB after; in use
  24.3 MB on average (after the first 10 minutes) and 28.3 MB at the
  refresh before, 24.0 MB on average and between 25.9 and 28.0 MB at
  most after (the harness prints every 10 s and at each 4 MB step). With torcat's disk cache
  the text is still gathered for it (29.7 MB at the refresh, large blocks
  10.2): that path is the unix tools' only.
- Under QEMU (96 MB, the same heavy load,
  across a new consensus): the budget's own peak (sampled
  every second) went from 24.57 to 24.62 MB across the refresh, the
  heap's high-water mark from 19.1 to 19.3 MB: no bump at the refresh;
  in 100 minutes, in use 22.4 MB on average, the budget's peak 25.4 MB. An earlier
  run of the same load on a tree with `c1fb1a3`'s fetch path went from
  about 24 MB to 30.4 MB at its refresh (other changes there make it a
  rough comparison; the unix pair above is the controlled one).
- The 96 MB worst case (`client_bounds`: everything at its bound at
  once) is 62.5 MB (71%, against the check's 72%), 64.7 MB (74%) with
  the solver (its context measured at 2,248 KB), against the high level
  at 75%; at 64 MB 47.9 MB (86%), 50.1 MB (90%) with the solver. Its
  directory row is today's directory and a second consensus parsed at
  the reader's bound (11.0 MB): a genuine reply is charged 2.3 MB for
  9,955 relays (4.6 MB at 20,000), but an unauthenticated cache can make
  the parse hold its 6 MB until the reply fails, for as long as the
  fetch's deadline (300 s). Counted as a genuine reply, as before, the
  worst case was 58.5 MB (66%): that margin is not there against a
  hostile cache. About one point is left under each limit.

**The proof-of-work solver** (`tor/equix.ml`, `tor/client.ml`):
- its index tables are kept as C keeps them, 16 and 32 bits in bytes:
  the context is 2.2 MB (3.4 before), as fast (0.076 s against 0.079 s
  per challenge, `powtest bench`), the test vectors unchanged;
- the context is dropped right after a solve unless another solve waits
  for its turn (before: kept until 5 idle minutes);
- directory work (a consensus refresh with its microdescriptor round, a
  round of missing microdescriptors) and solves keep apart: a solve
  waits for directory work to end (a consensus fetch counts whole: it is
  parsed as it arrives), at most 30 s or half its budget, then solves
  anyway; a refresh starts once no solve is under way (at most
  130 s: a solve ends within its 120 s budget) and drops the idle
  context. Neither waits holding what the other waits for.
- checks: `powtest` (the context's size), `pow_ctx`, `pow_dir`,
  `pow_memory`.

**Kept pools, and the insurance compaction.** OCaml 5.3 takes a pool from
malloc only when none is free and gives pools back only at a compaction;
so the pools it holds are the most in use since the last compaction, and
the kept ones (free for OCaml, not for malloc) that less the pools in use.
The patched mirage-xen reads the runtime's pool counts (and dlmalloc's
footprint) in `lib/bindings/memstat.c`; the virtio target and the checks
carry the same C. The credit's old estimate, the heap's high-water mark
less the heap, counts large blocks malloc took back (about 9 MB where
the pools were 2.6, unix, heavy load), so it is not used for this.
When the kept pools pass 8 MB, at the normal level, at most once every
30 minutes, and never while the Tor client solves a proof of work or does
directory work (nor before it is up), the pools are given back with
`Membudget.compact`: `Gc.compact`, then its GC credit paid back at once
(custom blocks that count the work the forced cycles credited; the GC's
settings put back whatever happens), and the heap's and the pools' peaks
taken from there (`top_heap_words` does not fall at a compaction). One
line: the kept pools, the heap and the arena in use before and after,
the pause.
- `mem_insurance_spike`: a 20 MB spike of small blocks leaves 21.4 MB of
  kept pools; the compaction is due, resident memory goes from 35.3 to
  13.9 MB in 8 ms; one notice; a second spike a minute later is not due
  (30 minutes), nor while busy or at the high level.
- `mem_insurance_heavy`: 13 MB live and 1.3 GB churned, 5,000 looks: the
  kept pools at most 0.0 MB, never due, no notice (the old estimate
  read up to 2.3 MB).
- `mem_heap_compacted`: after a spike and a compaction the runtime's
  mark less the heap reads 22.9 MB, the budget's 0.0.
- Under QEMU heavy load: never due: kept pools at most 2.5 MB in two runs
  (80 and 100 minutes), no compaction. With the mark lowered to 0.5 MB and
  the interval to 2 minutes (a test build only): 7
  compactions in 15 minutes of the heavy load, each 0.8-2.0 MB of kept
  pools: the heap 11.4-13.7 -> 6.8-7.6 MB, the arena in use 18.8-20.6 ->
  12.1-12.9 MB, pauses 97-163 ms (QEMU without KVM); the arena at most
  20.7 MB in all (no growth after a compaction: the credit paid back),
  one notice (the rest within its 30 minutes).

**The `[mem]` line** gains `malloc-footprint` (dlmalloc's own counter:
what it has taken from the arena), `footprint-unused` (that less
malloc's count of what it handed out: free chunks it keeps), `kept-pools`
(the runtime's) and `compactions`. nolibc's `mallinfo` walks off the
heap's segment (it read 3.8e16 bytes) and is not used. `mem_fields`.

**The `[net]` line**, once a minute: frames a second, KB a second and the
average frame, received and sent, on the uplink and with the clients
(summed), from the drivers' own per-vif counters, those of uplinks and
clients gone added in: for the three mirage forwarders' CPU, where Xen's
cost is per frame. `net_line`. Under QEMU (the virtio target's one link):
uplink in 2,104 frames/s, 1,144 KB/s, 556 bytes on average; out
1,446 frames/s, 1,083 KB/s, 765 bytes (100 minutes, heavy load): Tor's
cells in TLS records over TCP, frames far under the MTU.

The virtio test target (`unikernel-virtio/`) takes its network device
too now (`config.ml`: `network @-> stackv4v6 @-> job`), and its build's
dune needs `(foreign_stubs (language c) (names manifest memstat_stubs))`
(`memstat_stubs.c`: the same readers as the mirage-xen patch); its
`mirage/main.ml` must be generated again from that `config.ml`. It runs
the janitor and the refresher, as the Xen unikernel does (before, it met
no hourly refresh).

**The netvm rebuild's warnings.** At a netvm's restart the old netfront's
close and a connect to the old backend fail with `Xs_protocol.Error
"EACCES"`: xenstored drops a dead domain's permission entries (XSA-322).
Those two lines are now at info; every other failure stays a warning
(the mirage-net-xen patch; `libregress/xen netfront_gone` plays it on a
stub, failing before the change; not run on Xen).

**`--pow-min-effort`** without a value, or given twice, no longer stops
the boot (Cmdliner refused it: exit 64); the last one counts
(`unikernel/bootopts.ml`, `regress bootopts`).

#### dom0's memory notices

The unikernel tells dom0 when memory goes wrong, through qrexec as it
sends the Tor status notices, using liteqube's own notice services:
`liteqube.Error+TEXT` (a critical desktop notice) and
`liteqube.Message+TEXT` (a normal one). liteqube's `1.Base` installs both
in dom0; they show the text as a notification titled with the calling
qube's name, and allow only the qubes liteqube creates, so
`lq-mirage-tor.sh install` adds their policy lines for `core-tor-u`.
Nothing of ours runs in dom0. The text is our own words and numbers only,
in the characters qrexec passes (`_` shows as a space), and each call is
at most 63 bytes (`Membudget.Alert.service`).

| notice (service, text) | when | what to do |
|---|---|---|
| `liteqube.Error`: `memory critical Npct send console log` | the memory level reaches critical (90% of the arena), or stays high (75%) for 5 minutes, or an `Out_of_memory` is caught, or the memory gates turn frames away (the uplink's, or all clients' together; one client past its own share does not count) | send the console log (`/var/log/xen/console/guest-core-tor-u.log`): it is a bug or a VM too small |
| `liteqube.Message`: `memory back to normal` | an episode that was told is over (normal for a minute) | nothing |
| `liteqube.Message`: `memory reclaimed BtoAMB peak KMB` | the insurance compaction ran (kept pools past 8 MB): arena in use before and after, its peak since boot | informational; if it repeats under normal use, send the log: it is sizing data |

Once per episode, at most one critical notice every 10 minutes (episodes
in between are counted, not told, nor their end), and one reclaimed
notice every 30 minutes. The status line (`lq-mirage-tor.sh status`)
ends with `mem-level=... mem-episodes=N compactions=N arena-peak=NMB`; it
still starts with `ready guard=<40 hex> `. Checks: `mem_alert` (a critical
level injected through a budget: one notice per episode, the rate
limit, the end, high held, an `Out_of_memory`, the gates), `mem_gate_full`
(a client filling its share: no notice; the uplink's gate full: one),
`mem_insurance_spike` and `mem_insurance_heavy`; `mem_alert_service`
(every call within qrexec's characters and 63 bytes, the cause text
never in it, numbers clamped). Under QEMU heavy load
(the virtio target logs what it would tell dom0): none in 180 minutes (two
runs), the level normal throughout, no compaction (kept pools at most
2.5 MB, footprint-unused at most 5.0 MB).

**The image.** `dist/qubes-tor.xen` built at `f0c167d`: 16,277,592 bytes,
sha256 `e749f5893ad0acb28eac1c7a80dbdfddbd27fd3ff93010c4beb59a71487f4332`
(`unix/regress` 205, all passing). Never booted. The image built at
`076061a` (`4348ae82…`) must not be booted: its consensus parse could be
made to spend seconds of CPU and to quote a directory's text before the
signatures were checked. To get the memory notices on the desktop, run
`lq-mirage-tor.sh install` again (it adds the policy lines for liteqube's
`Error` and `Message` services); the dnf proxy line moves only at `switch`
and `rollback` (otherwise edit it by hand).

**Not done.** An in-process emergency reinit (reset Tor and the clients
and compact, before the allocator fails) was prototyped and not adopted.

### The memory budget (2026-12-17, branch `feat/mem-bound`)

In this part, "this branch" is `feat/mem-bound` (up to `f3288bb`); what
the branches merged into it later add, and its figures with them, are in
[The merged branches under the budget](#the-merged-branches-under-the-budget-2026-12-17-branch-featintegrated).

**The crash.** On 2026-12-17 a `feat/onion-gso` image (96 MB, Xen PVH,
behind fw-net; a Whonix workstation with Tor Browser and Signal, torsocks
tools, sdwdate) logged eight `[Frontend-RX] Dropping a packet that failed
to assemble: Out of memory` in one second after 20 minutes, then `Fatal
error: allocation failure during minor GC`; the next boot died the same
way after 4 minutes. The arena (what malloc can hand out: the domain's
memory less the image, 88 MB of 96) was full: first the netfront could not
allocate a frame buffer, then the OCaml heap could not grow.

**Why** (measured under QEMU with the solo5 test unikernel: the same Tor
code, OCaml 5.3 and allocator; not measured on Xen, whose console showed
no memory figures):
- Live data after bootstrap is about 13 MB, the directory almost all of it
  (consensus 4.4 MB, microdescriptors 8.9 MB). But OCaml's major heap and
  every Cstruct share the one malloc arena, the receive path copies each
  byte about ten times (TCP segment, TLS record, cells), and at OCaml's
  default `space_overhead` (120) the heap grew to four times the live data.
  OCaml 5.3 keeps the pools it frees for itself (only `Gc.compact` returns
  them, and it must not be called), so the high-water mark is held for
  good. Under a load of downloads, onion fetches and slow readers the 96 MB
  VM died in three runs of three (in the last, with 86.5 of 87.9 MB in
  use and a heap of 66.7 MB).
- The memory policy made it worse. Below 25% free, a client SYN ran
  `Gc.full_major` and `Memory.trim`. In OCaml 5.3 a forced full major counts
  its work ahead of the allocation, and no automatic major slice runs for
  tens of MB: a copy of that policy took a QEMU VM from 62% free to dead in
  3 s, with the Xen crash's message. Tor Browser opens connections all the
  time, so it fired.
- Not the cause of this crash, but without a bound in bytes: a 60 s timer
  for every cell sent (on Xen and solo5 a cancelled timer stays queued until
  it would have fired: about 13 MB at 1 MB/s of upload); threads of frames
  waiting while output is stalled; IPv4 fragments from the netvm (over 100 MB
  in mirage-tcpip's reassembly cache); a refresh that downloaded the whole
  consensus every 5 to 10 minutes while the network had nothing newer. And
  under sustained traffic mirage-xen's main loop armed no new timer at all.

**The budget** (`tor/membudget.ml`, `unikernel/memory_pressure.ml`). One
figure is read at boot, the arena, and the rest follows from it:

| what | how much | 96 MB VM (88 MB arena) | 64 MB VM (56 MB arena) | past it |
|---|---|---|---|---|
| GC pacing | `space_overhead` 40 (OCaml's default 120; a `--space-overhead` boot option other than 120 is taken instead, by reading mirage's GC options: not tried), 25 past 55% of the arena in use, 15 past 70%; `custom_major_ratio` 20 | | | costs CPU only |
| data queued in Tor streams for readers that do not take it | arena / 12, 2 to 8 MB | 7.3 MB | 4.7 MB | the streams whose readers waited longest are dropped (C tor's OOM handler) |
| uplink frames whose thread has not finished | arena / 16, 1 to 8 MB, each frame charged its length + 1 KB | 5.5 MB | 3.5 MB | the frame is dropped, as a NIC drops what it has no buffer for; TCP sends it again |
| client frames whose thread has not finished, all clients | arena / 32, 1 to 4 MB; each client at most limit / (clients + 1); a client that goes gives its share back at once (its threads are not cancelled: its writes end and its connections are aborted) | 2.75 MB | 1.75 MB | the same |
| what client connections hold in the TCP stack (sent and not acknowledged, written and not sent, received and not read), all together | arena / 16, 1 to 8 MB; looked at every 256 KB handed to the stack and every second | 5.5 MB | 3.5 MB | the connections of the client holding the most are reset, the biggest first, down to 7/8 of it |
| sent and not acknowledged, per connection | 128 KB on a client connection; the receive window on the uplink | 128 KB / 2.75 MB | 128 KB / 1.75 MB | writes wait (the data stays in Tor's queue, where the queued-data budget counts it) |
| client connections | arena / 176 KB, 64 to 512 | 512 | 325 | refused (a reset) |
| half-open client connections (SYN-ACK sent) | arena / 344 KB, 32 to 256; a client at most limit / (clients + 1) | 256 | 166 | the SYN is dropped; the client retries |
| names in the DNS map | arena / 32 / 768 B, 1,024 to 8,192 (8,192 before: a client at the full rate, 20 new names a second for the 60 s TTL plus a burst of 300, holds about 1,500, so three such clients now fill it where six did) | 3,754 | 2,389 | the least recently used name older than its TTL goes; else SERVFAIL |
| listeners (one per destination port dialled) | 256 | | | all removed and registered again as SYNs come (connections keep theirs) |
| receive window offered to relays (uplink) | arena / 32, 256 KB to 4 MB | 2.75 MB | 1.75 MB | (a window) |
| out-of-order data on the uplink | the window and a quarter, at least 2 MB | 3.4 MB | 2.2 MB | the segment is dropped and sent again |
| IPv4 fragments from the netvm | none | | | dropped (Tor's TCP never needs them) |
| the onion-service proof-of-work solver's context (Equi-X tables, HashX scratch; branch `feat/onion-pow`) | one, 3,424 KB live, from the first solve until 5 minutes after the last | 3.3 MB | 3.3 MB | none at the high and critical levels: no solve starts, one under way stops, the context is dropped |
| control-port sessions (branch `feat/control-port`) | 32, 8 per client; a line buffer up to 10 KB each, their unacknowledged replies in the stack budget above | 0.3 MB | 0.3 MB | a FIN for a new one, or an idle one reset |

Levels, by the share of the arena in use (what malloc has handed out,
OCaml heap and bigarrays together, plus the stack; not the OCaml heap
alone): past 75% the level is high: queued stream data and what client
connections hold in the TCP stack are cut to half their budgets, idle
circuits are closed, the uplink's frame budget is halved, a consensus
refresh waits (the consensus held stays usable until valid-until + 24 h),
and no onion-service proof of work is solved: none starts, one under way
stops at its next yield, its request goes without a proof, and the
solver's 3.4 MB context is dropped. Past 90% it is critical: queued and
stack data are cut to a quarter and new connections are refused (packets
of existing connections always pass, so they can end); a SOCKS `RESOLVE`
or a control-port session comes as a new connection, so it is refused
too. Under 65% it is normal again.

A level must also end when what holds the arena is only OCaml's free
pools. OCaml 5.3 takes its heap from malloc in pools and never gives
one back (a pool the GC empties goes to OCaml's free list,
`runtime/shared_heap.c` `pool_release`; only compaction frees it), so
after a burst the arena in use stays near its high-water mark while the
OCaml heap shrinks, and a level entered then would have lasted until
reboot (past 90%: every new connection refused). So when the arena in
use has not grown by 1% for 30 s (past its highest of the last 10 to 20
minutes, so a use that swings by a few percent has not grown) and what
is in use less the estimated kept pools (the heap's high-water mark less
the heap now, from
`Gc.quick_stat`; at most what is in use less the heap) is under the
level's exit mark, those pools count as free (a line says so, and
`kept-pools-credit` shows it), until the arena in use passes a mark:
arena / 32 past the 90% where critical begins otherwise (93.1%), or past
where it was when the pools were first counted, if that is more. The
credit shrinks as the heap grows back into the pools, and is brought up
again when what is in use less the pools has stayed under the level's
entry mark for 30 s (`regress mem_swings`: critical lasted for hours
without either).
Levels and the pacing go by what is in use less the
credit. The pools are free for OCaml only, not for Cstructs (malloc
hands those out from what is left), which is why the credit lapses on
growth. The estimate can count freed large blocks too (malloc took
those back), so it errs towards ending a level; the lapse on growth
bounds the error: critical comes at most arena / 32 later than without
the credit, or arena / 32 past a use that was above 90% already and did
not grow for 30 s. A peak of less than 30 s does not count for the mark
once it is over; a longer one sets the mark where it was, and that mark
comes down 10 to 20 minutes after the use has (`regress mem_after_peak`).
Use that passes the mark again and again is critical each time, and for
30 s after. After 10 minutes with no growth the mark
is set again where use is then, so a lapsed credit cannot leave a level
for good either (it did: no new credit came until use fell under 65%,
which with the pools kept may be never); with less than arena / 32 left
a credit comes only after those 10 minutes, and lapses after half of what
is left (growth must be able to end it). And with a credit the level
is never below high while less than arena / 8 is left to malloc: quiet
spells cannot walk malloc's use to the top at the normal level (`regress
mem_latch`). High, too, begins later with a credit than without: with what
is in use less the credit at 75%, or with less than arena / 8 left (87.5%
in use), whichever comes first.
Each crossing is logged once (`memory: past 75% of the arena: ...`). The
guard's channel and the consensus are never shed. Nothing forces a
collection at run time: no `Gc.full_major`, no `Gc.compact`, and no
`Gc.stat` (a full major in OCaml 5.3); the figures come from
`Gc.quick_stat` and ocaml-solo5's allocator counter. The budget is looked
at every second and every 256 KB of frames, so it follows a burst when
timers are late.

Also: a channel's write deadline is one watchdog per channel, and a
directory reply's idle limit one per reply, not a timer per cell or read;
`patches/mirage-xen-9.0.1.patch` arms new timers on every iteration of the
main loop; a refresh sends `If-Modified-Since` as C tor does, and a cache
with nothing newer answers 304 with no body; flag sets and exit policies
are shared between the records that repeat them.

**The memory line.** Every minute on the console, one line of this form
(wrapped here; the first part is from a QEMU run, the rest shows the
fields):

    [mem] heap=12730KB top-heap=17788KB arena-used=20450KB/89992KB (23%) peak=21141KB kept-pools-credit=0KB gc-o=40
      level=normal malloc=NKB uplink-frames-inflight=NKB (N, peak NKB, budget NKB) uplink-frames-dropped=N
      client-frames-inflight=NKB client-frames-dropped=N flows=N/N control-sessions=N circuits=N streams=N
      onion-descs=N onion-circs=N pow-solver=none pow-parked=N queued-for-clients=NKB/NKB client-stack=NKB/NKB
      client-stack-resets=N

`heap`, `top-heap`: the OCaml major heap now and its high-water mark;
`arena-used`: what malloc has handed out, OCaml heap and bigarrays
included, plus the stack, of the arena; `peak`: the most in use seen;
`kept-pools-credit`: OCaml's kept pools counted as free (above);
`gc-o`: the `space_overhead` in force; `malloc`: the allocator's counter
alone; frames in flight and dropped at the gates (since boot: a client
that leaves does not take its count with it); `flows`: Tor's TCP
connections on the uplink / client connections; control-port sessions;
circuits, streams, onion descriptors cached and rendezvous circuits held;
whether the proof-of-work solver's context is held (3.4 MB) and the
onion connections waiting for the solver; data queued for clients
and its budget now; what client connections hold in the TCP stack, its
budget now, and the connections reset for it. The status line (`liteqube.TorStatus`) keeps its
start (`ready guard=FP ...`, which `lq-mirage-tor.sh pin-guard` reads)
and ends with the memory fields, in this form: `mem=23% heap=12MB
peak=20MB frames-dropped=0` (the arena in use, the OCaml heap, the most
in use seen, frames dropped at the gates).

**Measured** under QEMU (TCG, the solo5 test unikernel with the same
budget, not the Xen image: no netfront, no gates, no uplink window there),
with a load through its SOCKS port: one 8 MB HTTPS download, six in
parallel, 24 fetches from two onion services, 30 readers at 2 KB/s with a
fast download beside them, then 30 readers at 1 B/s with another:

| VM | build | lowest arena free | most in use | OCaml heap high-water | most queued in streams | outcome |
|---|---|---|---|---|---|---|
| 96 MB | `96c8196` (o=120; the test image has no client side, so the old policy's forced collection never ran: the pacing alone) | 2% | 86.5 MB | 78.6 MB | 5.2 MB | **died** in the slow readers (`exception Out of memory`), as in two earlier runs |
| 96 MB | `96c8196` with only o=40 (earlier runs) | 43–48% | 46.6–50.2 MB | | 6.9 MB | survived |
| 96 MB | this branch | **64%** | **31.8 MB** | 26.3 MB | 6.9 MB | survived; no forced collection; level stayed normal; one download (P5's fast one) ended early, at 6.0 of 8.3 MB, unexplained (below) |
| 64 MB | `96c8196` with only o=40 (an earlier run) | 10% | 50.5 MB | | 6.9 MB | survived, barely |
| 64 MB | this branch | **50%** | **28.0 MB** | 22.5 MB | 4.8 MB (budget 4.7 MB) | survived; at the budget the stalled readers' streams were dropped, as meant |
| 40 MB | this branch (32 MB arena) | 29% | 22.7 MB | 19.3 MB | 2.6 MB (budget 2.7 MB) | survived, every download intact; 40 stalled readers' streams dropped at the budget; the pacing went to 25 past 55% |
| 30 MB | this branch (22 MB arena) | 20% | 17.6 MB | 15.6 MB | 1.0 MB (1 MB while high) | survived, every download and onion fetch intact; high from the six downloads on (the pacing at 15); critical (90%) never reached |
| 34 MB | this branch (26 MB arena) | 25% | 20.0 MB | 16.3 MB | 2.1 MB (budget 2 MB, 1 MB while high) | survived, every download and onion fetch intact; past 75% twice (one line each, queued data halved, idle circuits closed), normal again in between; still high at 69% after the load: that VM sits at about 67% with no load, above the 65% at which the level ends (before the kept-pools credit; rerun below) |
| 96 MB | this branch with the second round's budget (kept-pools credit; the test image has no client side) | 60% | 35.1 MB | 29.6 MB | 6.9 MB | survived, every download and onion fetch intact; level stayed normal, no credit taken |
| 34 MB | the same | 24% | 19.7 MB | 16.2 MB | 2.2 MB | survived, every download intact, 23 of 24 onion fetches (one onion service's setup failed); 52 stalled readers' streams dropped at the budget; past 75% twice, and each time, after 30 s without growth, about 2.2 and 2.6 MB of OCaml's kept pools were counted as free and the level was normal again (at 62% and 72% in use); normal at 69% after the load, `space_overhead` 25 |

Downloads that broke without a cause found (this branch's test image, at
96 MB, not out of memory): in the first load run above, P5's fast download
ended at 6.0 of 8.3 MB; in a later run of the same image one of P2's six
stopped at 1.8 MB for 900 s, nothing logged. Rerun as P2 and P5 alone, with
`--max-time` and curl's stall abort, three rounds of `96c8196` and this
branch side by side: `96c8196` ran out of memory in two of three (in P5,
which ended one of its downloads), this branch had one P2 download stop
at 3.2 MB (no data for 60 s; nothing logged, the uplink quiet, other
streams fine afterwards) and, in the same round, P5's fast download end at
4.1 MB with an unclean end of TLS (the stream ended; nothing logged). Both
P2 stalls began within seconds of the consensus refresh, which lands in
P2 and on this branch is answered 304 where `96c8196` downloads the whole
consensus: the first at about 14:22:20 (refresh 14:22:17 to 22), the
second at about 15:09:45 (refresh 15:09:35 to 41, its directory circuit
closed at 41). Five more rounds of P2 alone, with that refresh and
without it: 60 downloads, none broken; in the mock, six streams of 2 MB
while 30 refreshes in a row were answered 304 all came whole (`regress
refresh_304_streams`). Nothing on the stream path differs between the two
trees (the branch changed the channel's write deadline into one watchdog,
and a directory reply's idle limit). One stall in the 84 P2 downloads of
these runs on this branch (the table's last row: all intact), none in the
18 on `96c8196`: too few to tell. Unexplained; the timing points at the
304 refresh, which a VM takes every 5 to 10 minutes.

The consensus refresh protocol of `scripts/memrefresh.sh` at 96 MB (an
8 MB download, a refresh forced 25 s after bootstrap, a second download):

| build | after bootstrap | lowest free | most in use | OCaml heap high-water |
|---|---|---|---|---|
| `96c8196` | 38.9 MB in use (56% free), heap 33.3 MB | 25% | 66.1 MB | 58.7 MB |
| this branch | 14.4 MB in use (84% free), heap 9.3 MB | 70% | 26.5 MB | 22.6 MB |

Both downloads were intact in both runs (408 and 510 KB/s before, 452 and
530 KB/s after). On this branch the bootstrap's fallback served an older
consensus and the refresh found a newer one, a full download and parse;
before, the refresh downloaded the same consensus again (now a 304).

The directory, parsed (unix, the December consensus and C tor's cached
microdescriptors without their family lines, as today's network serves
them): consensus 4.39 MB (456 bytes a relay) and 9,842 microdescriptors
8.87 MB (945 bytes each) before, 2.00 MB (207) and 3.01 MB (320) now: 13.3
to 5.0 MB. With the family lines the June network still served, 67.3 MB
before and 28.2 MB now (family members are shared strings; an array per
family would save about 12 MB more).

**Throughput.** Would smaller buffers hurt? They would if they carried
traffic, so none that do was made smaller; the one buffer that limited
throughput was made larger. A relay can send at most one receive window
per round trip, and the uplink offered 256 KB to every relay: 21 Mbit/s at
100 ms. Measured with `regress bulk uplink` (a relay on a simulated link
sending 64 KB frames as fast as the window lets it, into a stack of ours
that made the connection, as the uplink does):

| link, round trip | `96c8196` (256 KB) | this branch (2.75 MB at 96 MB) |
|---|---|---|
| 100 Mbit/s, 50 ms | 37.1 Mbit/s | 95.1 Mbit/s |
| 100 Mbit/s, 100 ms | 19.7 Mbit/s | 93.5 Mbit/s |
| 100 Mbit/s, 200 ms | 10.3 Mbit/s | 93.6 Mbit/s |
| 100 Mbit/s, 100 ms, one frame lost | 19.2 Mbit/s | 92.8 Mbit/s |
| 50 Mbit/s, 200 ms | 10.1 Mbit/s | 48.0 Mbit/s |

The window costs memory only as out-of-order data after a loss (bounded
above): the guard link's reader never waits, every cell is handled as it
comes. A connection whose reader did stop would hold up to its window:
with the regression checks run at 2.75 MB instead of 256 KB, eight
unread connections held 20 MB of frames (1.5 MB before), and 40
connections with out-of-order frames 3.4 MB (the stack's budget at this
window; the check expects the old 2 MB). The same harness, with every
frame through the gate in ring batches of up to 1 MB: at most 65 KB in
flight and none refused, at the full and at the halved budget. With 1448-byte frames (a netvm that does not aggregate) one loss
cost nothing measurable either (53.0 and 52.4 Mbit/s; something other than
the window limited both, likely the simulator's one timer per frame,
about 4,600 a second). On the client side a vif's round trip is
microseconds: 16 KB windows stay. Tor's own windows (500 cells a stream,
1000 a circuit) are the protocol's and unchanged. The gates and the
queued-data budget bite only on threads that wait or readers that stall:
a reader that keeps up holds nothing.

One buffer that carries traffic did get smaller: what a client connection
may keep sent and not acknowledged, which was the client's to choose (up
to 1 GB), is now 128 KB, and the uplink's is its receive window. A client
that reads keeps far less than that in flight; the cap only stops one that
does not from pinning more. Measured with `regress bulk term 32 policy`
on a link with a one-way delay (`WIRE_DELAY_US`), no cap
(`TERM_TX_KB=0`) against the cap, two runs each, interleaved, MB/s: no
delay 26.2, 24.6 against 28.6, 28.2; 0.5 ms 21.7, 19.8 against 19.5,
20.2; 1 ms 17.0, 18.4 against 18.1, 19.2; 2 ms 16.6, 17.4 against 15.7,
17.8: the CPU decides, not the cap (64 KB did slow it at 2 ms, which is
why the cap is 128 KB). A Tor stream moves a few MB/s. `regress bulk
term 16 policy`, six runs each, interleaved with `195610c`: medians 27.5
MB/s and 0.036 CPU s/MB before, 26.9 MB/s and 0.037 s/MB now, within
the noise (23.9 to 30.0 now, 26.4 to 29.9 before). `regress bulk uplink`
now: 96.4, 95.8 and 95.2 Mbit/s at 50, 100 and 200 ms on 100 Mbit/s, 95.5
with a frame lost, 48.9 on 50 Mbit/s at 200 ms, as before. Uploads
through the uplink's cap are not measured (`regress bulk` has no upload
mode); the cap is the same bandwidth-delay product the download window
was sized for.

What the pacing costs is CPU: the major GC runs more often. An earlier
measurement of the unix SOCKS path (torcat, two 8 MB downloads, three runs
each) gave 0.064 s/MB with o=120 and 0.078 s/MB with o=40 (+20%; one core
still moves about 12.8 MB/s, 100 Mbit/s of Tor payload). `regress bulk term 16 policy` (a download through
Term's splice to a client stack, the mock network's Tor stream, with each
tree's memory policy), six runs each, interleaved, on a lightly loaded
machine: `96c8196` 26.5 MB/s and 0.037 s/MB (medians), this branch 24.0
MB/s and 0.041 s/MB, about 10% more CPU per MB; a sweep of o=40 to 120
on this branch did not separate from the noise. Live `torcat` downloads of an
8 MB file (torcat has the library's changes, not the budget), four rounds
each, alternating which went first: alone 0.10–2.34 MB/s before and
0.49–1.57 after; four at once, the sum of their rates 2.98–4.41 MB/s
before and 1.97–5.68 after: the circuits decide. Under QEMU (TCG, three
interleaved pairs, the one download and the six of the load above): one
download 789–913 KB/s before, 822–1,135 after; the six together (sum of
their rates) 1.32–1.44 MB/s before and 1.28–1.33 after, about 4% less,
with six times the major collections (87–90 against 536–559): under
emulation, where the CPU is scarce, the pacing's cost shows a little.

The 34 MB run is the one where the levels acted on the real allocator: a
VM that small lives near them, and idles at the high level (budgets halved,
a refresh waiting until the consensus's valid-until). New connections
were accepted while the level was high; only critical refuses them, and it
ends below 85%. Critical was never reached, not even at 30 MB: refusing
connections and leaving that level are untested on a real allocator.

**The worst case under the bounds** (as of this branch; recomputed on
2026-12-18 with the growth audit's changes, 62.5 MB, 71%: see
[Bounded growth](#bounded-growth-2026-12-18-branch-feathygiene)) (96 MB VM, 88 MB arena), checked
by `regress client_bounds` from measured costs (`regress bulk costs`: a
client connection 10.4 KB of OCaml heap with no data, a half-open one
6.9 KB, a name 322 bytes with a 60-character name). What a hostile client
reaches, all of it a share of the arena now: 512 connections 5.1 MB, 256
half-open ones 1.7 MB, their data in the TCP stack 8.3 MB (the budget and
one look's slack, 5.8 MB, and what each segment and write has beside it
in the heap, at most 0.45 bytes a byte: `regress small_mss`), 3,754 names with their place in the use queue and the
addresses cooling off 4.6 MB, 256 listeners (nothing), client frames in
flight 2.75 MB, queued stream data 7.9 MB (with each cell's overhead),
Tor streams and circuits about 1 MB: 31 MB. The rest of the VM at its
worst at the same time: the directory 5 MB and a refresh's second copy
9.5 MB, rings and onion caches 3 MB, uplink frames in flight 5.5 MB, its
out-of-order data 3.4 MB and its unacknowledged data 2.75 MB, 4.0 MB with
its bookkeeping (one TLS record a cell, so segments of about 543 bytes,
taken at the client side's 0.45; not measured on the uplink): 30 MB. All
of it is 61.8 MB, 70% of the arena (62.1 MB, 71%, with the control port's
sessions, and 65.4 MB, 74%, with the proof-of-work solver, which is
dropped at 75%: see [The merged branches under the budget](#the-merged-branches-under-the-budget-2026-12-17-branch-featintegrated)), before the GC's slack on the part in
the OCaml heap (o=25 past 55% in use, 15 past 70%); the levels then
shed (queued and stack data halved past 75%). Before this, the client
side had fixed limits and one without a limit in bytes: a client could
keep up to its advertised window (up to 1 GB) and congestion window
unacknowledged per connection (measured: 92 MB with four connections,
more than the arena), out of reach of the queued-data budget. At 64 MB
(56 MB arena) the same sum is 47.2 MB, 84% (50.8 MB, 91%, with the control sessions and the solver, which the high level drops): there the levels are part of
the bound, not a margin. The heaviest honest load measured (above)
peaked at 32 MB in use at 96 MB.

**Next steps** (not done here):
- fewer copies on the receive path: each byte from the guard is copied
  about ten times (tls-mirage to a string, the TLS fragment buffer, the
  record, the plaintext, back to a Cstruct, to a string, the cell buffer);
  that is the churn the pacing pays for in CPU;
- (done 2026-12-18, see [Bounded growth](#bounded-growth-2026-12-18-branch-feathygiene))
  a consensus fetch into one buffer instead of pieces joined (3.9 MB less
  at the switch), and a parser that does not hold the whole text;
- (done 2026-12-18) family lines (none on today's network; June's would hold 25 MB here,
  58 MB before): each family as one shared array or set, as C tor's
  `nodefamily` does;
- (done 2026-12-18) an onion-service setup abandoned at its deadline goes on to the next
  directory or introduction point (kilobytes each);
- (dropped 2026-12-18: at most 64 KB, one frame at a time) a client frame's declared size is allocated before it is checked (up to
  64 KB, transient; a netback change in mirage-net-xen);
- the virtio test image's main loop has mirage-xen's timer problem too
  (mirage-solo5);
- the client side's gates (frames in flight, each client's share), the
  stack budget, the half-open limit and the listener table are measured
  only in the unix harness: the virtio test image has no client side. A
  client's share of the frame gate shrinks with the clients attached
  (312 KB with 8); a well client's frames did not pile up at that share
  (`regress gate_batch`), but that client's reader takes data at once: an
  upload faster than Tor takes it parks frames, at that share unmeasured.

**Recommendation: 96 MB**, what `lq-mirage-tor.sh` and liteqube use; it
leaves about two thirds of the arena free under the load above. 64 MB
passed the same load with half its arena free (`96c8196` with only the
pacing went down to 10%), so it looks feasible: try it with
`LQ_MIRAGE_TOR_MEM=64`, and keep 96 MB the default until a Xen run with
several client qubes says otherwise. Xen netback buffers for each client
vif are not in these numbers, and the figures are from QEMU: the `[mem]`
line is there to check them on Xen.

### The merged branches under the budget (2026-12-17, branch `feat/integrated`)

`feat/integrated` is `feat/mem-bound` with `feat/socks-resolve`,
`feat/onion-pow` and `feat/control-port` merged into it. Each of the three
was written against the tree before the budget, so what each adds that
holds memory, waits or counts against a limit was put under the budget's
rules after the merge:

| what | bound | 96 MB VM | 64 MB VM | past it |
|---|---|---|---|---|
| the proof-of-work solver's context (Equi-X tables, HashX scratch) | one, 3,424 KB live (`Obj.reachable_words`), made at the first solve, dropped 5 minutes after the last; at most 8 connections wait for it or solve, 4 per client | 3.3 MB | 3.3 MB | at the high and critical levels no solve starts, one under way stops at its next yield (about a millisecond), and the context is dropped (also by `shed_idle` when no solve holds it); the request goes without a proof, as when its solving budget runs out |
| what a client sends while its stream is being set up (`watch_client`, from the proof-of-work branch) | 16 KB and a read per connection, charged to the connection in the client stack's budget while it is kept | within the 5.5 MB | within the 3.5 MB | as for the stack budget: the client holding the most is reset |
| SOCKS `RESOLVE` lookups | a stream slot each (128, 64 per client, less the reserves of the other clients attached: see [The review of the fixes](#the-review-of-the-fixes-2026-12-17-branch-featintegrated)) from the request to the answer; ended at 120 s, or at once when the client goes (its end of file, a reset) | in the 1 MB of streams | the same | refused like a stream |
| control-port sessions | 32, 8 per client; a line buffer up to 10 KB; unacknowledged replies at most 1 KB and one reply, in the client stack's budget | 0.3 MB | 0.3 MB | a FIN for the newcomer, or the longest-idle session of a client over its fair share is reset |

Before this, the client side's data read while a stream was set up left
the stack (where the stack budget counted it) for a queue of its own, and
the receive window it freed took as much again: several MB over 512
connections that no budget saw (`regress watch_kept`). A `RESOLVE` whose
client had gone kept its stream slot and its connection until the exit
answered or 120 s passed (`regress resolve_gone`). And the solver's 3.4 MB
stayed whatever the level (`regress pow_memory`).

**The worst case**, as above but with these (`regress client_bounds`):
everything that may be held at once at its bound is 62.1 MB, 71% of a
96 MB VM's arena, the control sessions' 0.3 MB included (58.4 MB, 66%,
before the stack's bookkeeping was counted: see [The review of the
fixes](#the-review-of-the-fixes-2026-12-17-branch-featintegrated)). The
solver exists only below the high level: with it, 65.4 MB, 74%, under the
75% at which it is dropped. At 64 MB the same sums are 47.5 and 50.8 MB of
56 (85% and 91%): there, as before, the levels are part of the bound.

**Timers and waits.** None of the merged code starts a timer per read or
per cell. A `RESOLVE` has one deadline (120 s) and, inside
`Client.lookup`, one timer per try for its circuit and one for its
answer, at most 12 tries; a client going ends it through the connection's
own promise, not a timer. A proof-of-work solve has one budget timer (at
most 120 s); it yields with `Lwt.pause`, not a sleep; a join waiting on
it sleeps one second at a time while it solves, at most 10 s at a time
otherwise. A control session has one watchdog tick a second, only while a
line is partial or a reply unacknowledged, and polls its client's
acknowledgements every 50 ms only while the client is behind. Each such
site carries a `bound:` note. (This said that `check-bounds.sh`, with a
baseline taken at the merge, found no site without one; neither was in
the tree then. Since 2026-12-18 both are, and `dune runtest` and
`scripts/pack-tor.sh` run them: see [Bounded growth](#bounded-growth-2026-12-18-branch-feathygiene).)

**Fixed limits.** The counts of streams (128), pooled circuits (64),
builds (4 at once, 32 waiting), connections waiting for the solver (8)
and control sessions (32) do not follow the arena: each unit costs little
beside the budgets above, and the worst case counts them at these
numbers. In a VM smaller than 96 MB they are the same, so their share of
the arena grows.

**The `[mem]` line** shows `control-sessions`, `pow-solver` (`held` or
`none`) and `pow-parked`.

**Throughput**, the merged tree against `f3288bb` (`feat/mem-bound`),
interleaved: `regress bulk term 16 policy` (a client dials through the
transparent path, so its request goes through `watch_client`, and the
download through `splice` and the stack budget), six runs each, medians
26.4 MB/s and 0.037 CPU s/MB merged against 25.0 MB/s and 0.039 s/MB
(23.2 to 29.5 merged, 22.6 to 27.4 before: within the noise);
`regress bulk uplink 100 100 0 5`, five runs each, medians 95.6 Mbit/s
merged and 95.5 before (94.8 to 95.8, 94.6 to 95.7). No regression.

### The memory budget's open issues, fixed (2026-12-17, branch `feat/integrated`)

The final review of `feat/mem-bound` left eight issues open, two of them
found by the control port's review; all are fixed here, after the
merges, each with a `unix/regress` check that fails on the commit before
its fix (logs of both runs kept with the work; `tcp_keepalive` shows
behaviour kept, and `stall_note` a debug line, so neither of those two
fails before):

- **A connection held its handshake frame for its whole life**
  (`regress gate_latch`). mirage-tcpip hands a new connection to its
  listener inside the thread of the ACK that completes the handshake, and
  waits for the callback; ours lives as long as the connection. Each open
  connection so kept about 1.08 KB of its client's frame gate, and with 10
  clients attached 243 open connections latched a client's share: every
  later frame of it (data, ACKs, FINs, resets) was dropped until
  connections ended on our side. `Term.tcp_input` now runs the callback in
  a thread of its own; every wait under it (SOCKS, `RESOLVE`, transparent,
  proof of work, control sessions) ends on the connection's abort or end,
  as their checks show.
- **A departed client could close the guard channel** (`regress
  retire_inflight`). `Gate.retire` cancelled the threads of a departed
  client's frames, and a cancelled thread inside `Channel.send_with`,
  writing a cell while the uplink was busy with another, failed the write:
  the channel closed with every circuit of every client. Any cancel did
  the same: a client's FIN during a `RESOLVE` whose cell waited on the
  link closed the guard channel (found while checking this; the check
  shows both). `Gate.retire` cancels nothing now (the client's writes end
  when it goes, its connections are aborted, and its ARP replies end as
  its other writes do), and `send_with` never cuts a cell: a writer
  cancelled while it waits for the lock gives up its write; one cancelled
  after gets its cancel at once while its cell is written whole behind it
  (a first version that ignored such a cancel left a `RESOLVE` whose client
  had gone holding its stream slot and sending another cell); a cancel
  never closes the channel.
- **Half-open connections** (`regress half_open_three`): each client had a
  fixed half, so two clients that never completed their handshakes locked
  every other out. A share is now limit / (clients attached + 1), as the
  frame gate shares.
- **A level could still last until reboot** (`regress mem_latch`): see the
  levels above (a new mark after 10 minutes without growth; high, not
  normal, with less than arena / 8 left to malloc; near the top, a credit
  that half of what is left ends).
- **340 bytes per segment for 5 minutes, on every client connection**
  (`regress ack_flood`). The control port's review measured 7.3 MB of
  heap for 21,740 segments that did not advance their ACK (29 MB over four
  connections, the same at SOCKS 9050) and guessed at the stack's ACK
  handling. A `Gc.Memprof` probe found the real holder: every segment a
  connection received refreshed its TCP keep-alive, which cancelled the
  timer and started another, and a cancelled sleep stays queued until it
  would have fired (5 minutes). Honest traffic paid it too: each ACK of a
  download, each segment of an upload. The patch to mirage-tcpip now only
  moves the keep-alive's start; the timer that sleeps wakes when due and
  sleeps for what remains (probe times unchanged, `regress
  tcp_keepalive`: first probe 6 minutes after the last segment, gone at
  11). With the client's output stalled the probe found one more, and
  the code another: each such segment's thread waited to hand its ACK to the transmit side (one
  thread per segment in the client's gate, until the gate dropped all its
  frames, as did ACKs of data never sent, each answered by a challenge
  ACK), and each partial ACK in fast recovery started a retransmission
  that waited for ever, outside any gate. One ACK now waits for the
  transmit side at a time (later ones fold into it, as it reads the
  window when taken), challenge ACKs go out one at a time, and one fast
  retransmission is on its way at most. Measured: +0.02 MB of heap for
  the same flood (was +7.3 MB); 30,000 duplicate ACKs, and 30,000 ACKs of
  data never sent, with the output stalled, through a 10-client share: no
  frame dropped (was 29,753 and 28,756); in fast recovery with the output
  stalled, 20,000 partial ACKs left 2 writes waiting (20,002 with the
  patch's guard taken out; this case came with the review of these fixes,
  see below; since a partial ACK trims its segment on every connection,
  only the ones that go past what was sent again ask for more: 1 write
  waits, 23 without the guard, with 20 KB in flight). On Xen the holder
  would be mirage-xen's sleep queue, which keeps a cancelled sleep until
  it reaches the front; that is read from its source, not measured.
- **The congestion window grew on every ACK** (`regress cwnd_rule`): also
  on ACKs that acknowledged nothing; with the cap lifted, 2000 ACKs that
  only changed the window put 2.9 MB in flight on one connection. Now, as
  RFC 5681: only an ACK of new data grows it, in slow start by at most
  what it acknowledges (no ACK division either), from RFC 5681's initial
  window (3 MSS; it was 2, and the ACK of our SYN used to add an MSS).
  Fast recovery still inflates cwnd by an MSS per duplicate (RFC 5681
  3.2), but no further than its entry window plus the flight at its
  start: 2000 duplicates of one ACK put 2.9 MB in flight with the cap
  lifted, now 8 KB. The caps stay: 128 KB per
  client connection (control sessions included), the uplink window on the
  uplink (set on the stack before any connection); the image has no other
  stack. The upload ramp is measured by `regress bulk upload` (new: our
  stack sends to a relay over a simulated link, the relay's ACKs handed
  over in batches each millisecond as the netfront does; optionally one
  segment lost): below, no cost.
- **A stalled stream says why** (`regress stall_note`): a stream with no
  data from Tor for 30 s gets one debug line from splice's watchdog (no
  timer of its own), at most 10 a minute: its windows and its circuit's,
  the channel's write state, its client connection's bytes in the stack.
  It is for the next unexplained stall like the one in 84 downloads under
  QEMU right after a 304 refresh; the 304 checks pass.
- The control port's counts in this README (above).

**Throughput**, interleaved (the order rotated each round): the merge
(`cde5df5`), the tree just before the cwnd rule (`6a487fa`) and the fixed
tree (`0cd7199`), medians (ranges):

| harness | `cde5df5` | `6a487fa` | fixed |
|---|---|---|---|
| `bulk term 16 policy` (6 runs), MB/s | 27.1 (24.8 to 31.2) | 28.3 (21.8 to 31.1) | 28.5 (27.4 to 32.3) |
| the same, CPU s/MB | 0.036 | 0.035 | 0.034 |
| `bulk uplink 100 100 0 5` (5 runs), Mbit/s | 95.1 (94.7 to 95.5) | 95.6 (94.8 to 95.8) | 95.5 (95.1 to 95.8) |
| `bulk upload 100 100 8`: MB acknowledged at 1 s / 2 s; Mbit/s after | 0.21 / 1.76; 86.5 | 0.21 / 1.93; 87.5 | 0.28 / 2.35; 88.9 |
| `bulk upload 100 20 5`: at 1 s / 2 s; Mbit/s after | 8.23 / 19.82; 97.2 | 8.34 / 19.92; 97.2 | 8.41 / 19.99; 97.2 |
| `bulk upload 100 100 8 4` (a segment lost at 4 MB): the relay has it after, s; MB in all | 0.104; 20.9 | 0.103; 20.5 | 0.104 (0.102 to 0.159); 20.6 |

No regression: downloads, the uplink's downloads and uploads as before,
the upload ramp a little faster (the initial window), and a loss still
recovered by a fast retransmission within a round trip, the relay's
duplicate ACKs arriving in batches (the one ACK waiting for the transmit
side folds those that arrive together; three still get through). After
a loss at 100 ms all three settle near 26 Mbit/s: mirage-tcpip's
congestion avoidance, unchanged here.

**Not yet** (known, deferred): retiring a client's old circuits at
NEWNYM (`Tor.Client.newnym ~owner`); a probe or latch for the control
port's `status/circuit-established`; an adaptive circuit build timeout;
proof-of-work joins holding a build slot through rendezvous rounds;
CONNECT hosts parsed through `Ipaddr`. (`Client.create` falling back
silently when the guard's microdescriptor could not be fetched: fixed,
see [The guard's microdescriptor at bootstrap](#the-guards-microdescriptor-at-bootstrap-2026-12-17-branch-featintegrated).)

### The review of the fixes (2026-12-17, branch `feat/integrated`)

A review of the fixes above found seven issues. Two are fixed with a new
`unix/regress` check each that fails before its fix (`small_mss`,
`stream_reserve`); one with a new case in `ack_flood` that fails with the
patch's guard taken out; four were comments, a log line, code placement
and counts in this README (the logs of the runs kept with the work):

- **A client that advertised a tiny MSS** (`regress small_mss`): the
  stack takes an MSS down to 88, and sent such a client segments of 88
  bytes (58 at a cell's end). The tx cap (128 KB) and the stack budget
  count payload bytes, while each segment kept for retransmission has
  its bookkeeping beside the payload: 1.64 bytes of OCaml heap per byte
  held at MSS 88, against 0.35 at 1460 (16 pinned connections). The
  patch to mirage-tcpip now sends segments of at least 536 bytes (IPv4's
  default MSS, as FreeBSD's `minmss`) whatever the peer advertises: 0.40.
  No honest client on a Qubes vif (MTU 1500) is below that; the uplink
  takes the guard's MSS the same way. The worst case now counts that
  bookkeeping, at most 0.45 bytes a byte, which `small_mss` asserts, on
  the client side's data in the stack and on the uplink's unacknowledged
  data (one TLS record a cell, segments of about 543 bytes; not measured
  there): 62.1 MB at 96 MB, 71% (was 58.4 MB, 66%), and 65.4 MB, 74%,
  with the solver, below the 75% at which it is dropped (see the worst
  case above; `client_bounds`' margin is now 72%, was 70%).
- **Two clients could take every Tor stream** (`regress
  stream_reserve`): `Tor.Client` gave each named client half of the 128
  streams, of the 32 circuit waits and of the 64 pooled circuits, the
  pattern `half_open_three` fixed for half-open connections. Two clients that filled theirs locked
  every other out, and `RESOLVE` made it cheap: a lookup the exit never
  answers holds its stream for 120 s. With three clients attached, a
  third's `RESOLVE` and `CONNECT` were refused. Now each other attached
  client keeps a reserve of limit / (2 x clients attached), less what it
  holds, so that at most half of a limit is reserved: with three attached
  the two take 64 and 43 streams and the third gets its 21 (8 each with
  eight attached); circuit waits and pooled circuits that carry streams
  the same (two clients holding silent `RESOLVE`s on 32 keys each had
  every circuit of the pool, and a third's `CONNECT` was refused "too many
  circuits"; now they hold 32 and 22 and the third gets in). A client
  alone, or none attached, keeps half as before, and an honest client among idle ones loses nothing (64 of 128
  with seven others reserving 56). Term hands `Tor.Client` the attached
  clients' names once it is up.
- **`ack_flood` did not test fast recovery**: its case "partial ACKs in
  fast recovery" acknowledged a download that was all acknowledged, so
  every ACK was for data never sent and took the challenge-ACK path. That
  case is relabelled, and a real one added: a download's last segments
  unacknowledged, the output stalled, three duplicates (fast recovery and
  its retransmission), then 20,000 partial ACKs, one byte into the first
  unacknowledged segment (which the stack then kept whole, so each such
  ACK retransmitted again): 2 writes left waiting on the stalled output,
  and 20,002 with the patch's one-fast-retransmission guard taken out.
- **Comments and a log line**: `stall_note` had come between `splice`
  and its comment; the memory credit's log line printed the 30 s quiet
  time where the wait near the top is 600 s; the keep-alive's bound note
  now says that a stopped connection's cancelled sleep stays queued up to
  5 minutes (the SYN rate times 5 minutes bounds them); a client's share
  of the frame gate is limit / (clients + 1), not half; a solve at effort
  800 takes 36 s on average (400 x 0.09 s), not 28.
- **Counts in this README**: `feat/mem-bound` added 20 checks, not 10 (its
  status row now says which were shown failing where);
  `memshim_96c8196.ml.in` builds the first round's ten `mem_` checks with
  `regress.ml`, `mock.ml` and `raw.ml` of `195610c`, as its header says,
  not every memory check.

**Throughput**, interleaved (the order alternated each round), `46d38cd`
(before this round) against the new tree, medians (ranges):

| harness | `46d38cd` | new (`4d750d9`) |
|---|---|---|
| `bulk term 16 policy` (6 runs), MB/s | 25.2 (20.4 to 29.1) | 26.2 (19.2 to 27.7) |
| the same, CPU s/MB | 0.039 | 0.037 |
| `bulk uplink 100 100 0 5` (5 runs), Mbit/s | 95.3 (95.1 to 95.7) | 95.5 (95.4 to 95.6) |
| `bulk upload 100 100 8`: MB acknowledged at 1 s / 2 s; Mbit/s after | 0.28 / 2.15; 88.6 | 0.29 / 2.29; 88.6 |
| `bulk upload 100 20 5`: at 1 s / 2 s; Mbit/s after | 8.07 / 19.66; 97.2 | 8.30 / 19.89; 97.2 |
| `bulk upload 100 100 8 4` (a segment lost at 4 MB): the relay has it after, s; MB in all | 0.104; 20.5 | 0.104 (0.102 to 0.152); 20.1 |

No regression: every figure within the other's range (the MSS floor and
the reserves do nothing to an honest client with a 1460-byte MSS).

**Not yet**, besides the list above: a client that attaches after two
others filled their shares waits for their streams to end (a `RESOLVE`
within 120 s; an open stream lasts while it is used): nothing is taken
back from a client over its share. Build slots (4) are too few for a
reserve and keep their halves (proof-of-work joins parked for the solver
(8) did too, until half of them was kept for clients and calls that have
none), and onion-service circuits keep their fixed share (8 of
32 each): two clients can hold every build slot until their builds end (at
most 180 s each; joins that hold a slot through rendezvous rounds are on
the list above), and a request past the parked limit goes without a
proof.

### The guard's microdescriptor at bootstrap (2026-12-17, branch `feat/integrated`)

**The failure.** Live bootstraps sometimes stopped at `waiting for the
guard's microdescriptor` (`torcat`), or `guard: its microdescriptor is not
known yet` (`termtest live`), about one run in four. Not the guards named
in those runs: pinned to them, they bootstrap every time. The logs of the
failures all start with `using cached consensus` and one fallback
directory that never answers (198.58.117.187:9001, 94.142.244.24:22).
14 of the 200 fallbacks do not answer today. With a cached consensus,
`Client.create` asked one random fallback for the guard's microdescriptor
and dropped its failure without a word. No guard link opened without the
guard's Ed25519 identity, so nothing else was fetched either. The janitor
then asked one fallback a minute later, and backed off up to 30 minutes
between tries. `torcat` (no janitor) failed at once; `termtest live`
waited 300 s. The Xen image has no cache and always bootstraps cold:
there the guard's microdescriptor comes in the fallback's batch with the
consensus (it did in all 40 cold runs below), but a fallback that left it
out, or failed on that request, led to the same single tries.

**C tor** (`entrynodes.c`) needs a guard's descriptor only for traffic
(`need_descriptor = (usage == GUARD_USAGE_TRAFFIC)`): a directory guard
is used without it, and a missing descriptor is fetched again from other
directory sources. Now here too:
- Without the guard's microdescriptor, the guard link opens for directory
  requests only, checked by RSA identity as a fallback's link is, and every
  microdescriptor comes through it, the guard's own first. The CERTS cell
  still proves an Ed25519 identity (cross-certified by the RSA key). A
  circuit uses that link only if that identity is the one the
  microdescriptor names; any other link is closed and the next one demands
  it. What such a link serves is checked against the consensus.
- With a cached consensus, the guard is asked directly (no fallback).
- A fallback whose microdescriptor batch fails at a cold bootstrap no
  longer fails the bootstrap (the 3.6 MB consensus is not fetched again
  for it).
- While it is missing, the guard's microdescriptor is asked for first,
  from one source after another: the guard, fallbacks (never one twice in
  a round), a directory cache whose microdescriptor we hold (Ed25519
  checked), an authority. Sources other than the guard get it inside a
  batch of 500, so they cannot tell which relay is our guard. A round asks
  at most 3 sources, one at a time, starts none after 120 s, and gives each
  reply 60 s. `create` runs a round at once; the janitor runs the next ones
  30 s, 1, 2 and 4 minutes later, then every 5 minutes, for as long as it
  is missing. It never gives up.
- The status says what it waits for, in our own words only: `NOT READY
  (waiting for the guard's microdescriptor (N sources asked, none sent it;
  next round in S s))`.
- Every microdescriptor batch logs at debug what was asked and received
  (`DEBUG=1`).

Two new `unix/regress` checks, each failing at `660c9c7` (the log is kept
with the work):
- `guard_md_sources`: the guard and the first other source leave the
  guard's microdescriptor out, and one janitor step gets it. Then every
  source leaves it out for 20 minutes: 7 rounds of at most 3 sources, with
  the status saying so. Then they serve it again, and it is held at the
  next round.
- `guard_dir_link`: with no microdescriptor for the guard, everything
  comes through it on one RSA-only link, and a circuit then uses that link.
  An impostor with the guard's RSA key and another Ed25519 key may serve
  microdescriptors, but its link is closed and no circuit goes through it.

**Measured**, live, `torcat boot` (new: `create`, the janitor running,
`ready` polled every second for at most 300 s, then one request to
check.torproject.org). Each run had a fresh `HOME`; warm runs had a copy
of a cached consensus less than two hours old. Before: `660c9c7` plus the
debug lines (`d2e49d7`); after: `f3deefa`. 20 runs each:

| series | ready | time to ready, median / 90th percentile / max | over 60 s |
|---|---|---|---|
| cold, before | 20 of 20 | 11.4 / 18.3 / 39.5 s | 0 |
| cold, after | 20 of 20 | 12.4 / 24.2 / 54.8 s | 0 |
| warm, before | 20 of 20 (the janitor's) | 8.6 / 32.8 / 135.5 s | 2 |
| warm, after | 20 of 20 | 7.0 / 10.4 / 188.9 s | 1 |

- Warm, before: two runs drew a dead fallback (198.58.117.187:9001,
  99.9.12.152:9002) and were ready only after the janitor's fallback, at
  128 and 135 s. `torcat fetch` fails outright there.
- Warm, after: no run waited on a fallback. The 189 s run is a guard
  (FastnerRelay1) whose link opened but whose first batch stalled until the
  deadline (100 s). The guard's microdescriptor then came from the next
  source, a fallback, 2 s later, and the rest from the guard.
- Cold: the same before and after. The slowest after run had a dead first
  fallback (31 s).
- Pinned, after, warm: as215248tor9f three times in 6.5 to 6.9 s;
  ForPrivacyNET (42896CF6...) three times in 5.3 to 5.8 s.

**Not yet**:
- `termtest live` stops now and then at its transparent TLS step
  (`tls: attempted to write to a closed flow`) after a few seconds, with
  this change or without it (3 of 6 runs after it, 3 of 4 before it, the
  same cached consensus). HTTPS through `torcat socks` with curl worked
  each time. Not looked into yet.
- A slow guard still slows the first bulk fetch. In one run
before the change, sh97FR101R took 35 s per batch and 590 s in all. C tor
spreads microdescriptor requests over several directory sources, and
counts paths before it has them all; here one guard serves every batch,
and `create` waits for the round (at most 600 s).

### A review of the release candidate (2026-12-18, branch `feat/integrated`)

Three reports on `71a6e4f`, each checked here first.

**A client that reconnects as soon as it is refused.** Reported: through
`termtest bridge`, SOCKS RESOLVEs and transparent connections refused at
about 500 a second drove Term's stack to thousands of connections and
the harness out of memory (17 to 174 MB live in 16 s). That mechanism is
the harness's, not the unikernel's: the bridge handed segments to
`Term.tcp_input` without `~admit`, so every SYN got in, while
`clients.ml` (the only caller in `unikernel/`) passes `Term.admit_syn`
for every client segment. Measured offline (Tor never ready, `res.py`
with 16 threads, 60 s): without admission, 136,219 refusals, 6,500 to
8,100 connections in TIME_WAIT (2 s each) and 100 to 350 MB live; with
it, 632 refusals (10 a second, one client's share of the SYN rate), at
most 30 connections and at most 2.1 MB live. The bridge now admits as
`clients.ml` does, and keeps only the relays still running (it kept one
per connection). `regress refuse_flood` runs the flood through the real
path: three clients, 16 connections at a time each, half SOCKS RESOLVE
(a reply and a FIN), half transparent (a reset), for 60 s: about 1,300
admitted, at most about 50 connections in the stack, 2.5 MB live at
most, nothing left once the closed connections' keep-alive sleeps are
due (300 s).

The same check found the part that was real: a client that does not
acknowledge our reply and FIN. A flow left Term's table as soon as its
FIN was queued; the connection stayed in the stack while TCP sent it
again (about 170 s), counted by no bound of ours, its unacknowledged
data (up to a stream's last 128 KB) out of the stack budget. Two such
clients, at the SYN rate for 400 s: 3,486 connections and 26 MB, none
of them tracked. Now a flow stays tracked (its slot, its client's share,
the stack budget) until its connection is gone, and is reset once what
it holds unacknowledged has not shrunk for `drain_timeout` (60 s); a
client's oldest closing flow makes room first when its share or the
table is full; a control session leaves the session table when it ends.
The same two clients now hold at most the flow table (512 here), all
counted, 7.9 MB at most, nothing 300 s later; `regress linger_end`
checks a stream's end to a silent client (the flow tracked and charged,
reset after 60 s; before, untracked at once and still in the stack 85 s
later). Five older checks whose raw clients sent a FIN and never
acknowledged ours, or looked during TIME_WAIT, now acknowledge it or
wait 3 s; their assertions are unchanged.

**Onion-service circuits held after use.** Joined rendezvous circuits
stayed for 10 minutes after their last stream, and at a client's 8 (all
clients' 32) every new onion key was refused at once. Tor Browser keys
each first-party site separately, and the key includes the service, so
a workstation reached 8 in a few pages. Through `termtest bridge live`,
ten SOCKS credentials in turn to one onion service, then the first
again: on `71a6e4f` the 9th and 10th refused in 3 to 8 ms (`curl: (97)`);
now all 11 answered. At a cap, the oldest joined circuit that carries no
stream and was joined more than 5 s ago is closed, the client's own
first; another client's only when the circuits held fill the total, so
that joins under way (which may never be held) close nobody's.
`regress hs_room` covers the client's cap, the total, streams and young
circuits kept, nine keys in nine minutes, nine at once, and a client
with joins under way. Not enforced when a join completes: as before,
concurrent joins can take a client past 8 (at most its 16 waits); since
the merge with `feat/hygiene` a join that completes is checked again
(`hs_hold`, with the same eviction and the same 5 s grace). NEWNYM
closes no onion circuits; they go as room is needed.

**A bound note.** A debug line had rewritten a growth site out of
`check-bounds.sh`'s baseline; it is annotated, and `tor/client.ml` is
back to 10 unannotated hits.

**Tests** (binaries of `294ed94`, the last code commit). `unix/regress`
153 of 153, twice (951 s each); `hstest` 388, `powtest` 265,
`controltest` 114, `timetest` 20, `doctest` 12, `termtest` offline 8;
`torcat fetch example.com 80` and `torcat resolve`. `termtest live`, 28
runs alternating with `71a6e4f`'s binary: all 18 in 19 (`71a6e4f`: 24);
the 16 that shared one home passed 8 and 14, the 12 with a fresh home
each 11 and 10. Every failure, on both, is `tls: attempted to write to a
closed flow` at a TLS step to check.torproject.org:443 (the transparent
one, or the SOCKS CONNECT after torsocks' RESOLVE), as in the last
round. With a line at the end of each splice, the one failing run
examined showed why: the exit ended the stream with reason CONNRESET
0.9 s after the ClientHello (two DATA cells), so the server's side reset
the connection; Term only relays it. The other failures were not
examined; no regression is shown, none is excluded. Why
check.torproject.org resets some of these is not known. Throughput
(`regress bulk`, interleaved with `71a6e4f`): through Term 27.3 against
26.8 MB/s (median of 12 rounds each), the uplink 95.5 against 95.5
Mbit/s, uploads the same within their spread. Through the bridge, now
admitting as the unikernel does, a RESOLVE flood refused for 10 minutes
(about 6,000 refusals) held live memory at 1.8 to 5.5 MB, 1.6 MB a
minute after it ended.

**Still open.** Closed connections' keep-alive sleeps stay queued until
due (`after`, 300 s): in the unix harness about 1 KB of live memory per
closed connection meanwhile (about 4 MB at one client's share of the SYN
rate sustained, 5 MB at all of it), where the tcpip patch counts 112 B
on Xen; not measured on Xen. Closing connections now count in their client's share and in the
table, and the oldest of them is reset when either is full. No Xen or
virtio image was built at this head, although `unikernel/term.ml` and
`tor/client.ml` are in the Xen image.

### Before the budget (measurements up to 2026-12-16)

These are measured numbers, not guesses. The first table was taken before
the audit fixes of 2026-12-14 (see [Audit](#audit-2026-12-14)); the second,
after them, with every microdescriptor held. They come from the solo5 test
unikernel under QEMU (`scripts/memfloor.sh`, `scripts/memrefresh.sh`), which
runs the same Tor code and the same OCaml 5.3 runtime.
- `top_heap` is the OCaml major heap's high-water mark.
- `arena free` is what `Memory_pressure` reads: the free fraction of the
  unikernel's malloc arena, which is total RAM minus the image.

| VM RAM | after bootstrap | after an 8 MB download | after a consensus refresh + 2nd download | outcome |
|---|---|---|---|---|
| 32 MB | — | — | — | runs out of memory during bootstrap |
| 40 MB | — | — | — | bootstraps, then runs out of memory in the first download |
| 48 MB | top_heap 27.6 MB, 42% free | 30.4 MB, 29% free | not run | bootstrap + download OK |
| 64 MB | 27.7 MB, 59% free | 30.2 MB, 48% free | **41.5 MB**, free 38% at the refresh, as low as **20%** during a slow 2nd download | both downloads intact |
| 96 MB | 27.6 MB, 74% free | 29.9 MB, 65% free | 42.3 MB, ≥ 60% free | both downloads intact |

After the fixes (branch `fix/mythos-audit`, 9,505 microdescriptors held):

| VM RAM | after bootstrap | after an 8 MB download | after a consensus refresh + 2nd download | outcome |
|---|---|---|---|---|
| 64 MB | top_heap 36.4 MB, 33% free | 44.2 MB, **9% free** | not run | download intact, but below the 12% at which the Xen build drops client packets: too small now |
| 96 MB | 34.8 MB, 57% free | 44.4 MB, 42% free | **63.6 MB**, 37% free at the lowest | both downloads intact |

Holding every microdescriptor costs about 8 MB of heap (about 800 bytes per
record), and the refresh peak rose by about 20 MB. 96 MB still leaves about a
third free at the worst point measured.

After the recheck's fixes (branch `fix/mythos-recheck`: directory documents
verified before they are parsed, read line by line, copied once; the
patched TCP stack):

| VM RAM | after bootstrap | after an 8 MB download | after a consensus refresh + 2nd download | outcome |
|---|---|---|---|---|
| 64 MB | top_heap 33.9 MB, 32% free | 44.1 MB, 22% free | ran out of memory in the 2nd download, after the refresh | **too small** |
| 96 MB | top_heap 33.6 MB, 60% free | 45.9 MB, 44% free | **54.6 MB** (49.8 MB at the refresh), 36% free at the lowest | both downloads intact |

What the numbers say:

- **The peak is the consensus refresh.** It adds about 10–12 MB of heap,
  because the old and new consensus are in memory at once and the parser
  keeps the whole document plus line lists. A streaming parser would remove
  most of that.
- **Arena free drops below what `top_heap` explains during long transfers.**
  Those are Cstruct/bigarray buffers (TCP and TLS), which live outside the
  OCaml heap.
- **Flow control bounds each stream, not each circuit:** at most about 250 KB
  per stream (500 cells × 498 B). The circuit window does not bound unread
  data (circuit SENDMEs go out on receipt, as in C tor). An earlier version
  of this README gave 32 MB (128 streams) as the bound: it was wrong, since
  a stream left the count at its END with its data still queued, and
  connects arriving during a circuit build all passed (the recheck reached
  122 MB). Now the data queued in all streams is capped at 8 MB (the
  readers that waited longest lose theirs), and a stream counts until its
  user is done with it.
- **Client-side TCP buffers are bounded per connection** by the patched
  stack: a 16 KB receive window charged per segment (a 1-byte segment
  counts as 257 bytes), 11 out-of-order segments, 32 batches waiting for a
  reader, each segment in a buffer of its own size. Before, one connection
  of 1-byte segments held about 50 MB, out-of-order segments were not
  limited at all, and (until the review of round 2) a segment kept the
  whole frame it came in: 1024 padded out-of-order segments held 64 MB.
- **Never call `Gc.compact`.** One call on this runtime made the heap grow
  with every byte forwarded until the VM died. That happened at 64 MB; at
  96 MB `top_heap` reached 60 MB.
- **The firewall's memory policy did not fit.** `unikernel/memory_pressure.ml`
  started as qubes-mirage-firewall's: a full GC on *every packet* below 50%
  free, and packet drops below 60% free. At 64 MB that would drop every
  client packet after the first download. It was retuned to the numbers
  above (and on 2026-12-17 replaced by the budget: its forced full GC
  stopped OCaml 5.3's automatic collection, see above):
  - below 25% free, run a full GC (at most once per 256 new connections);
  - below 12% free, refuse new connections and drop the queued data of
    the Tor streams whose readers waited longest. Packets of existing
    connections always get through: the first version dropped every client
    packet, so the ACKs, FINs and resets that would have freed the memory
    could not arrive either, which latched (the recheck's U2). The
    thresholds still need a measurement on Xen.

The recommendation then was 96 MB: after the audit fixes 64 MB passed
every QEMU test, refresh included, but in one run it went down to 20%
arena free with a single client.

Compare: `core-tor` today gets `TOR_VM_MEMORY=256`, and the mirage firewalls get 64.

## The release candidate with the growth audit (2026-12-18, branch `feat/integrated2`)

`feat/integrated2` is `feat/integrated` at `e127245` (the guard's
microdescriptor rounds, closing flows tracked until they are gone, idle
onion circuits making room at the caps: see [A review of the release
candidate](#a-review-of-the-release-candidate-2026-12-18-branch-featintegrated))
with `feat/hygiene` at `3f897a4` (the growth audit's fixes, their checks
and their enforcement: see [Bounded growth](#bounded-growth-2026-12-18-branch-feathygiene))
merged in. Both sides started from `416bf59`. The libraries' patches and
the scripts are `feat/hygiene`'s, unchanged.

**Where the two met.**
- *The guard's microdescriptor and the directory's batches*
  (`tor/client.ml`). The guard's directory link without a
  microdescriptor (the rounds' first source) is kept; its waiters have
  `feat/hygiene`'s bound note, the rounds added to it (one at a time, from
  `create` and the janitor). `fetch_mds_into` takes the rounds' 60 s
  deadline per request and keeps the batches sized by bytes: a reply over
  `max_md_batch` raises the size estimate and is split (in a round, the
  next source then gets a smaller batch). The rounds' requests, the
  bootstrap's and the janitor's go through the same relay connections as
  every other one: TLS without DHE, under Relink's cap.
- *Deadlines.* The rounds have their own (a request 60 s, no source
  started after 120 s) and hold no build slot; `feat/hygiene`'s
  deadlines on builds, onion joins and exit connections are unchanged.
  While the guard's microdescriptor is missing, the janitor's round runs
  before its other steps, as on `feat/integrated`.
- *Joined onion circuits.* One eviction serves both sides:
  `drop_oldest_idle_hs` (the oldest joined circuit without streams, none
  joined within `hs_evict_grace`, 5 s; one already closed first). The
  admission makes room with it as on `feat/integrated`, and `hs_hold`
  (`feat/hygiene`: the caps checked again when a join completes) now
  uses it too, so it no longer closes a circuit joined a moment ago whose
  caller is about to open its first stream. Joins that complete together
  past a client's 8 with none to take are not kept (the new circuit is
  destroyed and its caller refused), as on `feat/hygiene`. A join whose
  waiter has gone still destroys its circuit, never held.
  `hs_circs_insert` now waits out the grace before it expects the oldest
  idle circuit to go, and checks that a young one is kept.
- *Closing connections.* `feat/integrated` keeps a flow tracked while
  its connection closes (`linger`: its slot, reset after `drain_timeout`
  without progress); `feat/hygiene` counts the connections closed whose
  FIN is not acknowledged, and their bytes, in the tcpip patch, and caps
  them after a 5 s grace (`lingering_room`). Merged as they were, each of
  those bytes was counted twice, in the flow's share of the stack budget
  and in the lingering count, so `shed_stack` reached the budget at half
  of it and reset connections closed within the grace (`closing_bytes`
  failed at the merge, `0398a33`: 338 KB lingering where its 32 stalled
  downloads hold 788 KB). Now (`9cc4316`) a closing flow's unacknowledged
  bytes count only as lingering; what it received and was not read stays
  the flow's. Both bounds hold: the flow table and the client's share
  (closing flows first to go when either is full), and the lingering
  count and bytes. `closing_cap` measured lingering connections as those
  in the stack less the tracked flows, 0 once closing flows stay tracked;
  it now reads the stack's count (72 at most, as on `feat/hygiene`).
  `linger_end` counts its 499 bytes in both.
- *The `[mem]` line* gets `client-stack-lingering=N (NKB)`; `flows`
  includes the closing flows.
- *Bound notes.* `scripts/check-bounds.sh -default`: 262 growth sites, 0
  unannotated, no baseline; `-libs` on the Xen build's duniverse: 0
  unannotated.

**The worst case** (`regress client_bounds`) at 96 MB: 62.6 MB, 71%, and 65.9 MB with the proof-of-work solver, against the high level at 66.0 MB (75%); at 64 MB, 48.0 MB (86%) and 51.4 MB (92%). The table is in [The worst case under the bounds](#the-worst-case-under-the-bounds). A client
connection measures 10.5 KB (10.3 KB on `feat/hygiene`, 10.5 KB on
`feat/integrated`, each side having added to the flow record). The row "connections closed, not yet let go" (2.6 MB) is now
inside "client connections" too, since those connections hold flow
slots: the sum counts them twice, to the safe side. The margin under the
high level is about 0.1 MB: a few hundred bytes more per client
connection would fail the check.

**Tests** at `9cc4316` (exported with `git archive`, one at a time):
- `unix/regress`: 186 of 186, twice (18 minutes each): `e127245`'s 153
  and `feat/hygiene`'s 181 share `416bf59`'s 148. At the merge commit,
  `0398a33`, `closing_bytes` fails (above).
- `unix/libregress/xen` 19 of 19, `unix/libregress/tls` 9 of 9.
- `hstest` 388, `powtest` 265, `controltest` 114, `timetest` 20,
  `doctest` 12, `termtest` offline 8; `dune runtest`.
- `termtest live`: all 18 in 6 of 7 runs; the seventh stopped at the TLS
  step to check.torproject.org (`attempted to write to a closed flow`),
  the failure both parents showed before. Alternating with `e127245`'s
  binary, a fresh home each, 4 runs each: all 18 in every one.
- `torcat fetch example.com 80 /` from an empty home: HTTP 200.
- `torcat boot 300`, cold (empty home) and warm, 3 each: all ready, at 6.8,
  16.1 and 142.1 s cold (in the slow one the guard's first microdescriptor
  batch timed out and the janitor's next round, a minute later, finished
  it), 6.2 to 17.0 s warm; one cold request to check.torproject.org came
  back empty (the stream ended without data). Alternating with
  `e127245`, 4 cold boots each: ready at 8.7 to 21.0 s, `e127245` 11.0 to
  57.0 s; every request answered.

**Throughput,** interleaved against `e127245` with the order alternating:

| run | `e127245` | `feat/integrated2` |
|---|---|---|
| `regress bulk term 16 policy`, 12 each | 21.7-32.0 MB/s (median 27.0) | 23.1-30.8 MB/s (median 27.3) |
| `regress bulk uplink 100 100 0 5`, 5 each | 11.36-11.42 MB/s | 11.37-11.41 MB/s |
| `regress bulk upload 100 100 8`, 3 each | 86.4-86.6 Mbit/s | 86.2-89.5 Mbit/s |
| `regress bulk upload 100 20 5`, 3 each | 97.2 Mbit/s | 97.2 Mbit/s |

No regression beyond the spread. The library benches are
`feat/hygiene`'s, whose libraries are unchanged here.

**The Xen image** (not booted): built in a copy of `feat/hygiene`'s Xen build tree,
`~/devel/qubes-mirage-tor-xenbuild-int2`. The patches are the same files
as there (the stamps: tcpip `a2c58f5c`, shared-memory-ring `d6b3fef8`,
mirage-net-xen `3102976f`, mirage-xen `39f66cbb`, xenstore `41ee92b4`,
vchan `0514026c`, mirage-qubes `e8a8b92c`, tls `f8f8ecee`,
asn1-combinators `831dd7e7`), so no library was patched again: every
script says "already patched", twice. `check-bounds.sh -default` and
`-libs duniverse` find nothing unannotated, `pack-tor.sh` passes its gate,
and `dune build --profile release --root . dist` builds
`dist/qubes-tor.xen`: 16,184,880 bytes, sha256
`ee079da8280afa51565605f801fa05df9a613d23c604ceb26697b0055e41b4c6` at
`9cc4316`. The commits after it change only this file, and the image
built from them is the same. It holds both sides' code (the
microdescriptor rounds' status, the retired guard's 2 hour limit, the
`[mem]` line's `client-frames-queued`, `netfront-held` and
`client-stack-lingering`). As before, the hash holds only for this code
built in that directory. **Never booted.**

**Before booting it.**
- Nothing of this merge ran on Xen: the image is linked, not booted.
  The Xen-only items of [What remains](#what-remains) all stand (the
  netfront's `Closed` and the uplink rebuild's deadline, the client
  backlog, the `[mem]` line), and so does the pages gate: a netvm that
  keeps a torn-down netfront's pages past 256 KB in all keeps the uplink
  down, also after a switch to another netvm, until it lets go or is
  shut down (the refusal names its domain at every retry). The fw-net
  build's known hot-detach bug makes rebuilds likely; an honest netvm
  unmaps on our `Closed` (`netfront_close`: 40 rebuilds).
- The worst case has about 0.1 MB left under the high level.
- A client's onion joins that complete together past its 8 joined
  circuits, with none idle for 5 s, are refused (the new circuit
  destroyed), where `feat/integrated` alone held them over the cap.
- `termtest live`'s TLS step to check.torproject.org still fails now
  and then, on both parents.

## Bounded growth (2026-12-18, branch `feat/hygiene`)

The out-of-memory crash on Xen led to the memory budget (see
[Memory](#memory)). This section covers the audit that followed it, which
was about growth itself. It took in every structure, thread, waiter and
timer whose number or size depends on input, time or load, in `tor/`,
`unikernel/` and the libraries the Xen image links. It was written
against `96c8196`.

**What it found.** There are 166 growth sites. 73 needed a change, and 19
of those were high. Six causes account for almost every high one:
- **Timers.** A cancelled timer stayed in mirage-xen's heap until its own
  deadline: one for every received segment's keep-alive, and one for
  every cell written.
- **Ring indices.** The shared rings took the peer's indices unchecked.
  One write by root in any client qube exhausted memory.
- **Untrusted input.** Untrusted documents and certificates were split or
  decoded before any check of size or depth. This covered the
  consensus's unsigned signature section, X.509 DER, and the TLS
  certificate list and handshake fragments.
- **Frames.** Each frame had a thread of its own and a blocking write,
  and nothing limited the frames in flight.
- **Client transmit queue.** The client side's TCP transmit queue had no
  cap.
- **Teardown leaks.** A netfront kept its grants and pages, a notice to
  dom0 kept its vchan, and each xenstore watch event kept a pending bind.

**Already done on `feat/integrated` (`416bf59`)** by the memory budget and
its reviews:
- the mirage-xen patch's timer handling: keep-alive without a timer per
  segment, and timers moved into the heap on every turn of the loop;
- one watchdog per channel, and one idle guard per directory reply;
- the frame gates, and the tcpip patch's ACK coalescing;
- the client side's transmit cap and cwnd rule;
- fragments dropped on the uplink;
- caps on half-open connections, listeners and names;
- `RESOLVE` ending its stream.

**Fixed here.** The remaining fixes were made on three branches from
`416bf59`, merged into `feat/hygiene`:
- `feat/hyg-a`: the Xen-side libraries and the glue;
- `feat/hyg-b`: `tor/`;
- `feat/hyg-c`: the TCP and TLS stacks and the client side.

Every fix comes with a check that fails before it and passes after:
`unix/regress`, or a new harness for library code that `unix/regress`
does not link:
- `unix/libregress/xen`: the Xen-side libraries patched as the image has
  them, with Xen stubbed (`glue/`);
- `unix/libregress/tls`: tls and asn1-combinators, pristine or patched.

Four of the 32 new `unix/regress` checks pass before their fix too, by
design, so 28 fail before:
- `sendme_honest` guards against a fix that would end an honest circuit
  during a write stall; `drip_guard` measures the channel's queue behind
  a guard that reads a cell a second, which showed that no cap was
  needed;
- `dir_alarm` and `md_crowded` check new behaviour that did not exist
  before (the directory's alarm takes every microdescriptor; a relay
  with a crowded family line is kept but unusable). The growth they go
  with is checked by `md_family_heavy`, which fails before.

### The Xen-side libraries

- **Ring indices** (new `patches/shared-memory-ring-3.2.1.patch`).
  - *Before.* The peer's 32-bit producer indices were compared with `!=`
    against counters that grew past 2^32. An index behind ours looped
    forever; one far ahead handed netif up to 2^32 slots, each of which
    it keeps.
  - *Now.* Counters are kept modulo 2^32 and distances are compared
    masked. `Ring_overflow` is raised, and nothing is consumed, for:
    - more requests unanswered than the ring has slots;
    - a request producer moved back behind the requests already
      consumed. Netback is always in the state this needs: it consumes
      the receive requests a client posts and answers them only as
      frames come. The first version of the patch had only the first
      check, and a client that moved its receive producer back between
      the two made netback loop about 2^32 times, keeping each request
      (on unix, out of memory under a 2 GB limit within 6 s);
    - more responses than requests.
  - *Linux.* Its ring macros have the first and the last
    (`RING_REQUEST_PROD_OVERFLOW`, `RING_RESPONSE_PROD_OVERFLOW`). Its
    netback refuses a transmit producer more than a ring ahead of what it
    consumed, which is the second check on that ring.
  - *What happens then.* Netback closes that vif. The uplink's listen
    ends, and the uplink is rebuilt.
  - *Logging.* lwt_ring's printf on a response with an unknown id
    becomes a warning at the 1st, 10th, 100th and so on.
  - *Checks:* `ring_index`, `ring_wrap` (Back and Front),
    `netback_overflow`, `netfront_overflow`, `netback_rx_rewind` (4
    receive requests banked, the producer moved back to 2: the vif is
    closed).
- **The timer heap** (mirage-xen patch).
  - *Change.* Past twice the sleepers live at the last rebuild plus
    1024, the heap is rebuilt without the cancelled ones.
    `Xen_os.Time.stats` gives the counts.
  - *Check:* `heap_compact`: 100,000 timeouts cancelled once in the heap
    left 100,001 entries; now at most 1,028.
- **Netback never waits for its client** (mirage-net-xen patch).
  - *Change.* A write takes only the receive requests already posted.
    Netback never waits on the event channel while holding `tx_mutex`,
    which a client that stopped posting held for every later writer.
  - *A frame with too few requests posted* waits in the vif's backlog,
    in order, and goes out as requests come (each write, and the listen
    loop on each event), as Linux's netback queues them
    (`xenvif_rx_queue_tail`). The first version of this fix dropped it
    at once, which lost any burst longer than a client's posted ring
    while its vCPU was not running: 270 frames of 1,514 bytes to a full
    ring of 256 lost 14. At most 256 frames and 128 KB a vif, and
    256 KB for all vifs (Linux keeps 512 KB a queue, and its stack
    more); past a vif's bound its oldest frame is dropped, past the
    total the oldest frame of the vif that holds most, so a paused client
    never keeps another's from being queued. Each frame is charged 64
    bytes beside its own for its string and queue cell. Nothing expires
    on a timer. `client-frames-queued` and `client-frames-starved` (those
    dropped) in the `[mem]` line.
  - *Checks:* `netback_norx` (two frames before any request posted:
    queued, then delivered in order), `netback_burst` (270 frames to a
    stalled full ring: 14 dropped before, none now, in order),
    `netback_backlog_bound` (three stalled clients, 1,000 frames each:
    128 KB a vif, 256 KB in all; the third still queues, and gets its
    newest 56 frames once it runs).
- **A netfront gives everything back** (mirage-net-xen and mirage-xen
  patches).
  - *Before.* Each netvm restart kept about 258 grant references, 1 MB
    and an event channel. The grant table has 2,040.
  - *Disconnect now:* sets `closed`; shuts both rings, so writers get
    `Disconnected`; ends every grant (one the netvm still maps is retried
    every 10 s, never awaited); shuts the pool; unbinds the event
    channel.
  - *Export.get.* It fails instead of waiting without limit.
  - *Taking a grant back* does not wait for the peer. A peer that began to
    use the page at the very moment kept the whole unikernel in that loop
    until it was done; now this counts as still mapped. Check:
    `grant_end_race`.
  - *Pages the netvm keeps.* A grant the netvm still maps keeps its page
    ours (mirage-xen's `Export` holds it), and one receive page keeps the
    whole 1 MB block the receive pages are cut from. A netvm that kept
    every page of each netfront pinned about 1.5 MB per uplink rebuild,
    until the grant table ran out after 5 (about 8 MB). Now
    `Netif.held_after_disconnect` counts those pages, and `Netif.connect`
    makes no new netfront while more than 256 KB are held: the uplink's
    rebuild loop tries again (every 5 to 60 s) and goes on once the netvm
    lets go. An honest netvm that still maps the two rings for a moment
    (8 KB) does not hold the rebuild up. `netfront-held` in the `[mem]`
    line. A receive page the netvm answered but still maps has left
    `rx_map` when we disconnect (the receive path is ending its grant):
    it is counted too, since it keeps the whole block (the first version
    of this fix missed it: 0 KB counted, and a new netfront made, for
    each rebuild).
  - *Checks:* `netfront_teardown`, `export_exhausted`, `netfront_held`
    (the netvm keeps every page of a netfront: before, 5 rebuilds made 5
    netfronts and left 1,552 grants mapped; now 1,048 KB held, all 5
    refused, and a netfront is made once the netvm unmaps; and the netvm
    keeping only the page of one receive request it answered: 1,024 KB
    held and the next netfront refused).
  - *Telling the netvm.* A disconnected netfront never told its backend
    that it closed, so a backend that stayed up (a rebuild on the same
    netvm, or a vif the toolstack left in place) kept at least the two
    rings mapped: 8 KB a rebuild, and from the 34th every new netfront
    was refused, the uplink down for good. By Linux's source (not run on
    Xen), it also kept using the old rings after such a rebuild: its
    netback ignores a `Connected` while it is `Connected`.
    Now disconnect writes `Closed` to the frontend's state, through a new
    `CONFIGURATION.close_frontend`, only while the vif still names the
    backend that netfront was made for (a vif the toolstack removed, or
    gave to another netvm, is left alone), and the next netfront for the
    vif first waits until that backend has left `Connected`. Linux's
    netback then unmaps everything (`frontend_changed`, `Closed`, then
    `Connected` again through `InitWait`), and so does the fw-net build's
    (its switch turns off on `Closing` or `Closed`, it unmaps the rings,
    and serves the vif again once the frontend is back). The gate's
    refusal names the domains that keep the pages.
  - *A netfront that never connects.* The wait for the backend to be
    `Connected` has no end of its own. A netfront that fails to connect,
    or whose caller gives up (the uplink's rebuild has a deadline, see
    the glue), gives back its grants and event channel and tells the
    backend it closed; before, both stayed taken.
    If the netvm hangs, the wait of its next netfront ends with that
    attempt; the attempt after it looks at the backend's state, and tells
    a backend that is still `Connected` again and waits for it
    (`CONFIGURATION.release_backend`). Before, it connected at once, and
    once the netvm went on the uplink looked connected, with rings the
    netvm had never seen (`uplinkregress` `netvm_hangs`).
  - *Checks:* `netfront_close` (40 rebuilds, the netvm unmapping the
    rings once told: 33 netfronts made before, 40 now; one that keeps
    them anyway is refused from the 34th, the refusal naming it),
    `netfront_cancel` (a cancelled connect kept 2 grants and an event
    channel before, none now; the same for a wait that fails).
- **A client's vif is served again when its driver is loaded again**
  (mirage-net-xen's netback; `unikernel/client_vif.ml`).
  - *Before.* A frontend that closed and came back, dom0 changing nothing
    (Windows does so at every start, Linux after a kexec), found no
    backend: ours had removed its xenstore directory at the close. A vif
    that went before its client had connected left a thread and a watch
    waiting for good, as did a connection that could not be made.
  - *Now.* `make_backend` makes one connection, `Netif.closed` tells when
    all of it is given back, and the next is made then. The wait for the
    frontend ends with the vif (`Vif_removed`). We remove our directory
    a second after our `Closed`, and only when dom0 takes the vif away
    (libxl leaves that to the driver domain) or the client's own directory
    or the state in it is gone (its domain destroyed, or the client
    removed them: dom0 then has to attach it again). A client whose
    connection failed, or that broke its ring, waits 1 s for the next, then
    twice as long each time up to 60 s; 1 s again after a connection of a
    minute. So does one that closes more than five times in a row, none of
    its connections a minute long: the first five are answered at once. The
    pause ends when dom0 takes the vif away: libxl gives us 10 s for
    that. One that comes back is a new client: its flows, its names'
    addresses and its circuits are gone, as after a restart.
  - *Two watches for each vif* in XenStore, for its frontend's `state` and
    dom0's `online`. xenstored lets a qube have only so many (the C one 128
    by default, oxenstored 100), so about 60 vifs can be served, 48 with
    oxenstored; an HVM has two. A connection past that fails, and is tried
    again with the pauses above.
  - *A client that does not close when we do.* Windows' driver stays
    connected whatever our state is. Before, our close waited for its, so
    such a client was not served again after a fault in its ring, and one
    that did not close when dom0 took its vif away held that up until
    libxl's time limit. Now a connection ends at once when dom0 takes the
    vif away (`online` is 0) or when the frontend begins anew, and our
    close does not wait for a frontend that is connected. The next
    connection takes over the rings of a frontend that stayed connected
    where the last one stopped, as Linux's netback does; before, it began
    at index 0 (shared-memory-ring patch).
  - *A client that waits for each of our answers.* Windows' driver closes
    and connects step by step, and waits for our state at each step
    without a limit, one CPU busy. Before, it waited for good, and the
    qube had no network until it was started again, if xenstore had
    refused a request of ours at the end of its last connection, or if it
    closed while nobody served its vif: the next connection waited for it
    to be ready, and it for our `Closing`. Now a close that the client has
    begun is answered before the next connection, whatever our state was
    left at (it is read from xenstore), and a step of our close that is
    refused does not hold up the rest. A client that has not begun to
    close gets our `Closed` at once: Windows' driver answers `Closing` in
    the middle of a connection with `Closed`, and then both would wait.
    The removal of our directory is tried up to five times, a second
    apart; before, one refused request left it there for good.
  - *Two vifs with one address* (an HVM's and its stub domain's, or a
    qube's that starts again before its old vif is gone): the one that
    came last has it, also after the other connects again, and nothing the
    other sends is taken. When it goes, the other has the address again,
    as a new client. Before, both were served, and nobody had the address
    once the newer one was gone.
  - *Checks:* `uplinkregress` `client_returns`, `client_goes`,
    `client_stays`, `client_breaks`, `client_paused`, `two_vifs`,
    `made_again` (dom0 makes the vif again at once, with another address:
    served with the old one before), `waits_starts`, `waits_returns`,
    `waits_goes` (a client that waits for each answer, each of our
    xenstore requests refused in turn, once and twice in a row),
    `client_halts` (one that stops in the middle of its close costs a
    wait and no request); `xenregress` `ring_taken_over`.
- **Every transmit request of a client is answered**, also one that makes
  no sense (mirage-net-xen patch). One that begins past the end of its
  page was skipped, so its sender never had the slot back, and what was
  left of its frame was taken for the frame. Now the frame is dropped and
  each of its slots answered with an error. A frame dropped for what the
  peer wrote into its slots, sent to us or by us, is logged at the 1st,
  10th, 100th and so on of the vif, with the reason; before, each was one
  to three lines. Check: `netback_answers`.
- **A frame that there is no buffer for is lost alone** (the same patch).
  A heap full of holes may not have 64 KB in one piece.
  - *Before.* The frame's slots were left behind: a client's were never
    answered, the uplink's pages never posted again. After enough such
    frames (85 of three slots) nothing came in from there any more, also
    when there was memory again, and each made a line in the log.
  - *Now.* A client's slots are answered with an error, the uplink's
    pages posted again, and the 1st, 10th, 100th and so on is logged.
  - *Check:* `no_buffer`.
- **qrexec calls close their vchan** (new `patches/mirage-qubes-2.1.0.patch`).
  - *Change.* `RExec.Client_flow.close` is new. `signal_tor` closes its
    call's vchan without waiting: dom0 unmaps on its own time.
  - *Check:* `rexec_close`: 3 calls left 4 vchans open, now 1, the agent's
    own. `rexec_close_slow`: calls are still answered while closes wait.
- **Message bodies** (the same patch).
  - *Before.* A peer's header could declare up to 2 GB.
  - *Now.* At most 64 KB and the exec parameters for qrexec, 64 KB for
    the GUI, 3 KB for QubesDB. A longer one closes that vchan.
  - *Check:* `msg_chan_body`.
- **xenstore's dispatcher** (new `patches/xenstore-2.4.0.patch`).
  - *Before.* Each watch event left a pending bind for the connection's
    life.
  - *Now.* One loop per message.
  - *Check:* `xs_watch_leak`: 46.4 MB kept before, 32 bytes now.
- **A failed xenstore transaction is ended** (xenstore patch).
  - *Before.* When the body of a transaction raised or was given up, the
    client said nothing more to xenstored, which keeps the transaction
    open and refuses a domain that has ten of them the next. The
    netback's own transactions return their errors and raise them later;
    vchan's do not.
  - *Now.* It is ended without its changes, and the caller gets the
    body's exception.
  - *Check:* `xs_transaction`.
- **vchan ring orders** (new `patches/vchan-6.0.2.patch`).
  - *Before.* A server's order of 33 to 40 made a client allocate
    16 MB to 2 GB before any check.
  - *Now.* An order above 16 (64 KB rings, what Qubes uses; 20 until
    2026-12-30) is refused before anything is allocated, and the page is
    unmapped. Seven vchans of order 20 filled the window for other qubes'
    pages (4,096), before any limit on calls was looked at.
  - *Check:* `vchan_order`.
- **A closed vchan is left alone** (vchan patch). An end that we had
  closed still looked at its pages when it was read or written, or when a
  waiting reader or writer woke; a client's pages are unmapped by then,
  and that is a page fault. Now each is told that the vchan is closed. A
  qrexec command that reads its input could come to this, after a message
  that is too long or of an unknown type; none of ours reads it. Check:
  `vchan_closed_end`.
- **What a caller writes to its shared page later** (vchan and mirage-qubes
  patches, 2026-12-30).
  - *Before.* For a qrexec call the calling qube owns that page. A live
    byte that is none, another ring order or indices that cannot be made
    our reads and writes raise. One in the last writes of a call was an
    uncaught exception, and 101 such calls in a minute stopped the
    unikernel.
  - *Now.* Such a vchan reads as closed, the rings have the size they were
    set up with, and closing a call never fails.
  - *Check:* `vchan_peer_page`, `rexec_close_raises`.
- **A vchan that fails to set up gives back what it took** (vchan patch,
  2026-12-30).
  - *Before.* A bad event channel port or grant reference left the shared
    page, a ring of up to 256 pages and the event channel in place. About
    20 such calls took the whole window for other qubes' pages (4,096
    pages, for every call and netback), until the VM was restarted.
  - *Check:* `vchan_client_undo`.
- **Calls have deadlines and a count outside their handler** (mirage-qubes
  patch, 2026-12-30).
  - *Before.* A caller that never wrote its vchan's xenstore nodes, never
    said hello, or took nothing any more at the end of its call kept that
    call for good, in no limit, and one of dom0's 128 ports for us.
  - *Now.* 120 s for the vchan, 10 s for the hello and for the end. At most
    96 calls are being set up, running or being closed, 48 of one domain;
    dom0's own are not limited.
  - *Check:* `rexec_deadline`, `rexec_call_cap`.
- **A handler knows its caller's domain** (`RExec.Flow.domid`, the same
  patch, 2026-12-30). A `qtb.SocksMux` call from a qube that was started
  again ends the calls of its older domains, which nothing else tells us
  are gone (`unikernel/command.ml`). A qube that does not come back under
  its name (a disposable with a number) is not seen. Check: `rexec_domid`,
  the id only.

### The glue (`unikernel/`)

- **Notices to dom0.** One call is in flight at a time, and the latest
  state waits behind it (`Torsignal.send`). Check: `signal_single_flight`,
  100 calls in flight before, 1 now.
- **Uplink rebuilds.** An uplink that lasted under 60 s is followed by a
  wait that starts at 10 s and doubles to 5 minutes. The log gives the
  rebuild count. Check: `uplink_backoff`.
- **A netvm that refuses every frame** is left too (`Relink.refuses_all`):
  its backend stays `Connected`, so nothing else would end that uplink.
  Once a minute the uplink looks at what the netvm answered: 10 frames or
  more refused and none accepted since a look that found one accepted, and
  it is made again. Check: `uplink_refused`.
- **A netvm is connected once it is ready** (`Uplink.attach`, at boot and
  for a rebuild). dom0 makes the vif first; the netvm's backend writes
  what it can do some time later and then goes to `InitWait`. Read before
  that, an uplink had no aggregated frames for as long as it lived. The
  uplink now waits for a vif whose netvm has come that far, whatever its
  number (a netvm set while the qube runs may bring another one than 0),
  with a line in the log after 10 s and then once an hour. Checks:
  `uplinkregress` `late_netvm`, `new_number`, `which_vif`,
  `attempt_unwatched`, `netvm_hangs`.
- **The attempts to connect end** (`Relink.rebuild`). One that
  waited for a backend that never became `Connected` waited for good, the
  uplink down with nothing in the log. Each attempt now has 60 s, and
  ends sooner once the vif is gone or names another backend (if the watch
  for that fails, a line says so and the 60 s remain); it is cancelled (the
  netfront gives back what it made), a line says why, and the next
  one looks for the vif again after 5 s, 10 s, ... up to 60 s. One that
  could not be cancelled and makes an uplink late is taken down. Check:
  `uplink_rebuild_deadline` (with no deadline, the rebuild waits for
  good).
- **Relay connections** (`unikernel/relink.ml`, Xen-free, linked into
  `unix/regress`). A TLS handshake that raises now aborts and forgets its
  TCP connection; before, it left the connection in the table. At most
  32 connections are open at once. Check: `uplink_flows_raise`.

### `tor/`

- **Directory input sized before it is split.** The signature section is
  read before anything in it is authenticated.
  - *Fields.* A line is split in one scan, into at most 512 fields.
  - *Line length.* At most 64 KB, and 1 KB in the signature section,
    checked before the line is copied.
  - *Signature buffer.* Its limit is checked before a line is added.
  - *VERSIONS.* The cell is read in place.
  - *Checks:*
    - `dir_sig_spaces`: heap +82.2 MB before, +4.8 MB now;
    - `dir_sig_longobj`: 16 MB allocated before, none now;
    - `versions_big`: 1,032 KB before, 264 KB now.
- **SENDMEs counted.**
  - *Before.* The window was credited back as each SENDME was spawned,
    so it never ran out. An exit flooding a circuit whose guard read at a
    drip piled up SENDMEs without end.
  - *Spawning.* A SENDME is spawned only while one is owed: at each
    100th cell of a circuit and each 50th of a stream.
  - *Credit.* The window is credited when the SENDME is encoded. At most
    10 are pending per circuit and per stream.
  - *What kills the circuit:* an exit sending past the window; DATA on
    stream 0; DATA to streams that are not open beyond what the streams we
    ended were still owed. Since then any other cell that nothing asked
    for does too: padding (none is negotiated here), commands no client
    gets, DATA on a `RESOLVE` stream, and cells to streams that are not
    open, except the answer, the END and the SENDMEs that a stream we
    ended may still get (`circuit_strict`). C tor drops most of these and
    goes on.
  - *Not done.* There is no "kill beyond 10 pending" rule: an honest
    circuit's SENDMEs pile up during a write stall.
  - *Checks:* `sendme_unknown_flood`, `sendme_window`, and
    `sendme_honest` (8 MB through a 5 s write stall).
- **The channel's write queue, measured.** `Channel.sends_pending`
  counts cells waiting to be written. At most 74 waited behind a guard
  that took one cell a second (`drip_guard`), so no cap was added.
- **No work after its waiter's deadline.**
  - *Before.* Cancelling a build reached a handshake step, which made it
    look like a failure, and the retries went on. A circuit was built for
    no one, after its slot had been given back.
  - *Exit builds now.* An absolute deadline is checked before each
    attempt. The build is not cancelled and keeps its slot until it ends.
    A circuit it finishes late is destroyed.
  - *Onion joins now.* Lateness is checked before each HSDir, the
    rendezvous circuit, each introduction point, each round and each
    fresh descriptor.
  - *Cancels.* `wait_or_die` keeps a cancel a cancel.
  - *Checks:* `late_build`, `late_onion`.
- **Exit connections end within 120 s,** and the client going ends them
  at once. Check: `connect_deadline`.
- **Microdescriptor families.**
  - *Storage.* Each distinct family is one interned string of sorted
    20-byte ids. Nicknames are dropped.
  - *Large families.* More than 512 ids makes the relay unusable. Its
    microdescriptor is kept so that it is not fetched again.
  - *The table.* At most 2 MB (`Netdoc.max_families_bytes`).
  - *Replies.* A reply's wanted digest is parsed once, and batches are
    sized by bytes (1.5 MiB).
  - *The directory's size.* It is estimated after each round. Past
    `Membudget.dir_budget` that raises an alarm (`dir`, `dir-alarms`),
    never a refusal: refusing new microdescriptors would bias paths.
  - *Checks:*
    - `md_family_heavy`: 500 microdescriptors of one 370-relay family,
      4,508 KB before, 132 KB now;
    - `md_repeat`, `md_batch_bytes`, `dir_alarm`, `md_crowded`,
      `md_families_table`.
- **The consensus refresh.**
  - *Buffer.* A reply is read into one buffer: Content-Length, or an
    eighth more than the last consensus. The consensus is parsed in
    place.
  - *Limits.* `max_consensus` is now 6 MiB, and `Netdoc.max_relays`
    20,000.
  - *Check:* `refresh_peak`: the refresh's own cost went from 2.06 to
    1.39 times the text.
- **Smaller fixes.**
  - Each queued cell is charged its 48 bytes of overhead
    (`queue_tiny_cells`).
  - A circuit is registered by its first handshake step (`make_raises`).
  - An exit's refused ports are kept once each, at most 8
    (`refused_cap`).
  - At most 2 retired guard channels are kept, none past 2 hours
    (`retired_cap`).
  - An onion-service descriptor is kept to at most 128 KB
    (`hsdesc_param_clamp`).
  - Authority certificates: each signing key once, at most 2 per
    authority (`certs_dedupe`).
  - The caps on joined onion-service circuits are checked again on
    insertion (`hs_circs_insert`).

### The TCP and TLS stacks and the client side

- **TLS and DER input** (new `patches/tls-2.0.4.patch` and
  `patches/asn1-combinators-0.3.2.patch`). The relay, or the netvm in the
  middle, chooses this input before Tor authenticates anything.
  - *Handshake messages.* One announced over 64 KB is a fatal alert.
    Fragments are kept in pieces and joined once.
  - *Certificate lists.* A list is walked by offset and refused before
    parsing past 4 entries, an entry over 8 KB, or 64 KB in all.
  - *KeyUpdate.* It replaces the head of the session list, and the client
    stays a client. More than 10 in a minute fails the connection. The
    pristine library takes two KeyUpdates (176 bytes of state each) and
    fails the third with a MAC mismatch: its client moved onto the
    server's state machine and updated the wrong key. So `tls_keyupdate`
    reports each part on its own: on the pristine library, 2 of 1,000
    taken (5,752 to 6,104 bytes), and the flood and the honest peer both
    end on a bad record MAC, not on the cap.
  - *DER.* Nesting deeper than 16 is refused.
  - *Tor's CERTS cell.* `tor/certs.ml` checks the size and depth of the
    RSA identity certificate before decoding it.
  - *Checks:* `tls_hs_len`, `tls_hs_pieces`, `tls_certlist`,
    `tls_keyupdate`, `der_depth`, and `certs_der` in regress.
- **TLS, the rest** (the same patch).
  - *Linger.* At most 64 KB (`tls_linger`).
  - *Records.* Split by offset, with the data joined once
    (`tls_records_fold`). This took the record path from 27-30 MB/s to
    326-534 MB/s.
  - *RSA keys.* A peer key over 4,096 bits is refused (`tls_rsa_big`).
- **Finite-field DHE** (`unikernel/relay_tls.ml`, the tls patch).
  - *Before.* The client offered ocaml-tls's default suites, DHE among
    them. A TLS 1.2 server that picks one chooses the group's modulus,
    and ocaml-tls checked it (a primality test) before the server's
    signature, in one `handle_tls` on the one event loop: 2.4 to 2.6 s
    of CPU for a 2.7 KB modulus, 18 s for 5.6 KB, and a handshake
    message may be 64 KB. Any relay, or the netvm in the middle, could
    freeze the unikernel so.
  - *Now.* The uplink's configuration is in `unikernel/relay_tls.ml`,
    which the unix harness links too: the default suites without DHE
    (TLS 1.3, and TLS 1.2 with ECDHE, which C tor relays speak; a live
    fetch still works). The tls patch refuses a modulus over 8,192 bits
    (`Config.max_dh_size`) before checking it, for any client that
    offers DHE.
  - *Check:* `tls_dhe`: no FFDHE suite in the uplink's ClientHello; the
    hostile flight refused at its ServerHello by the uplink's client, and
    for its size within 10 ms by one that offers DHE; an honest 2,048-bit
    DHE server and TLS 1.3 and TLS 1.2 ECDHE servers still connect.
- **A reset in SYN-RECEIVED** (tcpip patch).
  - *Before.* It skipped the close hook, so keep-alive held the
    connection for 5 minutes.
  - *Now.* The reset runs `on_close`, and keep-alive starts only once the
    connection is established.
  - *Check:* `synrcvd_rst`.
- **A second SYN before the handshake is done** (tcpip patch, 2026-12-24).
  - *Before.* It made a second connection and forgot the first, which
    stayed 3 minutes, counted nowhere (6 KB each, 10 MB from one client at
    the SYN rate), and then took the connection made meanwhile out of the
    table. A client whose SYN was read twice got no answer to anything.
  - *Now.* The same SYN again gets the same SYN-ACK; one with another
    sequence number ends the old connection first. A SYN-ACK sent again
    has the options of the first (it had none).
  - *Checks:* `syn_again`, `syn_lost_answer`, `syn_new_seq`, `syn_rate1`,
    `syn_rate2`.
- **The connections of a client that goes** (tcpip patch, `Term`,
  2026-12-24).
  - *Before.* `drop_client` ended the flows and forgot the half-open
    connections, whose SYN-ACKs went on for 3 minutes to whoever had the
    address by then. A second vif with an address still in use took it
    over with the older one's connections and names.
  - *Now.* All connections with the address end in the stack, and nothing
    more is sent to it. A new vif with the address of one still there ends
    that one first (`Term.new_client`).
  - *Checks:* `drop_half_open`, `vif_same_address`, `control_drop`.
- **Our source ports on the uplink** (tcpip patch, 2026-12-24) are drawn
  at random (10000 to 65535, eight tries, then the next free one). They
  counted up by one, which told the netvm, and a relay called twice, how
  many connections came between two of ours. *Check:* `uplink_ports`.
- **Connections closed but not let go** (tcpip patch, `Term`).
  - *Before.* A client that never acknowledged our FIN left about 1,400
    connections, 7.6 KB each, after 2 minutes, counted nowhere.
  - *Counting.* The tcpip patch counts closed connections whose FIN is
    unacknowledged, and their bytes.
  - *Limit.* After a 5 s grace, Term keeps them to a quarter of
    `max_half_open` (64 at 96 MB) and an eighth of the stack budget, each
    client its share. It resets the oldest, before each close and every
    second.
  - *Checks:* `closing_cap` (now at most 72), `closing_bytes`.
  - *With `feat/integrated`'s closing flows* (`feat/integrated2`): such a
    connection is also a tracked flow until it is gone, and its
    unacknowledged bytes are counted here only, not in the flow's (see
    [The release candidate with the growth audit](#the-release-candidate-with-the-growth-audit-2026-12-18-branch-featintegrated2)).
- **DNS rate buckets** go with their client (`buckets_forget`).

**The `[mem]` line** gains:
- `client-frames-starved`;
- `client-frames-queued`, frames waiting for a client to post receive
  requests;
- `channel-sends`;
- `timers=N (M cancelled)`;
- `grants-free`: under 512, the line is a warning;
- `netfront-held`, the pages of torn-down netfronts the netvm still maps;
- `dir`, the directory held, estimated;
- `dir-alarms`;
- since the merge into the release candidate, `client-stack-lingering=N
  (NKB)`: connections closed whose FIN is not acknowledged yet, and what
  they hold. Their bytes are not in `client-stack` (each byte is in one
  of the two); the connections are in `flows` too until they are gone.

### Enforcement

**The rules.**
- **Every growth site has a bound:** bytes where it holds data, a count
  otherwise, and time where something waits. A time bound counts only
  together with a count or a rate.
- **Past the bound, the outcome has a name:** drop and count, refuse,
  evict, close, or backpressure. Never a crash, a wait without end, or a
  silent bias.
- **It is removed on every exit path.** That includes completion after
  the waiter left, a peer that vanishes, teardown, and a state change
  that skips the close hook.
- **Untrusted input is sized before it is parsed:** length, count and
  depth.
- **What a client can fill is shared out.** Each client gets at most its
  share.
- **No timer or thread per event** on a hot path.
- **Every fix lands with a check that fails without it.**

**The notes.** Every growth site in the image's code carries a
`(* bound: ... *)` note, on its line or within the 3 lines above. A note
names the bound, what happens past it, and where the thing is removed. A
`bounds:` note in the comments right above a top-level definition (no
line of code between them, at most 8 lines up) covers all of it.
`bound: none`, `bound: TODO`, `bounds: none` and `bounds: TODO` do not
count. (Until the fix after the merge, a definition-level `bounds: none`
or `bounds: TODO` counted, and so did a `bounds:` note of the definition
before, within 8 lines; no such case was in the tree.) For example:
- `(* bound: max_listeners (256): past it every port is unlistened and the table reset (above) *)`
- `(* bound: one waiter per writer, each with its own cell: ... (Channel.sends_pending; 74 measured behind a drip-reading guard) *)`

**`scripts/check-bounds.sh`** finds growth sites with nine patterns,
matched on code with comments and strings removed: tables, queues,
conses, buffers, allocations of a non-literal size, splits, spawned
threads, waits and timers.

`-default` builds its own file list, so the list cannot drift:
- every `tor/` module `scripts/pack-tor.sh` packs, except `dirs_data`;
- `unikernel/*.ml`, except `config.ml` and the generated `tor.ml`.

**Counts.**
- *Before this branch* (`416bf59`, the same list): 243 sites, 204 of
  them unannotated.
- *The three branches:* the 43 sites the growth audit's baseline did not
  know, and every site they touched, were annotated there.
- *Merge:* the 139 sites left were annotated, each from reading the
  site and its surroundings; a few notes rest on what the callers do,
  checked by reading them.
- *Now:* 255 sites, all annotated.

**`scripts/bounds-baseline.tsv`** lists the sites tolerated without a
note.
- *Now:* 0 lines.
- *It may only shrink.* Each line needs a reason. A line that tolerates
  nothing fails the check. It is a multiset, so a new copy of a tolerated
  line still fails.

**Where it runs.**
- **`dune runtest`** (rules in `unix/dune`) runs `check-bounds.sh -default`
  against the baseline. It also runs the checker's self-test
  (`scripts/check-bounds-selftest/run.sh`, diffed against `expected.txt`).
- **`scripts/pack-tor.sh`** runs the same check and writes no `tor.ml`
  while a site lacks its note. Every Xen build packs `tor.ml` through
  `unikernel/Makefile.user`.
- **Checked:** with a `Hashtbl.replace` and no note appended to
  `unikernel/uplink.ml`, both `dune build @unix/runtest` and
  `pack-tor.sh` (run from the root and from `unikernel/`) fail, and no
  `tor.ml` is written.

**Libraries.** `check-bounds.sh -lib NAME DIR` checks a patched library
against its own baseline, `scripts/bounds-baseline-NAME.tsv`. The
baseline holds upstream's sites as released; any site a patch adds must
carry a PATCH note with `bound:`. Lines per library:

| library | lines |
|---|---|
| tcpip | 49 |
| tls | 15 |
| asn1 | 7 |
| ring | 6 |
| xenstore | 28 |
| vchan | 9 |
| qubes | 38 |
| xen | 12 |
| netxen | 20 |

Where it runs:
- `scripts/vendor-tcpip.sh` and `vendor-tls.sh` run it on `vendor/`.
- `Makefile.user` runs `-libs duniverse` after the nine patch scripts.

Three sites the tcpip patch had added without a note now have one.

**What the checker cannot see,** for a review to ask on every change to
`tor/`, `unikernel/`, `patches/` or the duniverse lock:
- recursion driven by input, with no depth checked before it starts;
- a recursive Lwt loop whose bind leaves a pending promise each turn (as
  xenstore's dispatcher did);
- functional folds that copy the rest of a buffer per element (as TLS
  record splitting did);
- a timeout around work whose catch-alls retry;
- closures in long-lived tables that keep large objects alive;
- one-off allocations on a count the peer chose (as vchan's ring order
  was);
- state changes that skip a close hook (as the reset in SYN-RECEIVED
  did).

The 3-line window is also loose: a new site right below an existing note
passes.

### The worst case under the bounds

This is checked by `regress client_bounds`, everything at its bound at
once. The figures are those of the merged release candidate
(`feat/integrated2`, `9cc4316`); `feat/hygiene` alone (`de30b7a`) had
5.0 MB for client connections (10.3 KB each), 62.5 MB in all and 65.8 MB
with the solver:

| what | 96 MB VM (88 MB arena) | basis |
|---|---|---|
| client connections (512) | 5.2 MB | measured, 10.5 KB each |
| half-open connections (256) | 1.5 MB | measured, 6.2 KB each |
| their data in the TCP stack | 8.3 MB | the budget and its bookkeeping (`small_mss`) |
| names and cooling addresses | 4.6 MB | measured |
| client frames in flight | 2.8 MB | the gate |
| queued stream data | 7.3 MB | the budget, which now counts each cell's 48 bytes of overhead (7.9 MB before, with the overhead added by hand) |
| Tor streams and circuits | 1.0 MB | estimated |
| **new:** cells waiting for a channel | 0.7 MB | about 3,000 at 256 bytes; 74 at most measured |
| directory, and a refresh's second copy | 11.1 MB | today's directory, 5 MB measured; the refresh's text in one buffer, 4.1 MB, and the consensus parsed, 2.0 MB (9.5 MB before, with the pieces and their join) |
| **new:** connections closed, not yet let go | 2.6 MB | 64, and the 220 SYN admissions of their grace, at 9.5 KB each (0.6 MB outside such a burst); since the merge these are tracked flows too, so this row is also inside the first: counted twice, to the safe side |
| rings and onion caches | 3.0 MB | estimated, never broken down; taken to include the live netfront's pages (1 MB of receive pages, at most 512 KB of transmit pages, two rings) |
| **new:** netfronts' pages the netvm keeps | 0.25 MB | `Netif.connect` makes no new netfront past 256 KB of them; while more are held, they stand in for the next netfront's pages |
| **new:** frames queued for client qubes | 0.25 MB | the net-xen patch's backlog: 128 KB a vif, 256 KB for all, its bookkeeping charged in it |
| uplink frames in flight | 5.5 MB | the gate |
| uplink out-of-order data | 3.4 MB | the window |
| uplink sent and unacknowledged | 4.0 MB | the window and its bookkeeping |
| **new:** relay connections' TLS handshakes | 0.7 MB | three at once, 224 KB each at the tls patch's caps |
| control sessions' lines | 0.3 MB | the caps |
| **all** | **62.6 MB, 71%** (65.9 MB, 74.9%, with the proof-of-work solver, which the high level at 75% drops) | the check asserts 72% and 75% |

At 64 MB (56 MB arena) the same sum is 48.0 MB, 86%, or 51.4 MB, 92%, with
the solver. There, as before, the levels are part of the bound. With the
solver the sum is about 0.1 MB under the high level (66.0 MB): a few
hundred bytes more per client connection would fail the check.

**Notes on the rows.**
- **TLS handshakes.** The Tor client opens relay connections from three
  threads, each one at a time: the guard's channel (under `chan_lock`),
  the janitor and the refresher. Relink's cap of 32 is the hard bound
  behind that: 7 MB if every one were handshaking at the patch's caps at
  once.
- **The directory row is today's network, not a cap**, as it was before.
  - *The bound.* `max_relays` (20,000) bounds a signed consensus at about
    4.2 MB parsed.
  - *Families.* No family lines are served today. The families' table
    has a bound of 2 MB; June's family lines would come to about that.
  - *A hostile directory's reply.* It is never parsed, but it holds up
    to 10 MiB for a moment while its buffer grows from 4 MB to 6 MiB.
    Before, it held 16.5 MiB. This is outside the table, as before.
- **Grants and their pages.** A netfront takes 386 grant references
  (256 receive pages, up to 128 transmit pages, two rings). A reference
  is not memory, but the page behind it is while the netvm maps it, even
  after we disconnect: that is the row above, bounded by
  `Netif.connect`'s refusal. Before it, a netvm that kept every page left
  about 1.5 MB per uplink rebuild, up to about 8 MB once the grant table
  (2,040) ran out; Relink's backoff only slowed that down. The bound
  holds with a hostile netvm, which can then keep the uplink down: while
  it is our netvm it could anyway, by dropping frames, but the bound is
  over all backends, so it also keeps the uplink down after the netvm is
  switched to another one, until it is shut down or lets go (the
  refusal, logged at every retry, names its domain). An honest netvm
  never holds pages past our `Closed`. Counting the pages per backend
  would let a switch go through, but only by keeping the old netvm's
  pages beside a new netfront's: about 1.3 MB more in this table, which
  has 0.1 MB left under the high level (0.2 MB on `feat/hygiene`).

### Tests, throughput and the Xen link

These were run at `de30b7a`, one at a time (the throughput's `regress
bulk` runs also at `f7e317b`, whose code on their path is the same).
`85400fa`, the last commit that changes code, changes only
`unikernel/uplink.ml`, which no unix suite links: `dune runtest` and the
Xen link were run again at it. The commits after it change only this
file. (The run before the
last fixes was at `8abf53c`, the merge's own at `f6b577e`.)

**Fixes after the run at `8abf53c`** (each above, with its check):
- a TLS 1.2 relay, or the netvm, could freeze the event loop for tens of
  seconds with a DHE modulus of its choosing (`tls_dhe`);
- a disconnected netfront never told its backend that it closed, so 33
  rebuilds against a netvm that stayed up refused every later one
  (`netfront_close`);
- a netfront whose backend never became `Connected` kept the uplink's
  rebuild waiting for good, and its grants and event channel
  (`uplink_rebuild_deadline`, `netfront_cancel`);
- netback dropped any burst longer than a client's posted ring
  (`netback_burst`, `netback_norx`, `netback_backlog_bound`);
- the uplink's deadline is a pick of a timer and a xenstore watch, and a
  watch that failed took the timer with it (`uplink_rebuild_deadline`);
  now a failed deadline counts as come, and the watch, which a failure
  would then make end every attempt at once, logs its failure and leaves
  the attempt its timer (`85400fa`, compiled only).

Kept as it was: the netvm-pages gate counts every backend's pages
together, so a netvm that keeps pages also holds the uplink down after a
switch to another one (see the worst case's notes): a gate per backend
needs about 1.3 MB the worst case does not have.

**Fixes after the merge.** A review of the merged branch found:
- the ring patch did not refuse a request producer moved back behind the
  requests consumed (F1, above: `ring_index`, `netback_rx_rewind`);
- a netvm could keep the pages of every netfront it was given (above:
  `netfront_held`, and a row in the worst case); the first version of
  that fix missed a receive page the netvm answered but kept mapped;
- `check-bounds.sh` took a definition-level `bounds: none` or
  `bounds: TODO`, and the note of the definition before, as
  annotations (its self-test now has both);
- `tls_keyupdate` failed on pristine tls with one exception before
  measuring anything (it now reports each part);
- the patch scripts pointed at `make depend` for a pristine tree.

**The suites.** All pass:
- `unix/regress`: 181 of 181, twice (148 at `416bf59`; 3 new from
  `feat/hyg-a`, 24 from `feat/hyg-b` and 5 from `feat/hyg-c`; of the 32,
  28 fail before their fix, see above; and `uplink_rebuild_deadline`,
  which fails with its deadline taken out, and with `f7e317b`'s
  `relink.ml`). The worst case: 62.5 MB, 71%, and 65.8 MB with the
  solver, in both runs.
- `unix/libregress/xen`: 19 of 19. Against the libraries as `416bf59`
  patches them, 19 of 19 fail; as `0059294` patches them, the 5 new ones
  fail (`netback_norx`, `netback_burst`, `netback_backlog_bound`,
  `netfront_close`, `netfront_cancel`). Against the patches as merged
  (before the fixes above), `ring_index`, `netback_rx_rewind` and
  `netfront_held` failed.
- `unix/libregress/tls`: 9 of 9. Against the pristine tls and
  asn1-combinators, 9 of 9 fail; `tls_dhe` also fails with `0059294`'s
  patch and configuration (2.6 s for the modulus, and DHE offered).
- `hstest` (388), `powtest` (265), `controltest` (114), `timetest`,
  `doctest`, and `termtest` offline and live (`IsTor:true`, through the
  transparent path and through SOCKS RESOLVE then CONNECT). In the run
  at `de30b7a`, one live run failed its HTTPS step through an exit (the
  flow closed during the handshake); the two runs after it, and the one
  at `f7e317b`, passed all 18.
- A live `torcat fetch example.com 80 /` from a cold start (an empty
  HOME), over the patched TLS with no DHE offered: HTTP 200.
- `dune runtest`: the growth-site check and its self-test.

**Throughput,** interleaved against `0059294` (the run before these
fixes) with the order alternating; the `regress bulk` rows over the runs
at `f7e317b` and `de30b7a`, the micro-benches at `de30b7a`:

| run | `0059294` | this branch |
|---|---|---|
| `regress bulk term 16 policy`, 22 each | 23.6-33.5 MB/s (mean 29.1) | 23.8-31.7 MB/s (mean 28.8) |
| `regress bulk uplink 100 100 0 5`, 10 each | 11.36-11.42 MB/s | 11.36-11.40 MB/s |
| `regress bulk upload 100 100 8`, 16 each | 83.4-89.4 Mbit/s (mean 87.4) | 84.4-90.7 Mbit/s (mean 88.0) |
| `regress bulk upload 100 20 5`, 8 each | 97.2 Mbit/s; 8.06-8.97 MB acknowledged at 1 s | 97.2 Mbit/s; 7.99-8.76 MB at 1 s |
| `xenregress bench ring 200000000`, pinned, 8 each | 76.4-102.7 M slots/s (mean 92.1) | 89.9-99.8 (mean 94.2) |
| `xenregress bench netback 2000000`, pinned, 8 each | 1.73-2.11 M frames/s (mean 1.93) | 1.76-2.06 (mean 1.92) |
| `tlsregress bench 64`, pinned, 5 each (pristine tls: 30.5-36.9 MB/s) | 391-543 MB/s | 385-605 MB/s |

No regression beyond the runs' spread. Nothing on the `bulk term` path
changed (`tor/`, `term.ml` and the TCP stack are as at `0059294`): its
first 6 pairs at `f7e317b` went 5 to 1 the other way (28.3 against 31.0
MB/s), the 16 after them 28.9 against 28.4. The ring is unchanged since
`0059294`; netback's write to a client that has posted its requests
looks at the empty backlog once more, which does not show.

(The run at `8abf53c`, against `416bf59`: `term` 27.0-29.1 MB/s against
26.1-29.7; the ring about 10% slower than `416bf59` with both ends in one
process, the masked indices and overflow checks, about 1 ns a slot;
netback not slower; tls 388-568 MB/s against 30.8-35.6.)

**The Xen link.** This ran in a copy of the `feat/mem-bound` build tree,
`~/devel/qubes-mirage-tor-xenbuild-hyg`.
- *Pristine libraries first.* At the merge, its patched libraries were
  made pristine:
  - tcpip: `1272e04`'s patch reversed;
  - net-xen and xen: `416bf59`'s patches reversed;
  - each compared with its release, then the stamps deleted.

  For the fixes, the ring and net-xen patches as merged were reversed,
  their stamps deleted, and both libraries compared equal to the
  release again (and once more the net-xen patch's intermediate version,
  `9e1f7098`). For the last fixes, `0059294`'s tls and net-xen patches
  were reversed (and the net-xen patch's intermediate version,
  `fb571cf8`), the libraries compared equal to the release and the
  stamps deleted.
- *Then,* at `85400fa` (and at `f7e317b` and `de30b7a` before it):
  - the tree's files were copied in;
  - the nine patch scripts were run (at `f7e317b` tls and net-xen
    patched, the others already; at the later two, all already); a
    second run says "already patched" for each;
  - `check-bounds.sh -libs duniverse` found no unannotated site;
  - `scripts/pack-tor.sh` passed its gate;
  - `dune build --profile release --root . dist` built.
- *The image.* `dist/qubes-tor.xen` is 16,153,312 bytes, sha256
  `96c28bd40c29260d181d5fe58c849477ef9f00ee43cc810696f84f3f3bf60e4e`.
  The build is deterministic, but the image holds its build directory's
  path and the source positions of the code, so the hash holds only for
  this code built in that directory: another path gives another size and
  hash, and so does a changed comment. It holds the new code: the ring's
  (both refusals), vchan's, the tls patch's and certs.ml's messages, the
  net-xen patch's refusal to make a netfront, `Relay_tls`, and the memory
  line's new fields (`netfront-held` and `client-frames-queued` among
  them).
- *unikernel-virtio,* which links `relay_tls.ml` too, builds in the same
  tree's configured `unikernel-virtio` (`dune build --profile release
  --root . dist`); not run.
- *Not booted.* It goes with the build and is not a release.
- *The patches' sha256 stamps:*

| patch | stamp |
|---|---|
| tcpip | `a2c58f5c` (was `f7420f10` at `416bf59`) |
| shared-memory-ring | `d6b3fef8` (`b0573f50` as merged) |
| mirage-net-xen | `3102976f` (`0c6f0ae9` at `0059294`, `80df37f5` as merged, `9b5ac554` at `416bf59`) |
| mirage-xen | `39f66cbb` (was `7340aed7`) |
| xenstore | `41ee92b4` |
| vchan | `0514026c` |
| mirage-qubes | `e8a8b92c` |
| tls | `f8f8ecee` (`c372316d` at `0059294`) |
| asn1-combinators | `831dd7e7` |

A duniverse patched by an older version of a patch is refused: reverse
the old version, delete the stamp, and run the script again.

### What remains

- **Xen-only checks, not run** (nothing here can boot Xen):
  - free grants back where they started after 7 netvm restarts
    (`netfront_teardown` checks the same on a stub);
  - a client vif that stops posting receive requests under load
    (`netback_norx` on a stub);
  - the `[mem]` line's formatting and the grants alarm (compiled only);
  - the toolstack removing a vif whose switch netback turned off on
    `Ring_overflow`;
  - a netfront's `Closed` and the backend's answer, from Linux's netback
    and from the fw-net build's, on a rebuild on the same netvm and on a
    switch to another (read from their sources; `netfront_close` plays
    the netvm on a stub);
  - an uplink attempt given up at its deadline, or when the vif names
    another backend (`uplink_rebuild_deadline` and `netfront_cancel` on
    stubs);
  - the client backlog under a real client that refills on events
    (`netback_burst` on a stub).

  A disconnected netfront's listen thread sleeps on its event channel
  until the uplink's `Lwt.pick` cancels it.
- **Not measured:**
  - how often a real client's burst outruns its posted ring, and what
    the backlog's 128 KB a vif (83 full frames; Linux keeps 512 KB)
    leaves dropped then;
  - 32 relay connections' TLS and TCP state.

  A connect abandoned at its deadline keeps its relay-connection slot
  until tcpip gives up (about 93 s), so during an outage the cap of 32
  may bind.
- **Ring micro-bench.** It is 5 to 10% slower (0.5 to 1 ns a slot)
  with both ends of a ring in one process. The netback path shows no
  difference.
- **Pages a netvm keeps.** `Netif.connect`'s refusal past 256 KB was
  checked on a stub only. A netvm that keeps a netfront's pages mapped
  despite our `Closed` keeps the uplink down until it lets go or is shut
  down, also after the uplink is switched to another netvm (the bound is
  over all backends; see the worst case's notes); the refusal, logged at
  every retry, names its domain. An honest one that takes more than a
  rebuild's wait to unmap delays the rebuild by up to a retry (5 to
  60 s). The live netfront's own pages are taken to be in the 3 MB
  "rings and onion caches" estimate.
- **`feat/integrated`** (the image built from `e127245`) has none of
  this branch's fixes; its uplink still offers DHE (the same
  `Tls.Config.client` call). `feat/integrated2` has them all, merged with
  `feat/integrated`'s last round (below).
- **`refresh_peak` judges what the refresh adds above the harness's own
  per-cell garbage** (4.6 MB, measured apart): at most 1.75 times the
  text. The 2.5 times the text in all that the audit proposed cannot be
  reached in the harness (2.84 times now, 3.51 before).
- **Exit connections.** The 120 s deadline of a connection through an
  exit does not cover a write waiting for
  the channel's lock; the channel's own 60 s write deadline does. With
  BEGINs waiting 60 s each, two silent exits now end a connect, where C
  tor retries after 10 and 15 s.
- **Directory replies.**
  - A microdescriptor with a line over 64 KB, or a non-family line of
    more than 512 fields, fails to parse and is asked for again each
    round.
  - A directory that lies in Content-Length fails the reply. For a
    microdescriptor batch, that splits the batch down to single requests.
- **KeyUpdate.** The minute is a fixed window in Tls_mirage, so up to 20
  can pass across a window's edge.
- **TLS linger.** The 64 KB cap is latent in the image: one read is at
  most a segment.
- **Connections closed and not let go, in a burst.** Young ones are not
  counted at admission (`admit_syn`); the worst case counts the 220 a
  grace allows.
- **The relay-connection cap is new** where there was no limit. TLS and
  TCP state for 32 connections was not measured.
- **`unikernel/Makefile.user` was not run** (nothing here runs `make`).
  Its steps were run by hand for the Xen link check above.
- **June's family files are not on this machine.** The 28.2 MB figure
  above was not measured again; by the audit's count it is now about
  2 MB.
- **Dropped, with reasons:**
  - **Out of the threat model** (dom0 is trusted): `command.ml`'s qrexec
    handler, rExec clients, netback setup threads (one per vif).
  - **Bounded already:**
    - the netfront's receive chain: one page a slot, dropped past
      65,549 bytes;
    - a client frame's declared size: at most 64 KB, transient;
    - variable-length cells: 64 KB, transient;
    - the cooling quarantine: time times a rate;
    - tcpip's pending connects: about 93 s each, and few;
    - retransmit sends: throttled by the one ACK at a time;
    - streams per circuit: the 128 stream slots;
    - introduction-point sections: the 128 KB descriptor cap.
  - **Already done:** tried guards; the 600 s microdescriptor round.
  - **Other:**
    - `end_access` retries: a denial of service, not growth;
    - a backlog orphan: refuted;
    - a flags bitmask: the interned flag sets already give the memory;
    - a cap of 1,024 on the channel's queue: measured unneeded;
    - optional rows the audit rated OK.

## What it does not do / fingerprinting

- **Distinguishable from C tor.**
  - The TLS ClientHello is ocaml-tls's, not C tor's.
  - No channel padding (`PADDING_NEGOTIATE`) and no circuit padding.
  - No ntor v3, so it never negotiates congestion control with exits. It uses fixed SENDME windows, which are slower, and exits can tell.
  - No conflux.
  - No adaptive circuit build timeout (C tor's learned
    `CircuitBuildTimeout`): each hop of a build may take 60 s, for every
    stream. A client that needs a new circuit waits that long behind a
    slow relay where C tor would give up on it within seconds and build
    another. To be done after the open branches are merged.
- **Guards.**
  - It picks one guard (Guard + Stable + V2Dir, bandwidth-weighted) when it bootstraps, and re-resolves it against every new consensus: a guard that leaves or loses its flags is replaced.
  - A guard that cannot be reached three times in a row makes the status `NOT READY (guard unreachable ...)`, and the janitor probes it every minute. An unpinned guard unreachable for 10 minutes is replaced: by another guard used since boot that answers (in the order they were taken), else by a new usable one while fewer than three were used (like C tor's three primary guards). The first guard is tried again on a backoff (30 minutes to 4 hours) and taken back once it answers; the streams on the guard left go on, and its link is closed once nothing is left on it. (Before, an unreachable guard was never replaced, and the status kept saying `ready`; until the review of round 2, a client that had used three guards stayed on an unreachable first one, and going back to it reset every stream on the replacement.)
  - Before replacing a guard it asks a fallback directory: if that does not answer either, the network is down, not the guard; the guard is kept, the status says `NOT READY (network down ...)`, and the question is asked again 10 minutes later; the status clears as soon as a guard answers. A machine offline for an hour does not walk through guards. A pinned guard is never probed this way.
  - No circuit goes through the guard without its Ed25519 identity from its microdescriptor. At boot the fallback directory is asked for that microdescriptor inside a batch of 500, so it cannot tell which relay is the guard. Without it (a fallback that leaves it out or does not answer, a cached consensus), the guard link opens by RSA identity for directory requests only, as C tor uses a directory guard; a circuit uses that link only if the Ed25519 identity its CERTS cell proved is the microdescriptor's. Other sources are asked in turn while it is missing (see [The guard's microdescriptor at bootstrap](#the-guards-microdescriptor-at-bootstrap-2026-12-17-branch-featintegrated)).
  - The guard does not decide what we know: microdescriptors it leaves out, and the consensus refresh, come from random directory caches over three-hop circuits.
  - It has no disk, so the guard persists only if pinned with `--guard=FP`. Use `lq-mirage-tor.sh pin-guard` while the status says `ready` (it refuses otherwise), best soon after a start: only the qube itself says which guard it uses, dom0 cannot check it. It shows the guard and where to look it up, warns when the qube named another one before (kept in dom0's `/var/lib/qubes/lq-mirage-tor/guards`), and asks before it writes (`--yes`: no question); it keeps `--uplink-tx-gso=on|off` (see [Sending aggregated frames](#sending-aggregated-frames-2026-12-22-branch-perfrx-gso)) and the test option `--pow-min-effort=N` (see [Proof of work](#diagnostics-and-the-test-option-pow-min-effort-2026-12-18-branch-featpow-diag)) if they are set. A pinned guard is never replaced: unreachable, the status says so. A pinned guard that is malformed, missing or no longer a usable guard stops all circuits and closes the guard link (fail closed); the status then says `BLOCKED` and why, and the consensus is refreshed from a fallback every 3 hours (never, for a malformed value).
  - An exit is never taken from the guard's /16 or family. C tor avoids such a pair too, but from the other side: it chooses the exit first and then, for that circuit, another of its guards. Here there is only one guard, so the exits near it are missing for as long as it is used. Who sees very many circuits of one user could notice which exits never turn up, and so guess at the guard's surroundings.
  - No prop-271 sampled or filtered guard sets. `--guards=FP,FP,FP` names the guards of earlier runs, the preferred one first; the status names them as `guards=`. One that is still a guard is used again, the others when that one is down, and a new one is chosen only if none is left. Unlike `--guard` it never stops anything. gvpool keeps this list in dom0.
  - Onion-service circuits go through one of four relays after the guard, each kept for 1 to 12 days (vanguards-lite, proposal 333), in memory only.
- **Missing features.** No onion service hosting (the client side works, proof of work included), no client authorization for onion services, no bridges or pluggable transports, only parts of C tor's control port (onion-grater's Whonix profile, see [Control port](#control-port-whonix-workstations), and what Tor Browser asks inside `qtb.SocksMux`), no HTTP CONNECT ports. IPv6: a SOCKS port with `IPv6Traffic` tells the exit that IPv6 is fine, but exits are chosen by their IPv4 policy only.
- **Uplink changes.** A restarted or changed netvm is picked up without a
  restart (see Upstream above; not yet tested on Xen). A network outage
  does not need a restart either (before the recheck's fixes, an outage
  during an upload could leave it needing one).
- **Firewall rules.** It does not enforce qvm-firewall rules. They apply only to qubes behind a firewall in front of it, such as liteqube's `fw-tor` (see [Isolation](#isolation-each-qube-or-a-shared-firewall)).

## Clock

For the unikernel to be the only Tor, it has to keep its own clock and become
liteqube's clockvm. Today its clock is dom0's. It also accepts a consensus only
within an hour of the consensus's validity window.

**After a sleep** (2026-12-31). solo5 reads Xen's wall clock once, at boot, and
adds the monotonic clock, which stands still while the computer sleeps. So
after a night's sleep the clock was a night late: every new consensus was "not
yet valid", and a day after the old one's end no circuit could be built, until
`core-tor-u` was started again. Now `unikernel/wallclock.ml` compares it every
5 s with Xen's wall clock (which Xen puts right when it wakes; read through a
patch to mirage-xen) and follows a step forward of 30 s or more. The link to
the guard is dropped then, since the relay has given it up, and a consensus
that went out of date is refreshed within seconds. While nothing works without
a newer one, the tries are at most about 7 minutes apart. A bootstrap that
waits for its next try begins at once.
- Steps back are only told of in the log: deadlines all over the client are
  times of day, and would last longer by as much. A clock that dom0 first set
  too far forward stays so until the next start.
- The times in the console log stay solo5's, so they are late after a sleep.
- Checks: `wallclock` and `refresh_after_sleep` in `unix/regress`. On emulated
  Xen (2026-12-31, dom0's clock moved with `date -s`, the live Tor network):
  started nine hours late, the bootstrap failed ("not yet valid"); 1 s after the
  clock was put right it was noticed, and Tor was ready 16 s later. Moved on by
  five hours, the refresh began 10 s after that; 20 s changed nothing. A real
  sleep has not been tried; that Xen sets the wall clock when it wakes is
  read from its source (`time_resume`).

**Measurement** (`tor/timesync.ml`, 2026-12-14). This is the first step, and
the only one testable before a Xen boot.
- **Source.** Every relay puts a `Date:` header on its directory replies.
  tor's `dircache.c` stamps 200 replies from `approx_time()`, its clock cached
  in whole seconds.
- **Relays.** N relays are picked uniformly, not by bandwidth, among Running,
  Valid, Fast directory caches whose microdescriptor we hold: one per /16
  and per family, none related to the guard. Which microdescriptors we
  hold is no longer the guard's choice alone (missing ones are fetched
  from random caches), but a guard that withholds some still shapes the
  pool until they arrive.
- **One sample per relay.** A 3-hop circuit ends at that relay. BEGIN_DIR
  there sends a GET for the relay's own microdescriptor, and the round trip
  is timed on a monotonic clock.
  - Offset = `Date` + 0.5 s − our clock at the midpoint of the round trip,
    within about a second plus half the round trip.
  - Each answer is authenticated by the relay's key from the signed consensus.
  - Only the guard sees our address, and no exit or certificate authority is
    involved.
- **Round-trip cap.** Samples with a round trip over 4 s (twice the
  tolerance) don't count. Someone delaying one direction of the guard
  connection shifts every sample alike, by up to half the delay, so the cap
  bounds that shift by the tolerance.
- **Quorum.** The result is accepted when at least 5 offsets lie within 2 s
  of the median of all of them, and they are more than half of the relays
  chosen (answered or not). It is then the median of those that agree, and
  it must fall inside the consensus window.

**Families.** Since consensus method 37 (tor's `dirvote.h`), microdescriptors
no longer carry `family` lines, only `family-ids`. Netdoc read only `family`,
so before this change every family check here and in path selection was a
no-op. It now reads `family-ids` too: relays sharing a family ID are related
(`Client.related`). Of the 36 relays sampled in runs 4–7, none listed a
`family`, and 20 had a family ID.

`torcat time [N]` runs it, and `torcat time-of RELAY...` samples given relays.
Live results from this AppVM, whose clock is not NTP-synced:

| run | relays | answered | agree | offset (relays minus this machine) |
|---|---|---|---|---|
| 1 | 7 | 7 | 5 | +22.96 s |
| 2 | 9 | 9 | 9 | +23.04 s |
| 3 | 9 | 9 | 9 | +22.89 s |
| 4 | 9 | 9 | 8 | +23.39 s |
| 5 | 9 | 8 | 8 | +23.19 s |
| 6 | 9 | 8 | 8 | +22.96 s |
| 7 | 9 | 9 | 9 | +23.46 s |
| direct HTTPS `Date:` of Google, Cloudflare, Debian, GitHub | | | | +22.4 to +23.7 s |

- Run medians stay within 0.6 s of each other. Agreeing samples spread about
  ±0.5 s within a run.
- 3 of 59 answers were off by more than 2 s, and each repeats when the relay is
  sampled again by address. They are relay clocks, not the sampler:

  | relay | offset | its clock against the majority |
  |---|---|---|
  | 109.122.1.87 | +61.9 s, +61.6 s | about 39 s fast |
  | 64.65.3.14 | −10.2 s, −10.5 s | about 33 s slow |
  | 23.129.64.192 | +31.7 s, +31.5 s | about 8 s fast |

- 2 of 61 attempts timed out.

**Not built yet**, in order:
1. The measured offset added in `Wallclock.now`, which every time check uses.
2. A rough correction when a consensus has valid signatures but lies outside
   our window: the middle of its validity range, never earlier than the build
   date. This is used only to get circuits built, because an old but genuinely
   signed consensus can be replayed.
3. Answers to `qubes.GetDate` (26 bytes) and `qubes.GetDate+nanoseconds`
   (36 bytes) from the measured offset, and no answer at all before the first
   successful measurement, so that dom0 keeps its own clock.
4. A new measurement every hour, and after any skew warning or
   consensus-window failure.

Whonix workstations' sdwdate needs no time source from us: its onion time
sources are reachable (see [Onion services](#onion-services)), and the
control port now answers what its pre-script asks:
`status/circuit-established`, `consensus/valid-after` and
`consensus/valid-until` (a workstation never asks for
`status/bootstrap-phase`; see [Control port](#control-port-whonix-workstations)).
Neither has run on Xen yet.

## Onion services

Client side of onion services v3 (rend-spec-v3), branch `feat/onion-client`:

- `tor/hs.ml`: onion addresses (version, checksum, not the identity, and no torsion
  component, as C tor), key blinding (`tor/keccak.ml` adds SHAKE-256),
  time periods and the shared random value from the consensus, the HSDir
  hash ring as C tor builds it, the descriptor (its signing key certified
  by the blinded key, its signature, then both encryption layers, each MAC
  checked first), and the hs-ntor handshake. Where rend-spec-v3 and C tor
  differ (the INTRODUCE1 MAC starts at `LEGACY_KEY_ID`, and the cell is
  padded to 246 bytes), C tor's `hs_cell.c` is followed.
- `tor/client.ml`: the descriptor from a responsible HSDir over a four-hop
  circuit; a rendezvous circuit whose last hop is the rendezvous point;
  INTRODUCE1 through each introduction point over its own four-hop circuit
  until one acknowledges; RENDEZVOUS2; then a hop to the service with
  SHA3-256 digests and AES-256, and BEGIN `:port`. Descriptors are cached
  per client, and per call of `qtb.SocksMux` (a shared cache would let one
  qube, or one browser of a qube, time another's visits) for
  the time period, an hour at most, 64 in all, and past that a client that
  holds its part of them loses its own oldest, and takes one of another
  only while it holds less; the calls of one qube have one client's part
  together, and each of them its part of that (`regress onion_tables`; the
  same for the HSDirs asked and the introduction points' failures, below); the
  janitor drops one when its time period is over, or when it is older than
  an hour and its client has no joined circuit to the service (C tor keeps one until its period
  is over, up to a day; what follows about revisions holds while it is
  kept). As in C tor's cache, a
  descriptor is never replaced by one with a lower revision counter for the
  same time period: after a failed rendezvous the retry takes a descriptor
  from an HSDir only if its revision is at least the failed one's (each
  HSDir is asked once), and a refetch after the hour that finds nothing as
  new keeps the cached descriptor. As in C tor (`hs_pick_hsdir`), an HSDir
  asked for a client's service is not asked again for 15 minutes; the
  record goes when the service was connected to, when a new descriptor had
  no introduction point that answers, and when no HSDir is left to ask:
  that connection fails, and the next one asks them all again. A client's
  joins to one service share one fetch. A joined circuit is reused for the
  same isolation key and service while it is younger than 10 minutes, as
  exit circuits are, and every joined circuit stays tracked (and counted)
  until the janitor destroys it once its streams are done, or until a
  new key needs its room: at a client's 8 joined circuits (all clients'
  32) the oldest one that carries no stream (and was joined more than 5 s
  ago) is closed, the client's own first, as the exit-circuit pool makes
  room; setups for one key are shared, hold a build slot, and count
  against the client's share.
- `.onion` never reaches an exit: `Client.connect` sends a v3 address to
  the service and fails without falling back, and `Circuit.connect`,
  `Circuit.resolve_cell` and `Client.lookup` refuse any `.onion` name.
- Not supported: client authorization (a service that needs it fails with
  a message saying so), onion service hosting, SOCKS ExtendedErrors. Proof
  of work: see [below](#proof-of-work-onion-services).
- The second hop of onion-service circuits is one of four relays, each
  kept for 1 to 12 days (C tor's vanguards-lite), against guard discovery
  through many onion circuits; exit circuits choose it anew. The last hop before the service's or the
  HSDir's relay, and the rendezvous point, are chosen as in C tor: first,
  among all relays by their weight, the guard's /16 and family with them
  (what a service never sees there would point at the guard). Never the
  guard itself: C tor may choose it, but the relay before it does not
  extend back to it, so that circuit fails and another one is made.
- The SRV used for fetching is the previous one from 00:00 to 12:00 UTC,
  the current one after (checked offline in `unix/hstest`); tested live
  after 12:00 UTC (2026-12-16) and before (2026-12-17, 00:28 and 00:53
  UTC).
- The time-period length parameter is `hsdir_interval`, as C tor reads it
  (`hs_common.c`); rend-spec-v3's text says `hsdir-interval`. Its bounds
  are C tor's, 5 to 14400 minutes (the spec text says at least 30), and
  out-of-range consensus parameters are clamped to them, as C tor does;
  values that are not base-10 int32 are ignored (C tor rejects such a
  consensus).
- Cross-checked against C tor (its `src/feature/hs`, `shared_random_client.c`,
  `networkstatus.c`, `torcert.c`, `hs_cache.c` and their unit tests; C tor
  is what services and HSDirs run). Fixed after it: parameter clamping
  and the `hsdir_interval` minimum; the next time period's start with the
  rotation offset in seconds (it differed only for voting intervals that
  are not a multiple of 5 s); an Ed25519 cert with bytes after its
  signature or two signing-key extensions is refused; `onion-key` and
  `enc-key` take further arguments; no descriptor rollback (above).
- Descriptors are decoded as C tor's client decodes them (2026-12-17,
  `hs_descriptor.c`, `parsecommon.c`, `torcert.c`, `hs_common.c`): it
  accepts what a C client accepts and refuses what it refuses, with the
  same unit of failure (the whole descriptor, and then the next HSDir;
  one introduction point skipped; or client authorization needed, and
  then no other HSDir). In `tor/hs.ml`:
  - a port of C's tokenizer (whitespace and `#` comments between items and
    before an object, `opt`, annotations refused, arguments split at space,
    tab, CR and `#`, at most 512, lines and objects at most 128 KiB, BEGIN
    and END lines exactly as C reads them, C's base64, RSA keys) drives
    C's four token tables: counts, argument counts, objects, first and last
    items; unknown items are ignored, but their objects must be well formed;
  - numbers as C's `strtoul` (`+3`, `007`, `-1` as 2^64-1); the version is
    3, the lifetime C's (`n * 60 mod 2^32 <= 43200`), the revision counter
    any `uint64`;
  - the signature is exactly 86 base64 characters, the last item, over the
    text up to the first `"\nsignature "`; Ed25519 signatures are checked as
    ed25519-donna checks them (an S of L or more is reduced, not refused:
    the signature line is unsigned, and an HSDir can rewrite it so);
  - the descriptor is cut at its first NUL and must be shorter than the
    consensus parameter `HSV3MaxDescriptorSize` (50,000 by default, clamped
    to 1..INT32_MAX), headers not counted; the fetch is framed as C frames
    it: a head under 50,000 bytes, Content-Length honoured, a body under
    2^24 - 1 bytes, of which only what the decoder sees is kept, and no
    more than 10 MiB received in all, head and body, including what
    follows a NUL or the Content-Length (`connection_dir_process_inbuf`);
    the status line read as `parse_http_response` reads it (leading
    whitespace skipped, `HTTP/1.%u %u` as `tor_sscanf` scans it, minor
    version 0 or 1, code 100-599, no reason phrase needed), and only 200
    decoded;
  - certificates as C: each of the signing-key cert (type 8), auth-key
    (type 9) and enc-key-cert (type 11, until now not checked at all) is
    good under the key it includes and not expired at the current second,
    then good under the key expected (the blinded key computed from the
    address, after the whole decode; the descriptor signing key); the
    layers' secret is the blinded key the cert includes;
  - each layer's plaintext ends at its first NUL, and an empty one fails;
    blobs of 48 bytes or less fail; `desc-auth-type`, the ephemeral key and
    every `auth-client` line are checked; `create2-formats` must list 2,
    `intro-auth-required` start with `ed25519`, `flow-control` lie within
    one of `cc_sendme_inc` (31 by default), `pow-params` v1 be well formed;
    any fault in the inner layer, even inside an introduction-point
    section, fails the descriptor (C's first pass);
  - sections are split on `"\nintroduction-point "`; a section that fails
    (its own tokens, link specifiers, keys, certs, a legacy key and its
    cross-certificate) is skipped; more than 20 decoded fail the
    descriptor;
  - link specifiers are decoded as trunnel does (known types of exact
    length); an introduction point without an IPv4 address or legacy ID,
    with a zero, private (`10/8`, `127/8`, `100.64/10`, ...) or multicast
    (`224/8`) address, a zero port or a zero onion key is decoded and
    counts toward the 20, but is never used; of several IPv4 the first is
    used, of legacy and ed25519 IDs the last; the EXTEND2 to an
    introduction point is rebuilt as C builds it: the IPv4 address, the
    legacy ID, and the ed25519 ID only when the consensus has
    `ExtendByEd25519ID=1` (it has);
  - an inner layer that does not decrypt is C's client-authorization case:
    no other HSDir is asked (but see below);
  - nothing raises: every failure is an `Error` or a skipped introduction
    point, and the work is linear in the input; text an HSDir chose (an
    object type in an error, a nickname) reaches the console escaped and
    bounded (64 bytes of an object type, 200 of an error).
- Where this still differs from C tor, on purpose or untested:
  - HTTP bodies are never decompressed (C decompresses a body labelled or
    sniffed as compressed; an HSDir sends one only if asked, and we do not
    ask): such a body fails, and the next HSDir is asked. The fetch has a
    60 s deadline and a 30 s idle timeout.
  - Client authorization: C stores the descriptor and closes the streams;
    here the attempt fails without asking another HSDir, nothing is cached,
    and the next attempt fetches again. C concludes "client authorization"
    before it checks the signing-key cert under the blinded key computed
    from the address; since the subcredential is public to whoever knows
    the address, an HSDir could forge such a descriptor under a blinded
    key of its own, and C would then ask no other HSDir. Here that key is
    checked first, and a forgery is a bad descriptor (the next HSDir is
    asked): milder than C, never refusing what C accepts.
  - A descriptor whose introduction points are all unusable: a C client
    keeps it and lets the stream wait until `SocksTimeout` (2 minutes);
    here the connection fails at once. Neither asks another HSDir.
  - RSA keys (`legacy-key`, and any `RSA PUBLIC KEY` object) are read
    leniently: a DER `SEQUENCE { INTEGER, INTEGER }` prefix, anything
    after it ignored, since OpenSSL and NSS builds of C tor differ at the
    edges; a key C refuses as malformed may be accepted here (only a
    service can write one). The cross-certificate's RSA check uses
    mirage-crypto's PKCS#1 decoding, not OpenSSL's (not compared on
    malformed signatures).
  - A PoW expiration time accepts any day 1-31 and second 60, as glibc's
    `timegm` normalises them.
  - Ed25519 edge cases other than S >= L (non-canonical point encodings,
    small-order keys) were not compared between mirage-crypto and
    ed25519-donna.
  - `ExtendAllowPrivateAddresses` is always off (C's default).
- Pinned in `unix/hstest` (384 checks; 388 since proof of work, see below): as `C:` (61), values and outcomes
  C tor's own tests assert on the same input and function (time periods,
  blinding, SRV choice, the ring; its tokenizer tests from
  `test_parsecommon.c`; the descriptor tests with fixed inputs:
  `test_decode_plaintext`'s template, the pieces of
  `test_decode_invalid_intro_point`, the junk descriptor, encrypted
  lengths, `validate_sendme`, `desc_sig_is_valid`); as `C fixture:` (25),
  C tor's own inputs with what C's rules give for them (the certs, through
  the descriptor path's `Certs.is_valid` and `Certs.checksig`,
  `HS_DESC_BAD_SIG` as a C-signed outer document, the pieces of the
  invalid-intro-point test with their two signers, the versions of
  `test_supported_version`, the values of `test_build_authorized_client`
  and the line `pow-params v1 a a` inside generated descriptors); as
  `derived:` (160), a check per rule enforced, accept side and reject
  side, on descriptors generated in the test as a C service builds them
  (C's fixtures cannot give a valid one), on `HS_DESC_BAD_SIG`'s unsigned
  tail edited as an HSDir could edit it, on the fetch's framing fed one
  byte at a time and in pieces (`Client.Desc_reply`), and no exception
  from 2807 truncated or bit-flipped descriptors and layers and none, in
  bounded time, from 4 MB hostile inputs. Each rule group (certs, outer
  layer, superencrypted layer, inner layer, introduction points, link
  specifiers, size cap, NUL handling, the fetch's framing), reverted alone
  in a scratch copy, fails at least one check (32 reversions; then 9 new
  ones for the fetch's 10 MiB cap, its status line and the escaping of
  HSDir text, with 3 earlier ones repeated, all caught). The tokenizer's annotation check is `derived:`: C's test has an
  `A01` rule for the line, which our tables cannot hold. The ten
  intro-point checks that paired C's auth-key and enc-key-cert fixtures
  (two signers) in an inner layer without `create2-formats` now use
  generated certs: they had pinned the enc-key-cert being ignored.
- `torcat hsdesc --save DIR ADDR...` keeps the descriptors as decoded,
  with a `replay.tsv`; `torcat hsparse` and `torcat hscorpus` decode them
  again offline. 216 real descriptors from 39 operators (933 introduction
  points, kept out of the repository), decoded with this code: all 216
  accepted, with the same 933 introduction points as before (address,
  port, identities and keys compared); none of them trips any of these
  rules.
- TestingTorNetwork's short time periods are not modelled; INTRODUCE_ACK
  extensions are not parsed (a bare `00 00` is taken as success).
- A test Xen image with these rules was built from branch
  `feat/onion-client` at `bd0af7f` (`tor/` and `unikernel/` as committed
  there, release profile, on v0.2.0's mirage-net-xen 2.1.6, without GSO):
  15,478,520 bytes, `54727ebd…`. Test images of `feat/onion-gso` carry
  the same rules on the GSO uplink (see Status). **None has been
  booted**; none is a release.

Evidence, 2026-12-16 and 17, from this AppVM:

    unix/hstest                    384 offline checks (244 before C tor's descriptor rules; 388 with proof of work):
                                   SHAKE-256 and SHA3-256 against Python's
                                   hashlib, Tor's ed25519 blinding vectors, Tor's address vector,
                                   the torsion check, the spec's time-period example, the SRV
                                   choice, the ring, hs-ntor against a service side from the spec
                                   and Tor's hs_ntor_ref.py; C tor's known answers and tested
                                   outcomes (61), its fixtures checked by its rules (25) and
                                   checks derived from its source (160); each of the five
                                   cross-check fixes, and each descriptor rule group, reverted
                                   alone, fails at least one of them
    torcat hsdesc <torproject.org's onion>   8 introduction points, decrypted
    torcat hsdesc <DuckDuckGo's onion>       10 introduction points, single onion service
    torcat onion <torproject.org's onion> 80 /                       HTTP 200, 25,724 bytes, all of Content-Length
    torcat onion ... /static/fonts/fontawesome/css/all.min.css      96,518 bytes intact
    torcat onionload ... <that file> 8 300   777,240 bytes in 8 fetches on one joined circuit
                                   (past the service's 1000-cell window: it accepted our
                                   authenticated SENDMEs from the SHA3-256 digest), then a
                                   300 KB upload: 6 SENDMEs from the service, each checked
    termtest live                  through unikernel/term.ml: transparent (DNS-mapped onion
                                   name, port 80) and SOCKS by name, the second SOCKS connection
                                   on the same joined circuit
    after the C tor cross-check fixes (1bff5e0), 21:34 UTC: both hsdesc and the onion GET
                                   again (8 and 10 introduction points; HTTP 200, 25,724
                                   bytes); the guard's CERTS cell still validates
    with C tor's descriptor rules (2026-12-17, 00:28 UTC, so with the previous SRV, a path not
                                   tested live before): torcat hsdesc fetched and decoded 14
                                   descriptors (torproject.org 8 introduction points, DuckDuckGo
                                   10, BBC, Proton, Qubes, SecureDrop instances; 2 with PoW, 3
                                   single onion); the code before the change decodes the same
                                   14 saved bodies identically (59 introduction points, compared
                                   field by field); torcat onion <torproject.org's
                                   onion> 80 /: HTTP 200, 25,724 bytes, through the rebuilt link
                                   specifiers
    torcat hscorpus <the 216-descriptor corpus>  all 216 as before (empty diff against the
                                   previous code's results)
    after the fetch's framing became Client.Desc_reply (c58b88e), 00:53 UTC: the same 14
                                   descriptors fetched and decoded again, the onion GET again
                                   HTTP 200, 25,724 bytes
    after the 10 MiB cap, parse_http_response and the escaping (bd0af7f), 02:04 UTC: the same 14
                                   descriptors fetched and decoded again (same counts), the
                                   onion GET HTTP 200, 25,724 bytes; the corpus again all 216
                                   as before

## Proof of work (onion services)

Client side of onion-service proof of work v1 (Equi-X over HashX, as C
tor 0.4.8 on), branch `feat/onion-pow`. A service under attack publishes
a seed and a suggested effort in its descriptor (`pow-params v1`), and
orders the introductions it receives by the effort proved; without a
proof a request comes last.

- `tor/blake2b.ml`, `tor/siphash.ml`, `tor/hashx.ml`, `tor/equix.ml`,
  `tor/hs_pow.ml`, pure OCaml, ported literally from C tor's fork in
  `src/ext/equix` and from `hs_pow.c` (C tor `7102877`): BLAKE2b driven by
  a parameter block (HashX's keys are BLAKE2b-512 salted `"HashX v1"`; the
  effort test is a separate 4-byte digest; no key, no personalization);
  HashX's program generator with all of C's quirks (one counter for two
  random streams, the group of a failed attempt kept, SUB_R in ADD_RS's
  group, the unused word the wide multiplies draw, the two-uop commit) and
  an interpreter that boxes no `Int64`; Equi-X's solver with C's bucket
  sizes, drops and order (the test vectors pin which solutions come
  first, and so which nonce a solve ends on); the 100-byte challenge
  `"Tor hs intro v1\0" | blinded key | seed | nonce | effort`, the nonce
  incremented little-endian, the effort test `R * E <= 2^32 - 1` computed
  as `E = 0 || R <= (2^32 - 1) / E` (the product does not fit a native
  int), and the 41-byte extension in INTRODUCE1's encrypted part right
  after the rendezvous cookie (no congestion-control request is sent, so
  it is the only one; the padding to 246 bytes absorbs it).
- What C's client does, done the same (`hs_client.c`, `hs_cache.c`): a
  proof only when the descriptor has a v1 line (a C service refuses an
  INTRODUCE2 with a proof it did not ask for) and the effort is not 0, so
  at a suggested effort of 0 nothing changes; the effort is the suggested
  one, raised for each failure of an introduction circuit to that
  introduction point (not a timeout, not a NACK, not our own failure to
  build any circuit): doubled below 1000, times 1.5 above, at least 8. As
  C's `intro_point_is_usable`, an introduction point is skipped for 120 s
  from its first failure after a NACK, after no INTRODUCE_ACK in time
  once INTRODUCE1 was sent (a timeout while its circuit is built is not
  noted), or after 5 other failures (C's cleanup runs every 30 s, so its
  entries last 120 to 150 s); this holds for every onion service, with or
  without proof of work (new for those without). A cached descriptor
  whose parameters have expired is fetched again; if the fetch brings
  nothing newer, the expired one is used and solved for, and not fetched
  again for that for 15 minutes (C asks each HSDir at most once in 15
  minutes; it would hold the stream until a fetch succeeds; neither checks
  expiry again just before a solve; a C service still takes a proof for
  its previous seed).
- A failed rendezvous is tried again, as C does: when the rendezvous
  circuit cannot be built or dies, ESTABLISH_RENDEZVOUS fails, or no good
  RENDEZVOUS2 comes within 60 s, another rendezvous circuit is built and
  the request is introduced again with the same descriptor, three
  rendezvous in all within the join's deadline (C: until its SocksTimeout,
  which it does not apply to a service with proof of work), and the
  descriptor is not counted as failed for it. An unsent proof is used
  again; one that went out is not (the service's replay cache).
- Where it differs from C, on purpose:
  - **Effort capped at 800** (C: 10000). C solves on worker threads with
    compiled HashX, about ten times faster than an interpreter; here the
    interpreter takes 0.077-0.091 s per Equi-X challenge (below), so a solve
    at effort E takes E/2 challenges on average, and the time is close to
    exponential: 95% of solves end within 3 times the mean. 800 is the
    largest effort that ends within the budget 95% of the time at that
    speed; C's 10000 would take 7.5 minutes on average.
  - **A budget of 120 s of solving per connection** (C: none), its waits
    for the solver included. A request whose proof is not done in time
    goes without one; a C service queues it at effort 0, last.
  - **One solve at a time**, each client (qube) queued behind its own first
    request, so one qube's connections cannot hold the solver for the
    others (C: a worker per CPU, no limit); the calls of a qube take turns
    in its queue in the same way. At most 8 connections, 4 per client, wait
    for the solver (or solve). One that has a connection waiting gets
    another only while fewer than 4 of the 8 wait, and a call only while
    fewer than 2 of its qube's 4 do, so one browser cannot take every place
    (`regress pow_users`). A request past that goes without a proof at
    once. While they wait they hold no build slot and
    do not count among the circuits waiting to be built, which exit
    circuits share.
  - **One solver context**: the Equi-X tables and the HashX generator's
    scratch (3.4 MB; 2.2 MB since `feat/mem-peaks`, and dropped after a
    solve unless another waits) are made at the first solve and kept for the next
    ones, dropped after 5 idle minutes, or at once when the memory budget's
    level goes high (see [Memory](#memory)); each challenge's program is
    generated in the scratch (as C's `hashx_ctx`), so a solve leaves next
    to nothing on the major heap (below).
  - **Cooperative**: the solver yields after each 1,024 hashes (about
    1.2 ms of work) or 16 buckets of a pairing stage; circuits, streams
    and the uplink go on between slices.
  - While it solves, a connection gives up its build slot, and the time
    does not count toward its 180 s build deadline.
  - **The solve stops when no client waits for it any more**: the
    unikernel reads the client while its connection is set up (up to
    16 KB, kept in order for the stream), and an end of file (even after
    data), a reset or the TCP connection going ends that client's wait; C
    closes such a connection too (`connection_edge_reached_eof`), but its
    worker keeps solving. Several clients waiting for the same
    connection share one solve; the last to go stops it.
  - A proof is solved before the circuits that will carry it are built
    (C: after), and checked as the service will check it before it is
    sent; one not sent (its introduction circuit failed first) is used for
    the next introduction point at the same effort, never twice (the
    service keeps a replay cache).
  - Kept as C, though weak: only introduction-circuit failures raise the
    effort. A rendezvous that never comes, which is what a busy service
    looks like from here, does not; Arti raises the effort per service
    after any failed attempt.
- Each solve logs one Info line: effort, time, Equi-X challenges, the
  longest stretch without yielding, and the OCaml heap's size (no service
  or client named). The HSDir line says whether the descriptor asks for
  proof of work, and each connection says once what it decided and why
  (see [Diagnostics](#diagnostics-and-the-test-option-pow-min-effort-2026-12-18-branch-featpow-diag)).
- Speed, `unix/powtest bench` on this AppVM (Intel Core Ultra 9 185H, 4
  vCPUs, one used), native code, the same in the release and dev profiles
  (no flambda), from run to run: HashX 0.66-0.97 million hashes/s
  (1.0-1.5 us each), a program generated in 0.11-0.23 ms; Equi-X
  0.077-0.091 s per challenge (11-13 per second, 97% of it in the 65,536
  hashes), about 2 solutions per challenge (2.09 over 100). Expected
  times: effort 1 about 0.1 s; 10, 0.5 s (95% within 1.4 s); 100, 4.5 s
  (13.6 s); 800, 36 s (109 s); 1000, 45 s (136 s); 10000, 7.5 minutes. The work between two yields: median
  1.1-1.2 ms, 99th percentile 5-6 ms, longest 10-16 ms; stage-0 slices,
  which allocate nothing, show the same outliers, so they are this VM's
  scheduling. A 1 ms ticker run beside a solve saw gaps of at most
  3-15 ms. Solves from random nonces (`powtest dist`): at effort 100, 60
  solves took 42.6 challenges on average (median 37, 95th percentile 120,
  most 192) and 3.5 s (95th percentile 10.1 s), 2.03 solutions per
  challenge, as the model above predicts (49 challenges on average, 95%
  within about 3 times that); at effort 800, 20 solves took 364
  challenges on average (median 242, most 919) and 28 s (most 67 s), all
  within the budget (model: 404 on average), and the two live ones below
  72 and 90 s.
- Memory (unix, a 20 MB ballast standing for the unikernel's live data,
  back-to-back solves at effort 20 for about 2 minutes, no forced collection):
  with a fresh HashX program per challenge and fresh tables per solve
  (the first version), 44,000 words a challenge reached the major heap
  and the heap grew from 25 to 90 MB; with the tables kept, 9,100 words
  and 25 to 78 MB (OCaml 5.3's pacer, once ahead, does no work for the
  next 28 MB or so, and the unikernel forces no collection: see
  [Memory](#memory)); with the program made in the kept
  scratch, 65 words and 23 to 26 MB, the tables included. A powtest
  check pins it: with a minor collection at each of a challenge's 92
  yields, 640 words reach the major heap (the slices' continuations;
  9,285 before).
- **Not measured on Xen.** The unikernel is built by the same OCaml 5.3.0
  (ocaml-solo5's cross compiler, amd64, no flambda either) and runs on
  one vCPU of the same machine, so a
  challenge should take about as long when nothing else competes for that
  vCPU; the Info line of each solve gives the speed there. The cap is
  sensitive to it: at twice the time per challenge (0.18 s) a solve at
  effort 800 averages 72 s and ends within the 120 s budget 81% of the
  time, and 95% would need a cap of 400.
- `unix/powtest` (266 checks, under a minute): every vector of C tor's
  and Arti's tests that a client's code can run, extracted by script from
  their test files with file and line (`unix/powvectors.ml`): C tor's
  `test_crypto.c` (9 HashX outputs), `hashx/src/tests.c` (4 outputs, 4
  seeds), `src/ext/equix/src/lib.rs` (3: HashX with its random stream
  read block by block, replaced by a constant, and replaced by a
  558-block sequence that makes a refused seed accepted), `test_crypto_slow.c` (10 Equi-X challenges, each solution set in
  C's order, plus its verify variants), `equix/src/tests.c` (5:
  permutations, swaps), `test_hs_pow.c` (7 service verdicts with the
  replay cache, 7 extension bodies), `test_hs_pow_slow.c` (20 solves,
  nonce and solution exact, the C 1337 vector after 131 challenges, and
  20 sets of corrupted proofs that must fail); Arti's (4 + 30 HashX
  outputs and generator edge seeds, 8 + 5 + 3 Equi-X, 8 verify + 20
  solve PoW vectors, the SipHash round, key and register vectors, 58
  random-stream draws, a C-written `pow-params` line). 76 `derived:`
  checks from a stdlib Python model written from the spec, which
  reproduces all of the above: generator intermediates, the 32-bit-limb
  multiplies against exact products, per-nonce traces of all 21 solve
  runs, eight challenges found by search that reach the solver's rare
  paths (full buckets, the early return at 8 solutions), the effort test
  at its boundary up to 2^32 - 1, C's effort ladder, the cooperative solve
  (same result, stops, cancels, the major heap per challenge, a scratch
  reused after a refused seed).
  `unix/hstest`: 4 more (the kept parameters; the INTRODUCE1 layout with a
  proof, decrypted, padded and past 246 bytes; expiry: fetched again, kept
  when nothing newer comes, not fetched again for 15 minutes).
  `unix/regress`: 20 more (`pow_*`: effort policy and its memory, the
  budget, waiting for a turn, turns, abandonment and a client coming back,
  slot and deadline, expired parameters solved for, a join cancelled while
  it waits for its turn and while it solves, a join that finds its
  descriptor cached and reaches its solve before it first waits, each way
  an introduction can fail noted as C notes it, the solver context kept
  and dropped, joins parked for the solver outside the exit circuits'
  share; `socks_gone`: a SOCKS client's FIN, then another's reset, while
  they wait; `gone_after_data`, `gone_transparent`: a client that sends
  data and then a FIN, SOCKS and transparent, and `gone_transparent_fin`;
  `connect_data_kept`: what a client sends during the connect reaches the
  exit in order; `rendezvous_retry`: the join's rounds). `socks_gone`,
  `pow_cached_join`, `gone_after_data` and `gone_transparent` failed on
  the code before their fix, `pow_cancel_wait` crashed it.
- Live, 2026-12-17 from 11:04 to 12:18 UTC, `torcat` (unix), both PoW
  onions tried, the Whonix forum (`dds6qkxp…`) and securedrop.org's
  (`sdolvtfh…`). Their suggested effort was 0 throughout (as for all 15
  PoW descriptors of the 216-descriptor corpus, fetched the day before),
  so a C client sends no proof and neither did this one: HTTP 200 from
  both, twice each (126,186 and 351,481 bytes). With the test-only
  `torcat onion --pow-effort N` (never sent without a v1 line; not in the
  unikernel), 15 connections carried a proof and 14 got HTTP 200: the
  forum at effort 10 (3 of 3, 0.1-3.6 s), 100 (2 of 2, 1.0 and 4.6 s) and
  800 (2 of 3, 6.3 and 5.2 s; after an 11.7 s solve, made before proofs
  were checked before sending, no RENDEZVOUS2 came within 60 s);
  securedrop.org at effort 10 (1 of 1), 100 (4 of 4, 0.8-19.1 s) and
  800 (2 of 2, 72.4 s for 655 challenges and 89.5 s for 1,006, with
  another solve running beside them); two of the four at effort 100 were
  one `--twice` run: the page fetched again in the same process on
  another circuit, with the descriptor cached (1.5 s; a run before it
  ended when its rendezvous circuit timed out, before any INTRODUCE1).
  Control: with `--pow-tamper` (one byte of the proof changed) the
  introduction was acknowledged and no RENDEZVOUS2 came within 60 s, 4
  times of 4 (3 forum, 1 securedrop.org), while the untampered run right
  after each succeeded: the services check the proofs they get. The solver's own longest stretch without yielding:
  1-27 ms. At 11:53 one HSDir served the forum's descriptor with 3
  introduction points and no `pow-params`; streams through it ended with
  `END MISC` (3 of 3, no proof sent, as none was asked for), and a minute
  later another HSDir served the 12-point one with a new seed: two
  different descriptors of the service were out at once. `termtest live` (SOCKS and transparent, onion
  included, through `term.ml` with the client read during the connect):
  all pass.
- Live after the review fixes, 2026-12-17 from 14:15 to 14:30 UTC,
  `torcat` (unix): without `--pow-effort`, HTTP 200 from both onions,
  twice each (no proof, effort 0). Forced efforts: securedrop.org at 100
  (5 connections in three runs, two of them `--twice`, all HTTP 200;
  solves 0.6-11.1 s) and 400 (HTTP 200, 20.6 s, 280 challenges); the forum at
  10 (HTTP 200, 0.4 s) and 400 (HTTP 200, 41.6 s, 556 challenges: an
  effort above one byte, accepted). One forum run's rendezvous circuit
  timed out and the second rendezvous joined ("another rendezvous (2 of
  3)"). A tampered proof to the forum: three rendezvous, each with a new
  proof (the sent one is not used again), no RENDEZVOUS2 to any, and the
  join ended at its build deadline after 3 minutes (its error now names
  the last failed rendezvous and the proofs sent). Four forum runs got a
  descriptor with 3 introduction points and no `pow-params` from some
  HSDirs (so no proof, whatever was forced), joined, and their stream got
  `END MISC`, as at 11:53; the 12-point PoW descriptor worked each time.
  Three runs ended at start-up on "waiting for the guard's
  microdescriptor" (the harness's known start-up race). Solver stretches
  without yielding: 3-8 ms; the OCaml heap at a solve's end: 33-39 MB.

### Diagnostics and the test option pow-min-effort (2026-12-18, branch `feat/pow-diag`)

On the first Xen run no proof of work was attempted, and the log could
not say why. Now it says, and a test option makes the unikernel solve.

**The log lines** (Info, from `tor.client`; the console reporter's rate
limit applies as to every line):

    HSDir: a descriptor with 12 introduction points; pow-params v1: suggested effort 0, seed expires 2026-12-18 11:27:42 UTC
    HSDir: a descriptor with 3 introduction points; no pow-params
    proof of work: none (the descriptor has no pow-params)
    proof of work: none (suggested effort 0)
    proof of work: effort 64 (suggested effort 64)
    proof of work: effort 32 (suggested effort 0, raised by 3 failures of this introduction point)
    proof of work: effort 800 (suggested effort 5000, capped at 800)
    proof of work: effort 100 (test option pow-min-effort=100; suggested effort 0)
    proof of work: none (suggested effort 0; the seed has expired: the test option pow-min-effort does not apply)
    proof of work: effort 100 solved in 4.2 s (51 Equi-X challenges; longest stretch without yielding 4 ms; OCaml heap 35.1 MB)

- The HSDir line gives only our own words and numbers: whether there is
  a v1 `pow-params` line, its suggested effort, and its seed's expiry in
  UTC (a year past 9999 is "after 9999-12-31 23:59:59 UTC"). Nothing of
  the descriptor's text (the service chose it; the console is read in
  dom0). A descriptor from the cache prints no HSDir line, so the
  decision line repeats the suggested effort and says when the seed has
  expired.
- Each connection to an onion service (a join) notes its decision once:
  the effort and why. A different decision later in the same join (the
  effort raised after its introduction point failed) is noted once too;
  "no solving time left for this connection" moved from Debug to the
  same once-per-join note. The solve's own line (above) is as before,
  and so are the lines for a solve that runs out of budget, memory or
  turns.

**The test option `--pow-min-effort=N`** (kernelopts; testing only,
default 0 = off). For an onion service whose descriptor has v1
parameters with an unexpired seed, the effort is `max(computed, N)`,
capped at 800. A service without v1 parameters never gets a proof (a C
service refuses an INTRODUCE2 with a proof while its own PoW is off).
Once the seed has expired the test option no longer applies, but the
effort the service suggested still does (as in C tor) until a newer
descriptor is fetched. At 0 nothing changes. At boot the unikernel says
once, as a warning:

    proof of work: test option pow-min-effort=N (testing only)

N is decimal digits, at most 4294967295 (values above 800 act as 800).
Anything else (a sign, hex, a blank, letters, an empty value) is
ignored: the unikernel runs as without the option and says once, as a
warning, without repeating the value:

    proof of work: ignoring the test option pow-min-effort, expected a decimal number from 0 to 4294967295; proof of work as without it

The option is taken as text and checked by the unikernel, as `--guard`
is. What the command-line parser itself refuses still stops the
unikernel at boot (exit 64, the parser's message on the console), as for
any option: the option without a value (`--pow-min-effort` alone), the
option twice, or a misspelled name (`--pow-min-efort=5`). Set kernelopts
again and restart.

Set it, in dom0 (the value goes after `--`: qvm-prefs takes a lone value
that starts with `--` and has no space for an option of its own and
refuses it):

    qvm-prefs core-tor-u kernelopts                         # what is set now
    qvm-prefs core-tor-u kernelopts -- '--pow-min-effort=100'
    qvm-prefs core-tor-u kernelopts -- '--guard=FP --pow-min-effort=100'   # with a pinned guard: both in one string
    qvm-shutdown --wait core-tor-u; qvm-start core-tor-u    # kernelopts take effect at the next start
                                                            # (shut down the qubes attached to it first)

Unset it:

    qvm-prefs core-tor-u kernelopts ''                       # nothing pinned
    qvm-prefs core-tor-u kernelopts -- '--guard=FP'          # keep the pinned guard

`lq-mirage-tor.sh pin-guard` keeps a `--pow-min-effort=N` already set (the
last one, after the guard: `--guard=FP --pow-min-effort=N`) and, since
2026-12-23, an `--uplink-tx-gso=on` or `=off` (between the two), in any
spelling the image takes: the value after a space, in quotes, `On`. Any
other option it drops, and names (`dropped from kernelopts: ...`). It used
to pass `--guard=FP` to qvm-prefs as a lone value, which qvm-prefs refuses
("unrecognized arguments"), so it never pinned anything; it now passes the
value after `--`. `scripts/test-pin-guard.sh` checks what it makes of 27
kernelopts strings, against a stand-in for `qvm-prefs` that runs
qubesadmin's own argument parser (4.3.35, the one in this AppVM, Python
3.14; dom0's Python is 3.13). The script that kept only
`--uplink-tx-gso=on|off` to the letter fails 16 of them: with `=ON`, or
`on` after a space, the image sent aggregated frames until the guard was
pinned, and then no more, without a word.
A kept value past 4294967295 (all digits) is then ignored at boot with
the warning above.

**What to look for on Xen.** The cap of 800 assumes the speed measured on
Linux here: 0.077-0.091 s per Equi-X challenge, so effort 800 averages
36 s and ends within the 120 s budget 95% of the time. The solve line
gives the time and the challenges: time / challenges is the number to
compare (one solve's time alone is noise, close to exponential). Try 20
(a fraction of a second), 100 (a few seconds) and 800. At 0.18 s per
challenge or more, 800 overruns the budget about one time in five, and
the cap should come down (400 at twice Linux's time); "effort N not
reached in 120.0 s" lines say the same.

**Tests.** `unix/hstest` (389): the HSDir line from decoded descriptors
whose `pow-params` lines carry hostile text (a v2 line, extra arguments,
a seed of printable text, a year past 9999). `unix/regress` (190):
`pow_min_effort` (only with v1 parameters and an unexpired seed, raised
failures still counted, capped at 800, 0 changes nothing, each note's
exact text), `pow_note_once` (three introduction attempts in one join:
one "no pow-params" line and no proof; with the option at 1, one
decision line and one proof used for all three), `pow_min_effort_opt`
(the parser: 0, 50, 0800, 4294967295 taken; -1, +5, 0x10, 1_000, 5e2,
blanks, 4294967296 refused), `pow_min_effort_arg` (the boot option as
the unikernel takes it: unset and 0 say nothing, N > 0 gives N and the
"testing only" warning, junk gives 0 and the "ignoring" warning, which
never contains the value, escape codes and markup included). Each fails
with the change's behaviour taken out (the note empty, the minimum
ignored, no notes, a parser that takes what `int_of_string` takes, junk
that stops the unikernel as a Cmdliner converter's error did).

**Live**, 2026-12-18 from 10:18 to 10:23 UTC, `torcat onion` (unix),
the same path as the unikernel's option (`--pow-min-effort N`). Both PoW
onions had v1 parameters with suggested effort 0 and an unexpired seed
(`torcat hsdesc` just before: the Whonix forum's seed until 11:27 UTC,
securedrop.org's until 11:50), so without the option no proof went, as
from a C client. Every run got HTTP 200:

| onion | option | decision line | solves |
|---|---|---|---|
| forum (`dds6qkxp…`) | none | `none (suggested effort 0)` | none (126,186 bytes; one rendezvous timed out, the second joined) |
| forum | 20 | `effort 20 (test option pow-min-effort=20; suggested effort 0)` | 0.1 s (2 challenges) and 1.1 s (11): the first introduction point answered INTRODUCE_ACK status 1 (a NACK), and a proof that went out is never sent again, so the next point got a new one |
| forum | 100 | `effort 100 (…)` | 9.7 s (102 challenges) |
| forum | 800 | `effort 800 (…)` | 28.6 s (330 challenges) |
| securedrop.org (`sdolvtfh…`) | none | `none (suggested effort 0)` | none (351,481 bytes) |
| securedrop.org | 100 | `effort 100 (…)` | 2.0 s (24 challenges) |
| securedrop.org | 800 | `effort 800 (…)` | 27.2 s (319 challenges) |
| torproject.org (`2gzyxa5i…`) | 100 | `none (the descriptor has no pow-params)` | none: no proof to a service that did not ask (26,395 bytes) |

0.083-0.095 s per challenge (the regression suite ran beside them), as
measured before. One decision line per run, also where two proofs were
solved.

**Image.** Built from `43162df` (later commits change only this README;
the tracked files, every library patch reporting itself already applied
with this tree's patches' stamps, `pack-tor.sh`, `dune build --profile
release --root . dist`): 16,202,096 bytes, sha256
`8a1fe106775fbe21dc8cdc62b2e70999bb0fb9e95fd8f5ff9cd9d6974ff71df7`; the
new log texts are in it, the "ignoring" warning included. **Never
booted.**

## liteqube: core-tor duties

| core-tor duty today | used by | unikernel |
|---|---|---|
| TransPort 9040 + DNSPort (redirected), `VirtualAddrNetwork 10.192.0.0/10` | every torified qube, attached directly or behind `fw-tor` | **yes** (same isolation, same virtual range) |
| SocksPort `<ip>:9050 IsolateClientAddr IsolateSOCKSAuth` | dom0 `dnf.conf proxy=socks5h://…:9050`, Tor Browser in an AppVM | **yes**; the branch points dnf at the unikernel's IP |
| Whonix's per-application ports at `10.152.152.10` and core-tor's address: 59 SocksPorts, 40 HTTPTunnelPorts | Whonix workstations | **SOCKS yes**, the same ports and isolation flags; **HTTP CONNECT no**. Onion services yes (client side). The control port they use: see below |
| `clockvm`, plus htpdate over onion time servers after bootstrap (`liteqube-tor-monitor`) | dom0 time | **not yet**: the measurement exists (see [Clock](#clock)); answering `qubes.GetDate` comes next |
| `liteqube.TorSetAP` (per-access-point bridges, called by sys-net on interface up) | sys-net | **no** (no bridges or PT). sys-net will still start `core-tor` through this call |
| `liteqube.SignalTor+N` bootstrap notices to dom0 | dom0 notifications and the awesome widget | **yes**, the same calls and rule as core-tor's `liteqube-tor-monitor` (connecting at boot, 100 when ready, 200 when not); `liteqube.TorMonitor` sends the state again; `lq-mirage-tor.sh install` adds the dom0 policy line. Untested on Xen. Details: `qvm-run --service core-tor-u liteqube.TorStatus`; its last field, `calls=N`, is the number of open `qtb.SocksMux` calls (browsers), so that a script can tell whether a restart would cut one off |
| ControlPort 9051 behind onion-grater with Whonix's default profile, at core-tor's address and `10.152.152.10` | Whonix workstations: sdwdate, systemcheck, tb-updater, Tor Browser | **yes**, the same commands and replies, NEWNYM per client (see [Control port](#control-port-whonix-workstations)); untested on Xen and with a real workstation |
| the same for a browser's circuit display (events, `circuit-status`) | Tor Browser | **in part**: circuits, events and `NEWNYM`, inside `qtb.SocksMux`, or on 9051 with `--control-port` in the kernelopts; no settings |

So the prototype can take over the **data path** (the torified qubes' netvm and
the SOCKS users) while `core-tor` remains for the clock and bridges. Nothing routes
through `core-tor` anymore, but it still starts when sys-net or clock sync
calls it. Retiring it completely needs an answer for time sync.

## Build

Everything is unprivileged: opam goes in `~/bin`, gmp and libseccomp go in
`~/.local`, no sudo.

    scripts/bootstrap-toolchain.sh   # opam 2.4.1 + switch "mtor" (OCaml 5.3.0), opam-repository at a fixed commit
    scripts/build-libseccomp.sh      # gperf + libseccomp into ~/.local (solo5 needs them; GCC 16 needs -std=gnu17)
                                     #   both compare what they download with a sha256 (fetch.sh; what else is
                                     #   checked and what is not: the comment in bootstrap-toolchain.sh)
    . scripts/env.sh
    scripts/vendor-tcpip.sh          # vendor/mirage-tcpip: tcpip 9.0.1 + patches/, used instead of the installed one
    scripts/vendor-tls.sh            # vendor/ocaml-tls (tls, tls-lwt, tls-mirage 2.0.4), vendor/ocaml-x509 (1.0.6),
                                     #   vendor/ocaml-asn1-combinators (0.3.2): tls and asn1 patched, used instead of
                                     #   the installed ones (--pristine: unpatched, what libregress/tls's checks fail on)
    scripts/vendor-xenlibs.sh DUNIVERSE  # unix/libregress/xen/{src,gen}: the Xen-side libraries the image links,
                                     #   copied from a pristine duniverse (unikernel/duniverse after `make pull`, or a
                                     #   copy of one) and patched; without it xenregress.exe and uplinkregress.exe are
                                     #   stubs that say so

    dune build ./unix/torcat.exe ./unix/termtest.exe ./unix/timetest.exe ./unix/doctest.exe ./unix/hstest.exe ./unix/powtest.exe ./unix/controltest.exe ./unix/regress/regress.exe ./unix/libregress/tls/tlsregress.exe ./unix/libregress/xen/xenregress.exe ./unix/libregress/uplink/uplinkregress.exe
    dune runtest                                # every growth site has its bound note (scripts/check-bounds.sh), and its self-test
    ./_build/default/unix/termtest.exe          # offline tests
    ./_build/default/unix/termtest.exe live     # + live Tor network
    ./_build/default/unix/termtest.exe bridge 19050  # 127.0.0.1:19050 -> the SOCKS code, for curl and the like
    ./_build/default/unix/termtest.exe bridge 19050 4 live  # the same for 4 connections, with the live Tor network
                                                # (e.g. torsocks with TorPort 19050: its RESOLVE, then its CONNECT)
    ./_build/default/unix/termtest.exe bridge 19050 0 live 19051=10.152.152.10:9051
                                                # also the control port, same client and stack; 0: no limit
    ./_build/default/unix/timetest.exe          # offline checks of the clock measurement
    ./_build/default/unix/doctest.exe           # directory documents (needs a cached consensus: run torcat once)
    ./_build/default/unix/hstest.exe            # offline checks of the onion-service client (427)
    ./_build/default/unix/powtest.exe           # proof of work: C tor's and Arti's vectors and more (266; under a minute)
    ./_build/default/unix/powtest.exe bench     # proof of work: speed on this machine
    ./_build/default/unix/controltest.exe       # offline checks of the control port (114, with a short fuzz run)
    ./_build/default/unix/controltest.exe fuzz 1000000   # a longer fuzz run
    ./_build/default/unix/regress/regress.exe   # the regression checks (268, SocksMux and the browsers' control port among them; about 18 minutes)
    ./_build/default/unix/libregress/xen/xenregress.exe   # checks of the Xen-side libraries' patches (54; a few seconds)
    ./_build/default/unix/libregress/xen/xenregress.exe bench ring 100000000    # the ring, both ends
    ./_build/default/unix/libregress/xen/xenregress.exe bench netback 1000000   # netback to an honest client
    ./_build/default/unix/libregress/xen/xenregress.exe bench netfront 512      # the uplink's netfront receiving, frames of 1514 to 65549 bytes
    ./_build/default/unix/libregress/xen/xenregress.exe bench netfront_tx 128   # and sending, 1514 to 64294 bytes (NETFRONT_TX_GSO=off: the option off)
    ./_build/default/unix/libregress/uplink/uplinkregress.exe   # the image's uplink and client code over them (29; a minute and a half)
    ./_build/default/unix/libregress/tls/tlsregress.exe   # checks of the tls and asn1 patches (9)
    ./_build/default/unix/libregress/tls/tlsregress.exe bench 64   # the TLS record path: 64 MB of cells as records
    ./_build/default/unix/regress/regress.exe bulk uplink 100 100 0 5   # throughput: a relay over 100 Mbit/s, 100 ms
    ./_build/default/unix/regress/regress.exe bulk upload 100 100 8      # upload: our stack to a relay, the slow-start ramp
    ./_build/default/unix/regress/regress.exe bulk upload 100 10 4 1.0 tso   # the same in aggregated segments, one lost at 1 MB
                                                # (whole: before it is cut; record=543: a cell's records; queue=32: KB before the link)
    ./_build/default/unix/regress/regress.exe bulk term 8 policy        # throughput: 8 MB through Term, the VM's GC pacing
    python3 unix/muxtest.py .../qtb-socks       # SocksMux with qtb's real client (needs a built qtb, socat)
    ./_build/default/unix/torcat.exe socks 9150 # SOCKS5 on 127.0.0.1:9150
    ./_build/default/unix/torcat.exe time 9     # this machine's clock against 9 relays' Date:
    ./_build/default/unix/torcat.exe boot 300   # bootstrap as the unikernel (janitor running): time to ready, one request

    cd unikernel                                # Xen/Qubes image
    mirage configure -t xen --extra-repos=opam-overlays:https://github.com/dune-universe/opam-overlays.git#3320932b74afc1d049ceeaf60dfe501d664bb143,mirage-overlays:https://github.com/dune-universe/mirage-opam-overlays.git#797cb363df3ff763c43c8fbec5cd44de2878757e
    git checkout mirage/qubes-tor-xen.opam.locked   # the committed lock (configure leaves it as it is)
    opam install --no-depexts -y ./mirage/qubes-tor-xen.opam --deps-only
    env OPAMVAR_monorepo=opam-monorepo opam monorepo pull -l mirage/qubes-tor-xen.opam.locked -r "$PWD"   # an absolute path is needed
    make                                        # -> dist/qubes-tor.xen (Makefile.user repacks tor/*.ml into tor.ml,
                                                #    refusing while a growth site lacks its bound note, patches the
                                                #    nine libraries below and checks them, first)

`config.ml` pins mirage-qubes 2.1.0 to a commit, since the pinned
opam-repository stops at 2.0.0, and mirage-net-xen 2.1.9 and mirage-xen
9.0.1 to their release tarballs (it stops at 2.1.6 and 9.0.0). The lock is
committed: `unikernel/mirage/qubes-tor-xen.opam.locked`, with the sha256
and sha512 of every tarball. Pull from it directly as above: `make pull`
remakes the lock when the `.opam` is newer (it is, after `mirage
configure`), and that runs `opam repo add`. `make lock` should give the
same lock through the pins; it has not been run with them. Nor has this
pull: the GSO build tree was the v0.2.0 one with mirage-net-xen and
mirage-xen replaced by hand from their release tarballs (hashes checked
against opam-repository) and the lock edited to match. So were arp 4.1.0,
cstruct 6.3.0, digestif 1.4.2, mirage-crypto 2.4.1 and tls 2.0.4 later:
`scripts/bootstrap-toolchain.sh` installs the same ones for the unix tests,
from a newer commit of opam-repository. A pull brings both
patched libraries back pristine; `make` (`Makefile.user`) patches them again,
or run these from `unikernel/` before `dune build --profile release --root . dist`:

    ../scripts/pack-tor.sh tor.ml                                 # fails while a growth site has no bound note
    ../scripts/patch-tcpip.sh duniverse/mirage-tcpip
    ../scripts/patch-ring.sh duniverse/shared-memory-ring          # before mirage-net-xen builds (Ring.Ring_overflow)
    ../scripts/patch-netxen.sh duniverse/mirage-net-xen
    ../scripts/patch-xen.sh duniverse/mirage-xen
    ../scripts/patch-xenstore.sh duniverse/ocaml-xenstore
    ../scripts/patch-vchan.sh duniverse/ocaml-vchan
    ../scripts/patch-qubes.sh duniverse/mirage-qubes              # a git pin: known by the sha256 of lib/rExec.ml
    ../scripts/patch-tls.sh duniverse/ocaml-tls
    ../scripts/patch-asn1.sh duniverse/ocaml-asn1-combinators
    sh ../scripts/check-bounds.sh -libs duniverse                 # each patched library against its baseline

The tree's `.qubes-mirage-tor-patch` holds the hash of the patch and of
every file it changes, and each script checks both on every run
(`scripts/apply-patch.sh`; tests: `scripts/test-patch-libs.sh`). It refuses
a tree with another version of its patch, or with one of those files
changed since: reverse the old version (`patch -R -p1`), delete
`.qubes-mirage-tor-patch` and run the script again. 2.0.0's calls from
the unikernel to dom0 were broken (the protocol-3 request carried the
request id as the service name, and the reply raised an exception). 2.1.0
speaks qrexec protocol 4 only: Qubes 4.3; on an older dom0 the qrexec
agent does not connect and the unikernel stops at boot.

In a fresh copy of the tree, `make build` stopped on a duplicate rule in the
vendored dune sources (`duniverse/dune_`, blake3); declaring `duniverse/dune_`
and `duniverse/csexp` data-only in `duniverse/dune` (and the other vendored
directories explicitly) let the image build. The original checkout's
incremental build was not affected.

Never run `make depend` and never omit `--no-depexts`: opam's depext step runs
`sudo dnf/yum`. (A bare `make` only builds.) `unikernel-virtio/` builds the
same way with `-t virtio`, except that nothing repacks or patches for it:
run `scripts/pack-tor.sh unikernel-virtio/tor.ml`,
`scripts/patch-tcpip.sh unikernel-virtio/duniverse/mirage-tcpip`,
`scripts/patch-tls.sh unikernel-virtio/duniverse/ocaml-tls` and
`scripts/patch-asn1.sh unikernel-virtio/duniverse/ocaml-asn1-combinators`
before building (the other patched libraries are Xen's only; the virtio
image with the tls and asn1 patches has not been built).

    scripts/qemu-run.sh 96 9196      # boot it under QEMU, SOCKS5 on 127.0.0.1:9196 (no KVM needed)
    scripts/memfloor.sh 48           # boot with 48 MB, download 8 MB through it, report heap and OOM
    scripts/memrefresh.sh 64         # + forced consensus refresh at +25 s and a second download

## Try it in dom0 (NOT RUN — the first run is the real test)

`liteqube/lq-mirage-tor.sh` adds a new StandaloneVM, `core-tor-u`, next to
`core-tor` and only changes `fw-tor`'s netvm. Rollback changes it back.

    # dom0 — read the script before running it
    qvm-run --pass-io <build-qube> 'cat ~/devel/qubes-mirage-tor/liteqube/lq-mirage-tor.sh' > lq-mirage-tor.sh
    bash lq-mirage-tor.sh install <build-qube> /home/user/devel/qubes-mirage-tor/unikernel/dist/qubes-tor.xen <sha256>
    bash lq-mirage-tor.sh switch
    sudo xl console core-tor-u        # expect: "consensus verified ...", "microdescriptors: ...", "Tor ready: ready guard=..."
    bash lq-mirage-tor.sh status      # "core-tor-u: ready guard=<FP> circuits=N consensus-valid-until=... paths=NN% clients=1 ..."
    # in a torified AppVM: curl https://check.torproject.org/api/ip  -> "IsTor":true
    bash lq-mirage-tor.sh pin-guard   # keep the guard across restarts (only while status says ready; shows it and asks)
    qvm-prefs core-tor-u kernelopts   # what is set: "--guard=FP", "--uplink-tx-gso=on" (see Sending aggregated frames),
                                      # and "--pow-min-effort=N" while testing proof of work
    bash lq-mirage-tor.sh rollback    # fw-tor back on core-tor; core-tor-u, its image and its dom0 policy stay
    bash lq-mirage-tor.sh uninstall   # after a rollback: those go too (shows what, and asks)

The script tries the unikernel behind `fw-tor`; without `fw-tor`, `switch`
and `rollback` stop and say so. `switch` starts `core-tor-u` and waits until
it is ready (up to 300 s, `LQ_MIRAGE_TOR_WAIT`) before it halts `fw-tor`; if
`core-tor-u` does not get there, nothing has changed. If `fw-tor` then
cannot be halted, moved or started, or Ctrl-C stops that, it goes back to its
old netvm and is started. Once it runs, dom0's dnf proxy (below) follows, and
`core-tor` is halted last. A question to qubesd that fails (dom0 restarts it
in an update) is asked again, up to 3 times, a second apart, and never taken
for a "no": without an answer nothing is changed, and one line says what is
not known and what to type next. `uninstall` also stops, and names the qube,
if qubesd says nothing about one (its netvm may be `core-tor-u`, or its
kernel this image). Files in dom0 (the image, the policy, `dnf.conf`) are written under
another name and renamed. `liteqube/test/run.sh` runs the script against
fake dom0 tools that fail one step at a time. To give a qube circuits of its own, attach
it directly: `qvm-prefs <qube> netvm core-tor-u`.

The `install` step needs the image's sha256 (from `sha256sum` in the build
qube; `--no-hash` installs unchecked) and:
- adds `/etc/qubes/policy.d/39-liteqube-mirage-tor.policy` with three lines,
  `liteqube.SignalTor * core-tor-u dom0 allow` for the Tor status notices
  and `liteqube.Error` / `liteqube.Message * core-tor-u dom0 allow` for the
  memory notices, through liteqube's own services (see
  [dom0's memory notices](#dom0s-memory-notices));
- copies the image to `/var/lib/qubes/vm-kernels/mirage-tor/` (as `vmlinuz`, with an empty-gzip `initramfs` and an empty `modules.img`, as for mirage-firewall);
- creates `core-tor-u`: PVH, 96 MB, `provides_network`, netvm `fw-net`, `no-default-kernelopts`, `skip-update`.

dom0's own updates go through the Tor qube's SOCKS port
(`proxy=socks5h://<ip>:9050` in `/etc/dnf/dnf.conf`, written by liteqube's
installer): `switch` rewrites that line to `core-tor-u`'s address and
`rollback` back to `core-tor`'s, in place (no such line: one is added at
the end), and both print what they changed. Before, the line kept
`core-tor`'s address after a switch and dom0 updates failed with curl
error 97. Tested with mocks only (`qvm-*` and `sudo` stand-ins on `PATH`,
`LQ_DNF_CONF` naming a copy): switch, switch again (unchanged), rollback
(the original back byte for byte), no proxy line, no file.

**Releases.** Each [release](https://github.com/arkenoi/qubes-mirage-tor/releases)
carries the Xen image as `qubes-tor.xen`, with its sha256 in the release
notes. Release v0.2.0 is the image above. Release v0.1.0 has the previous
one (built from 0c180ca; sha256
`82ff8c677e256913589a61fd4f2a3ad58c7fb9d3f4796f74f8d1af138b229c61`): its limits
are totals over all qubes, and it serves SOCKS on 9050 only. Both are marked
as pre-releases because they have never booted. The `install` step above
takes a downloaded image as well as one from a build qube.

**In liteqube.** liteqube has it, off by default and never run:
`2.Network/install.sh` with `USE_MIRAGE_TOR="True"`
- downloads `qubes-tor.xen` of the release named by `MIRAGE_TOR_RELEASE` (through
  `core-update`, as it downloads mirage-firewall) when `files/qubes-tor.xen` is
  missing, and accepts only the build `MIRAGE_TOR_SHA256` pins;
- installs the kernel dir (`default.tor-mirage/`), creates `core-tor-u` the way the
  mirage-firewall block creates its qubes, makes it the netvm of `core-update`
  (and of `fw-tor`, which liteqube creates only with `USE_FW_TOR="True"`, or
  keeps from an earlier install), adds its `liteqube.SignalTor` rule, and points
  dom0 dnf's SOCKS proxy at it. Torified qubes attach to it directly, each with
  circuits of its own (see [Isolation](#isolation-each-qube-or-a-shared-firewall)).

liteqube's `upgrade.sh` replaces an installed image with the pinned release's,
downloaded the same way. A new release here needs `MIRAGE_TOR_RELEASE` and
`MIRAGE_TOR_SHA256` changed in liteqube, which keeps the two in step.

## Audit (2026-12-14)

**First round.** A security audit by four reviewers, each followed by an
adversarial verifier (Claude Mythos), covered the Tor link and circuit code,
the directory and path selection (with the clock measurement), the
client-facing data path, and the platform and dom0 scripts. It found 52
issues, one critical (unsigned lines after the consensus signatures were
parsed as content). They were fixed on branch `fix/mythos-audit`.

**Recheck.** A second Mythos audit of those fixes confirmed the critical one
fixed (none of 24 attempts to get content past the signed span worked) and
found that 19 of the 40 issue groups were only partly fixed and 37 new
issues, six high. None leaked traffic outside Tor, forged Tor authentication
or mixed isolation keys; the highs were denial of service and memory
exhaustion, three of them latches that only a restart undid. The first
round's README overstated: "all are fixed", "its inputs are now bounded",
32 MB as the worst case, and "a guard that leaves ... is replaced" were
wrong.

**Second round** (branch `fix/mythos-recheck`), fixed by root cause:
- **mirage-tcpip.** Version 9.0.1 (and 9.0.2, the latest release, which
  has no TCP changes) never woke a read, write or close waiting on a
  connection that died, had no way to abort one, kept every out-of-order
  segment, and parked a thread per segment once an application stopped
  reading. `patches/mirage-tcpip-9.0.1.patch` fixes these and charges
  queued segments their overhead (applied by `Makefile.user` to the Xen
  build's duniverse, by `scripts/vendor-tcpip.sh` for the unix harness).
- **Deadlines on every wait**: link writes (60 s, then the link is torn
  down), TLS connects (30 s, the TCP connection aborted on any failure),
  circuit builds (180 s), SOCKS handshakes and replies (10 s), streams that
  are over (60 s without progress); refusals reset the connection.
- **Limits in bytes where data is held**: stream slots held until the data
  is gone, 8 MB of queued stream data, per-connection TCP buffers, no
  circuit built without room; under memory pressure new connections are
  refused instead of every client packet dropped.
- **Directory documents** are verified before they are parsed, read line
  by line, and copied once; certificates are found in one pass.
- **The guard** is replaced when unreachable (unless pinned), and cannot
  choose which microdescriptors we hold or freeze the consensus: those come
  from random caches over three hops.
- **An independent review of round 2** (3c2841e..c1cdb18, by reading and
  with checks of its own) found nine more, all fixed with a check each:
  segments kept as views of client frames padded to 64 KB (64 MB pinned);
  after three guards, an unreachable first guard never left; going back
  to the first guard reset the streams on the replacement; one client
  keeping the whole name table in use; streams given up keeping their
  queued data counted; a connect completed after its caller gave up left
  open (Xen only, by reading); the SOCKS leftover write not watched; 8
  out-of-order segments on the guard link (a loss cost the rest of the
  window); and the stack's on_close running twice, taking a reused
  4-tuple's new connection out of the table.
- The rest: END reasons retried as C tor does, mutual family, the name map
  (TTL-aware eviction, rate limit, quarantine), `.local`/`.exit`/Teredo in
  the host gate, rate-limited logs, monotonic limiters, no directory text
  in the status, and `lq-mirage-tor.sh` (hash required, pin only a ready
  guard).

Each fix has a check in `unix/regress` that failed on the unfixed tree
(see [Evidence](#evidence)). What remains:

- RSA signature payload checked by prefix: the same as C tor; left as is.
- Qubes behind a firewall share its address, so they share their
  circuits (per destination port), their mappings and one share of every
  limit, the name rate included: one of them can use that share up
  (bounded, not latched: asking for names too fast gets the others
  SERVFAIL too). Qubes attached directly each have their own share, but a
  share is half of a limit, so two qubes together can still use a limit
  up. The TCP stack's out-of-order total (1024 segments, 2 MB) has no share:
  one qube can fill it and slow the others' recovery from a lost segment.
  All mappings are in one table: a qube can see its own oldest name
  evicted.
- Each qube attached directly adds a netback (its rings and receive
  pages) to the unikernel's memory. Not measured yet.
- A guard that withholds microdescriptors shapes the clock measurement's
  relay pool until other caches fill them in.
- Fallback directory links are checked by RSA identity only (the fallback
  list has no Ed25519 identities); what they serve is signed or digested.
  C tor checks the Ed25519 identity too once it has the fallback's
  microdescriptor. A link to the guard opened by RSA identity, while its
  microdescriptor is missing, is no weaker than in C tor: C too opens such
  a link without an Ed25519 identity in mind and uses it again for
  directory requests (`circuit_get_open_circ_or_launch`,
  `channel_get_for_extend`), and here too a circuit, or any request once the
  microdescriptor is there, needs the Ed25519 identity it names.
- Memory-pressure thresholds are from QEMU, not Xen. 64 MB is too small
  (see [Memory](#memory)).
- The liteqube installer and `upgrade.sh` check the image only for ELF and
  Solo5, without a hash (their repository, not this one).

On Xen only the boot, qrexec and `qtb.SocksMux` have run, in an emulator, and
without a network.

## Layout

    tor/                 Tor client library (no Mirage or Unix dependency; I/O through Tor.Io.net);
                         membudget: the unikernels' memory budget (GC pacing, bounds, gates, [mem] line);
                         blake2b, siphash, hashx, equix, hs_pow: onion-service proof of work;
                         timesync: relay clock measurement (not packed into the Xen image yet)
    tor/hs.ml            onion services v3, client side: addresses, blinding, descriptors, hs-ntor;
    tor/keccak.ml        SHA3-256 and SHAKE-256 for it
    unix/                torcat (CLI + SOCKS + time + onion services), termtest (tests of unikernel/term.ml,
                         and `bridge`: a host port in front of its SOCKS code),
                         timetest (offline checks of Timesync), doctest (directory documents;
                         netdoc_old.ml: the parser before round 2, for comparison), hostnet (Lwt.Unix glue),
                         hstest (onion services), powtest (proof of work; powvectors.ml: the
                         vectors, generated from C tor's and Arti's test files), controltest (the control port)
    unix/regress/        the audit's regression checks: mock Tor network, raw TCP client, fast clocks;
                         memshim (what the memory checks need from the budget; memshim_96c8196.ml.in
                         runs the first round's ten mem_ checks on 96c8196, where they fail, with
                         regress.ml, mock.ml and raw.ml of 195610c); regress bulk (throughput;
                         bulkup.ml: uploads); stackwire.ml (every packet of one scripted connection,
                         whose digest must stay what it was);
                         muxd: qtb.SocksMux on stdin and stdout, on that mock network (unix/muxtest.py, gvpool's tests)
    patches/             mirage-tcpip-9.0.1.patch (scripts/patch-tcpip.sh applies it),
                         shared-memory-ring-3.2.1.patch (scripts/patch-ring.sh),
                         mirage-net-xen-2.1.9.patch (scripts/patch-netxen.sh),
                         mirage-xen-9.0.1.patch (scripts/patch-xen.sh),
                         xenstore-2.4.0.patch (scripts/patch-xenstore.sh),
                         vchan-6.0.2.patch (scripts/patch-vchan.sh),
                         mirage-qubes-2.1.0.patch (scripts/patch-qubes.sh),
                         tls-2.0.4.patch (scripts/patch-tls.sh),
                         asn1-combinators-0.3.2.patch (scripts/patch-asn1.sh)
    vendor/mirage-tcpip  patched tcpip for the unix harness (scripts/vendor-tcpip.sh; not in git)
    vendor/ocaml-tls, vendor/ocaml-x509, vendor/ocaml-asn1-combinators
                         tls and asn1 patched, x509 with them, for the unix harness (scripts/vendor-tls.sh; not in git)
    unix/libregress/xen  checks of the Xen-side libraries' patches on unix: glue/ stands in for Xen (Xen_os,
                         Vchan_xen, the grant-table and clock externals) and, glue/netvm, for the uplink's
                         netvm; src/ and gen/ are made by scripts/vendor-xenlibs.sh (not in git)
    unix/libregress/uplink  the image's uplink code (unikernel/uplink.ml and what it needs, linked into code/)
                         run over those libraries, a relay behind the played netvm
    unix/libregress/tls  checks of the tls and asn1 patches, and the TLS record path's bench
    unikernel/           Qubes netvm unikernel (xen): unikernel, uplink, relink (the uplink's rebuild backoff, its
                         attempts' deadline and relay connections; no Xen, linked into unix/regress), relay_tls (the
                         TLS client configuration for relays, no DHE; linked by unikernel-virtio, unix and
                         unix/libregress/tls), torsignal (notices to dom0, one at a time),
                         frames (uplink frame checks), wallclock (the time of day over a sleep), clients, term, socks,
                         control (the control port's lines, caps and NEWNYM rate limit; pure), mux (qtb.SocksMux),
                         browserctl (the control port for browsers), conn (a TCP or a mux connection), command;
                         cleanup copied, dao/command/memory_pressure adapted from qubes-mirage-firewall (BSD-2)
    unikernel-virtio/    test unikernel: Tor + SOCKS over a solo5 virtio stack (QEMU); logs [mem] every 15 s
                         and forces a consensus refresh 25 s after bootstrap (test hook)
    liteqube/            lq-mirage-tor.sh (dom0 install/switch/status/pin-guard/rollback/uninstall),
                         test/run.sh (against fake dom0 tools)
    scripts/             toolchain bootstrap, env, pack-tor.sh, gen-dirs.py (authorities + fallbacks from tor's source),
                         fetch.sh and test-fetch.sh (the pinned downloads),
                         patch-*.sh, apply-patch.sh and vendor-*.sh (above), test-patch-libs.sh (their test);
                         test-pin-guard.sh (what the dom0 script's pin-guard keeps of kernelopts, against
                         mocks); check-bounds.sh (every growth site's bound note),
                         bounds-baseline.tsv (the image's code: empty), bounds-baseline-<lib>.tsv (the patched
                         libraries), check-bounds-selftest/ (its self-test and expected output)
    vendor/tor           C tor source checkout, only read by gen-dirs.py

## License

`unikernel/cleanup.ml` is copied from qubes-mirage-firewall;
`unikernel/dao.ml`, `unikernel/command.ml` and `unikernel/memory_pressure.ml`
are adapted from it; and the Xen plumbing in `unikernel/clients.ml`,
`unikernel/unikernel.ml` and `unikernel/config.ml` follows its
`dispatcher.ml`, `unikernel.ml` and `config.ml`. That code stays under the
firewall's BSD-2-Clause license, reproduced in
[LICENSE.qubes-mirage-firewall.md](LICENSE.qubes-mirage-firewall.md).
No license has been chosen yet for the rest of this repository.

`tor/hashx.ml`, `tor/equix.ml` and `tor/siphash.ml` are ports of HashX and
Equi-X by tevador, as C tor carries them in `src/ext/equix` (C tor builds
them only when configured `--enable-gpl`); those are under the GNU Lesser
General Public License, version 3, and so are these three files. The
license's text is in [LICENSE.LGPL-3.0](LICENSE.LGPL-3.0), with the
GNU General Public License, version 3, which it incorporates, in
[LICENSE.GPL-3.0](LICENSE.GPL-3.0).

**Combined work.** Every binary built from this repository links those
three files, so `torcat`, the test programs and the Xen image
`qubes-tor.xen` are each a combined work under section 4 of the LGPL-3.0.
This notice is the prominent notice its section 4(a) asks for: the image
uses HashX and Equi-X, which are covered by the LGPL-3.0. Copies of the
image must go with the two license texts above (section 4(b)), and with
this repository's source at the commit the image was built from, or a
written offer of it. That source is the Corresponding Application Code:
it rebuilds the image with `scripts/pack-tor.sh` and dune, as described
above, with these three files modified or replaced (section 4(d)(0)).
Whoever ships the image, liteqube's installer included, ships these
terms with it. `tor/blake2b.ml` follows RFC 7693 (whose reference code is
CC0) and `tor/hs_pow.ml` C tor's `hs_pow.c` and `hs_client.c` (3-clause
BSD). The vectors in `unix/powvectors.ml` come from C tor's tests (3-clause
BSD), HashX's and Equi-X's tests and Arti's `hashx` and `equix` crates
(LGPL-3.0), and Arti's other crates (MIT or Apache-2.0).
