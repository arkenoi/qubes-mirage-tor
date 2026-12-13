# qubes-mirage-tor (prototype)

A Tor client written in OCaml, packaged as a MirageOS unikernel that runs as
a Qubes **netvm**. It is meant to replace liteqube's `core-tor` (a 256 MB
Debian qube running C tor) in the `fw-tor` chain:

    torified AppVMs -> fw-tor (mirage firewall) -> core-tor-u (this) -> fw-net -> sys-net

> **EXPERIMENTAL. Do not rely on it for anonymity.** It is a from-scratch
> client that no one has reviewed. Its traffic is distinguishable from C tor's
> (see [Fingerprinting](#what-it-does-not-do--fingerprinting)). It is fit for
> testing the integration, not for protecting anyone.

## Status (2026-12-13)

| what | state |
|---|---|
| Tor client library (`tor/`) | works against the live network (evidence below) |
| client side of the unikernel (`unikernel/term.ml`: TCP termination, DNS, SOCKS, splice) | tested on unix by `unix/termtest.ml`, including against the live network |
| the same Tor client in a solo5 unikernel (`unikernel-virtio/`, QEMU) | boots, bootstraps, serves SOCKS, passes `IsTor:true`; used for the memory measurements |
| Xen/Qubes unikernel (`unikernel/`, `dist/qubes-tor.xen`) | **compiles and links; never booted** (Xen cannot run in the AppVM it was built in) |
| liteqube integration (`liteqube/lq-mirage-tor.sh`, branch `feat/mirage-tor`) | written and syntax-checked (`bash -n`); **never run in dom0** |
| clock measurement (`tor/timesync.ml`, `torcat time`) | works against the live network (see [Clock](#clock)); measures only, nothing sets or serves time yet; not in the Xen image |

Xen image: `unikernel/dist/qubes-tor.xen`, 14.9 MB on disk (with debug info).
The loadable part is 7.0 MB (text 4.0 MB + data 3.0 MB). For comparison, the
qubes-mirage-firewall 0.9.5 build is 4.4 MB.
sha256 `27ee5e5612913eaebc1cadbe86189cd402b0914d47957cdcbaad2a673b48ac20`.

## What it does

**For downstream qubes** (`unikernel/clients.ml`, `unikernel/term.ml`), it is the
netvm of `fw-tor`:

- **TCP to any address and port** is terminated locally. A mirage-tcpip stack
  runs over a fake IP layer that answers as whatever address the client dialled.
  Each connection becomes a Tor stream (`RELAY_BEGIN host:port`).
  - Streams are isolated per (client IP, destination port), like liteqube's
    `TransPort ... IsolateClientAddr IsolateDestPort`.
  - In liteqube's chain the only client is `fw-tor`, which NATs every
    torified qube behind its own address. So isolation is in effect per
    destination port across all those qubes. That is the same as `core-tor`
    today, which also sees only `fw-tor`.
  - Destinations that are private, loopback, link-local, CGNAT, multicast or
    reserved are refused locally and never sent to an exit (C tor's default
    `ClientRejectInternalAddresses`). The same goes for SOCKS requests to
    such addresses, `localhost`, and non-global IPv6.
- **DNS (UDP/53) to the Qubes DNS addresses** is answered locally, never forwarded.
  - A records map the name to a virtual address in `10.192.0.0/10`, like
    `VirtualAddrNetwork` + `AutomapHostsOnResolve`. The exit receives the
    hostname in `RELAY_BEGIN`.
  - AAAA gets NODATA. `.onion` gets NXDOMAIN.
- **SOCKS5 on `<own IP>:9050`** supports CONNECT with domain, IPv4 or IPv6
  addresses, and user/password isolation (`IsolateSOCKSAuth`). This keeps
  liteqube's existing users working: the dom0 `dnf` proxy and Tor Browser.
- **Everything else is dropped** (other UDP, ICMP, IPv6, IP fragments, spoofed
  source addresses). It fails closed.

**Upstream** (`unikernel/uplink.ml`): a static IPv4 stack on its netfront, with
all traffic sent via the netvm (`fw-net`). TLS comes from ocaml-tls.

**Tor client** (`tor/`, about 1,700 lines). Nothing uses C tor's code or a C crypto
library beyond mirage-crypto.

| module | what it does |
|---|---|
| `wire`, `cell` | cell encode and decode for link protocol 4/5; relay cells |
| `crypto` | relay crypto: AES-128-CTR plus running SHA-1 digests. Also CREATE_FAST/KDF-TOR, ntor (curve25519), Tor's raw PKCS#1 RSA, and Ed25519 |
| `certs` | the CERTS cell chain (types 4, 5, 2, 7, including the RSA→Ed25519 crosscert), bound to the TLS certificate. TLS certificates themselves are not checked; Tor authenticates relays through this chain |
| `netdoc` | microdesc consensus with signature quorum (≥5 of 9 authorities), authority key certificates, microdescriptors, exit-policy summaries |
| `channel` | TLS link; VERSIONS, CERTS, NETINFO handshake; circuit ID allocation; demultiplexing |
| `circuit` | CREATE2 (ntor) and EXTEND2 in RELAY_EARLY; streams; SENDME v1 (authenticated circuit SENDMEs); BEGIN, BEGIN_DIR, RESOLVE |
| `client` | bootstrap from fallback directories; consensus refresh; guard choice; bandwidth-weighted path selection (distinct /16, family, exit policy); a circuit pool keyed by isolation key with 10-minute dirtiness; a janitor that destroys idle expired circuits |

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

       PASS dns automap (example.com -> 10.219.154.55, AAAA NODATA, .onion NXDOMAIN)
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

Not exercised anywhere yet:
- Xen netfront and netback
- QubesDB
- qrexec
- the Xen clock
- the `--guard` kernel option
- multiple client qubes
- the liteqube install

## Memory

These are measured numbers, not guesses. They come from the solo5 test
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

What the numbers say:

- **The peak is the consensus refresh.** It adds about 10–12 MB of heap,
  because the old and new consensus are in memory at once and the parser
  keeps the whole document plus line lists. A streaming parser would remove
  most of that.
- **Arena free drops below what `top_heap` explains during long transfers.**
  Those are Cstruct/bigarray buffers (TCP and TLS), which live outside the
  OCaml heap.
- **Flow control bounds the Tor buffers:** at most about 250 KB in flight per
  stream (500 cells × 498 B) and about 500 KB per circuit.
- **Never call `Gc.compact`.** One call on this runtime made the heap grow
  with every byte forwarded until the VM died. That happened at 64 MB; at
  96 MB `top_heap` reached 60 MB.
- **The firewall's memory policy did not fit.** `unikernel/memory_pressure.ml`
  started as qubes-mirage-firewall's: a full GC on *every packet* below 50%
  free, and packet drops below 60% free. At 64 MB that would drop every
  client packet after the first download. It is retuned to the numbers above:
  - below 25% free, run a full GC (at most once per 256 packets);
  - below 12% free, drop client packets until memory recovers.

**Recommendation: 96 MB** (what `lq-mirage-tor.sh` and the branch use). 64 MB
passed every QEMU test, refresh included, but in one run it went down to 20%
arena free with a single client. Xen netback buffers for each client vif are
not in these numbers.

Compare: `core-tor` today gets `TOR_VM_MEMORY=256`, and the mirage firewalls get 64.

## What it does not do / fingerprinting

- **Distinguishable from C tor.**
  - The TLS ClientHello is ocaml-tls's, not C tor's.
  - No channel padding (`PADDING_NEGOTIATE`) and no circuit padding.
  - No ntor v3, so it never negotiates congestion control with exits. It uses fixed SENDME windows, which are slower, and exits can tell.
  - No conflux.
  - No circuit-build-timeout learning (fixed 60 s timeouts).
- **Guards.**
  - It picks one guard (Guard + Stable + V2Dir, bandwidth-weighted) when it bootstraps.
  - It has no disk, so the guard persists only if pinned with `--guard=FP`. Use `lq-mirage-tor.sh pin-guard`.
  - No prop-271 sampled or filtered guard sets, and no vanguards.
- **Missing features.** No onion services, no IPv6 exits, no bridges or pluggable transports, no ControlPort.
- **Uplink changes.** Changing `core-tor-u`'s netvm needs a restart.
- **Firewall rules.** It does not enforce qvm-firewall rules. In the liteqube chain `fw-tor` (the mirage firewall) still does that, in front of it.

## Clock

For the unikernel to be the only Tor, it has to keep its own clock and become
liteqube's clockvm. Today its clock is dom0's, read once at boot (solo5 on Xen
only adds monotonic time after that). It also accepts a consensus only within
an hour of the consensus's validity window.

**Measurement** (`tor/timesync.ml`, 2026-12-14). This is the first step, and
the only one testable before a Xen boot.
- **Source.** Every relay puts a `Date:` header on its directory replies.
  tor's `dircache.c` stamps 200 replies from `approx_time()`, its clock cached
  in whole seconds.
- **Relays.** N relays are picked uniformly, not by bandwidth, among Running,
  Valid, Fast directory caches: one per /16 and per family, none related to
  the guard.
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
  of the median of all of them. It is then the median of those that agree,
  and it must fall inside the consensus window.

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
1. One adjustable offset in the time source at `unikernel/uplink.ml:76`, used
   by every time check.
2. A rough correction when a consensus has valid signatures but lies outside
   our window: the middle of its validity range, never earlier than the build
   date. This is used only to get circuits built, because an old but genuinely
   signed consensus can be replayed.
3. Answers to `qubes.GetDate` (26 bytes) and `qubes.GetDate+nanoseconds`
   (36 bytes) from the measured offset, and no answer at all before the first
   successful measurement, so that dom0 keeps its own clock.
4. A new measurement every hour, and after any skew warning or
   consensus-window failure.
5. Finding out whether the monotonic clock stops while the host is suspended.

Whonix workstations' sdwdate would still have no time source. It needs an
onion client, and control-port answers for `status/bootstrap-phase`,
`consensus/valid-after` and `consensus/valid-until`.

## liteqube: core-tor duties

| core-tor duty today | used by | unikernel |
|---|---|---|
| TransPort 9040 + DNSPort (redirected), `VirtualAddrNetwork 10.192.0.0/10` | every qube behind `fw-tor` | **yes** (same isolation, same virtual range) |
| SocksPort `<ip>:9050 IsolateClientAddr IsolateSOCKSAuth` | dom0 `dnf.conf proxy=socks5h://…:9050`, Tor Browser in an AppVM | **yes**; the branch points dnf at the unikernel's IP |
| `clockvm`, plus htpdate over onion time servers after bootstrap (`liteqube-tor-monitor`) | dom0 time | **not yet**: the measurement exists (see [Clock](#clock)); answering `qubes.GetDate` comes next |
| `liteqube.TorSetAP` (per-access-point bridges, called by sys-net on interface up) | sys-net | **no** (no bridges or PT). sys-net will still start `core-tor` through this call |
| `liteqube.SignalTor+N` bootstrap notices to dom0 | dom0 notifications | **no** push; pull with `qvm-run --service core-tor-u liteqube.TorStatus` |
| ControlPort 9051 (Tor Browser launcher settings in the README) | Tor Browser | **no** |

So the prototype can take over the **data path** (`fw-tor`'s netvm and the SOCKS
users) while `core-tor` remains for the clock and bridges. Nothing routes
through `core-tor` anymore, but it still starts when sys-net or clock sync
calls it. Retiring it completely needs an answer for time sync.

## Build

Everything is unprivileged: opam goes in `~/bin`, gmp and libseccomp go in
`~/.local`, no sudo.

    scripts/bootstrap-toolchain.sh   # opam 2.4.1 + switch "mtor" (OCaml 5.3.0), pinned opam-repository
    scripts/build-libseccomp.sh      # gperf + libseccomp into ~/.local (solo5 needs them; GCC 16 needs -std=gnu17)
    . scripts/env.sh

    dune build ./unix/torcat.exe ./unix/termtest.exe ./unix/timetest.exe
    ./_build/default/unix/termtest.exe          # offline tests
    ./_build/default/unix/termtest.exe live     # + live Tor network
    ./_build/default/unix/timetest.exe          # offline checks of the clock measurement
    ./_build/default/unix/torcat.exe socks 9150 # SOCKS5 on 127.0.0.1:9150
    ./_build/default/unix/torcat.exe time 9     # this machine's clock against 9 relays' Date:

    cd unikernel                                # Xen/Qubes image
    mirage configure -t xen --extra-repos=opam-overlays:https://github.com/dune-universe/opam-overlays.git#3320932b74afc1d049ceeaf60dfe501d664bb143,mirage-overlays:https://github.com/dune-universe/mirage-opam-overlays.git#797cb363df3ff763c43c8fbec5cd44de2878757e
    make lock && opam install --no-depexts -y ./mirage/qubes-tor-xen.opam --deps-only && make pull
    make build                                  # -> dist/qubes-tor.xen (Makefile.user packs tor/*.ml into tor.ml)

Never run `make depend` and never omit `--no-depexts`: opam's depext step runs
`sudo dnf/yum`. `unikernel-virtio/` builds the same way with `-t virtio`:

    scripts/qemu-run.sh 96 9196      # boot it under QEMU, SOCKS5 on 127.0.0.1:9196 (no KVM needed)
    scripts/memfloor.sh 48           # boot with 48 MB, download 8 MB through it, report heap and OOM
    scripts/memrefresh.sh 64         # + forced consensus refresh at +25 s and a second download

## Try it in dom0 (NOT RUN — the first run is the real test)

`liteqube/lq-mirage-tor.sh` adds a new StandaloneVM, `core-tor-u`, next to
`core-tor` and only changes `fw-tor`'s netvm. Rollback changes it back.

    # dom0 — read the script before running it
    qvm-run --pass-io <build-qube> 'cat ~/devel/qubes-mirage-tor/liteqube/lq-mirage-tor.sh' > lq-mirage-tor.sh
    bash lq-mirage-tor.sh install <build-qube> /home/user/devel/qubes-mirage-tor/unikernel/dist/qubes-tor.xen
    bash lq-mirage-tor.sh switch
    sudo xl console core-tor-u        # expect: "consensus verified ...", "guard: ...", "Tor ready; guard ..."
    bash lq-mirage-tor.sh status      # "ready guard=<FP> circuits=N consensus-valid-until=... clients=1 ..."
    # in a torified AppVM: curl https://check.torproject.org/api/ip  -> "IsTor":true
    bash lq-mirage-tor.sh pin-guard   # keep the guard across restarts
    bash lq-mirage-tor.sh rollback    # fw-tor back on core-tor

The `install` step:
- copies the image to `/var/lib/qubes/vm-kernels/mirage-tor/` (as `vmlinuz`, with an empty-gzip `initramfs` and an empty `modules.img`, as for mirage-firewall);
- creates `core-tor-u`: PVH, 96 MB, `provides_network`, netvm `fw-net`, `no-default-kernelopts`, `skip-update`.

To move dom0 `dnf` onto the unikernel by hand, change `proxy=` in
`/etc/dnf/dnf.conf` to `core-tor-u`'s IP. The branch below does this itself.

**liteqube branch.** Branch `feat/mirage-tor` of
<https://github.com/arkenoi/liteqube>, based on `main` (local worktree:
`~/devel/liteqube-mirage-tor`). It is off by default and has never been run. It adds the following to
`2.Network/install.sh`:
- `USE_MIRAGE_TOR="False"` and `MIRAGE_TOR_IMAGE=./files/qubes-tor.xen`;
- a block that installs the kernel dir (`default.tor-mirage/`), creates `core-tor-u` the way the mirage-firewall block creates its qubes, sets it as `fw-tor`'s netvm, and points dom0 dnf's SOCKS proxy at it.

## Layout

    tor/                 Tor client library (no Mirage or Unix dependency; I/O through Tor.Io.net);
                         timesync: relay clock measurement (not packed into the Xen image yet)
    unix/                torcat (CLI + SOCKS + time), termtest (tests of unikernel/term.ml),
                         timetest (offline checks of Timesync), hostnet (Lwt.Unix glue)
    unikernel/           Qubes netvm unikernel (xen): unikernel, uplink, clients, term, socks, command;
                         cleanup copied, dao/command/memory_pressure adapted from qubes-mirage-firewall (BSD-2)
    unikernel-virtio/    test unikernel: Tor + SOCKS over a solo5 virtio stack (QEMU); logs [mem] every 15 s
                         and forces a consensus refresh 25 s after bootstrap (test hook)
    liteqube/            lq-mirage-tor.sh (dom0 install/switch/status/pin-guard/rollback)
    scripts/             toolchain bootstrap, env, pack-tor.sh, gen-dirs.py (authorities + fallbacks from tor's source)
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
