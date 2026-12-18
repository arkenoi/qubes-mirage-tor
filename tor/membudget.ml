(* The memory budget of a unikernel: one figure read at boot, the size of
   the arena its allocator hands out (the domain's memory less the image and
   the stack), and what follows from it:
   - the bounds that hold data, each a share of the arena;
   - the OCaml GC's pacing (space_overhead), tightened as the arena fills;
   - pressure levels, and what the unikernel sheds at each;
   - a gate on work in flight (frames from a netvm or a client);
   - one line of figures for the console, and a line when the arena in use
     crosses 75% and 90%.
   The unix tools do not use it; the regression checks do.

   Why the pacing. OCaml's major heap and every Cstruct (bigarray) share the
   one malloc arena, and OCaml 5.3 keeps the pools it frees for itself (only
   Gc.compact gives them back, and it must not be called here): the heap's
   high-water mark is held for good. With the default space_overhead (120)
   the heap grew to about four times the live data on the receive path
   (TLS and cell copies), and under load a 96 MB VM's 88 MB arena filled
   while about 13 MB was live (measured under QEMU: two runs of the same
   load died at o=120, both survived at o=40 with 43-48% of the arena free).
   So the pacing is set at boot and tightened before the arena fills, not
   after.

   Never a forced collection at run time: Gc.full_major, Gc.compact and
   Gc.stat (which runs a full major cycle in OCaml 5.3). After a forced
   cycle 5.3's pacing counts the work as done ahead of the allocation, and
   no automatic major slice runs for tens of MB: under QEMU the heap went
   from 19 to 66 MB in 3 s and the VM died with "allocation failure during
   minor GC", the message of the crash on Xen. Only Gc.quick_stat is read
   here, and Gc.set changes the pacing without such a credit. *)

let src = Logs.Src.create "memory" ~doc:"Memory budget"

module Log = (val Logs.src_log src : Logs.LOG)

let kib = 1024
let mib = 1024 * 1024
let clamp lo hi x = max lo (min hi x)

(* ---- Bounds, as shares of the arena [a] (bytes) ---- *)

(* data queued in Tor streams for readers that do not take it
   (Circuit.max_queued): 7.3 MB at 96 MB, 4.7 MB at 64 MB *)
let queued_budget a = clamp (2 * mib) (8 * mib) (a / 12)

(* uplink frames whose thread has not finished (Gate): 5.5 MB at 96 MB.
   A ring batch is at most 1 MB (256 pages), so it bites only when the
   stack stalls (output blocked, a connection's batches parked) *)
let inflight_budget a = clamp mib (8 * mib) (a / 16)

(* the same for all client vifs together (2.75 MB at 96 MB), each client
   at most half of it (Gate.run's [within]), as the other limits share:
   their frames are 1514 bytes at most *)
let client_inflight_budget a = clamp mib (4 * mib) (a / 32)

(* the receive window offered to relays on the uplink: the bandwidth-delay
   product of a fast guard link where the arena allows (2.75 MB at 96 MB:
   100 Mbit/s at up to 230 ms; 1.75 MB at 64 MB: up to 145 ms); 256 KB
   (the old fixed value) at least. It costs memory only as out-of-order
   data after a loss (the stack's budget for that is the window and a
   quarter): the guard link's reader never waits, cells are handled as
   they come *)
let uplink_window a = clamp (256 * kib) (4 * mib) (a / 32)

(* What the client side holds, each a share of the arena (Term). A client
   that turns hostile reaches all of these at once; each cost below is
   measured (regress bulk costs: OCaml heap, live).

   What all client connections hold in the TCP stack (sent and not
   acknowledged, written and not sent, received and not read): 5.5 MB at
   96 MB, 3.5 MB at 64 MB; past it, connections of the client holding
   the most are reset (Term.shed_stack) *)
let client_stack_budget a = clamp mib (8 * mib) (a / 16)

(* client connections: 512 (Term's old fixed figure) from a 96 MB VM up;
   each costs about 10 KB with no data (the data is in the budget above),
   so 512 hold about 5 MB *)
let max_flows a = clamp 64 512 (a / (176 * kib))

(* connections whose handshake has not completed (a SYN-ACK sent): about
   7 KB each until it times out; 256 at 96 MB (1.7 MB), 166 at 64 MB *)
let max_half_open a = clamp 32 256 (a / (344 * kib))

(* names in the DNS map: 300 to 520 bytes each (by the name's length),
   with its share of the use queue about 700: 3,755 at 96 MB (2.6 MB), 2,389
   at 64 MB; Term's old fixed figure (8,192) at most *)
let automap_cap a = clamp 1024 8192 (a / 32 / 768)

(* The directory held (the consensus and the microdescriptors), as
   Client.dir_bytes estimates it: past this, an alarm (a log line and
   Client.dir_alarms), never a refusal (a microdescriptor refused would
   bias paths toward the relays whose came first). 8 MB at 96 MB, 5 MB at
   64 MB; today's directory is about 5 MB *)
let dir_budget a = clamp (4 * mib) (8 * mib) (a / 11)

(* ---- Levels ---- *)

type level = Normal | High | Critical

let level_name = function Normal -> "normal" | High -> "high" | Critical -> "critical"

(* share of the arena in use: entering, and leaving *)
let high_at = 0.75
let high_until = 0.65
let critical_at = 0.90
let critical_until = 0.85

type t = {
  arena : int; (* bytes the allocator can hand out *)
  used : unit -> int; (* bytes in use now (malloc, OCaml heap and bigarrays included) *)
  heap : unit -> int * int; (* the OCaml major heap now and its high-water mark, bytes *)
  now : unit -> float; (* a monotonic clock, seconds *)
  base : int; (* space_overhead while the arena is mostly free *)
  mutable o : int; (* space_overhead in force *)
  mutable level : level;
  mutable peak : int; (* most bytes in use seen *)
  mutable on_level : level -> unit; (* what to shed on entering a level (set by the unikernel) *)
  mutable sheds : int; (* times a level above Normal was entered *)
  mutable bytes_seen : int; (* data-path bytes since the last check (see [tick]) *)
  mutable credit : int; (* bytes of [used] counted as free: OCaml's kept pools (see [check]) *)
  mutable credit_until : int; (* the credit lapses once [used] grows past this; 0: not anchored *)
  nonheap0 : int; (* [used] less the OCaml heap at boot: not pools *)
  mutable quiet_ref : int; (* [used] when it last grew by 1% of the arena *)
  mutable quiet_since : float; (* and when *)
}

(* space_overhead for a share [f] of the arena in use: the base while less
   than 55% is used, then tighter. Each step costs CPU (the major GC runs
   more often), never data. *)
let pacing t f = if f < 0.55 then t.base else if f < 0.70 then min t.base 25 else min t.base 15

let set_o t o =
  if o <> t.o then begin
    let g = Gc.get () in
    Gc.set { g with Gc.space_overhead = o };
    t.o <- o
  end

let mb n = float_of_int n /. float_of_int mib

let gc_heap () =
  let s = Gc.quick_stat () in
  (s.Gc.heap_words * (Sys.word_size / 8), s.Gc.top_heap_words * (Sys.word_size / 8))

let describe t u =
  let h, top = t.heap () in
  Printf.sprintf "%.1f of %.1f MB in use (%.0f%%; OCaml heap %.1f MB, its peak %.1f MB)" (mb u) (mb t.arena)
    (100. *. float u /. float t.arena) (mb h) (mb top)

(* The OCaml default; a --space-overhead boot option (mirage's GC flags)
   that set anything else is taken as the base. *)
let ocaml_default_o = 120
let custom_major_ratio = 20 (* OCaml's default 44: dead bigarrays (frames, TLS buffers) go sooner *)

let create ?(heap = gc_heap) ?(now = fun () -> 0.) ~arena ~used () =
  let g = Gc.get () in
  let base =
    if g.Gc.space_overhead <> ocaml_default_o then g.Gc.space_overhead
    else if arena >= 160 * mib then 80
    else 40
  in
  Gc.set { g with Gc.space_overhead = base; custom_major_ratio = min g.Gc.custom_major_ratio custom_major_ratio };
  let nonheap0 = max 0 (used () - fst (heap ())) in
  { arena; used; heap; now; base; o = base; level = Normal; peak = 0; on_level = ignore; sheds = 0; bytes_seen = 0;
    credit = 0; credit_until = 0; nonheap0; quiet_ref = 0; quiet_since = now () }

let fraction t = float_of_int (t.used ()) /. float_of_int t.arena

(* OCaml's kept pools. [used] is what malloc has handed out, and OCaml 5.3
   takes its heap from malloc in pools it never gives back: a pool emptied
   by the GC goes to OCaml's free list (runtime/shared_heap.c,
   pool_release), and only compaction (never run here) frees it. So after
   a burst [used] stays near its high-water mark although the OCaml heap
   has shrunk, and a level entered then would never end: past 90%, every
   new connection refused until reboot; past 75%, budgets halved and the
   pacing at its tightest for good. Those pools are free for OCaml (not for
   Cstructs, which malloc hands out from what is left of the arena).

   So a level above normal ends also when [used] has not grown (by 1% of
   the arena) for [quiet] seconds and [used] less an estimate of the kept
   pools is under the level's exit mark. The estimate is the heap's
   high-water mark less the heap now (Gc.quick_stat; it may count freed
   large blocks too, which malloc did take back), at most [used] less the
   heap less what was not heap at boot (the image's own allocations). It
   is then counted as free (the credit) until [used] grows by [arena]/32
   past where it was at the first grant (the mark is not moved by later
   grants, so quiet spells cannot add up: it is reset only when [used]
   falls under 65% of the arena; and there is no credit with less than
   [arena]/32 of the arena left, where growth could not end it), and it
   shrinks as the heap grows back
   into the pools; levels are entered and the pacing set on [used] less
   the credit. With no credit (the usual case) everything is as before:
   the credit only ends a level that would otherwise last for good, and
   at most delays the next by [arena]/32 of growth in all.

   That mark alone latched too: once a credit had lapsed, none came again
   until [used] fell under 65%, which with the pools never given back may
   be never, and a level entered then (critical: every new connection
   refused) lasted until reboot. So after [reanchor] seconds with no
   growth the mark is set again, where [used] is then, and a credit may
   end the level once more; with less than [arena]/32 left a credit comes
   only after [reanchor] seconds too, and lapses after half of what is
   left (growth must be able to end it). Nothing here depends on [used]
   falling.

   What the credit counts as free is free for OCaml only: Cstructs come
   from malloc, out of what is left of the arena. So with a credit the
   level is never below high while less than [arena]/8 of the arena is
   left to malloc: quiet spells cannot walk malloc's use to the top at the
   normal level (budgets at their full size), and near the top the
   credit's exit is high (budgets halved, new connections admitted), not
   normal (regress mem_latch). *)
let quiet = 30.
let reanchor = 600.

(* Read the arena, adjust the pacing, change level (with a line, once per
   crossing). Cheap: one read of the allocator's counter; Gc.set only when
   the pacing changes. *)
let check t =
  let u = t.used () in
  if u > t.peak then t.peak <- u;
  let now = t.now () in
  if u > t.quiet_ref + (t.arena / 100) then (t.quiet_ref <- u; t.quiet_since <- now)
  else if u < t.quiet_ref then t.quiet_ref <- u;
  let h, top = t.heap () in
  let kept = max 0 (min (top - h) (u - h - t.nonheap0)) in
  let quiet_for = now -. t.quiet_since in
  if float_of_int u < high_until *. float_of_int t.arena then t.credit_until <- 0;
  (* no growth for [reanchor] seconds: a new mark, where use is now *)
  if t.credit = 0 && t.credit_until <> 0 && quiet_for >= reanchor then t.credit_until <- 0;
  let near_full = u + (t.arena / 32) > t.arena in
  if t.credit > 0 then begin
    if u > t.credit_until then t.credit <- 0 else t.credit <- min t.credit kept
  end
  else if t.level <> Normal && quiet_for >= (if near_full then reanchor else quiet) && (t.credit_until = 0 || u <= t.credit_until)
  then begin
    let until = if t.level = Critical then critical_until else high_until in
    if kept > 0 && float_of_int (u - kept) < until *. float_of_int t.arena then begin
      t.credit <- kept;
      (* the lapse mark must be one growth can reach: near the top, half
         of what is left *)
      if t.credit_until = 0 then t.credit_until <- u + min (t.arena / 32) ((t.arena - u) / 2);
      Log.info (fun m ->
          m "memory: %s; no growth for %.0f s, and about %.1f MB of it is OCaml's free pools (kept for the heap, never given back): counted as free until use passes %.1f MB"
            (describe t u) quiet_for (mb kept) (mb t.credit_until))
    end
  end;
  let f = float_of_int (u - t.credit) /. float_of_int t.arena in
  set_o t (pacing t f);
  let next =
    match t.level with
    | Normal -> if f >= critical_at then Critical else if f >= high_at then High else Normal
    | High -> if f >= critical_at then Critical else if f < high_until then Normal else High
    | Critical -> if f >= critical_until then Critical else if f >= high_until then High else Normal
  in
  (* the credit is free for OCaml, not for malloc (above) *)
  let next = if next = Normal && t.credit > 0 && u + (t.arena / 8) > t.arena then High else next in
  if next <> t.level then begin
    let up = (match next, t.level with Critical, _ | High, Normal -> true | _ -> false) in
    t.level <- next;
    if up then begin
      t.sheds <- t.sheds + 1;
      Log.warn (fun m ->
          m "memory: past %.0f%% of the arena: %s; GC space_overhead %d; shedding (%s)"
            (100. *. if next = Critical then critical_at else high_at) (describe t u) t.o
            (if next = Critical then
               "new connections refused, queued stream data and client connections' data in the TCP stack cut to a quarter, idle circuits closed"
             else "queued stream data and client connections' data in the TCP stack cut to half, idle circuits closed"))
    end
    else Log.info (fun m -> m "memory: level %s again: %s; GC space_overhead %d" (level_name next) (describe t u) t.o);
    t.on_level next
  end;
  t.level

(* Called on the data path with the bytes just handled: a check every
   256 KB, so the pacing follows a burst even when timers are late (a busy
   event loop arms new timers only when it idles). *)
let tick t n =
  t.bytes_seen <- t.bytes_seen + n;
  if t.bytes_seen >= 256 * kib then begin
    t.bytes_seen <- 0;
    ignore (check t)
  end

(* The generic part of the periodic line: KB, as the task's figures go *)
let line t =
  let u = t.used () in
  let h, top = t.heap () in
  Printf.sprintf "heap=%dKB top-heap=%dKB arena-used=%dKB/%dKB (%.0f%%) peak=%dKB kept-pools-credit=%dKB gc-o=%d level=%s" (h / kib) (top / kib)
    (u / kib) (t.arena / kib) (100. *. float_of_int u /. float_of_int t.arena) (t.peak / kib) (t.credit / kib) t.o (level_name t.level)

(* for the status line: short *)
let status t =
  let u = t.used () in
  let h, _ = t.heap () in
  Printf.sprintf "mem=%.0f%% heap=%dMB peak=%dMB" (100. *. float_of_int u /. float_of_int t.arena) (h / mib) (t.peak / mib)

(* ---- A gate on work in flight ----

   Each frame from a netvm or a client gets a thread of its own (so that a
   connection whose reader is behind cannot stall the others), and a thread
   that waits in the TCP stack (output blocked, a parked batch) holds its
   frame and itself. The gate counts what those threads hold, each frame
   charged its length plus [overhead] for the thread, and turns frames away
   past [limit], as a NIC drops what it has no buffer for: TCP sends them
   again. While the stack keeps up, threads finish as soon as they start and
   the gate holds about one ring batch. *)
module Gate = struct
  type t = {
    mutable limit : int;
    mutable held : int; (* bytes charged for threads not finished *)
    mutable frames : int; (* those threads *)
    mutable peak : int;
    mutable dropped : int; (* frames turned away (for a shared gate: also those its shares turned away, ever) *)
    mutable dropped_bytes : int;
    mutable dead : bool; (* retired: its owner is gone *)
  }

  let overhead = 1024
  let create limit =
    { limit; held = 0; frames = 0; peak = 0; dropped = 0; dropped_bytes = 0; dead = false }
  let charge n = n + overhead

  let take g c = g.held <- g.held + c; g.frames <- g.frames + 1; if g.held > g.peak then g.peak <- g.held
  let give g c = g.held <- g.held - c; g.frames <- g.frames - 1
  let drop g n = g.dropped <- g.dropped + 1; g.dropped_bytes <- g.dropped_bytes + n

  (* Run [f] in a thread of its own if the frame of [n] bytes fits in [g]
     (and in [within], a gate [g] is a share of); false (and counted in
     [g], and in [within]) if it does not, or if [g] is retired. *)
  let run ?within g n f =
    let c = charge n in
    let fits h = h.held + c <= h.limit in
    if g.dead || not (fits g && match within with Some w -> fits w | None -> true) then begin
      drop g n;
      Option.iter (fun w -> drop w n) within;
      false
    end
    else begin
      take g c;
      Option.iter (fun w -> take w c) within;
      (* a retired gate has given back its share of [within] already *)
      let release () =
        give g c;
        if not g.dead then Option.iter (fun w -> give w c) within
      in
      let p = Lwt.finalize (fun () -> try f () with e -> Lwt.fail e) (fun () -> release (); Lwt.return_unit) in
      (* bound: one thread per frame admitted, charged to [g] (and [within]) until it ends *)
      Lwt.async (fun () -> Lwt.catch (fun () -> p) (function Lwt.Canceled -> Lwt.return_unit | e -> Lwt.fail e));
      true
    end

  (* A share of [shared] for each of [n] gates: [shared]'s limit / (n + 1).
     Half with one, a third each with two, ...: however many of them stall,
     a share stays free for one that does not. *)
  let share shared n = shared.limit / (n + 1)

  (* The owner of [g] (a client) is gone: what its threads hold leaves
     [within] now. Without this a client that went while its frames'
     threads waited on output it would never take (its receive ring not
     refilled) kept its share of [within] for good, and a few such clients
     would leave none for anyone. The threads are not cancelled: the
     client's writes end when it goes (Clients.send_ipv4 waits on its
     [gone] too) and its connections are aborted (Term.drop_client), which
     lets them finish. Cancelling them did harm: a thread inside
     Tor.Client, writing a cell to the guard channel, failed the write, and
     the channel closed with every circuit of every client on it
     (regress retire_inflight). *)
  let retire ?within g =
    if not g.dead then begin
      g.dead <- true;
      Option.iter (fun w -> w.held <- w.held - g.held; w.frames <- w.frames - g.frames) within
    end
end
