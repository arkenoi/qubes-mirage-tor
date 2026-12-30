(* The memory budget of a unikernel: one figure read at boot, the size of
   the arena its allocator hands out (the domain's memory less the image and
   the stack), and what follows from it:
   - the bounds that hold data, each a share of the arena;
   - the OCaml GC's pacing (space_overhead), tightened as the arena fills;
   - pressure levels, and what the unikernel sheds at each;
   - a gate on work in flight (frames from a netvm or a client);
   - one line of figures for the console, and a line when the arena in use
     crosses 75% and 90%;
   - a rare compaction, when OCaml keeps many pools it does not use
     (Insurance), and the notices for dom0 (Alert).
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

   No forced collection at run time but one: Gc.full_major and Gc.stat
   (which runs a full major cycle in OCaml 5.3) never. After a forced
   cycle 5.3's pacing counts the work as done ahead of the allocation, and
   no automatic major slice runs for tens of MB: under QEMU the heap went
   from 19 to 66 MB in 3 s and the VM died with "allocation failure during
   minor GC", the message of the crash on Xen. Gc.quick_stat is read here,
   Gc.set changes the pacing without such a credit, and the one forced
   collection, a compaction at most every 30 minutes ([compact],
   Insurance), pays that credit back at once. *)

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
  mutable quiet_ref : int; (* what growth is counted from: the highest [used] of late (see [check]) *)
  mutable quiet_since : float; (* when [used] last grew by 1% of the arena past it *)
  mutable lately : int; (* the highest [used] since [lately_since], which is [quiet_ref] from the next [reanchor] seconds on *)
  mutable lately_since : float;
  mutable short_at : float; (* when what is in use less the kept pools was last where the level begins *)
  pools : (unit -> int * int) option; (* OCaml's pools in use and the runtime's high-water mark of them, bytes (see kept_pools) *)
  footprint : (unit -> int * int) option; (* what malloc has taken from the arena (in use, and free chunks it keeps) and of it what is in use, bytes *)
  mutable compacted_top : int; (* the runtime's top_heap_words at the last compaction (bytes); 0: none yet *)
  mutable peak_since : int; (* the heap's peak since that compaction, as sampled here *)
  mutable pool_base : int; (* the runtime's pool high-water mark at the last compaction; 0: none yet *)
  mutable pool_since : int; (* the pools in use since that compaction, the most sampled here *)
  mutable compactions : int;
  mutable last_compaction : float; (* when (t.now); neg_infinity: none yet *)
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

let create ?(heap = gc_heap) ?(now = fun () -> 0.) ?pools ?footprint ~arena ~used () =
  let g = Gc.get () in
  let base =
    if g.Gc.space_overhead <> ocaml_default_o then g.Gc.space_overhead
    else if arena >= 160 * mib then 80
    else 40
  in
  Gc.set { g with Gc.space_overhead = base; custom_major_ratio = min g.Gc.custom_major_ratio custom_major_ratio };
  let nonheap0 = max 0 (used () - fst (heap ())) in
  { arena; used; heap; now; base; o = base; level = Normal; peak = 0; on_level = ignore; sheds = 0; bytes_seen = 0;
    credit = 0; credit_until = 0; nonheap0; quiet_ref = 0; quiet_since = now (); lately = 0; lately_since = now ();
    short_at = neg_infinity; pools; footprint; compacted_top = 0;
    peak_since = 0; pool_base = 0; pool_since = 0; compactions = 0; last_compaction = neg_infinity }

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
   is then counted as free (the credit) until [used] passes a mark
   ([lapse_mark]): [arena]/32 past 90% of the arena, where critical begins
   without a credit, or past where [used] was at the first grant if that
   is more. Later grants do not move the mark up, so quiet spells cannot
   add up (it is reset only when [used] falls under 65% of the arena, or as
   below); it comes down again when [used] has been lower for [reanchor]
   seconds. The credit shrinks as the heap grows back into the pools;
   levels are entered and the pacing set on [used] less the credit. With no
   credit (the usual case) everything is as before: the credit only ends a
   level that would otherwise last for good, and at most delays critical by
   [arena]/32 of growth past 90%, or past a use that was already above it
   when nothing grew for [quiet] seconds.

   Growth is past the highest use of late ([quiet_ref]), not past the
   lowest point of a swing: under load [used] goes up and down by a few
   percent all the time (TLS buffers, frames), and counted from the lowest
   point each swing of more than 1% was growth, so no credit came as long
   as they went on, and critical stayed for hours with most of the arena
   free for OCaml. At the normal level it follows [used] down; above it,
   it is the highest of the last 10 to 20 minutes. The mark is not
   set from it: a peak that is over must not say how far Cstructs may grow
   later (regress mem_after_peak). Only one of more than [quiet] seconds
   does, for up to 20 minutes after it: the credit was given while it
   lasted, and the mark is where it was. Swings under the mark do not end
   the credit; one that passes it does, as little is left to malloc there:
   use that goes past the mark again and again is critical each time, and
   for [quiet] seconds after. And a credit that has become too small to end the level (the heap
   grew into the pools for a moment) is brought up to the kept pools again,
   up to the same mark, unless what is in use less the pools was where the
   level begins in the last [quiet] seconds: a heap that goes there again
   and again keeps the level, one that stays below it does not (regress
   mem_swings).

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
   normal (regress mem_latch). It also means that high begins later while
   there is a credit: at 75% of the arena in use less the credit, or with
   less than [arena]/8 left (87.5% in use), whichever comes first. *)
let quiet = 30.
let reanchor = 600.

(* Where a credit given at [u] in use lapses. Growth must be able to reach
   it: near the top it is half of what is left. *)
let lapse_mark t u = max (int_of_float (critical_at *. float_of_int t.arena) + (t.arena / 32)) (u + min (t.arena / 32) ((t.arena - u) / 2))

(* The heap's high-water mark for the credit's estimate of the kept pools
   (above). OCaml's top_heap_words does not fall at a compaction: after
   one, the heap is a fraction of it, and the estimate (top - heap, at most
   what is in use less the heap) would count live malloc data, Cstructs,
   as OCaml's free pools, and grant the credit for them. So after a
   compaction ([heap_compacted]) the peak is the one sampled here since,
   unless the runtime's top has passed what it was then (a peak above the
   old one: the runtime's figure is right again). *)
let heap_top t h top =
  if t.compacted_top = 0 || top > t.compacted_top then top
  else begin
    if h > t.peak_since then t.peak_since <- h;
    t.peak_since
  end

(* OCaml's kept pools, as the runtime counts them (when the unikernel can
   read its pool figures, [pools]): OCaml 5.3 takes a pool from malloc
   only when none is free (runtime/shared_heap.c, pool_acquire), gives an
   emptied one to its free list (pool_release), and back to malloc only
   at a compaction, which frees the whole list. So the pools malloc holds
   for OCaml are the most ever in use since the last compaction, and the
   kept ones (free for OCaml, not for malloc) are that less those in use
   now. The runtime keeps that high-water mark (pool_max_words) but not
   from a compaction on: after one, the mark sampled here, until the
   runtime's passes what it was then (as heap_top). Sampled each check
   (at least every second): a peak between two samples is missed, so the
   figure can be low, never high. The credit's estimate (top_heap - heap)
   counts large blocks malloc did take back: under heavy load it read
   about 9 MB where the pools were 2.6 (unix, measured). None: no pool
   figures; [kept_estimate] then. *)
let kept_pools t =
  match t.pools with
  | None -> None
  | Some f ->
      let p, pmax = f () in
      let peak =
        if t.pool_base = 0 || pmax > t.pool_base then pmax
        else begin
          if p > t.pool_since then t.pool_since <- p;
          t.pool_since
        end
      in
      Some (max 0 (peak - p))

(* after Gc.compact: the heap and the pools now are the peaks from here *)
let heap_compacted t =
  let h, top = t.heap () in
  t.compacted_top <- max 1 top;
  t.peak_since <- h;
  match t.pools with
  | Some f ->
      let p, pmax = f () in
      t.pool_base <- max 1 pmax;
      t.pool_since <- p
  | None -> ()

(* Read the arena, adjust the pacing, change level (with a line, once per
   crossing). Cheap: one read of the allocator's counter; Gc.set only when
   the pacing changes. *)
let check t =
  let u = t.used () in
  if u > t.peak then t.peak <- u;
  let now = t.now () in
  if t.lately < u then t.lately <- u;
  if now -. t.lately_since >= reanchor then begin
    if t.lately < t.quiet_ref then t.quiet_ref <- t.lately;
    t.credit_until <- min t.credit_until (lapse_mark t t.quiet_ref);
    t.lately <- u;
    t.lately_since <- now
  end;
  (* the credit lapses: that is growth too *)
  let lapsed = t.credit > 0 && u > t.credit_until in
  if lapsed then t.credit <- 0;
  if lapsed || u > t.quiet_ref + (t.arena / 100) then (t.quiet_ref <- max u t.quiet_ref; t.quiet_since <- now)
  else if u < t.quiet_ref && t.level = Normal && t.credit = 0 then t.quiet_ref <- u;
  let h, top = t.heap () in
  let kept = max 0 (min (heap_top t h top - h) (u - h - t.nonheap0)) in
  (* sampled here too, so that its high-water mark misses less *)
  ignore (kept_pools t);
  let quiet_for = now -. t.quiet_since in
  if float_of_int u < high_until *. float_of_int t.arena then t.credit_until <- 0;
  (* no growth for [reanchor] seconds: a new mark, where use is now *)
  if t.credit = 0 && t.credit_until <> 0 && quiet_for >= reanchor then t.credit_until <- 0;
  if t.credit > kept then t.credit <- kept;
  if t.level <> Normal then begin
    let begins, until = if t.level = Critical then (critical_at, critical_until) else (high_at, high_until) in
    let under share credit = float_of_int (u - credit) < share *. float_of_int t.arena in
    if not (under begins kept) then t.short_at <- now;
    let near_full = u + (t.arena / 32) > t.arena in
    if under until kept && (not (under until t.credit)) && quiet_for >= (if near_full then reanchor else quiet) && now -. t.short_at >= quiet
       && (t.credit_until = 0 || u <= t.credit_until)
    then begin
      t.credit <- kept;
      if t.credit_until = 0 then t.credit_until <- lapse_mark t u;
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
(* footprint: what dlmalloc has taken from the arena (malloc_footprint,
   its own counter: nolibc's mallinfo walks off the segment and is not
   used), and of it what is not in use (free chunks it keeps for the next
   requests: footprint less malloc's count of what it handed out);
   kept-pools: the runtime's (kept_pools) *)
let line t =
  let u = t.used () in
  let h, top = t.heap () in
  let opt f = match f with Some v -> Printf.sprintf "%dKB" (v / kib) | None -> "-" in
  let fp = Option.map (fun f -> f ()) t.footprint in
  Printf.sprintf
    "heap=%dKB top-heap=%dKB arena-used=%dKB/%dKB (%.0f%%) peak=%dKB malloc-footprint=%s footprint-unused=%s kept-pools=%s kept-pools-credit=%dKB compactions=%d gc-o=%d level=%s"
    (h / kib) (top / kib) (u / kib) (t.arena / kib) (100. *. float_of_int u /. float_of_int t.arena) (t.peak / kib) (opt (Option.map fst fp))
    (opt (Option.map (fun (f, m) -> max 0 (f - m)) fp)) (opt (kept_pools t)) (t.credit / kib) t.compactions t.o (level_name t.level)

(* for the status line: short *)
let status t =
  let u = t.used () in
  let h, _ = t.heap () in
  Printf.sprintf "mem=%.0f%% heap=%dMB peak=%dMB" (100. *. float_of_int u /. float_of_int t.arena) (h / mib) (t.peak / mib)

(* ---- The compaction ----

   Gc.compact, and the credit it leaves paid back at once.

   The compaction (OCaml 5.3: three forced major cycles, then the pools
   left empty given back to malloc) is the only way the kept pools go
   back. But it counts its work as the GC's, ahead of the allocation
   (runtime/major_gc.c: work_counter), and no automatic major slice runs
   until the allocation has caught up: measured on unix, a heap that had
   held 60 MB of live data, compacted with 10 MB live, then went to 39.7
   MB under a steady churn whose heap is 17.5 MB otherwise (on solo5 such
   an overshoot killed a VM: memory_pressure.ml). The credit is paid back
   by counting allocation that is not there: a custom block declaring as
   much memory as the major GC's custom budget (custom_major_ratio, 1 for
   the moment, of the heap; a Bigarray of that size, freed at the next
   sweep) counts as a whole cycle of work (runtime/custom.c, memory.c:
   caml_adjust_gc_speed). The credit is at most three cycles of the heap
   before the compaction, a cycle afterwards is about 1.7 times the heap
   after: so 6 x before / (1.7 x after) such blocks, 128 at most, overpay
   it (overpaying costs GC time, never memory: the GC then catches up in
   its next slices). Measured on unix: with them the heap after stays at
   the churn's 17.5 MB (half as many already do; a quarter leaves a 20 MB
   peak); in all they are about the heap before / 42 (2 MB for a heap of
   85 MB), for a moment. The cap binds only when the heap before is more
   than about 36 times the heap after (128 x 1.7 / 6); a payback cut short
   leaves the GC late, not stopped. The GC's settings are put back whatever
   happens; malloc failing ends the payback there.
   bounds: at most max_blocks buffers of heap/150 bytes (4 KB at least),
   each garbage at once, freed at the GC's next sweep *)
let max_blocks = 128

type compaction = { heap_before : int; heap_after : int; used_before : int; used_after : int; paid : int; pause : float }

let compact t =
  let words w = w * (Sys.word_size / 8) in
  let t0 = t.now () in
  let used_before = t.used () in
  let before = words (Gc.quick_stat ()).Gc.heap_words in
  Gc.compact ();
  let after = words (Gc.quick_stat ()).Gc.heap_words in
  let n = min max_blocks (int_of_float (Float.ceil (6. *. float_of_int before /. (1.7 *. float_of_int (max (64 * kib) after))))) in
  let g = Gc.get () in
  let size = max (4 * kib) ((after / 150) + 1) in
  let paid = ref 0 in
  Fun.protect
    ~finally:(fun () ->
      Gc.set { (Gc.get ()) with Gc.custom_major_ratio = g.Gc.custom_major_ratio; custom_minor_max_size = g.Gc.custom_minor_max_size })
    (fun () ->
      Gc.set { g with Gc.custom_major_ratio = 1; custom_minor_max_size = 0 };
      try
        while !paid < n do
          (* bound: max_blocks at most, of heap/150 bytes each, garbage at once (above) *)
          ignore (Sys.opaque_identity (Bigarray.Array1.create Bigarray.char Bigarray.c_layout size));
          incr paid
        done
      with Out_of_memory -> ());
  heap_compacted t;
  t.compactions <- t.compactions + 1;
  let now = t.now () in
  t.last_compaction <- now;
  { heap_before = before; heap_after = after; used_before; used_after = t.used (); paid = !paid; pause = now -. t0 }

(* ---- Insurance: a compaction when OCaml keeps many pools ----

   The heap's peak is held for good in OCaml's kept pools (above): a burst
   that took 20 MB of heap once leaves 20 MB of the arena to OCaml alone
   for the VM's life (measured on unix: a 20 MB spike, then 43-46 MB in use
   where 19-22 was before). So when the kept pools pass [kept_mark], the
   pools are given back with a compaction ([compact]), at most once per
   [every], only at the normal level (under pressure the compaction's own
   cycles would come at the worst moment), and never while the unikernel
   says it is busy (a proof-of-work solve, directory work: their peaks are
   not to be met by three forced cycles). Under the measured loads the
   kept pools stay at 1-3 MB: it is for the rare spike. Only with the
   runtime's pool figures (kept_pools): the credit's estimate counts
   large blocks too and would fire for them. The pause measured on unix:
   20-29 ms at an 11-16 MB heap, 50 ms at 44 MB. *)
module Insurance = struct
  let kept_mark = 8 * mib
  let every = 1800.

  let due t ~busy =
    t.level = Normal && (not busy)
    && t.now () -. t.last_compaction >= every
    && match kept_pools t with Some k -> k >= kept_mark | None -> false
end

(* Out_of_memory caught somewhere (a Cstruct that malloc could not give:
   Bigarray.create raises it; the OCaml heap failing is fatal and cannot be
   caught): told to the unikernel ([oom_hook]: it notes it for dom0's
   notice, Alert). Called from the catch-alls that could see it (the async
   exception hook, the frame handlers, a flow's body); the libraries' own
   (the netfront's) are not routed. *)
let oom_hook : (unit -> unit) ref = ref ignore
let saw_exn e = if e == Out_of_memory then !oom_hook ()

(* ---- Notices for dom0 ----

   Something went wrong with memory: dom0 is told (liteqube's own
   liteqube.Error and liteqube.Message services, see [service]), once per
   episode. An episode starts when the level reaches critical, when it has
   been high for [high_hold], when an Out_of_memory is caught, or when the
   memory gates turn frames away (the uplink's, or all clients' together:
   one client past its own share is that client, not memory); it ends
   once the level has been normal for [calm] with none of these. A notice
   at most every [rate] (episodes past it are counted, not told); the end
   of an episode that was told is told too (back to normal). The
   insurance compaction is told as well ([reclaimed]: lower severity, at
   most every [reclaim_rate], the compaction's own limit), with the arena
   in use before and after it (what it gave back: the heap itself hardly
   changes, its free pools are what goes) and the peak in use since boot,
   for sizing the VM. *)
module Alert = struct
  type notice =
    | Critical of { cause : string; percent : int }
    | Back_to_normal
    | Reclaimed of { before : int; after : int; peak : int } (* the arena in use before and after, its peak since boot; MB *)

  type t = {
    mutable episode : bool;
    mutable episodes : int;
    mutable told : bool; (* this episode's notice was sent *)
    mutable last_told : float;
    mutable last_reclaimed : float;
    mutable high_since : float option;
    mutable calm_since : float option;
    mutable gate_seen : int; (* frames the memory gates had turned away at the last look *)
    mutable oom : bool; (* an Out_of_memory caught since the last look *)
    mutable sent : int; (* notices sent, for the status line and the checks *)
  }

  let rate = 600.
  let reclaim_rate = 1800.
  let high_hold = 300.
  let calm = 60.

  let create () =
    { episode = false; episodes = 0; told = false; last_told = neg_infinity; last_reclaimed = neg_infinity; high_since = None;
      calm_since = None; gate_seen = 0; oom = false; sent = 0 }

  let code = function
    | Critical { percent; _ } -> Printf.sprintf "critical-%d" percent
    | Back_to_normal -> "normal"
    | Reclaimed { before; after; peak } -> Printf.sprintf "reclaimed-%d-%d-%d" before after peak

  (* The dom0 call for a notice: liteqube's own notice services, which
     show the argument as a desktop notification titled with the calling
     qube's name: liteqube.Error (critical) for an episode,
     liteqube.Message (normal) for its end and for a compaction. The
     argument is our own words and numbers only, in the characters qrexec
     passes unchanged (letters, digits, "_.+-"; liteqube shows "_" as a
     space), and the whole call stays within 63 bytes, as qrexec limits a
     service name with its argument. *)
  let service n =
    let clamp x = max 0 (min x 9999) in
    match n with
    | Critical { percent; _ } -> Printf.sprintf "liteqube.Error+memory_critical_%dpct_send_console_log" (clamp percent)
    | Back_to_normal -> "liteqube.Message+memory_back_to_normal"
    | Reclaimed { before; after; peak } ->
        Printf.sprintf "liteqube.Message+memory_reclaimed_%dto%dMB_peak_%dMB" (clamp before) (clamp after) (clamp peak)

  (* [now]: seconds; [percent]: the arena in use; [gate_dropped]: frames the
     memory gates have turned away since boot *)
  let look a ~now ~level ~percent ~gate_dropped =
    (match level with
     | High | Critical -> if a.high_since = None then a.high_since <- Some now
     | Normal -> a.high_since <- None);
    let dropped = gate_dropped > a.gate_seen in
    a.gate_seen <- gate_dropped;
    let oom = a.oom in
    a.oom <- false;
    let cause =
      if level = Critical then Some "the memory level is critical"
      else if oom then Some "an Out_of_memory was caught"
      else if dropped then Some "the memory gates turned frames away"
      else
        match a.high_since with
        | Some t0 when level = High && now -. t0 >= high_hold -> Some (Printf.sprintf "the memory level has been high for %.0f s" (now -. t0))
        | _ -> None
    in
    match cause with
    | Some cause ->
        a.calm_since <- None;
        if not a.episode then begin
          a.episode <- true;
          a.episodes <- a.episodes + 1;
          a.told <- false
        end;
        if (not a.told) && now -. a.last_told >= rate then begin
          a.told <- true;
          a.last_told <- now;
          a.sent <- a.sent + 1;
          Some (Critical { cause; percent })
        end
        else None
    | None when a.episode && level = Normal -> (
        match a.calm_since with
        | None -> a.calm_since <- Some now; None
        | Some t0 when now -. t0 >= calm ->
            a.episode <- false;
            a.calm_since <- None;
            if a.told then (a.sent <- a.sent + 1; Some Back_to_normal) else None
        | Some _ -> None)
    | None -> a.calm_since <- None; None

  let reclaimed a ~now ~before ~after ~peak =
    if now -. a.last_reclaimed >= reclaim_rate then begin
      a.last_reclaimed <- now;
      a.sent <- a.sent + 1;
      Some (Reclaimed { before = before / mib; after = after / mib; peak = peak / mib })
    end
    else None
end

(* the status line's last fields: the level, the episodes dom0 was or would
   have been told of (Alert), the compactions, the arena's peak in use *)
let status_tail t (a : Alert.t) =
  Printf.sprintf "mem-level=%s mem-episodes=%d compactions=%d arena-peak=%dMB" (level_name t.level) a.Alert.episodes t.compactions
    (t.peak / mib)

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
    mutable full : int; (* of those, the frames turned away because this gate itself was full (not one of its shares) *)
    mutable dead : bool; (* retired: its owner is gone *)
  }

  let overhead = 1024
  let create limit =
    { limit; held = 0; frames = 0; peak = 0; dropped = 0; dropped_bytes = 0; full = 0; dead = false }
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
      (* whose limit turned it away: the shared gate's only when the share had room *)
      (if not g.dead then
         if not (fits g) then g.full <- g.full + 1
         else Option.iter (fun w -> w.full <- w.full + 1) within);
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
