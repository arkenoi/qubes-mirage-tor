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
   here, and Gc.set changes the pacing without such a credit.
   One exception, the emergency reinit (Emergency below), which normal
   operation never reaches: it compacts once, and pays that credit back at
   once (Emergency.compact). *)

let src = Logs.Src.create "memory" ~doc:"Memory budget"

module Log = (val Logs.src_log src : Logs.LOG)

let kib = 1024
let mib = 1024 * 1024
let clamp lo hi x = max lo (min hi x)

(* ---- Bounds, as shares of the arena [a] (bytes) ---- *)

(* data queued in Tor streams for readers that do not take it
   (Circuit.max_queued): 7.3 MB at 96 MB, 4.7 MB at 64 MB *)
let queued_budget a = clamp (2 * mib) (8 * mib) (a / 12)

(* uplink frames whose thread has not finished (Gate): 4.4 MB at 96 MB.
   A ring batch is at most 1 MB (256 pages), so it bites only when the
   stack stalls (output blocked, a connection's batches parked). It was
   arena / 16 (5.5 MB); the emergency reinit's parachute (1 MB,
   Emergency.parachute_bytes) came out of it, the budget that matters
   least while the stack keeps up *)
let inflight_budget a = clamp mib (8 * mib) (a / 20)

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

(* The emergency reinit (Emergency below), past the critical level's
   shedding, by what malloc has handed out (the raw figure, OCaml's kept
   pools included: they are no use to a Cstruct): at [emergency_at] while
   critical, once that shedding has had its chance (the level was critical
   at an earlier look, and since then either two major GC cycles have
   ended, so what was shed had a whole cycle to be collected, or
   [emergency_dwell] seconds have passed); at [emergency_now] at any look
   (the level, which counts kept pools as free, may then read high: malloc
   is short all the same); or an Out_of_memory caught past [critical_at]. *)
let emergency_at = 0.92
let emergency_now = 0.96
let emergency_dwell = 3.

(* the trigger is held after it fired at most this long (see check):
   shorter than the loop protection's window (Emergency.window, 600 s), so
   that a reinit the release lets through within the next 120 s is a
   repeat (the directory dropped too, a degraded spell); one later than
   that is a first again. With memory stuck past the mark, a reinit every
   hold_max, each a repeat: the degraded backoff reaches 900 s, longer
   than hold_max, so the degraded mode then never ends while memory stays
   stuck (README, loop protection). The repeat policy is the user's to
   decide; this is how it is now. *)
let hold_max = 480.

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
  mutable compacted_top : int; (* the runtime's top_heap_words at the last compaction (bytes); 0: none yet *)
  mutable peak_since : int; (* the heap's peak since that compaction, as sampled here *)
  mutable quiet_since : float; (* and when *)
  (* the emergency reinit's trigger (see emergency_at) *)
  mutable critical_since : float; (* when the critical level was entered *)
  mutable cycles : int; (* major GC cycles ended (the Gc alarm: [alarm]) *)
  mutable critical_cycles : int; (* [cycles] when the critical level was entered *)
  mutable alarm_due : string option; (* set by [alarm], acted on by the next [check] *)
  mutable oom_seen : bool; (* an Out_of_memory was caught ([saw_exn]); the next [check] looks *)
  mutable emergency_hold : bool; (* no trigger: one fired, and memory has not left the critical level since its reinit, nor [hold_max] passed *)
  mutable held_since : float; (* when the trigger last fired *)
  mutable emergency_running : bool; (* a reinit is under way (set by it) *)
  mutable on_emergency : string -> unit; (* the reinit, woken (set by the unikernel; must not block) *)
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
    credit = 0; credit_until = 0; nonheap0; quiet_ref = 0; quiet_since = now (); compacted_top = 0; peak_since = 0;
    critical_since = 0.; cycles = 0; critical_cycles = 0; alarm_due = None; oom_seen = false; emergency_hold = false; held_since = 0.; emergency_running = false; on_emergency = ignore }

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

(* The heap's high-water mark for the kept pools' estimate. OCaml's
   top_heap_words does not fall at a compaction (the emergency reinit's):
   after one, the heap is a fraction of it, and the estimate (top - heap,
   at most what is in use less the heap) would count live malloc data,
   Cstructs, as OCaml's free pools, and grant the credit for them. So
   after a compaction ([heap_compacted]) the peak is the one sampled here
   since, unless the runtime's top has passed what it was then (a peak
   above the old one: the runtime's figure is right again). *)
let heap_top t h top =
  if t.compacted_top = 0 || top > t.compacted_top then top
  else begin
    if h > t.peak_since then t.peak_since <- h;
    t.peak_since
  end

(* after Gc.compact: the heap now is the peak from here *)
let heap_compacted t =
  let h, top = t.heap () in
  t.compacted_top <- max 1 top;
  t.peak_since <- h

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
  let kept = max 0 (min (heap_top t h top - h) (u - h - t.nonheap0)) in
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
  let was = t.level in
  if next <> t.level then begin
    let up = (match next, t.level with Critical, _ | High, Normal -> true | _ -> false) in
    t.level <- next;
    if next = Critical then (t.critical_since <- now; t.critical_cycles <- t.cycles);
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
  (* the emergency reinit (emergency_at): once, until it has run. An
     Out_of_memory caught (saw_exn) counts only while critical: a request
     too large for any arena (a length from a peer) must not reset us *)
  let oom = t.oom_seen in
  t.oom_seen <- false;
  let f = float_of_int u /. float_of_int t.arena in
  if oom && f < critical_at then
    Log.warn (fun m -> m "memory: Out_of_memory caught at %s: not an emergency (under %.0f%% in use)" (describe t u) (100. *. critical_at));
  (* the trigger again once memory has left the critical level after a
     reinit (and what malloc has handed out is under its exit mark), or
     [hold_max] after it fired: a reinit that left memory high (the
     directory kept, live data it could not drop) must not disarm the
     trigger for good. One that fires within 120 s of that release is a
     repeat (the directory dropped too, degraded: Emergency); later, a
     first (see hold_max) *)
  if t.emergency_hold && (not t.emergency_running)
     && ((t.level <> Critical && f < critical_until) || now -. t.held_since >= hold_max)
  then t.emergency_hold <- false;
  if t.level <> Critical then t.alarm_due <- None;
  (if not t.emergency_hold then begin
     let why =
       if f >= emergency_now then Some (Printf.sprintf "%.1f%% of the arena in use, past %.0f%%" (100. *. f) (100. *. emergency_now))
       else if oom && f >= critical_at then Some (Printf.sprintf "Out_of_memory caught with %.1f%% of the arena in use" (100. *. f))
       else if t.level <> Critical then None
       else if was = Critical && f >= emergency_at && t.cycles - t.critical_cycles >= 2 then
         Some (Printf.sprintf "%.1f%% of the arena in use, past %.0f%%, %d major GC cycles after the critical level's shedding"
                 (100. *. f) (100. *. emergency_at) (t.cycles - t.critical_cycles))
       else if was = Critical && f >= emergency_at && now -. t.critical_since >= emergency_dwell then
         Some (Printf.sprintf "%.1f%% of the arena in use, past %.0f%%, %.0f s after the critical level's shedding"
                 (100. *. f) (100. *. emergency_at) (now -. t.critical_since))
       else t.alarm_due
     in
     match why with
     | Some why ->
         t.alarm_due <- None;
         t.emergency_hold <- true;
         t.held_since <- now;
         t.on_emergency why
     | None -> ()
   end);
  t.level

(* The Gc alarm (Gc.create_alarm: the end of each major cycle). It runs
   where an allocation happens to be, so it only counts and notes: the next
   [check] (every second, every 256 KB of frames) acts on the note. *)
let alarm t =
  t.cycles <- t.cycles + 1;
  if t.level = Critical && (not t.emergency_hold) && t.alarm_due = None && t.cycles - t.critical_cycles >= 2 then begin
    let u = t.used () in
    if float_of_int u >= emergency_at *. float_of_int t.arena then
      t.alarm_due <-
        Some (Printf.sprintf "%.1f%% of the arena in use at the end of a major GC cycle, %d after the critical level's shedding"
                (100. *. float_of_int u /. float_of_int t.arena) (t.cycles - t.critical_cycles))
  end

(* Out_of_memory caught somewhere (a Cstruct that malloc could not give:
   Bigarray.create raises it; the OCaml heap failing is fatal and cannot be
   caught): noted for the next [check], which the unikernel runs at once
   ([oom_hook]: set to note it in its budget and look). Called from the
   catch-alls that could see it (the async exception hook, the frame
   handlers, a flow's body); the libraries' own (the netfront's) are not
   routed. *)
let oom_hook : (unit -> unit) ref = ref ignore
let saw_exn e = if e == Out_of_memory then !oom_hook ()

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

type budget = t

(* OCaml's kept pools, as [check] estimates them: free for the heap, not
   for malloc *)
let kept_pools t =
  let u = t.used () in
  let h, top = t.heap () in
  max 0 (min (heap_top t h top - h) (u - h - t.nonheap0))

(* ---- The emergency reinit (a last resort: normal operation never gets here) ----

   OCaml 5.3's "Fatal error: allocation failure during minor GC" cannot be
   caught: when the heap needs a pool and malloc has none, the domain dies,
   and with it every client's network (a Whonix workstation's kernel panics
   on the netfront's warning). So past the critical level's shedding
   (emergency_at) the unikernel resets itself in place, before the
   allocator fails: every client connection is reset, every circuit and
   channel closed, everything per client or per circuit dropped; the
   domain, the uplink and the clients' vifs stay (unikernel/reinit.ml).
   This part is the bookkeeping: loop protection, the parachute, the
   compaction, and a test-only hog.

   Loop protection. A reinit within [window] of the one before is a
   repeat: the directory goes too (it is fetched again), and for a
   backoff (1 minute, doubled at each repeat, 15 minutes at most; back to
   1 minute after [calm] without a reinit) new client connections and new
   streams are refused while those that exist go on. Nothing here ever
   stops the unikernel.

   The parachute. Nothing in the image frees memory at once: there is no
   explicit free for a Bigarray (stdlib, io-page, cstruct), and OCaml's
   kept pools go back to malloc only through compaction. So the parachute
   is malloc's: a buffer taken at boot (the arena it holds counts as used,
   and in the worst case's table, regress client_bounds), dropped when a
   reinit begins; the next sweep gives it back (measured under QEMU: a
   dropped 8 MB buffer was back in malloc within 500 ms, the major GC
   running several cycles a second at that heap), before the compaction
   at the latest. It is taken again only after [rearm_after] seconds at
   the normal level, and only while the arena with it stays under
   [rearm_below]: taking it must not be what fills the arena. *)
module Emergency = struct
  let src = Logs.Src.create "emergency" ~doc:"Emergency reinit"

  module Log = (val Logs.src_log src : Logs.LOG)

  type buf = (char, Bigarray.int8_unsigned_elt, Bigarray.c_layout) Bigarray.Array1.t

  let window = 600.
  let backoff_first = 60.
  let backoff_max = 900.
  let calm = 3600.
  let rearm_after = 600.
  let rearm_below = 0.55

  (* 1 MB at 96 MB (88 MB arena), 0.6 MB at 64 MB: what the reinit was
     measured to need before its compaction (regress emergency_full: the
     OCaml heap 0.2 MB and the resident memory 0.4 MB more, four clients'
     148 connections reset; under QEMU the arena in use fell between the
     trigger and the compaction), as a margin for a late trigger *)
  let parachute_bytes a = clamp (512 * kib) (2 * mib) (a / 88)

  type t = {
    now : unit -> float; (* monotonic, seconds *)
    arena : int;
    size : int; (* the parachute's *)
    mutable parachute : buf option;
    mutable reinits : int;
    mutable last : float; (* when the last reinit began *)
    mutable backoff : float; (* the next repeat's degraded spell *)
    mutable degraded_until : float;
    mutable degraded_logged : bool; (* its end not logged yet *)
    mutable running : bool;
    mutable normal_since : float option; (* the normal level since, while the parachute is down *)
    mutable rearms : int;
  }

  let arm e =
    (* bound: one parachute (parachute_bytes, 2 MB at most), held in [e]; taken at boot and again only when none is held *)
    let b = Bigarray.Array1.create Bigarray.char Bigarray.c_layout e.size in
    Bigarray.Array1.fill b '\000';
    e.parachute <- Some b

  let create ?(parachute = true) ~now ~arena () =
    let e =
      { now; arena; size = (if parachute then parachute_bytes arena else 0); parachute = None; reinits = 0; last = 0.;
        backoff = backoff_first; degraded_until = 0.; degraded_logged = false; running = false; normal_since = None;
        rearms = 0 }
    in
    if parachute then arm e;
    e

  let armed e = e.parachute <> None

  (* a reinit under way, or one that ended less than [secs] ago *)
  let recent e secs = e.running || (e.reinits > 0 && e.now () -. e.last < secs)
  let degraded e = e.now () < e.degraded_until
  let degraded_left e = Float.max 0. (e.degraded_until -. e.now ())

  type plan = { nth : int; repeat : bool; drop_dir : bool; degraded_for : float; since_last : float }

  (* A reinit begins: the parachute drops, and the plan. [dir_over]: the
     directory is over its budget (Client.dir_bytes), so it may be what
     grew: it goes on a first reinit too. *)
  let begin_reinit e ~dir_over =
    let now = e.now () in
    let since_last = if e.reinits = 0 then Float.infinity else now -. e.last in
    if since_last >= calm then e.backoff <- backoff_first;
    let repeat = since_last < window in
    let degraded_for =
      if repeat then begin
        let d = e.backoff in
        e.backoff <- Float.min backoff_max (2. *. d);
        d
      end
      else 0.
    in
    e.reinits <- e.reinits + 1;
    e.last <- now;
    e.running <- true;
    e.parachute <- None;
    e.normal_since <- None;
    { nth = e.reinits; repeat; drop_dir = repeat || dir_over; degraded_for; since_last }

  (* ... and has ended: the degraded spell starts now *)
  let end_reinit e plan =
    e.running <- false;
    if plan.degraded_for > 0. then begin
      e.degraded_until <- e.now () +. plan.degraded_for;
      e.degraded_logged <- true
    end

  (* Every second: the end of a degraded spell, and the parachute again
     once memory has been normal for [rearm_after]. [fraction]: the share
     of the arena in use now less OCaml's kept pools (they hold what malloc
     handed out after a burst, for good: by the raw figure the parachute
     could stay down for good); [raw]: the share in use, kept pools
     included, which must stay under the high mark with it. Taking it
     never raises: malloc failing is logged and tried again later. *)
  let tick ?(raw = 0.) e ~level ~fraction =
    let now = e.now () in
    if e.degraded_logged && now >= e.degraded_until then begin
      e.degraded_logged <- false;
      Log.warn (fun m -> m "emergency: degraded mode over: new client connections and streams admitted again")
    end;
    if e.size > 0 && e.parachute = None && not e.running then
      match level with
      | Normal -> (
          match e.normal_since with
          | None -> e.normal_since <- Some now
          | Some t0 ->
              let share = float_of_int e.size /. float_of_int e.arena in
              if now -. t0 >= rearm_after && fraction +. share < rearm_below && raw +. share < high_at then begin
                match arm e with
                | () ->
                    e.rearms <- e.rearms + 1;
                    e.normal_since <- None;
                    Log.info (fun m -> m "emergency: parachute of %d KB taken again (normal for %.0f s)" (e.size / kib) (now -. t0))
                | exception Out_of_memory ->
                    e.normal_since <- Some now;
                    Log.warn (fun m -> m "emergency: the parachute could not be taken again (Out_of_memory); trying later")
              end)
      | High | Critical -> e.normal_since <- None

  (* Gc.compact, and the credit it leaves paid back at once.

     The compaction (OCaml 5.3: three forced major cycles, then the pools
     left empty given back to malloc) is the only way the kept pools go
     back. But it counts its work as the GC's, ahead of the allocation
     (runtime/major_gc.c: work_counter), and no automatic major slice runs
     until the allocation has caught up: measured on unix, a heap that had
     held 60 MB of live data, compacted with 10 MB live, then went to
     39.7 MB under a steady churn whose heap is 17.5 MB otherwise (on
     solo5 such an overshoot killed a VM: memory_pressure.ml).
     The credit is paid back by counting allocation that is not there:
     a custom block declaring as much memory as the major GC's custom
     budget (custom_major_ratio, 1 for the moment, of the heap; a
     Bigarray of that size, freed at the next sweep) counts as a whole
     cycle of work (runtime/custom.c, memory.c: caml_adjust_gc_speed). The
     credit is at most three cycles of the heap before the compaction, a
     cycle afterwards is about 1.7 times the heap after: so
     6 x before / (1.7 x after) such blocks, 128 at most, overpay it
     (overpaying costs GC time, never memory: the GC then catches up in
     its next slices). Measured on unix: with them the heap after stays at
     the churn's 17.5 MB (half as many already do; a quarter leaves a
     20 MB peak); in all they are about the heap before / 42 (2 MB for a
     heap of 85 MB), for a moment.
     The cap, [max_blocks], binds only when the heap before is more than
     about 36 times the heap after (128 x 1.7 / 6): at 96 MB the heap
     before is at most the 88 MB arena and the heap after was never seen
     under 6 MB (QEMU), so it does not bind; a payback cut short leaves
     the GC late, not stopped.
     bounds: at most max_blocks buffers of heap/150 bytes (4 KB at least),
     each garbage at once, freed at the GC's next sweep *)
  let max_blocks = 128

  let compact () =
    let words w = w * (Sys.word_size / 8) in
    let before = words (Gc.quick_stat ()).Gc.heap_words in
    Gc.compact ();
    let after = words (Gc.quick_stat ()).Gc.heap_words in
    let n = min max_blocks (int_of_float (Float.ceil (6. *. float_of_int before /. (1.7 *. float_of_int (max (64 * kib) after))))) in
    let g = Gc.get () in
    let size = max (4 * kib) ((after / 150) + 1) in
    (* the GC's settings back whatever happens; malloc failing ends the
       payback there (what was paid stands; the rest only slows the GC's
       next cycles down, never stops them) *)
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
    (before, after, !paid, size)

  (* the unikernels' tick: by the budget's own readings *)
  let tick_budget e (mem : budget) =
    let u = mem.used () in
    let a = float_of_int mem.arena in
    tick e ~level:mem.level ~fraction:(float_of_int (u - kept_pools mem) /. a) ~raw:(float_of_int u /. a)

  (* the [mem] line's and the status line's part *)
  let line e =
    Printf.sprintf "emergency-reinits=%d parachute=%s degraded=%.0fs" e.reinits
      (if armed e then Printf.sprintf "%dKB" (e.size / kib) else if e.size = 0 then "none" else "down")
      (degraded_left e)
end

(* ---- Testing only: the boot option --test-mem-hog=N ----

   N seconds after Tor is ready, memory is taken and kept, in steps (half
   on the OCaml heap, in blocks its pools hold, half from malloc, as a
   Cstruct is), until the emergency reinit fires; the reinit drops it, and
   it never starts again. A step is 512 KB every quarter second, and the
   budget is looked at after each one ([check]): from the critical level
   (90%) the trigger fires within a few steps, well before the arena is
   full. It stops as soon as the trigger has fired. *)
module Hog = struct
  module Log = Emergency.Log

  type t = {
    after : int; (* seconds after Tor is ready; 0: off *)
    again : int; (* seconds after the first reinit for a second round (a repeat); 0: none *)
    mutable rounds : int; (* begun *)
    mutable heap : string list;
    mutable bufs : Emergency.buf list;
    mutable bytes : int;
    mutable state : [ `Off | `Waiting | `Running | `Released ];
  }

  let step_bytes = 256 * kib (* each half *)
  let step_every = 0.25
  let log_every = 8 * mib

  (* the second round comes within the loop protection's window (a repeat) *)
  let again_max = 540

  let create ?(again = 0) after =
    { after; again = (if after > 0 then again else 0); rounds = 0; heap = []; bufs = []; bytes = 0;
      state = (if after > 0 then `Waiting else `Off) }

  (* the option's text: N, a decimal number of seconds, 1 to 86400 (0:
     off), or N,M: once more M seconds (1 to again_max) after the first
     reinit, which is then a repeat; else off with a warning that does not
     repeat it (the console is read in dom0); never an error, which would
     stop the unikernel at boot *)
  let ignoring =
    "test-mem-hog: ignoring the test option, expected a decimal number of seconds from 1 to 86400 (0: off), or N,M with M from 1 to 540 (a second round M s after the first reinit); no hog"

  let digits s = s <> "" && String.length s <= 6 && String.for_all (fun c -> c >= '0' && c <= '9') s

  let of_arg_full = function
    | None -> ((0, 0), None)
    | Some s -> (
        (* bound: the option's text, from dom0's kernelopts; transient *)
        match String.split_on_char ',' s with
        | [ n ] when digits n && int_of_string n <= 86400 -> ((int_of_string n, 0), None)
        | [ n; m ] when digits n && digits m && int_of_string n >= 1 && int_of_string n <= 86400 && int_of_string m >= 1
                        && int_of_string m <= again_max ->
            ((int_of_string n, int_of_string m), None)
        | _ -> ((0, 0), Some ignoring))

  let of_arg s = let (n, _), w = of_arg_full s in (n, w)

  (* bounds: one step of 512 KB each time, until the trigger fires (the
     budget is looked at after every step) and the reinit drops it all *)
  let step h =
    let piece = 1000 in
    (* blocks of 125 words: in OCaml's pools, not malloc'd one by one *)
    (* bound: one step (512 KB) a call, until the trigger fires and the reinit drops it all (release); testing only *)
    let strings = List.init (step_bytes / piece) (fun i -> String.make piece (Char.chr (65 + (i mod 26)))) in
    (* bound: the same step's malloc half *)
    let b = Bigarray.Array1.create Bigarray.char Bigarray.c_layout step_bytes in
    Bigarray.Array1.fill b 'h';
    h.heap <- List.rev_append strings h.heap;
    (* bound: the same step's, dropped by release *)
    h.bufs <- b :: h.bufs;
    h.bytes <- h.bytes + (2 * step_bytes)

  (* what the reinit drops *)
  let release h =
    let n = h.bytes in
    h.heap <- [];
    h.bufs <- [];
    h.bytes <- 0;
    if h.state <> `Off then h.state <- `Released;
    n

  (* one round: taking until the trigger fires *)
  let round h ~(mem : budget) ~sleep =
    h.state <- `Running;
    h.rounds <- h.rounds + 1;
    Log.warn (fun m ->
        m "test-mem-hog: round %d: taking memory now, %d KB every %.2f s, half OCaml heap, half malloc, until the emergency reinit (%s)"
          h.rounds (2 * step_bytes / kib) step_every (describe mem (mem.used ())));
    let rec go () =
      if h.state <> `Running || mem.emergency_hold then Lwt.return_unit
      else begin
        step h;
        if h.bytes mod log_every = 0 then
          Log.warn (fun m -> m "test-mem-hog: %d MB taken; %s; level %s" (h.bytes / mib) (describe mem (mem.used ())) (level_name mem.level));
        ignore (check mem);
        (* bound: one sleep at a time, the hog's only *)
        Lwt.bind (sleep step_every) go
      end
    in
    go ()

  (* the first round [after] s from now; with [again], a second one
     [again] s after the first reinit has dropped the first's; then never *)
  let run h ~(mem : budget) ~sleep =
    if h.state <> `Waiting then Lwt.return_unit
    else
      Lwt.bind (sleep (float_of_int h.after)) (fun () ->
          if h.state <> `Waiting then Lwt.return_unit
          else
            Lwt.bind (round h ~mem ~sleep) (fun () ->
                if h.again = 0 then Lwt.return_unit
                else
                  (* until the reinit has dropped the first round's, 10 minutes at most *)
                  let rec dropped n =
                    if h.state = `Released || n = 0 then Lwt.return_unit
                    else
                      (* bound: one sleep at a time, the hog's only *)
                      Lwt.bind (sleep 1.) (fun () -> dropped (n - 1))
                  in
                  Lwt.bind (dropped 600) (fun () ->
                      if h.state <> `Released then Lwt.return_unit
                      else
                        (* bound: one sleep at a time, the hog's only *)
                        Lwt.bind (sleep (float_of_int h.again)) (fun () -> round h ~mem ~sleep))))
end
