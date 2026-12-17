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
  base : int; (* space_overhead while the arena is mostly free *)
  mutable o : int; (* space_overhead in force *)
  mutable level : level;
  mutable peak : int; (* most bytes in use seen *)
  mutable on_level : level -> unit; (* what to shed on entering a level (set by the unikernel) *)
  mutable sheds : int; (* times a level above Normal was entered *)
  mutable bytes_seen : int; (* data-path bytes since the last check (see [tick]) *)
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

let heap () =
  let s = Gc.quick_stat () in
  (s.Gc.heap_words * (Sys.word_size / 8), s.Gc.top_heap_words * (Sys.word_size / 8))

let describe t u =
  let h, top = heap () in
  Printf.sprintf "%.1f of %.1f MB in use (%.0f%%; OCaml heap %.1f MB, its peak %.1f MB)" (mb u) (mb t.arena)
    (100. *. float u /. float t.arena) (mb h) (mb top)

(* The OCaml default; a --space-overhead boot option (mirage's GC flags)
   that set anything else is taken as the base. *)
let ocaml_default_o = 120
let custom_major_ratio = 20 (* OCaml's default 44: dead bigarrays (frames, TLS buffers) go sooner *)

let create ~arena ~used =
  let g = Gc.get () in
  let base =
    if g.Gc.space_overhead <> ocaml_default_o then g.Gc.space_overhead
    else if arena >= 160 * mib then 80
    else 40
  in
  Gc.set { g with Gc.space_overhead = base; custom_major_ratio = min g.Gc.custom_major_ratio custom_major_ratio };
  { arena; used; base; o = base; level = Normal; peak = 0; on_level = ignore; sheds = 0; bytes_seen = 0 }

let fraction t = float_of_int (t.used ()) /. float_of_int t.arena

(* Read the arena, adjust the pacing, change level (with a line, once per
   crossing). Cheap: one read of the allocator's counter; Gc.set only when
   the pacing changes. *)
let check t =
  let u = t.used () in
  if u > t.peak then t.peak <- u;
  let f = float_of_int u /. float_of_int t.arena in
  set_o t (pacing t f);
  let next =
    match t.level with
    | Normal -> if f >= critical_at then Critical else if f >= high_at then High else Normal
    | High -> if f >= critical_at then Critical else if f < high_until then Normal else High
    | Critical -> if f >= critical_until then Critical else if f >= high_until then High else Normal
  in
  if next <> t.level then begin
    let up = (match next, t.level with Critical, _ | High, Normal -> true | _ -> false) in
    t.level <- next;
    if up then begin
      t.sheds <- t.sheds + 1;
      Log.warn (fun m ->
          m "memory: past %.0f%% of the arena: %s; GC space_overhead %d; shedding (%s)"
            (100. *. if next = Critical then critical_at else high_at) (describe t u) t.o
            (if next = Critical then "new connections refused, queued stream data cut to a quarter, idle circuits closed"
             else "queued stream data cut to half, idle circuits closed"))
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
  let h, top = heap () in
  Printf.sprintf "heap=%dKB top-heap=%dKB arena-used=%dKB/%dKB (%.0f%%) peak=%dKB gc-o=%d level=%s" (h / kib) (top / kib)
    (u / kib) (t.arena / kib) (100. *. float_of_int u /. float_of_int t.arena) (t.peak / kib) t.o (level_name t.level)

(* for the status line: short *)
let status t =
  let u = t.used () in
  let h, _ = heap () in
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
    mutable dropped : int; (* frames turned away *)
    mutable dropped_bytes : int;
  }

  let overhead = 1024
  let create limit = { limit; held = 0; frames = 0; peak = 0; dropped = 0; dropped_bytes = 0 }
  let charge n = n + overhead

  let take g c = g.held <- g.held + c; g.frames <- g.frames + 1; if g.held > g.peak then g.peak <- g.held
  let give g c = g.held <- g.held - c; g.frames <- g.frames - 1

  (* Run [f] in a thread of its own if the frame of [n] bytes fits in [g]
     (and in [within], a gate [g] is a share of); false (and counted in
     [g]) if it does not. *)
  let run ?within g n f =
    let c = charge n in
    let fits h = h.held + c <= h.limit in
    if not (fits g && match within with Some w -> fits w | None -> true) then begin
      g.dropped <- g.dropped + 1;
      g.dropped_bytes <- g.dropped_bytes + n;
      false
    end
    else begin
      take g c;
      Option.iter (fun w -> take w c) within;
      let release () = give g c; Option.iter (fun w -> give w c) within in
      Lwt.async (fun () -> Lwt.finalize (fun () -> try f () with e -> Lwt.fail e) (fun () -> release (); Lwt.return_unit));
      true
    end
end
