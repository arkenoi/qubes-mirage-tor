(* Adapted from qubes-mirage-firewall's memory_pressure.ml
   (Copyright (C) 2015, Thomas Leonard; BSD-2, see LICENSE.qubes-mirage-firewall.md).

   The firewall treats < 50% free as pressure (full GC on every packet) and
   < 60% free after GC as critical (drop packets). That fits a firewall's
   tiny heap, not ours: measured under QEMU (scripts/memrefresh.sh) this
   unikernel's OCaml heap peaks at ~42 MB (bootstrap, 8 MB downloads, a
   consensus refresh), leaving 40-50% of the arena free at 64 MB and ~60% at
   96 MB in normal operation. With the firewall's thresholds a 64 MB VM
   would drop every client packet after its first download.

   Here: below 25% free, run a full major GC (at most once per
   [recheck_every] packets: a major GC of a ~40 MB heap per packet would
   stall the VM); if still below 12% free, report critical so client
   packets are dropped until memory recovers.

   Never call Gc.compact here: on OCaml 5.3/solo5 it made the heap grow
   with every byte forwarded until the VM ran out of memory (measured). *)

let src = Logs.Src.create "memory_pressure" ~doc:"Memory pressure monitor"

module Log = (val Logs.src_log src : Logs.LOG)

let ok_above = 0.25
let critical_below = 0.12
let recheck_every = 256

let fraction_free () =
  let { Xen_os.Memory.free_words; heap_words; _ } = Xen_os.Memory.quick_stat () in
  float free_words /. float heap_words

let init () = Gc.full_major ()
let state = ref `Ok
let countdown = ref 0

let set s =
  if s <> !state then
    Log.warn (fun f ->
        f "memory %s (%.0f%% free)"
          (match s with `Ok -> "ok again" | `Memory_critical -> "CRITICAL: dropping client packets")
          (100. *. fraction_free ()));
  state := s

let status () =
  if fraction_free () > ok_above then (set `Ok; `Ok)
  else if !countdown > 0 then (decr countdown; !state)
  else begin
    Gc.full_major ();
    Xen_os.Memory.trim ();
    countdown := recheck_every;
    set (if fraction_free () < critical_below then `Memory_critical else `Ok);
    !state
  end
