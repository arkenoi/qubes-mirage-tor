(* The Xen side of Tor.Membudget (tor/membudget.ml): the arena read from
   mirage-xen, the pressure level for the client side, and the memory line.

   Started from qubes-mirage-firewall's memory_pressure.ml (Copyright (C)
   2015, Thomas Leonard; BSD-2, see LICENSE.qubes-mirage-firewall.md), whose
   policy (a full GC below 50% free) did not fit this unikernel. The
   version before this one ran Gc.full_major and Memory.trim when a client
   SYN found less than 25% free. On OCaml 5.3 a forced full major leaves
   the GC's pacing ahead of the allocation, so automatic collection stopped
   while the heap grew: under QEMU a copy of that policy took a VM from 62%
   free to dead in 3 s (the "allocation failure during minor GC" of the Xen
   crash). Nothing here forces a collection; Membudget tightens the GC's
   pacing instead, and sheds load.

   Never call Gc.compact either: on OCaml 5.3/solo5 one call made the heap
   grow with every byte forwarded until the VM ran out of memory
   (measured). The one exception is the emergency reinit (reinit.ml),
   which pays back the credit a compaction leaves (Membudget's
   Emergency.compact). *)

let src = Logs.Src.create "memory_pressure" ~doc:"Memory pressure monitor"

module Log = (val Logs.src_log src : Logs.LOG)
module B = Tor.Membudget

let bytes_of_words w = w * (Sys.word_size / 8)

(* mirage-xen: heap_words is the arena (solo5_heap_size), live_words what
   malloc has handed out (ocaml-solo5's dlmalloc counter, O(1)), plus the
   stack; Memory.stat (mallinfo) walks the heap and is not used *)
let arena () = bytes_of_words (Xen_os.Memory.quick_stat ()).heap_words
let used () =
  let s = Xen_os.Memory.quick_stat () in
  bytes_of_words (s.heap_words - s.free_words)
let malloc_used () = bytes_of_words (Xen_os.Memory.quick_stat ()).live_words

let mono () = Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9
let budget = lazy (B.create ~now:mono ~arena:(arena ()) ~used ())
let get () = Lazy.force budget

let init () =
  let b = get () in
  Log.info (fun f ->
      f "memory: arena %d KB; GC space_overhead %d (tightened past 55%% of the arena in use), custom_major_ratio %d; queued stream data %d KB, uplink frames in flight %d KB, all clients' %d KB (shared), uplink receive window %d KB; client connections %d (%d half-open), their data in the TCP stack %d KB, %d names"
        (b.arena / 1024) b.base (Gc.get ()).Gc.custom_major_ratio (B.queued_budget b.arena / 1024)
        (B.inflight_budget b.arena / 1024) (B.client_inflight_budget b.arena / 1024) (B.uplink_window b.arena / 1024)
        (B.max_flows b.arena) (B.max_half_open b.arena) (B.client_stack_budget b.arena / 1024) (B.automap_cap b.arena));
  b

(* While true, new connections are refused too: the degraded mode after a
   repeated emergency reinit (set by the unikernel) *)
let refuse_new : (unit -> bool) ref = ref (fun () -> false)

(* For Term.admit_syn: new connections are refused while memory is
   critical, and in the degraded mode; packets of existing connections
   always get through. *)
let status () =
  match B.check (get ()) with
  | B.Critical -> `Memory_critical
  | B.Normal | B.High -> if !refuse_new () then `Memory_critical else `Ok
