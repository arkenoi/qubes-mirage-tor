(* The emergency reinit, in place (Tor.Membudget's Emergency: why, and the
   bookkeeping). A last resort that normal operation never reaches: past
   the critical level's shedding (Membudget.emergency_at), before the
   allocator fails, the unikernel resets itself as a Tor restart would,
   keeping the domain, the uplink's netfront, every client's vif and
   netback, their addresses and QubesDB configuration, and the listeners.

   In order:
   1. the parachute drops (Emergency.begin_reinit), and so does the test
      hog's memory, if any;
   2. the client side: every connection reset, every control session
      ended, NEWNYM epochs and mapped names dropped ([clients]: Term.reset_all
      on Xen); new connections are refused meanwhile (the level is
      critical, Term.admit_syn);
   3. Tor: every channel aborted, every circuit and stream with it, queued
      stream data, onion-service caches and setups, the solver's context
      (Tor.Client.emergency_reset); on a repeat, or with the directory
      over its budget, the directory too;
   4. the threads that held all that are let unwind, [unwind_max] seconds
      at most ([busy]: client flows and Tor streams not yet given back);
   5. the compaction, with its credit paid back (Emergency.compact), and a
      look at the budget (the level, the GC's pacing and the budgets back
      where memory now is);
   6. the ERROR line with the figures; dom0's notice (the unikernel's Tor
      state reads disconnected for [notice_for] seconds, then connected:
      liteqube.SignalTor 200, then 100); on a repeat the degraded mode
      (Emergency.end_reinit) and the directory fetched again.
   Tor.Client then opens a channel to its guard and builds circuits as it
   would at any time. *)

open Lwt.Syntax
module B = Tor.Membudget
module E = B.Emergency
module Log = E.Log

let unwind_max = 2.
let notice_for = 12.

type t = {
  mem : B.t;
  em : E.t;
  hog : B.Hog.t;
  tor : unit -> Tor.Client.t option;
  clients : unit -> string; (* every client connection reset: what went *)
  busy : unit -> int; (* client flows and Tor streams not given back yet *)
  sleep : float -> unit Lwt.t;
  mono : unit -> float;
  mutable pending : string option; (* why, while no reinit waits to be woken *)
  mutable wake : unit Lwt.u option;
  mutable notice_until : float; (* the Tor state reads disconnected until then *)
  mutable last : string; (* the last reinit's line *)
  mutable plan : E.plan option; (* the last reinit's *)
  mutable rebooting : bool; (* a rebootstrap (the directory fetched again) runs *)
  mutable rebootstraps : int; (* started since boot *)
}

let create ~mem ~em ~hog ~tor ~clients ~busy ~sleep ~mono =
  { mem; em; hog; tor; clients; busy; sleep; mono; pending = None; wake = None; notice_until = 0.; last = ""; plan = None; rebooting = false; rebootstraps = 0 }

(* Membudget.check's hook: no work here (it runs inside a look at the
   budget, on the data path too): the reinit's thread is woken *)
let trigger r why =
  r.pending <- Some why;
  match r.wake with
  | Some u ->
      r.wake <- None;
      Lwt.wakeup_later u ()
  | None -> ()

(* for dom0's notice (unikernel.ml's Tor state): from the end of the
   compaction, never during the reinit (a qrexec call allocates) *)
let restarting r = r.mono () < r.notice_until

let mb n = float_of_int n /. 1048576.
let pct r u = 100. *. float_of_int u /. float_of_int r.mem.B.arena

(* the directory fetched again, one fetch at a time; a drop while one
   runs (after it has cleared dir_dropped: in its microdescriptor round)
   starts the next as it ends *)
let rec start_rebootstrap r c =
  if not r.rebooting then begin
    r.rebooting <- true;
    r.rebootstraps <- r.rebootstraps + 1;
    (* bound: one at a time (rebooting), ending when a consensus is held again *)
    Lwt.async (fun () ->
        Lwt.finalize (fun () -> Tor.Client.rebootstrap c) (fun () ->
            r.rebooting <- false;
            if c.Tor.Client.dir_dropped then start_rebootstrap r c;
            Lwt.return_unit))
  end

let run_once r why =
  let mem = r.mem in
  mem.B.emergency_running <- true;
  let t0 = r.mono () in
  let u0 = mem.B.used () and h0, top0 = mem.B.heap () and level0 = mem.B.level in
  let tor = r.tor () in
  (* from the counts: no walk over the microdescriptors at the edge *)
  let dir_over = match tor with Some c -> Tor.Client.dir_bytes_quick c > !Tor.Client.dir_budget | None -> false in
  let plan = E.begin_reinit r.em ~dir_over in
  r.plan <- Some plan;
  (* whatever happens from here (an Out_of_memory in the drops or the
     compaction), the reinit ends: the degraded spell, dom0's notice, the
     trigger's flag, and the directory fetched again if it was dropped *)
  Lwt.finalize
    (fun () ->
      Log.err (fun m ->
          m "EMERGENCY REINIT %d: %s; %s; level %s: resetting every client connection and closing every circuit (the domain, the uplink and the clients' vifs stay)"
            plan.E.nth why (B.describe mem u0) (B.level_name level0));
      let hog = B.Hog.release r.hog in
      let clients = r.clients () in
      let tor_part =
        match tor with
        | Some c -> Tor.Client.emergency_reset c ~drop_dir:plan.E.drop_dir
        | None -> "Tor not bootstrapped yet: nothing of it to drop"
      in
      let rec unwind () =
        if r.busy () = 0 || r.mono () -. t0 >= unwind_max then Lwt.return_unit
        else
          (* bound: one sleep at a time, the reinit's only, unwind_max in all *)
          let* () = r.sleep 0.1 in
          unwind ()
      in
      let* () = unwind () in
      let left = r.busy () in
      let u1 = mem.B.used () in
      let before, after, blocks, size = E.compact () in
      (* the runtime's heap peak does not fall: the budget's own from here *)
      B.heap_compacted mem;
      let u2 = mem.B.used () in
      ignore (B.check mem);
      let line =
        Printf.sprintf
          "EMERGENCY REINIT %d done in %.2f s: arena in use %.1f MB (%.0f%%) at the trigger, %.1f MB (%.0f%%) before the compaction, %.1f MB (%.0f%%) after; OCaml heap %.1f MB (its peak %.1f MB), %.1f MB before the compaction, %.1f MB after; level %s, now %s; dropped: %s; %s; the test hog's %d KB; %d client flows or Tor streams still unwinding; the compaction's credit paid back (%d blocks of %d KB)"
          plan.E.nth (r.mono () -. t0) (mb u0) (pct r u0) (mb u1) (pct r u1) (mb u2) (pct r u2) (mb h0) (mb top0) (mb before) (mb after)
          (B.level_name level0) (B.level_name mem.B.level) clients tor_part (hog / 1024) left blocks (size / 1024)
      in
      r.last <- line;
      Log.err (fun m -> m "%s" line);
      if mem.B.level = B.Critical then
        Log.err (fun m ->
            m "emergency reinit %d: memory still critical after it (%s): no other reinit until it is below %.0f%% again, or %.0f s after this one"
              plan.E.nth (B.describe mem u2) (100. *. B.critical_until) B.hold_max);
      if plan.E.degraded_for > 0. then
        Log.err (fun m ->
            m "emergency reinit %d came %.0f s after the one before: degraded mode for %.0f s: new client connections and new streams refused, those that exist go on"
              plan.E.nth plan.E.since_last plan.E.degraded_for);
      Lwt.return_unit)
    (fun () ->
      E.end_reinit r.em plan;
      mem.B.emergency_running <- false;
      r.notice_until <- r.mono () +. notice_for;
      (match tor with Some c when plan.E.drop_dir -> start_rebootstrap r c | _ -> ());
      Lwt.return_unit)

(* the reinit's thread, for the VM's life: one reinit at a time *)
let rec loop r =
  let* () =
    match r.pending with
    | Some _ -> Lwt.return_unit
    | None ->
        (* bound: one waiter, the reinit thread's, woken by [trigger] *)
        let p, u = Lwt.wait () in
        r.wake <- Some u;
        p
  in
  let why = Option.value ~default:"" r.pending in
  r.pending <- None;
  let* () =
    Lwt.catch (fun () -> run_once r why) (fun e ->
        (* run_once's finaliser has ended the reinit (degraded spell,
           notice, rebootstrap); this is for a raise before its plan *)
        r.mem.B.emergency_running <- false;
        r.em.E.running <- false;
        Log.err (fun m -> m "emergency reinit: %s" (Printexc.to_string e));
        (match r.plan, r.tor () with
         | Some p, Some c when p.E.drop_dir && c.Tor.Client.dir_dropped -> start_rebootstrap r c
         | _ -> ());
        Lwt.return_unit)
  in
  loop r
