(* Tor client + SOCKS5 inside a solo5 unikernel (test target). *)
open Lwt.Syntax

let src = Logs.Src.create "tor-socks" ~doc:"Tor SOCKS unikernel"

module Log = (val Logs.src_log src : Logs.LOG)

module Main (S : Tcpip.Stack.V4V6) = struct
  module T = S.TCP
  module Tls_t = Tls_mirage.Make (T)

  (* the Xen unikernel's (relay_tls.ml is a link to ../unikernel/relay_tls.ml) *)
  let tls_config = Relay_tls.config

  let connect_tls tcp ip port =
    let* r = T.create_connection tcp (Ipaddr.V4 ip, port) in
    match r with
    | Error e -> Lwt.return (Error (Fmt.str "%a" T.pp_error e))
    | Ok fl -> (
        let* r = Tls_t.client_of_flow tls_config fl in
        match r with
        | Error e -> Lwt.return (Error (Fmt.str "%a" Tls_t.pp_write_error e))
        | Ok tls ->
            let peer_cert_der =
              match Tls_t.epoch tls with
              | Ok e -> Option.map X509.Certificate.encode_der e.Tls.Core.peer_certificate
              | Error () -> None
            in
            let read () =
              let* r = Tls_t.read tls in
              match r with Ok (`Data b) -> Lwt.return_some (Cstruct.to_string b) | _ -> Lwt.return_none
            in
            let write s =
              let* r = Tls_t.write tls (Cstruct.of_string s) in
              match r with Ok () -> Lwt.return_unit | Error e -> Lwt.fail_with (Fmt.str "%a" Tls_t.pp_write_error e)
            in
            (* this test target sees TCP only through Tcpip.Tcp.S, which has no
               abort: close is the best it can do *)
            Lwt.return
              (Ok { Tor.Io.read; write; close = (fun () -> Tls_t.close tls);
                    (* bound: one close per relay link aborted (this test target's stack has no abort) *)
                    abort = (fun () -> Lwt.async (fun () -> T.close fl)); peer_cert_der }))

  (* What unikernel/memory_pressure.ml would see: malloc-arena free fraction. *)
  let free_pct () =
    let m = Solo5_os.Memory.quick_stat () in
    100. *. float m.free_words /. float m.heap_words

  (* The memory budget, as the Xen unikernel has it (tor/membudget.ml):
     the arena from Solo5_os.Memory, the GC's pacing, the queued-data
     budget and its shedding. *)
  module B = Tor.Membudget

  let budget =
    lazy
      (let words w = w * (Sys.word_size / 8) in
       B.create
         ~arena:(words (Solo5_os.Memory.quick_stat ()).heap_words)
         ~now:(fun () -> Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9)
         ~used:(fun () -> let m = Solo5_os.Memory.quick_stat () in words (m.heap_words - m.free_words))
         ())

  (* No Gc.compact anywhere: on OCaml 5.3/solo5 one call made the heap grow
     with every byte forwarded until the VM ran out of memory (measured).
     Except the emergency reinit's (reinit.ml, a link to
     ../unikernel/reinit.ml), which pays back the credit a compaction
     leaves (Membudget's Emergency.compact). *)
  let mem_line label =
    let st = Gc.quick_stat () in
    let mb w = float_of_int (w * 8) /. 1048576. in
    let arena = mb (Solo5_os.Memory.quick_stat ()).heap_words in
    Log.info (fun m -> m "[mem] %s: heap=%.1fMB top_heap=%.1fMB arena=%.1fMB free=%.0f%%" label (mb st.heap_words)
                 (mb st.top_heap_words) arena (free_pct ()))

  (* testing only, as the Xen unikernel's: N seconds after Tor is ready,
     take memory until the emergency reinit fires (Tor.Membudget.Hog) *)
  let test_mem_hog =
    let doc = Cmdliner.Arg.info ~docv:"N" ~doc:"Testing only: take memory N seconds after Tor is ready until the emergency reinit fires." [ "test-mem-hog" ] in
    Mirage_runtime.register_arg Cmdliner.Arg.(value & opt (some string) None doc)

  (* the SOCKS connections open (the reinit closes them: this target's
     stack has no abort)
     bound: one per SOCKS connection open (this test target's stack
     accepts what QEMU's user network forwards), removed when it ends *)
  let flows : (int, T.flow) Hashtbl.t = Hashtbl.create 16
  let next_flow = ref 0

  let splice mem flow s =
    let up =
      let rec go () =
        let* r = T.read flow in
        match r with
        | Ok (`Data b) -> let* () = Tor.Circuit.write s (Cstruct.to_string b) in go ()
        | _ -> Tor.Circuit.close s
      in
      go ()
    in
    let down =
      let rec go () =
        let* d = Tor.Circuit.read s in
        match d with
        | Some d -> (
            B.tick mem (String.length d);
            let* r = T.write flow (Cstruct.of_string d) in match r with Ok () -> go () | Error _ -> Tor.Circuit.close s)
        | None -> T.close flow
      in
      go ()
    in
    Lwt.finalize
      (* bound: the two directions of one SOCKS connection, ending with it *)
      (fun () -> Lwt.catch (fun () -> Lwt.join [ up; down ]) (fun _ -> Lwt.join [ Tor.Circuit.close s; T.close flow ]))
      (fun () -> Tor.Circuit.finish s)

  let start stack =
    let mem = Lazy.force budget in
    let mono () = Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9 in
    let em = B.Emergency.create ~now:mono ~arena:mem.B.arena () in
    let (hog_after, hog_again), hog_warning = B.Hog.of_arg_full (test_mem_hog ()) in
    Option.iter (fun w -> Log.warn (fun m -> m "%s" w)) hog_warning;
    let hog = B.Hog.create ~again:hog_again hog_after in
    if hog_after > 0 then Log.warn (fun m -> m "TEST OPTION ON: --test-mem-hog=%d,%d" hog_after hog_again);
    Lwt.async_exception_hook := (fun e -> B.saw_exn e; Log.err (fun m -> m "uncaught exception in a background thread: %s" (Printexc.to_string e)));
    ignore (Gc.create_alarm (fun () -> B.alarm mem));
    B.oom_hook := (fun () -> mem.B.oom_seen <- true; ignore (B.check mem));
    Tor.Client.refuse_new := (fun () -> if B.Emergency.degraded em then Some "degraded mode after a repeated emergency reinit" else None);
    Tor.Client.memory_critical := (fun () -> mem.B.level = B.Critical);
    let full_queued = B.queued_budget mem.B.arena in
    Tor.Circuit.max_queued := full_queued;
    Tor.Client.memory_short := (fun () -> mem.B.level <> B.Normal);
    let client_ref = ref None in
    mem.B.on_level <-
      (fun lvl ->
        let q = match lvl with B.Normal -> full_queued | B.High -> full_queued / 2 | B.Critical -> full_queued / 4 in
        Tor.Circuit.max_queued := q;
        Tor.Circuit.shed_to q;
        match lvl, !client_ref with
        | (B.High | B.Critical), Some c -> ignore (Tor.Client.shed_idle c)
        | _ -> ());
    let client_ref' = client_ref in
    let reinit =
      Reinit.create ~mem ~em ~hog ~tor:(fun () -> !client_ref')
        ~clients:(fun () ->
          let n = Hashtbl.length flows in
          let all = Hashtbl.fold (fun _ f acc -> f :: acc) flows [] in
          Hashtbl.reset flows;
          (* bound: one close per SOCKS connection open (flows), at the reinit *)
          List.iter (fun f -> Lwt.async (fun () -> T.close f)) all;
          Printf.sprintf "%d SOCKS connections closed" n)
        ~busy:(fun () -> match !client_ref' with Some c -> Tor.Client.n_streams c | None -> 0)
        (* bound: the reinit's unwind sleeps, one at a time *)
        ~sleep:(fun s -> Mirage_sleep.ns (Duration.of_f s)) ~mono
    in
    mem.B.on_emergency <- Reinit.trigger reinit;
    (* bound: one reinit loop for the VM's life *)
    Lwt.async (fun () -> Reinit.loop reinit);
    (* bound: one loop for the VM's life, one 1 s timer at a time *)
    Lwt.async (fun () ->
        let rec go () =
          let* () = Mirage_sleep.ns (Duration.of_sec 1) in
          (try
             ignore (B.check mem);
             B.Emergency.tick_budget em mem
           with e -> Log.err (fun m -> m "every second: %s" (Printexc.to_string e)));
          go ()
        in
        go ());
    Log.info (fun m -> m "memory: arena %d KB, GC space_overhead %d" (mem.B.arena / 1024) mem.B.base);
    let tcp = S.tcp stack in
    let net =
      { Tor.Io.connect_tls = connect_tls tcp;
        now = (fun () -> Ptime.to_float_s (Mirage_ptime.now ()));
        (* bound: the Tor client's sleeps, each bounded by its caller (tor/) *)
        sleep = (fun s -> Mirage_sleep.ns (Int64.of_float (s *. 1e9))) }
    in
    mem_line "boot";
    let* client = Tor.Client.create net in
    client_ref := Some client;
    mem_line "bootstrapped";
    (* bound: one hog for the VM's life (testing only), one sleep at a time *)
    Lwt.async (fun () -> B.Hog.run hog ~mem ~sleep:(fun s -> Mirage_sleep.ns (Duration.of_f s)));
    (* test hook: force a consensus refresh 25 s in, to measure its peak *)
    (* bound: once, at boot: the forced refresh (test hook) *)
    Lwt.async (fun () ->
        let* () = Mirage_sleep.ns (Duration.of_sec 25) in
        mem_line "pre-refresh";
        let* () = Tor.Client.refresh client in
        mem_line "refreshed";
        Lwt.return_unit);
    (* bound: one loop for the VM's life, one 15 s timer at a time *)
    Lwt.async (fun () ->
        let rec tick () =
          let* () = Mirage_sleep.ns (Duration.of_sec 15) in
          mem_line "tick";
          Log.info (fun m ->
              m "%s %s circuits=%d streams=%d tor=%s" (B.line mem) (B.Emergency.line em) (Tor.Client.n_circuits client)
                (Tor.Client.n_streams client) (match Tor.Client.ready client with Ok () -> "ready" | Error e -> e));
          tick ()
        in
        tick ());
    T.listen tcp ~port:Socks.port (fun flow ->
        let fid = !next_flow in
        incr next_flow;
        (* bound: see flows above; removed in the finaliser below *)
        Hashtbl.replace flows fid flow;
        Lwt.finalize (fun () ->
        let read () = let* r = T.read flow in match r with Ok (`Data b) -> Lwt.return_some b | _ -> Lwt.return_none in
        let write s = let* _ = T.write flow (Cstruct.of_string s) in Lwt.return_unit in
        Lwt.catch
          (fun () ->
            (* new connections refused while memory is critical, as Term.admit_syn does *)
            let* () =
              if B.check mem = B.Critical || B.Emergency.degraded em then Lwt.fail_with "memory is short" else Lwt.return_unit
            in
            let* auth, host, port, leftover = Socks.handshake ~read ~write in
            let* s = Tor.Client.connect client ~isolation:auth ~host ~port () in
            let* () = write Socks.reply_ok in
            let* () = if leftover <> "" then Tor.Circuit.write s leftover else Lwt.return_unit in
            let* () = splice mem flow s in
            mem_line "stream-done"; Lwt.return_unit)
          (fun e ->
            B.saw_exn e;
            Log.warn (fun m -> m "socks: %s" (Printexc.to_string e));
            let* () = write Socks.reply_fail in
            T.close flow)) (fun () -> Hashtbl.remove flows fid; Lwt.return_unit));
    Log.info (fun m -> m "SOCKS5 listening on :%d" Socks.port);
    (* bound: once: the main thread waits for good *)
    fst (Lwt.wait ())
end
