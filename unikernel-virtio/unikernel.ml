(* Tor client + SOCKS5 inside a solo5 unikernel (test target). *)
open Lwt.Syntax

let src = Logs.Src.create "tor-socks" ~doc:"Tor SOCKS unikernel"

module Log = (val Logs.src_log src : Logs.LOG)

(* the readers the Xen unikernel gets from its patched mirage-xen
   (patches/mirage-xen-9.0.1.patch): memstat_stubs.c here, the same C *)
external footprint_words : unit -> int = "mirage_memory_get_footprint_words" [@@noalloc]
external pool_words : unit -> int = "mirage_memory_get_pool_words" [@@noalloc]
external pool_max_words : unit -> int = "mirage_memory_get_pool_max_words" [@@noalloc]

module Main (N : Mirage_net.S) (S : Tcpip.Stack.V4V6) = struct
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
         ~pools:(fun () -> (words (pool_words ()), words (pool_max_words ())))
         ~footprint:(fun () -> (words (footprint_words ()), words (Solo5_os.Memory.quick_stat ()).live_words))
         ())

  (* Gc.compact only as the Xen unikernel has it: Membudget's insurance
     compaction, its credit paid back (alone, on OCaml 5.3/solo5 one call
     made the heap grow with every byte forwarded until the VM ran out of
     memory: measured). *)
  let mem_line label =
    let st = Gc.quick_stat () in
    let mb w = float_of_int (w * 8) /. 1048576. in
    let arena = mb (Solo5_os.Memory.quick_stat ()).heap_words in
    Log.info (fun m -> m "[mem] %s: heap=%.1fMB top_heap=%.1fMB arena=%.1fMB free=%.0f%%" label (mb st.heap_words)
                 (mb st.top_heap_words) arena (free_pct ()))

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
      (fun () -> Lwt.catch (fun () -> Lwt.join [ up; down ]) (fun _ -> Lwt.join [ Tor.Circuit.close s; T.close flow ]))
      (fun () -> Tor.Circuit.finish s)

  let start net stack =
    let mem = Lazy.force budget in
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
    (* the budget every second; the insurance compaction looked at every
       10 s, never while the client is busy or before it is up *)
    (* dom0's notices as the Xen unikernel decides them (no dom0 here: logged) *)
    let alert = B.Alert.create () in
    B.oom_hook := (fun () -> alert.B.Alert.oom <- true);
    let mono () = Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9 in
    let tell n = Log.warn (fun m -> m "memory notice (dom0 would be told): %s" (B.Alert.service n)) in
    let insure () =
      let busy = match !client_ref with Some c -> Tor.Client.busy c | None -> true in
      if B.Insurance.due mem ~busy then begin
        let kept = Option.value ~default:0 (B.kept_pools mem) in
        let r = B.compact mem in
        Log.info (fun m ->
            m "memory: compaction (kept pools %d KB): heap %d -> %d KB, arena in use %d -> %d KB, pause %.0f ms, credit paid back with %d blocks"
              (kept / 1024) (r.B.heap_before / 1024) (r.heap_after / 1024) (r.used_before / 1024) (r.used_after / 1024) (r.pause *. 1000.) r.paid);
        Option.iter tell (B.Alert.reclaimed alert ~now:(mono ()) ~before:r.used_before ~after:r.used_after ~peak:mem.B.peak)
      end
    in
    Lwt.async (fun () ->
        let rec go k =
          let* () = Mirage_sleep.ns (Duration.of_sec 1) in
          ignore (B.check mem);
          let percent = int_of_float (100. *. B.fraction mem) in
          Option.iter tell (B.Alert.look alert ~now:(mono ()) ~level:mem.B.level ~percent ~gate_dropped:0);
          if k mod 10 = 9 then insure ();
          go (k + 1)
        in
        go 0);
    (* the [net] line (Netstat), the one link only: SOCKS clients come over it too *)
    let count () =
      let s = N.get_stats_counters net in
      Netstat.of_driver ~rx_pkts:s.Mirage_net.rx_pkts ~rx_bytes:s.rx_bytes ~tx_pkts:s.tx_pkts ~tx_bytes:s.tx_bytes
    in
    let none = Netstat.zero () in
    Lwt.async (fun () ->
        let rec go t0 c0 =
          let* () = Mirage_sleep.ns (Duration.of_sec 60) in
          let t = Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9 and c = count () in
          Log.info (fun m -> m "%s" (Netstat.line ~secs:(t -. t0) ~uplink:(c0, c) ~clients:(none, none)));
          go t c
        in
        go (Int64.to_float (Mirage_mtime.elapsed_ns ()) /. 1e9) (count ()));
    Log.info (fun m -> m "memory: arena %d KB, GC space_overhead %d" (mem.B.arena / 1024) mem.B.base);
    let tcp = S.tcp stack in
    let net =
      { Tor.Io.connect_tls = connect_tls tcp;
        now = (fun () -> Ptime.to_float_s (Mirage_ptime.now ()));
        sleep = (fun s -> Mirage_sleep.ns (Int64.of_float (s *. 1e9))) }
    in
    mem_line "boot";
    let* client = Tor.Client.create net in
    client_ref := Some client;
    (* as the Xen unikernel: the janitor and the refresher (the hourly
       consensus refresh is the peak measured here) *)
    Lwt.async (fun () -> Tor.Client.janitor client);
    Lwt.async (fun () -> Tor.Client.refresher client);
    mem_line "bootstrapped";
    (* test hook: force a consensus refresh 25 s in, to measure its peak *)
    Lwt.async (fun () ->
        let* () = Mirage_sleep.ns (Duration.of_sec 25) in
        mem_line "pre-refresh";
        let* () = Tor.Client.refresh client in
        mem_line "refreshed";
        Lwt.return_unit);
    Lwt.async (fun () ->
        let rec tick () = let* () = Mirage_sleep.ns (Duration.of_sec 15) in mem_line "tick"; Log.info (fun m -> m "%s" (B.line mem)); tick () in tick ());
    T.listen tcp ~port:Socks.port (fun flow ->
        let read () = let* r = T.read flow in match r with Ok (`Data b) -> Lwt.return_some b | _ -> Lwt.return_none in
        let write s = let* _ = T.write flow (Cstruct.of_string s) in Lwt.return_unit in
        Lwt.catch
          (fun () ->
            (* new connections refused while memory is critical, as Term.admit_syn does *)
            let* () = if B.check mem = B.Critical then Lwt.fail_with "memory is short" else Lwt.return_unit in
            let* auth, host, port, leftover = Socks.handshake ~read ~write in
            let* s = Tor.Client.connect client ~isolation:auth ~host ~port () in
            let* () = write Socks.reply_ok in
            let* () = if leftover <> "" then Tor.Circuit.write s leftover else Lwt.return_unit in
            let* () = splice mem flow s in
            mem_line "stream-done"; Lwt.return_unit)
          (fun e ->
            Log.warn (fun m -> m "socks: %s" (Printexc.to_string e));
            let* () = write Socks.reply_fail in
            T.close flow));
    Log.info (fun m -> m "SOCKS5 listening on :%d" Socks.port);
    fst (Lwt.wait ())
end
