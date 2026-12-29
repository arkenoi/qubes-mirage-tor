(* qtb.SocksMux on stdin and stdout, as the unikernel serves it, on a mock
   Tor network whose exits open real TCP connections: for tests with the
   real other side (qtb-socks, Tor Browser). See ../muxtest.py.

     muxd [HOST:PORT]    exits connect there, whatever they are asked for;
                         without it to that port on 127.0.0.1

   No anonymity, no Tor: every "relay" is in this process. *)

open Lwt.Syntax
module T = Tor
module R = T.Cell.Relay

(* ---- the exits ---- *)

type down = { fd : Lwt_unix.file_descr; mutable package : int; mutable deliver : int; mutable wake : unit Lwt_condition.t; up : string option Lwt_stream.t; push : string option option -> unit }
type side = { mutable cpackage : int; mutable cdeliver : int; cwake : unit Lwt_condition.t; streams : (int, down) Hashtbl.t }

let exit_sim ~target (r : Mock.relay) =
  let sides : (int32, side) Hashtbl.t = Hashtbl.create 16 in
  let side id =
    match Hashtbl.find_opt sides id with
    | Some s -> s
    | None ->
        let s = { cpackage = 1000; cdeliver = 0; cwake = Lwt_condition.create (); streams = Hashtbl.create 16 } in
        Hashtbl.replace sides id s;
        s
  in
  let begin_ id c ~hop sid data =
    let s = side id in
    let send rcmd data = Mock.reply r id c ~hop { R.rcmd; stream = sid; data } in
    let hostport = List.hd (String.split_on_char '\000' data) in
    let i = String.rindex hostport ':' in
    let addr =
      match target with
      | Some a -> a
      | None -> Unix.ADDR_INET (Unix.inet_addr_loopback, int_of_string (String.sub hostport (i + 1) (String.length hostport - i - 1)))
    in
    Lwt.async (fun () ->
        let fd = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
        let* ok = Lwt.catch (fun () -> let* () = Lwt_unix.connect fd addr in Lwt.return_true) (fun _ -> Lwt.return_false) in
        if not ok then (send R.end_ "\003"; Lwt_unix.close fd)
        else begin
          let up, push = Lwt_stream.create () in
          let d = { fd; package = 500; deliver = 0; wake = Lwt_condition.create (); up; push } in
          Hashtbl.replace s.streams sid d;
          send R.connected "";
          let live () = Hashtbl.mem s.streams sid in
          let over () = Hashtbl.remove s.streams sid; Lwt_condition.broadcast d.wake () in
          let rec to_client () =
            if not (live ()) then Lwt.return_unit
            else if d.package = 0 then let* () = Lwt_condition.wait d.wake in to_client ()
            else if s.cpackage = 0 then let* () = Lwt.pick [ Lwt_condition.wait s.cwake; Lwt_condition.wait d.wake ] in to_client ()
            else begin
              d.package <- d.package - 1;
              s.cpackage <- s.cpackage - 1;
              let b = Bytes.create R.max_data in
              let* n = Lwt.pick [ Lwt.catch (fun () -> Lwt_unix.read fd b 0 R.max_data) (fun _ -> Lwt.return 0); (let rec w () = let* () = Lwt_condition.wait d.wake in if live () then w () else Lwt.return 0 in w ()) ] in
              if n = 0 then begin
                s.cpackage <- s.cpackage + 1;
                if live () then (over (); send R.end_ "\006");
                Lwt.return_unit
              end
              else if live () then (send R.data (Bytes.sub_string b 0 n); to_client ())
              else Lwt.return_unit
            end
          in
          let rec to_server () =
            let* m = Lwt_stream.get up in
            match m with
            | Some (Some data) ->
                let b = Bytes.unsafe_of_string data in
                let rec all o = if o = Bytes.length b then Lwt.return_unit else let* n = Lwt_unix.write fd b o (Bytes.length b - o) in all (o + n) in
                let* () = Lwt.catch (fun () -> all 0) (fun _ -> Lwt.return_unit) in
                d.deliver <- d.deliver + 1;
                if d.deliver mod 50 = 0 && live () then send R.sendme "";
                to_server ()
            | _ -> Lwt.return_unit
          in
          let* () = Lwt.join [ to_client (); (let* () = to_server () in over (); Lwt.return_unit) ] in
          push None;
          Lwt_unix.close fd
        end)
  in
  r.exit <-
    Some
      (fun id c ~hop ~digest (m : R.msg) ->
        let s = side id in
        if m.rcmd = R.begin_ then begin_ id c ~hop m.stream m.data
        else if m.rcmd = R.sendme && m.stream = 0 then (s.cpackage <- s.cpackage + 100; Lwt_condition.broadcast s.cwake ())
        else begin
          if m.rcmd = R.data then begin
            s.cdeliver <- s.cdeliver + 1;
            if s.cdeliver mod 100 = 0 then Mock.reply r id c ~hop { R.rcmd = R.sendme; stream = 0; data = "\001" ^ T.Wire.be16 20 ^ digest }
          end;
          match Hashtbl.find_opt s.streams m.stream with
          | None -> ()
          | Some d ->
              if m.rcmd = R.data then d.push (Some (Some m.data))
              else if m.rcmd = R.sendme then (d.package <- d.package + 50; Lwt_condition.broadcast d.wake ())
              else if m.rcmd = R.end_ then d.push (Some None)
        end)

(* ---- the call ---- *)

let () =
  let target =
    match Sys.argv with
    | [| _; a |] ->
        let i = String.rindex a ':' in
        Some (Unix.ADDR_INET (Unix.inet_addr_of_string (String.sub a 0 i), int_of_string (String.sub a (i + 1) (String.length a - i - 1))))
    | _ -> None
  in
  Lwt.async_exception_hook := (fun e -> Printf.eprintf "muxd: async exception: %s\n%!" (Printexc.to_string e));
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  Logs.set_reporter (Logs.format_reporter ~app:Format.err_formatter ~dst:Format.err_formatter ());
  Logs.set_level (Some (if Sys.getenv_opt "MUXD_VERBOSE" = None then Logs.Warning else Logs.Info));
  let flow, r = Mock.mk_link () in
  exit_sim ~target r;
  let tor = Compat.mk_client ~chan:(Compat.mk_chan flow) () in
  let ctx = Term.make_ctx ~gw:(Ipaddr.V4.of_string_exn "10.137.0.99") ~tor:(Lwt.return tor) ~now:Mock.now ~sleep:Mock.sleep () in
  let buf = Bytes.create 65536 in
  let read () =
    let* n = Lwt_unix.read Lwt_unix.stdin buf 0 (Bytes.length buf) in
    let s = Bytes.sub_string buf 0 n in
    let has sub = let l = String.length sub in let rec go i = i + l <= n && (String.sub s i l = sub || go (i + 1)) in go 0 in
    Logs.info (fun f -> if has "SIGNAL NEWNYM" then f "SIGNAL NEWNYM");
    if n = 0 then Lwt.return_none else Lwt.return_some s
  in
  let write s =
    let b = Bytes.unsafe_of_string s in
    let rec all o = if o = Bytes.length b then Lwt.return_unit else let* n = Lwt_unix.write Lwt_unix.stdout b o (Bytes.length b - o) in all (o + n) in
    all 0
  in
  match Lwt_main.run (Term.serve_call ctx ~qube:(Option.value ~default:"test" (Sys.getenv_opt "QREXEC_REMOTE_DOMAIN")) ~read ~write) with
  | Ok () -> ()
  | Error why -> prerr_endline ("muxd: " ^ why); exit 2
