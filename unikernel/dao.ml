(* Adapted from qubes-mirage-firewall dao.ml (BSD-2): firewall-rule parsing removed. *)
(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See LICENSE.qubes-mirage-firewall.md. *)

open Lwt.Infix
open Qubes

let src = Logs.Src.create "dao" ~doc:"QubesDB data access"

module Log = (val Logs.src_log src : Logs.LOG)

module ClientVif = struct
  type t = { domid : int; device_id : int }

  let pp f { domid; device_id } =
    Fmt.pf f "{domid=%d;device_id=%d}" domid device_id

  let compare = compare
end

module VifMap = struct
  include Map.Make (ClientVif)

  let rec of_list = function
    | [] -> empty
    | (k, v) :: rest -> add k v (of_list rest)

  let find key t = try Some (find key t) with Not_found -> None
end

(* Nothing is in a directory that is not there: dom0 can take a client's
   away between two of our reads. *)
let directory ~handle dir =
  Lwt.catch
    (fun () ->
      Xen_os.Xs.directory handle dir >|= function
      | [ "" ] -> [] (* XenStore client bug *)
      | items -> items)
    (function Xs_protocol.Enoent _ -> Lwt.return [] | ex -> Lwt.fail ex)

(* The vifs of one client that have an address. Fails if xenstore does not
   say which these are. *)
let vifs client domid =
  let open Lwt.Syntax in
  match int_of_string_opt domid with
  | None ->
      Log.err (fun f -> f "Invalid domid %S" domid);
      Lwt.return []
  | Some domid ->
      let path = Fmt.str "backend/vif/%d" domid in
      let vifs_of_domain handle =
        let* devices = directory ~handle path in
        let ip_of_vif device_id =
          match int_of_string_opt device_id with
          | None ->
              Log.err (fun f ->
                  f "Invalid device ID %S for domid %d" device_id domid);
              Lwt.return_none
          | Some device_id -> (
              let vif = { ClientVif.domid; device_id } in
              let get_client_ip () =
                let* str =
                  Xen_os.Xs.read handle (Fmt.str "%s/%d/ip" path device_id)
                in
                (* bound: the words of one xenstore value written by dom0's toolstack (trusted); transient *)
                let client_ip = List.hd (String.split_on_char ' ' str) in
                (* NOTE(dinosaure): it's safe to use [List.hd] here,
               [String.split_on_char] can not return an empty list. *)
                Lwt.return_some (vif, Ipaddr.V4.of_string_exn client_ip)
              in
              Lwt.catch get_client_ip @@ function
              | Xs_protocol.Enoent _ -> Lwt.return_none
              | Ipaddr.Parse_error (msg, client_ip) ->
                  Log.err (fun f ->
                      f "Error parsing IP address of %a from %s: %s"
                        ClientVif.pp vif client_ip msg);
                  Lwt.return_none
              | exn -> Lwt.fail exn)
        in
        (* bound: one read per vif listed in xenstore (dom0's, trusted); transient *)
        Lwt_list.filter_map_p ip_of_vif devices
      in
      Xen_os.Xs.immediate client vifs_of_domain

(* [fn ~unsure vifs] is told of every client vif there is, each time
   something changes; [unsure domid]: xenstore answered with an error about
   that client, so what it has is not known. Never ends, but by a cancel: an
   error, of a client's or of the watch itself, is logged, and all of them
   are looked at again after a pause, by a new watch: 1 s, twice as long
   each time up to 30 s, 1 s again once a watch is there and all answers
   were good. *)
let watch_clients fn =
  let backend_vifs = "backend/vif" in
  let pause = ref 1 in
  let look xs ~watched handle =
    directory ~handle backend_vifs >>= fun domids ->
    (* bound: one listing per client in xenstore (dom0's, trusted); transient *)
    Lwt_list.map_p
      (fun domid ->
        Lwt.catch
          (fun () -> vifs xs domid >|= fun l -> Ok l)
          (function Lwt.Canceled -> Lwt.fail Lwt.Canceled | ex -> Lwt.return (Error (int_of_string_opt domid, ex))))
      domids
    >>= fun answers ->
    let known = List.concat_map (function Ok l -> l | Error _ -> []) answers in
    let failed = List.filter_map (function Ok _ -> None | Error e -> Some e) answers in
    fn ~unsure:(fun domid -> List.mem_assoc (Some domid) failed) (VifMap.of_list known) >>= fun () ->
    match failed with
    | [] ->
        if !watched then pause := 1;
        watched := true;
        Lwt.fail Xs_protocol.Eagain (* wait for the next change; the watch, once made, says one at once *)
    | (_, ex) :: _ -> Lwt.fail ex
  in
  let rec watch () =
    Log.info (fun f -> f "Watching %s" backend_vifs);
    Lwt.catch
      (fun () ->
        Xen_os.Xs.make () >>= fun xs ->
        Xen_os.Xs.wait xs (look xs ~watched:(ref false)))
      (function
        | Lwt.Canceled -> Lwt.fail Lwt.Canceled
        | ex ->
            let wait = !pause in
            pause := min 30 (2 * wait);
            Log.err (fun f ->
                f "xenstore does not say which clients there are (%s): asking again in %d s"
                  (Printexc.to_string ex) wait);
            (* bound: one sleeper, the next watch is made after it *)
            Mirage_sleep.ns (Duration.of_sec wait) >>= watch)
  in
  watch ()

(* Our part in a vif's removal, once its state is Closed and dom0 has asked
   for that or the client's own directory is gone: libxl waits, up to 10 s,
   for the driver domain to remove its directory. [Ok true] if it is not
   Closed: another vif, which dom0 has made there since, or the same one, if
   xenstore refused our Closed; that is written when it is served again. An
   error if xenstore refused a step of the removal: nothing is done then. *)
let finish_removal { ClientVif.domid; device_id } =
  let path = Fmt.str "backend/vif/%d/%d" domid device_id in
  Lwt.catch
    (fun () ->
      Xen_os.Xs.make () >>= fun xs ->
      Xen_os.Xs.transaction xs (fun handle ->
          (* does not fail: xenstored would keep the transaction *)
          Lwt.catch
            (fun () ->
              Xen_os.Xs.read handle (path ^ "/state") >>= fun state ->
              if Xen_os.Device_state.(of_string state = Closed) then
                Xen_os.Xs.rm handle path >|= fun () -> Ok false
              else Lwt.return_ok true)
            (function Xs_protocol.Enoent _ -> Lwt.return_ok false | ex -> Lwt.return_error ex)))
    Lwt.return_error

type network_config = {
  from_cmdline : bool;
      (* Specify if we have network configuration from command line or from qubesDB*)
  netvm_ip : Ipaddr.V4.t; (* The IP address of NetVM (our gateway) *)
  our_ip : Ipaddr.V4.t; (* The IP address of our interface to NetVM *)
  dns : Ipaddr.V4.t;
  dns2 : Ipaddr.V4.t;
}

exception Missing_key of string

let try_read_network_config db =
  let get name =
    match DB.KeyMap.find_opt name db with
    | None -> raise (Missing_key name)
    | Some value -> Ipaddr.V4.of_string_exn value
  in
  let our_ip = get "/qubes-ip" in
  (* - IP address for this VM (only when VM has netvm set) *)
  let netvm_ip = get "/qubes-gateway" in
  (* - default gateway IP (only when VM has netvm set); VM should add host route to this address directly via eth0 (or whatever default interface name is) *)
  let dns = get "/qubes-primary-dns" in
  let dns2 = get "/qubes-secondary-dns" in
  { from_cmdline = false; netvm_ip; our_ip; dns; dns2 }

let read_network_config qubesDB =
  let rec aux bindings =
    try Lwt.return (try_read_network_config bindings)
    with Missing_key key ->
      Log.warn (fun f ->
          f "QubesDB key %S not (yet) present; waiting for QubesDB to change..."
            key);
      DB.after qubesDB bindings >>= aux
  in
  aux (DB.bindings qubesDB)

let print_network_config config =
  Log.info (fun f ->
      f
        "@[<v2>Current network configuration (QubesDB or command line):@,\
         NetVM IP on uplink network: %a@,\
         Our IP on client networks:  %a@,\
         DNS primary resolver:       %a@,\
         DNS secondary resolver:     %a@]"
        Ipaddr.V4.pp config.netvm_ip Ipaddr.V4.pp config.our_ip Ipaddr.V4.pp
        config.dns Ipaddr.V4.pp config.dns2)

let set_iptables_error db = Qubes.DB.write db "/qubes-iptables-error"
