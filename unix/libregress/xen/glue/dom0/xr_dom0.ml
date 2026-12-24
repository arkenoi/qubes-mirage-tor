(* dom0's toolstack and the netvm's end of our uplink's vif, as they are
   seen in xenstore (Xr_store). *)

module Nx = Mirage_net_xen
module Xg = Xen_os.Xen
module St = Xr_store

let us = 3 (* our domain, Xr_store.home's *)
let state path = Option.value ~default:"" (St.read_opt (path ^ "/state"))
let initialising = "1" and init_wait = "2" and connected = "4" and closing = "5" and closed = "6"

(* ---------- the uplink: a vif of ours, in the netvm [netvm] ---------- *)

type uplink = {
  netvm : int;
  front : string;
  back : string;
  mutable gso : bool; (* the netvm takes aggregated frames *)
  mutable answers : bool; (* its backend runs, and answers the frontend's states *)
  mutable connects : int; (* times it became Connected *)
  mutable conf : Nx.S.frontend_configuration option; (* the frontend's, at the last *)
}

let read path = match St.read_opt path with Some v -> v | None -> failwith ("Xr_dom0: no " ^ path)

(* Linux's netback, when the state of its frontend changes (xen-netback's
   frontend_changed): Connected once the frontend is, the rings mapped from
   then on; it goes along when the frontend closes, and unmaps them *)
let answer u =
  match state u.front with
  | "4" when state u.back <> connected ->
      if state u.back <> init_wait then St.write (u.back ^ "/state") init_wait;
      let number k = Int32.of_string (read (u.front ^ "/" ^ k)) in
      u.conf <-
        Some
          { Nx.S.tx_ring_ref = number "tx-ring-ref"; rx_ring_ref = number "rx-ring-ref";
            event_channel = read (u.front ^ "/event-channel"); feature_requests = Nx.Features.supported };
      u.connects <- u.connects + 1;
      St.write (u.back ^ "/state") connected
  | "5" when state u.back <> closing -> St.write (u.back ^ "/state") closing
  | "6" when state u.back <> closed ->
      Option.iter
        (fun c -> Xg.Export.unmap (Int32.to_int c.Nx.S.tx_ring_ref); Xg.Export.unmap (Int32.to_int c.Nx.S.rx_ring_ref))
        u.conf;
      St.write (u.back ^ "/state") closed
  | _ -> ()

(* The toolstack attaches the vif [dev] to [netvm]: both directories, both
   ends Initialising. The netvm's backend does nothing yet. *)
let attach ?(dev = 0) ?(gso = false) netvm =
  let front = Printf.sprintf "%sdevice/vif/%d" St.home dev in
  let back = Printf.sprintf "/local/domain/%d/backend/vif/%d/%d" netvm us dev in
  let u = { netvm; front; back; gso; answers = false; connects = 0; conf = None } in
  if St.read_opt "domid" = None then St.write "domid" (string_of_int us);
  List.iter
    (fun (k, v) -> St.write (back ^ "/" ^ k) v)
    [ ("frontend", front); ("frontend-id", string_of_int us); ("online", "1"); ("handle", string_of_int dev); ("state", initialising) ];
  List.iter
    (fun (k, v) -> St.write (front ^ "/" ^ k) v)
    [ ("mac", "00:16:3e:00:00:01"); ("backend-id", string_of_int netvm); ("handle", string_of_int dev);
      ("state", initialising); ("backend", back) ];
  St.changed := (fun path -> if u.answers && path = front ^ "/state" then answer u) :: !St.changed;
  u

(* The netvm's backend starts (its probe): what it can do, then InitWait *)
let start u =
  u.answers <- true;
  List.iter
    (fun (k, v) -> St.write (u.back ^ "/" ^ k) (if v then "1" else "0"))
    [ ("feature-sg", true); ("feature-gso-tcpv4", u.gso); ("feature-rx-copy", true); ("feature-rx-flip", false) ];
  St.write (u.back ^ "/state") init_wait;
  answer u

(* The netvm is gone, its pages with it; the vif stays, naming it *)
let netvm_gone u =
  u.answers <- false;
  Xg.Export.unmap_all ();
  St.rm (Printf.sprintf "/local/domain/%d" u.netvm)

(* The toolstack takes the vif away *)
let detach u =
  u.answers <- false;
  St.rm u.back;
  St.rm u.front
