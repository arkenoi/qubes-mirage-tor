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

(* ---------- a client qube: a vif of its, our end the backend ---------- *)

type client = {
  dom : int;
  cfront : string;
  cback : string;
  mutable runs : bool; (* its driver runs, and answers the backend's states *)
  mutable rings : (Io_page.t * Io_page.t) option; (* its transmit and its receive ring *)
  mutable port : int; (* its event channel *)
  mutable times : int; (* its frontend became Connected *)
}

let refs = ref 1000 (* grant references, each used once *)

(* A page the client grants us *)
let share page =
  incr refs;
  Hashtbl.replace Xg.Import.pages !refs page;
  !refs

(* Linux's netfront (xen-netfront's netback_changed): connects once the
   backend waits for it, closes when the backend does *)
let connect_front c =
  let ring () = Io_page.get 1 in
  let tx = ring () and rx = ring () in
  let init page idx_size name =
    ignore (Ring.Rpc.Front.init ~sring:(Ring.Rpc.of_buf ~buf:(Io_page.to_cstruct page) ~idx_size ~name))
  in
  init tx Nx.TX.total_size "client TX";
  init rx Nx.RX.total_size "client RX";
  c.rings <- Some (tx, rx);
  c.port <- !refs + 1;
  List.iter
    (fun (k, v) -> St.write (c.cfront ^ "/" ^ k) v)
    [ ("tx-ring-ref", string_of_int (share tx)); ("rx-ring-ref", string_of_int (share rx)); ("event-channel", string_of_int c.port);
      ("request-rx-copy", "1"); ("feature-rx-notify", "1"); ("feature-sg", "1"); ("feature-gso-tcpv4", "1") ];
  c.times <- c.times + 1;
  St.write (c.cfront ^ "/state") connected

let answer_back c =
  match (state c.cback, state c.cfront) with
  | "2", "1" -> connect_front c
  | ("5" | "6"), ("1" | "2" | "3" | "4" | "5") -> St.write (c.cfront ^ "/state") closed
  | _ -> ()

(* The toolstack attaches a client's vif [dev] to us, with the address [ip] *)
let attach_client ?(dev = 0) dom ip =
  let cfront = Printf.sprintf "/local/domain/%d/device/vif/%d" dom dev in
  let cback = Printf.sprintf "%sbackend/vif/%d/%d" St.home dom dev in
  let c = { dom; cfront; cback; runs = false; rings = None; port = 0; times = 0 } in
  List.iter
    (fun (k, v) -> St.write (cfront ^ "/" ^ k) v)
    [ ("mac", "00:16:3e:5e:6c:01"); ("backend-id", string_of_int us); ("handle", string_of_int dev);
      ("state", initialising); ("backend", cback) ];
  List.iter
    (fun (k, v) -> St.write (cback ^ "/" ^ k) v)
    [ ("frontend", cfront); ("frontend-id", string_of_int dom); ("online", "1"); ("handle", string_of_int dev);
      ("state", initialising); ("ip", ip) ];
  St.changed := (fun path -> if c.runs && path = c.cback ^ "/state" then answer_back c) :: !St.changed;
  c

(* The client's driver starts *)
let start_client c = c.runs <- true; answer_back c

(* The toolstack takes the vif away: our end's directory, with the client's
   if it is the last there, and the client's own (its whole domain's, if
   [dies]) *)
let detach_client ?(dies = false) c =
  c.runs <- false;
  let dom = Filename.dirname c.cback in
  St.rm (if St.children dom = [ Filename.basename c.cback ] then dom else c.cback);
  St.rm (if dies then Printf.sprintf "/local/domain/%d" c.dom else c.cfront)
