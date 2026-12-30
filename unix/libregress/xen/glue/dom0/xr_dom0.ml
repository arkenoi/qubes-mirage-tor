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
  mutable grants : bool; (* its rings' pages are ours to map *)
  mutable again : bool; (* it is closing, to connect again: its driver is loaded again *)
  mutable tx : (Io_page.t * (Nx.TX.Response.t, int) Ring.Rpc.Front.t) option; (* its transmit ring *)
  mutable port : int; (* its event channel *)
  mutable times : int; (* its frontend became Connected *)
}

let refs = ref 1000 (* grant references, each used once *)

(* A page the client grants us, or says it does *)
let share c page =
  incr refs;
  if c.grants then Hashtbl.replace Xg.Import.pages !refs page;
  !refs

(* What a client writes of its rings before it is Connected; they are new *)
let write_rings c =
  let ring () = Io_page.get 1 in
  let tx = ring () and rx = ring () in
  let init page idx_size name =
    Ring.Rpc.Front.init ~sring:(Ring.Rpc.of_buf ~buf:(Io_page.to_cstruct page) ~idx_size ~name)
  in
  let front = init tx Nx.TX.total_size "client TX" in
  ignore (init rx Nx.RX.total_size "client RX");
  c.tx <- Some (tx, front);
  c.port <- !refs + 1;
  List.iter
    (fun (k, v) -> St.write (c.cfront ^ "/" ^ k) v)
    [ ("tx-ring-ref", string_of_int (share c tx)); ("rx-ring-ref", string_of_int (share c rx)); ("event-channel", string_of_int c.port);
      ("request-rx-copy", "1"); ("feature-rx-notify", "1"); ("feature-sg", "1"); ("feature-gso-tcpv4", "1") ]

(* Linux's netfront (xen-netfront's netback_changed): connects once the
   backend waits for it, closes when the backend does. One whose driver is
   loaded again (after a kexec: xenbus_reset_state) asks for the close
   itself, waits for our end at each step, and begins again. *)
let connect_front c =
  write_rings c;
  c.times <- c.times + 1;
  St.write (c.cfront ^ "/state") connected

let rec answer_back c =
  match (state c.cback, state c.cfront) with
  | "2", "1" -> connect_front c
  | "6", "1" -> () (* one that starts waits for it to leave Closed *)
  | "5", ("1" | "2" | "3" | "4" | "5") -> St.write (c.cfront ^ "/state") closed
  | "6", ("2" | "3" | "4" | "5") -> St.write (c.cfront ^ "/state") closed; answer_back c (* our Closing missed *)
  | "6", "6" when c.again -> c.again <- false; St.write (c.cfront ^ "/state") initialising
  | _ -> ()

(* The toolstack attaches a client's vif [dev] to us, with the address [ip] *)
let attach_client ?(dev = 0) dom ip =
  let cfront = Printf.sprintf "/local/domain/%d/device/vif/%d" dom dev in
  let cback = Printf.sprintf "%sbackend/vif/%d/%d" St.home dom dev in
  let c = { dom; cfront; cback; runs = false; grants = true; again = false; tx = None; port = 0; times = 0 } in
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

(* Its driver is loaded again; while the vif is Closed or its last connection
   is being closed by us, it begins once it has seen our Closed *)
let reload_client c =
  c.again <- true;
  if state c.cfront = closed then answer_back c else St.write (c.cfront ^ "/state") closing

(* Windows' driver (xenvif's frontend.c). It goes from one state of its to the
   next in a loop, which ends at one state of ours and else waits for ours to
   change, for good if it never does: [`Prepare] until our InitWait
   (FrontendPrepare), [`Connect], its rings written, until our Connected
   (FrontendConnect), [`Close] until our Closed (FrontendClose). In [`Work] it
   looks at none of our states. *)
type windows = {
  c : client;
  late : bool; (* it looks some time after we have changed, so it can miss a state; else at once *)
  mutable step : [ `Prepare | `Connect | `Work | `Close | `Off ];
  mutable closes : int; (* so many times more it closes where it could connect *)
  mutable back : bool; (* it begins again once it has closed *)
}

let rec look w =
  let own s = if state w.c.cfront <> s then St.write (w.c.cfront ^ "/state") s in
  let go_on step = w.step <- step; look w in
  match (w.step, state w.c.cback) with
  | (`Work | `Off), _ -> ()
  | _, "" -> w.step <- `Off (* the vif is gone *)
  | _, "5" -> own closed
  | `Prepare, "2" when w.closes > 0 -> w.closes <- w.closes - 1; go_on `Close
  | `Prepare, "2" -> write_rings w.c; go_on `Connect
  | `Prepare, "6" -> if St.read_opt (w.c.cback ^ "/online") = Some "1" then own initialising else w.step <- `Off
  | `Connect, "2" -> own connected
  | `Connect, "4" -> w.step <- `Work
  | (`Prepare, "4" | `Close, ("2" | "4")) -> own closing
  | `Close, "6" -> if w.back then go_on `Prepare else w.step <- `Off
  | _ -> ()

let start_windows ~late ~closes c =
  let w = { c; late; step = `Prepare; closes; back = true } in
  let looks () = if late then Lwt.async (fun () -> Lwt.map (fun () -> look w) (Lwt.pause ())) else look w in
  St.changed := (fun path -> if path = c.cback ^ "/state" then looks ()) :: !St.changed;
  look w;
  w

let close_windows ~back w = w.step <- `Close; w.back <- back; look w

let event c = Xen_os.Activations.fire (Hashtbl.find Xen_os.Eventchn.ours (c.dom, c.port))

(* The client sends a frame, if not said otherwise an empty one of 60 bytes,
   of no protocol we know *)
let send_frame ?(frame = String.make 60 '\000') c =
  let _, front = Option.get c.tx in
  let open Ring.Rpc.Front in
  ack_responses front ignore;
  let page = Io_page.get 1 and size = String.length frame in
  Cstruct.blit_from_string frame 0 (Io_page.to_cstruct page) 0 size;
  let gref = Int32.of_int (share c page) in
  let slot = slot front (next_req_id front) in
  Nx.TX.Request.write { Nx.TX.Request.gref; offset = 0; flags = Nx.Flags.empty; id = 1; size; extras = [] } slot;
  ignore (push_requests_and_check_notify front);
  event c

(* The client writes that it has put more requests on its transmit ring than
   the ring has slots, and says so *)
let break_ring c =
  Cstruct.LE.set_uint32 (Io_page.to_cstruct (fst (Option.get c.tx))) 0 100_000l;
  event c

(* The toolstack asks for the end of the vif, as libxl does of a driver
   domain (libxl__initiate_device_generic_remove): it waits for our Closed,
   and then for us to remove our end's directory. *)
let take_away c =
  St.write (c.cback ^ "/online") "0";
  St.write (c.cback ^ "/state") closing

(* The client's domain is destroyed: its own directory is gone first *)
let destroy_client c =
  c.runs <- false;
  St.rm (Printf.sprintf "/local/domain/%d" c.dom);
  if state c.cback <> closed then take_away c

(* The toolstack takes the vif away: our end's directory, with the client's
   if it is the last there, and the client's own (its whole domain's, if
   [dies]) *)
let detach_client ?(dies = false) c =
  c.runs <- false;
  let dom = Filename.dirname c.cback in
  St.rm (if St.children dom = [ Filename.basename c.cback ] then dom else c.cback);
  St.rm (if dies then Printf.sprintf "/local/domain/%d" c.dom else c.cfront)
