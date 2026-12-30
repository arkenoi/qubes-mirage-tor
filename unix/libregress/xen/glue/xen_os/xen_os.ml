(* Xen_os for the library checks: no Xen. Every resource netif takes is
   counted, so a check can see what a device still holds. *)

module Eventchn = struct
  type handle = unit
  type t = int

  let next = ref 10
  let bound : (int, unit) Hashtbl.t = Hashtbl.create 8
  let notified = ref 0
  let notified_unbound = ref 0
  let init () = ()
  let to_int t = t
  let of_int t = t

  let fresh () =
    let p = !next in
    incr next;
    Hashtbl.replace bound p ();
    p

  (* our end of the channel (domain, port there), so that the peer played
     here can send an event on it *)
  let ours : (int * int, int) Hashtbl.t = Hashtbl.create 8
  let bind_interdomain () domid remote = let p = fresh () in Hashtbl.replace ours (domid, remote) p; p
  let bind_unbound_port () _domid = fresh ()
  let unbind () t = Hashtbl.remove bound t
  let unmask () _ = ()
  let notify () t = incr notified; if not (Hashtbl.mem bound t) then incr notified_unbound
  let is_valid t = Hashtbl.mem bound t
end

module Activations = struct
  type event = int

  let program_start = min_int

  type port = { mutable counter : event; c : unit Lwt_condition.t }

  let ports : (int, port) Hashtbl.t = Hashtbl.create 8

  let port p =
    match Hashtbl.find_opt ports p with
    | Some x -> x
    | None ->
        let x = { counter = program_start; c = Lwt_condition.create () } in
        Hashtbl.replace ports p x;
        x

  (* as mirage-xen's: resolves once an event newer than [ev] came *)
  let after evtchn ev =
    let p = port evtchn in
    let rec loop () = if p.counter <= ev then Lwt.bind (Lwt_condition.wait p.c) loop else Lwt.return p.counter in
    loop ()

  (* the checks' side: an event on [evtchn] *)
  let fire evtchn =
    let p = port evtchn in
    p.counter <- p.counter + 1;
    Lwt_condition.broadcast p.c ()
end

module Device_state = struct
  type state = Unknown | Initialising | InitWait | Initialised | Connected | Closing | Closed | Reconfiguring | Reconfigured

  let of_string = function
    | "1" -> Initialising
    | "2" -> InitWait
    | "3" -> Initialised
    | "4" -> Connected
    | "5" -> Closing
    | "6" -> Closed
    | "7" -> Reconfiguring
    | "8" -> Reconfigured
    | _ -> Unknown

  let to_string = function
    | Unknown -> "0"
    | Initialising -> "1"
    | InitWait -> "2"
    | Initialised -> "3"
    | Connected -> "4"
    | Closing -> "5"
    | Closed -> "6"
    | Reconfiguring -> "7"
    | Reconfigured -> "8"

  let prettyprint = to_string
end

module Xen = struct
  module Gntref = struct
    type t = int

    let to_int32 = Int32.of_int
    let of_int32 = Int32.to_int
    let to_string = string_of_int
    let pp f t = Format.fprintf f "%d" t
  end

  module Export = struct
    (* a table of [size] references; [granted] the ones a page is shared
       through, with the page; [busy] the ones the peer still maps
       (end_access waits) *)
    let free : int Queue.t = Queue.create ()
    let granted : (int, Io_page.t) Hashtbl.t = Hashtbl.create 64
    let busy : (int, unit) Hashtbl.t = Hashtbl.create 8
    let n_granted = ref 0 and n_ended = ref 0

    let reset ~size =
      Queue.clear free;
      Hashtbl.reset granted;
      Hashtbl.reset busy;
      for i = 8 to 8 + size - 1 do Queue.push i free done

    let () = reset ~size:2040
    let num_free_grants () = Queue.length free
    let put r = Queue.push r free
    let get_nonblock () = Queue.take_opt free

    (* as the patched mirage-xen: never waits *)
    let get () = match get_nonblock () with Some r -> Lwt.return r | None -> Lwt.fail (Failure "Grant table full")

    let grant_access ~domid:_ ~writable:_ r (page : Io_page.t) =
      if Hashtbl.mem granted r then invalid_arg "grant_access: already granted";
      Hashtbl.replace granted r page;
      incr n_granted

    let try_end_access ~release_ref r =
      if Hashtbl.mem busy r then Error `Busy
      else begin
        if Hashtbl.mem granted r then begin
          Hashtbl.remove granted r;
          incr n_ended
        end;
        if release_ref then put r;
        Ok ()
      end

    (* the peer stops mapping [r], or every page *)
    let unmapped = Lwt_condition.create ()
    let unmap r = Hashtbl.remove busy r; Lwt_condition.broadcast unmapped ()
    let unmap_all () = Hashtbl.reset busy; Lwt_condition.broadcast unmapped ()

    (* the real one retries every 10 s while the peer maps the page; here
       it tries again when the peer unmaps something *)
    let rec end_access ~release_ref r =
      match try_end_access ~release_ref r with
      | Ok () -> Lwt.return_unit
      | Error `Busy -> Lwt.bind (Lwt_condition.wait unmapped) (fun () -> end_access ~release_ref r)
  end

  module Import = struct
    type t = { domid : int; ref : Gntref.t }

    (* the peer's pages, by grant reference *)
    let pages : (int, Io_page.t) Hashtbl.t = Hashtbl.create 8
    let mapped = ref 0

    (* A page of the peer's that is unmapped again cannot be read or written
       (the check dies of it), by the peer played here neither, whose page
       it is. Kept: its memory is not to be freed so. *)
    external page_mapped : Io_page.t -> bool -> unit = "xr_page_mapped"
    let unmapped : Io_page.t list ref = ref []

    module Local_mapping = struct
      type t = Io_page.t

      let to_buf t = t
      let unmap_exn t = decr mapped; unmapped := t :: !unmapped; page_mapped t false
    end

    let map_exn g ~writable:_ =
      match Hashtbl.find_opt pages g.ref with
      | Some p -> incr mapped; page_mapped p true; p
      | None -> failwith (Printf.sprintf "map_exn: no page for grant %d" g.ref)

    (* as the real ones: a range that leaves its page is an error *)
    let in_page off len = off >= 0 && len >= 0 && off + len <= Io_page.page_size

    let copy_from ~domid:_ ~gref ~src_off ~dst ~dst_off ~len =
      match Hashtbl.find_opt pages gref with
      | Some _ when not (in_page src_off len) -> Error (`Msg "past the page")
      | Some p ->
          Cstruct.blit (Io_page.to_cstruct p) src_off (Io_page.to_cstruct dst) dst_off len;
          Ok ()
      | None -> Error (`Msg "no page")

    let copy_to ~src ~src_off ~domid:_ ~gref ~dst_off ~len =
      match Hashtbl.find_opt pages gref with
      | Some _ when not (in_page dst_off len) -> Error (`Msg "past the page")
      | Some p ->
          Cstruct.blit (Io_page.to_cstruct src) src_off (Io_page.to_cstruct p) dst_off len;
          Ok ()
      | None -> Error (`Msg "no page")
  end
end

(* the client the libraries are given, over a xenstored in memory; empty
   until a check writes into it *)
module Xs = Xs_client_lwt.Client (Xr_store.IO)
