(* liteqube's Tor status notices to dom0, as core-tor's liteqube-tor-monitor
   sends them: a qrexec call to dom0's liteqube.SignalTor+N, with N 0-99
   while bootstrapping, 100 when connected and 200 when not. dom0's handler
   shows "Tor connecting / connected / disconnected" and updates the awesome
   widget (tor_state(N)). Like core-tor by default (CONNECTION_PROGRESS
   False), only changes to or from 100 and 200 are sent. No Xen here: the
   unikernel calls [to_send] and makes the call. *)

type state = Bootstrapping of int | Connected | Disconnected

let code = function Bootstrapping n -> max 0 (min 99 n) | Connected -> 100 | Disconnected -> 200

(* The notice for a change from [last] to [now], if any: core-tor's rule.
   Its monitor starts with "200" when Tor has logged nothing, so a boot is
   a change from Disconnected. *)
let to_send ~last ~now =
  let l = code last and n = code now in
  if (l = 100 && n <> 100) || (l <> 100 && n = 100) || (l = 200 && n <> 200) || (l <> 200 && n = 200) then Some n
  else None

(* liteqube.TorMonitor: the current state again, unless it is 200 (as
   core-tor's liteqube.TorMonitor does) *)
let resend now = if code now = 200 then None else Some (code now)

let service n = Printf.sprintf "liteqube.SignalTor+%d" n

(* One notice in flight at a time. The unikernel started a qrexec call per
   change (Lwt.async), with nothing to limit how many were in progress: a
   Tor state that flapped, or a dom0 slow to answer, piled them up, each
   with its vchan (a grant reference) for up to 30 s. Now a change while a
   call is in progress replaces the one waiting, if any, and the latest
   state is sent when the call ends: at most one call in progress and one
   state waiting. [call] must not raise (its failures are dropped here). *)
type 'a flight = { call : 'a -> unit Lwt.t; mutable busy : bool; mutable next : 'a option }

let flight call = { call; busy = false; next = None }
let in_flight f = f.busy

(* bounds: one call in progress (busy), one value waiting (next, replaced);
   the call's thread ends with the call *)
let rec send f n =
  if f.busy then f.next <- Some n
  else begin
    f.busy <- true;
    Lwt.async (fun () ->
        Lwt.finalize
          (fun () -> Lwt.catch (fun () -> f.call n) (fun _ -> Lwt.return_unit))
          (fun () ->
            f.busy <- false;
            (match f.next with
             | Some m ->
                 f.next <- None;
                 send f m
             | None -> ());
            Lwt.return_unit))
  end
