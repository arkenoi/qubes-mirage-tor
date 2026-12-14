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
