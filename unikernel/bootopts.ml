(* The optional boot options' command-line terms (kernelopts), with no
   Mirage in them, so that the regression checks parse argument vectors
   through the very terms the unikernel registers (Mirage_runtime.register_arg).

   Each is taken as text and checked by the unikernel (Tor.Client's
   parser, uplink_tx_gso_of_arg below), never by a Cmdliner converter,
   whose error would stop the unikernel at boot (exit 64). And given
   without a value (vopt: the empty text, which the parser ignores with
   its warning) or more than once (opt_all: the last one counts), as a
   kernelopts string edited by hand may give it, the option does not stop
   it either. The value may follow after = or a space, and a prefix of the
   name is the option. What the parser still refuses at boot (exit 64): a
   word that belongs to no option, a misspelled option (or one a later
   build added), --guard twice (it is left as it was); --help prints the
   options and exits. *)

open Cmdliner

let last = function [] -> None | l -> Some (List.nth l (List.length l - 1))

(* bound: one entry per occurrence of the option on the command line, which dom0 writes (kernelopts) *)
let text opt_name ~docv ~doc =
  let all = Arg.(value & opt_all ~vopt:"" string [] (info ~docv ~doc [ opt_name ])) in
  Term.(const last $ all)

let pow_min_effort =
  text "pow-min-effort" ~docv:"N"
    ~doc:
      "Testing only: solve proofs of work at effort N at least (capped) for onion services whose descriptor has v1 \
       proof-of-work parameters with an unexpired seed; 0 (the default) is off. Set via qvm-prefs kernelopts."

let guards =
  text "guards" ~docv:"FP,FP,FP"
    ~doc:
      "The entry guards of earlier runs (RSA fingerprints, hex; three at most), the preferred one first, as guards= in the \
       status names them. One that is no guard any more is left out, and a new one is chosen when none is left. Without \
       effect beside --guard. Set via qvm-prefs kernelopts."

let uplink_tx_gso =
  text "uplink-tx-gso" ~docv:"on|off"
    ~doc:
      "Send TCP to the netvm in aggregated frames (GSO, at most 64 KB each) if its backend takes them (feature-gso-tcpv4); \
       off (the default): a frame for each MSS. Set via qvm-prefs kernelopts."

(* That option's value, and the one warning to log at boot: anything but
   on and off is off, and never repeated (kernelopts text reaches the
   console dom0 reads). *)
let uplink_tx_gso_of_arg = function
  | None -> (false, None)
  | Some s -> (
      match String.lowercase_ascii (String.trim s) with
      | "on" -> (true, None)
      | "off" -> (false, None)
      | _ -> (false, Some "uplink: ignoring the option uplink-tx-gso, expected on or off; TCP goes out a frame for each MSS, as without it"))
