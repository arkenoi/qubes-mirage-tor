(* The testing-only boot options' command-line terms (kernelopts), with no
   Mirage in them, so that the regression checks parse argument vectors
   through the very terms the unikernel registers (Mirage_runtime.register_arg).

   Each is taken as text and checked by the unikernel (Tor.Client's and
   Tor.Membudget's parsers), never by a Cmdliner converter, whose error
   would stop the unikernel at boot (exit 64). And given without a value
   (vopt: the empty text, which the parsers ignore with their warning) or
   more than once (opt_all: the last one counts), as a kernelopts string
   edited by hand may give them, the option does not stop it either. The
   value may follow after = or a space, and a prefix of the name is the
   option. What the parser still refuses at boot (exit 64): a word that
   belongs to no option, a misspelled option, --guard twice (it is left as
   it was); --help prints the options and exits. *)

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

let test_mem_hog =
  text "test-mem-hog" ~docv:"N"
    ~doc:
      "Testing only: N seconds after Tor is ready, take memory (OCaml heap and malloc) until the emergency reinit \
       fires, which drops it; once. Set via qvm-prefs kernelopts; clear it after the test."
