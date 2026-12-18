(* Onion-service proof of work v1, client side, as C tor's hs_pow.c and
   hs_client.c do it: the 100-byte challenge "Tor hs intro v1\0" | blinded
   key | seed | nonce | effort (big-endian), Equi-X on it, and a solution
   passes when R * E <= 2^32 - 1 for R the first four bytes (big-endian) of
   BLAKE2b-32 over challenge | solution. The nonce starts random and is
   incremented as a little-endian number after each challenge. The proof
   goes in INTRODUCE1's encrypted part as extension type 2 (41 bytes).

   The solve here is cooperative: [solve] yields between slices of work
   (a few thousand hashes, or a few buckets of a pairing stage) and stops
   when [check] says so; the order of the work, and so the result, is C's. *)

open Lwt.Syntax

let p_string = "Tor hs intro v1\000"
let challenge_len = 100
let nonce_offset = 80
let nonce_len = 16
let seed_len = 32
let ext_type = 2 (* TRUNNEL_EXT_TYPE_POW *)
let version_v1 = 1

(* hs_client.c *)
let client_max_effort = 10000
let client_min_retry_effort = 8
let client_double_until = 1000

(* What a v1 pow-params line of a descriptor gives *)
type params = { seed : string; suggested_effort : int; expiration : float }

type solution = {
  nonce : string; (* 16 *)
  effort : int; (* uint32 *)
  seed_head : string; (* the seed's first 4 bytes *)
  equix : string; (* 16: the indices, little-endian *)
}

let be32 n =
  let b = Bytes.create 4 in
  Bytes.set_int32_be b 0 (Int32.of_int n);
  Bytes.unsafe_to_string b

(* build_equix_challenge *)
let challenge ~blinded_id ~seed ~nonce ~effort =
  if String.length blinded_id <> 32 || String.length seed <> seed_len || String.length nonce <> nonce_len
     || effort < 0 || effort > 0xFFFF_FFFF
  then invalid_arg "Hs_pow.challenge";
  String.concat "" [ p_string; blinded_id; seed; nonce; be32 effort ]

(* validate_equix_challenge's effort test, without the 64-bit product
   (R * E does not fit a native int) *)
let effort_ok challenge equix effort =
  let h = Blake2b.digest ~outlen:4 (challenge ^ equix) in
  let r = Int32.to_int (String.get_int32_be h 0) land 0xFFFF_FFFF in
  effort = 0 || r <= 0xFFFF_FFFF / effort

(* increment_and_set_nonce: little-endian, wrapping *)
let next_nonce n =
  let b = Bytes.of_string n in
  let rec go i =
    if i < Bytes.length b then begin
      let v = (Bytes.get_uint8 b i + 1) land 0xff in
      Bytes.set_uint8 b i v;
      if v = 0 then go (i + 1)
    end
  in
  go 0;
  Bytes.unsafe_to_string b

(* The effort C's client solves at (consider_sending_introduce1): the
   suggested effort capped at 10000; each failure of the introduction
   circuit noted for this introduction point (unreachable_count) doubles
   it below 1000 and multiplies it by 1.5 above (C's float product is exact
   here), never below 8 nor above the cap. 0 means no proof at all. *)
let client_effort ~suggested ~unreachable =
  let rec go e n =
    if n = 0 || e >= client_max_effort then e
    else
      let e = if e < client_double_until then e lsl 1 else e * 3 / 2 in
      go (min client_max_effort (max client_min_retry_effort e)) (n - 1)
  in
  go (min suggested client_max_effort) unreachable

(* The extension's body (cell_introduce1.trunnel, trn_cell_extension_pow):
   version 1, nonce, effort (u32, big-endian), seed head, solution *)
let ext_body s = String.concat "" [ "\001"; s.nonce; be32 s.effort; s.seed_head; s.equix ]

(* The extension field: type, length, body *)
let extension s =
  let b = ext_body s in
  String.concat "" [ String.make 1 (Char.chr ext_type); String.make 1 (Char.chr (String.length b)); b ]

(* The service's check (hs_pow_verify) without its replay cache and with
   one seed, for the tests: the seed head, the effort test, Equi-X *)
type verdict = Valid | Bad_seed | Bad_effort | Bad_equix of Equix.verdict

let verify ~blinded_id ~seed s =
  if String.sub seed 0 4 <> s.seed_head then Bad_seed
  else
    let c = challenge ~blinded_id ~seed ~nonce:s.nonce ~effort:s.effort in
    if not (effort_ok c s.equix s.effort) then Bad_effort
    else match Equix.verify c (Equix.unpack s.equix) with Equix.Valid -> Valid | v -> Bad_equix v

type stats = {
  mutable challenges : int; (* nonces tried *)
  mutable refused : int; (* of them, refused by HashX *)
  mutable solutions : int; (* Equi-X solutions tested *)
  mutable slices : int; (* yields *)
}

let new_stats () = { challenges = 0; refused = 0; solutions = 0; slices = 0 }

(* The first passing solution of [c]'s Equi-X solutions, in C's order *)
let pick stats c effort sols =
  List.find_map
    (fun s ->
      stats.solutions <- stats.solutions + 1;
      let e = Equix.pack s in
      if effort_ok c e effort then Some e else None)
    sols

let result ~seed ~effort nonce equix = { nonce; effort; seed_head = String.sub seed 0 4; equix }

(* hs_pow_solve, all at once, from [nonce] (C draws it at random); for the
   tests and the benchmarks. [max_challenges] bounds the work. *)
let solve_sync ?(ctx = Equix.create ()) ?(stats = new_stats ()) ?max_challenges ~blinded_id ~seed ~effort ~nonce () =
  let rec go nonce n =
    match max_challenges with
    | Some m when n >= m -> None
    | _ -> (
        let c = challenge ~blinded_id ~seed ~nonce ~effort in
        stats.challenges <- stats.challenges + 1;
        match Equix.hashx ctx c with
        | None ->
            stats.refused <- stats.refused + 1;
            go (next_nonce nonce) (n + 1)
        | Some hx -> (
            match pick stats c effort (Equix.solve_hashx ctx hx) with
            | Some e -> Some (result ~seed ~effort nonce e)
            | None -> go (next_nonce nonce) (n + 1)))
  in
  go nonce 0

exception Stopped of string

(* Work between yields: about 1.5 ms of hashing, or 16 of a pairing
   stage's 129 buckets (less), on the machine of the benchmarks (unix/powtest
   bench) *)
let slice_hashes = 1024
let slice_buckets = 16

(* hs_pow_solve, cooperatively: [yield] between slices; [check] before
   each, which stops the solve (Stopped) when it returns a reason. [ctx]:
   the solver's tables (3.4 MB) and HashX scratch, which one solve at a
   time may hold, and the next reuse: a challenge then puts nothing on the
   major heap. *)
let solve ?(ctx = Equix.create ()) ?(stats = new_stats ()) ~yield ~check ~blinded_id ~seed ~effort ~nonce () =
  let pause () =
    match check () with
    | Some why -> Lwt.fail (Stopped why)
    | None ->
        stats.slices <- stats.slices + 1;
        yield ()
  in
  let rec stage0 hx lo =
    if lo >= Equix.index_space then Lwt.return_unit
    else
      let hi = min Equix.index_space (lo + slice_hashes) in
      Equix.stage0 ctx hx lo hi;
      let* () = pause () in
      stage0 hx hi
  in
  let rec stage n lo =
    if lo >= Equix.buck_end || Equix.full ctx then Lwt.return_unit
    else
      let hi = min Equix.buck_end (lo + slice_buckets) in
      Equix.stage ctx n lo hi;
      let* () = pause () in
      stage n hi
  in
  let rec go nonce =
    let* () = pause () in
    let c = challenge ~blinded_id ~seed ~nonce ~effort in
    stats.challenges <- stats.challenges + 1;
    match Equix.hashx ctx c with
    | None ->
        stats.refused <- stats.refused + 1;
        go (next_nonce nonce)
    | Some hx -> (
        Equix.reset ctx;
        let* () = stage0 hx 0 in
        let* () = stage 1 0 in
        let* () = stage 2 0 in
        let* () = stage 3 0 in
        match pick stats c effort (Equix.solutions ctx) with
        | Some e -> Lwt.return (result ~seed ~effort nonce e)
        | None -> go (next_nonce nonce))
  in
  go nonce

(* The seed's validity (connection_edge.c): a descriptor whose parameters
   expired before [now] is not used for a new stream; it is fetched again *)
let expired ~now (p : params) = p.expiration < now

(* C's client intro-state cache (hs_cache.c, hs_client.c's
   intro_point_is_usable): per introduction point, the failures of its
   introduction circuits, of three kinds (rend_intro_point_failure_t):
   - Generic: a NACK, or INTRODUCE1 could not be sent (the point is not
     used again: C's [error]);
   - Timeout: no INTRODUCE_ACK in time once INTRODUCE1 was sent (not used
     again: [timed_out]); a timeout while the circuit is built is not noted;
   - Unreachable: the circuit failed otherwise, while built or waiting for
     the ACK (unreachable_count; not used at 5,
     MAX_INTRO_POINT_REACHABILITY_FAILURES, and it raises the effort).
   The entry is made at the first failure of any kind and forgotten 120 s
   later (HS_CACHE_CLIENT_INTRO_STATE_MAX_AGE; C's cleanup runs every 30 s,
   so its entries last 120 to 150 s). Keys name the client, the service and
   the point's auth key; at most [max_entries] are kept, the oldest dropped
   first. *)
module Intro_state = struct
  let max_age = 120.
  let max_failures = 5
  let max_entries = 1024

  type failure = Generic | Timeout | Unreachable
  type entry = { created : float; mutable unreachable : int; mutable error : bool; mutable timed_out : bool }
  type t = (string, entry) Hashtbl.t

  let create () : t = Hashtbl.create 16
  let fresh ~now e = now -. e.created < max_age && now >= e.created

  let expire (t : t) ~now = Hashtbl.filter_map_inplace (fun _ e -> if fresh ~now e then Some e else None) t

  let find (t : t) ~now key = match Hashtbl.find_opt t key with Some e when fresh ~now e -> Some e | _ -> None

  let unreachable t ~now key = match find t ~now key with Some e -> e.unreachable | None -> 0

  let usable t ~now key =
    match find t ~now key with
    | Some e -> (not e.error) && (not e.timed_out) && e.unreachable < max_failures
    | None -> true

  let note (t : t) ~now key failure =
    let e =
      match find t ~now key with
      | Some e -> e
      | None ->
          expire t ~now;
          if Hashtbl.length t >= max_entries then begin
            match Hashtbl.fold (fun k e acc -> match acc with Some (_, c) when c <= e.created -> acc | _ -> Some (k, e.created)) t None with
            | Some (k, _) -> Hashtbl.remove t k
            | None -> ()
          end;
          let e = { created = now; unreachable = 0; error = false; timed_out = false } in
          (* bound: max_entries (1024), the oldest dropped first; each expires after the failure window (expire) *)
          Hashtbl.replace t key e;
          e
    in
    match failure with
    | Generic -> e.error <- true
    | Timeout -> e.timed_out <- true
    | Unreachable -> e.unreachable <- e.unreachable + 1

  let note_unreachable t ~now key = note t ~now key Unreachable
end
