(* How far our clock is from the relays' clocks, from the Date: header on
   their directory replies. This only measures; nothing here changes a clock.

   One sample per relay R: a 3-hop circuit guard -> middle -> R, BEGIN_DIR
   at R, a GET for R's own microdescriptor, the round trip timed on a
   monotonic clock. tor's dircache.c stamps a 200 reply's Date: from
   approx_time(), its clock cached in whole seconds; error replies carry one
   only from relays. So R's clock at the midpoint of our round trip is about
   Date + 0.5 s, within about a second plus half the round trip. Samples
   with a long round trip are ignored: someone delaying one direction of our
   guard connection shifts every sample alike, by at most half of it.

   Relays are picked uniformly, not by bandwidth, among Running, Valid, Fast
   directory caches (V2Dir): one per /16 and per family (Client.related, which
   reads family-ids), none related to the guard. A lying majority then needs many relays rather than much
   bandwidth. Each answer is authenticated by the relay's key from the
   signed consensus. The guard sees these circuits as it sees all our
   traffic; no exit and no certificate authority is involved. *)

open Lwt.Syntax

let src = Logs.Src.create "tor.timesync" ~doc:"Relay clock measurement"

module Log = (val Logs.src_log src : Logs.LOG)

type sample = {
  relay : Netdoc.relay;
  result : (float * float, string) result;
      (* Ok (offset, rtt): offset = the relay's clock minus ours, seconds *)
}

type verdict = {
  samples : sample list;
  median : float option; (* of every offset measured *)
  agreeing : int; (* offsets within the tolerance of [median] *)
  raw_offset : float option; (* median of the agreeing offsets, when enough agree *)
  in_window : bool; (* our clock plus [raw_offset] lies in the consensus validity window *)
  offset : float option; (* [raw_offset] when it is also in the window; the one to use *)
}

(* ---- the Date: header, RFC 9110 IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT" ---- *)

let months = [| "Jan"; "Feb"; "Mar"; "Apr"; "May"; "Jun"; "Jul"; "Aug"; "Sep"; "Oct"; "Nov"; "Dec" |]

let parse_http_date s =
  try
    Scanf.sscanf s " %_s %d %s %d %d:%d:%d GMT" (fun day mon year h mi sec ->
        let rec month i = if i = 12 then None else if months.(i) = mon then Some (i + 1) else month (i + 1) in
        Option.bind (month 0) (fun mo ->
            Option.map Ptime.to_float_s (Ptime.of_date_time ((year, mo, day), ((h, mi, sec), 0)))))
  with Scanf.Scan_failure _ | Failure _ | End_of_file -> None

(* Date: of an HTTP response, looked up in its head only. *)
let date_of_response resp =
  let head = match Netdoc.find_after resp ~from:0 "\r\n\r\n" with Some i -> String.sub resp 0 i | None -> resp in
  List.find_map
    (fun line ->
      match String.index_opt line ':' with
      | Some i when String.lowercase_ascii (String.trim (String.sub line 0 i)) = "date" ->
          parse_http_date (String.sub line (i + 1) (String.length line - i - 1))
      | _ -> None)
    (String.split_on_char '\n' head)

(* ---- one relay ---- *)

let read_head s first =
  let b = Buffer.create 512 in
  Buffer.add_string b first;
  let rec go () =
    if Netdoc.find_after (Buffer.contents b) ~from:0 "\r\n\r\n" <> None || Buffer.length b > 16384 then
      Lwt.return (Buffer.contents b)
    else
      let* d = Circuit.read s in
      match d with Some d -> Buffer.add_string b d; go () | None -> Lwt.return (Buffer.contents b)
  in
  go ()

let sample (c : Client.t) ~mono (r : Netdoc.relay) =
  let* circ = Client.build_circuit_to c r in
  Lwt.finalize
    (fun () ->
      let* s = Circuit.begin_dir circ in
      let* first, t1, head =
        (* only the head is read: the rest of the reply goes with the stream *)
        Lwt.finalize
          (fun () ->
            let req = Printf.sprintf "GET /tor/micro/d/%s HTTP/1.0\r\n\r\n" (Wire.b64_encode_nopad r.md_digest) in
            let wall0 = c.net.now () and t0 = mono () in
            let* () = Circuit.write s req in
            let* first = Circuit.read s in
            let t1 = mono () in
            match first with
            | None -> Lwt.fail_with "no reply"
            | Some d -> let* head = read_head s d in Lwt.return ((wall0, t0), t1, head))
          (fun () -> Circuit.finish s)
      in
      let wall0, t0 = first in
      match date_of_response head with
      | None -> Lwt.fail_with "no Date header"
      | Some date ->
          let rtt = t1 -. t0 in
          Lwt.return (date +. 0.5 -. (wall0 +. (rtt /. 2.)), rtt))
    (fun () -> Circuit.destroy circ)

(* ---- which relays ---- *)

let shuffle l =
  let a = Array.of_list l in
  for i = Array.length a - 1 downto 1 do
    let j = Wire.random_int (i + 1) in
    let x = a.(i) in
    a.(i) <- a.(j);
    a.(j) <- x
  done;
  Array.to_list a

(* Up to [n] relays, uniformly at random among those whose microdescriptor
   is already held (fetched in bulk, so no directory server sees or shapes
   the sample): one per /16, none in a family with the guard or with each
   other. *)
let choose (c : Client.t) n =
  let g = c.guard in
  let md (r : Netdoc.relay) = Client.md_of c r in
  let related a b = match md a, md b with Some ma, Some mb -> Client.related ma a mb b | _ -> true in
  let pool =
    Array.to_list c.consensus.relays
    |> List.filter (fun (r : Netdoc.relay) ->
           Client.usable r && Netdoc.has_flag r "V2Dir" && md r <> None && r.rsa_id <> g.rsa_id
           && not (Client.same_16 r g))
    |> shuffle
  in
  let rec keep acc k = function
    | (r : Netdoc.relay) :: rest when k > 0 ->
        if List.exists (Client.same_16 r) acc || related r g || List.exists (related r) acc then keep acc k rest
        else keep (r :: acc) (k - 1) rest
    | _ -> List.rev acc
  in
  keep [] n pool

(* ---- the verdict ---- *)

let median l =
  let a = Array.of_list (List.sort compare l) in
  let n = Array.length a in
  if n = 0 then None else Some (if n mod 2 = 1 then a.(n / 2) else (a.((n / 2) - 1) +. a.(n / 2)) /. 2.)

(* Samples count when their round trip is at most [max_rtt]. Enough agree
   when they are at least [quorum] and more than half of all the relays
   chosen, answered or not. [window]: the time span in which our corrected
   clock must fall. *)
let judge ~quorum ~tolerance ~max_rtt ~now ~window:(lo, hi) samples =
  let offsets =
    List.filter_map (fun s -> match s.result with Ok (o, rtt) when rtt <= max_rtt -> Some o | _ -> None) samples
  in
  let m = median offsets in
  let agree = match m with Some m -> List.filter (fun o -> Float.abs (o -. m) <= tolerance) offsets | None -> [] in
  let n_agree = List.length agree in
  let raw_offset = if n_agree >= quorum && 2 * n_agree > List.length samples then median agree else None in
  let in_window = match raw_offset with Some o -> now +. o >= lo && now +. o <= hi | None -> false in
  { samples; median = m; agreeing = n_agree; raw_offset; in_window; offset = (if in_window then raw_offset else None) }

(* Measure against [n] relays. [mono] is a monotonic clock in seconds for
   the round trips. The result is accepted
   when at least [quorum] offsets from round trips of at most [max_rtt]
   (default twice the tolerance, so a delay can shift it by at most the
   tolerance) lie within [tolerance] seconds of their median; the window is
   the consensus validity period with the same hour of slack
   Netdoc.verify_consensus allows. *)
let measure ?(n = 7) ?(quorum = 5) ?(tolerance = 2.) ?max_rtt ?(timeout = 90.) ~mono (c : Client.t) =
  let max_rtt = Option.value max_rtt ~default:(2. *. tolerance) in
  let relays = choose c n in
  let one r =
    Lwt.catch
      (fun () ->
        let* res = Io.with_timeout c.net timeout (sample c ~mono r) in
        Lwt.return { relay = r; result = Ok res })
      (fun e ->
        let why = match e with Io.Timeout -> "timeout" | Failure m -> m | e -> Printexc.to_string e in
        Lwt.return { relay = r; result = Error why })
  in
  let* samples = Lwt_list.map_p one relays in
  let cons = c.consensus in
  let v =
    judge ~quorum ~tolerance ~max_rtt ~now:(c.net.now ())
      ~window:(cons.valid_after -. 3600., cons.valid_until +. 3600.) samples
  in
  Log.info (fun m ->
      m "%d/%d relays answered, %d agree; offset %s" (List.length (List.filter (fun s -> Result.is_ok s.result) samples))
        (List.length samples) v.agreeing
        (match v.offset with Some o -> Printf.sprintf "%+.3f s" o | None -> "none (no quorum)"));
  Lwt.return v
