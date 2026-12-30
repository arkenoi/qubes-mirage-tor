(* Channel cells (tor-spec/cell-packet-format.md). *)

let body_len = 509

(* Fixed-length cell commands *)
let padding = 0
let create = 1
let created = 2
let relay = 3
let destroy = 4
let create_fast = 5
let created_fast = 6
let versions = 7
let netinfo = 8
let relay_early = 9
let create2 = 10
let created2 = 11
let padding_negotiate = 12

(* Variable-length *)
let vpadding = 128
let certs = 129
let auth_challenge = 130
let authenticate = 131

let is_var cmd = cmd = versions || cmd >= 128

type t = { circ : int32; cmd : int; body : string }

let encode ~circid_len c =
  let hdr =
    if circid_len = 4 then Wire.be32_of_int32 c.circ
    else Wire.be16 (Int32.to_int c.circ)
  in
  if is_var c.cmd then
    String.concat "" [ hdr; Wire.be8 c.cmd; Wire.be16 (String.length c.body); c.body ]
  else begin
    let l = String.length c.body in
    if l > body_len then invalid_arg "Cell.encode: body too long";
    (* bound: one fixed-size cell: the body is at most body_len (checked above); transient *)
    String.concat "" [ hdr; Wire.be8 c.cmd; c.body; String.make (body_len - l) '\000' ]
  end

(* How many bytes the cell at [off] needs in all, once its header is in. *)
let wanted ~circid_len buf off =
  let avail = String.length buf - off and hdr = circid_len + 1 in
  if avail < hdr then None
  else if is_var (Wire.u8 buf (off + circid_len)) then
    if avail < hdr + 2 then None else Some (hdr + 2 + Wire.u16 buf (off + hdr))
  else Some (hdr + body_len)

(* Try to decode one cell at [off] in [buf]. Returns [Some (cell, next_off)]
   or [None] if more bytes are needed. *)
let decode ~circid_len buf off =
  let avail = String.length buf - off in
  let hdr = circid_len + 1 in
  if avail < hdr then None
  else
    let circ =
      if circid_len = 4 then String.get_int32_be buf off
      else Int32.of_int (Wire.u16 buf off)
    in
    let cmd = Wire.u8 buf (off + circid_len) in
    if is_var cmd then
      if avail < hdr + 2 then None
      else
        let len = Wire.u16 buf (off + hdr) in
        if avail < hdr + 2 + len then None
        else Some ({ circ; cmd; body = String.sub buf (off + hdr + 2) len }, off + hdr + 2 + len)
    else if avail < hdr + body_len then None
    else Some ({ circ; cmd; body = String.sub buf (off + hdr) body_len }, off + hdr + body_len)

let destroy_reason_to_string = function
  | 0 -> "NONE" | 1 -> "PROTOCOL" | 2 -> "INTERNAL" | 3 -> "REQUESTED"
  | 4 -> "HIBERNATING" | 5 -> "RESOURCELIMIT" | 6 -> "CONNECTFAILED"
  | 7 -> "OR_IDENTITY" | 8 -> "CHANNEL_CLOSED" | 9 -> "FINISHED"
  | 10 -> "TIMEOUT" | 11 -> "DESTROYED" | 12 -> "NOSUCHSERVICE"
  | n -> string_of_int n

(* Relay messages (tor-spec/relay-cells.md) *)
module Relay = struct
  let begin_ = 1
  let data = 2
  let end_ = 3
  let connected = 4
  let sendme = 5
  let truncated = 9
  let drop = 10
  let resolve = 11
  let resolved = 12
  let begin_dir = 13
  let extend2 = 14
  let extended2 = 15

  (* onion services (rend-spec-v3 0.5), the client's side *)
  let establish_rendezvous = 33
  let introduce1 = 34
  let rendezvous2 = 37
  let rendezvous_established = 39
  let introduce_ack = 40
  let hs_replies = [ rendezvous2; rendezvous_established; introduce_ack ]

  let max_data = body_len - 11 (* 498 *)

  type msg = { rcmd : int; stream : int; data : string }

  (* Plaintext relay cell body with the digest field zeroed.
     Padding: four zero bytes then random bytes (relay-cells.md). *)
  let encode_plain { rcmd; stream; data } =
    let l = String.length data in
    if l > max_data then invalid_arg "Relay.encode_plain: too long";
    let pad_len = max_data - l in
    let padding =
      (* bound: max_data - l bytes of padding (at most 498): one relay cell; transient *)
      if pad_len <= 4 then String.make pad_len '\000'
      else String.make 4 '\000' ^ Wire.random (pad_len - 4)
    in
    String.concat ""
      [ Wire.be8 rcmd; "\000\000"; Wire.be16 stream; "\000\000\000\000";
        Wire.be16 l; data; padding ]

  let decode_plain s =
    let rcmd = Wire.u8 s 0 in
    let stream = Wire.u16 s 3 in
    let l = Wire.u16 s 9 in
    if l > max_data then Error "relay cell length too large"
    else Ok { rcmd; stream; data = String.sub s 11 l }

  let end_reason_to_string = function
    | 1 -> "MISC" | 2 -> "RESOLVEFAILED" | 3 -> "CONNECTREFUSED"
    | 4 -> "EXITPOLICY" | 5 -> "DESTROY" | 6 -> "DONE" | 7 -> "TIMEOUT"
    | 8 -> "NOROUTE" | 9 -> "HIBERNATING" | 10 -> "INTERNAL"
    | 11 -> "RESOURCELIMIT" | 12 -> "CONNRESET" | 13 -> "TORPROTOCOL"
    | 14 -> "NOTDIRECTORY" | n -> string_of_int n
end
