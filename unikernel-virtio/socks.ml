(* SOCKS5 (RFC 1928/1929, CONNECT only) on <our IP>:9050, for liteqube's
   existing users of core-tor's SocksPort (dom0 dnf proxy=socks5h://,
   apt-transport-tor in core-update). The SOCKS username:password, if any,
   is appended to the isolation key (IsolateSOCKSAuth). *)

open Lwt.Syntax

let port = 9050

(* Minimal buffered reader over any read function returning Cstruct chunks. *)
type reader = { read : unit -> Cstruct.t option Lwt.t; mutable buf : string }

let rec take r n =
  if String.length r.buf >= n then begin
    let s = String.sub r.buf 0 n in
    r.buf <- String.sub r.buf n (String.length r.buf - n);
    Lwt.return s
  end
  else
    let* c = r.read () in
    match c with
    | None -> Lwt.fail_with "socks: EOF"
    | Some c -> r.buf <- r.buf ^ Cstruct.to_string c; take r n

(* Returns (isolation suffix, host, port, leftover bytes already read) *)
let handshake ~read ~write =
  let r = { read; buf = "" } in
  let* hdr = take r 2 in
  if hdr.[0] <> '\005' then Lwt.fail_with "socks: not SOCKS5"
  else
    let* methods = take r (Char.code hdr.[1]) in
    let* auth =
      if String.contains methods '\002' then
        let* () = write "\005\002" in
        let* v = take r 2 in
        let* user = take r (Char.code v.[1]) in
        let* pl = take r 1 in
        let* pass = take r (Char.code pl.[0]) in
        let* () = write "\001\000" in
        (* length-prefixed, so ("a:b","c") and ("a","b:c") are different keys *)
        Lwt.return (Printf.sprintf ":%d:%s:%d:%s" (String.length user) user (String.length pass) pass)
      else if String.contains methods '\000' then let* () = write "\005\000" in Lwt.return ""
      else let* () = write "\005\255" in Lwt.fail_with "socks: no acceptable auth method"
    in
    let* req = take r 4 in
    if req.[1] <> '\001' then
      let* () = write "\005\007\000\001\000\000\000\000\000\000" in
      Lwt.fail_with "socks: only CONNECT is supported"
    else
      let* host =
        match req.[3] with
        | '\001' -> let* a = take r 4 in Lwt.return (Ipaddr.V4.to_string (Ipaddr.V4.of_octets_exn a))
        | '\003' -> let* l = take r 1 in take r (Char.code l.[0])
        | '\004' -> let* a = take r 16 in Lwt.return ("[" ^ Ipaddr.V6.to_string (Ipaddr.V6.of_octets_exn a) ^ "]")
        | _ -> Lwt.fail_with "socks: bad address type"
      in
      let* p = take r 2 in
      Lwt.return (auth, host, String.get_uint16_be p 0, r.buf)

let reply_ok = "\005\000\000\001\000\000\000\000\000\000"
let reply_fail = "\005\001\000\001\000\000\000\000\000\000"
