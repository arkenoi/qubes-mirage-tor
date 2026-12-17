(* SOCKS5 (RFC 1928/1929, CONNECT only) on <our IP>:9050, for liteqube's
   existing users of core-tor's SocksPort (dom0 dnf proxy=socks5h://,
   apt-transport-tor in core-update), and on Whonix's per-application ports
   (see [listeners]). The SOCKS username:password, if any, is part of the
   isolation key (IsolateSOCKSAuth). *)

open Lwt.Syntax

let port = 9050

(* Whonix workstations reach their gateway's SOCKS ports at this address;
   liteqube's core-tor answers there too. *)
let whonix_gateway = Ipaddr.V4.of_string_exn "10.152.152.10"

(* The SOCKS ports, as liteqube's core-tor serves them: 9050 (SocksPort
   <ip>:9050 IsolateClientAddr IsolateSOCKSAuth) and Whonix's per-application
   ports, from liteqube's 2.Network/default.torify/debian-core/etc/tor/
   whonix-workstation-ports. As in C tor, streams that come in on different
   ports never share a circuit, and every port isolates by client address
   and by SOCKS credentials; a port can isolate by destination too. *)
type listener = {
  lport : int;
  dest_addr : bool; (* IsolateDestAddr *)
  dest_port : bool; (* IsolateDestPort *)
  keep_alive : bool; (* KeepAliveIsolateSOCKSAuth *)
  ipv6 : bool; (* IPv6Traffic: the exit may connect to IPv6 addresses *)
  prefer_ipv6 : bool; (* PreferIPv6 *)
}

(* port, flags: a IsolateDestAddr, p IsolateDestPort, k KeepAliveIsolateSOCKSAuth,
   6 IPv6Traffic, P PreferIPv6. 9150 also has ExtendedErrors, the onion
   service error codes: not sent here, a failed onion connection gets the
   general failure reply. *)
let whonix_ports =
  [ 9100, "6"; 9101, "6ap"; 9102, "6ap"; 9103, "6ap"; 9104, "6"; 9105, "6ap";
    9106, "6ap"; 9107, "6ap"; 9108, "6ap"; 9109, "6ap"; 9110, "6ap"; 9111, "6";
    9114, "6ap"; 9115, "6ap"; 9117, "6ap"; 9118, "6ap"; 9122, "6"; 9123, "6";
    9124, "6"; 9125, "6"; 9150, "6Pk"; 9152, "6"; 9153, "6"; 9154, "6";
    9155, "6"; 9156, "6"; 9157, "6"; 9158, "6"; 9159, "6"; 9160, "6a";
    9161, "6a"; 9162, "6a"; 9163, "6a"; 9164, "6a"; 9165, "6a"; 9166, "6a";
    9167, "6a"; 9168, "6a"; 9169, "6a"; 9170, "6p"; 9171, "6p"; 9172, "6p";
    9173, "6p"; 9174, "6p"; 9175, "6p"; 9176, "6p"; 9177, "6p"; 9178, "6p";
    9179, "6p"; 9180, "6ap"; 9181, "6ap"; 9182, "6ap"; 9183, "6ap"; 9184, "6ap";
    9185, "6ap"; 9186, "6ap"; 9187, "6ap"; 9188, "6ap"; 9189, "6ap" ]

let listeners =
  let make (lport, f) =
    let has c = String.contains f c in
    { lport; dest_addr = has 'a'; dest_port = has 'p'; keep_alive = has 'k'; ipv6 = has '6'; prefer_ipv6 = has 'P' }
  in
  List.map make ((port, "") :: whonix_ports)

let listener p = List.find_opt (fun l -> l.lport = p) listeners

(* the BEGIN cell's flags for a stream from [l] (tor-spec 6.2) *)
let begin_flags l = (if l.ipv6 then 1 else 0) lor if l.prefer_ipv6 then 4 else 0

(* [auth], as handshake returns it, carries credentials: not none, and not
   both empty (C tor keeps circuits alive only for those) *)
let has_credentials auth = auth <> "" && auth <> ":0::0:"

(* The isolation key of a stream from [l]: the client, the port, the
   credentials (length-prefixed by handshake), and the destination where
   the port asks for it. Every part has its own tag or length, and the port
   decides which parts there are, so two streams get the same key only if
   C tor would put them on one circuit. *)
let isolation l ~client ~auth ~host ~dport =
  String.concat ""
    [ client; " socks"; string_of_int l.lport; auth;
      (if l.dest_addr then Printf.sprintf " addr%d:%s" (String.length host) host else "");
      (if l.dest_port then Printf.sprintf " port%d" dport else "") ]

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

(* C tor's answer to an HTTP request on a SOCKS port, byte for byte
   (proto_socks.c, SOCKS_PROXY_IS_NOT_AN_HTTP_PROXY_MSG); [handshake]
   sends it with its trailing NUL, as C does (replylen = strlen + 1).
   Whonix's uwt wrappers (curl, dnf) send an HTTP GET to 127.0.0.1:9050,
   the gateway's SOCKS port, and use the proxy only if that request gets
   an HTTP answer. *)
let not_an_http_proxy =
  "HTTP/1.0 501 Tor is not an HTTP Proxy\r\n\
   Content-Type: text/html; charset=iso-8859-1\r\n\r\n\
   <html>\n\
   <head>\n\
   <title>This is a SOCKS Proxy, Not An HTTP Proxy</title>\n\
   </head>\n\
   <body>\n\
   <h1>This is a SOCKS proxy, not an HTTP proxy.</h1>\n\
   <p>\n\
   It appears you have configured your web browser to use this Tor port as\n\
   an HTTP proxy.\n\
   </p>\n\
   <p>\n\
   This is not correct: This port is configured as a SOCKS proxy, not\n\
   an HTTP proxy. If you need an HTTP proxy tunnel, use the HTTPTunnelPort\n\
   configuration option in place of, or in addition to, SOCKSPort.\n\
   Please configure your client accordingly.\n\
   </p>\n\
   <p>\n\
   See <a href=\"https://www.torproject.org/documentation.html\">\
   https://www.torproject.org/documentation.html</a> for more \
   information.\n\
   </p>\n\
   </body>\n\
   </html>\n"

(* The handshake ended with [not_an_http_proxy] sent: the client's first
   octet (C tor logs it as a number), and the connection is to be closed
   once the reply has gone out, as C tor's connection_mark_and_flush does,
   not reset. *)
exception Http_request of int

(* Returns (isolation suffix, host, port, leftover bytes already read).
   As in C tor, nothing is decided before two bytes are in. *)
let handshake ~read ~write =
  let r = { read; buf = "" } in
  let* hdr = take r 2 in
  if hdr.[0] <> '\005' then
    match hdr.[0] with
    | 'G' | 'H' | 'P' | 'C' ->
        (* GET, HEAD, PUT/POST, CONNECT: C tor's parse_socks *)
        let* () = write (not_an_http_proxy ^ "\000") in
        Lwt.fail (Http_request (Char.code hdr.[0]))
    | _ -> Lwt.fail_with "socks: not SOCKS5"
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
