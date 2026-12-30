(* SOCKS5 (RFC 1928/1929: CONNECT, and Tor's RESOLVE and RESOLVE_PTR) on
   <our IP>:9050, for liteqube's existing users of core-tor's SocksPort
   (dom0 dnf proxy=socks5h://, apt-transport-tor in core-update), and on
   Whonix's per-application ports (see [listeners]). The SOCKS
   username:password, if any, is part of the isolation key
   (IsolateSOCKSAuth). Requests are parsed, and refused, as C tor's
   proto_socks.c does. *)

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

let make (lport, f) =
  let has c = String.contains f c in
  { lport; dest_addr = has 'a'; dest_port = has 'p'; keep_alive = has 'k'; ipv6 = has '6'; prefer_ipv6 = has 'P' }

let listeners = List.map make ((port, "") :: whonix_ports)
let listener p = List.find_opt (fun l -> l.lport = p) listeners

(* The streams of a qtb.SocksMux call: a Tor Browser, so 9150's flags, but
   apart from it (no port is 0) *)
let mux = make (0, "6Pk")

(* the BEGIN cell's flags for a stream from [l] (tor-spec 6.2) *)
let begin_flags l = (if l.ipv6 then 1 else 0) lor if l.prefer_ipv6 then 4 else 0

(* [auth], as handshake returns it, carries credentials: not none, and not
   both empty (C tor keeps circuits alive only for those) *)
let has_credentials auth = auth <> "" && auth <> ":0::0:"

(* The username and password in [auth], if the client sent any. *)
let credentials auth =
  let field o =
    let i = String.index_from auth (o + 1) ':' in
    let n = int_of_string (String.sub auth (o + 1) (i - o - 1)) in
    (String.sub auth (i + 1) n, i + 1 + n)
  in
  if auth = "" then None
  else
    let user, o = field 0 in
    Some (user, fst (field o))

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
    (* bound: reads only while fewer than n bytes are held, n at most 255 (one SOCKS field): n plus one read; transient, one handshake per flow *)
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

(* The handshake ended as C tor ends it after a SOCKS error reply (or, for
   an empty method list, none): whatever was written is to go out, then a
   FIN (connection_mark_unattached_ap -> connection_mark_and_flush). The
   reason is for the log and holds no client text. *)
exception Error_reply of string

type command = Connect | Resolve | Resolve_ptr

type request = {
  command : command;
  auth : string; (* the isolation suffix of the credentials, "" for none *)
  atyp : int; (* 1 IPv4, 3 name, 4 IPv6 *)
  host : string; (* "a.b.c.d", the name, or "[v6]", as C tor keeps it *)
  port : int; (* DST.PORT as sent (torsocks sends 42 with a RESOLVE) *)
  leftover : string; (* bytes the client sent after the request *)
}

(* A SOCKS5 error reply as C tor's socks_request_set_socks5_error makes it:
   REP [code], ATYP 1, address and port 0 *)
let error_reply code = Printf.sprintf "\005%c\000\001\000\000\000\000\000\000" (Char.chr code)

(* ---- addresses, as C tor's lib/net/address.c reads them ---- *)

(* Both parsers below are lib/net/inaddr.c's, step by step, not Ipaddr's
   (which takes a group of five hex digits, '00001::', and refuses a
   dotted quad with a leading zero inside an IPv6 address). *)

let is_digit c = c >= '0' && c <= '9'
let is_xdigit c = is_digit c || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
let xvalue c = if is_digit c then Char.code c - 48 else (Char.code (Char.lowercase_ascii c) - 87)

(* tor_sscanf(s + pos, "%3u.%3u.%3u.%3u%c") = 4, then each value <= 255:
   four groups of 1-3 decimal digits joined by '.', nothing after. With
   [leading_zeros] false a group may not start with '0' unless it is "0"
   (tor_inet_aton's octal check; tor_inet_pton's IPv4 tail has none). *)
let dotted_quad ~leading_zeros s pos =
  let n = String.length s in
  let rec group k i acc =
    let rec digits j v = if j < n && j < i + 3 && is_digit s.[j] then digits (j + 1) ((v * 10) + Char.code s.[j] - 48) else (j, v) in
    let j, v = digits i 0 in
    if j = i || v > 255 || ((not leading_zeros) && j - i > 1 && s.[i] = '0') then None
    else if k = 3 then (if j = n then Some (List.rev (v :: acc)) else None)
    else if j < n && s.[j] = '.' then group (k + 1) (j + 1) (v :: acc)
    else None
  in
  group 0 pos []

(* tor_inet_pton(AF_INET) = tor_inet_aton: a dotted quad, no leading zeros *)
let ipv4_literal s =
  match dotted_quad ~leading_zeros:false s 0 with
  | Some [ a; b; c; d ] -> Some (Ipaddr.V4.make a b c d)
  | _ -> None

(* tor_inet_pton(AF_INET6), inaddr.c: groups of 1-4 hex digits (strtol
   stops at the first other character; a longer run, or "0x", is
   refused), at most one "::" (at the start only as "::"), no single
   trailing ':', and an optional IPv4 tail after the last ':' that starts
   at the first '.' and counts as two groups; with "::" fewer than 8
   groups, without it exactly 8. *)
let ipv6_literal s =
  let n = String.length s in
  if n > 2 && s.[n - 1] = ':' && s.[n - 2] <> ':' then None
  else
    (* eow: where the hex groups end; the IPv4 tail, if any, starts there *)
    let tail =
      match String.index_opt s '.' with
      | None -> Some (n, [])
      | Some 0 -> None
      | Some dot ->
          let rec back e = if e > 0 && is_digit s.[e] then back (e - 1) else e in
          let e = back (dot - 1) in
          if s.[e] <> ':' then None
          else
            match dotted_quad ~leading_zeros:true s (e + 1) with
            | Some [ a; b; c; d ] -> Some (e + 1, [ (a lsl 8) lor b; (c lsl 8) lor d ])
            | _ -> None
    in
    match tail with
    | None -> None
    | Some (eow, tailw) -> (
        (* [i] groups read so far, [ws] their values, newest first; [gap]
           the group index of "::" *)
        let rec walk src i gap ws =
          if src >= eow then Some (i, gap, List.rev ws)
          else if i > 7 then None
          else if is_xdigit s.[src] then
            (* strtol's run of hex digits, read up to a fifth one: that is already too long *)
            let rec run j v = if j < n && j <= src + 4 && is_xdigit s.[j] then run (j + 1) ((v * 16) + xvalue s.[j]) else (j, v) in
            let next, v = run src 0 in
            if next - src > 4 then None
            else if next <> eow && (next >= n || s.[next] <> ':') then None
            else walk (next + 1) (i + 1) gap (v :: ws)
          else if s.[src] = ':' && i > 0 && gap = None then walk (src + 1) i (Some i) ws
          else if s.[src] = ':' && i = 0 && src + 1 < eow && s.[src + 1] = ':' && gap = None then walk (src + 2) i (Some 0) ws
          else None
        in
        match walk 0 0 None [] with
        | None -> None
        | Some (i, gap, ws) -> (
            let set = i + List.length tailw in
            let rec zeros k acc = if k <= 0 then acc else zeros (k - 1) (0 :: acc) in
            let words =
              match gap with
              | _ when set > 8 -> []
              | None -> if set = 8 then ws @ tailw else []
              | Some g ->
                  if set = 8 then []
                  else List.filteri (fun k _ -> k < g) ws @ zeros (8 - set) (List.filteri (fun k _ -> k >= g) ws @ tailw)
            in
            match words with
            | [ a; b; c; d; e; f; g; h ] -> Some (Ipaddr.V6.make a b c d e f g h)
            | _ -> None))

let unbracket s =
  let n = String.length s in
  if n >= 2 && s.[0] = '[' && s.[n - 1] = ']' then Some (String.sub s 1 (n - 2)) else None

(* tor_addr_parse: IPv4, or IPv6 with or without brackets (never a
   bracketed IPv4) *)
let addr_parse s =
  match unbracket s with
  | Some v6 -> Option.map (fun a -> Ipaddr.V6 a) (ipv6_literal v6)
  | None -> (
      match ipv6_literal s with
      | Some a -> Some (Ipaddr.V6 a)
      | None -> Option.map (fun a -> Ipaddr.V4 a) (ipv4_literal s))

(* string_is_valid_nonrfc_hostname: labels of letters, digits, '-' and
   '_', none empty, none starting with '-' or '_'; one trailing dot *)
let nonrfc_hostname s =
  s <> "" && ipv4_literal s = None
  &&
  (* bound: a SOCKS5 name's 255 bytes, so at most 128 labels; for this call *)
  let labels = String.split_on_char '.' s in
  let labels = match List.rev labels with "" :: rest -> List.rev rest | _ -> labels in
  let alnum c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') in
  labels <> []
  && List.for_all
       (fun l -> l <> "" && l.[0] <> '-' && l.[0] <> '_' && String.for_all (fun c -> alnum c || c = '-' || c = '_') l)
       labels

(* string_is_valid_dest: an IPv4 or IPv6 literal (brackets allowed) or such
   a host name *)
let valid_dest s =
  let s = Option.value ~default:s (unbracket s) in
  ipv4_literal s <> None || ipv6_literal s <> None || nonrfc_hostname s

(* tor_addr_is_internal(addr, 0), the set C tor's client drops from DNS
   answers (ClientDNSRejectInternalAddresses) and refuses reverse lookups
   for: 10/8, 0/8, 127/8, 100.64/10, 169.254/16, 172.16/12, 192.168/16;
   fc00::/7, fe80::/10, fec0::/10, ::/127, and an IPv4-mapped address by its
   IPv4 address *)
let dns_internal ip =
  let v4 a =
    let x = Int32.to_int (Ipaddr.V4.to_int32 a) land 0xFFFF_FFFF in
    let top n = x lsr (32 - n) in
    top 8 = 10 || top 8 = 0 || top 8 = 127 || top 10 = 0x191 (* 100.64/10 *) || top 16 = 0xA9FE || top 12 = 0xAC1
    || top 16 = 0xC0A8
  in
  match ip with
  | Ipaddr.V4 a -> v4 a
  | Ipaddr.V6 a -> (
      let o = Ipaddr.V6.to_octets a in
      let w i = String.get_uint16_be o (2 * i) in
      if String.sub o 0 10 = String.make 10 '\000' && w 5 = 0xffff then v4 (Ipaddr.V4.of_octets_exn (String.sub o 12 4))
      else
        w 0 land 0xfe00 = 0xfc00 || w 0 land 0xffc0 = 0xfe80 || w 0 land 0xffc0 = 0xfec0
        || (String.sub o 0 15 = String.make 15 '\000' && Char.code o.[15] <= 1))

(* tor_addr_to_PTR_name: the name a RESOLVE_PTR asks the exit for
   bounds: 72 bytes (16 octets of 4 characters, "ip6.arpa"), for this call *)
let ptr_name = function
  | Ipaddr.V4 a ->
      let o = Ipaddr.V4.to_octets a in
      Printf.sprintf "%d.%d.%d.%d.in-addr.arpa" (Char.code o.[3]) (Char.code o.[2]) (Char.code o.[1]) (Char.code o.[0])
  | Ipaddr.V6 a ->
      let o = Ipaddr.V6.to_octets a in
      let hex = "0123456789abcdef" in
      let b = Buffer.create 72 in
      for i = 15 downto 0 do
        let x = Char.code o.[i] in
        Buffer.add_char b hex.[x land 15];
        Buffer.add_char b '.';
        Buffer.add_char b hex.[x lsr 4];
        Buffer.add_char b '.'
      done;
      Buffer.add_string b "ip6.arpa";
      Buffer.contents b

(* Returns the request; Http_request or Error_reply when it ended with a
   reply already written. As in C tor, nothing is decided before two bytes
   are in, and the request is judged byte by byte as trunnel parses it
   (version, command, reserved, address type), then whole (address and
   port in): proto_socks.c, parse_socks5_client_request and
   process_socks5_client_request. *)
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
      if methods = "" then
        (* C: an empty method list is invalid and gets no reply *)
        Lwt.fail (Error_reply "no authentication method offered")
      else if String.contains methods '\002' then
        let* () = write "\005\002" in
        let* v = take r 2 in
        let* user = take r (Char.code v.[1]) in
        let* pl = take r 1 in
        let* pass = take r (Char.code pl.[0]) in
        let* () = write "\001\000" in
        (* length-prefixed, so ("a:b","c") and ("a","b:c") are different keys *)
        Lwt.return (Printf.sprintf ":%d:%s:%d:%s" (String.length user) user (String.length pass) pass)
      else if String.contains methods '\000' then let* () = write "\005\000" in Lwt.return ""
      else let* () = write "\005\255" in Lwt.fail (Error_reply "no acceptable authentication method")
    in
    let refuse code why = let* () = write (error_reply code) in Lwt.fail (Error_reply why) in
    (* again nothing before two bytes (fetch_from_buf_socks) *)
    let* vc = take r 2 in
    if vc.[0] <> '\005' then refuse 1 "not a SOCKS5 request"
    else
      let cmd = Char.code vc.[1] in
      if not (List.mem cmd [ 0x01; 0x02; 0x03; 0xF0; 0xF1 ]) then refuse 1 (Printf.sprintf "unknown command %d" cmd)
      else
        let* rsv = take r 1 in
        if rsv <> "\000" then refuse 1 "reserved octet not 0"
        else
          let* a = take r 1 in
          let atyp = Char.code a.[0] in
          let* host =
            match atyp with
            | 1 -> let* a = take r 4 in Lwt.return (Ipaddr.V4.to_string (Ipaddr.V4.of_octets_exn a))
            | 3 -> let* l = take r 1 in take r (Char.code l.[0])
            | 4 -> let* a = take r 16 in Lwt.return ("[" ^ Ipaddr.V6.to_string (Ipaddr.V6.of_octets_exn a) ^ "]")
            | _ -> refuse 1 (Printf.sprintf "unknown address type %d" atyp)
          in
          let* p = take r 2 in
          let port = String.get_uint16_be p 0 in
          let req command host = Lwt.return { command; auth; atyp; host; port; leftover = r.buf } in
          match cmd with
          | 0x01 -> req Connect host
          | 0x02 | 0x03 -> refuse 7 (Printf.sprintf "command %d (BIND or UDP ASSOCIATE) not supported" cmd)
          | _ ->
              (* C keeps a name as a C string: it ends at a NUL *)
              let host = match String.index_opt host '\000' with Some i -> String.sub host 0 i | None -> host in
              if cmd = 0xF1 && addr_parse host = None then refuse 8 "RESOLVE_PTR of something not an IP address"
              else if not (valid_dest host) then refuse 1 "malformed host name"
              else req (if cmd = 0xF0 then Resolve else Resolve_ptr) host

let reply_ok = "\005\000\000\001\000\000\000\000\000\000"
let reply_fail = "\005\001\000\001\000\000\000\000\000\000"

(* ---- the answer to a RESOLVE or RESOLVE_PTR (C tor's
   connection_ap_handshake_socks_resolved): BND.PORT 0, no TTL ---- *)

let resolved_ipv4 a = "\005\000\000\001" ^ Ipaddr.V4.to_octets a ^ "\000\000"
let resolved_ipv6 a = "\005\000\000\004" ^ Ipaddr.V6.to_octets a ^ "\000\000"
let resolved_ip = function Ipaddr.V4 a -> resolved_ipv4 a | Ipaddr.V6 a -> resolved_ipv6 a

let resolved_hostname n =
  if String.length n > 255 then invalid_arg "Socks.resolved_hostname";
  Printf.sprintf "\005\000\000\003%c%s\000\000" (Char.chr (String.length n)) n

(* every failure: REP 4 (host unreachable) and the rest zero, ATYP too *)
let resolve_failed = "\005\004\000\000\000\000\000\000\000\000"

(* What C tor's client answers to a RESOLVED (connection_edge_process_resolved_cell
   and connection_ap_handshake_socks_got_resolved_cell): Ok reply, or Error
   why (then [resolve_failed]). Internal addresses are dropped first
   (ClientDNSRejectInternalAddresses); an error counts only with no answer.
   A reverse lookup takes the first host name; a lookup the first IPv4
   answer, or the first IPv6 one if there is none, the other way round on a
   PreferIPv6 port. Every port takes both families (IPv4Traffic and
   IPv6Traffic are on by default on a C tor SocksPort). *)
let resolved_reply ~ptr ~prefer_ipv6 ((answers : (Tor.Circuit.answer * int) list), err) =
  let kept =
    List.filter
      (function
        | Tor.Circuit.Ipv4 a, _ -> not (dns_internal (Ipaddr.V4 a))
        | Tor.Circuit.Ipv6 a, _ -> not (dns_internal (Ipaddr.V6 a))
        | Tor.Circuit.Hostname _, _ -> true)
      answers
  in
  let first f = List.find_map (fun (a, _) -> f a) kept in
  if answers <> [] && kept = [] then Error "only internal addresses in the answer"
  else if err <> 0 then Error (Printf.sprintf "the exit's answer: error 0x%X" err)
  else if ptr then
    match first (function Tor.Circuit.Hostname n -> Some n | _ -> None) with
    | Some n -> Ok (resolved_hostname n)
    | None -> Error "no host name in the answer"
  else
    let v4 = first (function Tor.Circuit.Ipv4 a -> Some (resolved_ipv4 a) | _ -> None)
    and v6 = first (function Tor.Circuit.Ipv6 a -> Some (resolved_ipv6 a) | _ -> None) in
    match if prefer_ipv6 then (match v6 with Some _ -> v6 | None -> v4) else match v4 with Some _ -> v4 | None -> v6 with
    | Some reply -> Ok reply
    | None -> Error "no address in the answer"
