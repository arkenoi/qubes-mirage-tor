(* Offline checks of the onion-service client (tor/hs.ml, tor/keccak.ml).
   Vectors: SHAKE-256, SHA3-256 and the blinding factor from Python's hashlib
   (scratch script, stdlib only); blinded keys from Tor's
   src/test/ed25519_vectors.inc; the address from Tor's hs_build_address.py.
   hs-ntor is checked against the service side written from rend-spec-v3.
   The live check is torcat hsdesc / onion. *)

(* SHAKE-256 and SHA3-256 from Python's hashlib; input = det len 3 *)
let shake_vectors = [
  (0, 32, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
  (0, 64, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be");
  (0, 200, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853349ec75546f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16cf86f3d122109e3b1fdd943b6aec468a2d621a7c06c6a957c62b54dafc3be87567d677231395f6147293b68ceab7a9e0c58d864e8efde4e1b9a46cbe854713672f5caaae314ed9083dab");
  (1, 32, "db4252337900d8ab7f609d170135d459a6798945d5a574d4a9db7b623c754d07");
  (1, 64, "db4252337900d8ab7f609d170135d459a6798945d5a574d4a9db7b623c754d078fb2239762994969a1f372801817bb304f5b549a6bb5cb7c69950c5f439caf19");
  (1, 200, "db4252337900d8ab7f609d170135d459a6798945d5a574d4a9db7b623c754d078fb2239762994969a1f372801817bb304f5b549a6bb5cb7c69950c5f439caf192455668cbfe3f6cce5a3c45d15411243dd4174f8e697af999a0b40d0c0b91828c53d08f286986544b961c7b9c86d789936b6e8a4a3a981cbf8e83442a9392f5b6fc61c9a1c3247a3c8dda02514cd9471c6d1bdad7fe09eaaddc474190995d5f57b38b52fc5d31488c6cf13afa621d5010005b69d94406a54b4bf8fe57a73a882c7591b1ddec112b7");
  (135, 32, "20fd8e5ecdbdee354fb96ddb9da07d0ba6cf7edbdacdbb27faf3860f63b53b40");
  (135, 64, "20fd8e5ecdbdee354fb96ddb9da07d0ba6cf7edbdacdbb27faf3860f63b53b40118039471eb683166687e8495379070c9df8c88d4e00aa4de7e69e13fb18eb1d");
  (135, 200, "20fd8e5ecdbdee354fb96ddb9da07d0ba6cf7edbdacdbb27faf3860f63b53b40118039471eb683166687e8495379070c9df8c88d4e00aa4de7e69e13fb18eb1d5dff212a1231cea89f10919fecf9af8386bf311e841c12b163e08b2ddaedfb8ec6a0b657b33dbb10e80e16c7782150e8c694db12c659dcdcbf1c520a3fce7d48a34caf6794faf83e463881e2ecb0fe5104c9fcdc32b3cca5695ff969c8d31ce94e6ee6afe87948f3940f93b14e063820f9e5fa66f5c7746e1c8e919356dbdb0df280d2f8f08bbca9");
  (136, 32, "b272138b4f694ab2536471e5e921336a2e0a74ae903866df23921b1d58570f4f");
  (136, 64, "b272138b4f694ab2536471e5e921336a2e0a74ae903866df23921b1d58570f4f7da86141f08394f3fa1edb41bad8c4b48ffd766fe44f6e1e895189a77097bbe1");
  (136, 200, "b272138b4f694ab2536471e5e921336a2e0a74ae903866df23921b1d58570f4f7da86141f08394f3fa1edb41bad8c4b48ffd766fe44f6e1e895189a77097bbe1deac178f94553278100bec69d8d8d741bf23251d9fc9bae0eca5178fa5c4d3739ea1d253ab4c7c78d6e78c6c9c9418cd676581ffb80d5a1d856800f825a8caea29b7b89f6a8e4a87e50d4ffef1e83421c6363351de5811b3b4a2d633b9a1b2499a3de81dd587e0dd09a26550beb59a2b0312d4954c0e23f80cfb56c683dc66e0ee4643face8e7963");
  (137, 32, "23ab052bb8872a75441ff7e8f94093e40765ebb98a021e7df5a27dd1ae495d4d");
  (137, 64, "23ab052bb8872a75441ff7e8f94093e40765ebb98a021e7df5a27dd1ae495d4d61b21a9c8c14d622a1eb0c3895aa12c8cf5336ac42af06b31dfe5d03e907c209");
  (137, 200, "23ab052bb8872a75441ff7e8f94093e40765ebb98a021e7df5a27dd1ae495d4d61b21a9c8c14d622a1eb0c3895aa12c8cf5336ac42af06b31dfe5d03e907c209c8130c5eaa6054858074da2458f2a7d7e57a690a05e56174fbb9064c0552c39e4d2adb260dbd6cea5e455a2a2200dd972e199464f97400cff35aff76dd563c19b20dff3b1998ace34791cd35bce9ba55d012b0991775d21ef97ee1d01cdd1ca7137195d2fd1c64b184c0d292fe9fa8599872a44d9ac2298c02dd7d0a491d0b6f82a4ce18eed43781");
  (300, 32, "f59b99fb33cf57882a49f25afa6582b2cacc79b643e89fff5c09eccf03fcd2ea");
  (300, 64, "f59b99fb33cf57882a49f25afa6582b2cacc79b643e89fff5c09eccf03fcd2eada84d60db6bf20cc084c1826453d26d113de376952a8a493e914f3bb845c05c4");
  (300, 200, "f59b99fb33cf57882a49f25afa6582b2cacc79b643e89fff5c09eccf03fcd2eada84d60db6bf20cc084c1826453d26d113de376952a8a493e914f3bb845c05c40f17080db55e84792a778a2f7896873a01896027af1774749ec42279ccd84045b65e9c48c60b654e595beb46afa9c7bb5e3715f6166708f4d2f915ac6f3c2c3d6da4fb0c5dfb72b9a8847adef8b2b545e3b3e24e9f042b32c211d0a2db91c0e4cead6b23161f0371a37816789a49b9aaa0b4ed78740dc0b3e9e88278f97522e49b86e30113ffb791");
]
let sha3_vectors = [
  (0, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
  (1, "e3ed56bd086d8958483a12734fa0ae7f5c8bb160ef9092c67e82ed9b19e4c7b2");
  (135, "85e5237fae868d854727dc7198be474a9f936dac8667509dc5b9c9cb2d7e4b13");
  (136, "6065e86eb159dde7a3398f681de6441718586bf27eeaefbd9c6071d5e5dab5a0");
  (137, "be26448c730e9b8c4888991c350839af94d1c94c590fc1f8613af327b2436198");
  (300, "d2ff68245a87c9302b0e23bc5a1d921f6e23326a3938de49a0bc8c91f931aa82");
]
let blind_pk = "c2247870536a192d142d056abefca68d6193158e7c1a59c1654c954eccaff894"
let blind_params = [ (* period, length, param *)
  (19000, 1440, "ba3b256d9a7314bc594b80d0f375fe9acd0cc506627572772e0042f3b4ad5d97");
  (20447, 1440, "e14785bc7ce4ef39994db9c125def1b635878bb5b8fe0fa7c8994dfcb7bc3d82");
  (7, 30, "f5e5e57113eb1bbbfe17586913828f1ca5d7e0e16ec3fc85f6a06d3a486eee11");
]
let blind_cred = "a6dfabd488263a26526348b27fd3df4d5d21cc13991a35685700ff1f8605eaf5"
let mac_vector = (* key = det 225 9, msg *) ("tor-hs-ntor-curve25519-sha3-256-1:hs_key_extract", "06fe16d99e1ce842c2683706a83d005a155772f1902442af6f2986b779a7f8cd")
let address_vector = ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid")

let ed25519_public_keys = [
"c2247870536a192d142d056abefca68d6193158e7c1a59c1654c954eccaff894";
"1519a3b15816a1aafab0b213892026ebf5c0dc232c58b21088d88cb90e9b940d";
"081faa81992e360ea22c06af1aba096e7a73f1c665bc8b3e4e531c46455fd1dd";
"73cfa1189a723aad7966137cbffa35140bb40d7e16eae4c40b79b5f0360dd65a";
"66c1a77104d86461b6f98f73acf3cd229c80624495d2d74d6fda1e940080a96b";
"d21c294db0e64cb2d8976625786ede1d9754186ae8197a64d72f68c792eecc19";
"c4d58b4cf85a348ff3d410dd936fa460c4f18da962c01b1963792b9dcc8a6ea6";
"95126f14d86494020665face03f2d42ee2b312a85bc729903eb17522954a1c4a";
"95126f14d86494020665face03f2d42ee2b312a85bc729903eb17522954a1c4a";
"95126f14d86494020665face03f2d42ee2b312a85bc729903eb17522954a1c4a";
]
let ed25519_blinding_params = [
"54a513898b471d1d448a2f3c55c1de2c0ef718c447b04497eeb999ed32027823";
"831e9b5325b5d31b7ae6197e9c7a7baf2ec361e08248bce055908971047a2347";
"ac78a1d46faf3bfbbdc5af5f053dc6dc9023ed78236bec1760dadfd0b2603760";
"f9c84dc0ac31571507993df94da1b3d28684a12ad14e67d0a068aba5c53019fc";
"b1fe79d1dec9bc108df69f6612c72812755751f21ecc5af99663b30be8b9081f";
"81f1512b63ab5fb5c1711a4ec83d379c420574aedffa8c3368e1c3989a3a0084";
"97f45142597c473a4b0e9a12d64561133ad9e1155fe5a9807fe6af8a93557818";
"3f44f6a5a92cde816635dfc12ade70539871078d2ff097278be2a555c9859cd0";
"0000000000000000000000000000000000000000000000000000000000000000";
"1111111111111111111111111111111111111111111111111111111111111111";
]
let ed25519_blinded_public_keys = [
"1fc1fa4465bd9d4956fdbdc9d3acb3c7019bb8d5606b951c2e1dfe0b42eaeb41";
"1cbbd4a88ce8f165447f159d9f628ada18674158c4f7c5ead44ce8eb0fa6eb7e";
"c5419ad133ffde7e0ac882055d942f582054132b092de377d587435722deb028";
"3e08d0dc291066272e313014bfac4d39ad84aa93c038478a58011f431648105f";
"59381f06acb6bf1389ba305f70874eed3e0f2ab57cdb7bc69ed59a9b8899ff4d";
"2b946a484344eb1c17c89dd8b04196a84f3b7222c876a07a4cece85f676f87d9";
"c6b585129b135f8769df2eba987e76e089e80ba3a2a6729134d3b28008ac098e";
"0eefdc795b59cabbc194c6174e34ba9451e8355108520554ec285acabebb34ac";
"312404d06a0a9de489904b18d5233e83a50b225977fa8734f2c897a73c067952";
"952a908a4a9e0e5176a2549f8f328955aca6817a9fdc59e3acec5dec50838108";
]

(* ---- checks ---- *)

let failures = ref 0
let pass s = Printf.printf "PASS %s\n%!" s
let fail s = incr failures; Printf.printf "FAIL %s\n%!" s
let check name b = if b then pass name else fail name
let hex s = String.lowercase_ascii (Tor.Wire.hex s)
let unhex = Tor.Wire.of_hex
let det n salt = String.init n (fun i -> Char.chr (((i * 7) + salt) mod 251))
let sha3 = Tor.Hs.sha3

let () =
  Mirage_crypto_rng_unix.use_default ();
  (* SHAKE-256 against hashlib, across the 136-byte rate boundary *)
  List.iter
    (fun (inlen, outlen, want) ->
      check (Printf.sprintf "shake256 in=%d out=%d" inlen outlen) (hex (Tor.Keccak.shake256 (det inlen 3) outlen) = want))
    shake_vectors;
  List.iter
    (fun (inlen, want) ->
      let m = det inlen 3 in
      check (Printf.sprintf "sha3-256 in=%d (Keccak, digestif, hashlib)" inlen)
        (hex (Tor.Keccak.sha3_256 m) = want && hex (sha3 m) = want))
    sha3_vectors;
  (* Tor's ed25519 blinding vectors: blinded = clamp(param) * A *)
  List.iteri
    (fun i ((pk, param), want) ->
      check (Printf.sprintf "blind_public, Tor vector %d" i)
        (Tor.Hs.blind_public ~param:(unhex param) (unhex pk) = Some (unhex want)))
    (List.combine (List.combine ed25519_public_keys ed25519_blinding_params) ed25519_blinded_public_keys);
  (* point encoding round trip *)
  List.iter
    (fun pk -> check "decode/encode round trip" (Option.map Tor.Hs.Point.encode (Tor.Hs.Point.decode (unhex pk)) = Some (unhex pk)))
    ed25519_public_keys;
  (* the blinding factor for a time period, against hashlib *)
  List.iter
    (fun (period, length, want) ->
      check (Printf.sprintf "blind_param period %d length %d" period length)
        (hex (Tor.Hs.blind_param ~pubkey:(unhex blind_pk) ~period ~length) = want))
    blind_params;
  check "credential" (hex (sha3 ("credential" ^ unhex blind_pk)) = blind_cred);
  (let msg, want = mac_vector in
   check "MAC = H(INT_8(len k) | k | m)" (hex (Tor.Hs.mac ~key:(det 225 9) msg) = want));
  (* onion addresses *)
  (let pub, addr = address_vector in
   check "address checksum (Tor's hs_build_address vector)" (Tor.Hs.parse_address (addr ^ ".onion") = Ok (unhex pub));
   check "address, subdomain and upper case" (Tor.Hs.parse_address ("www." ^ String.uppercase_ascii addr ^ ".onion.") = Ok (unhex pub));
   let bad = String.mapi (fun i c -> if i = 10 then (if c = 'a' then 'b' else 'a') else c) addr in
   check "address with a bad checksum refused" (Result.is_error (Tor.Hs.parse_address (bad ^ ".onion")));
   check "v2-length address refused" (Result.is_error (Tor.Hs.parse_address "expyuzz4wqqyqhjn.onion"));
   check "not an onion" (Result.is_error (Tor.Hs.parse_address "example.com"));
   (* A plus the point of order 2, (0, -1): same service, another key *)
   let module P = Tor.Hs.Point in
   match P.decode (unhex pub) with
   | None -> fail "decode address key"
   | Some a ->
       let t = P.add a { P.x = Z.zero; y = Z.(sub P.p one) } in
       let k = P.encode t in
       let cks = String.sub (sha3 (".onion checksum" ^ k ^ "\003")) 0 2 in
       let b32 =
         let alphabet = "abcdefghijklmnopqrstuvwxyz234567" and raw = k ^ cks ^ "\003" in
         String.init 56 (fun i ->
             let bit = i * 5 in
             let byte = bit / 8 and off = bit mod 8 in
             let w = (Char.code raw.[byte] lsl 8) lor if byte + 1 < 35 then Char.code raw.[byte + 1] else 0 in
             alphabet.[(w lsr (11 - off)) land 31])
       in
       check "base32 encoder of the test matches" (Tor.Hs.base32_decode b32 = Some (k ^ cks ^ "\003"));
       check "address with a torsion component refused"
         (Tor.Hs.parse_address (b32 ^ ".onion") = Error "onion address key has a torsion component"));
  (* time periods: the spec's example, 2016-04-13 11:15:01 UTC is period 16903 *)
  let cons ?(params = []) ?prev ?cur va =
    { Tor.Netdoc.valid_after = va; fresh_until = va +. 3600.; valid_until = va +. 10800.; relays = [||]; weights = [];
      params; srv_previous = prev; srv_current = cur; digest_sha256 = ""; digest_sha1 = ""; signatures = [] }
  in
  check "time period, spec example" ((Tor.Hs.current_period (cons 1460546101.)).num = 16903);
  check "hsdir_interval parameter (C tor's spelling)"
    ((Tor.Hs.current_period (cons ~params:[ ("hsdir_interval", 720) ] 1460546101.)).length = 720);
  check "hsdir-interval (the spec text's spelling) ignored"
    ((Tor.Hs.current_period (cons ~params:[ ("hsdir-interval", 720) ] 1460546101.)).length = 1440);
  (* the SRV for fetching: 00:00-12:00 UTC the previous, 12:00-24:00 the current *)
  let prev = String.make 32 'p' and cur = String.make 32 'c' in
  let day = 1460505600. (* 2016-04-13 00:00 UTC *) in
  let srv_at h = let c = cons ~prev ~cur (day +. (h *. 3600.)) in Tor.Hs.srv_for_fetch c (Tor.Hs.current_period c) in
  check "SRV at 01:00 is the previous" (srv_at 1. = prev);
  check "SRV at 11:00 is the previous" (srv_at 11. = prev);
  check "SRV at 12:00 is the current" (srv_at 12. = cur);
  check "SRV at 23:00 is the current" (srv_at 23. = cur);
  (let c = cons (day +. 3600.) in
   let tp = Tor.Hs.current_period c in
   check "disaster SRV" (Tor.Hs.srv_for_fetch c tp = sha3 ("shared-random-disaster" ^ Tor.Hs.int8 1440 ^ Tor.Hs.int8 tp.num)));
  (* the ring: spread relays after the service index, wrapping, no relay twice *)
  (let relay i =
     { Tor.Netdoc.nickname = Printf.sprintf "r%d" i; rsa_id = Printf.sprintf "%020d" i; ip = Ipaddr.V4.localhost;
       or_port = 9001; dir_port = 0; flags = [ "HSDir" ]; bw = 1; md_digest = "" }
   in
   let rs = List.init 12 (fun i -> (relay i, sha3 (string_of_int i))) in
   let tp = { Tor.Hs.num = 20000; length = 1440 } and srv = sha3 "srv" and blinded = sha3 "blinded" in
   let got = Tor.Hs.responsible ~relays:rs ~srv ~tp ~blinded ~n_replicas:2 ~spread:3 in
   let ring =
     List.sort compare (List.map (fun ((r : Tor.Netdoc.relay), ed) -> (Tor.Hs.relay_index ~ed_id:ed ~srv tp, r.nickname)) rs)
   in
   let after key =
     let rec go = function [] -> List.map snd ring | (i, n) :: rest -> if compare i key >= 0 then n :: List.map snd rest @ List.map snd ring else go rest in
     go ring
   in
   let pick acc replica =
     let key = Tor.Hs.service_index ~blinded ~replica tp in
     let rec take n l acc' = match l with _ when n = 0 -> acc' | [] -> acc' | x :: rest -> if List.mem x acc' then take n rest acc' else take (n - 1) rest (acc' @ [ x ]) in
     take 3 (after key) acc
   in
   let want = pick (pick [] 1) 2 in
   check "hash ring: 2 replicas x spread 3, distinct" (List.map (fun (r : Tor.Netdoc.relay) -> r.nickname) got = want && List.length got = 6));
  (* hs-ntor: the client against the service side written from the spec *)
  (let x = sha3 "x" and bsec = sha3 "b" and ysec = sha3 "y" and auth = sha3 "auth" and subcred = sha3 "subcred" in
   let pub s = match Mirage_crypto_ec.X25519.secret_of_octets s with Ok (_, p) -> p | Error _ -> assert false in
   let sec s = match Mirage_crypto_ec.X25519.secret_of_octets s with Ok (k, _) -> k | Error _ -> assert false in
   let exp k p = match Mirage_crypto_ec.X25519.key_exchange (sec k) p with Ok s -> s | Error _ -> assert false in
   let b = pub bsec and y = pub ysec in
   let ip =
     { Tor.Hs.lspecs = ""; ip = Ipaddr.V4.localhost; port = 1; rsa_id = String.make 20 'r'; ed_id = None;
       onion_key = String.make 32 'o'; auth_key = auth; enc_key = b }
   in
   let cookie = String.make 20 'c' and rp_key = String.make 32 'k' in
   let rp_lspecs = Tor.Hs.lspecs_of ~ip:Ipaddr.V4.localhost ~port:443 ~rsa_id:(String.make 20 'i') ~ed_id:(Some (String.make 32 'e')) in
   match Tor.Hs.introduce1 ~x ~subcred ip ~cookie ~rp_onion_key:rp_key ~rp_lspecs () with
   | Error e -> fail ("introduce1: " ^ e)
   | Ok (st, cell) ->
       (* the service: header, X, ENCRYPTED_DATA, MAC *)
       let hlen = 20 + 1 + 2 + 32 + 1 in
       let xpub = String.sub cell hlen 32 in
       let enc = String.sub cell (hlen + 32) (String.length cell - hlen - 32 - 32) in
       let tag = String.sub cell (String.length cell - 32) 32 in
       let secret = String.concat "" [ exp bsec xpub; auth; xpub; b; Tor.Hs.protoid ] in
       let keys = Tor.Keccak.shake256 (secret ^ Tor.Hs.t_hsenc ^ Tor.Hs.m_hsexpand ^ subcred) 64 in
       let mac_ok = Tor.Hs.mac ~key:(String.sub keys 32 32) (String.sub cell 0 (String.length cell - 32)) = tag in
       let module C = Mirage_crypto.AES.CTR in
       let plain = C.decrypt ~key:(C.of_secret (String.sub keys 0 32)) ~ctr:(C.ctr_of_octets (String.make 16 '\000')) enc in
       check "INTRODUCE1: header (zero legacy id, ed25519 auth key, no extensions)"
         (String.sub cell 0 hlen = String.make 20 '\000' ^ "\002\000\032" ^ auth ^ "\000");
       check "INTRODUCE1: MAC from LEGACY_KEY_ID to the end of ENCRYPTED_DATA" mac_ok;
       check "INTRODUCE1: plaintext layout (cookie, no extensions, ntor key, link specifiers)"
         (Tor.Wire.starts_with ~prefix:(cookie ^ "\000\001\000\032" ^ rp_key ^ rp_lspecs) plain);
       check "INTRODUCE1: header and plaintext padded to 246 bytes" (hlen + String.length plain = 246);
       (* the service's reply, from the spec's formulas *)
       let rend = String.concat "" [ exp ysec xpub; exp bsec xpub; auth; b; xpub; y; Tor.Hs.protoid ] in
       let verify = Tor.Hs.mac ~key:rend Tor.Hs.t_hsverify in
       let auth_mac = Tor.Hs.mac ~key:(String.concat "" [ verify; auth; b; y; xpub; Tor.Hs.protoid; "Server" ]) Tor.Hs.t_hsmac in
       let seed = Tor.Hs.mac ~key:rend Tor.Hs.t_hsenc in
       (match Tor.Hs.rendezvous2 st (y ^ auth_mac) with
       | Error e -> fail ("RENDEZVOUS2: " ^ e)
       | Ok layer ->
           (* the service's keys: it encrypts with Kb, the client decrypts with Kb *)
           let k = Tor.Keccak.shake256 (seed ^ Tor.Hs.m_hsexpand) 128 in
           let service = Tor.Crypto.layer_of_hs_keys ~df:(String.sub k 32 32) ~db:(String.sub k 0 32) ~kf:(String.sub k 96 32) ~kb:(String.sub k 64 32) in
           (* a cell from the service: sealed with the service's forward (= our Kb/Db) *)
           let plain = Tor.Cell.Relay.encode_plain { Tor.Cell.Relay.rcmd = 2; stream = 7; data = "hello" } in
           let sealed, _ = Tor.Crypto.seal [| service |] 0 plain in
           (match Tor.Crypto.unseal [| layer |] sealed with
           | Some (0, p, _) ->
               check "end-to-end hop: a cell from the service decrypts and authenticates"
                 (match Tor.Cell.Relay.decode_plain p with Ok m -> m.rcmd = 2 && m.stream = 7 && m.data = "hello" | Error _ -> false)
           | _ -> fail "end-to-end hop: a cell from the service decrypts and authenticates"));
       check "RENDEZVOUS2 with a wrong AUTH refused" (Result.is_error (Tor.Hs.rendezvous2 st (y ^ String.make 32 '\000'))));
  (* .onion never into BEGIN or RESOLVE at an exit *)
  List.iter
    (fun h -> check (Printf.sprintf "BEGIN/RESOLVE refuse %S" h) (Tor.Circuit.onion_name h))
    [ "onion"; "x.onion"; "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.ONION."; "a.b.onion" ];
  List.iter
    (fun h -> check (Printf.sprintf "BEGIN/RESOLVE allow %S" h) (not (Tor.Circuit.onion_name h)))
    [ "example.com"; "onion.example"; "notonion"; "x.onionx" ];
  check "Hs.is_onion agrees" (Tor.Hs.is_onion "X.Onion." && not (Tor.Hs.is_onion "onion.example"));
  if !failures > 0 then (Printf.printf "%d FAILED\n" !failures; exit 1) else print_endline "all passed"
