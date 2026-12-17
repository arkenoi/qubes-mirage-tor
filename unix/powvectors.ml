(* GENERATED, do not edit: onion-service PoW test vectors, written by a
   stdlib Python script kept outside this repository (it reads local copies
   of the C tor and Arti trees as data).
   Sourced: extracted by script from the test files of C tor 7102877824d05ede173efa22c5dbe10e8109daf8
   and Arti a05ea669a265b75cebcec4c20bc2f5fc2f6561a1, each with its file:line: C tor's own tests
   (3-clause BSD), HashX's and Equi-X's tests in C tor's src/ext/equix and
   Arti's hashx and equix crates (LGPL-3.0), Arti's other crates (MIT or
   Apache-2.0). Derived: from a stdlib Python model that
   reproduces every sourced vector, and from Python's hashlib. Byte
   strings are hex. *)

let tor_commit = "7102877824d05ede173efa22c5dbe10e8109daf8"
let arti_commit = "a05ea669a265b75cebcec4c20bc2f5fc2f6561a1"

(* seed, input, 8-byte output (test_crypto.c, seeds strlen) *)
let hashx8 = [
  ("", 0x0000000000000000L, "466cc2021c268560", "tor:src/test/test_crypto.c:2966");
  ("61", 0x0000000000000000L, "b2a110ee695c475c", "tor:src/test/test_crypto.c:2967");
  ("6162", 0x0000000000000000L, "57c77f7e0d2c1727", "tor:src/test/test_crypto.c:2968");
  ("616263", 0x0000000000000000L, "ef560991338086d1", "tor:src/test/test_crypto.c:2969");
  ("", 0x00000000000003e7L, "304068b62bc4874e", "tor:src/test/test_crypto.c:2970");
  ("61", 0x00000000000003e7L, "c8b66a8eb4bba304", "tor:src/test/test_crypto.c:2971");
  ("6162", 0x00000000000003e7L, "26c1f7031f0b3645", "tor:src/test/test_crypto.c:2972");
  ("616263", 0x00000000000003e7L, "de84f9d286b39ab5", "tor:src/test/test_crypto.c:2973");
  ("616263", 0xffffffffffffffffL, "f756c266a3cb3b5a", "tor:src/test/test_crypto.c:2974");
]
(* seed, input, 32-byte output (HASHX_SIZE 32: the first 8 bytes are tor's) *)
let hashx32 = [
  ("546869732069732061207465737400", 0x000000000001e240L, "aebdd50aa67c93afb82a4c534603b65e46decd584c55161c526ebc099415ccf1", "tor:src/ext/equix/hashx/src/tests.c:75");
  ("546869732069732061207465737400", 0x0000000000000000L, "2b2f54567dcbea98fdb5d5e5ce9a65983c4a4e35ab1464b1efb61e83b7074bb2", "tor:src/ext/equix/hashx/src/tests.c:90");
  ("4c6f72656d20697073756d20646f6c6f722073697420616d657400", 0x000000000001e240L, "ab3d155bf4bbb0aa3a71b7801089826186e44300e6932e6ffd287cf302bbb0ba", "tor:src/ext/equix/hashx/src/tests.c:111");
  ("4c6f72656d20697073756d20646f6c6f722073697420616d657400", 0x0db4da5f4b717715L, "8dfef0497c323274a60d1d93292b68d9a0496379ba407b4341cf868a14d30113", "tor:src/ext/equix/hashx/src/tests.c:126");
  ("6c6c6f6d706d62", 0xce3917d056269f6eL, "cafda60c4c351be4ccdc8a9375fd9aea830200dc472da04651150868591bd32f", "arti:crates/hashx/tests/hashx_gen.rs:73-76");
  ("6e716778676c", 0x502d1f959c141a1bL, "73c0aa53b1c6a667e85c5c4d4263e0029b6c117ff29ca3d6f7c89db87500feea", "arti:crates/hashx/tests/hashx_gen.rs:80-83");
  ("7961746d656264", 0xc431100bf283cd89L, "3792c60a2616b04a8eebfb76ce11f7cb7786fd3d767a47f10a4f63db50a36e11", "arti:crates/hashx/tests/hashx_gen.rs:87-90");
  ("6a76616e6d7462", 0x399b83de5eb85d81L, "24d1ce6019c3ceb4be0af9ea57ee636472902cce04c10cee97b07eb141904e2d", "arti:crates/hashx/tests/hashx_gen.rs:94-97");
  ("616d6674626b", 0x81d20d7110e3c280L, "04458aa05b54322ca87cd773d0177f223df0c930b4db6e0371ecb3c2cc653770", "arti:crates/hashx/tests/hashx_gen.rs:101-104");
  ("656272617a7561", 0xebc19ba9cafb0863L, "41cb0b4b24551d26b0a98a57b4da5d22d03883a0626ed674995a6d8688b38bf9", "arti:crates/hashx/tests/hashx_gen.rs:108-111");
  ("7a73616b696564", 0xd190bb98e2d7ebdfL, "1c4b22f9710ef2a8fc54296e64b62580a1aaadc66ab4031549e9e30c57c2cc18", "arti:crates/hashx/tests/hashx_gen.rs:115-118");
  ("776c6d61716862", 0xf9b239ca5919578cL, "1cf2a67e5836a0486580bde5a7e51551cf269eb05d53c8872375e11137f41937", "arti:crates/hashx/tests/hashx_gen.rs:122-125");
  ("657a66767678", 0x06b4a7079456083bL, "c0d2d29ce6d67d0ae6bf178b4d61359dd0e4631d7f2aab936b04c480c7259603", "arti:crates/hashx/tests/hashx_gen.rs:129-132");
  ("6a787a6f646463", 0x1e37c61f64bb59c6L, "c3a9c90b17a74be31ad538d5d569dca7e77332ff92e4f68793ca0049b7a1a0cd", "arti:crates/hashx/tests/hashx_gen.rs:136-139");
]
(* seed, input, first output word (Arti hashx_vectors.rs) *)
let hashx_u64 = [
  ("546869732069732061207465737400", 0x0000000000000000L, 0x98eacb7d56542f2bL, "arti:crates/hashx/tests/hashx_vectors.rs:22");
  ("546869732069732061207465737400", 0x000000000001e240L, 0xaf937ca60ad5bdaeL, "arti:crates/hashx/tests/hashx_vectors.rs:23");
  ("4c6f72656d20697073756d20646f6c6f722073697420616d657400", 0x000000000001e240L, 0xaab0bbf45b153dabL, "arti:crates/hashx/tests/hashx_vectors.rs:32");
  ("4c6f72656d20697073756d20646f6c6f722073697420616d657400", 0x0db4da5f4b717715L, 0x7432327c49f0fe8dL, "arti:crates/hashx/tests/hashx_vectors.rs:33");
]
(* seed, accepted by the generator *)
let hashx_seeds = [
  ("f8050000", true, "tor:src/ext/equix/hashx/src/tests.c:242");
  ("f9050000", false, "tor:src/ext/equix/hashx/src/tests.c:244");
  ("5d930200", false, "tor:src/ext/equix/hashx/src/tests.c:246");
  ("5e930200", true, "tor:src/ext/equix/hashx/src/tests.c:248");
  ("63666c6e676962", false, "arti:crates/hashx/tests/hashx_gen.rs:28");
  ("717a6466736262", false, "arti:crates/hashx/tests/hashx_gen.rs:32");
  ("6b6c7779736661", false, "arti:crates/hashx/tests/hashx_gen.rs:36");
  ("696a756f726361", false, "arti:crates/hashx/tests/hashx_gen.rs:40");
  ("6e616976767763", false, "arti:crates/hashx/tests/hashx_gen.rs:44");
  ("6e6e62766564", false, "arti:crates/hashx/tests/hashx_gen.rs:48");
  ("6d68656c6874", false, "arti:crates/hashx/tests/hashx_gen.rs:52");
  ("706a6b7a627963", false, "arti:crates/hashx/tests/hashx_gen.rs:56");
  ("686e707a736e", false, "arti:crates/hashx/tests/hashx_gen.rs:60");
  ("71666a736676", false, "arti:crates/hashx/tests/hashx_gen.rs:64");
  ("6c6c6f6d706d62", true, "arti:crates/hashx/tests/hashx_gen.rs:73-76");
  ("6e716778676c", true, "arti:crates/hashx/tests/hashx_gen.rs:80-83");
  ("7961746d656264", true, "arti:crates/hashx/tests/hashx_gen.rs:87-90");
  ("6a76616e6d7462", true, "arti:crates/hashx/tests/hashx_gen.rs:94-97");
  ("616d6674626b", true, "arti:crates/hashx/tests/hashx_gen.rs:101-104");
  ("656272617a7561", true, "arti:crates/hashx/tests/hashx_gen.rs:108-111");
  ("7a73616b696564", true, "arti:crates/hashx/tests/hashx_gen.rs:115-118");
  ("776c6d61716862", true, "arti:crates/hashx/tests/hashx_gen.rs:122-125");
  ("657a66767678", true, "arti:crates/hashx/tests/hashx_gen.rs:129-132");
  ("6a787a6f646463", true, "arti:crates/hashx/tests/hashx_gen.rs:136-139");
  ("74766664726a62", false, "arti:crates/equix/tests/equix_hash.rs:9");
  ("7a756e657568", false, "arti:crates/equix/tests/equix_hash.rs:13");
  ("61756762636763", false, "arti:crates/equix/tests/equix_hash.rs:17");
  ("6c6473707a6564", false, "arti:crates/equix/tests/equix_hash.rs:21");
  ("61656c6f736363", true, "arti:crates/equix/tests/equix_hash.rs:29");
  ("66797369786762", true, "arti:crates/equix/tests/equix_hash.rs:30");
  ("736e78756e7363", true, "arti:crates/equix/tests/equix_hash.rs:31");
  ("73646277776d62", true, "arti:crates/equix/tests/equix_hash.rs:32");
  ("627369706470", false, "arti:crates/equix/tests/tor_equix_vectors.rs:44");
  ("65737063656f62", false, "arti:crates/equix/tests/tor_equix_vectors.rs:45");
]
(* challenge, solutions in C's order (test_crypto_slow.c) *)
let equix_solve = [
  ("7a7a7a", [ [| 0xae21; 0xd392; 0x3215; 0xdd9c; 0x2f08; 0x93df; 0x232c; 0xe5dc |] ], "tor:src/test/test_crypto_slow.c:598");
  ("727272", [ [| 0x0873; 0x57a8; 0x73e0; 0x912e; 0x1ca8; 0xad96; 0x9abd; 0xd7de |] ], "tor:src/test/test_crypto_slow.c:601");
  ("717171", [  ], "tor:src/test/test_crypto_slow.c:604");
  ("30313233343536373839", [  ], "tor:src/test/test_crypto_slow.c:605");
  ("7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a", [  ], "tor:src/test/test_crypto_slow.c:606");
  ("", [ [| 0x0098; 0x3a4d; 0xc489; 0xcfba; 0x7ef3; 0xa498; 0xa00f; 0xec20 |]; [| 0x78d8; 0x8611; 0xa4df; 0xec19; 0x0927; 0xa729; 0x842f; 0xf771 |]; [| 0x54b5; 0xcc11; 0x1593; 0xe624; 0x9357; 0xb339; 0xb138; 0xed99 |] ], "tor:src/test/test_crypto_slow.c:607");
  ("61", [ [| 0x4b38; 0x8c81; 0x9255; 0xad99; 0x5ce7; 0xeb3e; 0xc635; 0xee38 |]; [| 0x3f9e; 0x659b; 0x9ae6; 0xb891; 0x63ae; 0x777c; 0x06ca; 0xc593 |]; [| 0x2227; 0xa173; 0x365a; 0xb47d; 0x1bb2; 0xa077; 0x0d5e; 0xf25f |] ], "tor:src/test/test_crypto_slow.c:612");
  ("616263", [ [| 0x371f; 0x8865; 0x8189; 0xfbc3; 0x26df; 0xe4c0; 0xab39; 0xfe5a |]; [| 0x2101; 0xb88f; 0xc525; 0xccb3; 0x5785; 0xa41e; 0x4fba; 0xed18 |] ], "tor:src/test/test_crypto_slow.c:617");
  ("61626365", [ [| 0x4fca; 0x72eb; 0x101f; 0xafab; 0x1add; 0x2d71; 0x75a3; 0xc978 |]; [| 0x17f1; 0x7aa6; 0x23e3; 0xab00; 0x7e2f; 0x917e; 0x16da; 0xda9e |]; [| 0x70ee; 0x7757; 0x8a54; 0xbd2b; 0x90e4; 0xe31e; 0x2085; 0xe47e |]; [| 0x62c5; 0x86d1; 0x5752; 0xe1f0; 0x12da; 0x8f33; 0x7336; 0xf161 |] ], "tor:src/test/test_crypto_slow.c:621");
  ("3031323334353637383930313233343536373839", [ [| 0x4803; 0x6775; 0xc5c9; 0xd1b0; 0x1bc3; 0xe4f6; 0x4027; 0xf5ad |]; [| 0x5a8a; 0x9542; 0xef99; 0xf0b9; 0x4905; 0x4e29; 0x2da5; 0xfbd5 |]; [| 0x4c79; 0xc935; 0x2bcb; 0xcd0f; 0x0362; 0x9fa9; 0xa62e; 0xf83a |]; [| 0x5878; 0x6edf; 0x1e00; 0xf5e3; 0x43de; 0x9212; 0xd01e; 0xfd11 |]; [| 0x0b69; 0x2d17; 0x01be; 0x6cb4; 0x0fba; 0x4a9e; 0x8d75; 0xa50f |] ], "tor:src/test/test_crypto_slow.c:627");
]
(* challenge, solution, expected verdict (Arti tor_equix_vectors.rs verify_only) *)
let equix_verify = [
  ("61", [| 0x2227; 0xa173; 0x365a; 0xb47d; 0x1bb2; 0xa077; 0x0d5e; 0xf25f |], "OK", "arti:crates/equix/tests/tor_equix_vectors.rs:12");
  ("61", [| 0x1bb2; 0xa077; 0x0d5e; 0xf25f; 0x2220; 0xa173; 0x365a; 0xb47d |], "FAIL_ORDER", "arti:crates/equix/tests/tor_equix_vectors.rs:21");
  ("61", [| 0x2220; 0xa173; 0x365a; 0xb47d; 0x1bb2; 0xa077; 0x0d5e; 0xf25f |], "FAIL_PARTIAL_SUM", "arti:crates/equix/tests/tor_equix_vectors.rs:30");
]
type pow_verify_c = { comment : string; claimed : int; validated : int; retval : int; seed : string;
  id : string; nonce : string; sol : string; encoded : string; src : string }
(* test_hs_pow.c: the service verdicts (with a replay cache) and the extension bodies *)
let pow_verify_c = [
  { comment = "All zero, expect invalid"; claimed = 1; validated = 0; retval = -1; seed = "0000000000000000000000000000000000000000000000000000000000000000"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "00000000000000000000000000000000"; sol = "00000000000000000000000000000000"; encoded = "0100000000000000000000000000000000000000010000000000000000000000000000000000000000"; src = "tor:src/test/test_hs_pow.c:279-289" };
  { comment = "Valid zero-effort solution"; claimed = 0; validated = 0; retval = 0; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "55555555555555555555555555555555"; sol = "4312f87ceab844c78e1c793a913812d7"; encoded = "015555555555555555555555555555555500000000aaaaaaaa4312f87ceab844c78e1c793a913812d7"; src = "tor:src/test/test_hs_pow.c:290-300" };
  { comment = "Valid high-effort solution"; claimed = 1000000; validated = 1000000; retval = 0; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "59217255555555555555555555555555"; sol = "0f3db97b9cac20c1771680a1a34848d3"; encoded = "0159217255555555555555555555555555000f4240aaaaaaaa0f3db97b9cac20c1771680a1a34848d3"; src = "tor:src/test/test_hs_pow.c:301-311" };
  { comment = "Reject replays"; claimed = 1000000; validated = 0; retval = -1; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "59217255555555555555555555555555"; sol = "0f3db97b9cac20c1771680a1a34848d3"; encoded = "0159217255555555555555555555555555000f4240aaaaaaaa0f3db97b9cac20c1771680a1a34848d3"; src = "tor:src/test/test_hs_pow.c:312-322" };
  { comment = "The claimed effort must exactly match what's in the challenge"; claimed = 99999; validated = 0; retval = -1; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "2eff9fdbc34326d9d2f18ed277469c63"; sol = "400cb091139f86b352119f6e131802d6"; encoded = "012eff9fdbc34326d9d2f18ed277469c630001869f86fb0acf400cb091139f86b352119f6e131802d6"; src = "tor:src/test/test_hs_pow.c:323-333" };
  { comment = "Otherwise good solution but with a corrupted nonce"; claimed = 100000; validated = 0; retval = -1; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "2eff9fdbc34326d9a2f18ed277469c63"; sol = "400cb091139f86b352119f6e131802d6"; encoded = "012eff9fdbc34326d9a2f18ed277469c63000186a086fb0acf400cb091139f86b352119f6e131802d6"; src = "tor:src/test/test_hs_pow.c:334-344" };
  { comment = "Corrected version of above"; claimed = 100000; validated = 100000; retval = 0; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "2eff9fdbc34326d9d2f18ed277469c63"; sol = "400cb091139f86b352119f6e131802d6"; encoded = "012eff9fdbc34326d9d2f18ed277469c63000186a086fb0acf400cb091139f86b352119f6e131802d6"; src = "tor:src/test/test_hs_pow.c:345-355" };
]
type pow_solve = { effort : int; first_nonce : string; seed : string; id : string; nonce : string;
  sol : string; src : string }
(* test_hs_pow_slow.c: the first nonce is the prefilled RNG's bytes *)
let pow_solve_c = [
  { effort = 0; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "55555555555555555555555555555555"; sol = "4312f87ceab844c78e1c793a913812d7"; src = "tor:src/test/test_hs_pow_slow.c:86-91" };
  { effort = 1; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "55555555555555555555555555555555"; sol = "84355542ab2b3f79532ef055144ac5ab"; src = "tor:src/test/test_hs_pow_slow.c:92-97" };
  { effort = 1; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111110"; nonce = "55555555555555555555555555555555"; sol = "115e4b70da858792fc205030b8c83af9"; src = "tor:src/test/test_hs_pow_slow.c:98-103" };
  { effort = 2; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "55555555555555555555555555555555"; sol = "4600a93a535ed76dc746c99942ab7de2"; src = "tor:src/test/test_hs_pow_slow.c:104-109" };
  { effort = 10; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "56555555555555555555555555555555"; sol = "128bbda5df2929c3be086de2aad34aed"; src = "tor:src/test/test_hs_pow_slow.c:110-115" };
  { effort = 10; first_nonce = "ffffffffffffffffffffffffffffffff"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "01000000000000000000000000000000"; sol = "203af985537fadb23f3ed5873b4c81ce"; src = "tor:src/test/test_hs_pow_slow.c:116-121" };
  { effort = 1337; first_nonce = "7fffffffffffffffffffffffffffffff"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "4111111111111111111111111111111111111111111111111111111111111111"; nonce = "01000000000000000000000000000000"; sol = "31c377cb72796ed80ae77df6ac1d6bfd"; src = "tor:src/test/test_hs_pow_slow.c:122-127" };
  { effort = 31337; first_nonce = "34a20000000000000000000000000000"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "36a20000000000000000000000000000"; sol = "ca6899b91113aaf7536f28db42526bff"; src = "tor:src/test/test_hs_pow_slow.c:128-133" };
  { effort = 100; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "56555555555555555555555555555555"; sol = "3a4122a240bd7abfc922ab3cbb9479ed"; src = "tor:src/test/test_hs_pow_slow.c:134-139" };
  { effort = 1000; first_nonce = "d3555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "d4555555555555555555555555555555"; sol = "338cc08f57697ce8ac2e4b453057d6e9"; src = "tor:src/test/test_hs_pow_slow.c:140-145" };
  { effort = 10000; first_nonce = "c5715555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "c8715555555555555555555555555555"; sol = "9f2d3d4ed831ac96ad34c25fb59ff3e2"; src = "tor:src/test/test_hs_pow_slow.c:146-151" };
  { effort = 100000; first_nonce = "418d5655555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "428d5655555555555555555555555555"; sol = "9863f3acd2d15adfd244a7ca61d4c6ff"; src = "tor:src/test/test_hs_pow_slow.c:152-157" };
  { effort = 1000000; first_nonce = "58217255555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "59217255555555555555555555555555"; sol = "0f3db97b9cac20c1771680a1a34848d3"; src = "tor:src/test/test_hs_pow_slow.c:158-163" };
  { effort = 1; first_nonce = "d0aec1669384bfe5ed39cd724d6c7954"; seed = "c52be1f8a5e6cc3b8fb71cfdbe272cbc91d4d035400f2f94fb0d0074794e0a07"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "d1aec1669384bfe5ed39cd724d6c7954"; sol = "462606e5f8c2f3f844127b8bfdd6b4ff"; src = "tor:src/test/test_hs_pow_slow.c:164-169" };
  { effort = 1; first_nonce = "b4d0e611e6935750fcf9406aae131f62"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "b4d0e611e6935750fcf9406aae131f62"; sol = "9f3fbd50b1a83fb63284bde44318c0fd"; src = "tor:src/test/test_hs_pow_slow.c:170-175" };
  { effort = 1; first_nonce = "b4d0e611e6935750fcf9406aae131f62"; seed = "9dfbd06d86fed8e12de3ab214e1a63ea61f46253fe08346a20378da70c4a327d"; id = "bec632eb76123956f99a06d394fcbee8f135b8ed01f2e90aabe404cb0346744a"; nonce = "b4d0e611e6935750fcf9406aae131f62"; sol = "161baa7490356292d020065fdbe55ffc"; src = "tor:src/test/test_hs_pow_slow.c:176-181" };
  { effort = 1; first_nonce = "40559fdbc34326d9d2f18ed277469c63"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "40559fdbc34326d9d2f18ed277469c63"; sol = "fa649c6a2c5c0bb6a3511b9ea4b448d1"; src = "tor:src/test/test_hs_pow_slow.c:182-187" };
  { effort = 10000; first_nonce = "34569fdbc34326d9d2f18ed277469c63"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "36569fdbc34326d9d2f18ed277469c63"; sol = "2802951e623c74adc443ab93e99633ee"; src = "tor:src/test/test_hs_pow_slow.c:188-193" };
  { effort = 100000; first_nonce = "2cff9fdbc34326d9d2f18ed277469c63"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "2eff9fdbc34326d9d2f18ed277469c63"; sol = "400cb091139f86b352119f6e131802d6"; src = "tor:src/test/test_hs_pow_slow.c:194-199" };
  { effort = 1000000; first_nonce = "5243b3dbc34326d9d2f18ed277469c63"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "5543b3dbc34326d9d2f18ed277469c63"; sol = "b47c718b56315e9697173a6bac1feaa4"; src = "tor:src/test/test_hs_pow_slow.c:200-205" };
]
(* Arti pow_v1_vectors.rs: the same data, a different first nonce for 1337 *)
let pow_solve_arti = [
  { effort = 0; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "55555555555555555555555555555555"; sol = "4312f87ceab844c78e1c793a913812d7"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:228" };
  { effort = 1; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "55555555555555555555555555555555"; sol = "84355542ab2b3f79532ef055144ac5ab"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:240" };
  { effort = 1; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111110"; nonce = "55555555555555555555555555555555"; sol = "115e4b70da858792fc205030b8c83af9"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:252" };
  { effort = 2; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "55555555555555555555555555555555"; sol = "4600a93a535ed76dc746c99942ab7de2"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:264" };
  { effort = 10; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "56555555555555555555555555555555"; sol = "128bbda5df2929c3be086de2aad34aed"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:276" };
  { effort = 10; first_nonce = "ffffffffffffffffffffffffffffffff"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "01000000000000000000000000000000"; sol = "203af985537fadb23f3ed5873b4c81ce"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:288" };
  { effort = 1337; first_nonce = "feffffffffffffffffffffffffffffff"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "4111111111111111111111111111111111111111111111111111111111111111"; nonce = "01000000000000000000000000000000"; sol = "31c377cb72796ed80ae77df6ac1d6bfd"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:300" };
  { effort = 31337; first_nonce = "34a20000000000000000000000000000"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "36a20000000000000000000000000000"; sol = "ca6899b91113aaf7536f28db42526bff"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:312" };
  { effort = 100; first_nonce = "55555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "56555555555555555555555555555555"; sol = "3a4122a240bd7abfc922ab3cbb9479ed"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:324" };
  { effort = 1000; first_nonce = "d3555555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "d4555555555555555555555555555555"; sol = "338cc08f57697ce8ac2e4b453057d6e9"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:336" };
  { effort = 10000; first_nonce = "c5715555555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "c8715555555555555555555555555555"; sol = "9f2d3d4ed831ac96ad34c25fb59ff3e2"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:348" };
  { effort = 100000; first_nonce = "418d5655555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "428d5655555555555555555555555555"; sol = "9863f3acd2d15adfd244a7ca61d4c6ff"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:360" };
  { effort = 1000000; first_nonce = "58217255555555555555555555555555"; seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; id = "1111111111111111111111111111111111111111111111111111111111111111"; nonce = "59217255555555555555555555555555"; sol = "0f3db97b9cac20c1771680a1a34848d3"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:372" };
  { effort = 1; first_nonce = "d0aec1669384bfe5ed39cd724d6c7954"; seed = "c52be1f8a5e6cc3b8fb71cfdbe272cbc91d4d035400f2f94fb0d0074794e0a07"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "d1aec1669384bfe5ed39cd724d6c7954"; sol = "462606e5f8c2f3f844127b8bfdd6b4ff"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:384" };
  { effort = 1; first_nonce = "b4d0e611e6935750fcf9406aae131f62"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "b4d0e611e6935750fcf9406aae131f62"; sol = "9f3fbd50b1a83fb63284bde44318c0fd"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:396" };
  { effort = 1; first_nonce = "b4d0e611e6935750fcf9406aae131f62"; seed = "9dfbd06d86fed8e12de3ab214e1a63ea61f46253fe08346a20378da70c4a327d"; id = "bec632eb76123956f99a06d394fcbee8f135b8ed01f2e90aabe404cb0346744a"; nonce = "b4d0e611e6935750fcf9406aae131f62"; sol = "161baa7490356292d020065fdbe55ffc"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:408" };
  { effort = 1; first_nonce = "40559fdbc34326d9d2f18ed277469c63"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "40559fdbc34326d9d2f18ed277469c63"; sol = "fa649c6a2c5c0bb6a3511b9ea4b448d1"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:420" };
  { effort = 10000; first_nonce = "34569fdbc34326d9d2f18ed277469c63"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "36569fdbc34326d9d2f18ed277469c63"; sol = "2802951e623c74adc443ab93e99633ee"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:432" };
  { effort = 100000; first_nonce = "2cff9fdbc34326d9d2f18ed277469c63"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "2eff9fdbc34326d9d2f18ed277469c63"; sol = "400cb091139f86b352119f6e131802d6"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:444" };
  { effort = 1000000; first_nonce = "5243b3dbc34326d9d2f18ed277469c63"; seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; nonce = "5543b3dbc34326d9d2f18ed277469c63"; sol = "b47c718b56315e9697173a6bac1feaa4"; src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:456" };
]
type pow_verify_arti = { a_id : string; a_seed : string; a_nonce : string; a_effort : int; a_seed_head : string;
  a_sol : string; expected : string; a_src : string }
let pow_verify_arti = [
  { a_id = "1111111111111111111111111111111111111111111111111111111111111111"; a_seed = "0000000000000000000000000000000000000000000000000000000000000000"; a_nonce = "00000000000000000000000000000000"; a_effort = 1; a_seed_head = "00000000"; a_sol = "00000000000000000000000000000000"; expected = "HashSum"; a_src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:19-40" };
  { a_id = "1111111111111111111111111111111111111111111111111111111111111111"; a_seed = "0000000000000000000000000000000000000000000000000000000000000000"; a_nonce = "00000000000000000000000000000000"; a_effort = 10; a_seed_head = "00000000"; a_sol = "00000000000000000000000000000000"; expected = "Effort"; a_src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:43-63" };
  { a_id = "1111111111111111111111111111111111111111111111111111111111111111"; a_seed = "0000000000000000000000000000000000000000000000000000000000000000"; a_nonce = "00000000000000000000000000000000"; a_effort = 0; a_seed_head = "00000001"; a_sol = "00000000000000000000000000000000"; expected = "Seed"; a_src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:66-84" };
  { a_id = "1111111111111111111111111111111111111111111111111111111111111111"; a_seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; a_nonce = "55555555555555555555555555555555"; a_effort = 0; a_seed_head = "aaaaaaaa"; a_sol = "4312f87ceab844c78e1c793a913812d7"; expected = "OK"; a_src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:87-105" };
  { a_id = "1111111111111111111111111111111111111111111111111111111111111111"; a_seed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; a_nonce = "59217255555555555555555555555555"; a_effort = 1000000; a_seed_head = "aaaaaaaa"; a_sol = "0f3db97b9cac20c1771680a1a34848d3"; expected = "OK"; a_src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:108-126" };
  { a_id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; a_seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; a_nonce = "2eff9fdbc34326d9d2f18ed277469c63"; a_effort = 99999; a_seed_head = "86fb0acf"; a_sol = "400cb091139f86b352119f6e131802d6"; expected = "Effort"; a_src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:129-151" };
  { a_id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; a_seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; a_nonce = "2eff9fdbc34326d9a2f18ed277469c63"; a_effort = 100000; a_seed_head = "86fb0acf"; a_sol = "400cb091139f86b352119f6e131802d6"; expected = "Effort"; a_src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:154-175" };
  { a_id = "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed"; a_seed = "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f"; a_nonce = "2eff9fdbc34326d9d2f18ed277469c63"; a_effort = 100000; a_seed_head = "86fb0acf"; a_sol = "400cb091139f86b352119f6e131802d6"; expected = "OK"; a_src = "arti:crates/tor-hscrypto/tests/pow_v1_vectors.rs:178-195" };
]
(* two SipRounds (Arti siphash.rs, from the SipHash paper) *)
let sipround = ([| 0x7469686173716475L; 0x6b617f6d656e6665L; 0x6b7f62616d677361L; 0x7c6d6c6a717c6d7bL |], [| 0x4d07749cdd0858e0L; 0x0d52f6f62a4f59a4L; 0x634cb3577b01fd3dL; 0xa5224d6f55c7d9c8L |], "arti:crates/hashx/src/siphash.rs:199-226")
(* seed, generator key, register key *)
let seed_keys = [
  ("", [| 0xcaca7747b3c5be92L; 0x296abd268b5f21deL; 0x9e4c4d2f95add72aL; 0x00ac7f27331ec1c7L |], [| 0xc32d197f86f1c419L; 0xbbe47abaf4e28dfeL; 0xc174b9d5786f28d4L; 0xa2bd4197b22a035aL |], "arti:crates/hashx/src/siphash.rs:232-251");
  ("616263", [| 0xc538fa793ed99a50L; 0xd2fd3e8871310ea1L; 0xd2be7d8aff1f823aL; 0x557b84887cfe6c0eL |], [| 0x610218b2104c3f5aL; 0x4222e8a58e702331L; 0x0d53a2563a33148dL; 0x7c24f97da4bff21fL |], "arti:crates/hashx/src/siphash.rs:253-271");
]
(* register key of seed "abc", input, r0..r7 *)
let state512 = [
  (0x0000000000000000L, [| 0xe8a59a4b3ccb5e4aL; 0xe45153f8bb93540dL; 0x32c6accb77141596L; 0xd5deaa56a3b1cfd7L; 0xc5f6ff8435b80af4L; 0xd26fd3ccfdf2a04fL; 0x3d7fa0f14653348eL; 0xf5a4750be0aa2ccfL |], "arti:crates/hashx/src/siphash.rs:280-291");
  (0x00000000000003e7L, [| 0x312470a168998148L; 0xc9624473753e8d0eL; 0xc0879d8f0de37dbfL; 0xfa4cc48f4f6e95d5L; 0x9940dc39eaaceb2cL; 0x29143feae886f221L; 0x98f119184c4cffe5L; 0xcf1571c6d0d18131L |], "arti:crates/hashx/src/siphash.rs:293-304");
]
(* generator key of seed "abc": interleaved draws, (true, v) for a u32, (false, v) for a u8 *)
let rng_abc = ([
  (true, 0xf695edd0);
  (true, 0x2205449d);
  (true, 0x51c1ac51);
  (true, 0xcd19a7d1);
  (false, 0xad);
  (true, 0x79793a52);
  (true, 0xd965083d);
  (false, 0xf4);
  (true, 0x915e9969);
  (true, 0x7563b6e2);
  (true, 0x4e5a9d8b);
  (true, 0xef2bb9ce);
  (false, 0xcb);
  (true, 0xa4beee16);
  (true, 0x78fa6e6f);
  (false, 0x30);
  (true, 0xc321cb9f);
  (true, 0xbbf29635);
  (true, 0x919450f4);
  (true, 0xf3d8f358);
  (false, 0x3b);
  (true, 0x818a72e9);
  (true, 0x58225fcf);
  (false, 0x98);
  (true, 0x3fcb5059);
  (true, 0xaf5bcb70);
  (false, 0x14);
  (true, 0xd41e0326);
  (true, 0xe79aebc6);
  (true, 0xa348672c);
  (false, 0xcf);
  (true, 0x5d51b520);
  (true, 0x73afc36f);
  (true, 0x31348711);
  (true, 0xca25b040);
  (true, 0x3700c37b);
  (false, 0x62);
  (true, 0xf0d1d6a6);
  (true, 0xc1edebf3);
  (false, 0x9d);
  (true, 0x9bb1f33f);
  (true, 0xf1309c95);
  (true, 0x797718a);
  (true, 0xa3bbcf7e);
  (false, 0x80);
  (false, 0x28);
  (false, 0xe9);
  (false, 0x2e);
  (true, 0xf5506289);
  (true, 0x97b46d7c);
  (false, 0x64);
  (true, 0xc99fe4ad);
  (true, 0x6e756189);
  (false, 0x54);
  (false, 0xf7);
  (false, 0xf);
  (false, 0x7d);
  (true, 0x38c983eb);
], "arti:crates/hashx/src/rand.rs:149-233")
(* C tor's src/ext/equix/src/lib.rs, HashX with an RNG callback on each 64-bit
   block. Read: seed, blocks drawn, the first four, (input, 8-byte output).
   Replaced by a constant: seed, constant, blocks drawn, outputs. Replaced by
   a sequence (a seed the generator refuses otherwise): seed, the blocks, outputs. *)
let rng_read = ("616263", 563, [| 0xf695edd02205449dL; 0x51c1ac51cd19a7d1L; 0xadf4cb303b9814cfL; 0x79793a52d965083dL |], [
  (12345L, "c0bc95da7cc30f37", "tor:src/ext/equix/src/lib.rs:347");
], "tor:src/ext/equix/src/lib.rs:333-358")
let rng_replace = ("616263", 0x0807060504030201L, 575, [
  (12345L, "825a9b6dd5d074af", "tor:src/ext/equix/src/lib.rs:376");
], "tor:src/ext/equix/src/lib.rs:361-378")
let rng_sequence = ("71666a736676",
  [|
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfbfefefbfbfeffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffffffffdffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffefffffffdL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfefffffeffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfefbfcfdfefffefbL;
    0xfffffffffffffffcL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffffffefffeL; 0xfffffefffbfefbfeL; 0xffffffffffffffffL;
    0xfefeffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffeffffffffL; 0xffffffffffffffffL;
    0xfffffffffffffffeL; 0xffffffffffffffffL; 0xfbfbfffefffbffffL; 0xffffffffffffffffL;
    0xfffffffffffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffeffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfefefffdffffffffL; 0xfefbfefefefcfdffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfefffffffefefffcL;
    0xfffffffeffffffffL; 0xfbfefffefbfefefbL; 0xfffffffeffffffffL; 0xffffffffffffffffL;
    0xfffffffffffffefcL; 0xfffffffffffffffcL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffefdffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfefbfefbfefbfbfeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffefeffffffffffL; 0xfffffffffffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfeffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffefcfdfeffL; 0xffffffffffffffffL;
    0xfefeffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffdffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfefbfffefefbfbfeL; 0xffffffffffffffffL; 0xfffffffeffffffffL; 0xfffffffffefeffffL;
    0xffffffffffffffffL; 0xfffffffffffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffffffffffeL; 0xfffffffffeffffffL; 0xfdfdffffffffffffL;
    0xfbfefbfefefefefeL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffffffffffdL;
    0xfefffffffffefdffL; 0xfffffffffefffffeL; 0xfffffffffffffffeL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfbfefef8fffefefbL; 0xfffffffcffffffffL; 0xfefefefdffffffffL;
    0xffffffffffffffffL; 0xfffffffdffffffffL; 0xfffffffffdfdfdfbL; 0xffffffffffffffffL;
    0xfffdfdffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffffffffffdL;
    0xfdfffefffffcfffeL; 0xfcfefffffffefeffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffbf8f8fbf8fefeL; 0xfffffffffefcfdffL; 0xfffffffffffffffdL;
    0xffffffffffffffffL; 0xfffffffffcfcffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffffdfefdffL; 0xffffffffffffffffL; 0xfcfefbfdfffffffeL; 0xfffffffffeffffffL;
    0xf8fbfefefefffeffL; 0xffffffffffffffffL; 0xfefefefffefffffeL; 0xffffffffffffffffL;
    0xfffffffffcfefeffL; 0xffffffffffffffffL; 0xfffffffffffffffeL; 0xfffffffffffffffeL;
    0xffffffffffffffffL; 0xfffffffffefffeffL; 0xfffefffeffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffbfefffffcffL; 0xffffffffffffffffL; 0xfdfefefaffffffffL;
    0xffffffffffffffffL; 0xfffffffffffffffdL; 0xfffffffffffffffeL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfdfefefbfffbfffeL; 0xfffffffefffffffeL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfeffffffffffffffL; 0xfffdfffdffffffffL; 0xfffffffdffffffffL;
    0xfeffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfcfffefefffefbfeL; 0xffffffffffffffffL; 0xfffffffffffeffffL; 0xffffffffffffffffL;
    0xfffffffffffffffeL; 0xfffffffffdfefdfdL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffdffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfbfffefffefefbfdL; 0xfffffffffffeffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffdfeffffffffffL;
    0xffffffffffffffffL; 0xfffffffeffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffefeffffffL; 0xfcfefff8fefffbfeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfbfbfefbfefefeffL; 0xffffffffffffffffL; 0xfffeffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffffefeffffL; 0xfefefefeffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffffefeffffL; 0xfbfefbfefffefefbL; 0xffffffffffffffffL;
    0xfffffffffffffffeL; 0xfffffffefdfffefeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffefffcffffffffL; 0xfffffefffffdfdffL; 0xfffefeffffffffffL;
    0xfffffeffffffffffL; 0xffffffffffffffffL; 0xfffffffffefefefdL; 0xfcfdfefffefffffeL;
    0xfefdffffffffffffL; 0xfffffffeffffffffL; 0xfdfefdffffffffffL; 0xffffffffffffffffL;
    0xfdfefffeffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfbfffffefbfefefeL;
    0xfefcfdffffffffffL; 0xfffffffffffffffeL; 0xfffffffefefdfefdL; 0xffffffffffffffffL;
    0xfffeffffffffffffL; 0xffffffffffffffffL; 0xfffffffeffffffffL; 0xffffffffffffffffL;
    0xfffffffffefefeffL; 0xfffffffdfefffefeL; 0xfffefeffffffffffL; 0xffffffffffffffffL;
    0xfbfbfefefefbfffeL; 0xffffffffffffffffL; 0xfffffffeffffffffL; 0xfffffffeffffffffL;
    0xfefffeffffffffffL; 0xfffffdffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffffdfffdffL; 0xfffffffffefffffeL; 0xfefffffffffffefeL; 0xfefffcfdfffefefbL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffffeffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfefbfefbfbfefefeL;
    0xfffffffffffffdffL; 0xfffffffffffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffcfcfffffeffL; 0xffffffffffffffffL; 0xfbf8fefefbfbfeffL; 0xfffffffffffffffeL;
    0xfffffffffffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfefefdfcfdfefffeL; 0xfffffffeffffffffL; 0xffffffffffffffffL; 0xfffffeffffffffffL;
    0xffffffffffffffffL; 0xfffefffffefefffeL; 0xfffffffeffffffffL; 0xffffffffffffffffL;
    0xfbfffefefbfefffeL; 0xffffffffffffffffL; 0xfffffffffffeffffL; 0xffffffffffffffffL;
    0xfffeffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffeffffffffL; 0xfbfefbfbfefbfeffL; 0xffffffffffffffffL; 0xfffffffefefeffffL;
    0xfffffffeffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffffefefeffL; 0xfefefefefbfdfeffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffffeffffffL; 0xffffffffffffffffL; 0xfefffffffffffffeL;
    0xfcfbfefffefbfefeL; 0xfffffffffffefeffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfeffffffffffffffL; 0xfffdfeffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffdffffffffL; 0xffffffffffffffffL;
    0xfefbfbfefbfeffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffeffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfefbfefffefffbffL;
    0xffffffffffffffffL; 0xfefffffffffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffefdffffffffL; 0xfffffffeffffffffL; 0xffffffffffffffffL;
    0xfffefefefffffffeL; 0xfffffffffffffffeL; 0xfffffffffffffffcL; 0xfcfdfffefefbfffeL;
    0xfcfdfcfcfffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfdfdfffeffffffffL; 0xfffffffffffffeffL; 0xfffffffeffffffffL; 0xfbfefefbfbfefefbL;
    0xfffffffdffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffffffffffeL;
    0xfffffffffffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfefefbfbfefffeffL; 0xfffffffffffffffeL; 0xffffffffffffffffL; 0xfffffffffffffffdL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffeffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffefeffffffffL; 0xfefdfcfefffffeffL;
    0xffffffffffffffffL; 0xfffffffffffffffeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffeffffffffL; 0xffffffffffffffffL; 0xfffffffffefeffffL; 0xfefefbfbfefbfefeL;
    0xfffffffffffefffeL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffffffffffeL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffffffffffeL; 0xfffffffffffffffeL;
    0xfffffffffffffffeL; 0xffffffffffffffffL; 0xfffffffefffeffffL; 0xfffffffeffffffffL;
    0xfffffffeffffffffL; 0xfefefefefefbfbfeL; 0xfffffffffdfffefbL; 0xfffffffeffffffffL;
    0xfffffffeffffffffL; 0xfffdfdfffffffffeL; 0xfef8fffbfefbfeffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfffffffffffefdfeL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfefffeffffffffffL; 0xfcfdfefbfffefefbL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffefeffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffeffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfefbfbfefffffffeL; 0xffffffffffffffffL;
    0xfffffffffeffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffffffeffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffefffffffeL; 0xfbfefefbfffbfbfeL; 0xfffffffffffffffeL; 0xffffffffffffffffL;
    0xfefdfeffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfefffefeffffffffL; 0xfffffffffeffffffL; 0xffffffffffffffffL; 0xfffffffdffffffffL;
    0xffffffffffffffffL; 0xfffffffffdfbfbfeL; 0xfcfdfefffefbfffeL; 0xfffffffffffdfffeL;
    0xfffffffffefdffffL; 0xffffffffffffffffL; 0xfefffffeffffffffL; 0xfdfffefdfefffefdL;
    0xffffffffffffffffL; 0xfffbfefbfefbfefbL; 0xfbfcfdfdffffffffL; 0xfffffffffffffffeL;
    0xfffffffffffffffeL; 0xffffffffffffffffL; 0xfffffffffffffffeL; 0xfffffefffffffffeL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfbfefefbfffef8feL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xfffffffeffffffffL; 0xffffffffffffffffL; 0xfffffffffffffffeL; 0xffffffffffffffffL;
    0xfffffffffffffffeL; 0xffffffffffffffffL; 0xfffffffffffffffeL; 0xfcfdfffffefefbffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfefbfefefefefbfeL; 0xffffffffffffffffL; 0xfffffeffffffffffL;
    0xffffffffffffffffL; 0xfffffffeffffffffL; 0xfffffffeffffffffL; 0xfffffffeffffffffL;
    0xfffffffefefeffffL; 0xffffffffffffffffL; 0xfefbfbfefbfefefbL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xfffefefbfcfdfeffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xfbfbfefffefefbfbL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xfefefbffffffffffL; 0xffffffffffffffffL; 0xffffffffffffffffL;
    0xffffffffffffffffL; 0xffffffffffffffffL;
  |],
  [
  (0L, "7d7442b95fc9ea3d", "tor:src/ext/equix/src/lib.rs:992");
  (123L, "1519ee923bf1e699", "tor:src/ext/equix/src/lib.rs:993");
  (12345L, "726c4073ff1bb595", "tor:src/ext/equix/src/lib.rs:994");
], "tor:src/ext/equix/src/lib.rs:381-996")
(* a pow-params line written by C tor (Arti testdata), its seed, effort, expiration *)
let desc_line = ("pow-params v1 FE6QHfCEGDOm6FkhkISbRBLzB9FWXy8TeypbwhoxCSo= 614 2024-04-11T05:15:37", "144e901df0841833a6e8592190849b4412f307d1565f2f137b2a5bc21a31092a", 614, 1712812537.)

(* ---- derived: the Python model and hashlib ---- *)
(* input, BLAKE2b-512 salted "HashX v1", BLAKE2b-32, BLAKE2b-512 (hashlib) *)
let blake2b = [
  ("", "92bec5b34777cacade215f8b26bd6a292ad7ad952f4d4c9ec7c11e33277fac0019c4f1867f192dc3fe8de2f4ba7ae4bbd4286f78d5b974c15a032ab29741bda2", "1271cf25", "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
  ("52", "3f63949d137d3de66009adf6c4cb5d35bb2efd17550b907bc427376e90463d9559ea5b9bf59dc76563b3caeb7e12193ffa09dc5a1b3732c61bd732e6a6563af1", "39aa7875", "329a583d5c11e03e3e1df966dbb28beea395e013bbcc752e9fdec40ab661dd1e5e5e4ed0cff7b4125d64b3bc7da4762415296d3b5e964d780fe842a4cfca71b0");
  ("f22665a60c12d289185d950ee88136", "4b9a7e220a94607f9e1568e3cc3d04586878dfafc32d954737eb796ab64de4e7b088e16b570f00d6a9da3bd0c92a5b9515330d32008dbbcbebf6a2206af60a1b", "bc29bbdb", "ed356b249b7527bd9f7789a302650cfeee3b29fa206cad3b1620d040ab85dcd457e9a8431c0e7064e32f47ecc65e529a167b883fe39c6025bbfe1f741760692a");
  ("09166f6b113d178d6c0fd3901ff239a1a095f20f9395650cf9380b8edb224a6b248a1e924e8fd0ae2e1a9492a3305f188cb610900f9e347fae886dc6507795", "08b5a4cc5803847be23d225785619e48912331219024be2d63e7c76ce8b9d93d6b48affe662935c63026c9dedde86f5dc73d3cd2bebc0a7d54297cc4cef59151", "b985e279", "bff683a14d8b75d281e311601ec0ef37e18cc14e1961ac2b2f94c4e3e547bd323fc02d5a197d2271045b521f7724fec6810ba0c60664f28607b35d832212455c");
  ("ec745c4c3fcb2eb2c73e14934c867ee057ba72499bfa121e836b2ac15726ee7d6b0af6ab13c38e92cae0d15057b159987f94cc7411d717f14579b2aa100fbbb3", "875ebee183b4499d833c03a79143594fb2aadf498e9e222dbdf238ac1585d6d24cd8f4fe413d40844fffc454208a6a0bff5b1e79e9e0234486a9c4df51f68a71", "450e7ab0", "79fdd74b86de357b7475cbfe47c6ec5b8b94e3430281baff1131f6de4c5624103fe5aa38c1ff976ff4533d3db21efcf0dd76efcf7addd90a4a6bec5887de09b9");
  ("4fa593feaed27248b762e3ab5805f0765a2b9c1d7e0f37c44921bd3f6564eadf7f142a72668c47e223d16edd8c47b46afc5baee261f53b26152d263ba83b037cd4962e434801256b885e9c9051f320b0db83f39ea7adbd0d74e6dec7f3dfaecc8f646566", "1767d87197373f40fa997d791156f4c0061d4be82e9ff1040608a17f2543626658a2f5f132c9addf4a744d631ea06924a45d2252dd000db28f1196fea87152f1", "3cedbebf", "3d0677c93e69f6ac78b972b90ab904f49f8d7fe65865a8153855a4c99e2d7deaaea23ef1d1002adf0a626f82285142d50dc31b06fdc0e6810bd0d28df79409a2");
  ("641a7ba2660f3011fc3570291c57990d1a0091268919f25d9d0612df359d6026a240f4589a5d791f1dd97cfefa777a7b4f15241abf57bd437ad4b129840534f3f3875c25b08bea06c2874cfaa4dd17b2d842845de82a5bc539888ac78054a2399ccfc9fcc2da31ce3dd166bdcd3a33847e5bbb07", "cc682d2edb522abe6d4914bcfe686dba9248583399dda5932dff122bf724b51de57cbb2573f4fd0d3b51cddea39f2afc0fc3dc25d37ed4a88c3a3d7f709b8e23", "0dd8d39b", "d466dec537a6be8dbc45c18663e11ef04bf0c427990b2307265038503bf8bd1263fb2efee91ec7991323cfd2cd3deadbcdd10b2cc5573be50f7c03bb3a1aa2e1");
  ("fd07ca47784231b19af45872ceefb9fc59f4f95d14381a3a783256347b9ffce69cd7007ae8a758cca415d5a91ee863c8b6c0337ae32d6fcaa25516cdf2f8b8657666bef215b9282bfe20072697e777cea7259cd398fa79a8ef59278c8c210503ccf8b9a61a86bfef236ffcdf31d3df360740364a803dc39653428b6bd5210f", "b6c245d4227752015db0d3d714506b7fe39fc0d9f8ef432c5e2cad91eb1c82fe2f204c43bcaf6d943232cb7d76c135283e92089e1e76ddb5dd430a512b630a60", "6a28f9f9", "443dc75bcec09a1ea168284456cfd4963fc959131fb2e19c36b6b6db5eb1c6c929e97d3780a33bfcd8f4ac5b731484919d9e08e6f06a111f188dead680ebdf72");
  ("e8bd5ae575a995d0e7846bd3eae080218826868204df70c62e9b01c6cc262c24799eb91e8e0f53ae84878e7bc8c61be28f0e3f30460ac51981738f07c2e4e91071539cf9819b8333b146738288ce7a81f13fb285e0e0f1ed42ec8fe4f133d772236a1f64715012ab3d6d1236ab4dc81fe5c627f0b7a4a95d2440e223f77738bf", "8fc1cfff7e2a2ccc8e31a5e9e09e4502e225345577759d2603da0e3a54c91195357b9a89ddbb1372d13379796b2305022b733a077554f46753abad0a40a5ca82", "f9d226b4", "712581277ef2285fe5ccd2f147847168d1fe3974090516d27c362412db98d602a8781c0c8c1408cf3b4962387c90efe5515ece26a87490e13b2a5c3234fefde4");
  ("f31865e27c29fdaad53929b46efe8367566b325b5117b85d04568d7570b4046254849f4b83f5101cfcebc93af8e01a1543450ae7c72e45c121d16cd9e9add1f242672689eb83927eb35316470eccb02e6ce51244f004a216cd42159bdb381143dc1f740256fe8d6aedea449f210b86b53df01cf829430c2e33ee4fa04e87c2344a", "17d0a82d2f00c272f43cd3c56bfa06000b60dd668962faa4780516fa8750d345c99c058fa24bd7d341130b8e23bab185433b915d8c73d82691839887a2abc34b", "48f37323", "98417e9002e7065b6f320f8159b24b5a31e37b48e4b4e94cf4d62d63edccf4a1557dfd9ba80303886adfb57dd7acc2217266796315fd45a8f2a2ed34eb86d19b");
  ("7280ac2d4558cd04fe40090304bb818dfa3083793eef721ba8d1a66ea87e8bd5e364f8814eb037fb3a5732d5e1b4baa22367fd58fb0dd6210312a0bde1416e290e15aad761de81abf848993eb14b0b752f28447200435df654f8fc8c523e08f7e14f375b2e00556115794780a7333f81c6011743d1162466960a64054c4da13b1595f587dac027a8e4b7c8e19863c353b8fc7e2648b99ea4250bd3d5b7e483a06dbbb3cf8123e886c08191d5d0cd04d3af95cce4b6aef4b1a43a15070a22a35cf51a60d5738e0ca004a088ae3e7d430074cc11bfee80e58917a88610bebc7940cf13d8433cbac1343bbda6f9757ed861137ae9af49c40b9da1a43213992554", "c99bf4c094f6904c4a4f1a5aaf517ca2faeea2ef767f4776f8fd317ea7e21685aa5331c479e9a3eadaa85b8eb864371a3f0b2511db1783427a86e3763d1a8c26", "f2044088", "ebfbfab0625eebbaa75f99e8eaab6a8ce3ae2bc4966e8b851ff557944a78e6f141d278ad90cb76cc56a324f3f51ce0500858fd20ae69e416a040e825ce313748");
  ("41a6beb14d9f9122037b0f7c44f8ac19b137ac7d4ab58449767777c41efee48c334ffa15ef79044a7513d181f7fe73fe446335eaf2ee3513941724bf8643f35c219ad1a18247e31cb45d3b7fe5e07c64062800f37dae73674dba246a5860501ed7540053c056d6651ef0ed32b603e6bd4a405f106463ffde96135cec6dc146da0c471a0dd5a949a2ef263ff8446f825030c55fc8f46de207cfc2a166e9e0f08d8c34b8140ceebb69739dc023a4de497c0ce9ed8c202b786a57484c41bdbdf9a74267a73d4d7b8eab641e2aa429133580e7cf7f8c3873e855ffc2736d238c313e172c578e17513d5e42cf9133e305bfde696269be8635604556c00f7f4793f75c", "18e081a7cda59f6d3035fcf34c06d134fb72a0fa009808e8b6c06adf369e834b9c9fb1e96af3e07e2bcc20581e21633d677b8dea4cf890149f2314353cdb9886", "c4c9b3b7", "da64b7c18ed3e0883c5ba2c07eac052e42fe41dee5aaceb73a5442fc2ec5f8313d5d6f8f306d1987a6dadf3a28aacfc40059d44e747a36e1afaa1a2b2d9cdabe");
  ("20af8087a1cadcd9371745e53f6266a5726ef44fd9d0dff70520086cb5c3e5cd79f7967d001264eeededd387da77f8723fc81b39272685f8ae1bf1d3b8b3a5d8c3e575158dc60a00c8203b91eb09a5b74df620a04087a26fb2c31c19124c86f19531634239ca990002894dff7547f550a5d6e23e79863c8c3f07f569b4a64e0e05317fe2aca56b14413aaa6cec5e3a7e08b256b76b5cae653201cc4abdd88111347ef8334fc4d1313b773843c2e34b1bf39f7e9c2fe5397c6ae9aa0ef29825ec640d3606f998246a0db50f2f6473e5b6e250bb1cff14ee2a54302fa7ef86bf77084faab960d65ffc54712b1b00144714596bf4e21f8ff6c235615bc4d24fd2cd6e", "c035e8b3015e1c21ce069fbdab043f7b8d94bcb5d7ffb2198c2c119b25a69b550faac9bad467fdf27ff54f43774c267c938cdbba7f3dea33165207615da3ef58", "3e48c6e5", "aa7ec082ec1387dd5bfcc066599f874fe90d75e9e3e12947a16dfadf8d34004f5863850cd9ec641feae317bf7403f09cafc9379d16709a6c5f950181caae060e");
  ("160cb479325f8aeb7231525dbce57907a1693fcfa0c4670a60087610cdeb0f4131bf10e69b565c4555f5f49d0b43bfb7b051ec464c00b8c198eacea2f2f11006d33b1b79b7f477f4c662ca40e96ed07e21ed7f2e02cdeebd4dd2b1c5269b3c53dc51755cc8c89814833264c0283f6810a6087b8d8b5329fa6de21afc12439f1535186b7ffdb5f8722c3b226a759ee4ac3cbf89d8c6aac21fc7d74b4b4791445f41bc4232703f2f3e3c2748e2e8943053106540fe3e81863ba6ce19a776fd091a0179e2d13bd772ea5f0ae04b3b1e0c3099f9d39531ee135f83dd2d729a42c6c7aaf2011ba398b59e5937095e57240b34ff410999bba6e934d002d15368ad5f2f9e4f133408cb7e8c7b106819cb65a98c27a38817a72965b24568fc48aa4e6af40d4fbe91e25b6a6a04ddc4ff", "51f93f062783d016af3987184b6d3f7541b99343de2fa2cc83e5d7bdaa89c62a1621bfe0ed02fad5c11f7a94d6c5156f6452967913dd78c8633c26ad48985a65", "5418049c", "2258d60e7bbe6953f393e711467571b33984850eff8a705c89ec0fabf7468e8c5edc2773df68fd9f24706c7881eb89aeec30c5c283ac78b5a54b2bd24c828dd5");
]
(* a, b, umulh, smulh: exact 128-bit products *)
let mulh = [
  (0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000000L, 0x0000000000000001L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000000L, 0x0000000000000002L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000000L, 0x7fffffffffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000000L, 0x8000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000000L, 0xffffffffffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000000L, 0x00000000ffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000000L, 0x0000000100000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000000L, 0xdeadbeefcafebabeL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000001L, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000001L, 0x0000000000000001L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000001L, 0x0000000000000002L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000001L, 0x7fffffffffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000001L, 0x8000000000000000L, 0x0000000000000000L, 0xffffffffffffffffL);
  (0x0000000000000001L, 0xffffffffffffffffL, 0x0000000000000000L, 0xffffffffffffffffL);
  (0x0000000000000001L, 0x00000000ffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000001L, 0x0000000100000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000001L, 0xdeadbeefcafebabeL, 0x0000000000000000L, 0xffffffffffffffffL);
  (0x0000000000000002L, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000002L, 0x0000000000000001L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000002L, 0x0000000000000002L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000002L, 0x7fffffffffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000002L, 0x8000000000000000L, 0x0000000000000001L, 0xffffffffffffffffL);
  (0x0000000000000002L, 0xffffffffffffffffL, 0x0000000000000001L, 0xffffffffffffffffL);
  (0x0000000000000002L, 0x00000000ffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000002L, 0x0000000100000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000000000002L, 0xdeadbeefcafebabeL, 0x0000000000000001L, 0xffffffffffffffffL);
  (0x7fffffffffffffffL, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x7fffffffffffffffL, 0x0000000000000001L, 0x0000000000000000L, 0x0000000000000000L);
  (0x7fffffffffffffffL, 0x0000000000000002L, 0x0000000000000000L, 0x0000000000000000L);
  (0x7fffffffffffffffL, 0x7fffffffffffffffL, 0x3fffffffffffffffL, 0x3fffffffffffffffL);
  (0x7fffffffffffffffL, 0x8000000000000000L, 0x3fffffffffffffffL, 0xc000000000000000L);
  (0x7fffffffffffffffL, 0xffffffffffffffffL, 0x7ffffffffffffffeL, 0xffffffffffffffffL);
  (0x7fffffffffffffffL, 0x00000000ffffffffL, 0x000000007fffffffL, 0x000000007fffffffL);
  (0x7fffffffffffffffL, 0x0000000100000000L, 0x000000007fffffffL, 0x000000007fffffffL);
  (0x7fffffffffffffffL, 0xdeadbeefcafebabeL, 0x6f56df77e57f5d5eL, 0xef56df77e57f5d5fL);
  (0x8000000000000000L, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x8000000000000000L, 0x0000000000000001L, 0x0000000000000000L, 0xffffffffffffffffL);
  (0x8000000000000000L, 0x0000000000000002L, 0x0000000000000001L, 0xffffffffffffffffL);
  (0x8000000000000000L, 0x7fffffffffffffffL, 0x3fffffffffffffffL, 0xc000000000000000L);
  (0x8000000000000000L, 0x8000000000000000L, 0x4000000000000000L, 0x4000000000000000L);
  (0x8000000000000000L, 0xffffffffffffffffL, 0x7fffffffffffffffL, 0x0000000000000000L);
  (0x8000000000000000L, 0x00000000ffffffffL, 0x000000007fffffffL, 0xffffffff80000000L);
  (0x8000000000000000L, 0x0000000100000000L, 0x0000000080000000L, 0xffffffff80000000L);
  (0x8000000000000000L, 0xdeadbeefcafebabeL, 0x6f56df77e57f5d5fL, 0x10a920881a80a2a1L);
  (0xffffffffffffffffL, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0xffffffffffffffffL, 0x0000000000000001L, 0x0000000000000000L, 0xffffffffffffffffL);
  (0xffffffffffffffffL, 0x0000000000000002L, 0x0000000000000001L, 0xffffffffffffffffL);
  (0xffffffffffffffffL, 0x7fffffffffffffffL, 0x7ffffffffffffffeL, 0xffffffffffffffffL);
  (0xffffffffffffffffL, 0x8000000000000000L, 0x7fffffffffffffffL, 0x0000000000000000L);
  (0xffffffffffffffffL, 0xffffffffffffffffL, 0xfffffffffffffffeL, 0x0000000000000000L);
  (0xffffffffffffffffL, 0x00000000ffffffffL, 0x00000000fffffffeL, 0xffffffffffffffffL);
  (0xffffffffffffffffL, 0x0000000100000000L, 0x00000000ffffffffL, 0xffffffffffffffffL);
  (0xffffffffffffffffL, 0xdeadbeefcafebabeL, 0xdeadbeefcafebabdL, 0x0000000000000000L);
  (0x00000000ffffffffL, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x00000000ffffffffL, 0x0000000000000001L, 0x0000000000000000L, 0x0000000000000000L);
  (0x00000000ffffffffL, 0x0000000000000002L, 0x0000000000000000L, 0x0000000000000000L);
  (0x00000000ffffffffL, 0x7fffffffffffffffL, 0x000000007fffffffL, 0x000000007fffffffL);
  (0x00000000ffffffffL, 0x8000000000000000L, 0x000000007fffffffL, 0xffffffff80000000L);
  (0x00000000ffffffffL, 0xffffffffffffffffL, 0x00000000fffffffeL, 0xffffffffffffffffL);
  (0x00000000ffffffffL, 0x00000000ffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x00000000ffffffffL, 0x0000000100000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x00000000ffffffffL, 0xdeadbeefcafebabeL, 0x00000000deadbeeeL, 0xffffffffdeadbeefL);
  (0x0000000100000000L, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000100000000L, 0x0000000000000001L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000100000000L, 0x0000000000000002L, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000100000000L, 0x7fffffffffffffffL, 0x000000007fffffffL, 0x000000007fffffffL);
  (0x0000000100000000L, 0x8000000000000000L, 0x0000000080000000L, 0xffffffff80000000L);
  (0x0000000100000000L, 0xffffffffffffffffL, 0x00000000ffffffffL, 0xffffffffffffffffL);
  (0x0000000100000000L, 0x00000000ffffffffL, 0x0000000000000000L, 0x0000000000000000L);
  (0x0000000100000000L, 0x0000000100000000L, 0x0000000000000001L, 0x0000000000000001L);
  (0x0000000100000000L, 0xdeadbeefcafebabeL, 0x00000000deadbeefL, 0xffffffffdeadbeefL);
  (0xdeadbeefcafebabeL, 0x0000000000000000L, 0x0000000000000000L, 0x0000000000000000L);
  (0xdeadbeefcafebabeL, 0x0000000000000001L, 0x0000000000000000L, 0xffffffffffffffffL);
  (0xdeadbeefcafebabeL, 0x0000000000000002L, 0x0000000000000001L, 0xffffffffffffffffL);
  (0xdeadbeefcafebabeL, 0x7fffffffffffffffL, 0x6f56df77e57f5d5eL, 0xef56df77e57f5d5fL);
  (0xdeadbeefcafebabeL, 0x8000000000000000L, 0x6f56df77e57f5d5fL, 0x10a920881a80a2a1L);
  (0xdeadbeefcafebabeL, 0xffffffffffffffffL, 0xdeadbeefcafebabdL, 0x0000000000000000L);
  (0xdeadbeefcafebabeL, 0x00000000ffffffffL, 0x00000000deadbeeeL, 0xffffffffdeadbeefL);
  (0xdeadbeefcafebabeL, 0x0000000100000000L, 0x00000000deadbeefL, 0xffffffffdeadbeefL);
  (0xdeadbeefcafebabeL, 0xdeadbeefcafebabeL, 0xc1b1cd138292fa18L, 0x04564f33ec95849cL);
  (0x5d20c6a6cd5e4aa0L, 0x327bcda3a4fc8621L, 0x125d705acd3801dbL, 0x125d705acd3801dbL);
  (0xba60491e6406f458L, 0x3423880b67ac56f8L, 0x25f56d0f9fee9574L, 0xf1d1e50438423e7cL);
  (0x018120f8f1261642L, 0xe6d143186f25630dL, 0x015b3e7084488c15L, 0xffda1d77932275d3L);
  (0x6c7b31e22814c437L, 0xd203acfe1d10e931L, 0x58fe9dab8e9811afL, 0xec836bc966834d78L);
  (0x67fde1c3172a390aL, 0xe201aafd93ea6a94L, 0x5bcecec1b6200ab3L, 0xf3d0ecfe9ef5d1a9L);
  (0x75fdf37c5d5ec1adL, 0x299c858dc5e6e62fL, 0x132dd04d9252a363L, 0x132dd04d9252a363L);
  (0x03cc2f9b21460c5aL, 0x8d323d9e0d3be8eeL, 0x02183503bd2faf16L, 0xfe4c05689be9a2bcL);
  (0xa402bb72247aabb5L, 0xe8e84b0dce74b3c4L, 0x95374c6ef5d32781L, 0x084c45ef02e3c808L);
  (0x16cabe32658f62d1L, 0x9f48250d92a73f9dL, 0x0e2e58734e181455L, 0xf7639a40e888b184L);
  (0x5eef9b8bed5ec904L, 0x81247dd4bcbc58a3L, 0x2fe445bd45a81676L, 0xd0f4aa3158494d72L);
  (0x2558d6c02bf39775L, 0x4886058b5912eb60L, 0x0a9489b58560848cL, 0x0a9489b58560848cL);
  (0x856aab1d296cb08cL, 0xeced8ded2bfa1f10L, 0x7b7a2376a71a4b49L, 0x0921ea6c51b37badL);
  (0x1bd9d912112d4095L, 0x7d920a56623c70ceL, 0x0da9425b870a7d82L, 0x0da9425b870a7d82L);
  (0xce0843c2c0e908a8L, 0xf78530bfcaca003cL, 0xc7352ae804633b12L, 0x01a7b66578b0322eL);
  (0x3284fc6fce017551L, 0x206c28564d36a8edL, 0x0665f79e48462657L, 0x0665f79e48462657L);
  (0xf16d68f3d658c99aL, 0xf9bd6bbb0b22a431L, 0xeb860e74c7cb8f3bL, 0x005b39c5e6502170L);
  (0x7b949e54e9ad2bc7L, 0x0da9f44a5084c63fL, 0x069897145ca94b9fL, 0x069897145ca94b9fL);
  (0xed19557a9b8e9a82L, 0x634d1952a2e8fec0L, 0x5bf8342122611d19L, 0xf8ab1ace7f781e59L);
  (0xe77b04751617643bL, 0x9ececbffb659f768L, 0x8f98ea339ecf4e7aL, 0x094f19bed25df2d7L);
  (0xd31615e5b02ef5f7L, 0x2907db86e4219307L, 0x21d5041f80e5a534L, 0xf8cd28989cc4122dL);
  (0xc92bdd5aa3ec4d32L, 0x38d9e9abdb495244L, 0x2cacd63a6ec72372L, 0xf3d2ec8e937dd12eL);
  (0x678c4cb99efd55d2L, 0xd8aa7be39d5ee2f9L, 0x57a356040b55f900L, 0xf017094a6c58a32eL);
  (0xd445a53e3234752bL, 0x2ed6d460791397a3L, 0x26d6a602fa5e07cfL, 0xf7ffd1a2814a702cL);
  (0x37d7d19090bfd792L, 0x6655b9f00aadacf0L, 0x1652b0b781c6c07aL, 0x1652b0b781c6c07aL);
  (0x84949aabf044c032L, 0x62320fa3280f005dL, 0x32dad0553bfcca9eL, 0xd0a8c0b213edca41L);
  (0x1f80a4e85bf508a0L, 0x3f3f407226437a8eL, 0x07c8712bf908db1dL, 0x07c8712bf908db1dL);
  (0xb991e961f87f4a4dL, 0xe5b5206ed0ce6bc4L, 0xa682d17136c945c6L, 0x073bc7a06d7b8fb5L);
  (0x0a857746314df386L, 0x8ff5ba77e244d05fL, 0x05eaa70541b7d365L, 0xfb652fbf1069dfdfL);
  (0xc1e8fb16d7ad18a7L, 0x09c2cd73ac18cd4eL, 0x0764bf0143f9ef10L, 0xfda1f18d97e121c2L);
  (0xd6948dedaafb4294L, 0x1e239eb452fef478L, 0x194343f81725968fL, 0xfb1fa543c426a217L);
  (0x997a20be63cc537bL, 0x8cd0326074aaf340L, 0x546b9b5667681e53L, 0x2e2148378ef0d798L);
  (0xa085da1fd958b1e6L, 0x4e640cd4c730a7cbL, 0x312784ca9aa29c47L, 0xe2c377f5d371f47cL);
  (0x6b89d463a626b097L, 0x9526e3d04ee6f4ffL, 0x3ea78ec63ef51f47L, 0xd31dba6298ce6eb0L);
  (0x6cfd49403fcf6d85L, 0xa8a9ea6263a366aaL, 0x47ce8f10eda08909L, 0xdad145d0add11b84L);
  (0x7260ca265e113423L, 0x7037e03480ea8397L, 0x32234f685d898af2L, 0x32234f685d898af2L);
  (0x05fbec3a2dc378f2L, 0x9e6fb2b700e5e813L, 0x03b41834c6d42d96L, 0xfdb82bfa9910b4a4L);
  (0x7d4ffa0ffc7383bfL, 0x3c39679d771c23e1L, 0x1d7ad822aeb10686L, 0x1d7ad822aeb10686L);
  (0xc379023e7262b8a9L, 0xc7ac6f379e5af2a4L, 0x9876baf7fcc24815L, 0x0d514981ec049cc8L);
  (0x75526e31d1a80888L, 0x2df83c66d627d2b8L, 0x151140e7f4ee6183L, 0x151140e7f4ee6183L);
  (0x7924dedecf7eda11L, 0x1b69567e667cd60bL, 0x0cf8bc8f1cc9cb58L, 0x0cf8bc8f1cc9cb58L);
  (0x20e27c17112ed1dfL, 0x6e3bbc975bcb9370L, 0x0e28fdbe4735ded6L, 0x0e28fdbe4735ded6L);
  (0x177a83345d866b34L, 0x7124c205cd625a7fL, 0x0a6072eff04ddb62L, 0x0a6072eff04ddb62L);
  (0x8299ed6e811c8fa7L, 0x0a6fb154a8376dcdL, 0x0552fe7be171b36cL, 0xfae34d27393a459fL);
  (0xa2ed89620a68253aL, 0x150dbf6a2159702bL, 0x0d663c27c9e9a561L, 0xf8587cbda8903536L);
  (0xbbc55c33ec1072eeL, 0xc713289150505652L, 0x92047813a0753ea8L, 0x0f2bf34e64147568L);
  (0x82f0779db86bb4d6L, 0x0de44e651478c7b9L, 0x071afc56829f87beL, 0xf936adf16e26c005L);
  (0x81012ad6c086ee53L, 0x60bb9aeee5160931L, 0x30bef9fde95d6574L, 0xd0035f0f04475c43L);
  (0xf36c1575a71a56c6L, 0x22dd113cc8c42276L, 0x21268f8c206b8938L, 0xfe497e4f57a766c2L);
  (0xdb68f275069e87dcL, 0xff01fe8010fe52d4L, 0xda8f3f0b67a6cf4cL, 0x00244e165009f49cL);
  (0xbb69e1f09d373731L, 0xd0a32611b14aed54L, 0x98bd77dd074dbee1L, 0x0cb06fdab8cb9a5cL);
  (0x3196cd441c0df645L, 0xfb52882f21b1aed2L, 0x30aed7f0c59566edL, 0xff180aaca98770a8L);
  (0x7deb30ade2bce763L, 0xf4e64fe649b29bbeL, 0x7875730051e91278L, 0xfa8a42526f2c2b15L);
  (0xea81ad63cf9d5d05L, 0x2a44bf93cb8389fbL, 0x26b8406291d45285L, 0xfc7380cec650c88aL);
  (0xc9d35f16afa6798aL, 0xee3ab808b898a70cL, 0xbbd0cd616eec1d36L, 0x03c2b64206acfca0L);
  (0x10c5ab83389bc3dcL, 0x59d4697fd541da56L, 0x05e2a33c1abab899L, 0x05e2a33c1abab899L);
  (0xc194ff539c461992L, 0x28a4fbd740918a58L, 0x1ebc09c87d47c82eL, 0xf6170df13cb63dd6L);
  (0xe58376fb52e71cf8L, 0x4665ea199d106a37L, 0x3f1d5147cb3b96d5L, 0xf8b7672e2e2b2c9eL);
  (0xd0cce893e7b227e9L, 0x24c1276c74d6d11fL, 0x1dfa5b57d14370dcL, 0xf93933eb5c6c9fbdL);
  (0x80915aaf4110b8bcL, 0xeb7f1414f6de2fbeL, 0x76454070c017aad1L, 0x0a34d1ac8828c257L);
  (0x3554ada87ae85484L, 0x434b4b949785f4f8L, 0x0e04d900bbec6c0dL, 0x0e04d900bbec6c0dL);
  (0x8189ac459da968f2L, 0x51af10743cc63141L, 0x295524f236605831L, 0xd7a6147df99a26f0L);
  (0x096de4215f4ce302L, 0x2e9dde7332eddf6fL, 0x01b78f9471a9e819L, 0x01b78f9471a9e819L);
  (0x2946538867498314L, 0xefb82825a2f65e36L, 0x26a6590170f57ab1L, 0xfd60057909abf79dL);
  (0xadff81654737fed1L, 0xe539cb1653ec4b93L, 0x9bccd6ac30dcd273L, 0x08938a3095b8880fL);
  (0x2b32ada96078a406L, 0xc8ed3213cac8a61cL, 0x21e79e0a561260e5L, 0xf6b4f060f599bcdfL);
  (0x1d75cc2343abd7adL, 0x87dd58d9c4ad1006L, 0x0fa2979160c94dfaL, 0xf22ccb6e1d1d764dL);
  (0xa2e5c7d70c6f2fccL, 0x5c1a7c01dbb8d36bL, 0x3a9b6e100fd157f9L, 0xde80f20e3418848eL);
  (0xdf79c9eef755edbaL, 0x8e2048dc73fa5648L, 0x7c11bcd67dc3917eL, 0x0e77aa0b12734d7cL);
  (0x947dbe2d857de96dL, 0xe1edcf3eb050864eL, 0x830c74c51bf845a2L, 0x0ca0e758e629d5e7L);
  (0x1ac7a46ce566e133L, 0xfe3245fe40852477L, 0x1a9757749107360dL, 0xffcfb307aba054daL);
  (0xa13903858923b7f6L, 0x64edfce5db4a18fcL, 0x3f90266d4dc3f39aL, 0xdaa229877279da9eL);
  (0xcc342416bce88796L, 0x43c6ed1e5f186904L, 0x361052ea5c6710eeL, 0xf24965cbfd4ea7eaL);
  (0xfd914b0e60307b75L, 0x93cde6095e73252bL, 0x92665f4c2cd6d248L, 0x01072e346e3331a8L);
  (0x5c396f5e256d1082L, 0xc3bf64e954b13301L, 0x4684b3094c09d1e1L, 0xea4b43ab269cc15fL);
  (0x71395e7114d5aea4L, 0x2d3fe2973ae46155L, 0x140356efa6c03aeaL, 0x140356efa6c03aeaL);
  (0xbe5c39319d892098L, 0x0c5cd43bf53e2c38L, 0x093159a3d631cda7L, 0xfcd48567e0f3a16fL);
  (0xd1e0014e4bdfc851L, 0x40ef5ec2841f92caL, 0x353c3e24839de855L, 0xf44cdf61ff7e558bL);
  (0xa3a517594f60e846L, 0xfbeb0a98f748f931L, 0xa1091d373ad22b13L, 0x0178fb44f428499cL);
  (0x95fb98f9decbc10bL, 0xa9e82581edaf80f3L, 0x638b19f912ab5d5cL, 0x23a75b7d46301b5eL);
  (0x5009c0a9e54e19e5L, 0x00755f64bba86df7L, 0x0024b2482a9fe3abL, 0x0024b2482a9fe3abL);
  (0x08a6ab0fbf433e03L, 0x263cc4dc38bd3c69L, 0x014acb1b7a32b971L, 0x014acb1b7a32b971L);
  (0x9db596584a7d1dbcL, 0x6ea6d05ea0288056L, 0x442acab742c1723fL, 0xd583fa58a298f1e9L);
  (0x833edd4b6aed8872L, 0xe542453d5d359777L, 0x758935a8eb816b24L, 0x0d081320235e4b3bL);
  (0x21cc47510c3b1266L, 0x3a2db00a7d076c0bL, 0x07ae504eb988c3ccL, 0x07ae504eb988c3ccL);
  (0xa7321d319cce12d5L, 0x05b4c4250bab5f9fL, 0x03ba09e90f298faaL, 0xfe0545c4037e300bL);
  (0x00ab68b80decb3b5L, 0x5aded3ca912eda41L, 0x003cd8035372d4d5L, 0x003cd8035372d4d5L);
  (0x1b3a953c4dc1d327L, 0x5b6e48b085e9251cL, 0x09b98df3d00b1a78L, 0x09b98df3d00b1a78L);
  (0x3969091988bba317L, 0x956636e669c9fef0L, 0x21810e7550c4a1d7L, 0xe818055bc808fec0L);
  (0x96ceb5254d187e3eL, 0x34456d5b223be9e7L, 0x1ecae2ee197cc6d1L, 0xea857592f740dceaL);
  (0x9fb9d8f65dc18bceL, 0x79932a50d416b8a9L, 0x4bdaa9aaf3c89e72L, 0xd2477f5a1fb1e5c9L);
  (0x227ee409289b8ba9L, 0xefc46c08039cd862L, 0x204eee99c093eb0bL, 0xfdd00a9097f85f62L);
  (0x3e5bcce6cd2f4934L, 0x263961d1b51cecefL, 0x094f9aaebf8c6431L, 0x094f9aaebf8c6431L);
  (0x1886a7ba736b1be2L, 0xa361bca2104c968aL, 0x0fa719e3af15bff7L, 0xf72072293baaa415L);
  (0xdf0c92b9250a82a2L, 0xc83b6269aa5c6817L, 0xae759045565daa3dL, 0x072d9b2286f6bf84L);
  (0x66e6626d450f002aL, 0x43a538c4cfc31601L, 0x1b30b5118aee6665L, 0x1b30b5118aee6665L);
  (0x02f1679ef7962f83L, 0xa51b453f0e5e928cL, 0x01e5e80b2dd88c4eL, 0xfef4806c36425ccbL);
  (0x8ff4ef93d2253c87L, 0x59af6769e486737dL, 0x326ec9e142781733L, 0xd8bf62775df1a3b6L);
  (0xa5464f6d983fd973L, 0x7199e0b39416c610L, 0x495761264df8f5d2L, 0xd7bd8072b9e22fc2L);
  (0xefe987729a14e75aL, 0xbbc81f5484804942L, 0xaffb21bf04499ad8L, 0x04497af7e5b46a3cL);
  (0x3f9d80247e2b86d1L, 0xe74c00f42a43f047L, 0x397a019fa54d974eL, 0xf9dc817b2722107dL);
  (0x0b43b6dd001a2fd3L, 0x88122e140fc05531L, 0x05fcc5ef506f58c7L, 0xfab90f12505528f4L);
  (0x67eee0990675295fL, 0x3cd7dcef2f87466eL, 0x18b39ff4e25ad94eL, 0x18b39ff4e25ad94eL);
  (0x0ef1f01228c26bb2L, 0xc7642bdee967ebdbL, 0x0ba3eaaf8b888edeL, 0xfcb1fa9d62c6232cL);
  (0x0329602a1adbe533L, 0x8d0949799cd5f2bbL, 0x01bde753df305f8dL, 0xfe948729c4547a5aL);
  (0xf0e02c42a82409f1L, 0x246b9480327f82f8L, 0x2244bfa618b1c615L, 0xfdd92b25e632431dL);
  (0x3313a10169c60d1bL, 0x9bab534084ac8fe6L, 0x1f0f1134a390d3caL, 0xebfb703339cac6afL);
  (0x81c75baba48792c5L, 0xa43dede7a5c8e5c5L, 0x53431bd5cc1a03d7L, 0x2d3dd24281c98b4dL);
  (0xd039b9636a4d76e6L, 0x2cb52c329cf99a99L, 0x245d48a04060f7c1L, 0xf7a81c6da3675d28L);
  (0x4f33b0ee823209b5L, 0x4cde3e5a10530be2L, 0x17c81aa49f8ea626L, 0x17c81aa49f8ea626L);
  (0x0c69e424a03f2a2bL, 0xe3ac99b2fe7acde2L, 0x0b0a43e5ba0536e0L, 0xfea05fc119c60cb5L);
  (0xc870fef2b96c1f73L, 0xb7245d1c7a594f67L, 0x8f653f0ab574348cL, 0x0fcfe2fb81aec5b2L);
  (0x01a01d4289d4ff98L, 0xd82cba01600a6732L, 0x015f61638339f98dL, 0xffbf4420f964f9f5L);
  (0xbec49ab46fc820d2L, 0x771ba4bae989da51L, 0x58c1fd676cf97ac7L, 0xe1a658ac836fa076L);
  (0xbde3a6e4149a3e17L, 0x73d63426a7d0e597L, 0x55ec26f4e2161201L, 0xe215f2ce3a452c6aL);
  (0x39d7c1402ce678feL, 0x1af3bda5ff21dd5aL, 0x0616fc46bfdb86e4L, 0x0616fc46bfdb86e4L);
  (0x3b77cbb442ecdcf9L, 0x09eff2b4a4de7a8dL, 0x024ef361b8bcddc3L, 0x024ef361b8bcddc3L);
  (0x55e4615b1f8e6521L, 0xbfe95413e42a872fL, 0x4063adb534edc1b4L, 0xea7f4c5a155f5c93L);
  (0xb1f2ad8becd87a48L, 0xd867c466f15ea89dL, 0x966ce3973e7a7b0cL, 0x0c1271a460435827L);
  (0xb630f00543678856L, 0x4417c5300d72cb97L, 0x3075ea7cd1d3cb3eL, 0xec5e254cc460ffa7L);
  (0x8dc508c6a2c81c32L, 0x6fa126a8ade25655L, 0x3dd1ad214e67e147L, 0xce308678a0858af2L);
  (0xc9d7dc2aaf8c3e74L, 0x85f35c2eead28c16L, 0x699d05f6bac6b618L, 0x19d1cd9d2067eb8eL);
  (0x43ea7471f8cde59bL, 0xa45a52094bad8e0eL, 0x2b9a28c98413b46bL, 0xe7afb4578b45ced0L);
  (0xf71377dcedb6ce85L, 0x378d04eae4e8d8d2L, 0x359d49387e5a495eL, 0xfe10444d9971708cL);
  (0xe14aa46015de2868L, 0x03e5f68481e6d6c8L, 0x036e40a480f803aaL, 0xff884a1fff112ce2L);
  (0x42a785002b7604feL, 0x3c71a896e79a95aaL, 0x0fbcdb02f9004ba3L, 0x0fbcdb02f9004ba3L);
  (0xbe6ed515d77b26d3L, 0xf1d7b8aa33e92723L, 0xb3e6cf0cca919fccL, 0x03a0414cbf2d51d6L);
  (0xbf03c64428c06f25L, 0x53add817ea3ab6d2L, 0x3e6ff0121cab8314L, 0xeac217fa3270cc42L);
  (0xe1527ae43122c815L, 0x541c18d563825046L, 0x4a07cb33ddd005fcL, 0xf5ebb25e7a4db5b6L);
  (0x3d3a190299ea4514L, 0xe85666f3612390baL, 0x379150ce1db44f21L, 0xfa5737cb83ca0a0dL);
  (0xa1754ba6da17f2fbL, 0xb15e27e6ebf3153cL, 0x6fdd7b8aa6c70319L, 0x1d0a07fce0bbfae2L);
  (0xaa4cebf2fb4e1d36L, 0xfaa09f65d76de60bL, 0xa6b9f888477c103dL, 0x01cc6d2f74c00cfcL);
  (0x7830b083894e9f37L, 0xd6f7515178de3361L, 0x64ecd0b5ebb1d119L, 0xecbc2032626331e2L);
  (0xb2971b7787d69991L, 0xdb869c8a01a23b4eL, 0x99252ccbfd1b1903L, 0x0b0774ca73a24424L);
  (0x6fed41d706c9cd95L, 0xb980ea1ef4a88753L, 0x511ad191b65f4f7dL, 0xe12d8fbaaf9581e8L);
  (0x9201d55a3bdc2efdL, 0x4ec8c223e27f8be8L, 0x2cef0f2a07d8c416L, 0xde264d062559382eL);
  (0x36436924ca092b18L, 0x9f6428ef643d79f1L, 0x21c919503276e33eL, 0xeb85b02b686db826L);
  (0x13eadac395d85675L, 0xe929840090b13f30L, 0x1223fbfe30c3a4f3L, 0xfe39213a9aeb4e7eL);
  (0x25042c3d2bea714dL, 0x06e315e3086d06d8L, 0x00feeee6d4d19388L, 0x00feeee6d4d19388L);
  (0x1b4f463f1ca505c1L, 0xedcf975c9f395ef1L, 0x195e8947de75c3bfL, 0xfe0f4308c1d0bdfeL);
  (0x5848fc64296c764dL, 0x244fbafcfa376a6eL, 0x0c85c2803e3fa4a9L, 0x0c85c2803e3fa4a9L);
  (0x075b058bb363af43L, 0x0aa989b407e7166bL, 0x004e6d43006d1bcfL, 0x004e6d43006d1bcfL);
  (0xb14fe2d6236e536dL, 0xa245d658a4bf58e7L, 0x7064ec89d3540e40L, 0x1ccf335b0b2661ecL);
  (0xb26f19280aeade9bL, 0xbc9df599115d27cfL, 0x8377afcad926d7acL, 0x146aa109bcded142L);
  (0x10d5fe140bf3d0a7L, 0x972939b0db437386L, 0x09f0eeeecb5f5e86L, 0xf91af0dabf6b8ddfL);
  (0x5d082eeac3034515L, 0xd14bb7f533061fbcL, 0x4c0f328d5ce66081L, 0xef0703a299e31b6cL);
  (0xd1cee715f45eaf1cL, 0xe42af0ad88ad4972L, 0xbaff7701a8b91a33L, 0x05059f3e2bad21a5L);
  (0x10e1fec9aa069dd3L, 0xde27a24ee134f9f8L, 0x0ea69814e91c023cL, 0xfdc4994b3f156469L);
  (0xea16b18fc17a4f81L, 0xf1bf55edb6143f78L, 0xdd0e52a9b5db4278L, 0x01384b2c3e4cb37fL);
  (0x1b6bf27362438362L, 0x34aa4a203f1fb241L, 0x05a42adf18eb962dL, 0x05a42adf18eb962dL);
  (0x1caa0c48340252a6L, 0x08d0323c08ab1715L, 0x00fca02c2b83c81bL, 0x00fca02c2b83c81bL);
  (0xd903ff4df30224c5L, 0xcfe07a63e93e9707L, 0xb03886b005a3f0ecL, 0x07540cfe29633520L);
  (0xa2592559c0f621adL, 0xd337264b16646a40L, 0x85f27338da2fedfcL, 0x1062279402d5620fL);
  (0xa1ac6036c05d7b62L, 0x4990c224a1dbbd89L, 0x2e7593017f0610e9L, 0xe4e4d0dcdd2a5360L);
  (0x19918b8a7a243b32L, 0x190d78d321f59868L, 0x02808f15ebb8f482L, 0x02808f15ebb8f482L);
  (0xc1e299a3cabe5e52L, 0x347a7325a5753d8bL, 0x27bec467cb51ead4L, 0xf344514225dcad49L);
  (0x51b315ec4b61b0fdL, 0x6c7be37e5625e671L, 0x229f16e55669018aL, 0x229f16e55669018aL);
  (0x055ae98e42db5b4bL, 0x41b73d5459d4a28cL, 0x015fea928108137aL, 0x015fea928108137aL);
  (0x4858079eee1addc8L, 0xb73c30c80c647801L, 0x33c7efdd6f29484cL, 0xeb6fe83e810e6a84L);
  (0x5e36d760c285a8c6L, 0x5221cbdae90ba887L, 0x1e3a0114cf093a57L, 0x1e3a0114cf093a57L);
  (0xf6c8a64ac4ecbfa2L, 0x80f4edd89a1d3876L, 0x7c506fac718a780eL, 0x0492db8912807ff6L);
  (0xd9f3dd4579e08f86L, 0x9e47539449a35964L, 0x86c13c5b8fe87504L, 0x0e860b81cc648c1aL);
  (0x07ee64febee33d4aL, 0x69b52fc2c9ff9090L, 0x03466474b1dd9123L, 0x03466474b1dd9123L);
  (0x6fbb28f307ffe38eL, 0xc5e5064184c46f72L, 0x565efba9a1fb66f4L, 0xe6a3d2b699fb8366L);
  (0x58c6aeea192a2829L, 0xb4649035780c8fb0L, 0x3e8e929b3a4ada75L, 0xe5c7e3b12120b24cL);
  (0x89b28a180c5166f0L, 0x3771690c90ebc2c3L, 0x1dd25bfb1c38808eL, 0xe660f2ee8b4cbdcbL);
  (0xdcbbb757b6e24482L, 0x17448971d3eca751L, 0x140ff5d82f6f8c47L, 0xfccb6c665b82e4f6L);
  (0xd1df24d093151cf9L, 0x2b9d736449800525L, 0x23c18fa2119468a6L, 0xf8241c3dc8146381L);
  (0x005522936fa176acL, 0x33b893a58607bfbfL, 0x00113345531beb7fL, 0x00113345531beb7fL);
  (0xc31e4b9749d04ce5L, 0xfa556835c021fa1bL, 0xbeccae4e1dbca7c9L, 0x0158fa8113ca60c9L);
  (0x011dd8b30dd09e51L, 0x7da693705909a958L, 0x008c4cce92badcf9L, 0x008c4cce92badcf9L);
  (0x7dd1e6c7187f132dL, 0xcbf93e3fb1f925cbL, 0x643ff1c17c182f08L, 0xe66e0afa63991bdbL);
  (0x2f3ca661d34979b3L, 0x7e9ce77af7978c5fL, 0x175ccd8ff453f627L, 0x175ccd8ff453f627L);
  (0x58e1290d97b1ac9dL, 0xd4f3318ef50b7e1dL, 0x49eee4edf459f9ebL, 0xf10dbbe05ca84d4eL);
  (0x42b50c7c83e03b8dL, 0xf1a1750093f84adeL, 0x3ef6831af7b8996cL, 0xfc41769e73d85ddfL);
  (0x48a2835428ad5dc9L, 0x36f784ccd0b3a175L, 0x0f98822e5f36df3dL, 0x0f98822e5f36df3dL);
  (0xb31110c8f033b915L, 0x7f919c893b4563c7L, 0x593b517c94cb9c47L, 0xd9a9b4f359863880L);
  (0x1c23edee2a7147eaL, 0xa2f3bd5df04f6294L, 0x11e9877c6a0ea6e0L, 0xf5c5998e3f9d5ef6L);
  (0x14b4b8d8c44da161L, 0xc9b4bc967d83c1dfL, 0x105083750e555fe1L, 0xfb9bca9c4a07be80L);
  (0xb278f801fdb9ba32L, 0xc974732b8fae625eL, 0x8c7229d4a7037dffL, 0x1084bea7199b616fL);
  (0xa0c02a351ac44e92L, 0x5b09b845539ef49cL, 0x392a697803056244L, 0xde20b132af666da8L);
  (0x66b9aaf9185ba663L, 0x65047845edb27a0fL, 0x28890b9e0a11e3feL, 0x28890b9e0a11e3feL);
  (0xe3f1bdf6e44fbd3eL, 0x160f6d6ebec6b7ecL, 0x13a482ede2b655f5L, 0xfd95157f23ef9e09L);
  (0xe371613e6c10b601L, 0x0671ce23a55741cbL, 0x05b9c4784abc37ccL, 0xff47f654a564f601L);
  (0x34c411c35f381d79L, 0x4360c66a4d9aa696L, 0x0de343125a1ab4edL, 0x0de343125a1ab4edL);
  (0xe6b6122f6d956563L, 0x804dffe88b80fd3aL, 0x73a1547c1de57ce3L, 0x0c9d426424cf1a46L);
  (0x611a245e2bcd85d2L, 0xe24c6c60fb7f36eeL, 0x55d610f9bf2ab168L, 0xf4bbec9b935d2b96L);
  (0x3bcb9bcea17870d5L, 0x75fe1142f1a4bf3bL, 0x1b8f66422f184dd7L, 0x1b8f66422f184dd7L);
  (0x88134e5e207b3de0L, 0xc125516b98162c67L, 0x66aa642696cc64dfL, 0x1d71c45cde3afa98L);
  (0xc0c3ea0cb071b0daL, 0xa573e8ca9af8255eL, 0x7c958d266ccf6cb2L, 0x165dba4f2165967aL);
  (0x5936578308aca106L, 0x53a000dc94e27f77L, 0x1d2460a30c4af1b1L, 0x1d2460a30c4af1b1L);
  (0x27c37e5685903d97L, 0xd7d5ccbede3521afL, 0x218664903671c3a6L, 0xf9c2e639b0e1860fL);
  (0xa97f65bd73474aa9L, 0xbdf2e0778dc1a43eL, 0x7dc3dd29ac4c0c46L, 0x165196f4ab431d5fL);
  (0x2b67a9fd52c602e2L, 0x7055114e76917752L, 0x130bc6b9754d2cfdL, 0x130bc6b9754d2cfdL);
  (0xc5ffd933b0665350L, 0x9444785741d8b452L, 0x72acde9afe66a015L, 0x18688d100c279873L);
  (0x204546433b246b47L, 0x7646cf5755848bffL, 0x0ee8db7739c7e8c5L, 0x0ee8db7739c7e8c5L);
  (0xe2979619a4880c45L, 0x3ce9a9afb25201e9L, 0x35ea595735732875L, 0xf900afa78321268cL);
  (0x310afae081f8d9dfL, 0x4d2f9bba4479c074L, 0x0ec96c4eeb4e29baL, 0x0ec96c4eeb4e29baL);
  (0xb402b288c1364fe5L, 0xd7fa41b8d3971494L, 0x97de3cc9d9deccb3L, 0x0be148884511683aL);
  (0x27937e859e097fe3L, 0x27eeae0ab92c8decL, 0x062c5e4de3ae9bacL, 0x062c5e4de3ae9bacL);
  (0x3f617877f98a5a34L, 0x53999ac8b92101a2L, 0x14b2a1a23a0fe4cdL, 0x14b2a1a23a0fe4cdL);
  (0x85ad81d79a575555L, 0x293256b6593ff3dfL, 0x158312f665679609L, 0xec50bc400c27a22aL);
  (0x53fcba583c787566L, 0x307438e6f4aedd02L, 0x0fe58420096af4fdL, 0x0fe58420096af4fdL);
  (0xf9a3500b42396323L, 0xba8e3338f478d090L, 0xb5eb52b1a76da6bdL, 0x01b9cf6d70bb730aL);
  (0x1a0ffed5feb36d43L, 0xf65ee8fc2a23534aL, 0x19150879604ef2d3L, 0xff0509a3619b8590L);
  (0x1a04f280a86c1fcfL, 0x625d165b3207d5a3L, 0x09ff5ae70ae598e0L, 0x09ff5ae70ae598e0L);
  (0xfbdc773b26a55215L, 0xcb7dc45a25f83e61L, 0xc8338e5f9bad435fL, 0x00d952ca4f0fb2e9L);
  (0xbbb910474d56c5aeL, 0x6f571d364c22b1f4L, 0x51a51f5f3a79cce7L, 0xe24e0228ee571af3L);
  (0x323991af46191aa0L, 0xa352b6b51bf9b683L, 0x200ae20bb98a1cebL, 0xedd1505c7371024bL);
  (0x1b5bd042e951acbaL, 0x34d982fb47e2cc36L, 0x05a5e5209a923d0aL, 0x05a5e5209a923d0aL);
  (0x636a5479e29f9ecbL, 0x08afbded76c338faL, 0x035f92154653ec49L, 0x035f92154653ec49L);
  (0x66263f9f033ae330L, 0xca7f41e3dab53738L, 0x50ccf577a9c5bc8dL, 0xeaa6b5d8a68ad95dL);
  (0xb1853dc06fc04d79L, 0x801fe30b38f2a031L, 0x58d8bb73a0265dedL, 0x27339aa7f7737043L);
  (0xa1e381f9fb1b0902L, 0x769978194bd4a21cL, 0x4affead48c3e866dL, 0xd46672bb4069e451L);
  (0x244dd37f05a97aabL, 0x9a8ca89141d8bf61L, 0x15eac3b1bf15b2a4L, 0xf19cf032b96c37f9L);
  (0x679b4bbabcfd527bL, 0xbdae9f9301699af8L, 0x4cc4530b493b4a64L, 0xe52907508c3df7e9L);
  (0xe872f15c3e06571bL, 0x6e1656d0da5715e4L, 0x63f5ac6aa14e1a3aL, 0xf5df5599c6f70456L);
  (0x92f03975b37f58f4L, 0xbfc5056e96619afbL, 0x6e1250d93327e917L, 0x1b5d11f4e946f528L);
  (0x6bd0cd12a5aef8a6L, 0x3a8335f8d8930882L, 0x18a4910a32060cbfL, 0x18a4910a32060cbfL);
  (0xb8e3621baafb3717L, 0xe14cbde5a7094548L, 0xa2b745e12cf5c502L, 0x088725dfdaf148a3L);
  (0xc628087de0aadabaL, 0xb33858a1a445f305L, 0x8ab99b4cc0e1030bL, 0x11593a2d3bf0354cL);
  (0xda39c4ea9571623cL, 0xadfa09b03a85eed0L, 0x944e2ebf159a72d7L, 0x0c1a602445a321cbL);
  (0xa43be3682e771bd6L, 0x7432f79d1fcc9634L, 0x4a8bd59834f18839L, 0xd658ddfb1524f205L);
  (0x5021b4206eba35e0L, 0xa0d6c1fe4282c843L, 0x32584979d75fbd3aL, 0xe236955968a5875aL);
  (0x190dcc94b35dcf68L, 0x6b699f07e50df523L, 0x0a831abb67d17054L, 0x0a831abb67d17054L);
  (0xc849ed813e0dac1cL, 0xb6910780666f0c32L, 0x8ed60697e2eb7da5L, 0x0ffb11963e6ec557L);
  (0xa12e6df3b66f47acL, 0x4003ff33280da853L, 0x284e1fb5ac747a03L, 0xe84a20828466d1b0L);
  (0x6c6fba96d974fec5L, 0x7487a00c7b951593L, 0x315c1342de498bf0L, 0x315c1342de498bf0L);
  (0x9f1f2193050842f5L, 0x68cacfe6dbc91d04L, 0x4122b56de2c80213L, 0xd857e58706fee50fL);
  (0xacdcdb5f84ac2e30L, 0xee216a55a93e0f6fL, 0xa0cbe4385f1a4584L, 0x05cd9e83313007e5L);
  (0x2edd27f7df7c758bL, 0xa78ca31ee4fd960eL, 0x1eac03e106a14eb7L, 0xefcedbe92724d92cL);
  (0xc736c45253fb51b9L, 0x6382653602b8c92aL, 0x4d6fa67e2b68f42aL, 0xe9ed414828b02b00L);
  (0x7d662a32d4f58692L, 0xf980aae3e87f44b1L, 0x7a3765d6060d64b8L, 0xfcd13ba33117de26L);
  (0x09c3e7c01b3bb890L, 0x8b19a2b640502845L, 0x054e592bdcee728cL, 0xfb8a716bc1b2b9fcL);
  (0x292cfb3437c714cfL, 0xc823802fb759efcfL, 0x2030da054e1101bbL, 0xf703ded11649ececL);
  (0xf0ca5b41f38a1e14L, 0x84eb99bd3326d90fL, 0x7d05f16aad2a6bebL, 0x074ffc6b867974c8L);
  (0x19e0d64a59242043L, 0x93166586d8df71f4L, 0x0ede5ea271bb32e5L, 0xf4fd8858189712a2L);
  (0x8a814a7874efd764L, 0xb7a0b7853479b1f0L, 0x6359605524ac6f8dL, 0x21375e577b42e639L);
  (0x831ef5c379c9cdb6L, 0xa3a6a0a9041f8d71L, 0x53d20ed8be738608L, 0x2d0c786c408a2ae1L);
  (0xd43861cecae5a871L, 0x858d5cd25eb2ad7eL, 0x6eb67ad0f636707dL, 0x14f0bc2fcc9e1a8eL);
  (0x690c9bf857c52302L, 0xf2ae556fbdfaea88L, 0x63957511cffa5e9cL, 0xfa88d91978353b9aL);
  (0x35c86b7874f806f2L, 0xaf323c2dfd82db76L, 0x24ce8f40f82a14dfL, 0xef0623c883320dedL);
  (0x647a6c082f0db088L, 0xc3406a1a8387e0e4L, 0x4ca2888a56ad874fL, 0xe8281c82279fd6c7L);
  (0x1f55411eeec4e799L, 0xfc061e1fbaa6b8e6L, 0x1ed8abc9d990488cL, 0xff836aaaeacb60f3L);
  (0x5b0047539d2f4116L, 0x0e7e8994a337b5a6L, 0x0526fef1aa19e952L, 0x0526fef1aa19e952L);
  (0x463c465040a111b9L, 0x6651b3c461c00cbeL, 0x1c126e683f461a00L, 0x1c126e683f461a00L);
  (0x03682cec0fbeb716L, 0x6b2838e0133f5243L, 0x016d13cf74b3b163L, 0x016d13cf74b3b163L);
  (0x6ba8f8eeea59fddaL, 0xb2c0b0bca0e99efbL, 0x4b2c8624510941cdL, 0xdf838d3566af43f3L);
  (0x5a24dd36acc53466L, 0x43e15c5594865d85L, 0x17e700cf1e4f2f65L, 0x17e700cf1e4f2f65L);
  (0x397411561bf85d11L, 0xbdd104d74db1df93L, 0x2a9999a4dc22eedeL, 0xf125884ec02a91cdL);
  (0xf09f57916685b4b8L, 0x86ee7b4ff41e74e6L, 0x7ed38fe13a8aaf0aL, 0x0745bcffdfe6856cL);
  (0x380ab1d7f8b44bc2L, 0xcd2e4676fe85dfb1L, 0x2ceab1c2e03e0398L, 0xf4dfffeae789b7d6L);
  (0x6457abc6f5fa5d74L, 0x36467838764d4529L, 0x15461d542a5b9ba7L, 0x15461d542a5b9ba7L);
  (0x2119c05c2a1edb8cL, 0xc6cfbfe5edee65efL, 0x19b4c769c46b6cd4L, 0xf89b070d9a4c9148L);
  (0xcf40233911a3199dL, 0xa261621fcc63858aL, 0x83756d07c180afa6L, 0x11d3e7aee37a107fL);
  (0x781ac78f3173b8d9L, 0x8fe2c3f4a4672c0cL, 0x4381590c55b322d8L, 0xcb66917d243f69ffL);
  (0x39da457ab8801b29L, 0xf6bfce1ad08c33c8L, 0x37c31731770f9820L, 0xfde8d1b6be8f7cf7L);
  (0x5a66d71a257185b5L, 0xa3882a8aaa8173cfL, 0x39bf909dc2ab6c3dL, 0xdf58b9839d39e688L);
  (0xd198e3b8d4a8b1a7L, 0xd0f11e05cb95f372L, 0xab11a28937246090L, 0x0887a0ca96e5bb77L);
  (0x77d5759d69cd2483L, 0x4b5a04b0ff02f2b1L, 0x2345acb2a74c9f1eL, 0x2345acb2a74c9f1eL);
  (0x8c5b45dfc28803f8L, 0x200ae258a64cadd5L, 0x11916065e14b622cL, 0xf1867e0d3afeb457L);
  (0xd5704724c7a4084bL, 0x5ad0a51c782ab465L, 0x4bb76de5d664990fL, 0xf0e6c8c95e39e4aaL);
  (0xd9c57c3cc89994ccL, 0x4475ee533aff076fL, 0x3a3cc6fe53c7f41aL, 0xf5c6d8ab18c8ecabL);
  (0x604b4496b44678f9L, 0x40e898f2affcd247L, 0x186a4ee3cfb7dcafL, 0x186a4ee3cfb7dcafL);
  (0x6d152eaafb9ebfb8L, 0x2f96781fadc70e94L, 0x1447012a29de8315L, 0x1447012a29de8315L);
  (0x00b09f637b481ae2L, 0xb8c730cdce311752L, 0x007f7bfd12d13447L, 0xffcedc9997891965L);
  (0x47fd7d46cc858ee3L, 0x3eb62c1c5ba46881L, 0x11a29ef5c0e4f5c3L, 0x11a29ef5c0e4f5c3L);
  (0x4d4417eaa786effcL, 0x7ac3caf85200866cL, 0x250d8b86b92a35e5L, 0x250d8b86b92a35e5L);
  (0x6db1bc287c23aa42L, 0xa3262bd09f94c755L, 0x45e885f5f471f479L, 0xd836c9cd784e4a37L);
  (0xa8c58dac15de2f14L, 0x5cc8512ee5a2ae93L, 0x3d2b0ec5f303ce2cL, 0xe062bd970d611f99L);
  (0xedc10021271ad4c0L, 0xdabcf0044d9c7671L, 0xcb25d2c142dd02b3L, 0x02a7e29bce25b782L);
  (0x0e9bac3162969d5aL, 0xd3f13f1915d4e7c2L, 0x0c1813138c92d6d5L, 0xfd7c66e229fc397bL);
  (0xe7e2e6079088ec8aL, 0xc8b6be1f531f98d1L, 0xb5cecb3c38ca61ceL, 0x053527155521dc73L);
  (0x23f15ddff14f10cbL, 0xd4d1e96987d88917L, 0x1de15a90972c7e57L, 0xf9effcb0a5dd6d8cL);
  (0xa216ed03585bc3adL, 0x03d61cbf951bcb26L, 0x026dd624fa451427L, 0xfe97b96565294901L);
  (0x02f04abfa845063aL, 0xf3a71b0035b22427L, 0x02cc020408404ba7L, 0xffdbb7445ffb456dL);
  (0xa7ecc7ee126e90a3L, 0x4001bd9b4b018c9fL, 0x29fc5647f9b4ea15L, 0xe9fa98acaeb35d76L);
  (0x19fcafba9bb308bdL, 0x248a1edf9417bb43L, 0x03b58e0f473a8bd7L, 0x03b58e0f473a8bd7L);
  (0x3bcfecf9daab2302L, 0xc6bbf6582f87a429L, 0x2e6ebbb9c1ef839cL, 0xf29ecebfe744609aL);
  (0x58b08f1f73b3a2cfL, 0x2715818dc8ee3c6eL, 0x0d8a592b9f2f020fL, 0x0d8a592b9f2f020fL);
  (0xe772436e3562efe9L, 0xcaab2b8d67093677L, 0xb73ae9e80927ae72L, 0x051d7aec6cbb8812L);
  (0x2afc54b088d66a76L, 0xe42172519c09119aL, 0x264e592636614caeL, 0xfb520475ad8ae238L);
  (0x9bbdf2eab0227a15L, 0xc8020ffdfa281648L, 0x79ada6fde395045cL, 0x15eda415394a73ffL);
  (0xab200eff1724d5b3L, 0xe4d7738ae6d20df9L, 0x98f8928409292247L, 0x09010ffa0b323e9bL);
  (0xc9bf34ca8c6a8fcfL, 0xd6bbcb67a2f7e7f9L, 0xa939d5192c8ede98L, 0x08bed4e6fd2c66d0L);
  (0x3286dfae4c0b0f70L, 0xb15adcf27e9508cbL, 0x23012fadea8f6a01L, 0xf07a4fff9e845a91L);
  (0x87e23671368dc5bfL, 0xbdedf0d414201d4dL, 0x64d04e72a1241d39L, 0x1f00272d56763a2dL);
  (0x70472ec8d6db0106L, 0xe1f77a88abd5a1aeL, 0x631b1a8a861798adL, 0xf2d3ebc1af3c97a7L);
  (0x8e18a9291df2712dL, 0x43b5e6701e50f134L, 0x25956b9dc0816457L, 0xe1df852da2307323L);
  (0x3bf2f1086b46159aL, 0x23abac2ed3b9cd98L, 0x085a6a8d5877f3baL, 0x085a6a8d5877f3baL);
  (0x7e3a46a379265fefL, 0x0ef6df4f8ea4dc66L, 0x0760e9f8cf90544aL, 0x0760e9f8cf90544aL);
  (0x77937b867bffb6a4L, 0x24f8c385e7cc7215L, 0x1144ef9276b44600L, 0x1144ef9276b44600L);
  (0x7dca9202b34ed4faL, 0x7f8870a93f1efd5bL, 0x3eaa8968b20303edL, 0x3eaa8968b20303edL);
  (0x8a1f78832a244caeL, 0xdce58d7d997f7df0L, 0x772ee60e9f1b9335L, 0x1029e00ddb77c897L);
  (0x01b0fb6abc0e0865L, 0xd73c8a36290d2ec3L, 0x016c098b5415dcc9L, 0xffbb0e209807d464L);
  (0x77cc40da521858f4L, 0x90048542b2258e57L, 0x43650208254eb793L, 0xcb98c12dd3365e9fL);
  (0xaa5122f77f6323a3L, 0xd72f537c4bfc3a30L, 0x8f29a0ce479d6823L, 0x0da92a5a7c3e0a50L);
  (0x5ffd3d40773c2b1aL, 0x6b3794136d0227c2L, 0x2833af87cac436a0L, 0x2833af87cac436a0L);
  (0xf5eac4c1fffcbff7L, 0x134d2c81ad0ad387L, 0x128a8ef87fb24c5bL, 0xff3d6276d2a778d4L);
  (0xa3151d0c2e367dcbL, 0xa2d929735c418d05L, 0x67bdb3af337a004dL, 0x21cf6d2fa901f57dL);
  (0x074db5fea5826fb2L, 0x9c13aef3054367baL, 0x0473eaa96f5f0aceL, 0xfd2634aac9dc9b1cL);
]
(* seed "This is a test\000" (spec 6.16) *)
let d_seed = "546869732069732061207465737400"
let d_blake = "1c9d4943d28d4041f0e2edcfe02f0eb8b2fe864acfefe241f74267fc8355c59e3a6c1cc1d7c41f6735b1768a63b47c89ac7d14e5d6b3cd610177f4f9338c8aee"
let d_gen_key = [| 0x41408dd243499d1cL; 0xb80e2fe0cfede2f0L; 0x41e2efcf4a86feb2L; 0x9ec55583fc6742f7L |]
let d_reg_key = [| 0x671fc4d7c11c6c3aL; 0x897cb4638a76b135L; 0x61cdb3d6e5147dacL; 0xee8a8c33f9f47701L |]
let d_ctr13 = [| 0x8c98be2d86a2127dL; 0x7c38aa8e2b92aacbL; 0x2f9c62eff853ce56L; 0x70eeecf13e6b1e8aL |]
let d_rng = ([| 0x008c; 0x0098; 0x00be |], [| 0x7c38aa8e; 0x2b92aacb |]) (* 3 u8, then 2 u32 *)
let d_program = (512, 192, 194, 567) (* size, multiplies, latency, RNG blocks *)
(* opcode, dst, src, imm32 of the first 24 instructions *)
let d_code = [
  (2, 4, 5, 0x00000000);
  (9, -1, -1, 0x00000000);
  (2, 2, 1, 0x00000000);
  (5, 0, 6, 0x00000001);
  (7, 5, -1, 0x25aa5086);
  (2, 0, 3, 0x00000000);
  (5, 6, 3, 0x00000001);
  (6, 1, -1, 0x0000002f);
  (2, 6, 4, 0x00000000);
  (7, 3, -1, 0xc254a557);
  (8, 5, -1, 0x9113110d);
  (1, 7, 7, 0x00000000);
  (5, 1, 5, 0x00000003);
  (2, 5, 3, 0x00000000);
  (8, 2, -1, 0x91c188ec);
  (7, 0, -1, 0x8f809e4c);
  (2, 3, 2, 0x00000000);
  (10, -1, -1, 0x00060088);
  (2, 1, 0, 0x00000000);
  (8, 4, -1, 0xc33c24d6);
  (6, 2, -1, 0x00000007);
  (0, 5, 6, 0x00000000);
  (8, 2, -1, 0x38cc7342);
  (2, 4, 7, 0x00000000);
]
let d_histogram = [| 14; 18; 160; 37; 33; 42; 35; 67; 74; 16; 16 |]
let d_state0 = [| 0x2064287554095b0eL; 0x7f08b0159ce447acL; 0x2fc967f9827aede9L; 0xa098f639cda161ddL; 0x496696018ffd4604L; 0x42a5612f9e274f1bL; 0xfe87f1e98ddac673L; 0xc587e969bd7c34aeL |]
let d_hashes = [ (0L, 0x98eacb7d56542f2bL); (123456L, 0xaf937ca60ad5bdaeL) ]
(* effort, challenge (ID 11.., seed aa.., nonce 55..), its HashX key hash, solutions in C's order with
   BLAKE2b-32 of challenge | solution and the effort test *)
let d_pow = [
  (0, "546f7220687320696e74726f207631001111111111111111111111111111111111111111111111111111111111111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa5555555555555555555555555555555500000000", "30278b84a7a4a1e3871a04e5571b9c55943867016c11282b68c8bd14ae6023f6236cd123451ebf97df58a67d9c402b540ec61dec6036ae47985c6273e2ad5727", [
    ([| 0x1243; 0x7cf8; 0xb8ea; 0xc744; 0x1c8e; 0x3a79; 0x3891; 0xd712 |], "912c9277", true);
    ([| 0x5ea1; 0xa04c; 0x0d41; 0xaa26; 0x350d; 0x4687; 0x0f4c; 0xf090 |], "81942ebb", true);
    ([| 0x2cac; 0x35c6; 0x4b26; 0x8d6d; 0x5e5f; 0x77d6; 0x06f6; 0xd89f |], "c9ca6d56", true);
    ([| 0x5f3f; 0x9010; 0x75ea; 0xb576; 0x1a63; 0x1cb5; 0x25d4; 0xd56d |], "98fc40a4", true);
    ([| 0x514d; 0x7dc1; 0x465b; 0xb42a; 0x32ce; 0x48e7; 0x7c68; 0xceae |], "0d89e2f2", true);
    ([| 0x5a07; 0x7ae9; 0xb0b4; 0xb265; 0x2ac4; 0x6980; 0x00e6; 0xd67a |], "9625fd7a", true);
]);
  (1, "546f7220687320696e74726f207631001111111111111111111111111111111111111111111111111111111111111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa5555555555555555555555555555555500000001", "45749d43e6b4cb2ae67fa45fa934f70839087a19f1867ad4083a469cbaa20756127dab1778f44eff2e4716d0d4fa5b69a4c8854a1d759bf400409fcf20fdc1e8", [
    ([| 0x3584; 0x4255; 0x2bab; 0x793f; 0x2e53; 0x55f0; 0x4a14; 0xabc5 |], "b977d842", true);
    ([| 0xa7a6; 0xbc5c; 0x505f; 0xc135; 0x8e72; 0xe137; 0x0fc7; 0xe4c5 |], "0ade9b11", true);
]);
  (2, "546f7220687320696e74726f207631001111111111111111111111111111111111111111111111111111111111111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa5555555555555555555555555555555500000002", "f47050c7aa03f5bc3f2a9a67eb231b4488bf9e524a5d9b8addef5e539cdb6bc442549ce008baade0741df730791e6cd32c06bc487235faaae8dc7921f6663844", [
    ([| 0x0046; 0x3aa9; 0x5e53; 0x6dd7; 0x46c7; 0x99c9; 0xab42; 0xe27d |], "709c2671", true);
    ([| 0x05aa; 0x8eb9; 0x7473; 0xdaaf; 0x3842; 0x4ec6; 0x25aa; 0xf5d9 |], "97bab0c3", false);
]);
]
(* Equi-X with the 4-byte little-endian int nonce 0..19 as challenge: solutions in C's order *)
let d_int = [
  (0, [ [| 0x5495; 0xa575; 0xc41e; 0xe6c4; 0x206c; 0xc37e; 0x30f1; 0xf3fc |] ]);
  (1, [  ]);
  (2, [ [| 0x45bf; 0x4d49; 0x8fd2; 0xc9cd; 0x0a7f; 0xebef; 0x4fda; 0xfc2a |]; [| 0xa366; 0xb7d1; 0x5262; 0xde7b; 0x2815; 0x47f5; 0xaa77; 0xfd49 |]; [| 0x43ff; 0xcdff; 0xa60c; 0xf380; 0x1326; 0x94ea; 0x19ab; 0xf3b1 |]; [| 0x561a; 0x6f42; 0x49d5; 0x7d0b; 0x15e3; 0x2b23; 0x7008; 0xa59b |]; [| 0x0df6; 0xacfd; 0xaec6; 0xce1d; 0x5c33; 0x79b1; 0x1621; 0xe77e |] ]);
  (3, [ [| 0x52b7; 0xac63; 0x8cd5; 0xf487; 0x7f20; 0xe0f7; 0x9459; 0xf7a3 |]; [| 0x95f6; 0xae22; 0x66ca; 0xbaea; 0x0a32; 0x6366; 0xb09a; 0xf814 |] ]);
  (4, [ [| 0x0af9; 0xa12d; 0x87e1; 0xc9b4; 0x47c0; 0x66ef; 0x8112; 0xe43d |]; [| 0xa8a1; 0xd161; 0x0a98; 0xe520; 0xa0b3; 0xbb59; 0x63d9; 0xeb53 |] ]);
  (5, [ [| 0x798b; 0xb42c; 0xa343; 0xc3b8; 0x04aa; 0x2675; 0x5e0e; 0xf40a |]; [| 0x2a32; 0xa503; 0x3fd4; 0xc898; 0xbdba; 0xc7d9; 0x0c29; 0xf30b |]; [| 0x72bb; 0xac70; 0x496a; 0xc696; 0x1640; 0xb926; 0xd84c; 0xff74 |] ]);
  (6, [ [| 0x1a2e; 0x299b; 0x87bb; 0xb447; 0xbc3d; 0xedf8; 0x7c4e; 0xfdf1 |] ]);
  (7, [ [| 0x2fce; 0x9b2f; 0x37ba; 0xd0fa; 0x11c4; 0x82a1; 0x462c; 0xe405 |]; [| 0x6149; 0x7530; 0x4e95; 0x9875; 0x9970; 0xc512; 0xc1d8; 0xc964 |]; [| 0x95b5; 0xc301; 0x8ca7; 0xe623; 0xaca4; 0xf20b; 0x55a0; 0xfab2 |] ]);
  (8, [ [| 0x4147; 0xa710; 0x25dc; 0xbf0c; 0x300d; 0xe386; 0xd859; 0xeb3d |] ]);
  (9, [ [| 0x2738; 0x9c63; 0x4bb0; 0xa6c8; 0x764f; 0xd49a; 0x4c0e; 0xdded |]; [| 0x5734; 0x8ed7; 0x5d23; 0xa5b5; 0x84d3; 0xde62; 0xd033; 0xf3c7 |] ]);
  (10, [ [| 0x3226; 0x60a3; 0x2ea1; 0xc584; 0x183e; 0x785b; 0x6dab; 0xd024 |]; [| 0x44b9; 0x6d65; 0x355f; 0xcfd6; 0x3889; 0x732e; 0xbd3d; 0xfa75 |]; [| 0x8d94; 0xe110; 0x0765; 0xe6fc; 0x53c8; 0x550a; 0x6764; 0xed68 |] ]);
  (11, [ [| 0x774c; 0x9900; 0x6707; 0xb4e4; 0xd768; 0xdedb; 0x3bae; 0xe7ce |]; [| 0x81e4; 0xa3fc; 0x2052; 0xe1a1; 0x726a; 0x78f7; 0x8dc5; 0xfef5 |]; [| 0x4ad8; 0x5d6b; 0x0ce0; 0xb8f8; 0x01fc; 0x87bc; 0x128a; 0xd0ad |]; [| 0x0af0; 0x3522; 0x02ce; 0x8563; 0x9ea3; 0xa99a; 0x99ad; 0xf734 |] ]);
  (12, [ [| 0x392a; 0x41e4; 0x3eba; 0xbdbf; 0x7541; 0x9642; 0x58cc; 0xdae7 |]; [| 0x7818; 0x861e; 0x72a9; 0xbffc; 0x210d; 0x704b; 0xad68; 0xc7df |]; [| 0x137b; 0x8c37; 0x42c6; 0xa9ab; 0x4d3a; 0x7244; 0x803c; 0xd11b |]; [| 0x39e1; 0x8b9e; 0x425e; 0xb8d0; 0xd64a; 0xe29d; 0x10dc; 0xffc6 |] ]);
  (13, [ [| 0x1a7c; 0x60e2; 0x234f; 0xeaed; 0x6446; 0xe862; 0x1880; 0xf3fa |] ]);
  (14, [ [| 0x70c5; 0xcf9a; 0xcb89; 0xe40c; 0x1e50; 0x4ba7; 0x8b3a; 0xed1c |] ]);
  (15, [  ]);
  (16, [  ]);
  (17, [ [| 0x7081; 0x7c75; 0x2eb8; 0xa8b2; 0x094b; 0xb0ac; 0xbf0d; 0xd208 |]; [| 0x01e8; 0x88a8; 0xac1f; 0xe46b; 0x914d; 0xd15c; 0x224b; 0xf792 |] ]);
  (18, [ [| 0x0dfc; 0x306f; 0x4744; 0xa992; 0x6d90; 0x96d7; 0xd843; 0xec36 |]; [| 0x0386; 0x4fbe; 0x84f1; 0xa142; 0x0ebc; 0x8dae; 0xe9dd; 0xf52c |] ]);
  (19, [ [| 0x53fe; 0x6a19; 0x17f3; 0xa5fe; 0x1bd8; 0x8d40; 0x7cbc; 0xb0fc |] ]);
]
(* the model's per-nonce trace of each solve vector: nonce, Equi-X solutions *)
let d_traces = [
  ("src/test/test_hs_pow_slow.c:86-91", 0, "55555555555555555555555555555555", [ ("55555555555555555555555555555555", 6) ]);
  ("src/test/test_hs_pow_slow.c:92-97", 1, "55555555555555555555555555555555", [ ("55555555555555555555555555555555", 2) ]);
  ("src/test/test_hs_pow_slow.c:98-103", 1, "55555555555555555555555555555555", [ ("55555555555555555555555555555555", 4) ]);
  ("src/test/test_hs_pow_slow.c:104-109", 2, "55555555555555555555555555555555", [ ("55555555555555555555555555555555", 2) ]);
  ("src/test/test_hs_pow_slow.c:110-115", 10, "55555555555555555555555555555555", [ ("55555555555555555555555555555555", 1); ("56555555555555555555555555555555", 6) ]);
  ("src/test/test_hs_pow_slow.c:116-121", 10, "ffffffffffffffffffffffffffffffff", [ ("ffffffffffffffffffffffffffffffff", 4); ("00000000000000000000000000000000", 1); ("01000000000000000000000000000000", 5) ]);
  ("src/test/test_hs_pow_slow.c:128-133", 31337, "34a20000000000000000000000000000", [ ("34a20000000000000000000000000000", 2); ("35a20000000000000000000000000000", 2); ("36a20000000000000000000000000000", 4) ]);
  ("src/test/test_hs_pow_slow.c:134-139", 100, "55555555555555555555555555555555", [ ("55555555555555555555555555555555", 3); ("56555555555555555555555555555555", 2) ]);
  ("src/test/test_hs_pow_slow.c:140-145", 1000, "d3555555555555555555555555555555", [ ("d3555555555555555555555555555555", 4); ("d4555555555555555555555555555555", 3) ]);
  ("src/test/test_hs_pow_slow.c:152-157", 100000, "418d5655555555555555555555555555", [ ("418d5655555555555555555555555555", 2); ("428d5655555555555555555555555555", 1) ]);
  ("src/test/test_hs_pow_slow.c:146-151", 10000, "c5715555555555555555555555555555", [ ("c5715555555555555555555555555555", 2); ("c6715555555555555555555555555555", 4); ("c7715555555555555555555555555555", 3); ("c8715555555555555555555555555555", 3) ]);
  ("src/test/test_hs_pow_slow.c:158-163", 1000000, "58217255555555555555555555555555", [ ("58217255555555555555555555555555", 2); ("59217255555555555555555555555555", 2) ]);
  ("src/test/test_hs_pow_slow.c:164-169", 1, "d0aec1669384bfe5ed39cd724d6c7954", [ ("d0aec1669384bfe5ed39cd724d6c7954", 0); ("d1aec1669384bfe5ed39cd724d6c7954", 2) ]);
  ("src/test/test_hs_pow_slow.c:170-175", 1, "b4d0e611e6935750fcf9406aae131f62", [ ("b4d0e611e6935750fcf9406aae131f62", 1) ]);
  ("src/test/test_hs_pow_slow.c:176-181", 1, "b4d0e611e6935750fcf9406aae131f62", [ ("b4d0e611e6935750fcf9406aae131f62", 3) ]);
  ("src/test/test_hs_pow_slow.c:182-187", 1, "40559fdbc34326d9d2f18ed277469c63", [ ("40559fdbc34326d9d2f18ed277469c63", 1) ]);
  ("src/test/test_hs_pow_slow.c:188-193", 10000, "34569fdbc34326d9d2f18ed277469c63", [ ("34569fdbc34326d9d2f18ed277469c63", 1); ("35569fdbc34326d9d2f18ed277469c63", 1); ("36569fdbc34326d9d2f18ed277469c63", 4) ]);
  ("src/test/test_hs_pow_slow.c:194-199", 100000, "2cff9fdbc34326d9d2f18ed277469c63", [ ("2cff9fdbc34326d9d2f18ed277469c63", 3); ("2dff9fdbc34326d9d2f18ed277469c63", 1); ("2eff9fdbc34326d9d2f18ed277469c63", 3) ]);
  ("src/test/test_hs_pow_slow.c:200-205", 1000000, "5243b3dbc34326d9d2f18ed277469c63", [ ("5243b3dbc34326d9d2f18ed277469c63", 2); ("5343b3dbc34326d9d2f18ed277469c63", 1); ("5443b3dbc34326d9d2f18ed277469c63", 2); ("5543b3dbc34326d9d2f18ed277469c63", 3) ]);
  ("crates/tor-hscrypto/tests/pow_v1_vectors.rs:300", 1337, "feffffffffffffffffffffffffffffff", [ ("feffffffffffffffffffffffffffffff", 4); ("ffffffffffffffffffffffffffffffff", 1); ("00000000000000000000000000000000", 3); ("01000000000000000000000000000000", 1) ]);
  ("src/test/test_hs_pow_slow.c:122-127", 1337, "7fffffffffffffffffffffffffffffff", [ ("7fffffffffffffffffffffffffffffff", 1); ("80ffffffffffffffffffffffffffffff", 1); ("81ffffffffffffffffffffffffffffff", 1); ("82ffffffffffffffffffffffffffffff", 2); ("83ffffffffffffffffffffffffffffff", 6); ("84ffffffffffffffffffffffffffffff", 1); ("85ffffffffffffffffffffffffffffff", 1); ("86ffffffffffffffffffffffffffffff", 3); ("87ffffffffffffffffffffffffffffff", 1); ("88ffffffffffffffffffffffffffffff", 4); ("89ffffffffffffffffffffffffffffff", 3); ("8affffffffffffffffffffffffffffff", 3); ("8bffffffffffffffffffffffffffffff", 1); ("8cffffffffffffffffffffffffffffff", 1); ("8dffffffffffffffffffffffffffffff", 1); ("8effffffffffffffffffffffffffffff", 4); ("8fffffffffffffffffffffffffffffff", 0); ("90ffffffffffffffffffffffffffffff", 4); ("91ffffffffffffffffffffffffffffff", 3); ("92ffffffffffffffffffffffffffffff", 2); ("93ffffffffffffffffffffffffffffff", 3); ("94ffffffffffffffffffffffffffffff", 2); ("95ffffffffffffffffffffffffffffff", 2); ("96ffffffffffffffffffffffffffffff", 2); ("97ffffffffffffffffffffffffffffff", 2); ("98ffffffffffffffffffffffffffffff", 4); ("99ffffffffffffffffffffffffffffff", 0); ("9affffffffffffffffffffffffffffff", 2); ("9bffffffffffffffffffffffffffffff", 1); ("9cffffffffffffffffffffffffffffff", 2); ("9dffffffffffffffffffffffffffffff", 2); ("9effffffffffffffffffffffffffffff", 5); ("9fffffffffffffffffffffffffffffff", 0); ("a0ffffffffffffffffffffffffffffff", 3); ("a1ffffffffffffffffffffffffffffff", 3); ("a2ffffffffffffffffffffffffffffff", 6); ("a3ffffffffffffffffffffffffffffff", 3); ("a4ffffffffffffffffffffffffffffff", 4); ("a5ffffffffffffffffffffffffffffff", 0); ("a6ffffffffffffffffffffffffffffff", 0); ("a7ffffffffffffffffffffffffffffff", 3); ("a8ffffffffffffffffffffffffffffff", 5); ("a9ffffffffffffffffffffffffffffff", 2); ("aaffffffffffffffffffffffffffffff", 0); ("abffffffffffffffffffffffffffffff", 2); ("acffffffffffffffffffffffffffffff", 1); ("adffffffffffffffffffffffffffffff", 2); ("aeffffffffffffffffffffffffffffff", 1); ("afffffffffffffffffffffffffffffff", 1); ("b0ffffffffffffffffffffffffffffff", 1); ("b1ffffffffffffffffffffffffffffff", 5); ("b2ffffffffffffffffffffffffffffff", 1); ("b3ffffffffffffffffffffffffffffff", 2); ("b4ffffffffffffffffffffffffffffff", 4); ("b5ffffffffffffffffffffffffffffff", 2); ("b6ffffffffffffffffffffffffffffff", 3); ("b7ffffffffffffffffffffffffffffff", 2); ("b8ffffffffffffffffffffffffffffff", 2); ("b9ffffffffffffffffffffffffffffff", 0); ("baffffffffffffffffffffffffffffff", 4); ("bbffffffffffffffffffffffffffffff", 2); ("bcffffffffffffffffffffffffffffff", 1); ("bdffffffffffffffffffffffffffffff", 7); ("beffffffffffffffffffffffffffffff", 3); ("bfffffffffffffffffffffffffffffff", 1); ("c0ffffffffffffffffffffffffffffff", 2); ("c1ffffffffffffffffffffffffffffff", 4); ("c2ffffffffffffffffffffffffffffff", 1); ("c3ffffffffffffffffffffffffffffff", 2); ("c4ffffffffffffffffffffffffffffff", 0); ("c5ffffffffffffffffffffffffffffff", 5); ("c6ffffffffffffffffffffffffffffff", 1); ("c7ffffffffffffffffffffffffffffff", 2); ("c8ffffffffffffffffffffffffffffff", 3); ("c9ffffffffffffffffffffffffffffff", 5); ("caffffffffffffffffffffffffffffff", 2); ("cbffffffffffffffffffffffffffffff", 0); ("ccffffffffffffffffffffffffffffff", 4); ("cdffffffffffffffffffffffffffffff", 1); ("ceffffffffffffffffffffffffffffff", 2); ("cfffffffffffffffffffffffffffffff", 1); ("d0ffffffffffffffffffffffffffffff", 4); ("d1ffffffffffffffffffffffffffffff", 1); ("d2ffffffffffffffffffffffffffffff", 4); ("d3ffffffffffffffffffffffffffffff", 2); ("d4ffffffffffffffffffffffffffffff", 4); ("d5ffffffffffffffffffffffffffffff", 1); ("d6ffffffffffffffffffffffffffffff", 2); ("d7ffffffffffffffffffffffffffffff", 4); ("d8ffffffffffffffffffffffffffffff", 1); ("d9ffffffffffffffffffffffffffffff", 3); ("daffffffffffffffffffffffffffffff", 1); ("dbffffffffffffffffffffffffffffff", 2); ("dcffffffffffffffffffffffffffffff", 4); ("ddffffffffffffffffffffffffffffff", 3); ("deffffffffffffffffffffffffffffff", 1); ("dfffffffffffffffffffffffffffffff", 4); ("e0ffffffffffffffffffffffffffffff", 2); ("e1ffffffffffffffffffffffffffffff", 2); ("e2ffffffffffffffffffffffffffffff", 2); ("e3ffffffffffffffffffffffffffffff", 1); ("e4ffffffffffffffffffffffffffffff", 2); ("e5ffffffffffffffffffffffffffffff", 1); ("e6ffffffffffffffffffffffffffffff", 4); ("e7ffffffffffffffffffffffffffffff", 1); ("e8ffffffffffffffffffffffffffffff", 1); ("e9ffffffffffffffffffffffffffffff", 6); ("eaffffffffffffffffffffffffffffff", 3); ("ebffffffffffffffffffffffffffffff", 2); ("ecffffffffffffffffffffffffffffff", 0); ("edffffffffffffffffffffffffffffff", 2); ("eeffffffffffffffffffffffffffffff", 5); ("efffffffffffffffffffffffffffffff", 2); ("f0ffffffffffffffffffffffffffffff", 4); ("f1ffffffffffffffffffffffffffffff", 3); ("f2ffffffffffffffffffffffffffffff", 2); ("f3ffffffffffffffffffffffffffffff", 4); ("f4ffffffffffffffffffffffffffffff", 2); ("f5ffffffffffffffffffffffffffffff", 3); ("f6ffffffffffffffffffffffffffffff", 5); ("f7ffffffffffffffffffffffffffffff", 1); ("f8ffffffffffffffffffffffffffffff", 3); ("f9ffffffffffffffffffffffffffffff", 1); ("faffffffffffffffffffffffffffffff", 4); ("fbffffffffffffffffffffffffffffff", 1); ("fcffffffffffffffffffffffffffffff", 3); ("fdffffffffffffffffffffffffffffff", 2); ("feffffffffffffffffffffffffffffff", 4); ("ffffffffffffffffffffffffffffffff", 1); ("00000000000000000000000000000000", 3); ("01000000000000000000000000000000", 1) ]);
]
(* 4-byte little-endian int challenges on the solver's rare paths: solutions in C's order, and items
   dropped from full buckets (stage-1 table, scratch table, stage-2 table, stage-3 table) *)
let d_rare = [
  (113, [ [| 0x5e26; 0x827f; 0x0ae6; 0x98dc; 0x1628; 0x9d8e; 0x4b6e; 0xc6bd |] ], [| 0; 1; 0; 0 |]);
  (814, [ [| 0x3182; 0xb455; 0xa6da; 0xc2a4; 0x8401; 0xc78d; 0x4d83; 0xc7a4 |] ], [| 0; 0; 2; 0 |]);
  (1025, [ [| 0x3282; 0x4f31; 0x598a; 0x9bc0; 0x2b16; 0x8548; 0x2147; 0xd86c |]; [| 0x8a26; 0x8e8f; 0x4cac; 0xedaf; 0x2bd1; 0x3505; 0x6656; 0xee29 |]; [| 0x40dc; 0xae8e; 0x049e; 0xc2df; 0x7e78; 0xcbb3; 0x31f0; 0xf842 |]; [| 0x099e; 0x67a5; 0x4328; 0x6909; 0x8bcc; 0xba8e; 0x5a45; 0xc2e7 |]; [| 0x9b85; 0xd89a; 0xaae2; 0xe363; 0x2fe3; 0x9ea7; 0x7e9a; 0xe5fe |]; [| 0x13fa; 0x459b; 0x2f8a; 0xdaee; 0x1159; 0xc2ce; 0x115a; 0xf4fb |]; [| 0x2cba; 0xc74f; 0x22d2; 0xdf93; 0x8084; 0xb22f; 0xc674; 0xe675 |]; [| 0x2b11; 0x6aad; 0x12a2; 0xd7f7; 0x2e78; 0x432a; 0x90b3; 0xea77 |] ], [| 0; 0; 0; 0 |]);
  (1460, [ [| 0x0b69; 0x3df6; 0xa912; 0xcdd3; 0x9221; 0xce58; 0x414a; 0xffcb |]; [| 0x0e82; 0x5ee9; 0x36e6; 0xdee0; 0xbb43; 0xd873; 0x4bd6; 0xe1b8 |] ], [| 0; 23; 0; 0 |]);
  (2024, [ [| 0x562d; 0xb227; 0x0752; 0xee7b; 0x0d10; 0x3b30; 0x2fed; 0xfe1f |]; [| 0x5fbe; 0x77c4; 0x4014; 0xccb7; 0x021a; 0x1b3d; 0xc1b3; 0xe17f |]; [| 0x161f; 0x193c; 0x2474; 0x2a05; 0x3acd; 0xae18; 0x6d0f; 0xe143 |] ], [| 0; 2; 0; 0 |]);
  (2307, [ [| 0x7c96; 0x8cb7; 0xb6bb; 0xcfcb; 0x600e; 0xbf46; 0x458d; 0xf23f |]; [| 0x0de9; 0x4917; 0x9493; 0x9cab; 0x372c; 0x8fcd; 0x3ee2; 0xfca8 |]; [| 0x4b53; 0x57aa; 0x41ca; 0x838c; 0x97e5; 0xfbdd; 0x9ac3; 0xffb9 |]; [| 0x3f0f; 0x73e8; 0x47ff; 0x9a36; 0x3315; 0x6887; 0x27c2; 0xddb7 |]; [| 0x24e3; 0xbabe; 0x6e67; 0xeea7; 0x5615; 0xd0c2; 0x0092; 0xf6bd |]; [| 0x0d5d; 0x30ac; 0x4875; 0x7c9c; 0x32d1; 0x4ac2; 0x88e2; 0x9bd2 |]; [| 0x5ea3; 0x8897; 0xc50c; 0xcc80; 0x3c27; 0x5f11; 0x70b0; 0xe053 |]; [| 0x9027; 0xb1db; 0x8add; 0xd0b6; 0x0d75; 0x5bee; 0x150c; 0xde65 |] ], [| 0; 0; 0; 0 |]);
  (2559, [ [| 0x3834; 0x38e2; 0x941e; 0xa8bc; 0x074b; 0x7fe2; 0x1bdc; 0xfe5b |]; [| 0x4494; 0x70c8; 0xa3ac; 0xb5b4; 0x16f9; 0xb2ff; 0x15a7; 0xd943 |]; [| 0x0277; 0x371e; 0x5cd5; 0xf4c0; 0xa9dc; 0xccfc; 0x01d5; 0xfbae |]; [| 0x8107; 0x8320; 0x0286; 0x9b2e; 0x12c9; 0x6212; 0xb917; 0xef29 |]; [| 0x291a; 0x4b77; 0x2fac; 0x574a; 0x5187; 0xeb35; 0x3fe3; 0xf80a |]; [| 0x1d7f; 0x7d97; 0x0f37; 0xca4a; 0x2cfe; 0xdc60; 0x0078; 0xfedb |]; [| 0x0444; 0x04a8; 0x1e26; 0xb29b; 0x508b; 0x9cc2; 0xe183; 0xfc89 |]; [| 0xb2e6; 0xcae5; 0x709b; 0xcbbc; 0x6d73; 0x731d; 0xa542; 0xf1c6 |] ], [| 0; 0; 0; 0 |]);
  (2676, [ [| 0x417c; 0xd662; 0xab38; 0xe4c0; 0x14c8; 0xb433; 0xb114; 0xea1b |]; [| 0x389e; 0x6da1; 0x4311; 0xbbbe; 0x10fe; 0x6160; 0x1d8d; 0xdeee |]; [| 0x8fae; 0xae88; 0x4ec2; 0xd76b; 0x285b; 0x3fe9; 0x772e; 0xef2e |]; [| 0x1f03; 0x289e; 0x05df; 0xacce; 0x91a8; 0xb17c; 0x60ef; 0xc99d |]; [| 0x272b; 0x56d6; 0x1468; 0x7268; 0x1ad6; 0x6c0a; 0xa18c; 0xbaa0 |]; [| 0x772a; 0xb15f; 0x81f8; 0xd52b; 0x7cfc; 0xc5ea; 0x6436; 0xf596 |]; [| 0x03b6; 0x0fe9; 0x6eb8; 0x8dc1; 0x299f; 0x33f0; 0x50a1; 0xab44 |] ], [| 0; 1; 0; 0 |]);
]
let d_refused_int = [ 1529 ] (* int challenges HashX refuses *)
