(* Offline checks of the onion-service client (tor/hs.ml, tor/keccak.ml).
   Vectors: SHAKE-256, SHA3-256 and the blinding factor from Python's hashlib
   (scratch script, stdlib only); blinded keys from Tor's
   src/test/ed25519_vectors.inc; the address from Tor's hs_build_address.py.
   hs-ntor is checked against the service side written from rend-spec-v3.
   Then three groups from a cross-check against C tor: "C:" known answers
   that C tor's own unit tests assert; "C fixture:" C tor's test fixtures
   (certs, HS_DESC_BAD_SIG) with expectations that come from C's parsing
   rules, not from a C assertion; and "derived:" model checks of rules
   read in C tor's source that no C test asserts (all recomputed from C
   tor's formulas by a stdlib Python script before they were pinned).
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

(* From Tor's own reference code (src/test/hs_ntor_ref.py and
   ed25519_exts_ref.py), run from an isolated copy by a scratch driver. *)
(* hs-ntor, from Tor's hs_ntor_ref.py: x, b, y, auth, subcred ->
   X, B, Y, ENC_KEY, MAC_KEY, NTOR_KEY_SEED, AUTH_INPUT_MAC, K (spec 4.2.1) *)
let ref_hs_ntor = [
  [| "b70a14ee1e15d7aa94bd810ec06f4cb77a346e8f33aef6bfeae3d7c4442d7a93"; "c02c0b965e023abee808f2b548d8d5193a8b5229be6f3121a6f16e2d41a449b3"; "ea29aff4f763a1dbbe46bc514fcb1b30a3242b07a477117fc79e2e476c94e449"; "d9082bdcf7eaf584e640203ff313a74a401cab4bc2167979eedc76a0019c0334"; "e584a6fd9fe5dc8fe063bdb3c8769304325fe69992d4fd283d8480c08f69b6ee"; "2a6b4a3f95b90e80c19dccaa67eef51c2af14f596530c83b63d32a340752fe52"; "01345d0ffd181de081e30174e2fea974a46e5b94f4981b106c87c5a0a02fd738"; "e1bafd0074754d54336de3208882f0852188bdfc5a5f42f8ba434f1e30e94921"; "36401fbab90b88e6c608996d67328625091b521f5dbedc113fa9841da7080c80"; "8c90afe1000c27f830fb3cc3e15cd034ceabf271774df4fc9b6ac9711ad965e0"; "6bb6fd1c815dff5f3505b7beea275868c209674a1724742cb4ed055516363273"; "8bce5e74b219126cab33242514a77ccdd5a3863b1a2c69ffabe1c294910471c1"; "c4a1b8e3c5838c77b8b74661725174300ff1f6ff2915970ace504a6ff8aa1c8681be1c9f6f53b975c77e3252aa8ab5ec6f3e2e45fc889c9d0643a80599bb0cbd66f2bb1c8965eb8d2c347ccee89fa51d5aabb6b997d4081c5227b5d87d6defb909b95c358b8bdd9a9914b00701e2ff0734cc3727f081d97b8b2d9c3caa3c4ba6" |];
  [| "ec31682fde561917952ff78a7a8adeffd0febc372dd26871916c46c630381b45"; "7dc96f776c8423e57a2785489a3f9c43fb6e756876d6ad9a9cac4aa4e72ec193"; "03e0769b10886aef0ff2170851dd67d41755c87037c4319d9901e7fdf518c485"; "31a433abae24092df8636e752d03f0dc1d08b5e292549b68eb5f64755f38903c"; "05be3f32a1587aa0343e151e049296866562165f99544ca0fa004650c82620c9"; "ac03e66525a682611fdae5c05330ccb5952f4ef2e9d371935c9b9d891de2c812"; "6da4e1cf7847f7ce3f49b36012075ecec0d3625c582ecd4cdedebddbe6733f7d"; "c6ff3504b97c066d42739b243639f8e1d0ca6cb34f03226ef49ae6c47a59b450"; "e65bb6164390c15723099630e6c38eecc015aaad33fc9b105e04df81b5625f99"; "55ae694e30ccdc3de408d30c11beacfaafc878453cbe1e820e5f772992889f79"; "16fc086f28da44daffe28b764f9a4d70395e5f2dd40c4c2426a916e1859d9739"; "3e6be7a7a6881be2a8dbf7d62ad42b606cbb7c0d8c68c12993354402e2dc0b46"; "4bc1315c2d6f8f3b582c0d3ba5a896c5652376afd0596c13d61379d60bd8bed845e8fb09bec2af5b15353dfd2ef707cfd5a1696af12adf9b69f7bcfe8fbb3cf4695529b9a148b268c7a2fc2623a828236d1d188b9fac0c2ec2ad2a0e8fef387785399043f565f4b2fc63e9ead19d0d91f70e80a5321277a4beeddc68bba532be" |];
  [| "844ecc08164e2eab27634a9adee1afa6599e589570e719784e080ce747fc0e45"; "4814d92093ac8a0f4a2163ab87dee509ba306a58f5888be0edcb2fcd0712028b"; "ad4063bd788deb6e33c38277838197a09aea6c4c94ead7fb948da1f6bac447ee"; "fc388d408870ee24f94c508409d87bebd187a8ce3e9ad639354156af4b8d16ca"; "eec7df652b2bc9c83353c1cb1f70ea5bb61b6aadf97061714b397d4e35b632b2"; "669dbf265d91f2647738318268c367d46064b06b487ffdf2d265ca333efe234c"; "83b3fc1946683f437521f588d2a62108483f1e34769c7acff658d2ac9f5a4c55"; "9ee8a07cf490cd0fae6488d3258a3b6f9eaeaaa4d15d232c6146871afec4100a"; "61416b9e7ed350a45b8869e3dd8ed0697d218071a0114ddd68b34829a2ae85a5"; "81d4d9c0e02ad14f90b44959447c3c6c5b0df3d3dc9924a88936c35b40583914"; "d4de59d3f1cc881f8b50d262574e1d4c82dad68a7b8e56ec9c2475a55604df45"; "c06775f17dc705e99b5c713a9e8ee1ae156f155d723e4fddd00755cf14628f98"; "4a906f6abf64cf9e5ccbae8d2fe541747be5ecbd2205357481a019e990b0dc84391c3c822ab6aa874fbeed63fcbf7d360c484133b109a046899e26b681e672098eb2b23e22189fbf8562e000b91eafcf6d965dbdc704ab315660df03e7256e6f28c45c04e15f31f66b785524fe832597b1cf602bcfab49807f43ab5316f60a8f" |];
  [| "844b69c4d54cc264bc2dadb6bb70f53bc123beafc0f58d81ed8cd4a07c24a5a7"; "76a8277347f52530e1cf979175a178980b3a180d176165c985d85f7e142f1eed"; "ab67eec2395b9f39493bac6d9b3fb81c7c4ba7fbd7f0c73bd84e7970352d3553"; "3952012832ae9ba95ebca37178e7b485c6c54084fe9e330fe2f686d55ff9bdba"; "1b68bedb9e2e87e9203f4e66a6bd58b77f2be87e4ebe61ffecb2e0417c3e584d"; "f0f0389a64150669af8e36c84489aead0ab576c3ed3472b3c42b061ab9e6de65"; "8d7c6fd76bfa2cc979d9d27bebe831dd317529397366ce3c5c6286e0a37deb53"; "05a3832ff595b2b0597d5b6bbf5146baa777ff0f9984c2fc1901de316d9fb81b"; "b3e88897b8523fd8f1d53b8f1ad5b1654f5e41640cd3b83097854c12ee7e07ad"; "5c836c7b6f1aad5b7cd4fc7617d7f9e8337a846645633746cea8c8310aa2fbe5"; "03d9c6c6154759fe2e744917fe40716296dcd6261c9f61a5bb34b9c81f789b2d"; "b733c14789d24f39f2a1c92e1eb6ad1360a59053e971455ac282c96075982b2e"; "20c7565663d651d5689a8d2101169948b10acb2a0b1a2a71ab4b1fe7b1681b9d48912e6ed484d2b373d46001f292d96e873d9869e8a27d9585749d4c6ef8a14cf5e614745adf899b31980e848ca1de64e5167f77589b58015cd6e67ac338edfdcaf01bdd77cc10518af3394474301e28cbc4aa7244c5ba4de15b37e62832714c" |];
  [| "7985b0c8b858e77f57c6d403b315ade04d2485d6ec2d09694256eadd20db6f27"; "486bacc5c2d8a71a73d51bf8e522deaa264ec2628dca2955da1e9b8e00f21943"; "e5df1183e5b2c7c124b6d1a6ffa927374f32849477b0f6e47601feecdeb7ef85"; "111f5358c15e99853e33c2d2209d739a3c06f05d1fddfaaa4afb50a27dbce151"; "10577baa0a73f5514ae005dc8208479f5450c76eca99b9c3b2c2bada73e2fb1b"; "fad3167b179c7a13ef85224364c8d303192bff65cd755e97e09ac6f4b55c6e4f"; "85dcd0fd1e6909290b8f1494710e91eb8f8c9791eb2fbeaa72ad6370286f680a"; "5e1086f45aa3defb19946c59aecf5cabed44868531e6f94d7ddbf69e4966d058"; "74e0b601e9e6ee3716b8ab317ec7ce550f421330ad7604d6a8254a02b826138b"; "512571a7586106115279d7309a250347a79a021021aa683c5eed9ec5b3f564f5"; "3a1406861f54aeb6202fc8092dc719c3384d49eaa883458c9758837a7b9c1905"; "a9f26f3ebbaead74676c918c0a60392a6e915aeb417c02b3af0f73d22626188e"; "d4a70eba13478aa6033eaf65999d56f662cfd7fe374d08a3fcaf9462d284cba799ac6f3484c777bc2d44ab7a7ae0278bd85e1121803438842abf7ab925cb9a8d6148913ff9d238c61cfdbcfec053dfcc45d6e4d7d623f6c70f121fab29fd1fdc2b638ddb9671bd6ae1edfe80e336b25f7f0c6c39ee4d11f8c1c2528feea0a47e" |];
  [| "29f2394eb92d0ded9247b8d7188ebddae3e13c71ebcf939302619b29604486b0"; "3c5661974942379614b943d0593e4a5e3f85900ab3fb4ce064725c15ccb93a01"; "c1084b5865d0b5ac17a37b858a1d96a8cc29b152ff7111b5f830b7476e496428"; "a8439d7e379ad673a6aa09b0f79b8298190b8da44235daf9749fe08c73055a4f"; "3bec15be6cbf69892198e7723b0d7738d4f65e9c9de4a26318cfb5a99c7d4872"; "c9aa951eb8afa2b3908dfc71497b0ec6138af75bacc7bf215f1808b9c062dd5c"; "d8366669a587950efab4b549a3392ce37a3c5f196274c7924fbde92e9da20352"; "9b3b14364abe2905fef2a9ab5f8fe67b491d7d55065d2be5dfcdf1b8d7fc7060"; "181f036df8a4ce15735e6431a7cd15cd5efa28c4ba7af4a5c83c5be1653c40c4"; "21d83a82ef6ac5933212b53e996db74378c8b80a13d576181b7902c7c923b217"; "9d7af1e12e5dbcc68204fa361cb1ebe9b6e53dd9be53e915931cfa02d9504321"; "66acc6f7616bb56e2c8ec926c9fb41a1d63e56ffb65f598aa0c534ce54d7217f"; "41afc78ead4fdca0d07b043880b2b4c2c0a818e1d715bf021fcb8ba1f75315f39be06e5a5e3c2e94c0646bbccf53c8c4b01724127f585140f4e92907bf263a928bd62d71902a0f77a1c865a0a1381844ebb23b7923516c3cbc3705fa09772a3bfb92c6c64f40917622456d336d2e987c9f6a6e8020ddf930006ba4cdba06e947" |];
]
(* blinded keys from Tor's ed25519_exts_ref.blindPK: pubkey, period, length, blinded, subcredential *)
let ref_blind = [
  ("c2247870536a192d142d056abefca68d6193158e7c1a59c1654c954eccaff894", 19000, 1440, "04bba927018415796a8932f1cbb0ad8c82fb22cbee37ae8d1d44605b07f7bf4f", "26ed3480dcc761284fb84da84cb6df3680637cc408349c7fd3769aacb8e22394");
  ("c2247870536a192d142d056abefca68d6193158e7c1a59c1654c954eccaff894", 20448, 1440, "ff1a7689d781183af07ee32f83cfbabab9f42729ec9154a17eda862f8d900569", "0553c75626a217a191151c53528f6a8e21eac3cfd5867261d2c2736bb3401f0d");
  ("c2247870536a192d142d056abefca68d6193158e7c1a59c1654c954eccaff894", 123456, 30, "0fe48ffdaeff7ca5b0572335f9aa32bd06f0d944ec47f2818b1ef3d7141250b9", "c810e0713f8e27f1a9d7a3b60f23b9c44fe5bfebe72246858fb927a67bde18a9");
  ("1519a3b15816a1aafab0b213892026ebf5c0dc232c58b21088d88cb90e9b940d", 19000, 1440, "283a8585ca7b975dc897b791455d563a51408ac560e3100d0d6cf5583d9caebb", "c1012ee6c804653fd7fef6c2b52710393ed51aade5e4d653761bf6285393ab31");
  ("1519a3b15816a1aafab0b213892026ebf5c0dc232c58b21088d88cb90e9b940d", 20448, 1440, "1be8d28439667cbcf00492654a512cb13ee60d6a8d76274fe905225391cf8874", "dd4f7745ded95d67e85b4d23a99f1d43953148a80b8faa7604e0124c4c01a6e8");
  ("1519a3b15816a1aafab0b213892026ebf5c0dc232c58b21088d88cb90e9b940d", 123456, 30, "cda749b09ac1f9c4058fdf498594b44547e68121e4602411ce9dff79a22c2968", "bf56e3f2537e4323435ac452789fd49b656b3fb77ab030346113acd518b7f20b");
  ("081faa81992e360ea22c06af1aba096e7a73f1c665bc8b3e4e531c46455fd1dd", 19000, 1440, "6cf6f111278936c34b35ae6c880d92f6a32014d23d3d3ebc97bc4177e789695f", "d56336a02e107ffc03d69051a9e43348d8c1e6e82d72cbfa4ad501b8118722ec");
  ("081faa81992e360ea22c06af1aba096e7a73f1c665bc8b3e4e531c46455fd1dd", 20448, 1440, "57f2ad5f346b3e58671cb81666a85dc7131aece34dfe547bb6578fcc75219902", "7311cf8a7a66a95b596ab2a485ad2b50e02c531824240ae8ba6f7f8fd42cf51d");
  ("081faa81992e360ea22c06af1aba096e7a73f1c665bc8b3e4e531c46455fd1dd", 123456, 30, "37b2e332bbb3742b4e925f8bd424a155752a6f59d6c3408f35dcb89c7bfc8ec3", "2da01c24a705f056d6802bf7b61c71e562b2bd4fc9f65aaeb0995c9ed19d1e87");
]
(* set 0: a full DATA cell (stream 7) and the forward digest after one and two of them, from hashlib *)
let ref_hop_digest = ("02000000070000000001f205121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704111e2b3845525f6c798693a0adbac7d4e1eefb0815222f3c495663707d8a97a4b1becbd8e5f2ff0c192633404d5a6774818e9ba8b5c2cfdce9f603101d2a3744515e6b7885929facb9c6d3e0edfa0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b283542", "d93da7013a9c0e87b62dcffd60757deabfb00ce7", "3b26c105d6bb3b7b166b41c48f6d283eeba2d532")


(* HS_DESC_BAD_SIG, copied as data from C tor's src/test/test_hs_descriptor.inc
   (the C string literal's bytes; the test checks its length and SHA3-256) *)
let hs_desc_bad_sig = {|hs-descriptor 3
descriptor-lifetime 180
descriptor-signing-key-cert
-----BEGIN ED25519 CERT-----
AQgABl5+AQoPXRnCGEOxIup3AcjQXb8npNiUFm2Qv7A6JKk/K+EuAQAgBAD18iUD
nbkUblnUvTHzipq4bcr6aPyFVB42Ptobg4xr8s3VjHiJtjs9MDEdr6nXS7UlyhEl
78vsuFEvLp7cvAgGxYY1xGXdn5RdHMCdi8W9yZLKMQX9OuJckmp1C6q+cA4=
-----END ED25519 CERT-----
revision-counter 42
superencrypted
-----BEGIN MESSAGE-----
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
eFym149F56B0yg5FR85Arg==
-----END MESSAGE-----
 signature Of+jvQKzH9ot2NV5twlDO2CFbzLSB4absWTwG58TCHb+TWgQi3z6SZIoTnGGY/uicJgEkCN++bZZR49GiyHyCQ
|}


(* ---- checks ---- *)

let failures = ref 0
let pass s = Printf.printf "PASS %s\n%!" s
let fail s = incr failures; Printf.printf "FAIL %s\n%!" s
let check name b = if b then pass name else fail name
let hex s = String.lowercase_ascii (Tor.Wire.hex s)
let unhex = Tor.Wire.of_hex
let det n salt = String.init n (fun i -> Char.chr (((i * 7) + salt) mod 251))
let sha3 = Tor.Hs.sha3

(* Generated descriptors, built as a C tor service builds them
   (hs_descriptor.c desc_encode_v3, hs_test_helpers.c), from fixed seeds:
   C tor's own fixtures cannot give a positive vector (their auth-key and
   enc-key-cert have different signers, and the subcredential of
   HS_DESC_BAD_SIG needs a key no fixture has). Every part can be
   replaced, and the outer layer is signed after any edit. *)
module G = struct
  module E = Mirage_crypto_ec.Ed25519

  let kp seed = match E.priv_of_octets (sha3 seed) with Ok k -> (k, E.pub_to_octets (E.pub_of_priv k)) | Error _ -> assert false
  let blinded_kp = kp "blinded"
  let signing_kp = kp "signing"
  let other_kp = kp "other"
  let blinded = snd blinded_kp
  let signing_key = snd signing_kp
  let pubkey = sha3 "identity" (* only in the subcredential *)
  let subcred = Tor.Hs.subcredential ~pubkey ~blinded
  let now = 1_800_000_000.
  let exp_h = (1_800_000_000 / 3600) + 54
  let b64np = Tor.Wire.b64_encode_nopad
  let b64 = Base64.encode_string

  (* an Ed25519 cert (cert-spec): version 1, type, expiry in hours, key
     type 1, the certified key, the signing-key extension (type 4) unless
     [~include_key:false] *)
  let cert ?(typ = 9) ?(exp_h = exp_h) ?(include_key = true) ?ext_key ?(trailing = "") ~certified (sk, pk) =
    let ext = if include_key then [ Tor.Wire.be16 32 ^ "\004\000" ^ Option.value ext_key ~default:pk ] else [] in
    let body =
      String.concat "" ([ "\001"; Tor.Wire.be8 typ; Tor.Wire.be32 exp_h; "\001"; certified; Tor.Wire.be8 (List.length ext) ] @ ext)
    in
    body ^ E.sign ~key:sk body ^ trailing

  let pem typ body =
    let b = b64 body in
    let rec lines i = if i >= String.length b then [] else String.sub b i (min 64 (String.length b - i)) :: lines (i + 64) in
    String.concat "\n" ((("-----BEGIN " ^ typ ^ "-----") :: lines 0) @ [ "-----END " ^ typ ^ "-----" ])

  (* one layer: SALT | AES-256-CTR | MAC (2.5.3) *)
  let encrypt ?(secret = blinded) ~rev ~constant ~salt plain =
    let keys = Tor.Hs.kdf (secret ^ subcred ^ rev ^ salt ^ constant) 80 in
    let module C = Mirage_crypto.AES.CTR in
    let enc = C.encrypt ~key:(C.of_secret (String.sub keys 0 32)) ~ctr:(C.ctr_of_octets (String.sub keys 32 16)) plain in
    salt ^ enc ^ sha3 (Tor.Hs.int8 32 ^ String.sub keys 48 32 ^ Tor.Hs.int8 16 ^ salt ^ enc)

  (* link specifiers *)
  let v4 ?(a = "\198\051\100\007") ?(port = 9001) () = "\000\006" ^ a ^ Tor.Wire.be16 port
  let rsa c = "\002\020" ^ String.make 20 c
  let ed c = "\003\032" ^ String.make 32 c
  let v6 = "\001\018" ^ String.make 18 '\x26'
  let lspec l = Tor.Wire.be8 (List.length l) ^ String.concat "" l
  let onion_k i = String.make 32 (Char.chr (0x40 + i))
  let enc_k i = String.make 32 (Char.chr (0x60 + i))
  let auth_k i = String.make 32 (Char.chr (0x20 + i))
  let auth_cert ?(typ = 9) ?exp_h ?include_key ?(signer = signing_kp) i = cert ~typ ?exp_h ?include_key ~certified:(auth_k i) signer
  let enc_cert ?(typ = 11) ?exp_h ?include_key ?(signer = signing_kp) ?(certified = sha3 "enc") () =
    cert ~typ ?exp_h ?include_key ~certified signer

  (* an introduction-point section, each part replaceable *)
  let section ?(i = 1) ?lspecs ?ip_line ?onion ?auth ?enc ?ecert ?(extra = []) () =
    let lspecs = match lspecs with Some l -> l | None -> lspec [ v4 (); rsa 'r'; ed 'e' ] in
    let ip_line = Option.value ip_line ~default:("introduction-point " ^ b64np lspecs) in
    let onion = Option.value onion ~default:[ "onion-key ntor " ^ b64np (onion_k i) ] in
    let auth = Option.value auth ~default:[ "auth-key"; pem "ED25519 CERT" (auth_cert i) ] in
    let enc = Option.value enc ~default:[ "enc-key ntor " ^ b64 (enc_k i) ] in
    let ecert = Option.value ecert ~default:[ "enc-key-cert"; pem "ED25519 CERT" (enc_cert ()) ] in
    String.concat "\n" ((ip_line :: onion) @ auth @ enc @ ecert @ extra) ^ "\n"

  let inner ?(head = "create2-formats 2\n") sections = head ^ String.concat "" sections
  let default_inner = inner [ section ~i:1 (); section ~i:2 () ]

  let auth_clients =
    List.init 16 (fun i ->
        Printf.sprintf "auth-client %s %s %s" (b64np (String.make 8 (Char.chr (65 + i)))) (b64np (String.make 16 'i'))
          (b64np (String.make 16 'c')))

  let middle ?(head = "desc-auth-type x25519\ndesc-auth-ephemeral-key " ^ b64 (sha3 "eph") ^ "\n") ?(clients = auth_clients)
      ?(enc_kw = "encrypted") ?(otype = "MESSAGE") ?(tail = "") blob =
    head ^ String.concat "" (List.map (fun l -> l ^ "\n") clients) ^ enc_kw ^ "\n" ^ pem otype blob ^ "\n" ^ tail

  let scert = cert ~typ:8 ~certified:signing_key blinded_kp

  let outer ?(version = "3") ?(lifetime = "180") ?(scert = pem "ED25519 CERT" scert) ?(rev = "42") ?(pre = "") ?(mid = "")
      ?(super_kw = "superencrypted") super =
    "hs-descriptor " ^ version ^ "\n" ^ pre ^ "descriptor-lifetime " ^ lifetime ^ "\ndescriptor-signing-key-cert\n" ^ scert
    ^ "\nrevision-counter " ^ rev ^ "\n" ^ mid ^ super_kw ^ "\n" ^ pem "MESSAGE" super ^ "\n"

  let sign ?(sk = fst signing_kp) body = body ^ "signature " ^ b64np (E.sign ~key:sk ("Tor onion service descriptor sig v3" ^ body)) ^ "\n"

  (* the whole descriptor: [inner] -> layer 2, [middle_of] -> layer 1,
     [outer_of] -> the signed outer document *)
  let build ?(secret = blinded) ?(revv = 42L) ?(inner = default_inner) ?(middle_of = fun b -> middle b) ?(l2 = Fun.id) ?(l1 = Fun.id)
      ?(outer_of = fun s -> outer s) ?(sign_of = fun b -> sign b) () =
    let rev = Tor.Hs.revision_int8 revv in
    let blob2 = encrypt ~secret ~rev ~constant:"hsdir-encrypted-data" ~salt:(String.make 16 '2') (l2 inner) in
    let blob1 = encrypt ~secret ~rev ~constant:"hsdir-superencrypted-data" ~salt:(String.make 16 '1') (l1 (middle_of blob2)) in
    sign_of (outer_of blob1)

  let dec ?max_size ?sendme_inc ?(now = now) ?(blinded = blinded) t =
    Tor.Hs.decode_descriptor ?max_size ?sendme_inc ~now ~pubkey ~blinded t

  (* (usable, decoded), or None for a whole-descriptor failure *)
  let counts ?max_size ?sendme_inc ?now ?blinded t =
    match dec ?max_size ?sendme_inc ?now ?blinded t with Ok (d, n) -> Some (List.length d.intro_points, n) | Error _ -> None

  let fails ?sendme_inc ?now t = match dec ?sendme_inc ?now t with Error e -> e <> Tor.Hs.need_client_auth | Ok _ -> false

  (* the same with the inner plaintext only, the two good sections first *)
  let with_sections ?head ?sendme_inc l = counts ?sendme_inc (build ~inner:(inner ?head l) ())
  let two = [ section ~i:1 (); section ~i:2 () ]

  (* replace the first [a] in [s] by [b] *)
  let repl a b s =
    match Tor.Hs.find_sub s 0 (String.length s) a with
    | Some i -> String.sub s 0 i ^ b ^ String.sub s (i + String.length a) (String.length s - i - String.length a)
    | None -> failwith ("repl: " ^ a)
end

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
   (* keys C tor refuses (ed25519_validate_pubkey): the eight points of
      small order, the identity among them, and A plus each of these, which
      is the same service under another key *)
   let module P = Tor.Hs.Point in
   let address k =
     let cks = String.sub (sha3 (".onion checksum" ^ k ^ "\003")) 0 2 in
     let alphabet = "abcdefghijklmnopqrstuvwxyz234567" and raw = k ^ cks ^ "\003" in
     String.init 56 (fun i ->
         let bit = i * 5 in
         let byte = bit / 8 and off = bit mod 8 in
         let w = (Char.code raw.[byte] lsl 8) lor if byte + 1 < 35 then Char.code raw.[byte + 1] else 0 in
         alphabet.[(w lsr (11 - off)) land 31])
     ^ ".onion"
   in
   let point h = Option.get (P.decode (unhex h)) in
   let a = point pub in
   check "base32 encoder of the test" (address (unhex pub) = addr ^ ".onion");
   let t8 = point "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05" in
   let small = List.init 8 (fun k -> P.mul (Z.of_int k) t8) in
   check "eight points of small order" (List.length (List.sort_uniq compare (List.map P.encode small)) = 8 && P.is_zero (P.mul (Z.of_int 8) t8));
   let identity = Error "onion address key is the identity" and torsion = Error "onion address key has a torsion component" in
   let now = 1798000000. in
   List.iteri
     (fun k t ->
       let key = P.encode t in
       check (Printf.sprintf "address of the small-order key %d refused" k) (Tor.Hs.parse_address (address key) = if k = 0 then identity else torsion);
       check (Printf.sprintf "address key plus the small-order point %d %s" k (if k = 0 then "(nothing) accepted" else "refused"))
         (let key = P.encode (P.add a t) in
          Tor.Hs.parse_address (address key) = if k = 0 then Ok key else torsion);
       let param = Tor.Hs.blind_param ~pubkey:key ~period:20000 ~length:1440 in
       check (Printf.sprintf "small-order key %d: no blinded key" k) (Tor.Hs.blind_public ~param key = None);
       (* a signing-key cert whose signature holds under this key though
          nobody has its secret: R = rB, S = r, and h a multiple of 8 *)
       let body = "\001\008\000\255\255\255\001" ^ String.make 32 'K' ^ "\001\000\032\004\000" ^ key in
       let base = point ("58" ^ String.concat "" (List.init 31 (fun _ -> "66"))) in
       let rec forge r =
         let sig_ = P.encode (P.mul (Z.of_int r) base) ^ P.le32 (Z.of_int r) in
         if Tor.Crypto.Ed25519.verify_donna ~key ~msg:body sig_ then sig_ else forge (r + 1)
       in
       match Tor.Certs.parse_ed_opt (body ^ forge 2) with
       | None -> fail "the test's cert"
       | Some signing_cert ->
           let o = { Tor.Hs.signing_key = ""; revision = ""; superencrypted = ""; blinded_included = key; signing_cert } in
           check (Printf.sprintf "small-order key %d: its cert verifies, and is refused" k)
             (Tor.Certs.checksig ~now:(Some 1798000000) ~key signing_cert = Ok ()
             && Tor.Hs.check_blinded ~now ~blinded:key o
                = Error (if k = 0 then "blinded key is the identity" else "blinded key has a torsion component")))
     small;
   (* C's test_crypto_ed25519_validation *)
   List.iter
     (fun (what, k, want) -> check ("C: ed25519_validate_pubkey, " ^ what) (Tor.Hs.parse_address (address (unhex k)) |> Result.is_ok = want))
     [ ("order 8l", "300ef2e64e588e1df55b48e4da0416ffb64cc85d5b00af6463d5cc6c2b1c185e", false);
       ("order 4l", "f43e3a046db8749164c6e69b193f1e942c7452e7d888736f40b98093d814d5e7", false);
       ("order 2l", "c9fff3af0471c28e33e98c2043e44f779d0427b1e37c521a6bddc011ed1869af", false);
       ("not on the curve", "e19c65de75c68cf3b7643ea732ba9eb1a3d20d6d57ba223c2ece1df66feb5af0", false);
       ("a good key", "4ba2e44760dff4c559ef3c38768c1c14a8a54740c782c8d70803e9d6e3ad8794", true) ]);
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
       (* with a proof of work: one extension (type 2, 41 bytes) after the
          cookie, as hs_cell.c builds it without a congestion-control
          request; the padding takes it up to 246, beyond which nothing is
          added *)
       let pow = { Tor.Hs_pow.nonce = String.make 16 'n'; effort = 0x01020304; seed_head = "SEED"; equix = String.make 16 's' } in
       let open_cell cell =
         let xpub = String.sub cell hlen 32 in
         let enc = String.sub cell (hlen + 32) (String.length cell - hlen - 32 - 32) in
         let keys = Tor.Keccak.shake256 (String.concat "" [ exp bsec xpub; auth; xpub; b; Tor.Hs.protoid ] ^ Tor.Hs.t_hsenc ^ Tor.Hs.m_hsexpand ^ subcred) 64 in
         let module C = Mirage_crypto.AES.CTR in
         ( String.sub cell 0 hlen,
           Tor.Hs.mac ~key:(String.sub keys 32 32) (String.sub cell 0 (String.length cell - 32)) = String.sub cell (String.length cell - 32) 32,
           C.decrypt ~key:(C.of_secret (String.sub keys 0 32)) ~ctr:(C.ctr_of_octets (String.make 16 '\000')) enc )
       in
       let ext = "\001\002\041\001" ^ String.make 16 'n' ^ "\001\002\003\004" ^ "SEED" ^ String.make 16 's' in
       (match Tor.Hs.introduce1 ~x ~pow ~subcred ip ~cookie ~rp_onion_key:rp_key ~rp_lspecs () with
       | Error e -> fail ("introduce1 with PoW: " ^ e)
       | Ok (_, cell') ->
           let head, mac_ok, plain' = open_cell cell' in
           check "INTRODUCE1 with PoW: same header, MAC good, plaintext cookie | 01 | 02 29 | 01 nonce effort seed-head solution | the rest unchanged, padded to 246"
             (head = String.sub cell 0 hlen && mac_ok
             && Tor.Wire.starts_with ~prefix:(cookie ^ ext ^ "\001\000\032" ^ rp_key ^ rp_lspecs) plain'
             && hlen + String.length plain' = 246 && String.length cell' = String.length cell
             && String.sub plain' (String.length plain' - 26) 26 = String.make 26 '\000'));
       let long = rp_lspecs ^ String.make 150 'z' in
       (match Tor.Hs.introduce1 ~x ~pow ~subcred ip ~cookie ~rp_onion_key:rp_key ~rp_lspecs:long () with
       | Error e -> fail ("introduce1 with PoW: " ^ e)
       | Ok (_, cell') ->
           let _, mac_ok, plain' = open_cell cell' in
           check "INTRODUCE1 with PoW past 246 bytes: no padding at all"
             (mac_ok && plain' = cookie ^ ext ^ "\001\000\032" ^ rp_key ^ long && hlen + String.length plain' > 246));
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
  (* Tor's reference code: hs-ntor, the client against the reference's
     client and service; then key blinding for time periods *)
  List.iteri
    (fun i v ->
      let g j = unhex v.(j) in
      let x = g 0 and auth = g 3 and subcred = g 4 and xpub = g 5 and b = g 6 and y = g 7 in
      let enc = g 8 and mac_key = g 9 and seed = g 10 and auth_mac = g 11 and k = g 12 in
      let name s = Printf.sprintf "Tor's hs_ntor_ref.py, set %d: %s" i s in
      (match Tor.Hs.test_intro_keys ~x ~auth ~b ~subcred with
      | Ok (xp, e, m) -> check (name "X, ENC_KEY, MAC_KEY") (xp = xpub && e = enc && m = mac_key)
      | Error e -> fail (name e));
      (match Tor.Hs.test_rend ~x ~auth ~b ~y with
      | Ok (sd, am) -> check (name "NTOR_KEY_SEED, AUTH_INPUT_MAC") (sd = seed && am = auth_mac)
      | Error e -> fail (name e));
      let ip =
        { Tor.Hs.lspecs = ""; ip = Ipaddr.V4.localhost; port = 1; rsa_id = String.make 20 'r'; ed_id = None;
          onion_key = String.make 32 'o'; auth_key = auth; enc_key = b }
      in
      let rp_lspecs = Tor.Hs.lspecs_of ~ip:Ipaddr.V4.localhost ~port:9001 ~rsa_id:(String.make 20 'i') ~ed_id:None in
      match Tor.Hs.introduce1 ~x ~subcred ip ~cookie:(String.make 20 'c') ~rp_onion_key:(String.make 32 'k') ~rp_lspecs () with
      | Error e -> fail (name e)
      | Ok (st, cell) -> (
          let n = String.length cell in
          check (name "INTRODUCE1 carries the reference's X") (String.sub cell 56 32 = xpub);
          check (name "INTRODUCE1 MAC under the reference's MAC_KEY") (Tor.Hs.mac ~key:mac_key (String.sub cell 0 (n - 32)) = String.sub cell (n - 32) 32);
          (let module C = Mirage_crypto.AES.CTR in
           let plain =
             C.decrypt ~key:(C.of_secret enc) ~ctr:(C.ctr_of_octets (String.make 16 '\000')) (String.sub cell 88 (n - 88 - 32))
           in
           check (name "INTRODUCE1 decrypts under the reference's ENC_KEY") (Tor.Wire.starts_with ~prefix:(String.make 20 'c' ^ "\000\001\000\032") plain));
          match Tor.Hs.rendezvous2 st (y ^ auth_mac) with
          | Error e -> fail (name ("RENDEZVOUS2 from the reference's service: " ^ e))
          | Ok layer ->
              (* the service's side of K: it sends with Kb/Db and receives with Kf/Df *)
              let service =
                Tor.Crypto.layer_of_hs_keys ~df:(String.sub k 32 32) ~db:(String.sub k 0 32) ~kf:(String.sub k 96 32)
                  ~kb:(String.sub k 64 32)
              in
              let cell_of d = Tor.Cell.Relay.encode_plain { Tor.Cell.Relay.rcmd = 2; stream = 3; data = d } in
              let got l body = match Tor.Crypto.unseal [| l |] body with
                | Some (0, p, _) -> (match Tor.Cell.Relay.decode_plain p with Ok m -> Some m.data | Error _ -> None)
                | _ -> None
              in
              let from_service, _ = Tor.Crypto.seal [| service |] 0 (cell_of "to the client") in
              let from_client, _ = Tor.Crypto.seal [| layer |] 0 (cell_of "to the service") in
              check (name "RENDEZVOUS2 accepted; the hop's keys match K both ways")
                (got layer from_service = Some "to the client" && got service from_client = Some "to the service");
              (* the running digest against hashlib: SHA3-256 seeded with Df *)
              if i = 0 then begin
                let plain, d1, d2 = ref_hop_digest in
                match Tor.Hs.rendezvous2 st (y ^ auth_mac) with
                | Error e -> fail (name e)
                | Ok fresh ->
                    let _, g1 = Tor.Crypto.seal [| fresh |] 0 (unhex plain) in
                    let _, g2 = Tor.Crypto.seal [| fresh |] 0 (unhex plain) in
                    check (name "the hop's forward digest is SHA3-256 from Df (hashlib), twice") (g1 = unhex d1 && g2 = unhex d2)
              end))
    ref_hs_ntor;
  List.iter
    (fun (pk, period, length, blinded, subc) ->
      let pk = unhex pk and blinded = unhex blinded in
      check (Printf.sprintf "blinded key = Tor's blindPK, period %d of %d min" period length)
        (Tor.Hs.blind_public ~param:(Tor.Hs.blind_param ~pubkey:pk ~period ~length) pk = Some blinded);
      check (Printf.sprintf "subcredential, period %d of %d min" period length)
        (Tor.Hs.subcredential ~pubkey:pk ~blinded = unhex subc))
    ref_blind;
  (* .onion never into BEGIN or RESOLVE at an exit *)
  List.iter
    (fun h -> check (Printf.sprintf "BEGIN/RESOLVE refuse %S" h) (Tor.Circuit.onion_name h))
    [ "onion"; "x.onion"; "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.ONION."; "a.b.onion" ];
  List.iter
    (fun h -> check (Printf.sprintf "BEGIN/RESOLVE allow %S" h) (not (Tor.Circuit.onion_name h)))
    [ "example.com"; "onion.example"; "notonion"; "x.onionx" ];
  check "Hs.is_onion agrees" (Tor.Hs.is_onion "X.Onion." && not (Tor.Hs.is_onion "onion.example"));
  (* ==== C tor known answers: values asserted by C tor's unit tests
     (src/test/test_hs_common.c, test_shared_random.c,
     test_hs_descriptor.c), each recomputed from C tor's formulas by a
     stdlib Python script before it was pinned. The "C fixture:" checks
     further down are not of this kind ==== *)
  let cons ?(vi = 3600.) ?(params = []) ?prev ?cur va =
    { (cons ~params ?prev ?cur va) with Tor.Netdoc.fresh_until = va +. vi }
  in
  let c_ name b = check ("C: " ^ name) b in
  (* test_time_period: 2016-04-13 11:00:00, 11:59:59, 12:00:00 UTC *)
  List.iter
    (fun (va, num, next) ->
      let c = cons va in
      let tp = Tor.Hs.current_period c in
      c_ (Printf.sprintf "time period at %.0f is %d (1440 min)" va num) (tp.num = num && tp.length = 1440);
      c_ (Printf.sprintf "next time period after %.0f starts at %.0f" va next) (Tor.Hs.next_period_start c va = next);
      c_ (Printf.sprintf "the period at %.0f is %d" next (num + 1)) (Tor.Hs.period_of c next = num + 1))
    [ (1460545200., 16903, 1460548800.); (1460548799., 16903, 1460548800.); (1460548800., 16904, 1460635200.) ];
  (* test_blinding_basics: 1973-05-20 01:50:33 is period 1234; its blinding
     parameter, blinded key and subcredential *)
  (let pk = unhex "833990B085C1A688C1D4C8B1F6B56AFAF5A2ECA674449E1D704F83765CCB7BC6" in
   let tp = Tor.Hs.current_period (cons 106710633.) in
   c_ "1973-05-20 01:50:33 is period 1234" (tp.num = 1234 && tp.length = 1440);
   let param = Tor.Hs.blind_param ~pubkey:pk ~period:tp.num ~length:tp.length in
   c_ "blinding parameter, period 1234" (param = unhex "379E50DB31FEE6775ABD0AF6FB7C371E060308F4F847DB09FE4CFE13AF602287");
   let blinded = unhex "3A50BF210E8F9EE955AE0014F7A6917FB65EBF098A86305ABB508D1A7291B6D5" in
   c_ "blinded key, period 1234" (Tor.Hs.blind_public ~param pk = Some blinded);
   c_ "subcredential, period 1234"
     (Tor.Hs.subcredential ~pubkey:pk ~blinded = unhex "635D55907816E8D76398A675A50B1C2F3E36B42A5CA77BA3A0441285161AE07D"));
  (* hs_in_period_between_tp_and_srv: 0 -> the previous SRV is fetched with,
     1 -> the current one (nodelist.c node_set_hsdir_index) *)
  let prev = String.make 32 'p' and cur = String.make 32 'c' in
  let between_c c =
    match Tor.Hs.srv_for_fetch c (Tor.Hs.current_period c) with
    | s when s = prev -> 0
    | s when s = cur -> 1
    | _ -> -1
  in
  let between va = between_c (cons ~prev ~cur va) in
  List.iter
    (fun (va, b, what) -> c_ (Printf.sprintf "between TP and SRV at %s: %d" what b) (between va = b))
    [ (499132800., 0, "1985-10-26 00:00"); (499172400., 0, "1985-10-26 11:00"); (499176000., 1, "1985-10-26 12:00");
      (499215600., 1, "1985-10-26 23:00"); (499219200., 0, "1985-10-27 00:00") ];
  (* test_reachability: the client's and the service's flags, scenarios 1-6 *)
  List.iteri
    (fun i (client_va, client_b, service_va, service_b) ->
      c_ (Printf.sprintf "reachability scenario %d: client between = %d" (i + 1) client_b) (between client_va = client_b);
      c_ (Printf.sprintf "reachability scenario %d: service between = %d" (i + 1) service_b) (between service_va = service_b))
    [ (499186800., 1, 499179600., 1); (499222800., 0, 499215600., 1); (499237200., 0, 499230000., 0);
      (499266000., 1, 499258800., 0); (499215600., 1, 499222800., 0); (499258800., 0, 499266000., 1) ];
  (* test_get_start_time_of_current_run: from the consensus's valid-after *)
  c_ "SR run start, consensus 2015-04-20 00:00 -> 2015-04-20 00:00" (Tor.Hs.srv_run_start (cons 1429488000.) = 1429488000.);
  c_ "SR run start, consensus 2015-04-19 23:00 -> 2015-04-19 00:00" (Tor.Hs.srv_run_start (cons 1429484400.) = 1429401600.);
  (* test_disaster_srv *)
  c_ "disaster SRV, period 1"
    (Tor.Hs.srv_for_fetch (cons 1460545200.) { Tor.Hs.num = 1; length = 1440 }
    = unhex "F8A4948707653837FA44ABB5BBC75A12F6F101E7F8FAF699B9715F4965D3507D");
  (* test_hs_indexes *)
  (let tp = { Tor.Hs.num = 42; length = 1440 } in
   c_ "hs_index (store-at-idx)"
     (Tor.Hs.service_index ~blinded:(String.make 32 '\x42') ~replica:1 tp
     = unhex "37e5cbbd56a22823714f18f1623ece5983a0d64c78495a8cfab854245e5f9a8a");
   c_ "hsdir_index (node-idx)"
     (Tor.Hs.relay_index ~ed_id:(String.make 32 '\x42') ~srv:(String.make 32 '\x43') tp
     = unhex "db475361014a09965e7e5e4d4a25b8f8d4b8f16cb1d8a7e95eed50249cc1a2d5"));
  (* ==== C tor fixtures, expectations from C's parsing rules: the inputs
     are C tor's test data (test_hs_descriptor.c, test_hs_descriptor.inc),
     but C's tests assert none of these results (they use the certs only
     inside invalid intro points, signed by a random key, and the
     signing-key cert only in a template every instance of which fails);
     what is expected comes from C's source (torcert.c, hs_descriptor.c),
     recomputed by a stdlib Python script with its own ed25519 ==== *)
  let f_ name b = check ("C fixture: " ^ name) b in
  (* auth-key (type 9), enc-key-cert (type 11),
     descriptor-signing-key-cert (type 8): fields, signature, expiry at
     valid_until (torcert.c: expired when now > valid_until) *)
  let b64 = Tor.Hs.b64 in
  let auth_key_b64 =
    "AQkACOhAAQW8ltYZMIWpyrfyE/b4Iyi8CNybCwYs6ADk7XfBaxsFAQAgBAD3/BE4XojGE/N2bW/wgnS9r2qlrkydGyuCKIGayYx3haZ39LD4ZTmSMRxwmplMAqzG/XNP0Kkpg4p2/VnLFJRdU1SMFo1lgQ4P0bqw7Tgx200fulZ4KUM5z5V7m+a/mgY="
  in
  let enc_cert_b64 =
    "AQsACOhZAUpNvCZ1aJaaR49lS6MCdsVkhVGVrRqoj0Y2T4SzroAtAQAgBABFOcGglbTt1DF5nKTE/gU3Fr8ZtlCIOhu1A+F5LM7fqCUupfesg0KTHwyIZOYQbJuM5/he/jDNyLy9woPJdjkxywaY2RPUxGjLYtMQV0E8PUxWyICV+7y52fTCYaKpYQw="
  in
  List.iter
    (fun (name, cert_b64, typ, exp_h, certified, signed_with) ->
      match Tor.Certs.parse_ed (b64 cert_b64) with
      | exception e -> fail (Printf.sprintf "C fixture: %s cert parses (%s)" name (Printexc.to_string e))
      | c ->
          let key = unhex signed_with and until = float_of_int (exp_h * 3600) in
          f_ (Printf.sprintf "%s cert: type %d, expires hour %d, keys" name typ exp_h)
            (c.cert_type = typ && c.expires_h = exp_h && c.certified = unhex certified && c.signed_with = Some key
           && String.length c.signed_part = 76);
          (* as the descriptor decoder checks them: cert_is_valid (the
             included key, with expiry), tor_cert_checksig *)
          f_ (Printf.sprintf "%s cert: good at its valid_until" name)
            (Tor.Certs.is_valid ~now:(exp_h * 3600) ~typ c = Ok () && Tor.Certs.checksig ~now:(Some (exp_h * 3600)) ~key c = Ok ());
          f_ (Printf.sprintf "%s cert: expired one second later" name)
            (Tor.Certs.is_valid ~now:((exp_h * 3600) + 1) ~typ c = Error "ed cert expired");
          f_ (Printf.sprintf "%s cert: another key refused" name)
            (Tor.Certs.checksig ~now:None ~key:(unhex certified) c = Error "ed cert: bad signature");
          (* the link handshake's check_ed on the same certs *)
          check (Printf.sprintf "%s cert through check_ed (CERTS cell path): good at valid_until, expired 1 s later, another key refused" name)
            (Tor.Certs.check_ed ~now:until ~key c = Ok ()
            && Tor.Certs.check_ed ~now:(until +. 1.) ~key c = Error "ed cert expired"
            && Tor.Certs.check_ed ~now:(until -. 3600.) ~key:(unhex certified) c = Error "ed cert: bad signature"))
    [ ("auth-key", auth_key_b64, 9, 583744, "05bc96d6193085a9cab7f213f6f82328bc08dc9b0b062ce800e4ed77c16b1b05",
       "f7fc11385e88c613f3766d6ff08274bdaf6aa5ae4c9d1b2b8228819ac98c7785");
      ("enc-key", enc_cert_b64, 11, 583769, "4a4dbc267568969a478f654ba30276c564855195ad1aa88f46364f84b3ae802d",
       "4539c1a095b4edd431799ca4c4fe053716bf19b650883a1bb503e1792ccedfa8");
      ("descriptor-signing-key",
       "AQgABjvPAQaG3g+dc6oV/oJV4ODAtkvx56uBnPtBT9mYVuHVOhn7AQAgBABUg3mQmyBr4bu5LCr53wUEbW2EXui01CbUgU7pfo9LvJG3AcXRojj6HlfsUs9BkzYzYdjFA69Apikgu0ewHYkFFASt7Il+gB3w6J8YstQJZT7dtbtl+doM7ug8B68Qdg8=",
       8, 408527, "0686de0f9d73aa15fe8255e0e0c0b64bf1e7ab819cfb414fd99856e1d53a19fb",
       "548379909b206be1bbb92c2af9df05046d6d845ee8b4d426d4814ee97e8f4bbc") ];
  (* the auth-key fixture with one byte appended: tor_cert_parse (torcert.c)
     refuses it, the length parsed must be the whole *)
  f_ "auth-key cert with a trailing byte refused (torcert.c)"
    (match Tor.Certs.parse_ed (b64 auth_key_b64 ^ "\000") with exception Failure _ -> true | _ -> false);
  (* HS_DESC_BAD_SIG (test_hs_descriptor.inc), as shipped and with the one
     space before "signature" removed: then a descriptor C tor signed *)
  f_ "HS_DESC_BAD_SIG copied intact (14104 bytes, SHA3-256)"
    (String.length hs_desc_bad_sig = 14104
    && hex (sha3 hs_desc_bad_sig) = "64276aaaddef78d52e8fb42dbc75096323166248cddd8bcada4f168eea63feaf");
  let blinded = unhex "f5f225039db9146e59d4bd31f38a9ab86dcafa68fc85541e363eda1b838c6bf2" in
  (* the one C assertion on it (test_decode_bad_signature): as shipped,
     HS_DESC_DECODE_PLAINTEXT_ERROR *)
  c_ "HS_DESC_BAD_SIG as shipped refused (Malformed signature line)"
    (Result.is_error (Tor.Hs.parse_outer ~now:1502661599. ~blinded hs_desc_bad_sig));
  let fixed =
    match Tor.Netdoc.find_after hs_desc_bad_sig ~from:0 "\n signature " with
    | Some i ->
        let j = i - String.length " signature " in
        String.sub hs_desc_bad_sig 0 j ^ String.sub hs_desc_bad_sig (j + 1) (String.length hs_desc_bad_sig - j - 1)
    | None -> ""
  in
  f_ "HS_DESC_BAD_SIG fixed: 14103 bytes, SHA3-256"
    (hex (sha3 fixed) = "6b2fd66ad0226719d127befe13cf9de4392d656fc0bececb5b502c2e7c24a5a7");
  List.iter
    (fun now ->
      f_ (Printf.sprintf "HS_DESC_BAD_SIG fixed: parse_outer at %.0f, signing key, revision 42, superencrypted" now)
        (match Tor.Hs.parse_outer ~now ~blinded fixed with
        | Ok o ->
            o.signing_key = unhex "0a0f5d19c21843b122ea7701c8d05dbf27a4d894166d90bfb03a24a93f2be12e"
            && o.revision = unhex "000000000000002a"
            && String.length o.superencrypted = 10048
            && hex (sha3 o.superencrypted) = "cb6d96e8c818b1675f25536bed0f507210e6897c15aed170231a1108f04805ee"
        | Error _ -> false))
    [ 1502661599.; 1502661600. ];
  f_ "HS_DESC_BAD_SIG fixed: the signing cert expired one second later"
    (Tor.Hs.parse_outer ~now:1502661601. ~blinded fixed = Error "ed cert expired");
  f_ "HS_DESC_BAD_SIG fixed: another blinded key refused"
    (Tor.Hs.parse_outer ~now:1502661599. ~blinded:(String.make 32 '\x42') fixed
    = Error "signing key not certified by the blinded key");
  (let edited =
     match Tor.Netdoc.find_after fixed ~from:0 "\nrevision-counter 42\n" with
     | Some i -> String.sub fixed 0 (i - 3) ^ "43\n" ^ String.sub fixed i (String.length fixed - i)
     | None -> fixed
   in
   f_ "HS_DESC_BAD_SIG fixed, revision-counter 42 -> 43: bad signature"
     (edited <> fixed && Tor.Hs.parse_outer ~now:1502661599. ~blinded edited = Error "bad descriptor signature"));

  (* ==== model checks derived from the C source: no C tor test asserts
     these; each value is from a stdlib Python model of the C code ==== *)
  let d_ name b = check ("derived: " ^ name) b in
  (* consensus params as networkstatus.c get_net_param_from_list: clamped to
     [min, max]; hsdir_interval in [5, 14400] (hs_common.h) *)
  List.iter
    (fun (v, len, num) ->
      let tp = Tor.Hs.current_period (cons ~params:[ ("hsdir_interval", v) ] 1460545200.) in
      d_ (Printf.sprintf "hsdir_interval=%d -> %d min, period %d" v len num) (tp.length = len && tp.num = num))
    [ (20, 20, 1217085); (3, 5, 4868340); (20000, 14400, 1690); (29, 29, 839368); (720, 720, 33807); (0, 5, 4868340);
      (-1, 5, 4868340); (14401, 14400, 1690) ];
  (let p params name ~default ~min ~max = Tor.Hs.param (cons ~params 1460545200.) name ~default ~min ~max in
   d_ "hsdir_n_replicas=0 -> 1, =17 -> 16, absent -> 2"
     (p [ ("hsdir_n_replicas", 0) ] "hsdir_n_replicas" ~default:2 ~min:1 ~max:16 = 1
     && p [ ("hsdir_n_replicas", 17) ] "hsdir_n_replicas" ~default:2 ~min:1 ~max:16 = 16
     && p [] "hsdir_n_replicas" ~default:2 ~min:1 ~max:16 = 2);
   d_ "hsdir_spread_fetch=200 -> 128" (p [ ("hsdir_spread_fetch", 200) ] "hsdir_spread_fetch" ~default:3 ~min:1 ~max:128 = 128));
  (* values as tor_parse_long(v, 10, INT32_MIN, INT32_MAX) *)
  d_ "params: base-10 int32 only"
    (Tor.Netdoc.param_list
       [ "a=+30"; "b=0x14"; "c=1_000"; "d=0o17"; "e=3000000000"; "f=2147483647"; "g=-2147483648"; "h=-2147483649"; "i=";
         "j=12a"; "k=007"; "l"; "m=-0" ]
    = [ ("a", 30); ("f", 2147483647); ("g", -2147483648); ("k", 7); ("m", 0) ]);
  (* the shared-rand lines, and a hex hsdir_interval dropped (length 1440),
     through the consensus parser *)
  (let text =
     String.concat "\n"
       [ "network-status-version 3 microdesc"; "valid-after 2016-04-13 11:00:00"; "fresh-until 2016-04-13 12:00:00";
         "valid-until 2016-04-13 14:00:00"; "params hsdir_interval=0x14 hsdir_n_replicas=+3";
         "shared-rand-previous-value 42 WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=";
         "shared-rand-current-value 128 Tk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTk5OTk4="; "directory-footer";
         "directory-signature sha256 AAAA BBBB"; "-----BEGIN SIGNATURE-----"; "AAAA"; "-----END SIGNATURE-----"; "" ]
   in
   match Tor.Netdoc.parse_consensus text with
   | exception e -> fail ("derived: consensus parse: " ^ Printexc.to_string e)
   | c ->
       d_ "shared-rand-previous/current-value decoded"
         (c.srv_previous = Some (String.make 32 'Z') && c.srv_current = Some (String.make 32 'N'));
       d_ "params line: hsdir_interval=0x14 dropped (1440 min), hsdir_n_replicas=+3 kept"
         (c.params = [ ("hsdir_n_replicas", 3) ] && (Tor.Hs.current_period c).length = 1440));
  (* from 00:00 to 12:00 the previous SRV; when missing, the disaster SRV of
     the current period (hs_get_previous_srv(fetch_tp)) *)
  (let c = cons ~cur:(String.make 32 '\000') 1460595600. in
   let tp = Tor.Hs.current_period c in
   d_ "2016-04-14 01:00, no previous SRV: disaster SRV of period 16904"
     (tp.num = 16904
     && Tor.Hs.srv_for_fetch c tp = unhex "1863c9ceea4187efceb917ddcaf804752a59d4e09cee129e0435758c71021886"));
  (* the between table's period numbers, and 1985-10-27 13:00 *)
  d_ "1985-10-26 00:00/11:00 period 5776, 12:00/23:00 and 10-27 00:00 period 5777"
    (List.for_all
       (fun (va, n) -> (Tor.Hs.current_period (cons va)).num = n)
       [ (499132800., 5776); (499172400., 5776); (499176000., 5777); (499215600., 5777); (499219200., 5777) ]);
  d_ "1985-10-27 13:00: current SRV, period 5778" (between 499266000. = 1 && (Tor.Hs.current_period (cons 499266000.)).num = 5778);
  (* the reachability scenarios' client SRVs (current 0x00.., previous
     0x01.., or none) -> the SRV fetched with, and the period *)
  (let z = String.make 32 '\000' and o = String.make 32 '\001' in
   List.iteri
     (fun i (va, cur, prev, want, num) ->
       let c = cons ~cur ?prev va in
       let tp = Tor.Hs.current_period c in
       d_ (Printf.sprintf "reachability scenario %d: client fetches with %s, period %d" (i + 1)
             (if want = z then "0x00.." else "0x01..") num)
         (Tor.Hs.srv_for_fetch c tp = want && tp.num = num))
     [ (499186800., z, None, z, 5777); (499222800., z, Some o, o, 5777); (499237200., z, Some o, o, 5777);
       (499266000., z, Some o, z, 5778); (499215600., o, None, o, 5777); (499258800., z, Some o, o, 5777) ]);
  (* the rotation offset in seconds for the next period's start: voting
     interval 302 s, hsdir_interval 30 *)
  (let c = cons ~vi:302. ~params:[ ("hsdir_interval", 30) ] ~prev ~cur 1704114010. in
   d_ "vi 302 s, 30 min periods: run start 1704113708, next period at 1704114024 (12 vi in seconds)"
     (Tor.Hs.srv_run_start c = 1704113708. && Tor.Hs.next_period_start c (Tor.Hs.srv_run_start c) = 1704114024.);
   d_ "vi 302 s, consensus 2024-01-01 13:00:10: previous SRV, period 946728"
     (between_c c = 0 && (Tor.Hs.current_period c).num = 946728));
  (let c = cons ~vi:303. ~params:[ ("hsdir_interval", 30) ] ~prev ~cur 1704099621. in
   d_ "vi 303 s, consensus 2024-01-01 09:00:21: previous SRV" (between_c c = 0));
  (* the ring (hs_common.c hs_get_responsible_hsdirs) *)
  (let relay name c =
     ( { Tor.Netdoc.nickname = name; rsa_id = String.make 20 (Char.chr c); ip = Ipaddr.V4.localhost; or_port = 9001;
         dir_port = 0; flags = [ "HSDir" ]; bw = 1; md_digest = "" },
       String.make 32 (Char.chr c) )
   in
   let names l = List.map (fun (r : Tor.Netdoc.relay) -> r.nickname) l in
   let resp ~relays ~srv ~tp ~blinded = names (Tor.Hs.responsible ~relays ~srv ~tp ~blinded ~n_replicas:2 ~spread:3) in
   let tp = { Tor.Hs.num = 17653; length = 1440 } in
   let disaster = sha3 ("shared-random-disaster" ^ Tor.Hs.int8 1440 ^ Tor.Hs.int8 17653) in
   d_ "disaster SRV, period 17653"
     (disaster = unhex "b3362a5f51b843ee92b043d7f8ddf3550967cd89bb2dbe56afe2f5d52ee8614e");
   d_ "ring of 2 HSDirs: [victor; igor]"
     (resp ~relays:[ relay "igor" 1; relay "victor" 2 ] ~srv:disaster ~tp ~blinded:(String.make 32 '\x2a') = [ "victor"; "igor" ]);
   let big = List.init 250 (fun i -> relay (Printf.sprintf "n%d" (i + 1)) (i + 1)) in
   d_ "ring of 250, SRV 0x00..: [n106; n136; n178; n91; n222; n200]"
     (resp ~relays:big ~srv:(String.make 32 '\000') ~tp ~blinded:(String.make 32 '\x2a')
     = [ "n106"; "n136"; "n178"; "n91"; "n222"; "n200" ]);
   d_ "ring of 250, SRV 0x01..: [n119; n65; n158; n52; n6; n137]"
     (resp ~relays:big ~srv:(String.make 32 '\001') ~tp ~blinded:(String.make 32 '\x2a')
     = [ "n119"; "n65"; "n158"; "n52"; "n6"; "n137" ]);
   let r n = List.init n (fun i -> relay (Printf.sprintf "r%d" (i + 1)) (i + 1)) in
   let tp42 = { Tor.Hs.num = 42; length = 1440 } and s43 = String.make 32 '\x43' in
   d_ "ring of 4 (fewer than 2 x 3): [r3; r1; r2; r4]"
     (resp ~relays:(r 4) ~srv:s43 ~tp:tp42 ~blinded:(String.make 32 '\x42') = [ "r3"; "r1"; "r2"; "r4" ]);
   d_ "ring of 5, replica 1 above every relay (wrap), early stop: [r5; r3; r1; r2; r4]"
     (resp ~relays:(r 5) ~srv:s43 ~tp:tp42 ~blinded:(String.make 32 '\x19') = [ "r5"; "r3"; "r1"; "r2"; "r4" ]);
   let tp720 = { Tor.Hs.num = 84; length = 720 } in
   d_ "hsdir_interval 720: hs_index of both replicas"
     (Tor.Hs.service_index ~blinded:(String.make 32 '\x42') ~replica:1 tp720
      = unhex "76e38a063929a2c7730c5000421fd55f8816025189cdf6fb8da4677178c64639"
     && Tor.Hs.service_index ~blinded:(String.make 32 '\x42') ~replica:2 tp720
        = unhex "f3c33e8373bd9d0383326c0ffbf7cd3b28286bfad4d70a5f5dc798ad84721cfc");
   d_ "hsdir_interval 720: [r3; r1; r4; r5; r2]"
     (resp ~relays:(r 5) ~srv:s43 ~tp:tp720 ~blinded:(String.make 32 '\x42') = [ "r3"; "r1"; "r4"; "r5"; "r2" ]));
  (* a cert with two signing-key extensions (torcert.c) *)
  (let c = b64 auth_key_b64 in
   let two =
     String.sub c 0 39 ^ "\002" ^ String.sub c 40 36 ^ String.sub c 40 36 ^ String.sub c 76 (String.length c - 76)
   in
   d_ "cert with two signing-key extensions refused (torcert.c)"
     (match Tor.Certs.parse_ed two with exception Failure _ -> true | _ -> false));
  (* an introduction point's onion-key and enc-key as hs_descriptor.c's
     token table: GE(2) arguments, the last ntor onion-key, one enc-key.
     Until the enc-key-cert was checked these used C's auth-key and
     enc-key-cert fixtures, which have different signers (no signing key
     accepts both, so C refuses them together), and an inner layer without
     create2-formats (C refuses it whole): now generated vectors, signed
     by one key, in a well-formed inner layer *)
  (let signing_key = G.signing_key in
   let k1 = G.b64np (String.make 32 'a') and k2 = G.b64np (String.make 32 'b') in
   let enc = "bpZKLsuhxP6woDQ3yVyjm5gUKSk7RjfAijT2qrzbQk0=" in
   let section onion enc_lines = G.section ~onion ~enc:enc_lines () in
   let ips text =
     match Tor.Hs.parse_inner ~now:G.now ~signing_key (G.inner [ text ]) with
     | Ok d -> List.map (fun (ip : Tor.Hs.intro_point) -> ip.onion_key) d.intro_points
     | Error _ -> [ "error" ]
   in
   let ok1 = [ "onion-key ntor " ^ k1 ] and enc1 = [ "enc-key ntor " ^ enc ] in
   d_ "intro point: generated auth-key and enc-key-cert (one signer), onion-key ntor"
     (match Tor.Hs.parse_inner ~now:G.now ~signing_key (G.inner [ section ok1 enc1 ]) with
     | Ok { Tor.Hs.intro_points = [ ip ]; _ } -> ip.onion_key = String.make 32 'a' && ip.enc_key = b64 enc && ip.auth_key = G.auth_k 1
     | _ -> false);
   d_ "intro point: onion-key and enc-key with a third argument (GE(2))"
     (ips (section [ "onion-key ntor " ^ k1 ^ " extra" ] [ "enc-key ntor " ^ enc ^ " extra" ]) = [ String.make 32 'a' ]);
   d_ "intro point: of two ntor onion-keys the last" (ips (section [ "onion-key ntor " ^ k1; "onion-key ntor " ^ k2 ] enc1) = [ String.make 32 'b' ]);
   d_ "intro point: other onion-key types skipped" (ips (section [ "onion-key ntor " ^ k1; "onion-key x448 " ^ k2 ] enc1) = [ String.make 32 'a' ]);
   d_ "intro point dropped: onion-key with one argument" (ips (section [ "onion-key ntor " ^ k1; "onion-key ntor" ] enc1) = []);
   d_ "intro point dropped: no ntor onion-key" (ips (section [ "onion-key x448 " ^ k1 ] enc1) = []);
   d_ "intro point dropped: a bad ntor onion-key before a good one"
     (ips (section [ "onion-key ntor " ^ String.sub k1 0 40; "onion-key ntor " ^ k2 ] enc1) = []);
   d_ "intro point dropped: two enc-keys" (ips (section ok1 [ "enc-key ntor " ^ enc; "enc-key ntor " ^ enc ]) = []);
   d_ "intro point dropped: enc-key not ntor" (ips (section ok1 [ "enc-key x25519 " ^ enc ]) = []);
   d_ "intro point dropped: auth-key cert with a trailing byte"
     (ips (G.section ~auth:[ "auth-key"; G.pem "ED25519 CERT" (G.cert ~typ:9 ~certified:(G.auth_k 1) ~trailing:"\000" G.signing_kp) ] ())
     = []));
  (* the descriptor cache: never a lower revision for the same period
     (hs_cache.c cache_store_as_client), an equal one is fine; a refetch
     after a failure tries each HSDir once *)
  (let tbl = Hashtbl.create 3 and calls = ref 0 in
   let desc rev = { Tor.Hs.intro_points = []; single_onion = false; pow = None; revision = rev } in
   let hsdirs revs ~accept =
     incr calls;
     let rec go = function
       | [] -> Lwt.fail_with "no usable descriptor"
       | r :: rest -> ( match accept (desc r) with Ok () -> Lwt.return (desc r, "blinded") | Error _ -> go rest)
     in
     go revs
   in
   let tp = { Tor.Hs.num = 100; length = 1440 } in
   let get ?(fresh = false) ?(tp = tp) ~now revs =
     Lwt_main.run
       (Lwt.catch
          (fun () ->
            Lwt.map
              (fun ((d : Tor.Hs.descriptor), _, cached) -> Some (d.revision, cached))
              (Tor.Client.hs_cached_descriptor ~now ~tp ~fresh ~fetch:(hsdirs revs) tbl "k"))
          (fun _ -> Lwt.return None))
   in
   let entry () = Hashtbl.find tbl "k" in
   d_ "cache: first fetch, revision 100" (get ~now:1000. [ 100L ] = Some (100L, false));
   d_ "cache: then from the cache, no fetch" (get ~now:1100. [] = Some (100L, true) && !calls = 1);
   Tor.Client.hs_descriptor_failed tbl "k";
   d_ "cache: after a failure, HSDirs with 90 then 100: 90 refused, 100 (equal) taken"
     (get ~fresh:true ~now:1200. [ 90L; 100L ] = Some (100L, false) && not (entry ()).Tor.Client.hd_failed);
   Tor.Client.hs_descriptor_failed tbl "k";
   let n = !calls in
   d_ "cache: after a failure, only 90 on offer: fails once, no loop, 100 stays the floor"
     (get ~fresh:true ~now:1300. [ 90L ] = None && !calls = n + 1 && (entry ()).Tor.Client.hd_desc.revision = 100L && (entry ()).Tor.Client.hd_failed);
   d_ "cache: a newer revision replaces it" (get ~fresh:true ~now:1400. [ 101L ] = Some (101L, false));
   d_ "cache: an hour later only older on offer: the cached one is kept"
     (get ~now:(1400. +. 3601.) [ 50L ] = Some (101L, true));
   d_ "cache: the next period has no floor" (get ~tp:{ tp with num = 101 } ~now:5100. [ 5L ] = Some (5L, false));
   (* two fetches for one key at once: the slower one's older answer does
      not overwrite what the faster one stored meanwhile *)
   (let racing ~accept:_ =
      Hashtbl.replace tbl "k2"
        { Tor.Client.hd_tp = tp; hd_desc = desc 101L; hd_blinded = "blinded"; hd_at = 6000.; hd_failed = false; hd_pow_retry = 0. };
      Lwt.return (desc 100L, "blinded")
    in
    let got =
      Lwt_main.run
        (Lwt.map
           (fun ((d : Tor.Hs.descriptor), _, cached) -> (d.revision, cached))
           (Tor.Client.hs_cached_descriptor ~now:6000. ~tp ~fresh:false ~fetch:racing tbl "k2"))
    in
    d_ "cache: compared at the store: a newer one stored during the fetch stays"
      (got = (101L, true) && (Hashtbl.find tbl "k2").Tor.Client.hd_desc.revision = 101L));
   (* a NEWNYM during the fetch drops the cached one (forget_owner): the
      HSDirs asked after it are not held to its revision *)
   (let newnym ~accept = Hashtbl.remove tbl "k2"; hsdirs [ 90L ] ~accept in
    let got =
      Lwt_main.run
        (Lwt.catch
           (fun () ->
             Lwt.map
               (fun ((d : Tor.Hs.descriptor), _, cached) -> Some (d.revision, cached))
               (Tor.Client.hs_cached_descriptor ~now:6100. ~tp ~fresh:true ~fetch:newnym tbl "k2"))
           (fun _ -> Lwt.return None))
    in
    d_ "cache: one dropped during the fetch is no floor any more" (got = Some (90L, false)));
   d_ "cache: revisions compare unsigned"
     (Tor.Client.hs_revision_ok ~floor:(Some Int64.min_int) 1L = false
     && Tor.Client.hs_revision_ok ~floor:(Some 1L) Int64.min_int
     && Tor.Client.hs_revision_ok ~floor:(Some 7L) 7L
     && Tor.Client.hs_revision_ok ~floor:None 0L));
  (* proof of work: a cached descriptor whose v1 parameters have expired is
     fetched again (C: connection_edge.c, "Descriptor PoW parameters have
     expired"); unexpired, it is used as it is; if the fetch brings nothing
     newer, the expired one is kept and used, as the cache keeps any good
     descriptor (C would hold the stream until a fetch succeeds), and not
     fetched again for that for 15 minutes (C asks each HSDir at most once
     in 15 minutes) *)
  (let tbl = Hashtbl.create 3 and calls = ref 0 and offer = ref [] in
   let desc rev expiration =
     { Tor.Hs.intro_points = []; single_onion = false; revision = rev;
       pow = Some { Tor.Hs_pow.seed = String.make 32 's'; suggested_effort = 0; expiration } }
   in
   let fetch ~accept =
     incr calls;
     match List.find_opt (fun d -> accept d = Ok ()) !offer with
     | Some d -> Lwt.return (d, "blinded")
     | None -> Lwt.fail_with "no usable descriptor"
   in
   let tp = { Tor.Hs.num = 100; length = 1440 } in
   let get ~now =
     Lwt_main.run
       (Lwt.catch
          (fun () ->
            Lwt.map
              (fun ((d : Tor.Hs.descriptor), _, cached) -> Some (d.revision, cached))
              (Tor.Client.hs_cached_descriptor ~now ~tp ~fresh:false ~fetch tbl "k"))
          (fun _ -> Lwt.return None))
   in
   offer := [ desc 100L 2000. ];
   let first = get ~now:1000. in
   let before = get ~now:1999. and n_before = !calls in
   offer := [ desc 101L 9000. ];
   let after = get ~now:2001. and n_after = !calls in
   let again = get ~now:2100. in
   offer := [];
   let expired_failed = get ~now:9001. and n_failed = !calls in
   offer := [ desc 100L 99999. ];
   let backoff = get ~now:9002. and n_backoff = !calls in
   let backoff_end = get ~now:9900. and n_backoff_end = !calls in
   let expired_older = get ~now:9901. and n_older = !calls in
   offer := [ desc 101L 9000. ];
   let same_expired = get ~now:10802. and n_same = !calls in
   let same_backoff = get ~now:10803. and n_same_backoff = !calls in
   d_ "pow-params expiry: fetched, then from the cache until it expires, then fetched again (the newer one); a failed, older or same fetch keeps the expired one, not fetched again for that for 15 minutes"
     (first = Some (100L, false) && before = Some (100L, true) && n_before = 1 && after = Some (101L, false) && n_after = 2
     && again = Some (101L, true) && expired_failed = Some (101L, true) && n_failed = 3 && backoff = Some (101L, true)
     && n_backoff = 3 && backoff_end = Some (101L, true) && n_backoff_end = 3 && expired_older = Some (101L, true) && n_older = 4
     && same_expired = Some (101L, false) && n_same = 5 && same_backoff = Some (101L, true) && n_same_backoff = 5));
  (* ==== C-exact descriptor decoding (hs_descriptor.c, parsecommon.c,
     torcert.c, hs_common.c). "C:" values and outcomes C tor's tests
     assert (test_parsecommon.c, test_hs_descriptor.c); "C fixture:" C's
     own inputs with what C's rules give; "derived:" vectors built here
     (module G) for each rule, accept side and reject side. Rule numbers
     are those of the cross-check's conformance spec. ==== *)
  (let module T = Tor.Hs.Tok in
   let toks table s = T.tokens table s 0 (String.length s) in
   let tokenize table s = match T.tokenize table s 0 (String.length s) with t -> Ok t | exception T.Err m -> Error m in
   let next1 rule s = match T.next_token [ rule ] s 0 (String.length s) with t, e -> Ok (t, e) | exception T.Err m -> Error m in
   let kinds l = List.map (fun (t : T.token) -> match t.kind with T.Kw k -> k | T.Unknown -> "?" | T.Annotation -> "@") l in
   let r = T.rule in
   (* test_parsecommon.c *)
   c_ "tokenizer: \"hibernating 0\\nuptime 1024\\npublished ...\" gives 3 tokens"
     (match tokenize T.[ r "uptime" (ge 1) No_obj t01; r "hibernating" (ge 1) No_obj t01; r ~concat:true "published" concat_args No_obj t1 ]
              "hibernating 0\nuptime 1024\npublished 2018-10-15 10:00:00\n"
      with
     | Ok l -> kinds l = [ "hibernating"; "uptime"; "published" ]
     | Error _ -> false);
   c_ "tokenizer: uptime EQ(2) with one argument fails"
     (Result.is_error (tokenize T.[ r "uptime" (eq 2) No_obj t01; r "hibernating" (ge 1) No_obj t01 ] "uptime 1024\nhibernating 0\n"));
   c_ "tokenizer: uptime T01 twice fails"
     (Result.is_error
        (tokenize T.[ r "uptime" (eq 1) No_obj t01; r "hibernating" (ge 1) No_obj t01 ] "uptime 1024\nuptime 2048\nhibernating 0\n"));
   c_ "tokenizer: T1_START not first fails"
     (Result.is_error
        (tokenize T.[ r ~at_start:true ~concat:true "client-name" concat_args No_obj t1; r "uptime" (eq 1) No_obj t01 ]
           "uptime 1024\nclient-name Alice\n"));
   c_ "tokenizer: T1_END not last fails"
     (Result.is_error
        (tokenize T.[ r ~at_end:true ~concat:true "client-name" concat_args No_obj t1; r "uptime" (eq 1) No_obj t01 ]
           "client-name Alice\nuptime 1024\n"));
   (* test_parsecommon_tokenize_string_no_annotations has an
      A01("@last-listed") rule in its table; ours cannot hold one, so the
      same line meets an empty table: the outcome is what is shared *)
   check "derived: tokenizer: an annotation fails (C's test has an A01 rule for it; same outcome)"
     (Result.is_error (tokenize [] "@last-listed 2018-09-21 15:30:03\n"));
   c_ "tokenizer: \"uptime 1024\": one argument, no object, ends at the end"
     (match next1 T.(r "uptime" (ge 1) No_obj t01) "uptime 1024" with
     | Ok (t, e) -> t.args = [| "1024" |] && t.obj = None && e = 11
     | Error _ -> false);
   c_ "tokenizer: CR is a separator, a lone CR does not end a line: 3 tokens, then hibernating T01 fails"
     (let table = T.[ r "uptime" (ge 1) No_obj t01; r "hibernating" (ge 1) No_obj t01 ] in
      let s = "hibernating 0\r\nuptime 1024\nhibernating 0\ruptime 1024\n" in
      kinds (toks table s) = [ "hibernating"; "uptime"; "hibernating" ] && Result.is_error (tokenize table s));
   c_ "tokenizer: CONCAT_ARGS \"proto A=1 B=2\" is one argument"
     (match next1 T.(r ~concat:true "proto" concat_args No_obj t01) "proto A=1 B=2" with
     | Ok (t, _) -> t.args = [| "A=1 B=2" |]
     | Error _ -> false);
   let rsa_obj =
     "-----BEGIN RSA PUBLIC KEY-----\n\
      MIGJAoGBAMDdIya33BfNlHOkzoTKSTT8EjD64waMfUr372syVHiFjHhObwKwGA5u\n\
      sHaMIe9r+Ij/4C1dKyuXkcz3DOl6gWNhTD7dZ89I+Okoh1jWe30jxCiAcywC22p5\n\
      XLhrDkX1A63Z7XCH9ltwU2WMqWsVM98N2GR6MTujP7wtqdLExYN1AgMBAAE=\n\
      -----END RSA PUBLIC KEY-----\n"
   in
   c_ "tokenizer: NEED_KEY_1024 with a 1024-bit RSA PUBLIC KEY: 140 bytes, a key"
     (match next1 T.(r "onion-key" no_args Need_key_1024 t1) ("onion-key\n" ^ rsa_obj) with
     | Ok ({ obj = Some ("RSA PUBLIC KEY", b); key = Some k; args = [||]; _ }, _) -> String.length b = 140 && T.bits k.n = 1024
     | _ -> false);
   let sig_obj =
     "-----BEGIN SIGNATURE-----\n\
      dLTbc1Lad/OWKBJhA/dERzDHumswTAzBFAWAz2vnQhLsebs1SOm0W/vceEsiEkiF\n\
      A+JJSzIyfywJc6Mnk7aKMEIFjOO/MaxuAp4zv+q+JonJkF0ExjMqvKR0D6pSFmfN\n\
      cnemnxGHxNuPDnKl0imbWKmWDsHtwgi4zWeTq3MekfMOXKi6gIh+bDFzCs9/Vquh\n\
      uNKJI1jW/A2DEKeaSAODEv9VoCsYSvbVVEuHCBWjeNAurd5aL26BrAolW6m7pkD6\n\
      I+cQ8dQG6Wa/Zt6gLXtBbOP2o/iDI7ahDP9diNkBI/rm4nfp9j4piTwsqpi7xz9J\n\
      Ua9DEZB9KbJHVX1rGShrLA==\n"
   in
   let ds = "directory-signature 0232AF901C31A04EE9848595AF9BB7620D4C5B2E CD1FD971855430880D3C31E0331C5C55800C2F79\n" in
   let dsr = T.(r "directory-signature" (ge 2) Need_obj t0n) in
   c_ "tokenizer: an object: two arguments, SIGNATURE, 256 bytes, no key"
     (match next1 dsr (ds ^ sig_obj ^ "-----END SIGNATURE-----\n") with
     | Ok ({ obj = Some ("SIGNATURE", b); key = None; args; _ }, _) -> Array.length args = 2 && String.length b = 256
     | _ -> false);
   c_ "tokenizer: \"uptime 1024 1024 1024\" EQ(1): Too many arguments to uptime"
     (next1 T.(r "uptime" (eq 1) No_obj t01) "uptime 1024 1024 1024" = Error "Too many arguments to uptime");
   c_ "tokenizer: \"uptime\" EQ(1): Too few arguments to uptime"
     (next1 T.(r "uptime" (eq 1) No_obj t01) "uptime" = Error "Too few arguments to uptime");
   c_ "tokenizer: missing END line" (next1 dsr (ds ^ sig_obj) = Error "Malformed object: missing object end line");
   c_ "tokenizer: bad BEGIN line"
     (next1 dsr (ds ^ G.repl "-----BEGIN SIGNATURE-----" "-----BEGIN SIGNATURE-Z---" sig_obj ^ "-----END SIGNATURE-----\n")
     = Error "Malformed object: bad begin line");
   c_ "tokenizer: mismatched END tag"
     (next1 dsr (ds ^ sig_obj ^ "-----END SOMETHINGELSE-----\n") = Error "Malformed object: mismatched end tag SIGNATURE");
   check "derived: a BEGIN type with ESC, CR, BEL and 40000 bytes: still a mismatched end tag, the error printable and under 200 bytes"
     (match tokenize [] ("x\n-----BEGIN \027[2J\027[H\rFAKE\027]0;t\007" ^ String.make 40000 'Z' ^ "-----\nAAAA\n-----END X-----\n") with
     | Error e ->
         String.length e < 200
         && String.starts_with ~prefix:"Malformed object: mismatched end tag " e
         && String.for_all (fun c -> c >= ' ' && c <= '~') e
     | Ok _ -> false);
   check "derived: Client.printable: HSDir text escaped and cut at 200 bytes"
     (Tor.Client.printable "\027[2J\r\007" = "\\027[2J\\r\\007"
     && String.length (Tor.Client.printable (String.make 50000 '\027')) < 1000
     && Tor.Client.printable "Malformed object: mismatched end tag SIGNATURE" = "Malformed object: mismatched end tag SIGNATURE");
   c_ "tokenizer: bad base64"
     (next1 dsr (ds ^ "-----BEGIN SIGNATURE-----\n%%@%%%%%%%!!!'\n-----END SIGNATURE-----\n")
     = Error "Malformed object: bad base64-encoded data");
   (* R4-R16 derived *)
   let ur = T.(r "kw" args Obj_ok t0n) in
   let args_of s = match next1 ur s with Ok (t, _) -> Some t.args | Error _ -> None in
   d_ "tokenizer R11: tab, CR, '#' split arguments; '#' after whitespace is a comment; \\v is not a separator"
     (args_of "kw a\tb\rc#d #e" = Some [| "a"; "b"; "c"; "d" |]
     && args_of "kw #c" = Some [| ""; "c" |]
     && args_of "kw a\011b" = Some [| "a\011b" |]);
   d_ "tokenizer R11: 512 arguments, not 513"
     (args_of ("kw" ^ String.concat "" (List.init 512 (fun _ -> " a"))) <> None
     && args_of ("kw" ^ String.concat "" (List.init 513 (fun _ -> " a"))) = None);
   d_ "tokenizer R6-R8: comments, blank lines, leading tabs, 'opt', tab after the keyword"
     (kinds (toks [ ur ] "# c\n\n\t kw a\nopt kw b\nkw\tc\nopt\n") = [ "kw"; "kw"; "kw"; "?" ]);
   d_ "tokenizer R6: a comment and a blank line between a keyword and its object"
     (match toks [ ur ] ("kw\n# c\n\n" ^ sig_obj ^ "-----END SIGNATURE-----\n") with
     | [ { obj = Some ("SIGNATURE", b); _ } ] -> String.length b = 256
     | _ -> false);
   d_ "tokenizer R14: BEGIN with CR or a trailing space fails; a type with '-' and spaces is kept whole"
     (Result.is_error (next1 ur "kw\n-----BEGIN X-----\r\nAAAA\n-----END X-----\n")
     && Result.is_error (next1 ur "kw\n-----BEGIN X----- \nAAAA\n-----END X-----\n")
     && match next1 ur "kw\n-----BEGIN A-B C-----\nAAAA\n-----END A-B C-----" with
        | Ok ({ obj = Some ("A-B C", "\000\000\000"); _ }, _) -> true
        | _ -> false);
   d_ "tokenizer R15: END found mid-line; END followed by junk on its line fails"
     (Result.is_ok (next1 ur "kw\n-----BEGIN X-----\nAAAA-----END X-----\n")
     && Result.is_error (next1 ur "kw\n-----BEGIN X-----\nAAAA\n-----END X-----x\n"));
   d_ "tokenizer R16: C base64 in objects (unpadded, spaces inside, data after '=' ignored; '-' and one leftover sextet fail)"
     (List.for_all
        (fun (body, want) ->
          match next1 ur ("kw\n-----BEGIN X-----\n" ^ body ^ "\n-----END X-----\n") with
          | Ok ({ obj = Some (_, b); _ }, _) -> Some b = want
          | Ok _ -> false
          | Error _ -> want = None)
        [ ("AAA", Some "\000\000"); ("AA AA", Some "\000\000\000"); ("AA==junk!", Some "\000"); ("A-A_", None); ("AAAAA", None);
          ("", Some "") ]);
   d_ "tokenizer R17: RSA PUBLIC KEY under NO_OBJ is refused; unparseable under an unknown keyword is refused"
     (Result.is_error (next1 T.(r "kw" args No_obj t0n) ("kw\n" ^ rsa_obj))
     && Result.is_error (next1 T.(r "other" args Obj_ok t0n) "kw\n-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----\n"));
   d_ "tokenizer R20: only whitespace and comments: Unexpected EOF; empty: no tokens"
     (tokenize [] " \n# x\n" = Error "Unexpected EOF" && tokenize [] "" = Ok []);
   d_ "tokenizer R5: a line over 128 KiB fails" (Result.is_error (tokenize [] (String.make (128 * 1024 + 1) 'a')));
   (* base64 and integers *)
   d_ "C base64: destlen checked per group (43 chars into 32, 44 not); '=' stops; \\v skipped"
     (Option.map String.length (Tor.Hs.c_b64_string ~destlen:32 (String.make 43 'A')) = Some 32
     && Tor.Hs.c_b64_string ~destlen:32 (String.make 44 'A') = None
     && Tor.Hs.c_b64_string "AAAA=AAAA" = Some "\000\000\000"
     && Tor.Hs.c_b64_string "AA\011AA" = Some "\000\000\000");
   d_ "strtoull: +3, 007, -0, -1 = 2^64-1, leading \\v; 2^64 and '3 ' and '' fail"
     (Tor.Hs.parse_u64 "+3" ~min:0L ~max:(-1L) = Some 3L
     && Tor.Hs.parse_u64 "007" ~min:0L ~max:(-1L) = Some 7L
     && Tor.Hs.parse_u64 "-0" ~min:0L ~max:(-1L) = Some 0L
     && Tor.Hs.parse_u64 "-1" ~min:0L ~max:(-1L) = Some (-1L)
     && Tor.Hs.parse_u64 "-1" ~min:0L ~max:0xFFFF_FFFFL = None
     && Tor.Hs.parse_u64 "\0115" ~min:0L ~max:9L = Some 5L
     && Tor.Hs.parse_u64 "18446744073709551616" ~min:0L ~max:(-1L) = None
     && Tor.Hs.parse_u64 "-18446744073709551613" ~min:0L ~max:(-1L) = Some 3L
     && Tor.Hs.parse_u64 "3 " ~min:0L ~max:9L = None
     && Tor.Hs.parse_u64 "" ~min:0L ~max:9L = None);
   (* ==== the whole descriptor, generated ==== *)
   let good = G.build () in
   d_ "a generated descriptor decodes end to end: 2 introduction points, their keys, first IPv4, ed25519 ID"
     (match G.dec good with
     | Ok (d, 2) -> (
         match d.intro_points with
         | [ a; b ] ->
             a.onion_key = G.onion_k 1 && a.enc_key = G.enc_k 1 && a.auth_key = G.auth_k 1 && b.onion_key = G.onion_k 2
             && Ipaddr.V4.to_string a.ip = "198.51.100.7" && a.port = 9001 && a.rsa_id = String.make 20 'r'
             && a.ed_id = Some (String.make 32 'e') && d.revision = 42L && (not d.single_onion) && d.pow = None
         | _ -> false)
     | _ -> false);
   d_ "decrypt_descriptor (the corpus's call) agrees"
     (match Tor.Hs.decrypt_descriptor ~now:G.now ~pubkey:G.pubkey ~blinded:G.blinded good with
     | Ok d -> List.length d.intro_points = 2
     | Error _ -> false);
   (* certificates (R25, R26, R54, R56, R69-R76) *)
   let ec ?typ ?exp_h ?include_key ?signer ?certified () =
     [ "enc-key-cert"; G.pem "ED25519 CERT" (G.enc_cert ?typ ?exp_h ?include_key ?signer ?certified ()) ]
   in
   let one_bad s = G.with_sections [ G.section ~i:1 (); s ] in
   d_ "R56 enc-key-cert missing: that introduction point skipped" (one_bad (G.section ~i:2 ~ecert:[] ()) = Some (1, 1));
   d_ "R56 enc-key-cert of type 9: skipped" (one_bad (G.section ~i:2 ~ecert:(ec ~typ:9 ()) ()) = Some (1, 1));
   d_ "R56 enc-key-cert signed by another key (included): skipped"
     (one_bad (G.section ~i:2 ~ecert:(ec ~signer:G.other_kp ()) ()) = Some (1, 1));
   d_ "R56 enc-key-cert without its signing key: skipped" (one_bad (G.section ~i:2 ~ecert:(ec ~include_key:false ()) ()) = Some (1, 1));
   d_ "R56 enc-key-cert expired an hour ago: skipped"
     (one_bad (G.section ~i:2 ~ecert:(ec ~exp_h:((1_800_000_000 / 3600) - 1) ()) ()) = Some (1, 1));
   d_ "R73 enc-key-cert valid until exactly now: kept; a second later: skipped"
     (let s = G.section ~i:2 ~ecert:(ec ~exp_h:500_000 ()) () in
      let t = G.build ~inner:(G.inner [ G.section ~i:1 (); s ]) () in
      G.counts ~now:1_800_000_000. t = Some (2, 2) && G.counts ~now:1_800_000_000.5 t = Some (2, 2)
      && G.counts ~now:1_800_000_001. t = Some (1, 1));
   d_ "R56 enc-key-cert's certified key is compared with nothing" (one_bad (G.section ~i:2 ~ecert:(ec ~certified:(String.make 32 'z') ()) ()) = Some (2, 2));
   d_ "R56 enc-key-cert with arguments (ARGS): kept"
     (one_bad (G.section ~i:2 ~ecert:[ "enc-key-cert x y"; G.pem "ED25519 CERT" (G.enc_cert ()) ] ()) = Some (2, 2));
   d_ "R56 enc-key-cert as ED25519 KEY object, or twice: skipped"
     (one_bad (G.section ~i:2 ~ecert:[ "enc-key-cert"; G.pem "ED25519 KEY" (G.enc_cert ()) ] ()) = Some (1, 1)
     && one_bad (G.section ~i:2 ~ecert:(ec () @ ec ()) ()) = Some (1, 1));
   let ak ?typ ?exp_h ?include_key ?signer () = [ "auth-key"; G.pem "ED25519 CERT" (G.auth_cert ?typ ?exp_h ?include_key ?signer 2) ] in
   d_ "R54 auth-key of type 8, signed by another key, expired, without its key, with an argument: skipped"
     (List.for_all
        (fun a -> one_bad (G.section ~i:2 ~auth:a ()) = Some (1, 1))
        [ ak ~typ:8 (); ak ~signer:G.other_kp (); ak ~exp_h:100 (); ak ~include_key:false ();
          [ "auth-key x"; G.pem "ED25519 CERT" (G.auth_cert 2) ] ]);
   let with_scert c = G.build ~outer_of:(fun s -> G.outer ~scert:(G.pem "ED25519 CERT" c) s) () in
   d_ "R25 signing-key cert expired, of type 9, without its key, refused whole"
     (G.counts (with_scert (G.cert ~typ:8 ~exp_h:100 ~certified:G.signing_key G.blinded_kp)) = None
     && G.counts (with_scert (G.cert ~typ:9 ~certified:G.signing_key G.blinded_kp)) = None
     && G.counts (with_scert (G.cert ~typ:8 ~include_key:false ~certified:G.signing_key G.blinded_kp)) = None);
   d_ "R26 signing-key cert by another blinded key (good under its own): refused whole"
     (G.dec (G.build ~secret:(snd G.other_kp) ~outer_of:(fun s -> G.outer ~scert:(G.pem "ED25519 CERT" (G.cert ~typ:8 ~certified:G.signing_key G.other_kp)) s) ())
     = Error "signing key not certified by the blinded key");
   d_ "R26 a descriptor decoded for another service's blinded key: refused"
     (Result.is_error (G.dec ~blinded:(snd G.other_kp) good));
   d_ "R25 the cert's included key is the layers' secret (a descriptor encrypted under another key fails)"
     (G.counts (G.build ~secret:(snd G.other_kp) ()) = None);
   (* donna's S: S + L accepted, S with a top bit set refused *)
   let malleate sig64 =
     let s = Z.of_bits (String.sub sig64 32 32) in
     let b = Z.to_bits (Z.add s Tor.Crypto.Ed25519.order) in
     String.sub sig64 0 32 ^ String.sub (b ^ String.make 32 '\000') 0 32
   in
   d_ "R74 the descriptor signature with S + L (an HSDir can rewrite the unsigned line): accepted, as ed25519-donna"
     (let i = match Tor.Hs.find_sub good 0 (String.length good) "\nsignature " with Some i -> i + 11 | None -> 0 in
      let sg = Tor.Hs.c_b64_string (String.sub good i 86) |> Option.get in
      let t = String.sub good 0 i ^ G.b64np (malleate sg) ^ "\n" in
      String.length (G.b64np (malleate sg)) = 86 && G.counts t = Some (2, 2));
   d_ "R74 a cert with S + L: accepted; S with a top bit set: refused"
     (let c = G.auth_cert 2 in
      let n = String.length c in
      let m = String.sub c 0 (n - 64) ^ malleate (String.sub c (n - 64) 64) in
      let top = String.sub m 0 (n - 1) ^ String.make 1 (Char.chr (Char.code m.[n - 1] lor 0x80)) in
      one_bad (G.section ~i:2 ~auth:[ "auth-key"; G.pem "ED25519 CERT" m ] ()) = Some (2, 2)
      && one_bad (G.section ~i:2 ~auth:[ "auth-key"; G.pem "ED25519 CERT" top ] ()) = Some (1, 1));
   d_ "as test_validate_cert, on generated certs: wrong type, no included key refused; the right one valid"
     (let c = G.auth_cert 1 in
      let p = Tor.Certs.parse_ed in
      Tor.Certs.is_valid ~now:1_800_000_000 ~typ:9 (p c) = Ok ()
      && Result.is_error (Tor.Certs.is_valid ~now:1_800_000_000 ~typ:8 (p c))
      && Result.is_error (Tor.Certs.is_valid ~now:1_800_000_000 ~typ:9 (p (G.auth_cert ~include_key:false 1))));
   (* outer layer (R22-R30) *)
   let outer_with ?version ?lifetime ?rev ?pre ?mid ?super_kw ?(revv = 42L) () =
     G.build ~revv ~outer_of:(fun s -> G.outer ?version ?lifetime ?rev ?pre ?mid ?super_kw s) ()
   in
   let ok t = G.counts t = Some (2, 2) and bad t = G.counts t = None in
   f_ "the values of test_supported_version: 3 decodes, 42, 2 and 4 do not"
     (ok (outer_with ~version:"3" ()) && List.for_all (fun v -> bad (outer_with ~version:v ())) [ "42"; "2"; "4" ]);
   d_ "R23 version 03 and +3 accepted (strtoul); \"3 x\" refused (EQ(1))"
     (ok (outer_with ~version:"03" ()) && ok (outer_with ~version:"+3" ()) && bad (outer_with ~version:"3 x" ()));
   d_ "R24 lifetime 0, 720 and 71582789 (wraps to 0 mod 2^32 after *60) accepted; 721, -1, x refused"
     (List.for_all (fun l -> ok (outer_with ~lifetime:l ())) [ "0"; "720"; "71582789"; "4223385227" ]
     && List.for_all (fun l -> bad (outer_with ~lifetime:l ())) [ "721"; "-1"; "x"; "4294967296"; "4223385228" ]);
   d_ "R27 revision +42, 000000000000000000042 and -1 (2^64-1) accepted; 2^64 refused"
     (ok (outer_with ~rev:"+42" ()) && ok (outer_with ~rev:"000000000000000000042" ())
     && G.counts (outer_with ~rev:"-1" ~revv:(-1L) ()) = Some (2, 2)
     && bad (outer_with ~rev:"18446744073709551616" ~revv:0L ()));
   d_ "R19 descriptor-lifetime missing or twice refused; an unknown item with an object accepted"
     (bad (G.build ~outer_of:(fun s -> G.repl "descriptor-lifetime 180\n" "" (G.outer s)) ())
     && bad (outer_with ~pre:"descriptor-lifetime 180\n" ())
     && ok (outer_with ~mid:"unknown-thing a b\n-----BEGIN FOO-----\nAAAA\n-----END FOO-----\n" ()));
   d_ "R6/R8 a comment before hs-descriptor, 'opt descriptor-lifetime': accepted"
     (ok (G.build ~outer_of:(fun s -> "# c\n" ^ G.outer s) ()) && ok (G.build ~outer_of:(fun s -> G.repl "descriptor-lifetime" "opt descriptor-lifetime" (G.outer s)) ()));
   d_ "R9 an @ line refused; R14/R15 an unknown item's bad object refused"
     (bad (outer_with ~mid:"@foo\n" ()) && bad (outer_with ~mid:"x\n-----BEGIN A-----\nAAAA\n-----END B-----\n" ()));
   d_ "R25/R28 descriptor-signing-key-cert or superencrypted with an argument refused"
     (bad (G.build ~outer_of:(fun s -> G.repl "descriptor-signing-key-cert\n" "descriptor-signing-key-cert x\n" (G.outer s)) ())
     && bad (outer_with ~super_kw:"superencrypted x" ()));
   c_ "test_encrypted_data_len: 0 invalid, 49 valid" ((not (Tor.Hs.encrypted_length_ok 0)) && Tor.Hs.encrypted_length_ok 49);
   d_ "R31 a 48-byte blob is invalid" (not (Tor.Hs.encrypted_length_ok 48));
   d_ "R28 superencrypted blob of 48 bytes refused"
     (bad (G.sign (G.outer (String.make 48 'x'))));
   (* the signature line (R29), on the generated descriptor *)
   let body = match Tor.Hs.find_sub good 0 (String.length good) "signature " with Some i -> String.sub good 0 i | None -> "" in
   let sg = String.sub good (String.length body + 10) 86 in
   let with_sig line = body ^ line in
   d_ "R29 signature: 86 characters accepted; with '==' (88) or one more character (87) refused"
     (ok (with_sig ("signature " ^ sg ^ "\n")) && bad (with_sig ("signature " ^ sg ^ "==\n")) && bad (with_sig ("signature " ^ sg ^ "A\n")));
   d_ "R29 signature: '#' comment, trailing space, tab, CRLF accepted; \\v and an extra argument refused"
     (List.for_all (fun t -> ok (with_sig ("signature " ^ sg ^ t))) [ " #x\n"; " \n"; "\t\n"; "\r\n"; "\n# c\n\n" ]
     && List.for_all (fun t -> bad (with_sig ("signature " ^ sg ^ t))) [ "\011\n"; " extra\n" ]);
   d_ "R29 signature must be the last item: an item after it, an object after it, @ after it refused"
     (List.for_all (fun t -> bad (with_sig ("signature " ^ sg ^ "\n" ^ t))) [ "foo\n"; "-----BEGIN X-----\nAAAA\n-----END X-----\n"; "@foo\n" ]);
   d_ "R29 'signature\\t' and 'opt signature' are not the signed span: refused"
     (bad (with_sig ("signature\t" ^ sg ^ "\n")) && bad (with_sig ("opt signature " ^ sg ^ "\n")));
   d_ "R2 a NUL then junk after the signature: accepted (the body is a C string)"
     (ok (with_sig ("signature " ^ sg ^ "\n\000foo\n-----BEGIN")));
   d_ "R3 size cap: a body of max-1 bytes accepted, max refused (comments after the signature)"
     (let pad n = let k = n - String.length good - 2 in good ^ "#" ^ String.make k 'x' ^ "\n" in
      String.length (pad 50000) = 50000
      && G.counts (pad 49999) = Some (2, 2) && G.counts (pad 50000) = None
      && G.counts ~max_size:50001 (pad 50000) = Some (2, 2)
      && G.counts ~max_size:(String.length good) good = None
      && G.counts ~max_size:(String.length good + 1) good = Some (2, 2));
   d_ "R3 HSV3MaxDescriptorSize: absent 50000, clamped to [1, INT32_MAX]"
     (Tor.Hs.max_descriptor (cons 1e9) = 50000
     && Tor.Hs.max_descriptor (cons ~params:[ ("HSV3MaxDescriptorSize", 0) ] 1e9) = 1
     && Tor.Hs.max_descriptor (cons ~params:[ ("HSV3MaxDescriptorSize", 60000) ] 1e9) = 60000);
   d_ "R45/R67 cc_sendme_inc absent 31, clamped to [1, 254]; ExtendByEd25519ID absent off, 1 on"
     (Tor.Hs.sendme_inc (cons 1e9) = 31
     && Tor.Hs.sendme_inc (cons ~params:[ ("cc_sendme_inc", 300) ] 1e9) = 254
     && (not (Tor.Hs.extend_by_ed25519 (cons 1e9)))
     && Tor.Hs.extend_by_ed25519 (cons ~params:[ ("ExtendByEd25519ID", 1) ] 1e9));
   (* the descriptor fetch's framing (R1, R2, R3 on the wire:
      Client.Desc_reply, fed cell by cell) *)
   let reply ?(keep = 100) chunks =
     let st = Tor.Client.Desc_reply.create ~keep in
     let rec go = function
       | [] -> Tor.Client.Desc_reply.finish st
       | c :: rest -> ( match Tor.Client.Desc_reply.feed st c with Ok () -> go rest | Error e -> Error e)
     in
     go chunks
   in
   let bytes s = List.init (String.length s) (fun i -> String.make 1 s.[i]) in
   let h200 = "HTTP/1.0 200 OK\r\n" in
   d_ "R1 the head's CRLFCRLF split over one-byte cells; a 404 fails"
     (reply (bytes (h200 ^ "Server: x\r\n\r\nbody")) = Ok "body" && Result.is_error (reply [ "HTTP/1.0 404 Not found\r\n\r\nbody" ]));
   d_ "R1 a head of 49,999 bytes (CRLFCRLF included) accepted, 50,000 refused, 50,000 without CRLFCRLF refused"
     (let head n = h200 ^ "X: " ^ String.make (n - String.length h200 - 7) 'x' ^ "\r\n\r\n" in
      String.length (head 49999) = 49999
      && reply [ head 49999 ^ "b" ] = Ok "b"
      && Result.is_error (reply [ head 50000 ^ "b" ])
      && Result.is_error (reply [ String.make 25000 'x'; String.make 25000 'x' ]));
   d_ "R1 Content-Length: absent, cuts a longer body, a shorter body fails, malformed fails, trailing spaces and a leading space allowed, lower case ignored"
     (reply [ h200 ^ "\r\nbodyEXTRA" ] = Ok "bodyEXTRA"
     && reply [ h200 ^ "Content-Length: 4\r\n\r\nbodyEXTRA" ] = Ok "body"
     && Result.is_error (reply [ h200 ^ "Content-Length: 20\r\n\r\nbody" ])
     && Result.is_error (reply [ h200 ^ "Content-Length: x\r\n\r\nbody" ])
     && Result.is_error (reply [ h200 ^ "Content-Length: -1\r\n\r\nbody" ])
     && reply [ h200 ^ "Content-Length: 4   \r\n\r\nbodyEXTRA" ] = Ok "body"
     && reply [ h200 ^ "Content-Length:  4\r\n\r\nbodyEXTRA" ] = Ok "body"
     && reply [ h200 ^ "content-length: 2\r\n\r\nbody" ] = Ok "body");
   d_ "R2 the body ends at its first NUL; R3 keep-1 bytes kept, keep bytes without a NUL refused unless a Content-Length cuts them"
     (reply [ h200 ^ "\r\nab\000cd" ] = Ok "ab"
     && reply ~keep:10 [ h200 ^ "\r\n" ^ String.make 9 'a' ] = Ok (String.make 9 'a')
     && Result.is_error (reply ~keep:10 [ h200 ^ "\r\n" ^ String.make 10 'a' ])
     && Result.is_error (reply ~keep:10 [ h200 ^ "\r\n"; String.make 5 'a'; String.make 30 'a' ^ "\000" ])
     && reply ~keep:10 [ h200 ^ "Content-Length: 9\r\n\r\n" ^ String.make 30 'a' ] = Ok (String.make 9 'a')
     && reply ~keep:10 [ h200 ^ "\r\n" ^ String.make 5 'a' ^ "\000" ^ String.make 300 'b' ] = Ok (String.make 5 'a'));
   d_ "R1 at most 10 MiB received in all (MAX_DIRECTORY_OBJECT_SIZE, head and body): 10485760 bytes accepted, 10485761 refused, after a NUL or past a Content-Length too"
     (let mb = String.make (1 lsl 20) 'x' in
      let total = 10 * (1 lsl 20) in
      let after_nul extra =
        let h = h200 ^ "\r\n\000" in
        [ h ] @ List.init 9 (fun _ -> mb) @ [ String.make ((1 lsl 20) - String.length h + extra) 'x' ]
      in
      let after_cl extra =
        let h = h200 ^ "Content-Length: 4\r\n\r\nbody" in
        [ h ] @ List.init 9 (fun _ -> mb) @ [ String.make ((1 lsl 20) - String.length h + extra) 'x' ]
      in
      List.fold_left (fun a c -> a + String.length c) 0 (after_nul 0) = total
      && List.fold_left (fun a c -> a + String.length c) 0 (after_cl 1) = total + 1
      && reply (after_nul 0) = Ok "" && reply (after_nul 1) = Error "reply over 10 MiB"
      && reply (after_cl 0) = Ok "body" && reply (after_cl 1) = Error "reply over 10 MiB"
      && reply [ String.make total 'x' ^ "y" ] = Error "reply over 10 MiB");
   d_ "R1 status line as parse_http_response: no reason phrase, '200OK', leading whitespace, HTTP/1.00, 0200, 9999 digits of minor version accepted"
     (let ok_head h = reply [ h ^ "\r\n\r\nbody" ] = Ok "body" in
      ok_head "HTTP/1.0 200" && ok_head "HTTP/1.0 200\r\nContent-Type: x" && ok_head "HTTP/1.0 200OK" && ok_head " \t\r\nHTTP/1.0 200 OK"
      && ok_head "\011\012HTTP/1.1 200 OK" && ok_head "HTTP/1.00 200 OK" && ok_head "HTTP/1.1 0200 OK"
      && ok_head ("HTTP/1." ^ String.make 9998 '0' ^ "1 200"));
   d_ "R1 status line refused: HTTP/1.2, HTTP/2.0, two spaces, a sign, no code, 099, 600, 2000, minor over UINT_MAX, 10000 digits, a NUL before the code; 404 and 199 fail as codes"
     (let bad_head h = reply [ h ^ "\r\n\r\nbody" ] = Error "HTTP status line unparseable" in
      bad_head "HTTP/1.2 200 OK" && bad_head "HTTP/2.0 200 OK" && bad_head "HTTP/1.0  200 OK" && bad_head "HTTP/1.0 +200 OK"
      && bad_head "HTTP/1.0 OK" && bad_head "HTTP/1.0 099 OK" && bad_head "HTTP/1.0 600 OK" && bad_head "HTTP/1.4294967296 200"
      && bad_head ("HTTP/1." ^ String.make 9999 '0' ^ "1 200") && bad_head "HTTP/1.0 \0000200" && bad_head "http/1.0 200 OK"
      && bad_head "HTTP/1. 200" && bad_head "HTTP/1.0 2000"
      && reply [ "HTTP/1.0 404 Not found\r\n\r\nbody" ] = Error "HTTP status 404"
      && reply [ "HTTP/1.0 199 x\r\n\r\nbody" ] = Error "HTTP status 199"
      && reply [ "HTTP/1.0 4294967295 x\r\n\r\nbody" ] = Error "HTTP status line unparseable");
   (* the superencrypted layer (R33-R38) *)
   let mid ?head ?clients ?enc_kw ?otype ?tail ?(l1 = Fun.id) () =
     G.build ~middle_of:(fun b -> G.middle ?head ?clients ?enc_kw ?otype ?tail b) ~l1 ()
   in
   let eph = G.b64 (sha3 "eph") in
   d_ "R35 desc-auth-type not first, not x25519, missing: refused; with an extra argument: accepted"
     (bad (mid ~head:("desc-auth-ephemeral-key " ^ eph ^ "\ndesc-auth-type x25519\n") ())
     && bad (mid ~head:("desc-auth-type x448\ndesc-auth-ephemeral-key " ^ eph ^ "\n") ())
     && bad (mid ~head:("desc-auth-ephemeral-key " ^ eph ^ "\n") ())
     && ok (mid ~head:("desc-auth-type x25519 y\ndesc-auth-ephemeral-key " ^ eph ^ "\n") ()));
   d_ "R36 ephemeral key: 43 characters accepted; 42+'==', 44 letters, missing: refused"
     (let h k = "desc-auth-type x25519\ndesc-auth-ephemeral-key " ^ k ^ "\n" in
      ok (mid ~head:(h (G.b64np (sha3 "e"))) ())
      && bad (mid ~head:(h (String.sub eph 0 42 ^ "==")) ())
      && bad (mid ~head:(h (String.make 44 'A')) ())
      && bad (mid ~head:"desc-auth-type x25519\n" ()));
   d_ "R37 auth-client: none, two arguments, a 9-byte id: refused; one line: accepted"
     (bad (mid ~clients:[] ()) && bad (mid ~clients:[ "auth-client AAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAA" ] ())
     && bad (mid ~clients:[ "auth-client " ^ G.b64np (String.make 9 'x') ^ " AAAAAAAAAAAAAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAA" ] ())
     && ok (mid ~clients:[ List.hd G.auth_clients ] ()));
   f_ "test_build_authorized_client's values as an auth-client line (client_id EC19B7FF4D2DDA13, cookie B21222BE13F385F355BD07B2381F9F29) decodes"
     (ok (mid ~clients:[ "auth-client " ^ G.b64np (unhex "EC19B7FF4D2DDA13") ^ " " ^ G.b64np (String.make 16 '\001') ^ " "
                         ^ G.b64np (unhex "B21222BE13F385F355BD07B2381F9F29") ] ()));
   d_ "R38 encrypted with an argument, as another object type, missing: refused"
     (bad (mid ~enc_kw:"encrypted x" ()) && bad (mid ~otype:"FOO" ()) && bad (G.build ~middle_of:(fun _ -> G.middle "" |> G.repl "encrypted\n" "x\n") ()));
   d_ "R33 layer 1: a NUL then anything is cut there (accepted); NUL padding accepted; a leading NUL refused"
     (ok (mid ~l1:(fun s -> s ^ "\000junk\n@x") ()) && ok (mid ~l1:(fun s -> s ^ String.make 300 '\000') ())
     && bad (mid ~l1:(fun s -> "\000" ^ s) ()));
   (* the inner layer (R40-R50) *)
   let inner ?head ?sendme_inc l = G.with_sections ?head ?sendme_inc l in
   let auth_t t = G.dec t = Error Tor.Hs.need_client_auth in
   d_ "R39 inner layer empty (all NUL, or a leading NUL) or under another key: client authorization (C stores it, no other HSDir)"
     (auth_t (G.build ~l2:(fun _ -> String.make 40 '\000') ()) && auth_t (G.build ~l2:(fun s -> "\000" ^ s) ())
     && auth_t (G.build ~middle_of:(fun _ -> G.middle (G.encrypt ~secret:(snd G.other_kp) ~rev:(Tor.Hs.int8 42) ~constant:"hsdir-encrypted-data" ~salt:(String.make 16 's') G.default_inner)) ()));
   d_ "an undecryptable inner layer under a signing cert of another blinded key (an HSDir can forge one): a bad descriptor, not client authorization (C would stop at client authorization)"
     (G.dec
        (G.build ~secret:(snd G.other_kp)
           ~outer_of:(fun s -> G.outer ~scert:(G.pem "ED25519 CERT" (G.cert ~typ:8 ~certified:G.signing_key G.other_kp)) s)
           ~middle_of:(fun _ -> G.middle (String.make 100 'g')) ())
     = Error "signing key not certified by the blinded key");
   d_ "R20 inner layer of whitespace or comments, or without create2-formats: refused whole (not client auth)"
     (G.fails (G.build ~l2:(fun _ -> "  \n\n") ()) && G.fails (G.build ~l2:(fun _ -> "# x\n") ())
     && G.fails (G.build ~l2:(fun _ -> "single-onion-service\n") ()));
   d_ "R42 create2-formats: '1 2', '02', ' 2', '2 ', '1 \\t2', '2 #x' accepted; '2\\r', '2\\t', '2#x', '', '1', not first: refused"
     (List.for_all (fun h -> inner ~head:("create2-formats " ^ h ^ "\n") G.two = Some (2, 2)) [ "1 2"; "02"; " 2"; "2 "; "1 \t2"; "2 #x" ]
     && List.for_all (fun h -> inner ~head:("create2-formats" ^ h ^ "\n") G.two = None) [ " 2\r"; " 2\t"; " 2#x"; ""; " 1" ]
     && inner ~head:"single-onion-service\ncreate2-formats 2\n" G.two = None);
   d_ "R43 intro-auth-required ed25519 and ed25519xyz accepted; foo, twice refused"
     (inner ~head:"create2-formats 2\nintro-auth-required ed25519\n" G.two = Some (2, 2)
     && inner ~head:"create2-formats 2\nintro-auth-required ed25519xyz\n" G.two = Some (2, 2)
     && inner ~head:"create2-formats 2\nintro-auth-required foo ed25519\n" G.two = None
     && inner ~head:"create2-formats 2\nintro-auth-required ed25519\nintro-auth-required ed25519\n" G.two = None);
   d_ "R44 single-onion-service once (with arguments) accepted and flagged; twice, even inside a section, refused"
     ((match G.dec (G.build ~inner:(G.inner ~head:"create2-formats 2\nsingle-onion-service a\n" G.two) ()) with
      | Ok (d, _) -> d.single_onion
      | Error _ -> false)
     && inner ~head:"create2-formats 2\nsingle-onion-service\n" [ G.section ~i:1 ~extra:[ "single-onion-service" ] (); G.section ~i:2 () ] = None);
   c_ "test_validate_sendme: with 31, 30 and 32 valid, 29 and 33 not; with 254, 255 and 253 valid, 252 not; with 1, 0 not"
     (let v c x = Tor.Hs.sendme_inc_ok ~cc_sendme_inc:c x in
      v 31 30 && v 31 32 && (not (v 31 29)) && (not (v 31 33)) && v 254 255 && v 254 253 && (not (v 254 252)) && not (v 1 0));
   d_ "R45 flow-control '1-2 31' accepted; 33, 256, one argument refused; 255 with cc_sendme_inc 254 accepted"
     (inner ~head:"create2-formats 2\nflow-control 1-2 31\n" G.two = Some (2, 2)
     && inner ~head:"create2-formats 2\nflow-control 1-2 33\n" G.two = None
     && inner ~head:"create2-formats 2\nflow-control 1-2 256\n" G.two = None
     && inner ~head:"create2-formats 2\nflow-control 1-2\n" G.two = None
     && inner ~sendme_inc:254 ~head:"create2-formats 2\nflow-control x 255\n" G.two = Some (2, 2));
   let pw = "pow-params v1 " ^ G.b64 (String.make 32 's') ^ " 0 2027-01-01T00:00:00\n" in
   f_ "pow-params 'v1 a a' (test_hs_descriptor.c's line) refused" (inner ~head:("create2-formats 2\npow-params v1 a a\n") G.two = None);
   d_ "R46 pow-params v1 (padded seed) accepted and flagged; other types skipped; v1 twice, a 31-byte seed, a bad date refused; 31 Feb and second 60 accepted"
     ((match G.dec (G.build ~inner:(G.inner ~head:("create2-formats 2\n" ^ pw) G.two) ()) with Ok (d, _) -> d.pow <> None | Error _ -> false)
     && (match G.dec (G.build ~inner:(G.inner ~head:"create2-formats 2\npow-params v2 x\n" G.two) ()) with Ok (d, _) -> d.pow = None | Error _ -> false)
     && inner ~head:("create2-formats 2\n" ^ pw ^ pw) G.two = None
     && inner ~head:("create2-formats 2\n" ^ G.repl (G.b64 (String.make 32 's')) (G.b64 (String.make 31 's')) pw) G.two = None
     && List.for_all (fun d -> inner ~head:("create2-formats 2\n" ^ G.repl "2027-01-01T00:00:00" d pw) G.two = None)
          [ "2027-01-01 00:00:00"; "2027-13-01T00:00:00"; "2027-01-01T00:00:00Z"; "1969-01-01T00:00:00"; "2027-01-01T24:00:00" ]
     && List.for_all (fun d -> inner ~head:("create2-formats 2\n" ^ G.repl "2027-01-01T00:00:00" d pw) G.two = Some (2, 2))
          [ "2027-02-31T00:00:00"; "2027-1-1T0:0:60" ]);
   d_ "pow-params v1 kept: the seed (padded or not), the suggested effort (to 2^32 - 1), the expiration as timegm gives it"
     (List.for_all
        (fun (seed64, effort, date, expiration) ->
          match G.dec (G.build ~inner:(G.inner ~head:(Printf.sprintf "create2-formats 2\npow-params v1 %s %s %s\n" seed64 effort date) G.two) ()) with
          | Ok (d, _) -> d.pow = Some { Tor.Hs_pow.seed = String.make 32 's'; suggested_effort = int_of_string effort; expiration }
          | Error _ -> false)
        [ (G.b64 (String.make 32 's'), "0", "2027-01-01T00:00:00", 1798761600.);
          (G.b64np (String.make 32 's'), "4294967295", "2027-02-31T23:59:60", 1804118400.);
          (G.b64np (String.make 32 's'), "614", "2024-04-11T05:15:37", 1712812537.) ]);
   (* the HSDir line on the console: what the parameters say, in our words
      and numbers; the descriptor's own text (its seed, other arguments,
      other types' lines) never *)
   let note head =
     match G.dec (G.build ~inner:(G.inner ~head:("create2-formats 2\n" ^ head) G.two) ()) with
     | Ok (d, _) -> Some (Tor.Client.pow_params_note d.pow)
     | Error _ -> None
   in
   let evil = "<b>EVIL\027[31m" in
   let seed = G.b64 "EVIL seed text, 32 bytes long ;)" in
   let contains s w = Tor.Hs.find_sub s 0 (String.length s) w <> None in
   let no_text = function Some n -> not (List.exists (contains n) [ "EVIL"; "<"; "\027"; seed ]) | None -> false in
   d_ "the HSDir line says pow-params v1 (suggested effort, seed expiry UTC) or no pow-params, never the descriptor's text"
     (let v1 = note (Printf.sprintf "pow-params v2 %s\npow-params v1 %s 4294967295 2027-02-31T23:59:60 %s\n" evil seed evil) in
      let far = note (Printf.sprintf "pow-params v1 %s 64 99999-01-01T00:00:00\n" seed) in
      let none = note (Printf.sprintf "pow-params v2 %s\n" evil) in
      let plain = note "" in
      v1 = Some "pow-params v1: suggested effort 4294967295, seed expires 2027-03-04 00:00:00 UTC"
      && far = Some "pow-params v1: suggested effort 64, seed expires after 9999-12-31 23:59:59 UTC"
      && none = Some "no pow-params" && plain = Some "no pow-params"
      && List.for_all no_text [ v1; far; none; plain ]);
   d_ "R40 a bad object inside a section fails the whole descriptor (first pass), not one section"
     (inner [ G.section ~i:1 (); G.section ~i:2 ~extra:[ "foo"; "-----BEGIN X-----"; "AA!A"; "-----END X-----" ] () ] = None);
   d_ "R47 an indented or tab-separated introduction-point is no separator: the section before it is skipped"
     (inner [ G.section ~i:1 (); " " ^ G.section ~i:2 () ] = Some (0, 0)
     && inner [ G.section ~i:1 (); G.repl "introduction-point " "introduction-point\t" (G.section ~i:2 ()) ] = Some (0, 0));
   d_ "R50 21 sections of which one fails: 20 decoded, accepted; 21 decoded: refused"
     (inner (List.init 20 (fun i -> G.section ~i ()) @ [ G.section ~i:21 ~ecert:[] () ]) = Some (20, 20)
     && inner (List.init 21 (fun i -> G.section ~i ())) = None);
   d_ "R50 unusable introduction points count toward the 20 (21 decoded, one without IPv4): refused"
     (inner (List.init 20 (fun i -> G.section ~i ()) @ [ G.section ~i:21 ~lspecs:(G.lspec [ G.rsa 'r' ]) () ]) = None);
   d_ "R48 zero introduction points: accepted (the client then fails without another HSDir)" (inner [] = Some (0, 0));
   (* the introduction-point section (R51-R61) *)
   d_ "R52 introduction-point with two arguments or an object: skipped"
     (one_bad (G.section ~i:2 ~ip_line:("introduction-point " ^ G.b64np (G.lspec [ G.v4 (); G.rsa 'r' ]) ^ " x") ()) = Some (1, 1)
     && one_bad (G.section ~i:2 ~ip_line:("introduction-point " ^ G.b64np (G.lspec [ G.v4 (); G.rsa 'r' ]) ^ "\n-----BEGIN X-----\nAAAA\n-----END X-----") ()) = Some (1, 1));
   d_ "R51 sections in any order after introduction-point, unknown items ignored, objects after onion-key and enc-key allowed"
     (one_bad
        (String.concat "\n"
           [ "introduction-point " ^ G.b64np (G.lspec [ G.v4 (); G.rsa 'r' ]); "enc-key-cert"; G.pem "ED25519 CERT" (G.enc_cert ());
             "whatever 1 2"; "auth-key"; G.pem "ED25519 CERT" (G.auth_cert 2); "enc-key ntor " ^ G.b64 (G.enc_k 2);
             "-----BEGIN FOO-----"; "AAAA"; "-----END FOO-----"; "onion-key ntor " ^ G.b64np (G.onion_k 2); "" ])
     = Some (2, 2));
   (* legacy keys (R57, R58) *)
   let rsa_priv bits = Mirage_crypto_pk.Rsa.generate ~bits () in
   let rsa_der (k : Mirage_crypto_pk.Rsa.priv) =
     let pub = Mirage_crypto_pk.Rsa.pub_of_priv k in
     (Tor.Crypto.Rsa.of_pub pub).der
   in
   let crosscert ?(ed = G.signing_key) ?(exp_h = G.exp_h) k =
     let signed = ed ^ Tor.Wire.be32 exp_h in
     let sg = Mirage_crypto_pk.Rsa.PKCS1.sig_encode ~key:k (Tor.Crypto.sha256 (Tor.Certs.crosscert_prefix ^ signed)) in
     signed ^ Tor.Wire.be8 (String.length sg) ^ sg
   in
   let k1024 = rsa_priv 1024 in
   let legacy ?(k = k1024) ?(der = rsa_der k) ?cc () =
     [ "legacy-key"; G.pem "RSA PUBLIC KEY" der; "legacy-key-cert"; G.pem "CROSSCERT" (Option.value cc ~default:(crosscert k)) ]
   in
   d_ "R57 a legacy key with a good cross-certificate: kept" (one_bad (G.section ~i:2 ~extra:(legacy ()) ()) = Some (2, 2));
   d_ "R57 legacy key 2048 bits, cross-cert for another ed key, expired 54 h + 1 h ago, no legacy-key-cert: skipped"
     (let k2048 = rsa_priv 2048 in
      List.for_all
        (fun ex -> one_bad (G.section ~i:2 ~extra:ex ()) = Some (1, 1))
        [ legacy ~k:k2048 ();
          legacy ~cc:(crosscert ~ed:(String.make 32 'q') k1024) ();
          legacy ~cc:(crosscert ~exp_h:((1_800_000_000 / 3600) - 55) k1024) ();
          [ "legacy-key"; G.pem "RSA PUBLIC KEY" (rsa_der k1024) ] ]);
   d_ "R57 a cross-cert expired 53 h ago is still within C's 54 h: kept"
     (one_bad (G.section ~i:2 ~extra:(legacy ~cc:(crosscert ~exp_h:((1_800_000_000 / 3600) - 53) k1024) ()) ()) = Some (2, 2));
   d_ "R17 legacy-key whose object does not parse as RSA: refused whole (first pass)"
     (inner [ G.section ~i:1 (); G.section ~i:2 ~extra:[ "legacy-key"; G.pem "RSA PUBLIC KEY" "\001\002\003" ] () ] = None);
   d_ "R17 RSA DER read leniently (trailing bytes, long-form lengths): kept"
     (let der = rsa_der k1024 in
      one_bad (G.section ~i:2 ~extra:(legacy ~der:(der ^ "\000\000junk") ()) ()) = Some (2, 2));
   d_ "R58 legacy-key-cert twice, or without an object: skipped"
     (one_bad (G.section ~i:2 ~extra:(legacy () @ [ "legacy-key-cert"; G.pem "CROSSCERT" (crosscert k1024) ]) ()) = Some (1, 1)
     && one_bad (G.section ~i:2 ~extra:[ "legacy-key-cert" ] ()) = Some (1, 1));
   (* link specifiers (R52, R62-R67) *)
   let ls l = G.section ~i:2 ~lspecs:l () in
   let first_ip l = match G.dec (G.build ~inner:(G.inner [ ls l ]) ()) with
     | Ok ({ intro_points = [ ip ]; _ }, 1) -> Some (Ipaddr.V4.to_string ip.ip, ip.port, ip.rsa_id, ip.ed_id)
     | Ok (_, n) -> if n = 1 then None else Some ("decoded " ^ string_of_int n, 0, "", None)
     | Error _ -> Some ("error", 0, "", None)
   in
   d_ "R64 the FIRST IPv4 wins, the LAST legacy ID and ed25519 ID, IPv6 and unknown types ignored"
     (first_ip (G.lspec [ G.v4 ~a:"\001\002\003\004" (); G.rsa 'a'; G.v4 ~a:"\005\006\007\008" (); G.rsa 'b'; G.ed 'x'; G.ed 'y'; G.v6; "\009\003abc" ])
     = Some ("1.2.3.4", 9001, String.make 20 'b', Some (String.make 32 'y')));
   d_ "R64 an all-zero ed25519 ID counts as none"
     (first_ip (G.lspec [ G.v4 (); G.rsa 'a'; "\003\032" ^ String.make 32 '\000' ]) = Some ("198.51.100.7", 9001, String.make 20 'a', None));
   d_ "R62-R66 decoded but never used: no IPv4, IPv6 only, no legacy ID, no specifier, address 0, port 0, 10/8, 127/8, 100.64/10, 169.254/16, 172.16/12, 192.168/16, 224/8"
     (List.for_all
        (fun l -> first_ip l = None)
        [ G.lspec [ G.rsa 'r' ]; G.lspec [ G.v6; G.rsa 'r' ]; G.lspec [ G.v4 () ]; G.lspec [];
          G.lspec [ G.v4 ~a:"\000\000\000\000" (); G.rsa 'r' ]; G.lspec [ G.v4 ~port:0 (); G.rsa 'r' ];
          G.lspec [ G.v4 ~a:"\010\001\001\001" (); G.rsa 'r' ]; G.lspec [ G.v4 ~a:"\127\000\000\001" (); G.rsa 'r' ];
          G.lspec [ G.v4 ~a:"\100\100\000\001" (); G.rsa 'r' ]; G.lspec [ G.v4 ~a:"\169\254\001\001" (); G.rsa 'r' ];
          G.lspec [ G.v4 ~a:"\172\031\000\001" (); G.rsa 'r' ]; G.lspec [ G.v4 ~a:"\192\168\001\001" (); G.rsa 'r' ];
          G.lspec [ G.v4 ~a:"\224\000\000\001" (); G.rsa 'r' ] ]);
   d_ "R66 100.128.0.1, 172.32.0.1, 225.0.0.1 are usable (only 224/8 is multicast to C)"
     (List.for_all
        (fun a -> match first_ip (G.lspec [ G.v4 ~a (); G.rsa 'r' ]) with Some (_, 9001, _, _) -> true | _ -> false)
        [ "\100\128\000\001"; "\172\032\000\001"; "\225\000\000\001" ]);
   d_ "R62 an all-zero ntor onion key: decoded, never used"
     (G.with_sections [ G.section ~i:1 (); G.section ~i:2 ~onion:[ "onion-key ntor " ^ G.b64np (String.make 32 '\000') ] () ] = Some (1, 2));
   d_ "R52 known types of the wrong length, trailing bytes, a truncated list, a lone sextet: skipped at decode"
     (List.for_all
        (fun l -> G.with_sections [ G.section ~i:1 (); G.section ~i:2 ~ip_line:("introduction-point " ^ l) () ] = Some (1, 1))
        [ G.b64np (G.lspec [ "\000\007" ^ String.make 7 'a'; G.rsa 'r' ]); G.b64np (G.lspec [ G.v4 (); "\002\021" ^ String.make 21 'r' ]);
          G.b64np (G.lspec [ G.v4 (); G.rsa 'r' ] ^ "x"); G.b64np "\002\000\006"; "AAAAA" ]);
   d_ "R52 base64 '=' inside the argument ends the data (C base64): decoded"
     (let l = G.lspec [ G.v4 (); G.rsa 'r' ] in
      G.with_sections [ G.section ~i:1 (); G.section ~i:2 ~ip_line:("introduction-point " ^ G.b64 l ^ "=AAAA") () ] = Some (2, 2));
   d_ "R67 the specifiers sent to the intro point: IPv4, legacy ID, then ed25519 only when ExtendByEd25519ID=1"
     (Tor.Hs.lspecs_of ~ip:(Ipaddr.V4.of_string_exn "1.2.3.4") ~port:9001 ~rsa_id:(String.make 20 'r') ~ed_id:None
     = G.lspec [ G.v4 ~a:"\001\002\003\004" (); G.rsa 'r' ]
     && Tor.Hs.lspecs_of ~ip:(Ipaddr.V4.of_string_exn "1.2.3.4") ~port:9001 ~rsa_id:(String.make 20 'r') ~ed_id:(Some (String.make 32 'e'))
        = G.lspec [ G.v4 ~a:"\001\002\003\004" (); G.rsa 'r'; G.ed 'e' ]);
   (* C's fixtures: test_decode_invalid_intro_point's pieces (X4), each
      refused by C (decode_introduction_point returns NULL) *)
   let x4_ip = "introduction-point AQIUMDI5OUYyNjhGQ0E5RDU1Q0QxNTc=" in
   let x4_auth = "auth-key\n" ^ G.pem "ED25519 CERT" (b64 auth_key_b64) in
   let x4_enc = "enc-key ntor bpZKLsuhxP6woDQ3yVyjm5gUKSk7RjfAijT2qrzbQk0=" in
   let x4_ecert = "enc-key-cert\n" ^ G.pem "ED25519 CERT" (b64 enc_cert_b64) in
   let fx_key = unhex "f7fc11385e88c613f3766d6ff08274bdaf6aa5ae4c9d1b2b8228819ac98c7785" in
   let x4 lines = match Tor.Hs.decode_intro_point ~now:1.8e9 ~signing_key:fx_key (String.concat "\n" lines) with _ -> false | exception _ -> true in
   c_ "test_decode_invalid_intro_point: junk refused" (x4 [ "this is not a descriptor" ]);
   c_ "test_decode_invalid_intro_point: bad link specifiers refused" (x4 [ "introduction-point blah"; x4_auth; x4_enc; x4_ecert ]);
   c_ "test_decode_invalid_intro_point: auth-key as UNICORN CERT refused"
     (x4 [ x4_ip; "auth-key\n-----BEGIN UNICORN CERT-----\nMIGJAoGBAO4bATcW8kW4h6RQQAKEgg+aXCpF4JwbcO6vGZtzXTDB+HdPVQzwqkbh\nXzFM6VGArhYw4m31wcP1Z7IwULir7UMnAFd7Zi62aYfU6l+Y1yAoZ1wzu1XBaAMK\nejpwQinW9nzJn7c2f69fVke3pkhxpNdUZ+vplSA/l9iY+y+v+415AgMBAAE=\n-----END UNICORN CERT-----"; x4_enc; x4_ecert ]);
   c_ "test_decode_invalid_intro_point: enc-key unicorn, 'enc-key ntor', 'enc-key ntor blah===', 'legacy-key blah===' refused"
     (x4 [ x4_ip; x4_auth; "enc-key unicorn bpZKLsuhxP6woDQ3yVyjm5gUKSk7RjfAijT2qrzbQk0="; x4_ecert ]
     && x4 [ x4_ip; x4_auth; "enc-key ntor"; x4_ecert ] && x4 [ x4_ip; x4_auth; "enc-key ntor blah==="; x4_ecert ]
     && x4 [ x4_ip; x4_auth; "legacy-key blah==="; x4_ecert ]);
   f_ "X4's pieces with an onion-key are still refused: its auth-key and enc-key-cert have different signers"
     (x4 [ x4_ip; "onion-key ntor " ^ G.b64np (String.make 32 'a'); x4_auth; x4_enc; x4_ecert ]);
   f_ "X4's auth-key alone is good under f7fc..., its enc-key-cert under 4539... (each cert verified as C does)"
     (let ca = Tor.Certs.parse_ed (b64 auth_key_b64) and ce = Tor.Certs.parse_ed (b64 enc_cert_b64) in
      Tor.Certs.is_valid ~now:1_800_000_000 ~typ:9 ca = Ok () && Tor.Certs.checksig ~now:None ~key:fx_key ca = Ok ()
      && Tor.Certs.is_valid ~now:1_800_000_000 ~typ:11 ce = Ok () && Result.is_error (Tor.Certs.checksig ~now:None ~key:fx_key ce));
   (* test_decode_plaintext's template (X3): each instance PLAINTEXT_ERROR *)
   let x3 v l r o =
     Printf.sprintf
       "hs-descriptor %s\ndescriptor-lifetime %s\ndescriptor-signing-key-cert\n-----BEGIN ED25519 CERT-----\nAQgABjvPAQaG3g+dc6oV/oJV4ODAtkvx56uBnPtBT9mYVuHVOhn7AQAgBABUg3mQ\nmyBr4bu5LCr53wUEbW2EXui01CbUgU7pfo9LvJG3AcXRojj6HlfsUs9BkzYzYdjF\nA69Apikgu0ewHYkFFASt7Il+gB3w6J8YstQJZT7dtbtl+doM7ug8B68Qdg8=\n-----END ED25519 CERT-----\nrevision-counter %s\nencrypted\n-----BEGIN %s-----\nUNICORN\n-----END MESSAGE-----\nsignature m20WJH5agqvwhq7QeuEZ1mYyPWQDO+eJOZUjLhAiKu8DbL17DsDfJE6kXbWyHimbNj2we0enV3cCOOAsmPOaAw\n"
       v l r o
   in
   let pe t = Result.is_error (Tor.Hs.parse_outer ~now:1470697199. ~blinded:(unhex "548379909b206be1bbb92c2af9df05046d6d845ee8b4d426d4814ee97e8f4bbc") t) in
   c_ "test_decode_plaintext: version unicorn, 'hs-descriptor 3' alone, 63999 bytes, lifetime unicorn and 7181615, object unicorn, revision unicorn: all refused"
     (pe (x3 "unicorn" "180" "42" "MESSAGE") && pe "hs-descriptor 3\n" && pe (String.make 63999 'a')
     && pe (x3 "3" "unicorn" "42" "MESSAGE") && pe (x3 "3" "7181615" "42" "MESSAGE") && pe (x3 "3" "180" "42" "unicorn")
     && pe (x3 "3" "180" "unicorn" "MESSAGE"));
   c_ "test_hs_descriptor.c: hs_desc_decode_descriptor(\"hladfjlkjadf\") refused"
     (Result.is_error (G.dec "hladfjlkjadf"));
   c_ "desc_sig_is_valid(\"JUNK\") is 0" (Tor.Hs.signature_of_b64 "JUNK" = None);
   (* HS_DESC_BAD_SIG fixed, its unsigned tail edited (X2b-X2o): what C's
      rules give for each *)
   let tail_edit f = match Tor.Netdoc.find_after fixed ~from:0 "\nsignature " with
     | Some i -> let sg = String.sub fixed i 86 in String.sub fixed 0 i ^ f sg
     | None -> ""
   in
   let po t = Result.is_ok (Tor.Hs.parse_outer ~now:1502661599. ~blinded t) in
   d_ "X2: HS_DESC_BAD_SIG fixed, as a whole, accepted at 1502661599" (po fixed);
   d_ "X2b-d, g-i, o: '==' padded, one character more, an item after, @ after, an extra argument, an object after, \\v: refused"
     (List.for_all (fun f -> not (po (tail_edit f)))
        [ (fun s -> s ^ "==\n"); (fun s -> s ^ "A\n"); (fun s -> s ^ "\nfoo\n"); (fun s -> s ^ "\n@foo\n"); (fun s -> s ^ " extra\n");
          (fun s -> s ^ "\n-----BEGIN X-----\nAAAA\n-----END X-----\n"); (fun s -> s ^ "\011\n") ]);
   d_ "X2e, f, j-n: a comment after, blank lines, a NUL then junk, CRLF, ' #x', a tab, a space: accepted"
     (List.for_all (fun f -> po (tail_edit f))
        [ (fun s -> s ^ "\n# x\n"); (fun s -> s ^ "\n\n  \n"); (fun s -> s ^ "\n\000foo\n"); (fun s -> s ^ "\r\n"); (fun s -> s ^ " #x\n");
          (fun s -> s ^ "\t\n"); (fun s -> s ^ " \n") ]);
   d_ "X6: HS_DESC_BAD_SIG fixed padded to 49999 bytes accepted, to 50000 refused"
     (let pad n = fixed ^ "#" ^ String.make (n - String.length fixed - 2) 'x' ^ "\n" in
      po (pad 49999) && not (po (pad 50000)));
   (* no exception and bounded work on hostile input *)
   let total = ref 0 and raised = ref 0 in
   let probe f = incr total; match f () with _ -> () | exception e -> incr raised; print_endline ("raised: " ^ Printexc.to_string e) in
   let l2 = G.default_inner in
   for i = 0 to 400 do
     let cut s = String.sub s 0 (i * String.length s / 400) in
     let flip s = let k = (i * 7919) mod max 1 (String.length s) in String.mapi (fun j c -> if j = k then Char.chr (Char.code c lxor (1 lsl (i mod 8))) else c) s in
     probe (fun () -> G.dec (cut good));
     probe (fun () -> G.dec (flip good));
     probe (fun () -> G.dec (G.build ~l2:(fun _ -> cut l2) ()));
     probe (fun () -> G.dec (G.build ~l2:(fun _ -> flip l2) ()));
     probe (fun () -> G.dec (G.build ~l1:(fun s -> cut s) ()));
     probe (fun () -> Tor.Hs.parse_inner ~now:G.now ~signing_key:G.signing_key (flip l2));
     probe (fun () -> Tor.Hs.parse_outer ~now:G.now ~blinded:G.blinded (flip (cut good)))
   done;
   d_ (Printf.sprintf "no exception from %d truncated or bit-flipped descriptors and layers" !total) (!raised = 0 && !total = 2807);
   let timed name text =
     let t0 = Unix.gettimeofday () in
     let r = G.dec ~max_size:(1 lsl 24) text in
     let dt = Unix.gettimeofday () -. t0 in
     d_ (Printf.sprintf "%s (%d bytes): refused in %.2f s, no exception" name (String.length text) dt) (Result.is_error r && dt < 5.)
   in
   let mb = 4 * 1024 * 1024 in
   timed "4 MB of newlines" (String.make mb '\n');
   timed "4 MB of one line of spaces" ("hs-descriptor" ^ String.make mb ' ');
   timed "4 MB of '#' comments" (String.concat "" (List.init (mb / 4) (fun _ -> "#x\n")));
   timed "4 MB of BEGIN lines without END" (String.concat "" (List.init (mb / 20) (fun _ -> "a\n-----BEGIN X-----\n")));
   timed "4 MB of lines of 500 arguments" (String.concat "" (List.init (mb / 1003) (fun _ -> "flow-control" ^ String.concat "" (List.init 495 (fun _ -> " a")) ^ "\n")));
   timed "4 MB of signature-like lines" (String.concat "" (List.init (mb / 12) (fun _ -> "\nsignature ")));
   timed "4 MB of objects" (String.concat "" (List.init (mb / 40) (fun _ -> "x\n-----BEGIN A-----\nAAAA\n-----END A-----\n")));
   (* the inner layer has no cap of its own (the outer one bounds it) *)
   let timed_inner name text want =
     let t0 = Unix.gettimeofday () in
     let r = Tor.Hs.parse_inner ~now:G.now ~signing_key:G.signing_key text in
     let dt = Unix.gettimeofday () -. t0 in
     d_ (Printf.sprintf "inner layer, %s (%d bytes): %.2f s, no exception" name (String.length text) dt)
       (want (Result.map (fun (d : Tor.Hs.descriptor) -> List.length d.intro_points) r) && dt < 10.)
   in
   timed_inner "4 MB of empty sections" ("create2-formats 2" ^ String.concat "" (List.init (mb / 20) (fun _ -> "\nintroduction-point ")))
     (( = ) (Ok 0));
   timed_inner "4 MB of pow-params lines of 500 arguments"
     ("create2-formats 2\n" ^ String.concat "" (List.init (mb / 1010) (fun _ -> "pow-params v2" ^ String.concat "" (List.init 498 (fun _ -> " a")) ^ "\n")))
     (( = ) (Ok 0));
   let failing = G.section ~i:3 ~ecert:[ "enc-key-cert"; G.pem "ED25519 CERT" (G.enc_cert ~signer:G.other_kp ()) ] () in
   timed_inner "1 MB of sections that fail at their last cert" (G.inner (List.init (1048576 / String.length failing) (fun _ -> failing)))
     (( = ) (Ok 0)));
  if !failures > 0 then (Printf.printf "%d FAILED\n" !failures; exit 1) else print_endline "all passed"
