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
          f_ (Printf.sprintf "%s cert: good at its valid_until" name) (Tor.Certs.check_ed ~now:until ~key c = Ok ());
          f_ (Printf.sprintf "%s cert: expired one second later" name)
            (Tor.Certs.check_ed ~now:(until +. 1.) ~key c = Error "ed cert expired");
          f_ (Printf.sprintf "%s cert: another key refused" name)
            (Tor.Certs.check_ed ~now:(until -. 3600.) ~key:(unhex certified) c = Error "ed cert: bad signature"))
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
     token table: GE(2) arguments, the last ntor onion-key, one enc-key *)
  (let signing_key = unhex "f7fc11385e88c613f3766d6ff08274bdaf6aa5ae4c9d1b2b8228819ac98c7785" in
   let lspecs =
     Tor.Hs.lspecs_of ~ip:(Ipaddr.V4.of_string_exn "192.0.2.1") ~port:9001 ~rsa_id:(String.make 20 'i') ~ed_id:None
   in
   let k1 = Tor.Wire.b64_encode_nopad (String.make 32 'a') and k2 = Tor.Wire.b64_encode_nopad (String.make 32 'b') in
   let enc = "bpZKLsuhxP6woDQ3yVyjm5gUKSk7RjfAijT2qrzbQk0=" in
   let pem b = "-----BEGIN ED25519 CERT-----\n" ^ b ^ "\n-----END ED25519 CERT-----" in
   let section onion enc_lines =
     String.concat "\n"
       ([ "introduction-point " ^ Tor.Wire.b64_encode_nopad lspecs ]
       @ onion
       @ [ "auth-key"; pem auth_key_b64 ]
       @ enc_lines
       @ [ "enc-key-cert"; pem enc_cert_b64; "" ])
   in
   let ips text =
     match Tor.Hs.parse_inner ~now:1.8e9 ~signing_key text with
     | Ok d -> List.map (fun (ip : Tor.Hs.intro_point) -> ip.onion_key) d.intro_points
     | Error _ -> [ "error" ]
   in
   let ok1 = [ "onion-key ntor " ^ k1 ] and enc1 = [ "enc-key ntor " ^ enc ] in
   d_ "intro point: the C fixture's auth-key and enc-key, onion-key ntor"
     (match Tor.Hs.parse_inner ~now:1.8e9 ~signing_key (section ok1 enc1) with
     | Ok { Tor.Hs.intro_points = [ ip ]; _ } ->
         ip.onion_key = String.make 32 'a' && ip.enc_key = b64 enc
         && ip.auth_key = unhex "05bc96d6193085a9cab7f213f6f82328bc08dc9b0b062ce800e4ed77c16b1b05"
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
     (ips
        (String.concat "\n"
           [ "introduction-point " ^ Tor.Wire.b64_encode_nopad lspecs; "onion-key ntor " ^ k1; "auth-key";
             pem (Tor.Wire.b64_encode_nopad (b64 auth_key_b64 ^ "\000")); "enc-key ntor " ^ enc; "" ])
     = []));
  (* the descriptor cache: never a lower revision for the same period
     (hs_cache.c cache_store_as_client), an equal one is fine; a refetch
     after a failure tries each HSDir once *)
  (let tbl = Hashtbl.create 3 and calls = ref 0 in
   let desc rev = { Tor.Hs.intro_points = []; single_onion = false; pow = false; revision = rev } in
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
        { Tor.Client.hd_tp = tp; hd_desc = desc 101L; hd_blinded = "blinded"; hd_at = 6000.; hd_failed = false };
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
   d_ "cache: revisions compare unsigned"
     (Tor.Client.hs_revision_ok ~floor:(Some Int64.min_int) 1L = false
     && Tor.Client.hs_revision_ok ~floor:(Some 1L) Int64.min_int
     && Tor.Client.hs_revision_ok ~floor:(Some 7L) 7L
     && Tor.Client.hs_revision_ok ~floor:None 0L));
  if !failures > 0 then (Printf.printf "%d FAILED\n" !failures; exit 1) else print_endline "all passed"
