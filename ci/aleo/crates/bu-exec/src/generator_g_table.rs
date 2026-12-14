












use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;



#[derive(Clone, Copy, Debug)]
pub struct GeneratorGPoint {
    pub x: [u64; 4],
    pub y: [u64; 4],
}

impl GeneratorGPoint {

    pub const fn x_fr(&self) -> Fr {
        Fr::from_mont_limbs(self.x)
    }


    pub const fn y_fr(&self) -> Fr {
        Fr::from_mont_limbs(self.y)
    }


    pub fn point(&self) -> EdwardsBls12Point {
        EdwardsBls12Point::from_affine_coords(self.x_fr(), self.y_fr())
    }
}

pub const GENERATOR_G: [GeneratorGPoint; 251] = [
    GeneratorGPoint {
        x: [
            0x3fe2a0af33ac1b52,
            0x028939946bfa31f3,
            0x1d65dfa053616662,
            0x120f836f8253d8c2,
        ],
        y: [
            0xe824937af1cbef27,
            0x8b98045b63a9531e,
            0xc1ca47ef204e5d8f,
            0x0e990e7d019b9712,
        ],
    },
    GeneratorGPoint {
        x: [
            0x65152f894be9d027,
            0xfd6c8c7182ffa040,
            0x21fb4dec121e040d,
            0x03e5292e3fd37d38,
        ],
        y: [
            0x5efd764a5307ebab,
            0xa7bf0e8636bdcc2f,
            0xd231c72f18cbb6e4,
            0x01ff1f93fd77dad0,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf5622ddf9e3e1c5f,
            0x023d9cf4e9d614c5,
            0xffbaca1f4d9bcaaf,
            0x0d9ccb60ade0833b,
        ],
        y: [
            0xdb7ad6c3d228835b,
            0x096ab1e60482a689,
            0x87f733c76205c858,
            0x0f10946d108ee0d2,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf98aef45fc0bb616,
            0x6c5d2b7654a6d8f8,
            0x4dd323d95ac71859,
            0x0d84fc2ce986fb8b,
        ],
        y: [
            0x963dc3b68770f003,
            0x63a0119cba7aec0a,
            0x4d68f4ffead5e795,
            0x00b1b96910b44aec,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4ffe552e3c554a31,
            0x2b758f3eb2e2f65f,
            0x8c0df7a8e3c1adc9,
            0x0e48c97c0abfaa70,
        ],
        y: [
            0xfd844674c13d8bcc,
            0x220dbd23efbe58e5,
            0x5dbc9f2f31ec4e08,
            0x0b24e7d473fa2fa6,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc3156ee3e520b87a,
            0xa4398490d4d81abc,
            0x22cf9ab6995ae25e,
            0x01b4faad7c05d8c3,
        ],
        y: [
            0x91db2d87be34a374,
            0x01b199aeab74ff91,
            0x6a068393c9c189fe,
            0x0b4c4af7f22588de,
        ],
    },
    GeneratorGPoint {
        x: [
            0x1a47677293fdbf47,
            0xff289eb9cf75ddef,
            0x313a592e0223b84d,
            0x0bad599f45081809,
        ],
        y: [
            0x2b0a077035550e4c,
            0xe3c4ffbf3fcde9a4,
            0x07e53896c52a4f38,
            0x0d96a66fd937d176,
        ],
    },
    GeneratorGPoint {
        x: [
            0x3d4c98e02629159c,
            0xc65929996a1407fb,
            0xb61ae32fdce9b02d,
            0x02cfa7a75888abde,
        ],
        y: [
            0xf2517907c6526e8c,
            0xba5110e39bcc02fd,
            0x139cb70e031c6526,
            0x026285a323d396b3,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2d4db2b1ddc5d1be,
            0xd85ed3bc7f873155,
            0x86781898ab6dbda9,
            0x0cdb57c15e8fb1a6,
        ],
        y: [
            0x8fab3df77faeca3a,
            0xe709cf4fd880ec7f,
            0x0f9287a21e562097,
            0x0e460c81cbfe4933,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2570a0f17ae1a8cd,
            0xdcad07f5617a0043,
            0x232a5e07b0df5f07,
            0x080a9a685cf9c76f,
        ],
        y: [
            0x066fc5cb120c2206,
            0x4c4ea717a9eeac32,
            0x4e356d22d00fc441,
            0x06dde6bcc8249514,
        ],
    },
    GeneratorGPoint {
        x: [
            0x25c015419218c649,
            0x4c99222bea238d4d,
            0xadca864455baf65d,
            0x01d974624a87f2a0,
        ],
        y: [
            0x5b54b1d14d82b4b2,
            0xe646c020a2a07633,
            0x2cd19ff6bef76261,
            0x08e1158d6714b178,
        ],
    },
    GeneratorGPoint {
        x: [
            0x198764a874d06afa,
            0x768f75da6f6e76c4,
            0xf5e9ddb2a411db4b,
            0x030795287d191ea2,
        ],
        y: [
            0x84b2d73907dc34f0,
            0x8f7b7474ce4d0037,
            0xaa3710ba93d3bc7a,
            0x0011cdafbfd374a5,
        ],
    },
    GeneratorGPoint {
        x: [
            0xaccb8afcd42527d2,
            0xce9723e83bdbd301,
            0x6cf80897938342f9,
            0x08ec5beea3723345,
        ],
        y: [
            0x9551c2e0a6b57105,
            0x882efddcc227b097,
            0x2e7f1975fb8e4fe6,
            0x082f64d5aa783e8b,
        ],
    },
    GeneratorGPoint {
        x: [
            0x83ebc9eb3a8f02ed,
            0x6e959d3b08e9b044,
            0x2225e69937446e26,
            0x0f43b82498fb3f05,
        ],
        y: [
            0x48913fbfc5457be8,
            0x920cc9f0e0235173,
            0x55efc0653277c897,
            0x0bc39196de58e666,
        ],
    },
    GeneratorGPoint {
        x: [
            0xdc780dfaece9ad11,
            0x873323a61e2066ca,
            0xb28def0d374e7ed0,
            0x0ce877795d797e84,
        ],
        y: [
            0xf2bd6540f4edf1d1,
            0xcae9c559fffbc797,
            0xcaab79e4a14bf594,
            0x02ca8e20e35e12ba,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfca5f9113709cf37,
            0x449cc7e6d340ff07,
            0x5d2dca9dafe4d23e,
            0x0f8f271129cca1bb,
        ],
        y: [
            0x57d265ffffd3ba1f,
            0xd70c92e42b91d3fc,
            0x7d76ac235703a51a,
            0x03294e1d494e9fbf,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8927184d658a6d0f,
            0x412b461a3749d692,
            0x32293fd97123c9bf,
            0x07bf0c3f93278e13,
        ],
        y: [
            0x6d251007235052bc,
            0x8d073c0638cde402,
            0xd13cfe19c12b248c,
            0x0748bf7f8f99642f,
        ],
    },
    GeneratorGPoint {
        x: [
            0xef90a7851b2259ce,
            0x8ceb1cea51487775,
            0x50bfda08c080f42f,
            0x0cd38b080d2e5fb8,
        ],
        y: [
            0xc076645455a743a5,
            0x4c846acc6bb94190,
            0xbe59e1c3e5264066,
            0x077a80d00a668730,
        ],
    },
    GeneratorGPoint {
        x: [
            0x27e40d6b1879d265,
            0xe52aece6e7ce55b0,
            0xdf3bd4b91be9bbaf,
            0x014292d14ba74735,
        ],
        y: [
            0xcb5a67ef5900c86c,
            0x5b532e30f473413e,
            0xf133e051272cf1e3,
            0x04b350cd88e2795f,
        ],
    },
    GeneratorGPoint {
        x: [
            0x1885b99c47fb1361,
            0x27a4357e5c228139,
            0x0c852249d97ad720,
            0x0f818f31f5e70a92,
        ],
        y: [
            0x7dc617ea0320a47e,
            0x1250a68786022414,
            0x102d724dd1050948,
            0x0406b41bb7c06a99,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb5c5de8a2c6e3592,
            0x9e652a16d70f5e34,
            0xb409bef38511d1d6,
            0x112430e8734836bf,
        ],
        y: [
            0x06f161acd71f84fd,
            0x6444e0f55b18480c,
            0xf663f52f6184aff4,
            0x097cb6789946b32c,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf73834dc99c942cc,
            0x81eeddcf7e408402,
            0xa5974fc2f7ffc8bc,
            0x08a80cc6333e1027,
        ],
        y: [
            0x8e8f00ea59eb6307,
            0x869eb944ac04930f,
            0xb0cb93f2f1ed4945,
            0x02d4cc6bb0b342b9,
        ],
    },
    GeneratorGPoint {
        x: [
            0xee643f658a469ace,
            0xe90c94b973a5a254,
            0x8f6fa54fd001171a,
            0x00b275b3ae51593d,
        ],
        y: [
            0x966add9d7a1ccbd3,
            0x8aee811581cb5120,
            0xba8176dedca58c8b,
            0x017d06d769903842,
        ],
    },
    GeneratorGPoint {
        x: [
            0xec59cf6074ed96a0,
            0xab76ddd0ad05fac5,
            0x7a5148a1c20dc1f3,
            0x0f53f48057f2d766,
        ],
        y: [
            0x9260f51c8abf57f7,
            0xdff4f7e4bd441ede,
            0x5859c52c9c6a0ee6,
            0x118befe07d1b7d3f,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa5e75db6948ee794,
            0xe51969122230b1cf,
            0x51d9a67933b00717,
            0x0f3fe94121b2e04f,
        ],
        y: [
            0x1dfc5a6f8e9d4cb9,
            0xb0dcf16754559f5e,
            0x51dc5445b1f2ed02,
            0x0c960855f8f5b467,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb9802b087c40bb38,
            0x013bd6edf8f3d2a2,
            0x9076a3a38aa5b66f,
            0x1156e658802bc2bb,
        ],
        y: [
            0x204e230a2baa96d6,
            0xa898cbaea0b4d09f,
            0xe8814244267ac444,
            0x0554aece229e075b,
        ],
    },
    GeneratorGPoint {
        x: [
            0x7d8f1da3459b1aff,
            0xfca28381c644df95,
            0x298ea2f37a15f152,
            0x06693e10a251ad6d,
        ],
        y: [
            0xbfaeee80afa59064,
            0xc6e27cd318798310,
            0x3ab5910b6d6791f6,
            0x0bb18e18c78d5d88,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf6cf9b9909a7c4ba,
            0xf36c7d5cf60dfc38,
            0xbf35746b00e79c99,
            0x02aa3d38555c839e,
        ],
        y: [
            0xae8715106e64efb6,
            0x96e48a6e43359a90,
            0xe38b117036e90d65,
            0x0fda0032afc31631,
        ],
    },
    GeneratorGPoint {
        x: [
            0xff5d206cdf1c1b9b,
            0xefddcac489eb7301,
            0x3bbba6cb32e507da,
            0x053057552a2a6a06,
        ],
        y: [
            0x0823a105556b21e4,
            0x92196bead45bc579,
            0x3190980140e946c6,
            0x1086c436f634ac5b,
        ],
    },
    GeneratorGPoint {
        x: [
            0x95d3d976260fd629,
            0x2ffaf78b0ed4f84e,
            0xced0d345c685842e,
            0x0220d1d110432491,
        ],
        y: [
            0xa0674a2d479aeb71,
            0x3bfecb68488dbf65,
            0x6ccdc07728c8d359,
            0x0554929c082f043c,
        ],
    },
    GeneratorGPoint {
        x: [
            0x1fdf41ec55ea4215,
            0x447a9be3092363c7,
            0x6f938813ec643f9e,
            0x0a2adf438fc41cd9,
        ],
        y: [
            0xcc3fb6a86a348733,
            0xe59e7eec5e49adfa,
            0x60ed3776a1c586da,
            0x061f0ca8943bca3c,
        ],
    },
    GeneratorGPoint {
        x: [
            0x3762c3b6da9443a6,
            0x0e0b88eba492d763,
            0xb52e78e3eea8af4e,
            0x03cebc33f48d3a84,
        ],
        y: [
            0x8d83b0dff0b35458,
            0x0ef891813e167c9e,
            0xefe39c60dc24d4dc,
            0x10818baaff2732b0,
        ],
    },
    GeneratorGPoint {
        x: [
            0x9fc56ec4e8b495a5,
            0xf5385f4a28181f97,
            0x41b6d68145420343,
            0x118e9d3c5a0f4df9,
        ],
        y: [
            0xaecd173ea8a8f30b,
            0xc383b390ba0b671a,
            0x1ca1663a53df0b4e,
            0x01b950edf1467a29,
        ],
    },
    GeneratorGPoint {
        x: [
            0x63c107b4e571c55c,
            0xe9e4bc6b41fd1d29,
            0x35f5e5f573bebe85,
            0x05a34fdb8d390d69,
        ],
        y: [
            0x248828cb3ea32589,
            0xd8af6a516fd717da,
            0xdc50935ba2f12e3c,
            0x0231b7e5039ac697,
        ],
    },
    GeneratorGPoint {
        x: [
            0x64f431aa8199eb39,
            0xe571f5c772f56f35,
            0x7dc2c5a28cea2db5,
            0x0de8bc88df658969,
        ],
        y: [
            0x03c48ba8a21e4c18,
            0x9a736affa578d48f,
            0xaa2a7462c82bd7c6,
            0x0d257b148333d2b4,
        ],
    },
    GeneratorGPoint {
        x: [
            0x6ee44991be4d4718,
            0x2d8cd5d1e5d84dcc,
            0x9012c5e2e6bab31c,
            0x06fecb336f8c62d9,
        ],
        y: [
            0xd9629d4cdbf7c589,
            0x47d237eb0142d05f,
            0xb51db96248cf8c2b,
            0x05cb70f1319febc8,
        ],
    },
    GeneratorGPoint {
        x: [
            0x6a6a07c948d0a7bc,
            0xd741bbe214bed1ee,
            0xc716da22bd26bc9e,
            0x0cb285eb9497484a,
        ],
        y: [
            0x6ac7eddc9d78c8b2,
            0x628aaba6a7849514,
            0x290197f66779ed91,
            0x11cfec718ff86979,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4c706693f2d48fdc,
            0xfbdf58814daf63af,
            0x7014fdd5ab9dd06f,
            0x06b1c210385ba391,
        ],
        y: [
            0xecd9ecc81ffbbe35,
            0xe44d07f4817d05cf,
            0x1a3872a077b98487,
            0x00d9446a5b31bbc7,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc7734c2f5237d77f,
            0x9e66d7d726157f9c,
            0xc7aa3fe4d5b4d496,
            0x0ed1be603802835e,
        ],
        y: [
            0x0f129f5a3477c422,
            0xd276ea971ebcf01b,
            0x399c6a13e53c83bc,
            0x0b8d0b7130937c79,
        ],
    },
    GeneratorGPoint {
        x: [
            0xcb0d347e5e8d8a05,
            0x515aebb5017e6239,
            0xa50a3deb4739b4b2,
            0x07e9e74a732c5b78,
        ],
        y: [
            0xa5d7f0fb54921c15,
            0x3668bcd1f28d222e,
            0x339ac71aa3b2f961,
            0x05b50d6be3b008c1,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4e12bc7b5cc4d361,
            0xb1b0d29a8366da01,
            0xabd7d2499d892481,
            0x0857821e4a0be54d,
        ],
        y: [
            0x5035fdbda7613450,
            0xdbe4ef17af863c68,
            0x438c14cf479fbf0b,
            0x098686ec2aac0e1e,
        ],
    },
    GeneratorGPoint {
        x: [
            0x759874af533f6735,
            0x1f4f44d34d405cd1,
            0x587d069e8b0e49ca,
            0x04c72f702f94c57b,
        ],
        y: [
            0x538f43d64ce623df,
            0x4755ba22be9e908b,
            0x23b06a659ab67dd4,
            0x09b9654fb1213f79,
        ],
    },
    GeneratorGPoint {
        x: [
            0x6df9e53677f4dfd1,
            0xe71a23ef8a3f1d6b,
            0x2f25c64c76eae82d,
            0x02fece2c32952df0,
        ],
        y: [
            0xde8dec53b7fa1992,
            0xe6da8d18436289a0,
            0x720aab68707aa76c,
            0x0f21e5eb745679c4,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8ce926ad57ea009c,
            0x9801f564876b7abd,
            0x080a039a97c4fb9e,
            0x0066f413981e3503,
        ],
        y: [
            0xd31beddac8e6b1db,
            0x96ba1658333dbde8,
            0x5cb32edd63a2fb88,
            0x028524e0ad7c89ba,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbf365a421dace688,
            0xf02552fa85962b9b,
            0x9a026c28b471b848,
            0x02229c349b15ba97,
        ],
        y: [
            0x2084a34f7a74d672,
            0x66fb0b63a3e695e3,
            0x4cae3519bf0964f1,
            0x0723af6f1ee0a01e,
        ],
    },
    GeneratorGPoint {
        x: [
            0x20856205ab8acddb,
            0x5c98c196445ef73f,
            0x50c80c253bf5cf62,
            0x083d93d894a99ce0,
        ],
        y: [
            0xa59ddb1d3ac15fd1,
            0x8f211169dc2da083,
            0x7269f964ae2b1791,
            0x01b5529f7a878279,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8c141d0cc4d01b97,
            0x7a872c161d0fa93e,
            0x993554cb09a3ab8a,
            0x101bd32061db5f1d,
        ],
        y: [
            0xb7f556d466188c4e,
            0x92fbf7082fb7f54a,
            0xe4be387bea646919,
            0x07a74aa8d3f6ac9a,
        ],
    },
    GeneratorGPoint {
        x: [
            0xe6b055048f9aad5b,
            0x1b7ee4f5fcbeb0fc,
            0x9f4c4bb07301dfd4,
            0x019df37c0fe88748,
        ],
        y: [
            0xcc1f27b882a7d7cf,
            0x7e6fd0a2bb3da06c,
            0xe71f49e50d3338af,
            0x0b5f7f8266b21c72,
        ],
    },
    GeneratorGPoint {
        x: [
            0x3706d4fc50daf837,
            0x51c9a8a07eead338,
            0x1676ee6800e114c0,
            0x07c08b360109d9db,
        ],
        y: [
            0xfd8056b60f3a9977,
            0x1434e8f1434c0a58,
            0x18615dcd15c49076,
            0x0df4d10fdddd2226,
        ],
    },
    GeneratorGPoint {
        x: [
            0x04fb5731a5f20bb3,
            0xe3e4b230f4a8fe0a,
            0x58940a394244d2cf,
            0x0e195d9c8a1b5304,
        ],
        y: [
            0x76e90e86c4c34031,
            0x76febb527c8b7acb,
            0x03940129634460b2,
            0x08a4e0104a06f298,
        ],
    },
    GeneratorGPoint {
        x: [
            0x7924f930ea6b865f,
            0x902f65262b74a64e,
            0x55dc1c2405eb8ca9,
            0x11019439fd0188bf,
        ],
        y: [
            0xdc09aaa83c9cf28e,
            0x81254b9adccb65e4,
            0x733c23f534a3a67b,
            0x038abd0756561670,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc2178ef46df77446,
            0x3a8ffd70cfdd1cd5,
            0x06d3f025534de560,
            0x0eae31c968bf4cad,
        ],
        y: [
            0x4614a844383d9b77,
            0x8067460ff2eeaba5,
            0x3dd71e60f18be684,
            0x0289b9a2d83ed5ea,
        ],
    },
    GeneratorGPoint {
        x: [
            0xde792b2ada7072db,
            0xdbbe306de5c20d8a,
            0xe297ddb5288bbba1,
            0x096a5e3bef8a420e,
        ],
        y: [
            0xc6a103c577d21165,
            0x5b6e1edf0b769fdb,
            0xc03da07ecc4b5b69,
            0x03d4ea2164a7c3cd,
        ],
    },
    GeneratorGPoint {
        x: [
            0x032c2d99f875ed65,
            0x3759b041de0d899e,
            0x3525a2eaed620443,
            0x11c15e5145bc78c9,
        ],
        y: [
            0x74c9918a7e0d091f,
            0x843ef5dab55f4cd6,
            0x19f25d68175d9b28,
            0x0735d1b109820be0,
        ],
    },
    GeneratorGPoint {
        x: [
            0xcadbe52b1db66a0c,
            0xf1820ac7c140060b,
            0x8ae627ad95e30021,
            0x04443f8ac3cefd00,
        ],
        y: [
            0x9e5c1358a174e86b,
            0x5c1bc751a9218def,
            0x40d31504e5f8a620,
            0x03616ff28c786200,
        ],
    },
    GeneratorGPoint {
        x: [
            0x5debf359bc8c0865,
            0x7b42f2ccfed7d2f0,
            0xf51118918262e18b,
            0x09642a8e1099d030,
        ],
        y: [
            0xa43dd0dafd9f680b,
            0x6725aedee4533d67,
            0xaef5a08e9e60af81,
            0x0ee36941681bf09d,
        ],
    },
    GeneratorGPoint {
        x: [
            0x14fad461661a7543,
            0x4c6de8c32a939f45,
            0xc47df4661ba89b24,
            0x028968bf8d26c7ce,
        ],
        y: [
            0x50bd93c59d794034,
            0x4496d0666a057948,
            0x7d0c95b01b3d8011,
            0x0c1b23337679b041,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4b4608e9ad925f8e,
            0xfd9c4bb4ca205a84,
            0xf16d97daf8392c5a,
            0x05eaff0177680862,
        ],
        y: [
            0x2c1fd1a2aad18f99,
            0x74b5c0c52341e15e,
            0x14c2acd7699d2cb3,
            0x0acaac71f9a6b893,
        ],
    },
    GeneratorGPoint {
        x: [
            0x135371670abf4515,
            0xa5d9141777fa1fc1,
            0xe43f2e3aa63862fd,
            0x003076b066c8fce7,
        ],
        y: [
            0x3b5cf9a29943e947,
            0x240adff6188a65b2,
            0x186c1fa0b3dddd05,
            0x09d17678d7172606,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa46d7476950815e5,
            0x8752a049715e7a16,
            0xe19162b1f8f5e4bc,
            0x028e65f77b7cb3a6,
        ],
        y: [
            0x98ade9cc0df58f4d,
            0x3bb9a2125a589d18,
            0x72239fb73fe42115,
            0x0fc24cf12fac40e3,
        ],
    },
    GeneratorGPoint {
        x: [
            0x82212fd411206e29,
            0x706daf39ca648f38,
            0xa88c1685809d98c2,
            0x0aa0c1998bd23313,
        ],
        y: [
            0x1a019074e16c67c7,
            0x35656867f3a3aa91,
            0x2c732c5c410fa50a,
            0x032928a782ab0f5b,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb90ade040eb4c0cc,
            0x22efbc776d6042d9,
            0x9e4adba84fb03766,
            0x06345373bcdaaa37,
        ],
        y: [
            0x886961f8ddc43b3a,
            0xf2a6a6e06beaa0e7,
            0x45a38520987a622e,
            0x059ff54f2a4e96ed,
        ],
    },
    GeneratorGPoint {
        x: [
            0x6b117b528f3052de,
            0x437b2c3e1ddaf104,
            0xbb3906fb61602ced,
            0x00e3d38570064cfb,
        ],
        y: [
            0x8f4b8d64f52b0fdd,
            0x67468712439e4956,
            0x4e3184c2f6c8d338,
            0x0a6001c9df3021f9,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfa8518c1a133131a,
            0xfc7c07f4df8b7d07,
            0xdd22b87295f6b189,
            0x0ab1eb21d8e218c3,
        ],
        y: [
            0xa34b488bc401813b,
            0x42a60b9cf2139bc7,
            0x2d92b8a3bc7fd24a,
            0x0505fcd525faa891,
        ],
    },
    GeneratorGPoint {
        x: [
            0x71ecd28c014cf704,
            0xb4de0ca32ccfca9f,
            0xa20ccb70fbacfb05,
            0x0862b816022271ec,
        ],
        y: [
            0x5ba4d22a28c401b6,
            0x4bc47cb0c4aeb2e3,
            0xb4c171d55d50de52,
            0x125b752a0e8c3eb2,
        ],
    },
    GeneratorGPoint {
        x: [
            0x48244e60d4672cbe,
            0x20e9314629b5495f,
            0x7c86c9d46883b022,
            0x0ceb03cefe5ca2d6,
        ],
        y: [
            0x81deaf55af1d8a9b,
            0x3610583101c60992,
            0x422f2cdbe6774377,
            0x07abd5e46f2d75b3,
        ],
    },
    GeneratorGPoint {
        x: [
            0x510b5b19b706e400,
            0x1f754dd1be20fa46,
            0xdcec7838bbd544c1,
            0x09891cf0c3da2460,
        ],
        y: [
            0x19967a990374a793,
            0x07eb1f392bccf56f,
            0x5c94516697e5ed20,
            0x017d601b34bcf776,
        ],
    },
    GeneratorGPoint {
        x: [
            0x79412783a6f35b25,
            0xb241bb81455a68fc,
            0x418454af92e6ce8b,
            0x08419d6ea2f7a13f,
        ],
        y: [
            0x925fbca828d76698,
            0x99488664727b4b3b,
            0x44d36462966c7606,
            0x0cc8761213a2ccc0,
        ],
    },
    GeneratorGPoint {
        x: [
            0xe07b1b932b03340d,
            0x4c022082be7a9db5,
            0x32eb702ac6156cbd,
            0x07ee1bd88d52b71b,
        ],
        y: [
            0x1a16a9f165f0486a,
            0xd70c2d3fad45477b,
            0x417d0628bac9755e,
            0x040919ea876d53eb,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4c7dba06f1e09b37,
            0x910c7498a9a0b729,
            0x69842468230bcc14,
            0x09014a0a0fa7cd0c,
        ],
        y: [
            0xcf7631c4f1bf6264,
            0xa56e6920500600b9,
            0x7fb0ba914b685066,
            0x06bb7800b4732882,
        ],
    },
    GeneratorGPoint {
        x: [
            0x88ab8df0d1a5a399,
            0x082be72a930993be,
            0x581ba1ad5878bbf0,
            0x025c0128baedf3d4,
        ],
        y: [
            0x3535ba21f41706a2,
            0xbd1302c248bbeff3,
            0x566935a2da409842,
            0x0957ba2eaab4aa2d,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2bd993595c6c62b9,
            0xde7a632e1c68a473,
            0x4c38418ef8cca466,
            0x126db9f2cd276d3d,
        ],
        y: [
            0x907c9cd341e0a739,
            0x55895ed154bcfde7,
            0xba8f8916d2816d4e,
            0x05c72761604d9a3a,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfacd198b8aa9fea2,
            0xa7b123b0044b7738,
            0xbca23b76f67aa855,
            0x041564dabb510688,
        ],
        y: [
            0x3973c8f3e354a7a3,
            0xc8342c6ddaa70671,
            0xaaf137d29be6142c,
            0x0e6dfceee65540ef,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbac85d223c2fb66d,
            0x612d84daf1db8e96,
            0x89756c431d1ebcdb,
            0x08713baee5c14bb2,
        ],
        y: [
            0x192574711153013b,
            0xf378bd00669503e4,
            0x5330f09814940e70,
            0x077277b6178093ed,
        ],
    },
    GeneratorGPoint {
        x: [
            0xe1ab5096718f5cc3,
            0xf368c473bdfd22bd,
            0x67a6b435f9508dca,
            0x0ac5598a7d870ca8,
        ],
        y: [
            0x5f18e8811a7ed848,
            0xf705d9ca5fc3edd7,
            0x24917a08644ef51e,
            0x0ad4f2f5e725c7ce,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8ccb50402296aec2,
            0x7b002c0b89a84b8d,
            0xa83638168cd83307,
            0x11b0e951810d978c,
        ],
        y: [
            0xbfe6b2ab7e231379,
            0x1a725d821af3e48a,
            0xfd59dac2f8fd619e,
            0x01c4104c8b63f8c2,
        ],
    },
    GeneratorGPoint {
        x: [
            0x861a5c09d4eed0aa,
            0xa2c3e2d95d950b20,
            0x5209e0e98c1895e3,
            0x0386fd10276038bb,
        ],
        y: [
            0x9f294f9ffc44118c,
            0x084f8a7a67863f1d,
            0x6b180e2cdbce7f4a,
            0x1025b17356439eee,
        ],
    },
    GeneratorGPoint {
        x: [
            0x5709fa43d2e86449,
            0x34f901019831cc3a,
            0xd987313dfd592b85,
            0x0266ee5374022b2b,
        ],
        y: [
            0x6a0cbd31eb3fc5da,
            0x6efd6d294befa265,
            0xbb5bebd0d9d11781,
            0x017f8b15fe085c97,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfd0757e48874c2d2,
            0xd086e5ab1a3134dc,
            0xd91cc7718939f2f8,
            0x09b112cbf15b296b,
        ],
        y: [
            0xd52a7b7856477bcb,
            0xfe0bc1b986ce5387,
            0x2a2f9918bcda8918,
            0x0e112de96ac49820,
        ],
    },
    GeneratorGPoint {
        x: [
            0x477df36397f91c82,
            0x147f1ccb19cff7b3,
            0x9703c9940f631ad2,
            0x001b394ce607ffa3,
        ],
        y: [
            0xe5000da2aeecfa9b,
            0x41a85d01a8527362,
            0x86b1f986b2829872,
            0x065b5aa2b26a5b1a,
        ],
    },
    GeneratorGPoint {
        x: [
            0x612cbf3b01e1b814,
            0xcaef41bd765894e3,
            0xcb46b3561e186478,
            0x0a0d3d6a446cd3cb,
        ],
        y: [
            0x613274ad609ef54a,
            0x9963d694c677457c,
            0x1073c6bc07c8e8da,
            0x08c3d2da2a7c71a9,
        ],
    },
    GeneratorGPoint {
        x: [
            0x91ad8f54d28e0fbd,
            0x54d3667120efcf4d,
            0x159e87bbe4efadf7,
            0x0d729ba83a615482,
        ],
        y: [
            0x6ae13354e1f4fe7b,
            0xcd1268290cbe2a94,
            0x88a7ae5cfcf04564,
            0x00f2055e9b13625e,
        ],
    },
    GeneratorGPoint {
        x: [
            0x75b35f44aa75fd6c,
            0x8fcd6075389edfed,
            0x37727295c50e6629,
            0x01c0460fe19b65b8,
        ],
        y: [
            0xaaba89472383e2a5,
            0x42acf7bd1ab232e6,
            0xfe35f49419e62740,
            0x125d2256ad69b6b2,
        ],
    },
    GeneratorGPoint {
        x: [
            0xea6f596159b68fa7,
            0xcc9cacfb6ff6a7a5,
            0xf89fce913c85053e,
            0x092758c4ad4d0654,
        ],
        y: [
            0x23f596cc7adda49c,
            0x5f5d06d1b0ad9914,
            0xb848d1f68a7c9069,
            0x063a7770f862005f,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2a6643757f395ba3,
            0x7ffb8a2a3d13d4cb,
            0x9e2b5e5765775ffa,
            0x0b033c0c767562a0,
        ],
        y: [
            0x2e486ce6d2c39f00,
            0x815ec9d50268bd5c,
            0xab0788aa01873f94,
            0x0da1f47047e085a7,
        ],
    },
    GeneratorGPoint {
        x: [
            0xe491d9affbca1dbe,
            0x2382ba135728e0dc,
            0x28d20b4f7104b66b,
            0x105ab283c2cec9a4,
        ],
        y: [
            0x96e94ef7dfa4e90c,
            0x9492ea75184878d5,
            0x67e96b27c51a5666,
            0x056aebdd8f16d45c,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfbf69acbe6866349,
            0x90bc94a2c7316f55,
            0x6b219ead8a2683e9,
            0x0b12f5b0c14b9a7c,
        ],
        y: [
            0x3ef3ee42e9a8f137,
            0xe2bffdcec3483179,
            0x388a4b51ca5ff26b,
            0x00d4758701ae2bee,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2aa5beb4e350fc6b,
            0x809d7db7717fe997,
            0x682474aca14bcd70,
            0x076de4f3fe38a1bd,
        ],
        y: [
            0xcdd01238ef21e6fc,
            0x24e13ffe00c446b4,
            0x08706713d01b6945,
            0x0acd977667b4d194,
        ],
    },
    GeneratorGPoint {
        x: [
            0x7d10d56099ea84a1,
            0x0009aa6cfcff81ed,
            0x5c0f9c575a44d2eb,
            0x0571d21c96ef9728,
        ],
        y: [
            0x6e9dd0e7149772f3,
            0x9060f2a8a42938cf,
            0x05afcbfb77a9bdd3,
            0x04f653466eb19f8e,
        ],
    },
    GeneratorGPoint {
        x: [
            0xd9b4422f7ae9c0cf,
            0xb2d2c261b44a82a6,
            0x0e2c2be7c9ad25e5,
            0x0c2592896810c9aa,
        ],
        y: [
            0x2d173a7222db6c89,
            0x62ef0f75bdf1a117,
            0x711a9561b078090e,
            0x0582b8f684bc2961,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa8738e6a2531e927,
            0x6a54bee8ff56d1db,
            0x142235e94f44a851,
            0x0653da1535d3021b,
        ],
        y: [
            0x19c66eaecb9b6ca3,
            0x815f7669eb079878,
            0x3a9ff069355674e3,
            0x0e0df8c60f4af109,
        ],
    },
    GeneratorGPoint {
        x: [
            0x3ac112cdf49a67cb,
            0xa399c2ffd5a672e4,
            0xc6b824d6ee38b7ee,
            0x0dcc4a9c6896b71c,
        ],
        y: [
            0x4f2d31c78ddb6197,
            0x5d1bd9e47f786f89,
            0x051810ea218ae252,
            0x049952d7a6b02dd7,
        ],
    },
    GeneratorGPoint {
        x: [
            0x83eac136bc781027,
            0xaf92bd6d8c66487e,
            0x51c0b2a201b4eed0,
            0x0432524c2a846f59,
        ],
        y: [
            0x2e5b1e316c8d3528,
            0xd13a82fa156f7653,
            0x883f5ea075554a96,
            0x016204fb4a3bbd70,
        ],
    },
    GeneratorGPoint {
        x: [
            0x77f33c3ba5b12f83,
            0xda5ea7f26c1626f1,
            0x0c3af05bc984bc67,
            0x0279e43fda5026f3,
        ],
        y: [
            0xe78134d1361a2882,
            0x7aeac916b74c9a54,
            0x82f8c02bc0ceacae,
            0x0d2177faf8a291dd,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfca23c06542042d8,
            0x7264af8b1bd3cf2a,
            0xcb2d770eac354552,
            0x0efea93586f77530,
        ],
        y: [
            0x2a71cb9be0553e22,
            0x86642072182716dc,
            0xf152011bfbd367bd,
            0x0553783d6ece5800,
        ],
    },
    GeneratorGPoint {
        x: [
            0x953ec62966b8bf33,
            0x25d96f7c8abf4e9f,
            0xfc3be2b612b21a3c,
            0x044ca7fd1f90875c,
        ],
        y: [
            0x97b424008c57f62f,
            0x50ad3a2a97cbb850,
            0x04c5a305db47a7fe,
            0x03347a12a900538e,
        ],
    },
    GeneratorGPoint {
        x: [
            0x782823d454a2d8ee,
            0xeb0b90058269d33f,
            0xfc76d39794bc527f,
            0x0e2c1c14c01cc973,
        ],
        y: [
            0xce03da355356a444,
            0xec47f28e794d6f76,
            0xccae5a87d7caef97,
            0x09bdc35929034691,
        ],
    },
    GeneratorGPoint {
        x: [
            0x01825a960fc1e271,
            0xe3e0e4a620c8db3b,
            0x9122d21a4ba8f277,
            0x065f64737d44d49c,
        ],
        y: [
            0x13ebbcfa0ba9da74,
            0xecf93c53a9546064,
            0xc9311d7fc920ae8c,
            0x08822c3e6b0eefaf,
        ],
    },
    GeneratorGPoint {
        x: [
            0x54016c44f7a07393,
            0x36619d57514411a2,
            0x82b75639d0d35e55,
            0x0aaeb6e6b3dadf90,
        ],
        y: [
            0x835f73823ca3e7f6,
            0x27977d6d149da33d,
            0x4dab32faa3c23170,
            0x1161258dd3142c91,
        ],
    },
    GeneratorGPoint {
        x: [
            0xafee35df7a45004c,
            0x872e748e3af99d39,
            0xe94c006e7e5f2c4d,
            0x07099896e9267c0f,
        ],
        y: [
            0x2ea00d19a28f52e9,
            0x5a778cb93dc235bf,
            0x41fad9cbf77ab230,
            0x059a611f7738e562,
        ],
    },
    GeneratorGPoint {
        x: [
            0xd1e597c3cf6d45db,
            0x191acfb3c3114a09,
            0x61053efac476f60e,
            0x023a5f8745e6448d,
        ],
        y: [
            0xa8dbab2ecbfc3fb5,
            0x309e3d4a918c9ec0,
            0x0200ae3478c355c6,
            0x0f8dd27c5f98a7fd,
        ],
    },
    GeneratorGPoint {
        x: [
            0x1994a3a867ce0ad6,
            0x19d7b27f13d8417d,
            0x3f420bb6db185fab,
            0x0035408f7a9adac5,
        ],
        y: [
            0xb76a8c20d80b34ad,
            0x39de1760ca6ca6f5,
            0x3dd2e8776cc2baf8,
            0x1287214a51b5101f,
        ],
    },
    GeneratorGPoint {
        x: [
            0xef0d08b73d9813cc,
            0x5aa90b85722529e5,
            0xa178659fd25d6d34,
            0x0758d54840366330,
        ],
        y: [
            0x122527eda8a9ea28,
            0xe7352d815c2455e6,
            0x15b5a2904fb9f627,
            0x0d0a1ff8a8bbd386,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc69bcc0f05d7629c,
            0x174f30a93a94da06,
            0x81bc335989a60aae,
            0x11549e08c0625e48,
        ],
        y: [
            0xe290f7956fa1ad93,
            0xb5c52ea66f2e92b3,
            0xca4bfc16be92af75,
            0x12a868a15d1d7c5d,
        ],
    },
    GeneratorGPoint {
        x: [
            0x7d989507e1f83e68,
            0x3266b62e05a52cc5,
            0x5fe3089307d24dd4,
            0x0c536013dc4eac5a,
        ],
        y: [
            0x11f96359214b28cf,
            0x5786872971f06a30,
            0xd8cf75764852b41c,
            0x02002f44663a393a,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4efca84fecf25762,
            0xe3eac14fc204a0f5,
            0x11796f1753c9f898,
            0x0e6851957c8da67b,
        ],
        y: [
            0x5f0df2c5fc1bfdc5,
            0xed47a9203147c44e,
            0x115f1c0d6871017a,
            0x011701dc4a687ca1,
        ],
    },
    GeneratorGPoint {
        x: [
            0xaa86950f78991d51,
            0x971283d813c508b1,
            0x7eaba544f1d0686c,
            0x127294004cc494c5,
        ],
        y: [
            0xb7f4c301e68f8166,
            0x44355eb9e663059f,
            0x8fb532694496204b,
            0x0c2ee1c280fa0b2e,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb17fa82330139083,
            0xf0aa8be1f042883c,
            0x620181b160a543e0,
            0x013f91298a11a31c,
        ],
        y: [
            0xed414a3cc3ce7279,
            0x292ded41dfce53ce,
            0x4e00159c6f79f59e,
            0x0154c794a8eb1298,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2ece5a90adc194e2,
            0xc135b48fd463c605,
            0xe6a92d0ff2444366,
            0x11e15649d4191c78,
        ],
        y: [
            0xb56be9837ca4ffa6,
            0xa4619c03712867f3,
            0xdfadd5183e7bca43,
            0x045f2b60b203029b,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfd332363af8e7c01,
            0x26c450335bcfbd2c,
            0xef173556b2a6b222,
            0x08159640ccac47c3,
        ],
        y: [
            0xd19550a7e562b939,
            0xeb54ddb06ab9a234,
            0xea733922e3eba506,
            0x08eb37a16c700c91,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2ee2c18205901609,
            0xf3f3b3de8f9b160b,
            0x993cebfea09672ad,
            0x05943a4007021216,
        ],
        y: [
            0x8ff5d23f79b1bb85,
            0xb2b7b3e510aa79dc,
            0xd593a8e03e2ad186,
            0x0b0e2ebd5661846d,
        ],
    },
    GeneratorGPoint {
        x: [
            0x9632badef6a2b310,
            0xfacb8bd8ac82a0c9,
            0x8ecd1ad1738ec2d7,
            0x00b347692f699761,
        ],
        y: [
            0x8adab22a7dc6ddf8,
            0xec983b3b502a36be,
            0x628446410a199a2d,
            0x0424fdf48c1b0c4b,
        ],
    },
    GeneratorGPoint {
        x: [
            0x14d5ca460edf20f9,
            0x087290af9f607e98,
            0x98474d6257514b00,
            0x0bfbeaa42a8e848f,
        ],
        y: [
            0x2389b34bb9b79f52,
            0x0e8a0015ffb6dde7,
            0xf0db921f66ca6156,
            0x0d6f77aa3b7d2054,
        ],
    },
    GeneratorGPoint {
        x: [
            0x01e8a9a4a7ca1d48,
            0xfb9329d04e3fe3de,
            0x1b72d437686a2f5a,
            0x1269691285e5e92b,
        ],
        y: [
            0xa9a87b2ae0fef998,
            0x089224ad17ff1fc3,
            0x9c5d1b0163ab1d2b,
            0x01c98c0d2fce296c,
        ],
    },
    GeneratorGPoint {
        x: [
            0x0c463837cdc9c3b6,
            0x12bce400637ca626,
            0x222e5f258638cbdf,
            0x0fbd1a4a7f18da6a,
        ],
        y: [
            0x7062620793fb185e,
            0xb563ade00a33f60f,
            0x323cecaa8e8bfc17,
            0x035092841d2e8d5c,
        ],
    },
    GeneratorGPoint {
        x: [
            0x418bcc0affd491c1,
            0xaf097eaa723fb708,
            0x32b5dcaef644d2a3,
            0x0c2398664a658006,
        ],
        y: [
            0x620af6190a1d068a,
            0x219a8f1c30eac111,
            0x470df6d87d52083a,
            0x0598863617652a39,
        ],
    },
    GeneratorGPoint {
        x: [
            0x46f4df839ccde8a1,
            0x5ef012857b1e0222,
            0xdd2b3e081727405b,
            0x069f8665bf98ddd2,
        ],
        y: [
            0x38ded199aa85887e,
            0x3d150c599dfdfa52,
            0x3c95add272a547f6,
            0x01cf27bf95ff994e,
        ],
    },
    GeneratorGPoint {
        x: [
            0x339e255adfa206cf,
            0x0cda3c93d0494bb7,
            0x570a1165520ca235,
            0x02b734455a70dc6b,
        ],
        y: [
            0x9f64d4bb9e607f12,
            0x9fa6674f91a31482,
            0xd92620dafa7bbecb,
            0x096e7bada9109f48,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa14db41f691bbe50,
            0xcd0c9c88add59aed,
            0x1d7b71290cb6298c,
            0x019378d41d189c0c,
        ],
        y: [
            0x0b66486273dfb3b0,
            0x159952837d584fc8,
            0x9123a68cf114bef8,
            0x07f7b03d44114f7d,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb4b26a956f524ded,
            0x18c29a2209ebf071,
            0x4250146f405dc3c1,
            0x065b2c3bde2812f6,
        ],
        y: [
            0xf76ddfa2bccfd582,
            0x5934749fa1f33c9b,
            0x859169c4b90467fc,
            0x01d594c9e510f124,
        ],
    },
    GeneratorGPoint {
        x: [
            0x7ddcf736740c9fec,
            0x14e0d03c00b1f81b,
            0xac2f5fdf624c7e15,
            0x04ba0e2b757530e5,
        ],
        y: [
            0x98e00268f121087f,
            0x22414c870b13249c,
            0xe286d392f4d07ed8,
            0x014f331582cdc420,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4f749fa1b9a051df,
            0xa36d638b071da769,
            0x8c8af87c3919254c,
            0x0d2dc71017901d92,
        ],
        y: [
            0xdc9388d53a64787d,
            0xc29e29b197a997d1,
            0xdb618a44b0268154,
            0x07a74514ead5b39a,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb07b3506248d2ef5,
            0x6d0867ad88f85769,
            0x9f784e1505764c11,
            0x10402151ca4a866d,
        ],
        y: [
            0x544733760fd5ad0f,
            0xefd33710acc9c092,
            0x8c0dccd571ed8721,
            0x11a6c6583f37a7fd,
        ],
    },
    GeneratorGPoint {
        x: [
            0x43d6522c45838516,
            0xfed71c60283a8d7e,
            0xeb76f0b75437f8e0,
            0x0dff7340a3ced0fe,
        ],
        y: [
            0x6fd81d72d0b31510,
            0xe1fe449e85925fbd,
            0xd9a8736cd6dee655,
            0x067488231121e4ca,
        ],
    },
    GeneratorGPoint {
        x: [
            0x006034c863e0c881,
            0x1a03b46746e288d1,
            0x64505ccabe56d29f,
            0x0db1a156b59cebf2,
        ],
        y: [
            0xab1cde312e31520c,
            0x4178ad53ca7af03f,
            0x71a7636d37098b5b,
            0x113e42d21de98644,
        ],
    },
    GeneratorGPoint {
        x: [
            0xccc7ee38116675e7,
            0x7c3de2da36a9035e,
            0x1a4924322cdf1ec5,
            0x042e63be92754678,
        ],
        y: [
            0x0a30eaffe2a20576,
            0x2cc924d23e1402c8,
            0x827946db14cbc0ce,
            0x0f975eb781dc5f9c,
        ],
    },
    GeneratorGPoint {
        x: [
            0x99b0d33902c7294e,
            0x67d063ad24acd419,
            0xbb8d2ea292ce5ffe,
            0x084016fcb31e21e0,
        ],
        y: [
            0x73c25bffe9aaf01e,
            0xe6883ffe11eed929,
            0xab8037d79307aee1,
            0x04d392b174c415dc,
        ],
    },
    GeneratorGPoint {
        x: [
            0xce9d14383e05317d,
            0x2a38fca5d3ca205a,
            0xef0372c55eb59a90,
            0x045aceea6a756f67,
        ],
        y: [
            0x44e390d214237d17,
            0x29325873d443b4da,
            0xa8088003c2c8b4f6,
            0x0bcaccd2f4c1cbb6,
        ],
    },
    GeneratorGPoint {
        x: [
            0x9d5de01246d73eb4,
            0x613e56dae87be518,
            0x5c0f2d6542db1fc2,
            0x1058b9b654a59885,
        ],
        y: [
            0xa02c5fa029531c11,
            0x441e168c2cc118c3,
            0x3c991e31a32e1a9c,
            0x0b6ce18e04ea78d1,
        ],
    },
    GeneratorGPoint {
        x: [
            0x93937ee5d77a5943,
            0xc2e67e77dad0739e,
            0xf73e7f705a6042d9,
            0x0f81c65696899a3a,
        ],
        y: [
            0xd8084bcc114aa687,
            0x499e78bf5434ce11,
            0xf21274827d08730c,
            0x0c4a3c113f9b7d50,
        ],
    },
    GeneratorGPoint {
        x: [
            0x99cfd8ff0a484742,
            0x28de70f556967a04,
            0xcad6b14ba7948bf0,
            0x086b6d9cab0f3e31,
        ],
        y: [
            0x396ffc8792f940ad,
            0x2839998ea109ec1d,
            0x994c55cd4083a4ef,
            0x03705430b8ffddc7,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4503bd6f8993c83d,
            0x2b9022bd71dd2d07,
            0x7b3b6548b710dcca,
            0x07580d265125d21c,
        ],
        y: [
            0x730ac315a54790fa,
            0x565777e34519dca9,
            0x0715c34b70e62b25,
            0x0d879c8fc69778d0,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2d97713d23c39a42,
            0x8acdfa81b1d02434,
            0x85ee602aaeff2c62,
            0x09279c5bf65347fd,
        ],
        y: [
            0xdd336a83129656d0,
            0x660e4efc8f23701f,
            0x1ca3bfdeae6ed342,
            0x01614f5d9132927b,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf3e6f7d3adfabf71,
            0xf3bd1a40f9dcffcd,
            0x78aa3917fb83bfc6,
            0x07d6867f2fba8f82,
        ],
        y: [
            0xa7e10a8ffd13bc00,
            0x52cfa318fc1b4f5d,
            0x442a3f0eb2b0996a,
            0x01abe203876d5f3b,
        ],
    },
    GeneratorGPoint {
        x: [
            0x604fa4607b53ac05,
            0xab4ceb7e2817b13c,
            0xb54aaf0f874c03d1,
            0x09679fe5f143d9c7,
        ],
        y: [
            0x51d9bd99fc38ed1d,
            0x8d0d2a454cbb0713,
            0x5f9da686dbd76792,
            0x0d1d8ee49a94b39d,
        ],
    },
    GeneratorGPoint {
        x: [
            0x445631f75b00e6c8,
            0x02997edece0d3785,
            0x84faf8b729dde0bb,
            0x0424f52b6e00eac6,
        ],
        y: [
            0x5c1864acd95fafb5,
            0x87652a93beb5cb91,
            0x1714355232f6f950,
            0x0bf94ef44127b08a,
        ],
    },
    GeneratorGPoint {
        x: [
            0x01cdd82e371f42dc,
            0x2109ed6ae5f7f366,
            0xf869d96530ee3ac5,
            0x01bb3e84f734f940,
        ],
        y: [
            0x7911ed245ad9df27,
            0x3849b2c9288e2cd7,
            0x075c0e05b16f25bf,
            0x0e0875f6ba9515e7,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8fd38ada49227b6c,
            0x395f6abd0b9d1156,
            0x44d3231ddfa29055,
            0x0ee93533553c4fde,
        ],
        y: [
            0x73cb6bbd70c89909,
            0x6ce8b2260db1ebb6,
            0xc57328f62a4beada,
            0x0c4ac6d4d2ffe373,
        ],
    },
    GeneratorGPoint {
        x: [
            0xeccd5007d2cafb67,
            0xe2e5dc6a5030da31,
            0xa8b5b6d7f86d0a74,
            0x07ef82cfc9317ce6,
        ],
        y: [
            0x31f78db44482bd5e,
            0x412a8b21f4fdf0a8,
            0xbd1171e62e798a70,
            0x027815cfe6a513a7,
        ],
    },
    GeneratorGPoint {
        x: [
            0x85c0531737930b4a,
            0x147395ec432c3b9c,
            0x9265d5753174041b,
            0x087ca1e9158ba84c,
        ],
        y: [
            0x1042dc9f31a17e3c,
            0x0f4c6f2a0a5c0ef4,
            0xcfddcb35e55c19de,
            0x09347ef453000e0a,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf78e802282b269bd,
            0x0ca3ad4b5ea9b611,
            0x712d69e510775bc2,
            0x070b77073a9b3809,
        ],
        y: [
            0x3940d33a2254516b,
            0xaef1a2ca3bb3dd05,
            0x041e088145dffee5,
            0x07c3b78a15852c85,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2fcd2fd6df25438b,
            0x334bcfdae431bd3b,
            0xd5e4bd10bc482c13,
            0x04602c2ca15bdd0d,
        ],
        y: [
            0x15309d384705354a,
            0xd626eb71c5cb6058,
            0x5e8afb10b2d281c7,
            0x0a028e5c2c540241,
        ],
    },
    GeneratorGPoint {
        x: [
            0xcdae42eafe6f3317,
            0x58d6818686ea573b,
            0x7468669b4e52667b,
            0x098c9cce22a40a07,
        ],
        y: [
            0x79eb8365d88ed5aa,
            0x585893e33ed14d5c,
            0x26ccaf0ea3e8a4e9,
            0x011b2d7a9275a6a1,
        ],
    },
    GeneratorGPoint {
        x: [
            0x74cb05641f95ca06,
            0x99ca1b692c4d1b5d,
            0x2bb3a116e002be59,
            0x06a7b5db795d2b72,
        ],
        y: [
            0x0fcba8d8e45ccc1d,
            0x9b05ca440a3f43ec,
            0xe81bd3140555c5b7,
            0x07260d96d676cb29,
        ],
    },
    GeneratorGPoint {
        x: [
            0xe28c487e8bdb7721,
            0xad9dc537e091258a,
            0x1281cce5ea2e91fa,
            0x0ac719ce07d46117,
        ],
        y: [
            0x791488e907fabb74,
            0x97b0a881e483ba5c,
            0xe2e51a8587744499,
            0x06ebb3621300e7f8,
        ],
    },
    GeneratorGPoint {
        x: [
            0xcafd7d321772e22d,
            0xd024245bc5c3a1ad,
            0x02c5931660dc089f,
            0x0dbf616ca28662ba,
        ],
        y: [
            0x07e0fee028ca8f50,
            0x0a226a6fc63a7dca,
            0xe6b9c0a8936d3894,
            0x1078f976d554aa71,
        ],
    },
    GeneratorGPoint {
        x: [
            0x1a4eb113740d9f59,
            0xd461ab6e4fee3ab4,
            0xbc7df46f59a77107,
            0x10074c357bf68158,
        ],
        y: [
            0x8e0075e36de122cb,
            0xd17c32c124561bf4,
            0xe071c2945ef4f8bd,
            0x07e19df3bb74613d,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8415e11de0a9fdd3,
            0x8dddfb89033faf37,
            0xae7e9aa454c89f01,
            0x04b65586b87cb757,
        ],
        y: [
            0xcc18c700c2a930d6,
            0x08aacc86d822a3e1,
            0x9a4be6951ad3c1b6,
            0x11dc79fed228ff78,
        ],
    },
    GeneratorGPoint {
        x: [
            0xeb9415cecee7b2e0,
            0xf922ea2204100db7,
            0x921c72e3f3b161e1,
            0x0e39737fbbcc0b4f,
        ],
        y: [
            0x3ca59b28d2cb8cfd,
            0xbffdc8e59abdd959,
            0x32756bdc26bcf9db,
            0x07badef7ba283e64,
        ],
    },
    GeneratorGPoint {
        x: [
            0xe2de0f16d0ad2428,
            0x8769fd1ae1d99a95,
            0x7e05bb0a506b925f,
            0x0b571014ccaf6c8e,
        ],
        y: [
            0x29be8c3ef59bceac,
            0xc0613cbe8e01b7db,
            0x0375a5c626065470,
            0x11b25527e5a1516f,
        ],
    },
    GeneratorGPoint {
        x: [
            0xdfe68c8f2e4df8cb,
            0xa6dfcd94e78a9645,
            0xe5acfb76814e7ee5,
            0x0d000f6a6df813cf,
        ],
        y: [
            0xf879298a0af573be,
            0x65f97a193f1b2628,
            0xabb0c49b6bd3adb2,
            0x0ea22fc1a7e176ba,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2af6e2ebc6694d26,
            0xe8354b3a4e5fbd6d,
            0xb2d62b33277cb939,
            0x09caed8bc433428d,
        ],
        y: [
            0xd8d4b58be4635998,
            0xabfcfef1c2d83269,
            0x2f849c86c1c4ef5f,
            0x0695beac6a63f464,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfe22ed6d9a447fcf,
            0x6050edfa9e695891,
            0x31c9dac0e01e3730,
            0x053329efcb5c046b,
        ],
        y: [
            0xef2f43a55ecd357b,
            0xe4e9272c74e06fde,
            0x80a9deb53bb97f94,
            0x06363796d053f4da,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf3908f784b527011,
            0x02c32f9d591083ad,
            0x885a157141948dbc,
            0x08395da1ae0556c8,
        ],
        y: [
            0x92e92d604c819e2e,
            0x89dd2eaf243f65cb,
            0x6f2d8b578dffc8de,
            0x023dc0ecb45ec64e,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbf00c692bd85a44b,
            0x922dfb2b2b524b91,
            0xbd2bac1c4092daba,
            0x10ba2fce7a983169,
        ],
        y: [
            0x3797c7f9a812fa2f,
            0x832f6452c3d60bc2,
            0x9225b82309ca47a7,
            0x07bdb42c69d72e32,
        ],
    },
    GeneratorGPoint {
        x: [
            0x3c17bda582484486,
            0xc9766b3421bc2a71,
            0xe9253eb7aa27a869,
            0x0ea0df44e808f36d,
        ],
        y: [
            0x988b26d76eaf94cc,
            0x7493dabafc5e0acc,
            0x6976491ccc65a0fb,
            0x07b53c72b0d3c795,
        ],
    },
    GeneratorGPoint {
        x: [
            0xcf3153838c450d1d,
            0xca9d79c7e39e3f35,
            0xf605aace7e7a8360,
            0x097cfc50e136ed0a,
        ],
        y: [
            0x83822b5807b46e33,
            0x77309a393fe81344,
            0xd24e71eb7be9896d,
            0x127e507e90edccf0,
        ],
    },
    GeneratorGPoint {
        x: [
            0x2437611ed909b936,
            0x372e5843889f701e,
            0x07e29e93177d7f4b,
            0x0f3e58d4732b7191,
        ],
        y: [
            0xe1cad9eb65022721,
            0xb87827f2871124e4,
            0x2008a37a502712e0,
            0x0be46191aaadf26c,
        ],
    },
    GeneratorGPoint {
        x: [
            0x515c921ca5177fe6,
            0xdac31bd945cdc1f9,
            0x564165b6caa8b67f,
            0x108afe707dfcd150,
        ],
        y: [
            0xfbdb403940ec376d,
            0x3aa04e61fa3ae71d,
            0x7e10fcc074ab1278,
            0x0373dd4704117992,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4826e0c2dd26daf8,
            0x56874595aafe69bf,
            0x258c0699bdc89c12,
            0x0700341930811535,
        ],
        y: [
            0x3993cd82328064d5,
            0xeb98e68bf7e2634f,
            0x9e2824e94dfb26d8,
            0x10834de89b5f7983,
        ],
    },
    GeneratorGPoint {
        x: [
            0xd7c47acd28a583ba,
            0xfd8264ec5fa37beb,
            0xf7d332ee49605b3a,
            0x001a317d3a2c410c,
        ],
        y: [
            0xc6cfe587e6d072cb,
            0x8b7a3f1749abfb8b,
            0x703ce9dada67caa3,
            0x0cb200300ab88730,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbb4bb584750295a0,
            0xe581d64ac3ee6d83,
            0x315d1ee060e3ad1c,
            0x046c805a8e71e3e8,
        ],
        y: [
            0xe04dde9f3e2d87e4,
            0xe6c7b746af3a11f4,
            0x07e304272ee5d170,
            0x00c11cdf5379ca0d,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8ef0486e558005ed,
            0x26db88eaa4dae398,
            0x90dbbbdc982caa23,
            0x06213b0dcc08d744,
        ],
        y: [
            0xc8927b9fe94c1b68,
            0xc5abf4c12c9e8d8b,
            0xdcaf7a9090750388,
            0x1156739cdb6a822e,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4508ecdb8d559e9e,
            0x9cfb00144792d143,
            0xefb2f95ee9a1b9ff,
            0x1216ac0ed341925a,
        ],
        y: [
            0xe7fb62822b0c982d,
            0x8c7fb7c9f258c12f,
            0x6ad5c6377bfef711,
            0x0c5bf88189cfff3d,
        ],
    },
    GeneratorGPoint {
        x: [
            0xefefab45719cf246,
            0x713b4ed9a4e22ea3,
            0xc295230cc802245e,
            0x001348105e537174,
        ],
        y: [
            0xb7761c4a181d4e2d,
            0xf306856a4a8fa629,
            0xf583415a9dbf76c9,
            0x010e073b1ee2e300,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc260af04547c61f7,
            0x00bbb66c7a1df145,
            0x61a21a177f9c0645,
            0x0ee4a2e140cf8201,
        ],
        y: [
            0xce3770974fc6928a,
            0x7b4579b211549f7a,
            0x5314d84f4918fd60,
            0x0fdd3cfb629742f9,
        ],
    },
    GeneratorGPoint {
        x: [
            0x7c39656d7be3f86d,
            0x7e700adc94ed55e0,
            0x1994fab5e402413f,
            0x03ecf0e6e6a81cf1,
        ],
        y: [
            0x3683fdf6142cebfe,
            0xbd09d2681f86339a,
            0xebf3b76044358198,
            0x0f08dee6bfd303cc,
        ],
    },
    GeneratorGPoint {
        x: [
            0xdda6b505791b78b1,
            0x27706e8dd5e29939,
            0x13f800507f75cfd5,
            0x0f768f19daadc3dc,
        ],
        y: [
            0x3377fc41fa873353,
            0xc81b763bc9232cf4,
            0x376eea585ec80763,
            0x04397d952d48cad7,
        ],
    },
    GeneratorGPoint {
        x: [
            0x74f96961c9b56625,
            0xddec2503fef7c88d,
            0x6666f6bb6bc8fc78,
            0x0304d18683f38968,
        ],
        y: [
            0x92bc143f9915c5ca,
            0x4f53aa7cc6003259,
            0x2bf454af5bb4ffe7,
            0x01a6748fc85714e5,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa7813d91547073fd,
            0x382f8a4874a651bf,
            0x3244c144dce01c16,
            0x114277abf87a79c3,
        ],
        y: [
            0x5721ac6f01b25542,
            0x3d6798b852258c94,
            0xe7ae1b9d9c27a9a9,
            0x05ce4c826bce383a,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbc971fbb99e26178,
            0xc67d7a22e0e38f63,
            0x82f87e4c8ce5ddd8,
            0x08d3fa61a7cfd043,
        ],
        y: [
            0x7842f770e2df8166,
            0x1d07d8646fd8086d,
            0xc429758cf222af44,
            0x09643dc76b3295cc,
        ],
    },
    GeneratorGPoint {
        x: [
            0x0779a93b37eaaba4,
            0x21879bffe6e9273b,
            0xfc789ab4dc39a9b4,
            0x04949befd34e7e03,
        ],
        y: [
            0xcb4e94c30470294a,
            0x0cce9689a4ad0b31,
            0x2dec2d5d068a9b70,
            0x0dae8aff46973f52,
        ],
    },
    GeneratorGPoint {
        x: [
            0x1c5c35dedfb377ba,
            0x8c27b7049df2d9de,
            0x788fc51630729c00,
            0x11ec71c65f1bc404,
        ],
        y: [
            0x1a69b166324a8609,
            0x65d537e68024c45f,
            0x484ed17ae870eadf,
            0x0cd164e617d83332,
        ],
    },
    GeneratorGPoint {
        x: [
            0x5c83afcbcc3da732,
            0xc5ae07d81f3cedbb,
            0x768cd3ed72429029,
            0x0d8b81b1b11ca0ac,
        ],
        y: [
            0xb31ec3cb96e4bc1a,
            0xb744ce4d6944cd77,
            0xab2544e3dd9cb75f,
            0x0c5b169d62fb4a67,
        ],
    },
    GeneratorGPoint {
        x: [
            0xcb9d605d5491c35a,
            0x623f6fbf3f28a2a2,
            0x492773344a818a89,
            0x0d51b9d88db45d79,
        ],
        y: [
            0x1aad2ab3274a4001,
            0xab3fddc24b718368,
            0x0c40db32a48afeb7,
            0x07e62e66b26a1dec,
        ],
    },
    GeneratorGPoint {
        x: [
            0xfed5cb4152eaaef9,
            0xb6431ff3df3a7e8a,
            0x5ad720b17484d050,
            0x110484ac797943f6,
        ],
        y: [
            0x9d6a1d27f2c808a2,
            0x34cec9232fa1636b,
            0x569e7b329cff5bf4,
            0x0caf14d5ed1f0ea8,
        ],
    },
    GeneratorGPoint {
        x: [
            0x58bac326dff7b8bd,
            0x6057f3e391f80dfb,
            0xeef958d82ef56866,
            0x02eb37f7c4fb63d7,
        ],
        y: [
            0xb014687beffa5f02,
            0x2bce8bf3651fc59e,
            0x86a97eaed156dfd4,
            0x02b935ba451f045b,
        ],
    },
    GeneratorGPoint {
        x: [
            0x9d73e782ec0cdc49,
            0xde2d0344e6b30a9d,
            0xd468eb0bf7251860,
            0x09acd7e1da2811c7,
        ],
        y: [
            0xc9aab425864d8e7d,
            0x04e077cca5972401,
            0xdb12eb6768b1fd2f,
            0x03e19ef06ad6a9b0,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa5a6c79ac98545c2,
            0xdfb685f029f0833a,
            0x934f05ec927be0b4,
            0x11dc99ad86c016f7,
        ],
        y: [
            0x7701b4af731df5a6,
            0xe6448d750010b9e3,
            0x3f4ec22648d82d84,
            0x0eee566116c777cd,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa77a9e562d81f244,
            0x944731da1be7be6f,
            0x577ef0ab40bd3ca3,
            0x07e1927b96608f56,
        ],
        y: [
            0xa70cac708d4d7211,
            0x8d0aede6c8ce9ee3,
            0x4ce55dcc1f880c86,
            0x092442ce0f95a0bb,
        ],
    },
    GeneratorGPoint {
        x: [
            0xd2019f262d6fe69c,
            0x321543257515fc52,
            0xcb9f6a65cb35e49c,
            0x03d029cafe26b090,
        ],
        y: [
            0x7d504bb7a15ea84d,
            0xaf7ce7f60f6273cf,
            0x6f11b78d4ca4ec3e,
            0x0515e12133d7b93e,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc5174bcab337d942,
            0x842ecd1ce132abf4,
            0x7954389fd7a47ed5,
            0x0c5b9307d85de8d6,
        ],
        y: [
            0xc19d7980d6cb425d,
            0x583c2e703317b36a,
            0x78efe67224df6d51,
            0x12a6f93ba567b804,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbc48415e760c9683,
            0x7632d83671bdd627,
            0x7eba3f6b6809b9c1,
            0x0fd27c86b10990a0,
        ],
        y: [
            0xe518bf2a5b05bd49,
            0xdc1a56a501d9ca7a,
            0xece6387dbcfdeaac,
            0x055e3b062609c4f3,
        ],
    },
    GeneratorGPoint {
        x: [
            0x847a6420bf850a95,
            0xdf480fb1d5405194,
            0xf7dac37f2b5ef2d2,
            0x0eeaa28b8ae49957,
        ],
        y: [
            0x09932954516e5e6d,
            0x4e4390b9165d5e84,
            0xad0a972110719223,
            0x0a371243eccf4936,
        ],
    },
    GeneratorGPoint {
        x: [
            0x5673b3593f7c9d1a,
            0x36a4ed839d86f227,
            0x4de356f286722bed,
            0x024c81f7324541b5,
        ],
        y: [
            0x3a6b40549509d754,
            0x71ee2bb1c536a494,
            0x0032634c768d174d,
            0x0016906203393be7,
        ],
    },
    GeneratorGPoint {
        x: [
            0xcd825f3fbc3e48b9,
            0x311fd68801bcef57,
            0xbf9699d09ee2a9d2,
            0x0961c34518e32f67,
        ],
        y: [
            0x60432833e0e36348,
            0x8b2c3cf85c58f816,
            0x7f61b816b0778971,
            0x0916e7cecb52c3e8,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbf79a5506089bc68,
            0x03470171dd7e688f,
            0x8c676c067892a49b,
            0x0f9a64c7f2755a58,
        ],
        y: [
            0xa47a153c49b69257,
            0x946ee1be165d7cea,
            0x185d741c863f7faa,
            0x0fcd09968245c9ea,
        ],
    },
    GeneratorGPoint {
        x: [
            0x22af8e38db6c0f6b,
            0xf94b5279bcba79d5,
            0x727f6dd45ff19ad5,
            0x1001fde4120d0fd6,
        ],
        y: [
            0x00f37ecb9a542bf2,
            0xebe3606c02ded996,
            0x4bd6536255b7274c,
            0x04e2d9cea263f23c,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbc9ea9336d7eb6a0,
            0x63ffb7cee310e748,
            0x4b78c5bce8128c7a,
            0x01b12c3baa4d21b7,
        ],
        y: [
            0x0f6442da7bacc4c2,
            0xdccce28c455cba0b,
            0xe54a3e3544b1c702,
            0x06b1f5e814f3e702,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf014f5cbcfee8dcf,
            0xa5ba8193ec3b49a6,
            0xa9a82561ae6ebfd5,
            0x0aec5fa8fb850a24,
        ],
        y: [
            0xfd8ac0162d4be81a,
            0x19731d58971e9feb,
            0x0e075ecddfb31d7e,
            0x022ba4e63010d417,
        ],
    },
    GeneratorGPoint {
        x: [
            0x22abbc07ec813dce,
            0x7920891955e5938e,
            0xb4d495834385dda7,
            0x0eeb1a2fd6da90bc,
        ],
        y: [
            0x8912aad39e3882bb,
            0xd1303d9c9e1ddf22,
            0xd24e88d1cd581b82,
            0x115842fc697d5b8b,
        ],
    },
    GeneratorGPoint {
        x: [
            0x07e8ce8979636bb9,
            0xe8edaf9662a9f277,
            0xba8a790c8d2efaf1,
            0x0005142f239c79e0,
        ],
        y: [
            0x321aeb59191aba00,
            0xb22c3e69e0ff1238,
            0xf4457ab6e2cce17d,
            0x08f9b3a2855c2fb4,
        ],
    },
    GeneratorGPoint {
        x: [
            0x6707bc90e9ae389d,
            0x4f9a28bfc49013a4,
            0xe4db710368ec417c,
            0x11497dadf7a758ba,
        ],
        y: [
            0xdf8a7ed75c648b76,
            0xbfb7c9afe265c749,
            0x799501e39c70b12e,
            0x070a67051d0da932,
        ],
    },
    GeneratorGPoint {
        x: [
            0x27ce88981c0a1bad,
            0x85634b69590830d3,
            0x57ce118663e585d5,
            0x0ee8ad2446c2e1cd,
        ],
        y: [
            0xf080ef5090dfdc13,
            0xfeac5fac6358349d,
            0x836b4d82488e6774,
            0x0134270635043d0a,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4404d2130ad014e0,
            0x3ead69f718275758,
            0xa750aeee41340d24,
            0x0d2f996188130313,
        ],
        y: [
            0xab70573f5c6dfcda,
            0x4fa790c5f8f33f2a,
            0xb33f564af5ed1226,
            0x00a5fa3740a80c63,
        ],
    },
    GeneratorGPoint {
        x: [
            0x5485dd4789d78963,
            0xabce1da9370dcd89,
            0x128eb82f3ff447fe,
            0x113cfb73c46a56f8,
        ],
        y: [
            0xb66a3081c9a6c33c,
            0x3a402a9f4198b814,
            0x0f6dfa07212ba3c0,
            0x01efae0a8cd59309,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4a09c64a5d8b2094,
            0x7f9400e4aff9f151,
            0xb077dee56716df13,
            0x05ff322598a2c505,
        ],
        y: [
            0x2e21df3c8cbecead,
            0x6d200e7da6366c74,
            0x60a29ca25face113,
            0x10ff7b8cf3bcc170,
        ],
    },
    GeneratorGPoint {
        x: [
            0x98986b3ea617f34f,
            0x93e292c3d0b5f3cf,
            0x4b5269b049bd16bb,
            0x02bce338bc4fd019,
        ],
        y: [
            0xbdb1c1b37b3f85d0,
            0x85ec30d46058fd93,
            0xb74717d3258802c6,
            0x036a679480c19a5e,
        ],
    },
    GeneratorGPoint {
        x: [
            0x3d3a0518e52db347,
            0xc6a39426f497cf99,
            0x09a088829e2dc0ce,
            0x0d61b783d3831e71,
        ],
        y: [
            0x4988749a79dc65af,
            0x65237d7e9a813f46,
            0x76ff1f381073d7f3,
            0x01295b9fe87f6fe2,
        ],
    },
    GeneratorGPoint {
        x: [
            0x43c313ac9b3c4151,
            0xdb014fd83c282bd5,
            0xe74c60e8f456a728,
            0x0f69ce48619b37b6,
        ],
        y: [
            0x19c0438beb462997,
            0xb25ffd4788056c51,
            0x8bd21c436961e8fb,
            0x03cd746c3166195f,
        ],
    },
    GeneratorGPoint {
        x: [
            0x683e2997a49cd6a5,
            0x7ac75bd1889e76d3,
            0x7e403572e401fc5c,
            0x099ab8732bf47362,
        ],
        y: [
            0x7b578ba07b03c560,
            0x90ad804da701ed25,
            0x413172cbdeb0ac81,
            0x0e2a5d01323d68d7,
        ],
    },
    GeneratorGPoint {
        x: [
            0xe3ef50230d2d7337,
            0x3c251812e3bf484b,
            0xe69a207d78f35587,
            0x01ce7bf3752cf972,
        ],
        y: [
            0xc9398282bb492b09,
            0x254494fb3fb1c8c6,
            0xc47a66cb933783b9,
            0x104ef70e9f53ae3b,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc09c80a592168867,
            0x88bee2fc34ced03f,
            0x5a0d75778fe65198,
            0x1156ae4750e9d4b8,
        ],
        y: [
            0x8a16e469c90d1334,
            0x8bffc59796537530,
            0x09ee81bb47a755b4,
            0x06ebf299077da72d,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa47b098493b811bd,
            0xabaabec229e88be1,
            0x5e3c853894476cf9,
            0x11e6d949d3077df6,
        ],
        y: [
            0x8ab464e72b6aa21d,
            0xe6f50e5631282fd7,
            0xfa498f0da5e4aaa8,
            0x0b48bc56a8f4d0e6,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb71e64829ff28d04,
            0xa72aa5da2eb0e742,
            0x51ff11bb09c6812c,
            0x1190ea54ca66be8f,
        ],
        y: [
            0xbc9ceb294a30141e,
            0x6dd85a6996797a44,
            0x3b4e005d4d56d8c9,
            0x0a12dbb87785a204,
        ],
    },
    GeneratorGPoint {
        x: [
            0xcc900cec8a9afadc,
            0x78fdecd4f1827036,
            0x72af8a3f607578fa,
            0x0132fb6e55c87047,
        ],
        y: [
            0x3a44c4f299620657,
            0xaeb3154ebbea7528,
            0x3e637c3b67dac141,
            0x030df87143db640b,
        ],
    },
    GeneratorGPoint {
        x: [
            0x968b6c9484064d52,
            0xf9233219e9f23c3f,
            0x6741f8f66050599b,
            0x070b9adce44b285f,
        ],
        y: [
            0x8b6963dffd741fe8,
            0x0356b05a7efd2294,
            0xed056c65983250b3,
            0x125bd10d32015d45,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf4c4c466729c07f3,
            0xc8caca1df5651865,
            0xb599211541565ae9,
            0x0668a5271e7bf6c9,
        ],
        y: [
            0xb089c7ece7d1643f,
            0x55e6b79577f50d92,
            0xd58ecd88205819bd,
            0x00ebee8e49ff1f76,
        ],
    },
    GeneratorGPoint {
        x: [
            0xe123549fcad4160d,
            0x50d0be6f95b949d0,
            0x80d04be305013a86,
            0x073bf760f7eb74e2,
        ],
        y: [
            0xb73dd03c9fbfbdae,
            0x959b798e165c4c09,
            0x06c11f5e1c2d1e3e,
            0x0ca3db4d61f099f3,
        ],
    },
    GeneratorGPoint {
        x: [
            0x6398347e6d1f7e6a,
            0xcb9f2fd5053fd60d,
            0x1ff405b12ef30a19,
            0x0b05832abeb1980f,
        ],
        y: [
            0x272fe26ebf634fac,
            0xfab4ca68ee9b7a47,
            0x844e1397df8de984,
            0x07e725711b909a53,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc12743abcbc5a5b5,
            0x9b44000cee3fb669,
            0x232da53e55a1303f,
            0x05cc498b7b80c2a9,
        ],
        y: [
            0xf51fd33508f65766,
            0x67dbd2cc71bd1a4f,
            0x80b751f5a065e7a6,
            0x0cae5a8a6f3f4d57,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf3c74203ea2eedb9,
            0x3108e2354656081e,
            0x91bbdf68e0198238,
            0x0d592288150d018f,
        ],
        y: [
            0x036b7c90a9960702,
            0x44ca5697b0eaf604,
            0x2f57d450a957831a,
            0x0e6b9d76177d6b4c,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf5d2fe2a326a6a1c,
            0xf523b218423053cd,
            0x7c9967ffbcad3b94,
            0x077b7f76f1b9ff5e,
        ],
        y: [
            0x8201ec1b74baa394,
            0x40c64b9f4e2f41a5,
            0x64ca9175025dcbd4,
            0x07b29d2a646b42c3,
        ],
    },
    GeneratorGPoint {
        x: [
            0xa6e2306f14215e0f,
            0x5296f01b07df575a,
            0x70a03bc6a83f133b,
            0x0c96c9c3198301ea,
        ],
        y: [
            0x983ebd5f0d0a7311,
            0x8634e9058a5eae9b,
            0xf59334ef99a4104d,
            0x12210ead9973aa72,
        ],
    },
    GeneratorGPoint {
        x: [
            0x6c0cea1d2888173a,
            0x7b24e342f4239e00,
            0x23fc5a0ee7731331,
            0x03532be9e0afef03,
        ],
        y: [
            0xdf686ba752c7a466,
            0xc1955f047e1f0897,
            0xadcd586e2173b00e,
            0x030911bc59ab6cbd,
        ],
    },
    GeneratorGPoint {
        x: [
            0x10ab7babde51e0e9,
            0xf5bc5289f12330c7,
            0x432c8b6c53903f8b,
            0x07637d5fa7623fdd,
        ],
        y: [
            0x9ce81d4b087be311,
            0x0a599978e0994c2b,
            0xa4267febb0756243,
            0x0ae9b5a04ae37c73,
        ],
    },
    GeneratorGPoint {
        x: [
            0xd5865c0943f0b02c,
            0xb2fb5e13ba37f699,
            0xb17e573aeb27e839,
            0x0c531c0c50848fbb,
        ],
        y: [
            0xefb8df291f0c8dc2,
            0xff196ed982b693fc,
            0x3af7732604d32ead,
            0x0df9806b4967c13f,
        ],
    },
    GeneratorGPoint {
        x: [
            0xbaa4b3e03f45929b,
            0xcfc634962e411f11,
            0x138d6497570095a7,
            0x0fb3318310fb30f6,
        ],
        y: [
            0x4d8f44e1b8ae8798,
            0x8581ffed351af3e7,
            0xe66f11e0c30eae50,
            0x0db7982027324805,
        ],
    },
    GeneratorGPoint {
        x: [
            0x5b63565d1e7e7c6a,
            0x1dc0ef12b7afdb49,
            0x24ce14af631fe69b,
            0x0ef9d794baa7c52b,
        ],
        y: [
            0x88c2543af5a88554,
            0x87378e0d369f18ba,
            0xf9b21eeb9d5e68e5,
            0x0939c0152a0bc160,
        ],
    },
    GeneratorGPoint {
        x: [
            0x138dc3350f08a71e,
            0x285a4a64f2dbf801,
            0x372ea9bb65bedd65,
            0x09e96d060524a3a1,
        ],
        y: [
            0x1fc864821d00832f,
            0xf478acecf7d0028a,
            0x90a62469c4894a8f,
            0x02f27a8ac8f84ad0,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb4ecbcfd0a9e3360,
            0x1f6dbd3bb066bf43,
            0x919c4541cb2a24e9,
            0x09370672dd772e4b,
        ],
        y: [
            0x9d50e2745fe252dd,
            0xd9f50db7a150a523,
            0x04624e056ad70c9e,
            0x02fc106e2f1259e0,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8ea3228857dfc41a,
            0x1c9db5876f731df6,
            0x894d367f25d676ef,
            0x0d3eaa7be28ee281,
        ],
        y: [
            0xbc0282c52fe47b64,
            0x32914bce23cb388d,
            0xee7ddab2781adf1f,
            0x127b290109da27ab,
        ],
    },
    GeneratorGPoint {
        x: [
            0x375ad5a7350c6a56,
            0xe4c5f035f32be31a,
            0x68083716fe531393,
            0x1267d1b0006d079f,
        ],
        y: [
            0x132729f3510274f7,
            0x1272adfa910b9a13,
            0x06252e2e1fb9af27,
            0x12314a1821f0d967,
        ],
    },
    GeneratorGPoint {
        x: [
            0xadddae18cf1dd025,
            0xea7fbc5190f59e7b,
            0x84b6d621f0685cfa,
            0x0c874520440f8ecd,
        ],
        y: [
            0x8fbf651f3e4d8b47,
            0x3d218c3165431c04,
            0x18584642c8aa09f8,
            0x0f3384bcf8262e77,
        ],
    },
    GeneratorGPoint {
        x: [
            0x444c8a2d268ee05e,
            0x2bf3bf9817bdc09d,
            0xd5523a50fb7de5c8,
            0x02cd73dd8b1768b9,
        ],
        y: [
            0xde347266faf9607b,
            0xc4bcecb4ff681882,
            0x9fb8c689b7b43dfb,
            0x0d306f035a8ed2cb,
        ],
    },
    GeneratorGPoint {
        x: [
            0x0dfae7ddd9b8c448,
            0x17f955eb5bfe59fa,
            0xebff035928b02556,
            0x09e7195bb8ac465f,
        ],
        y: [
            0x36a546e7daf60021,
            0xc470e0b3d50cad2f,
            0x33cda23cf853ce9b,
            0x00ce295ce238d1db,
        ],
    },
    GeneratorGPoint {
        x: [
            0x3fa4e7a3abb98951,
            0x548235d2acecd47c,
            0xac5580d23ad3a1c3,
            0x1077f951a355ace0,
        ],
        y: [
            0x8d3519a7f59c7ad9,
            0xc481416c3ba909c0,
            0x31167f5e51af959b,
            0x010691a7dd7c52ee,
        ],
    },
    GeneratorGPoint {
        x: [
            0x39d0e28e5365a059,
            0x3670736f69e2e27a,
            0x05bd71bb4a3b33ef,
            0x0e3cf64b62a7aee0,
        ],
        y: [
            0xd59151c00ea074f2,
            0xb79c8af65e25c2c2,
            0x0a58c8764f837cb1,
            0x0d07253d5f7fcf33,
        ],
    },
    GeneratorGPoint {
        x: [
            0x1ef8c28a5c6acec8,
            0xdfcc596a06ea657c,
            0x472aa534d7cd22c6,
            0x05827cb8d0a5b42f,
        ],
        y: [
            0x412cffc8cff32d88,
            0x1fb39d494e43e2c6,
            0x72adca69e4a272bc,
            0x1199090cf08b2c40,
        ],
    },
    GeneratorGPoint {
        x: [
            0x4a85fe058384d874,
            0xb635a82e17f3548e,
            0x167ac6159a585158,
            0x0a63a5bb7a9cbc6f,
        ],
        y: [
            0x8937df72ead9d30e,
            0xd285360038514afe,
            0x2561308d283d719f,
            0x11477dc8012971b1,
        ],
    },
    GeneratorGPoint {
        x: [
            0x91f80731346a624b,
            0x0d3d562df5b2afe8,
            0xb2544caa53313132,
            0x0741110e835392e1,
        ],
        y: [
            0xd94eae7d2f20eb58,
            0x282a3eb95040affc,
            0x0e38b59f310c6968,
            0x019ffaf79d55bbbf,
        ],
    },
    GeneratorGPoint {
        x: [
            0xb952cf0fc8c95582,
            0x168a7ed238d03161,
            0x0c9a35b4845cd3c8,
            0x0ef16f5893cdcc9e,
        ],
        y: [
            0x18f02c469977c2d4,
            0x5a004a51f1a7e78b,
            0x8617c3b77ec7c3b9,
            0x0fc48cf91079a435,
        ],
    },
    GeneratorGPoint {
        x: [
            0x17e440b320202d87,
            0xe0bc0b9c04ddd567,
            0x7ac0676dee16b8f6,
            0x039e1a52a6cedad1,
        ],
        y: [
            0x13829c301ab0f5dd,
            0x2a5f363433834bf1,
            0xa2e20e38047abdf2,
            0x106427c12b32ef67,
        ],
    },
    GeneratorGPoint {
        x: [
            0xd0c3db294e12ba7a,
            0x4d347dd56a867ab2,
            0xf0661ae87e8cb521,
            0x016168d884baf8a9,
        ],
        y: [
            0xb8d65b9e58227e69,
            0x089ae4439e05d3d0,
            0xf3a026a92cc6a8d9,
            0x0e0c6e5575397872,
        ],
    },
    GeneratorGPoint {
        x: [
            0x90601bd55a1be455,
            0x7c917381d98f581b,
            0x2631ffe4a322c57c,
            0x06cc908c29010167,
        ],
        y: [
            0xb69e770a1762f4ea,
            0xf9dfb5ba630cdc57,
            0xa49d49db27c382ec,
            0x058597b32bbdc893,
        ],
    },
    GeneratorGPoint {
        x: [
            0x516eaedbf7b83e58,
            0x24890fb2012f4fed,
            0x2748d2542d27d673,
            0x11fa673ab4070fca,
        ],
        y: [
            0x862a0e3334fa1148,
            0x7f05c952d69faed5,
            0xd05649d809824641,
            0x0198b9a6af4f010a,
        ],
    },
    GeneratorGPoint {
        x: [
            0x36b21ff4cc78e3f6,
            0x57b75ea70f85ad64,
            0x8bddf6726e0598af,
            0x0294f6d3556e3e10,
        ],
        y: [
            0x71921dd4d0cad6df,
            0x652c1db4cd51d4b4,
            0xda4e394f510dbafe,
            0x0b753238b9b8eee0,
        ],
    },
    GeneratorGPoint {
        x: [
            0xce337d3c16e1f9b7,
            0xa1d745e7ae1221e6,
            0x98d1ae0378a98bb2,
            0x06cbb9c49d72a12e,
        ],
        y: [
            0xf1aaab2ef4c5df36,
            0xe0537b6a688ec5cc,
            0xce6a57855d924d55,
            0x0b5b1b20f4388f63,
        ],
    },
    GeneratorGPoint {
        x: [
            0x1332e92a29874657,
            0x288f2e04b6bbf868,
            0xd4024b6d5dd93d40,
            0x060712c023d32783,
        ],
        y: [
            0xfeae6e2186f6d874,
            0xadf5869a3f6ddb7e,
            0x54dbef2a90161dfe,
            0x0c400a3326f6f57e,
        ],
    },
    GeneratorGPoint {
        x: [
            0x609f53c327b19ed5,
            0x7c8da455232a3f26,
            0xb20cfd9d88d3f09f,
            0x088d0f487d6fb611,
        ],
        y: [
            0xaaa2fc02947bb7a7,
            0x125323031a45ac75,
            0x53673d49a1230b93,
            0x069a7b6eea58248b,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc9c553795e8b7de3,
            0x9886f758800127cc,
            0x2bf85e5d97a20dca,
            0x0aa4ae38af239706,
        ],
        y: [
            0xc468e6c41ad8dcac,
            0x30d1f632b1814218,
            0x9aa1c6537519fbf2,
            0x07bca2ecb02d5bbb,
        ],
    },
    GeneratorGPoint {
        x: [
            0x912c9742c8fac60b,
            0x5d1b8186d435e539,
            0xed9f532184f178c0,
            0x0c84b84bc59ac426,
        ],
        y: [
            0xc7a688d9283e4fd9,
            0x6caab63aa0317a2d,
            0x749345578748b7e6,
            0x0c92275d2a0343ab,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc7255433300bf6eb,
            0xca12f7a5b6358ca6,
            0xc2b8dc5980efd285,
            0x03ea2158308f7286,
        ],
        y: [
            0x6fcaddc76a4d2df6,
            0x79981214bb0cd7a2,
            0x9860d39801108d8d,
            0x0627c9594ead2ec4,
        ],
    },
    GeneratorGPoint {
        x: [
            0x8071ba0f90f920bb,
            0x10765da6a3989b8a,
            0xf86ab09acc1f6bef,
            0x0f69f4d47bb64fff,
        ],
        y: [
            0xcfc13d38e57c455a,
            0xa36ef4c5fc405988,
            0x30883886f49425a1,
            0x04e19b7e338f2074,
        ],
    },
    GeneratorGPoint {
        x: [
            0x5c39e34abdc40239,
            0xee14dbaf07cb9d80,
            0x44defb1b67311d3c,
            0x095bc478994b8d59,
        ],
        y: [
            0x9ab7a07646cf0092,
            0x086276b325564e3f,
            0xa4660c2f945edd2b,
            0x0e4d1c8b1401c343,
        ],
    },
    GeneratorGPoint {
        x: [
            0x47018d3dd77e81d3,
            0x92b9918fef245df4,
            0xb95614303b1220e2,
            0x058bb89507c2b02e,
        ],
        y: [
            0x791edd2f0f15e1c7,
            0x37b1856f6e59aa49,
            0x2c2635c879409656,
            0x0445e7aaa7682925,
        ],
    },
    GeneratorGPoint {
        x: [
            0x78f71a2716c80214,
            0x53498556bef96178,
            0x0c977375f66c6b1e,
            0x0bab94dc587867e7,
        ],
        y: [
            0xbd1fc59efa8cedd4,
            0xc92ffdc9c4889592,
            0x4fea1011d5531ae2,
            0x01b26c5b4917343a,
        ],
    },
    GeneratorGPoint {
        x: [
            0xc33c65e8ac64dcbb,
            0x21c553923bccb081,
            0x25b6fe62ae1e5a01,
            0x0993e114c93e9afd,
        ],
        y: [
            0x842b44bd3c112e9c,
            0x627e82506cdf6cf9,
            0x28aaae548a9030fb,
            0x06e8889207c0cba0,
        ],
    },
    GeneratorGPoint {
        x: [
            0x3d0f55478cc0888a,
            0x66a4c8a508196cab,
            0xcb475ea29b5a06ee,
            0x00ae4b71357d311a,
        ],
        y: [
            0xc46f1714d889225c,
            0xeb6d907e1a12af70,
            0x737d4cce1e180815,
            0x0a24913074a17a15,
        ],
    },
    GeneratorGPoint {
        x: [
            0xf7fec045c5e4dec4,
            0x2e01e4465b5c18ee,
            0x25c52b71352d8834,
            0x01f3433494922027,
        ],
        y: [
            0x1d699d8d99071911,
            0x11b4c8defbd45dde,
            0x231c41376ee13ee3,
            0x0442d5cb7880ae93,
        ],
    },
    GeneratorGPoint {
        x: [
            0x229cd870d6e56730,
            0xe1786382407c2de5,
            0xd35fd7f7b0b723bd,
            0x09d3e6053693554e,
        ],
        y: [
            0x412619cb996801d3,
            0x31af1fa536d3bcbd,
            0x5c7885083046471f,
            0x03e3241f0b8dad84,
        ],
    },
];
