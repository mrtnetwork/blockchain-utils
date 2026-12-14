












use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Point;



#[derive(Clone, Copy, Debug)]
pub struct Bhp512BasePoint {
    pub x: [u64; 4],
    pub y: [u64; 4],
}

impl Bhp512BasePoint {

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

pub const BHP512_BASES: [[Bhp512BasePoint; 43]; 6] = [
    [
        Bhp512BasePoint {
            x: [
                0x1f14199dbafd74da,
                0xa312125f2b6d1449,
                0xd174dca975e2add0,
                0x028fe8f132b772f1,
            ],
            y: [
                0x0d590a4e451f6171,
                0xa7ce51b7a1f89231,
                0x9aff63a6fba71334,
                0x0d9d2f96c77581b1,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xfd356d8e72c202a0,
                0x28b6bb8a0f955261,
                0x1a335ef140b1d6ce,
                0x052336ddb81f00d6,
            ],
            y: [
                0xb9d1b489d3e248b5,
                0xdbd67d92c4c74056,
                0x3d19691e1aef7493,
                0x0552613a99ce64ae,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x38961a453d6991a4,
                0xecca0b1643fb87e4,
                0x67ddb9e5d3be5a03,
                0x03a223625d87ae2f,
            ],
            y: [
                0x15d9260608e6ef61,
                0x0442bec39f8f97b7,
                0xaba8a352cafc29d1,
                0x0c3f381a126d44a6,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd4b8fae093989c82,
                0x02e6e62ef59129f3,
                0x78c0257ae3055bd0,
                0x04ed709c84565dc4,
            ],
            y: [
                0x14a3e6719397ab88,
                0xdf8977e7d4636892,
                0x2a6de08dbc62c3c1,
                0x06294d2311a0b5cc,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6c6982c690e09a48,
                0xe24d70a9912035b5,
                0xa89aeb33d7f3ebf0,
                0x0027a58a8a6320ca,
            ],
            y: [
                0x274de67dd91990ad,
                0xe3568fb59021bcc4,
                0x916928c095d08240,
                0x048f5d606fe32680,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x2975ef8438ab4e04,
                0xe2b76d46f039f6a6,
                0xf0e1c890e0c6dd39,
                0x061a9f05382f0fda,
            ],
            y: [
                0x47c483e4cb154990,
                0xcb14c78ce789f6c6,
                0x8f30cd9d5cf8592c,
                0x073b3515d6944aae,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8cae5d99d8bbf62d,
                0x7525df934ab2eabe,
                0x1c811a3847b6224d,
                0x03e55002de93c6d8,
            ],
            y: [
                0x7fbe10c01f29f887,
                0xb6423b91f83f850b,
                0x5fd641bffbd0fdde,
                0x0d28730a4f346e2a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd1ff18003431f2b6,
                0x10bddf8efb21ce37,
                0x4b650fc6445cd3b9,
                0x03c7e783e8b98e6d,
            ],
            y: [
                0xf56e8cfa0c792bbd,
                0x05f747b18ee7c7f9,
                0x8b3ee1c43036ba33,
                0x106e321a18dd069f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x674840fae17a2ef4,
                0xfd98d821a11e9b25,
                0x3249350cc9e33073,
                0x000fabeda356c656,
            ],
            y: [
                0xe4661d119ccdcf33,
                0xf3fc89c28b292e3b,
                0x457c9f0e8ebd2cc6,
                0x0a9f3c1c59c55835,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc11cc570e6b322de,
                0xc072f54ecedd0c11,
                0xbe6becf5da830b08,
                0x1059733eec02b837,
            ],
            y: [
                0x4caeed9ef6d14c84,
                0xf22f8dbbeeb5bc08,
                0x9677eb4174fb86c1,
                0x04ff50a311972b5d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xdb116bc183f38931,
                0x8d684d2351bd5510,
                0x08082c898bce6384,
                0x1180f55508b62027,
            ],
            y: [
                0x6b5958228a9f4a92,
                0x07193981aca5e6e9,
                0x20865550686f14ce,
                0x070889c2d0bab620,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x26e72ed44b87a517,
                0xa4b679277b96c232,
                0xe53e96560a0a9691,
                0x0f2aec83d63923dd,
            ],
            y: [
                0xfb2c61b6e8e5a507,
                0xcd6ae2dba1bd0454,
                0x059cb2fbd4d41d4c,
                0x05912dcc041a1cce,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x45f4d032237eff17,
                0x64390222fa755aae,
                0xe7de3a7fa08b13ed,
                0x010ff51a22025fac,
            ],
            y: [
                0xf13772c56c366b48,
                0x4206e5b6bf0a0046,
                0x0b584d9cf39271bd,
                0x0459d7d07750f4ca,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8a70531864a75de2,
                0xaeab019f6bfd4c54,
                0xe063a024dd92f653,
                0x0d3039fe921c9191,
            ],
            y: [
                0x09f2271f17601810,
                0x9d586c6149e8efe3,
                0x610e7d2155e186bc,
                0x029e27de5e1be94c,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x98a13c8a852fcc61,
                0xcbf47b5850a759c4,
                0x99cc14c155840ff1,
                0x054d2d28273801e5,
            ],
            y: [
                0xa4c5174c5a211e30,
                0x7640b4f535bfdd7b,
                0x292902b9c75b1799,
                0x05c96c2607665e99,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x65dda157c04a20f6,
                0xa403fef4c5157ce4,
                0xa8a41c46e2d9f7df,
                0x0859e6dd45706824,
            ],
            y: [
                0x8fad2e9f2b0c147d,
                0x03236bfcd5ffddd1,
                0x5a3e61bcea319959,
                0x09c5a50ef1b372a2,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xbf175b05440546d5,
                0x3fae1bc22332cec4,
                0xe1a9fb853984b14f,
                0x0cf6a50ff7d3e704,
            ],
            y: [
                0x9965fb7a0d467467,
                0x104f1d5da1295ba7,
                0x5bc0c256be21e9e0,
                0x0e0c47c0359bd31e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb5ace4d957f151ba,
                0x2ba2d8a08811e05d,
                0x2e479eb5d27e8f74,
                0x09e8b34907f31647,
            ],
            y: [
                0xb9dffe5575684f14,
                0x02eee984a0ba5697,
                0x60bfacc0c13278a5,
                0x0de63f86963c4d31,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8e1c159b966ad69c,
                0x33afe1df4d887c9c,
                0xe7261b290daa81d5,
                0x0f2590e83608b612,
            ],
            y: [
                0xc9be98f5909c10cc,
                0xf9a57167bcfdd8b5,
                0x483f9299be2d5645,
                0x09b8ec5cc8579874,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6085e3a54c761471,
                0xdc1c510ffa20d9a7,
                0x136b902fc55c4ca1,
                0x048f8fc7825dcc68,
            ],
            y: [
                0xc6c14ef2f3b33f31,
                0xd033f3eba7e0c41f,
                0x3b8ba3e972d36b7b,
                0x115db9e6c29955de,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xbd1af681544e37b5,
                0xf702b9f2a2eb2ba1,
                0xfc6ebfe7177ed028,
                0x10e7f55d15a73c1e,
            ],
            y: [
                0x4be773a0efad5100,
                0xbf09841acc8cfbc3,
                0x154602c14cb2d967,
                0x10dd8a9ed342747f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x09d186b569602f89,
                0xe89fa7a4db81464b,
                0x879ced53f6e87571,
                0x0a3c0bbd8efcf3c9,
            ],
            y: [
                0xa4158d94b90df8d3,
                0x09b4bb02c8d5136d,
                0x3ffd70338c2c5cb6,
                0x0039de0c6b9e8487,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x2c4b694e074516d2,
                0x0d0f1747864e8f18,
                0xcffdd68967e5ca4c,
                0x0b867481710f9c37,
            ],
            y: [
                0xac990ca043448f16,
                0x139f5caafcfc7a94,
                0xbe7973f955dcaaf3,
                0x08eb41117e1e623b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8b9d9cb42bbfb0b1,
                0x4e3140fa29305150,
                0x3b781a6137f22f43,
                0x0298a298809087da,
            ],
            y: [
                0x5afc039de078cf18,
                0x329a67a72c416765,
                0xbf2163abc7c58b56,
                0x09d931edff65fc02,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x65b2cf243b3b8574,
                0xece8be3f02bda5da,
                0x92d8a5587c86ab9c,
                0x0fb7c7ee7f7bf9c7,
            ],
            y: [
                0x72e66eeb43dd5d14,
                0xddde40893cfb0e1b,
                0x76a0249c0384214c,
                0x0dd916766c99872d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x68d205d215d65d44,
                0xa99411b21d270b90,
                0x7e7fd95b0c6f9f95,
                0x083a4eaabee02484,
            ],
            y: [
                0xaf706f76233da61d,
                0x387477e560747062,
                0xc380ab4ad2ffb5ce,
                0x065485ca8eb9cf75,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x67714e1708de51d3,
                0x058b49345b9c1458,
                0x691486879cac5c1a,
                0x032c885f7d242173,
            ],
            y: [
                0x5fed69f981ef0ea1,
                0xb3703aabe69d5029,
                0x23739bec0d5cad1e,
                0x0eaf30cb49bae41a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x712c21f72ebe0205,
                0x6c72297f782085ae,
                0x142caf09cfa6497a,
                0x0f550c0d3574b29b,
            ],
            y: [
                0x15bc80db9bfe83d7,
                0xe5d7f118cf8e9972,
                0xc7858b90ae470777,
                0x03bb35830e6c2712,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6eb73f408efc6427,
                0xc2520b44cf35cc04,
                0x6f3fb23d4620971b,
                0x0f459d3551aeed01,
            ],
            y: [
                0x53ec53389cc13fa8,
                0x06153bb38b77e4d3,
                0x81d828c77c1ad611,
                0x0711a0c35aff3d71,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x72c7bc65a74cee37,
                0x556c2a74fa52847a,
                0xf38f3aa21f841c29,
                0x02f23dc1732232ff,
            ],
            y: [
                0xee71481d63e29779,
                0x025fe99ae7ae5b8f,
                0xb4045fdd706bd307,
                0x0018baf368bc1fae,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf5f48d9d5d28ba3c,
                0x896f0985e1a6e3de,
                0x18d0b28d42c9c661,
                0x061b40da5ac647f6,
            ],
            y: [
                0x326862d05af79cc3,
                0x059b814b012b09fe,
                0xb291f69d2d45669d,
                0x0d57dcd91fc11b41,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x4dc963cbf7157ebd,
                0x968e5db411886554,
                0x51c00cc8d5617c53,
                0x029393ef9665d23a,
            ],
            y: [
                0x5f66958333b94e1c,
                0x2617b38e16549900,
                0x43884a882ee9cb78,
                0x056a760292596b9b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5bf669845c89d272,
                0x93621bdb282792aa,
                0x87d499a1dc8a437b,
                0x015842309c4ab647,
            ],
            y: [
                0x2794b54bf5883703,
                0xbee18c99a6b1e8b9,
                0xbe487d9e93bc268c,
                0x07450c8bbe62e97a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x421192b2448ff976,
                0xb314b5073c43b6c1,
                0x9d93428db3e5aef9,
                0x05156ccd1944bdb1,
            ],
            y: [
                0xbfdefb0118893324,
                0x01a49235df0c5946,
                0x83ae2c3b790b1afb,
                0x006ea9d0d53c2f00,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x840575ddef7cba51,
                0x7677582451c0e3e7,
                0x7016655271eda087,
                0x0a7e5713a68a0e54,
            ],
            y: [
                0xb2a2165b6667dc93,
                0x0e55740d497f120e,
                0x71398d9c8ce0e751,
                0x0a4faafc4c7c900d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb530fd6ee289900f,
                0x5eba97160f7f6a1f,
                0xcd0ff5e57b4594d2,
                0x0c22e3cd49976327,
            ],
            y: [
                0xd272b0b808634a44,
                0x3a2c10e5d55bcd95,
                0x2a09a9a2d4edc551,
                0x0dd8ff282249cf23,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x71a307a627c7bd42,
                0x4fad0f6a46731407,
                0xbdaa37cd5b51585b,
                0x06ab53be33273e13,
            ],
            y: [
                0xfc28abab18b39be3,
                0x51a563578fed044e,
                0x34601f06ed8211cf,
                0x04f16815139b28ba,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x48c2032ae6e9ebd4,
                0x3f609ea6dca1b672,
                0x8c0842d7ac47f475,
                0x01ec006c73aa915f,
            ],
            y: [
                0x6b3db3abe881d5bf,
                0x7308b7f99c607e84,
                0x8da83fa1b8ef1473,
                0x1205d10fe6c4d575,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb2b8e7cfbebd7362,
                0xfd5076af0582d7c1,
                0xba3be07ade05ee83,
                0x05a42f03e7142b7c,
            ],
            y: [
                0x0ca14f61b409a9d3,
                0xc8935c1b20f910c2,
                0x1838608afab2efc5,
                0x09f254c941cbba98,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3bbe21ae8c1ca283,
                0x0403ac4ac095e569,
                0xf174a9470cd0b9d3,
                0x0a7db3fa364a273e,
            ],
            y: [
                0x35e872dffb1feef5,
                0x1844993785e86994,
                0x3ec34e4c244df2a0,
                0x01341e537cb74163,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x71caa1784bede578,
                0x130783051c0402d4,
                0x663f78f9a4ff310a,
                0x0b524cba84e941ce,
            ],
            y: [
                0xadd68434e15e0411,
                0x8a82e35a97c93e59,
                0xff8584e6407b4610,
                0x0619fd0b8e39656d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3d671183347ef03c,
                0x67ae6a56f75cc24f,
                0xa94a36483f237d04,
                0x0b78c44c92b0eec3,
            ],
            y: [
                0x617d1ee27e4e7be5,
                0xaf93cefd0c5ececc,
                0x657ba06633afc5d7,
                0x01359a030617ce4e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8015c6dba191b2fb,
                0xe96d11ea961ac158,
                0xa9d28dcc5706bc6e,
                0x027c500767737529,
            ],
            y: [
                0xa03ffd78a1a76d0c,
                0x4cdc84be4c91686a,
                0xe9204a80bd7b8849,
                0x01cfddc25d76f970,
            ],
        },
    ],
    [
        Bhp512BasePoint {
            x: [
                0xd655d40b3fd466ed,
                0x5ea2541659722093,
                0x47c39ee9b8c3e09f,
                0x028705f901829fbd,
            ],
            y: [
                0xcfd943b59fe5e7d1,
                0x1f0fd9ecfa194b8a,
                0xcf0e17a16cd96f90,
                0x0da18921c85009fb,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa1a2686332d3db80,
                0x61d5f374decb023f,
                0x2fb12d1884def1bf,
                0x09a405dd38aaa764,
            ],
            y: [
                0xfbe416e6160b737a,
                0x0a6f1c0fcccf2a1f,
                0x00ff79323f503bbd,
                0x0ca428ed4b07366a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x98d4d1226a288e43,
                0x7d19a8e01cecdf92,
                0xe6f615e2d46ff4f2,
                0x031255ee1a9fb32f,
            ],
            y: [
                0xfcd0291aa0d610d7,
                0xfbab6a21d6cc0a6f,
                0x9a5ab65ddcc9ce40,
                0x074fde8e502cf24b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8b68636c56ae9504,
                0x7f18d8f25cb1531f,
                0xfb6767ac5ba2911e,
                0x11a4a7422f795f1f,
            ],
            y: [
                0x30022474b723c6d7,
                0xfa3cfcf6d7d52140,
                0xed09947c71094bdd,
                0x0aa9617b967b24e7,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xaf9774a80557aba3,
                0x71c2e7b0333140b9,
                0x0b9976e193567e98,
                0x11b287966c2e09b2,
            ],
            y: [
                0x169f3afc61b3913c,
                0xcfacb29d128fb6d5,
                0xbdce360a27d3a140,
                0x0a066eb3a3cae6d8,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x12bca97350e4e403,
                0x6522d0d0d09331ea,
                0x80943d57402b40bb,
                0x0d40d88f7c77f7c2,
            ],
            y: [
                0xe01ef36ba495c126,
                0x54e5f5ab5ac59d9c,
                0xd7cff3be8e4a36b5,
                0x08cfa2f57c46f13a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf9485997ba98a2a0,
                0xad598575b1e6d5d3,
                0xee05eaa1013d1a39,
                0x11876fb37e9fe4ab,
            ],
            y: [
                0x6bd735d02213174e,
                0xb3d3552cde063cc6,
                0xa1f45057f0002cb4,
                0x0c3211f2a0c6dc0a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5ded67e009986f73,
                0x7fb3fd8735277a8e,
                0x7647ec3d43d76d6f,
                0x0daf2b5b500082e8,
            ],
            y: [
                0xf3d6d866e5bb7c40,
                0x97dc0e8e8005b2be,
                0x1ef3822cc5a04476,
                0x0c7ca479d798019b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xe5f74e9052de597c,
                0xb9fce97243c38b3b,
                0x9af4135ea798b450,
                0x013faa59599714d9,
            ],
            y: [
                0xf4c5856945fcadd8,
                0x2ff54de26fbe9bdd,
                0xa2b0cc0a909c9023,
                0x0a256eee728d1afb,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x236dcc43c378da11,
                0xc5e3023db401ebad,
                0x34326f1ecf63dd3a,
                0x00870f42c9002c91,
            ],
            y: [
                0x6cdeeb3eb9881b12,
                0xc6853b0b64279b45,
                0x3186245f211a13ab,
                0x0aeeb72a6a5c8752,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf9ee9a8fdd1e717a,
                0x2d4a19053d968414,
                0xf962d4ce179f5630,
                0x064c17ae39aa7733,
            ],
            y: [
                0x60b8389cdaa55190,
                0xc8a96043d2ad776c,
                0x7f49ecceaa9678cb,
                0x0da7f2921debad56,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf487891b6006b135,
                0x933760905587c480,
                0x6f7a1c43a604d982,
                0x08d7e1f67d938daa,
            ],
            y: [
                0xaf59c6245c37f77d,
                0x06aa6c4150b8d531,
                0x10caf2dbec774d98,
                0x0d925fc0e4765acb,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xaee814321df71e1d,
                0x8dc28ef659364e12,
                0x20da9caf8826b8c1,
                0x09b4dc7d4ce11eb2,
            ],
            y: [
                0x510dc20bd1d97f8a,
                0x5397c158a4d8e4c1,
                0x629afbfc20da312e,
                0x06d50a0f02a28f7f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x318b6611bedaab49,
                0xa5a3eaa79652dfa6,
                0x4cc43b6741aecf9d,
                0x000ffbe05757fe84,
            ],
            y: [
                0xf09ea130196d0c48,
                0xd07c830ff30f287e,
                0xec259bb96df65d4e,
                0x0947e99fbf73ba12,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb9ac18e06fbbee1c,
                0xcea8712d9722174e,
                0x2e076dd1a1934c4f,
                0x0b41c610513530ec,
            ],
            y: [
                0xcf3d67151e6d7a43,
                0xcc1e6ef5e26c1fa1,
                0xa5831cc413b5161f,
                0x0a58bb79d320a0f1,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xbf8aadbda87969c7,
                0xfd021594d6326530,
                0x1bf25d14a0d8c0f8,
                0x0c1e4679e6b910e0,
            ],
            y: [
                0xa6a68c16a6e07d10,
                0x5bd36b4d0cb7a0bb,
                0x914d51901a57536d,
                0x0ba20005e51b8603,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3fee24ce9acb263e,
                0xe207d24f8fd11f2c,
                0x59c6dcc6ce79efcc,
                0x09141b3603b0ab7b,
            ],
            y: [
                0x630b384e443ecd8a,
                0x98675f3c81c821ee,
                0x38ae75290d27aba9,
                0x041c15e2f4f74a8c,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x228990403520d3d1,
                0xa4c8a557380be1fa,
                0xee31dcd8e6fb04af,
                0x0f303c2aae3728cc,
            ],
            y: [
                0x7a9350c77414acbe,
                0x0ecd0a356d54cc96,
                0x4b0838fb5d316f3a,
                0x10a42ef4f0c6f29f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xe123a172cb6c4fd6,
                0xb2aa1acca8be4a3b,
                0x4b82826834c78c1f,
                0x0f6ca454c87cf32c,
            ],
            y: [
                0x8f5c7c2c7b187b1c,
                0xc8cf2f6c7e419293,
                0x45ff9c450f618152,
                0x0ec0e7ae7a3ef483,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5f85d082dc5e737b,
                0xa0a4a1f13ac2dfd9,
                0xc3f855d89b15f87f,
                0x0a3bd7c03fe6e01a,
            ],
            y: [
                0x01f5faf0428b7c55,
                0x72ae8992f3c05b83,
                0x4079095131e6207d,
                0x0330efa8d573b052,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x872611a91e01dba7,
                0xb835bb103ed32184,
                0x35afa3dcfff9fbfe,
                0x089ee941b079385f,
            ],
            y: [
                0x46bac0b89787efc6,
                0xacc147a86231fdf3,
                0x6fd44c0522c77b39,
                0x0ba39b01f1feacc7,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x4110b4f323f44f51,
                0xb2422346eebab29a,
                0x18e49424d8b5005c,
                0x06ddc90bc08900bf,
            ],
            y: [
                0x10bc7a873369317b,
                0xc8cc1ba55a24140f,
                0x3d79cb66c9993ad2,
                0x0b84b96eaeb13219,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc77f8f79aa8aae12,
                0xb08b209cdd768072,
                0x3f61708c05a9cb6e,
                0x01826c4ab9591cc9,
            ],
            y: [
                0x2fd3feb30c9a69f8,
                0xaf32bc7ff9c33b11,
                0x6b83d126b1ee5db8,
                0x0761b22f1fd892e3,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x85064be05e562cfe,
                0x7049d3399485456a,
                0x5e861cb03fd839fa,
                0x035c22b9703f67eb,
            ],
            y: [
                0x7357c620ee435d47,
                0x30dad895302d710a,
                0x022574d6ddbe6e19,
                0x07877c197d1c2048,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf2cd90db02a45901,
                0x3c469e7ab22a6d2c,
                0xa586570b7431ba88,
                0x077a5051a4b545f1,
            ],
            y: [
                0xaa7fa7170d8361b9,
                0x997f9cd381de8dde,
                0xd46ab74cb31b5d96,
                0x04ef41901eeeb6cd,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x51d52711b84396fa,
                0x77fe15d11664f2e0,
                0x87ae1cf71fa571dc,
                0x05db4cd180f32cf1,
            ],
            y: [
                0xc45358717bfa1435,
                0x7d45fd721c13f83f,
                0x239a7e30d46d5802,
                0x079928e0256ba41f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x62e918f6f1572711,
                0x1037affb7fa04918,
                0xaf6095414dbe6268,
                0x07e413fdd5840ec4,
            ],
            y: [
                0x2ca69450408f5a6e,
                0x8062bafc535ad9a2,
                0xc684f1fd2dc3239d,
                0x084221dd06dc975d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3fe0f0fab8702531,
                0x94d29783205fdc76,
                0x1a63b9a01eaec41a,
                0x079a0b2d7f2c93e5,
            ],
            y: [
                0xd77c3f049edf38ee,
                0x774a4ede4de57743,
                0x016221b0772d0e46,
                0x110ea17c8746d578,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc8ea179943c7b963,
                0xa52438472da75131,
                0x673336de21a733cb,
                0x0a338cd8acf0b5ea,
            ],
            y: [
                0xc5b35632e71fffec,
                0xf07d2d1c6c102505,
                0x946a54c3c6e9f4da,
                0x05eeabb92d7a4ade,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x03b23b653f21777d,
                0xf1f4e788cdd58f58,
                0x5bbc5f8ed5857dab,
                0x05e3184b93aafba5,
            ],
            y: [
                0xa1b3017a4baa5d8d,
                0x227de5c7151ec516,
                0x343988fafacbae88,
                0x0b8f2194abf8ba58,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9f60cd4e34128955,
                0xef024974d42aa46a,
                0x33797e8c8be777c0,
                0x0e89879abfd5d260,
            ],
            y: [
                0xe6cb9f52a3485ba8,
                0x4782e8998a0786ae,
                0xcb5678e55f0d7c1b,
                0x03946a592a6498be,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xabbff29283afe688,
                0x71d02b28d20dd40d,
                0x6a50c6cabe430532,
                0x02bf28b51fb92492,
            ],
            y: [
                0xd13837d3079a6fef,
                0x25d949cfb0ba9083,
                0x1b350abec1f197ed,
                0x0bb4194afab6cb33,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xe5ef8b423ef42977,
                0x9f35083e4ca3d8a7,
                0xf71c8527cc7af277,
                0x0e019ad738b7cbb9,
            ],
            y: [
                0x8852a978bb276850,
                0x8b251fbdf74c790e,
                0x2ba0e55a9c1ff1ba,
                0x05391917bcab8d30,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xac3834bb89437084,
                0x254a2dae61511502,
                0x9b54bd8913996a27,
                0x107429d50f42f539,
            ],
            y: [
                0x0e24624d3e46df52,
                0x0f4d48ab44f7dadc,
                0x17700bf234d74861,
                0x0d71627ac0b3e447,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xbd563123f4633eb6,
                0x323c395964a3b581,
                0xdb7e70e8c693bc18,
                0x0ddd1bc80cb263a8,
            ],
            y: [
                0xd2346fabc8d5e4c4,
                0xb17070429cf605e5,
                0xf77730543c3e9806,
                0x0d179b648e43f31d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf08943ceeda59a22,
                0xe8a68f9ddd634dca,
                0xa3746dd56a81ce40,
                0x0ddeadc3cf644a74,
            ],
            y: [
                0x92d268eb1f941bad,
                0x3515a7f704407ab4,
                0x469fe4f449a57797,
                0x02217250652681a1,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xe4ee2d73295b635a,
                0xa53cc2d71a3a4673,
                0xd0d835d1be5b5d3c,
                0x0363f4ee4f661acc,
            ],
            y: [
                0x893e71962774ac55,
                0x4f9f7562004aadea,
                0xd7b10ad89b822e31,
                0x09824f56ea3e7a21,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x20b96dd4cb8f55b2,
                0x3b75501ec87762a3,
                0xb9d041f21992c1c5,
                0x111796c988b16266,
            ],
            y: [
                0x2b709d7d5115f5f2,
                0x27c08fb2099ba405,
                0xd096cd0a086d87b2,
                0x0ff0669fd5dade3e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x50bf0216cbbb0ec6,
                0x36c6e58cbbb09469,
                0x5389fbc695e4ecd9,
                0x0d428752716f7c38,
            ],
            y: [
                0x82ec95b5750605b4,
                0x4a919763dbec4f59,
                0xbb59515b98c4effc,
                0x012a890f4985d96d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x70007151fbd54c62,
                0x6fef6f1ae0146a98,
                0x72dd6dd7c746b603,
                0x12312d9095f650b7,
            ],
            y: [
                0x39300015e27b78b4,
                0x8dba4b4082ae9722,
                0xbcfedb634c911e57,
                0x0e88543747eb0a76,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc3e4b795a406c000,
                0xde5717be729b5fd2,
                0x83eaa2d88a63bfd9,
                0x0bc1bbc23d69abb2,
            ],
            y: [
                0xc5db6e49d3a65331,
                0x89974366deb9489f,
                0x9132f3e8cf9ad3a3,
                0x08eb8f8a3ca3e7e0,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x25d4dd5ac189d335,
                0x861da8109312872e,
                0x5b14543a115a170a,
                0x05d827989a505e31,
            ],
            y: [
                0x9e2095732d4e5043,
                0xc628372f841d7024,
                0xe04e485241e40755,
                0x08a8bdc26108d830,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa19933a2fed0ae86,
                0x552ea925371b10d1,
                0x51ca1f313358ea6a,
                0x0d898709e5fb5b2e,
            ],
            y: [
                0xca2d479bc3187a91,
                0xa62caa452c93ad14,
                0xf70ed65bf976ae89,
                0x075edca23b0a1763,
            ],
        },
    ],
    [
        Bhp512BasePoint {
            x: [
                0x2befc69571dc3505,
                0x513329e87a868c46,
                0x20c44b62257e8fef,
                0x093f45442dcb748b,
            ],
            y: [
                0x92dfb0ea5f5e5681,
                0xf26f4968b52c2f80,
                0x9596ed783b164ca2,
                0x0895a77e01b0e6d2,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8e3883a48cd35094,
                0xede3d8f3a8269dae,
                0x636256e2f39239ef,
                0x04ab04ede3201559,
            ],
            y: [
                0xe8658a66ad98cdce,
                0xe3ae35ab706e543f,
                0x62e35bfaa115d430,
                0x0c3e543bb33df31b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa5fb869d380487ec,
                0xf8998565a6e5cf10,
                0xa4b5e9365dcc8d40,
                0x0d8fb4fa05c57937,
            ],
            y: [
                0x6b6ec1dba0afc51b,
                0x25c2edcaeb4b5410,
                0xabebd3d1d02cf760,
                0x01e4b011a94d4101,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xed425e3875620d3d,
                0x36ab69aa13330edc,
                0xe9e819ba15dd3eda,
                0x0be0292f8874ac3f,
            ],
            y: [
                0x54873acaffea4b72,
                0x3243b37b4f461e9b,
                0x9ff8d781ae59548f,
                0x0faf362322eec50f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x10f4fb94496c54fb,
                0x539a7720dadaa4df,
                0xcae930415e32de97,
                0x0fbb0d6ca6474559,
            ],
            y: [
                0xe977c4e1664996b9,
                0x2ae59c5b91ef9a77,
                0x4f57519c93464f8f,
                0x033c6f1c67667e65,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x86d6c7a894297a41,
                0x7c99d1510186ce4c,
                0xc04bdd09a2e4fa71,
                0x0cecbb5a327d31fd,
            ],
            y: [
                0xe629a5f37487715c,
                0x2aa484bc624bb8bb,
                0xee62af2f6b813812,
                0x006a5a5d47eb2e78,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xde745ee89d010450,
                0x53f53cec6fcce2e3,
                0x1ef3be36e9fbc464,
                0x06011823e5c07879,
            ],
            y: [
                0x7e774a38e725b69f,
                0xe38f3205dd174d68,
                0x5903ba4b08bf012c,
                0x0a06785567b4ba82,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8bd87b5e85db2c68,
                0x950e31e4015b883c,
                0xe62a0d238a162d8f,
                0x00b23449080c7407,
            ],
            y: [
                0x2d25abf6a81bde91,
                0x5bdd6c8dec3db5ee,
                0xd85fbf765fea03bd,
                0x0fbffad40856fd74,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x618b70496f30b771,
                0x866ebfc6d487bfa4,
                0x7533394d66c83c62,
                0x076302de4d2fa885,
            ],
            y: [
                0x006f1a9b40d03468,
                0x1f3b634e403ebb84,
                0x89d33e288b984698,
                0x0a8bd312ac9c70ce,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd05a68ddafa28c2c,
                0x0602e8d8bb59dab6,
                0x021c0fbd9670ce09,
                0x085f636ee904d10f,
            ],
            y: [
                0x5f52a54fee18c06e,
                0x45945f157929b3ec,
                0x0c44824a55b1f555,
                0x05615cc960763122,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8b932e9e1f4afa6d,
                0x341d4f6ad96acb74,
                0xea0dee88a1c6758f,
                0x10c0c76fa1402c41,
            ],
            y: [
                0xa7fa151cdb3a8da3,
                0x6ce456541a4937fe,
                0x555b9f6d64895fa2,
                0x0ff09fc03b3852e3,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3b0284603a8ded4b,
                0x6deba5763220209b,
                0x07e45be3394fc497,
                0x069ecbd5e974da4c,
            ],
            y: [
                0x790c2e872d8bf5f6,
                0x6cad7653566919c7,
                0xb5e0b7880c347318,
                0x0819c10f4281e56d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6bda945d0beab8fa,
                0xbbf281037037ae28,
                0x181f51c4806d93eb,
                0x05784f364fd18155,
            ],
            y: [
                0x0222f51ff4c9ad8d,
                0xbd073fac63af55c3,
                0xe7e9cfedaa2d0051,
                0x086303a95787eb01,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x80d415972d4f48bf,
                0x4a3e22c94cc0606b,
                0xd292813df30731e1,
                0x04ea57ee55c3822f,
            ],
            y: [
                0x8ad18a7f4134a3fd,
                0x7cd0e1e651a54107,
                0xca0cfe8ba5ec8cd8,
                0x118f4713087c9dc2,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xad7df45fa6204095,
                0x0b72e061a6b04e26,
                0xd05f673c08652f68,
                0x0077fd2a5225edd8,
            ],
            y: [
                0x0765727157b31521,
                0x01aae791bdda62cb,
                0xbcae60984ec01b91,
                0x0e8893f83d5ed369,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x156058ecd56bea58,
                0xe12ee5a3b4bc4cb4,
                0xe0e42630682c16ad,
                0x0ce5a4c91e82ffb0,
            ],
            y: [
                0x3ac43ccc3e96470b,
                0xeece6890732bd97f,
                0x75cd64d0d4dab453,
                0x0062816bbff2fb5a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x578a190fcf2bcbaa,
                0x39d78492505b78b8,
                0xed2b65e00cff6b5d,
                0x027eb7c85aa158cf,
            ],
            y: [
                0x76df2d9a0148410d,
                0x631839e9e39698b7,
                0xbfa33c99c04ed7ba,
                0x009ef25fdebb2aa9,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6fba14a2b6216d06,
                0xe66ab44d12f036b8,
                0xb028b02ea0a11075,
                0x0dc84c3100ada663,
            ],
            y: [
                0x6721917119f75db0,
                0x844afdff9b83a91d,
                0x414ae0d7d6264560,
                0x0d5ea5647c4fdb5b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xecd407037cd5cb5e,
                0x58ce3ae2ba23c91a,
                0xb04430290040b10b,
                0x07e99b02b949c3b8,
            ],
            y: [
                0x1199e28d3b78bd5b,
                0x1e5acd5970183d6b,
                0xe548982e5b234313,
                0x09419f713cf5f0bb,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x14cf2ecefddf7b6d,
                0x1ccd20e76abc5831,
                0x8dd4b77978dd2dec,
                0x0f233d15141423fb,
            ],
            y: [
                0x9f19d8fbeaaac3a5,
                0xd7101ac2ba9aa8a2,
                0x0acba4da9ab11085,
                0x019d57ebdeadc2f0,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xe6f6994871cfb1f9,
                0x16ebafaf872c6386,
                0xd940e5ad4ebb1669,
                0x0be085e05c3f47f8,
            ],
            y: [
                0xaea752ec1465e8e0,
                0x0226169d97b03b95,
                0x8b3b075d2d124332,
                0x11aeb2cc6403dcf3,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3392b0f0f02e2a7e,
                0x4f36798e5ddffad3,
                0xf5d21b60959aded6,
                0x11a1cb8dac5368b0,
            ],
            y: [
                0xea7f567dea0e4f11,
                0x1c1a6313ee5d3407,
                0x82de7bc137d15138,
                0x1087494997a2726c,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x04ef8cd119e92701,
                0x2e37d641dcaa44da,
                0xdd9939c4b477b4fd,
                0x1234b39b0fe4de23,
            ],
            y: [
                0x5fb251b96e6fe06e,
                0xe316884482d7dc13,
                0xe4c7e34820262e34,
                0x02fb3789c7746a5b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x0a6868d7661e2c2a,
                0x7d98eb2665d1a83c,
                0x104f9f910cd459f7,
                0x0c12e2074b337238,
            ],
            y: [
                0x77e31aab40e624b4,
                0x68f1b03ae25d7e5c,
                0x98c77e8911e326e3,
                0x0c3c2c144b8042ed,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x4bb050242880bb58,
                0x261d71f995a8832a,
                0x863b2e92b967e554,
                0x0a190f661740ea34,
            ],
            y: [
                0x42b302cb3cb6dbfa,
                0x85ce2ff48841b055,
                0x3d9d9f21f88cc91b,
                0x04a14b237def0e7a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x1ec7979166eb40df,
                0x720f9333d33af76a,
                0xd959810337320e5d,
                0x0054c9cb88a546de,
            ],
            y: [
                0xc018fe602d6e7beb,
                0x15c226717eb71de5,
                0x250ecaac1f2e7617,
                0x002e908267428e16,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x91f66b10d8765a83,
                0xeb298ff62c7d948e,
                0xe4850715709144d6,
                0x08010de366f45562,
            ],
            y: [
                0x4e91631918069408,
                0xb693756396400045,
                0x017efd66c7035839,
                0x00f1714a386bfb8a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc6450fab289a3a54,
                0x672972699b171548,
                0xab99533cbcf9af3e,
                0x00e94204341c4518,
            ],
            y: [
                0x91be84f8667f5e91,
                0xc0586382d901015c,
                0xb42fbf62f0a749ab,
                0x0e89dd200074cf8c,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x54eada157c12204d,
                0xf090b8abecf3e5df,
                0x8754dc104527623b,
                0x0a663847ba91c358,
            ],
            y: [
                0x11d17337d276efa9,
                0xe5251fe99706214d,
                0x3779599cdd62a959,
                0x05c4c6b6d6084b49,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x022da2a8d0738d6b,
                0x601b6347438a9537,
                0x0972af18a9e930aa,
                0x05ab9c32d6e4552f,
            ],
            y: [
                0x8ab2a2452ae24bde,
                0xfded67c00aaeaeb6,
                0x7a371b2b63b28ab6,
                0x03692f2f87d47d6e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9d9af10cae81793b,
                0x1b9d3d3d1dc0b9c2,
                0xea7d66beac5da1c2,
                0x0983183cf2d45935,
            ],
            y: [
                0x893410d037305890,
                0x532c010ef2d618ad,
                0xbb4d6034e2013822,
                0x0c362d1c57d164f5,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x10702825f64ac37a,
                0xc94d0b7e13d781f9,
                0x33b79ecddac9c35a,
                0x0509d5a451d8b425,
            ],
            y: [
                0x1c45dcd1abf42f77,
                0x63cdf30e8c9c3524,
                0xc8ccdb750414c67b,
                0x0a04f3eb3d6ac4a2,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xcba1dee3dd51b590,
                0xaf9ac527d084b375,
                0x17ac676544aab625,
                0x08409495079b890e,
            ],
            y: [
                0x3ef79583cdd99432,
                0x402e74637857d9af,
                0x4fa11e409adade57,
                0x0bffdc93abb5dff1,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x94e69666f5993947,
                0xc88bc600114b35c9,
                0xb18b75d7b2406694,
                0x0dbd9022d4b7f8f1,
            ],
            y: [
                0x19ad63bc7e1b12ec,
                0x88adc9286ec5e091,
                0xd6c6fe29b398f1b8,
                0x10660ae9aca81fe4,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x7275e8aede7237ce,
                0xbf506888ea624b2d,
                0x3ed02dbead22d1b7,
                0x042cd990dc6ef4c0,
            ],
            y: [
                0xa1a8a48ff24fb40b,
                0x8d07d95807c959ef,
                0xe2691bd47fba7369,
                0x090bc2e11f119117,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xcdff1c965ee88daf,
                0x237edaa76f762040,
                0x889881ecbf55f970,
                0x1009b9b10e6a10db,
            ],
            y: [
                0x42f7d4bdc6498027,
                0x8a041e3a4b3b04c1,
                0x504d4ac80351148a,
                0x0825bd77a62117f3,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x1cd72387cc783f21,
                0xdb4195477ae0b07f,
                0xe7ee41241d613e15,
                0x01442fa669c0fee6,
            ],
            y: [
                0xb6bf27330d5de45f,
                0x2c05aa499a56ff8d,
                0x078f6359acc29dc7,
                0x0381b03bd96e54a5,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd0c487ffdbddf483,
                0x4a44d953eb9d5b67,
                0xf693ecfbda085d56,
                0x0950d1979240094a,
            ],
            y: [
                0x49fb4133a7132595,
                0xd8419d44d7ef31d9,
                0xd8b150c7107a8bbe,
                0x0a75cc24c3d94962,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa0e2a5fa48c44545,
                0x94fc0f96f8678aab,
                0x29810bf33fd639d7,
                0x112554ff2adddc95,
            ],
            y: [
                0xf97e03bee785be7c,
                0x2944d58912aaae9d,
                0x60fa41b637023bd7,
                0x050a465b0d00a827,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6bd7777a1b1a710d,
                0x411bd881a77df809,
                0x93440675bc664441,
                0x01028cf9a18c4878,
            ],
            y: [
                0xacba30905cbde06b,
                0xd51bea96a303e4e4,
                0xf600d39b660ad783,
                0x05543094ac9c19cf,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8ebbf02f46dded04,
                0x99f999a95f63a10f,
                0x58ccffcdaadf6a2c,
                0x07214f7de57a7fc2,
            ],
            y: [
                0xd99b5d784597c06f,
                0xc6c133af192e59f9,
                0xb860e07f7c754b04,
                0x0d0c0b399695c8ce,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x660a2e54ab13d521,
                0xca34523260c8db11,
                0xaf3b26ef0faba422,
                0x0d1a95fdde26edea,
            ],
            y: [
                0x91a2e5ff70b9302b,
                0xb72a22c3637774a0,
                0x3485709e4471d4d1,
                0x114a10f698026c29,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9e1975f749e2d882,
                0x06dfbefeea7465c8,
                0xa15e0a32d655fca0,
                0x110695202af16390,
            ],
            y: [
                0xa194f78a2dd918e4,
                0x358792e42a2356c7,
                0x053bdc024adb88e4,
                0x0da2155efb64ff82,
            ],
        },
    ],
    [
        Bhp512BasePoint {
            x: [
                0xb05708250f46330f,
                0xa309b5621428e647,
                0xd7ec96d256f1916f,
                0x01d2a97bdeafbbbc,
            ],
            y: [
                0x65ca6db6943f4481,
                0xedac427cded4e10d,
                0x5eb12af2f549c047,
                0x0b5bdf981d2c3131,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5818266739739463,
                0xf64dab2a1503b066,
                0x4733e3569c336e98,
                0x045ceaaac1b37502,
            ],
            y: [
                0x671de1cd44459ac2,
                0xf2ca1a25c2e57105,
                0xbc5099b2f1245ec7,
                0x0e75a98ff370a803,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x4a7b1e38bfd96c68,
                0xacad982ee0ac60f5,
                0x5011f2c0e0a77d76,
                0x0e12cbf4bfb5b006,
            ],
            y: [
                0xe326099ad13920e2,
                0x238c6be64d2b8b37,
                0xb182f8024ace5b91,
                0x067c8c37908ec5f7,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xabfcbdefd2da61fe,
                0xac0e1e1345bdaf9b,
                0xbcd127c4ccd626a9,
                0x058ddcec7afd1e76,
            ],
            y: [
                0x20b1df11402da454,
                0xe6afc359f4da28b3,
                0x449b37b1ca7a3685,
                0x0545693209af981b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x12a036c3c1ece5a1,
                0xc2d6895eb9eab9e8,
                0xddbcfcd4c35a026f,
                0x06ac9738d3094f1a,
            ],
            y: [
                0xfc74d33abee5def5,
                0x9eb97eaba3fbbf47,
                0x12d32c554cb329cf,
                0x097e6f654875e367,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x481c80a11ab61e89,
                0x83488219a09aaa2b,
                0xe3a59cd1555a3efc,
                0x0463691c56477627,
            ],
            y: [
                0x397bfe4bd2ab2a68,
                0x6af69eb659d553d8,
                0x7a634dd526eb2f36,
                0x02abbda789233249,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x35b297baccb3f8e0,
                0xedaf1dd149bfaed4,
                0xc0620f77ac37a192,
                0x1200a47958b3bf21,
            ],
            y: [
                0x02d11d1e3a0b747a,
                0x2aa798d8d2f12742,
                0xc989e8580f9afc34,
                0x1016aafec6c61ee6,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x92f8cfe6c5da3068,
                0xef7cd0467f82da63,
                0x219d98cba31de1a5,
                0x00c196a45ecabb20,
            ],
            y: [
                0xc8312d8f30d2d77a,
                0x1020b11db57df2eb,
                0x36b82eba619f00ea,
                0x0b188516ee95fc5e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x4e223b5a3ce40933,
                0x5a8486e5df7fe4aa,
                0x08e66d542e4c6329,
                0x06185f1bd2f8f7ab,
            ],
            y: [
                0xe0c656d3fc80910f,
                0xf91593bbc4fc877b,
                0x593479770d6b89df,
                0x0c6925004cd9b014,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6d5d68fa365034e5,
                0x89064c9ef757ef9e,
                0x5d0aeb1128e0db7c,
                0x06d7481cb0a448a9,
            ],
            y: [
                0xc98157a392607ac4,
                0x92e352040ab52cba,
                0x08f0aa32ac147b78,
                0x0b87b9629616d20d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xadb1dc4291fe5f42,
                0x471cf631394b5059,
                0x0c5868acf43b807d,
                0x0f9e1423ddb3c0af,
            ],
            y: [
                0x8b9df8970f27bcb6,
                0x0a861b9f4d7017ac,
                0x256ea2bdac568b4d,
                0x12780dba99933672,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x2b2b572c8e8ac0aa,
                0x4dd6c4a2f21db871,
                0xe7081aaab942ddda,
                0x068b8b657e60d5aa,
            ],
            y: [
                0x669770ca290bac88,
                0x29032e67d4457801,
                0x17efa6f20743089f,
                0x0fa23a230696432f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9864ec0e7dbd2da7,
                0xd2ecf6bf6e4154c5,
                0x68147acea57d8e60,
                0x0de17ebaa0f87f5d,
            ],
            y: [
                0x5836cce23a315435,
                0x9bbedfdbdf38cdc4,
                0x263c81d20124b9f6,
                0x09c59c6fe64be530,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x74f9adf950d9444c,
                0xd2f6d7affc757952,
                0x0ec6991d15bb49a5,
                0x11a9095381ce8d51,
            ],
            y: [
                0xb7dc275e69230558,
                0x1d7f1de7464c8358,
                0xa4a1d2ba2e88d6aa,
                0x039a0690ebad5c52,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x4e688315982c113e,
                0x65fc79e21ea45ea4,
                0xee887e9a1240026f,
                0x061eaea88854e88a,
            ],
            y: [
                0xef3cfc315c5f7950,
                0x84e328071095c017,
                0x7513035bc29d79ae,
                0x0b41736dcfd77b4f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xe6e89e9dd8d4e056,
                0x77a4e21ea6a8eed1,
                0x6c4ce28cfd0d1238,
                0x0605b9ac0df6ce01,
            ],
            y: [
                0x748676d0bb9c8741,
                0x39749defcd56973e,
                0x6456dc1fde73aadf,
                0x0ca910e6c4f9f095,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x06de0bb52b2c1c73,
                0x9c3b4b4c9e477d48,
                0xba57cd347d897038,
                0x0e7def95436ecd42,
            ],
            y: [
                0x0239017d59595bdb,
                0xda0d147eb9bc47f9,
                0xcbb55bcfc2a37c8a,
                0x0657f48728fb20f8,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x91631fe4e1982af9,
                0x76e3e895a57805c9,
                0xe42402bfd96d112c,
                0x0eb163810e27922d,
            ],
            y: [
                0x6db4be657d21bd9b,
                0x6e8a1fb7a215de83,
                0x89cca70f2fef8168,
                0x0d4e6eafc316c9eb,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x83c9bbdfe30cbefe,
                0x2d36fd8b544b243a,
                0x5f8b9e5226080b2b,
                0x0b543809b3b0744e,
            ],
            y: [
                0xeaca1ef0b01bdb05,
                0xf4c60c8e305c29cf,
                0xd28d67e275070c5e,
                0x074ecb2c0aa29e18,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xbc940cc1c0ba9329,
                0x969656b8fd80f0e8,
                0xb4dfd759483ccd2e,
                0x01deb194852ec798,
            ],
            y: [
                0x0f30003970f778fe,
                0x9e59d698478ecf3e,
                0x1167d20bf9ffdac0,
                0x01c3b84717c6bb8c,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3263687f2ecb8d87,
                0xa262cb0ef64f86da,
                0xd723f5a93d176c03,
                0x058f2e09883eae44,
            ],
            y: [
                0x429b4668c47e99cb,
                0xec7d5a2f64d55a1c,
                0x65b5cace2ed8fcc1,
                0x128f1d4825dfe4ea,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xfb892b3663360e17,
                0xce4d3a07a20a865e,
                0x51041937ee3d0032,
                0x03477b5a4ca2688b,
            ],
            y: [
                0x473ad835410cebc9,
                0x0900a9fb8a932e2a,
                0xb2f60f45b685463c,
                0x0fde918a1200f6d1,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5de42caed99ad5aa,
                0xf5d70dfaaef50e3a,
                0x56c3993ff84cd44b,
                0x0309685ba27c825f,
            ],
            y: [
                0xd3f00645f36fb8fb,
                0xb4bad8adf8032d25,
                0xf52966ec4a83a52a,
                0x0e299ac942c48316,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xbad666be4a3086f1,
                0xe86897c5990d25da,
                0x2168913f8d424ed6,
                0x0b48034ae1ac7691,
            ],
            y: [
                0x121d9a40abf47200,
                0xdf7eb91f6de3eb58,
                0xaf0a395cba34299e,
                0x07f63f332cc24d73,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x00f74a7034440bc6,
                0x35f31b033b1e935f,
                0xecee12f32212e529,
                0x0a0dcff792a35369,
            ],
            y: [
                0x1c06c0666dff815f,
                0x622471d531e49ba1,
                0xa7a11bb2a498e1a2,
                0x012543b9fac7a415,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xef630f56320e8869,
                0xd51b324f88414ee5,
                0xf6f0d78436b00455,
                0x12226179f106c444,
            ],
            y: [
                0xa26f1add212635b2,
                0x220d0ca061dca302,
                0x56a1bd7d6201abf6,
                0x02eacc9e3b542b4f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xff1c450d5da6814a,
                0x278bb7c7afe00196,
                0x974fef56c90f4f3f,
                0x00f884eb1893de39,
            ],
            y: [
                0x692288da1122c79a,
                0x910485cfc23ce76b,
                0xf178e6be13a5700f,
                0x0acb2f01be9ff616,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf2fa5d495b6bac59,
                0x59c41d6f86f6e1e2,
                0x3287f255de229d7d,
                0x0a400c28e6bc9d49,
            ],
            y: [
                0xd3ac6dcbe94cdb89,
                0x6ac093171cde4992,
                0x3bc7cdd2908d2f3f,
                0x0cd6e3394add676d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5738d30413a052b2,
                0x092f3bbf3e760cea,
                0x3ead0412b77b6f87,
                0x035e1a990f0dcc38,
            ],
            y: [
                0xec074f637db492a5,
                0x44c45b42dc309a63,
                0x6071d5c38e7c790f,
                0x0d8bdb726ac98253,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb294c3c7aec33542,
                0x2154f30c8dd56ecf,
                0x59501fc04cadf6c8,
                0x00055c6fc4e95821,
            ],
            y: [
                0x063b808064c9658e,
                0x242e2346f84e99e7,
                0xeb1c4a813017438d,
                0x0a313729ae263f12,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa61920e83586c633,
                0x67cd2dced3968890,
                0x177b0e708b2c6a6d,
                0x01567c28877aca0d,
            ],
            y: [
                0x41099668dfade337,
                0x2d6f8617e1a022f1,
                0x07a229c84bd013f2,
                0x0a1e964992772654,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5f78cd4856b027f3,
                0xf21ab25fa7ae37ae,
                0x01abc3b0b3adc6b5,
                0x0ce9e06f72ae06e0,
            ],
            y: [
                0x796f05ae40f97e54,
                0x5d39c798e3e230bb,
                0x271646849814495d,
                0x056b1ae004906e46,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6c82e8d5119daa93,
                0xca5b0581b91ee851,
                0x54d1bfeea7f2dc63,
                0x01f3e77592873bef,
            ],
            y: [
                0x5fe1e733cabdaeb9,
                0x14db9abf36a65a72,
                0x18f9483bf7d5ce23,
                0x1091c4d0271fc245,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x4c366821123154e5,
                0x88bbf96bff79799f,
                0x6a3f918c02c00ba7,
                0x0f4a32cf4fff3051,
            ],
            y: [
                0x39b82abb616a86b8,
                0xc58b0d26b4773a21,
                0xae1e7e9451a6e68c,
                0x0872ff43c776376f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x333f2e6b7eff589f,
                0x6e7cfcc94b61ba94,
                0xb153cf4dcbfef3f0,
                0x07ace37079b32bb2,
            ],
            y: [
                0x88768a172fb21c1e,
                0x736e9d5cbaa0d319,
                0x5f6e1a7046139a0e,
                0x0974725b431466db,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x87dc7cb0747671f3,
                0x2981a3bbac7c33f9,
                0x8fe80b72d5f8d84a,
                0x0132e4419f38e0f3,
            ],
            y: [
                0x5be7f6080bea8313,
                0x223bc0156f01260e,
                0x1b79df6546510e78,
                0x10beb991eb7154c9,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xcbe5345bd7dffbe0,
                0xc3315e9ec34bd45a,
                0x6e195ca852bc19a6,
                0x051bc50a7362cc0c,
            ],
            y: [
                0x7fc08f477c2dbe0c,
                0xdbecf3a6335b89e2,
                0xb8fd9e8725237f3a,
                0x0ccafed393e54a7c,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa0d0abf56d84ac25,
                0x746badbc5c5ff6d5,
                0x76a4b9285b8a9cbe,
                0x0a675cbabe09d7a9,
            ],
            y: [
                0xd039123b08f5aaa5,
                0x5924fc04b99a5497,
                0x7742e796736bfa24,
                0x0b629a3ac74259d7,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x609479837a42f6a3,
                0x461d8a902e7c9cc8,
                0x56b9ed9104e5ad9d,
                0x002e28ce290baffd,
            ],
            y: [
                0x5ec0c44ffc031e0c,
                0x9f7fbd7f988d3fc8,
                0x0630cd2099bf06fa,
                0x0bc84fe45684b4cb,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9895acdbf1bac172,
                0xc224d8b007b223c1,
                0xf8c6163f877f1c39,
                0x08eb20512351c29d,
            ],
            y: [
                0x1c707ea0e0f8fdb2,
                0xd8c5004c9d4a9a83,
                0x6ce59e0abfdce9c9,
                0x08f6a536e925074d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc10f81e73c58884f,
                0xc8ab54764fbe049c,
                0x3b3a5d0dbccdf187,
                0x01e56c0a087a97d6,
            ],
            y: [
                0x510556f645960c45,
                0x141b38d9c8eb9e4e,
                0x70b15adcd0fb41f6,
                0x0c24e084911c4a42,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x773b227d4d38a7aa,
                0x861547d6d9c30c36,
                0x6c8afd03687d7e0a,
                0x08ac2c7060657df4,
            ],
            y: [
                0xb39d3dd55f872cb4,
                0x6c42e74a153a56d4,
                0xb8a3cd4b5367b2b3,
                0x01ea9ec2fa4992e0,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb258bd1ecfee3301,
                0x3e4bf0af7d627c1b,
                0x16a4763514b708b2,
                0x053a2f3a83b7ab48,
            ],
            y: [
                0xecc16102c941fa11,
                0x1b480f41c1b88637,
                0xb773ee6de1a3c795,
                0x01c6a74317a7e7ae,
            ],
        },
    ],
    [
        Bhp512BasePoint {
            x: [
                0xf96b74211c361a3e,
                0x4b7a6515623863e1,
                0x5882494fb184e3e5,
                0x059cbe703d7f9ddf,
            ],
            y: [
                0x9ac76fd08834ed28,
                0xcf17f1697ddc4d85,
                0x565ef5449b5e537e,
                0x09d121e3dd72b678,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9281b7cf9fe4d444,
                0x96e4d1aeeff12fd2,
                0xf9981a0170655410,
                0x059a8ca9a3ba192d,
            ],
            y: [
                0xf478578bf784de84,
                0x3d71153eb9e57738,
                0xf8aff2891b1290a6,
                0x06e8420f3b9d324b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xe5be27c4b1817838,
                0x40891fb068fdb7ef,
                0xdf4d41d9d0301b47,
                0x0a523e57a9e4dd91,
            ],
            y: [
                0x2c5327b9ad73257e,
                0x5e6595abaa8db1d7,
                0x5d8901020048cd40,
                0x017f3ba61f614760,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd48c21a21124ae44,
                0x8ef4c060227c3820,
                0xc5dc6f6138e59886,
                0x00caf8ecb11e2b03,
            ],
            y: [
                0x532bf3e13424f3dd,
                0xce1ef58996b0dc78,
                0x8dd2752ebcbe3855,
                0x08de552f79f8e435,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x38500a0c50f7b31a,
                0xd13104745cf48183,
                0xf0b411b090c838ca,
                0x043c80cf9a307e27,
            ],
            y: [
                0xe36b8b2ef48f10ae,
                0xf0990268fc3af6df,
                0x6a8d976b6cb12321,
                0x003702b5a655056e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6cb4a00dc8dbec01,
                0xd314c09b67330c38,
                0x1a59c3bbf3924fab,
                0x1144868abe871e52,
            ],
            y: [
                0xb35716a35789a71d,
                0xa4c425963c4d10d8,
                0xe7a87a04b179e818,
                0x017528bae322ff53,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf55041a389ae62cd,
                0x4adf4e1c483f1c3c,
                0xaf47f452768fc66f,
                0x0acaff0b70595a1b,
            ],
            y: [
                0x92c78d80b99ec2f6,
                0xbb3c7519d8ceb2f8,
                0x57c3bbf61a4e1485,
                0x066645968db7ef32,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd80a4d5bc91f03c8,
                0x0009e3bee99342b4,
                0x818e27919ccfb085,
                0x0b5201a1d14159e3,
            ],
            y: [
                0x09841506e30764c7,
                0xd64b91ad155d7f7d,
                0xf96649041030f80d,
                0x07ba6e5b724cd129,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa4bf0e83b4b1619c,
                0xa1450c7709e3907e,
                0x0f6068cc80ebcbff,
                0x00c5de9098be20f1,
            ],
            y: [
                0x25f39e76ce16573e,
                0x3855676231abc8e5,
                0xb5f4481c7cf0790b,
                0x099fb9efc3588d2b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa661ebc823e70dc0,
                0xa26045a2d5751034,
                0x86543619b0aa8381,
                0x03780dbf8b6c5622,
            ],
            y: [
                0xf232166700014697,
                0x02c2fc87151d7718,
                0x7ff553c26f61022f,
                0x096438e3fec8979d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x70dad1af059b60c5,
                0x00d2530b41588d03,
                0x70d084d1a29645fc,
                0x02488e9da059b4f1,
            ],
            y: [
                0x8c4453578cd7cf19,
                0xf5a9e22ffd7d65cf,
                0xb9314b5786082c2f,
                0x0a336e428a62b045,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb02343dbcddfc22f,
                0xf8b8a7d5112de47e,
                0x31928895b3df48ee,
                0x069784f16bf54fac,
            ],
            y: [
                0xc64119ab0989890b,
                0x835743d4705c637a,
                0xb992712f99873cb9,
                0x004b217f0f642d30,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x7cf18307cc0defdc,
                0x70a9168e2b5086fe,
                0xd602d3ae4b022524,
                0x0d48e3d8f7c9eaf6,
            ],
            y: [
                0x5796f64932e0c67c,
                0xc5fd2384af85e6ac,
                0x8e6d949140b67cee,
                0x1000ed9686494067,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5bb00f11c48049f7,
                0xbbe66c1953391321,
                0xbf0323ae7b1dd1c0,
                0x02925cff9154a9a5,
            ],
            y: [
                0x0899e813e60cc4c2,
                0x55874e1d24cd1f65,
                0xfd37f69887208719,
                0x0048a9212e3e0f50,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8e6fedf94d27aa36,
                0xbe78039df373b587,
                0x392b97e0309ab4b6,
                0x07c3050b10c71a20,
            ],
            y: [
                0x5796cb35895a1a5d,
                0x6babc842316ff5f2,
                0xbee600f861a27c0e,
                0x0ecaaba0a7ff9e9b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xcc321b15707681f2,
                0xd7e07e85a361b62a,
                0xa2da708080c5a7fa,
                0x121495c7010261af,
            ],
            y: [
                0x0cf24c9f32595e99,
                0x5b71872d3a49b12b,
                0xa32f06fdbc5786ab,
                0x088223a1336a90a2,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xa4f7816b98eac64f,
                0x1415f26974157248,
                0x9717947d41487bed,
                0x016ad4b7323da5e8,
            ],
            y: [
                0x4111a920060deb9d,
                0xff3a04c79d00569d,
                0x145019b2fc3a5c23,
                0x0ec08e56a6681419,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x82279718c975a4dd,
                0x0ee08a8ef32402ed,
                0xb28144db64281732,
                0x112b19c1983becfa,
            ],
            y: [
                0x571cdd001d9bc276,
                0x8f2da273e752b21c,
                0xbc1f731b66a0b6fc,
                0x003191d8737ab39f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xaf20e4abd9a253a8,
                0x5fc3c64ef40c30bd,
                0x049059837d81054c,
                0x09059cdd23258881,
            ],
            y: [
                0x7391ea263e5af05b,
                0xab51218ce1905921,
                0xcb6b75b538de82df,
                0x029e14db7eeec8b8,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x014431b70f2e6550,
                0xb98acd03d53a43a8,
                0xc1ba303cb0d120d8,
                0x033e98d305493719,
            ],
            y: [
                0x48c8cb0dd3d4e2c2,
                0xd4272e76aa9fdd32,
                0xe09e80b09b957abc,
                0x0de9d50218b8e4bd,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9c441a0d8516ac83,
                0x9fd21fb7450bfaf6,
                0x5c1f16ebbb26eda2,
                0x0823c82a3794cd32,
            ],
            y: [
                0x36e6ee895cd9be24,
                0xb01e97bda636f4e4,
                0xd18dfbecc6faaddd,
                0x0eb310cfffe35090,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x66f7ee658f15ae3c,
                0x047c236268da945d,
                0xabbff595b4e2feb0,
                0x1081644a37a9f92b,
            ],
            y: [
                0x0d0c3056a1f7ba4c,
                0x562b02520967795d,
                0x94ba5da346a97ed5,
                0x0326b68fd99c4ca8,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc4643a9e239cc111,
                0xbb6d7155bf2aaf9d,
                0x0cf38d7e4c80bdf3,
                0x027b1fbdad4c2a83,
            ],
            y: [
                0xa1ce0c91a8dc0f05,
                0x820ed40710506561,
                0xeb765dc90a6b362c,
                0x11069afcee4e5a23,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf370c0ce3aa9b417,
                0x74b0a5aae6a0e59b,
                0x3cd1aeb189aed92c,
                0x0ce7c860116808b6,
            ],
            y: [
                0x86a61fc516cec0ac,
                0xb35cc29d56809a37,
                0x8ffabc5d915270d8,
                0x0d03aa0a299a9b73,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb1007f63f8f77f9b,
                0x8907ce89aef57c97,
                0x2590d2960de2e4ac,
                0x0bab21dd63153960,
            ],
            y: [
                0x1fce405c4f4f191d,
                0x6afb937be7e76964,
                0x3076601b3525fec8,
                0x05950f94d71c9e71,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd04ae815f80fa2fb,
                0x7ad58d5503e25592,
                0x57f6c32de57496eb,
                0x0c5ae0866dc76f20,
            ],
            y: [
                0xd34ed35f2e98356c,
                0xb9f2a710cb98abe7,
                0x31ef6facf9cc4d0c,
                0x06389d63275fe914,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8bd79d16d060ef49,
                0x889325d27abb6ce6,
                0x87379a5a7a564369,
                0x09458de764714be7,
            ],
            y: [
                0x0cf235beb45ace7d,
                0xc38626b9f4d1c4e8,
                0xa2b01ff6c10ec455,
                0x07857eb2188a0487,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xdab2aeb1f8cf8751,
                0xbfc39cf20001f3e5,
                0x360d57dc82556ee0,
                0x10553e84c896184c,
            ],
            y: [
                0xed72597dd1dff826,
                0xec3a9412c794d119,
                0x32612e679278bef0,
                0x0044239e2aae7ad6,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x75ef522b7d0636ec,
                0xe3f74043ae85e622,
                0xfeb6a271a37c794c,
                0x0f488c0bd27c6a02,
            ],
            y: [
                0x5c4d03bc51793f91,
                0x2d39d5d9ef111143,
                0xfcdab56724b409e5,
                0x0c58d755accffdeb,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x00e65f993e642d88,
                0x0844fc67bc79f03d,
                0xacbc916152752b6e,
                0x0b844851c33aee99,
            ],
            y: [
                0x7f80559a57bf47ca,
                0x06edb8aeeb18b716,
                0x4d32d0a9b7ff5cb3,
                0x05b3ce4c3dc989e1,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5d5985b6cffc596e,
                0x4d243933a60ffa48,
                0x9e14edda8c291d39,
                0x0a2fdb62572a7104,
            ],
            y: [
                0x3434cbc4eace4757,
                0xb34fff688a8cddf4,
                0x15320df8ba98d396,
                0x0a240af7441b392b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x293f9e095256f266,
                0xc9a583355c44ce82,
                0x15951ba05340f880,
                0x08b26b59db59e6c9,
            ],
            y: [
                0xe3f247a327f3612e,
                0x94c7bc62d9ec3316,
                0x442eeeee9348afd5,
                0x096d79398d80aea9,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x0463593d370ff778,
                0xad0f1698d88cbd67,
                0x7403e03f7b7aea04,
                0x11085a48082a6856,
            ],
            y: [
                0x849730b5790e9fc8,
                0x7eff0a92b96477a9,
                0x8aae2e42352c3d0a,
                0x0852406389d07f72,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xeb690d63efb39b2e,
                0x2579cba4d2be1541,
                0xb2bfd59c9c6bef84,
                0x10a69eddab16252e,
            ],
            y: [
                0x2989faeea5d195c1,
                0xd3b74e7ef6a8079b,
                0xf214da3bacc31545,
                0x11dca435cfd0996e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9875f00f72f7ca75,
                0xe83715dba8cbc474,
                0x1122ace476c1f6c5,
                0x04100f605127ae03,
            ],
            y: [
                0x4165a3ff138061b2,
                0x542a884471c16db7,
                0xafe482ef5f4782c5,
                0x0cc110b0a2aec32e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc6fd4436c64cfe8b,
                0x7019cb3cb385ba71,
                0x42ee9cd4e4eb8c0e,
                0x06ee8fff4b252c82,
            ],
            y: [
                0xd8b46417c70e7e25,
                0xb55b212e9f546952,
                0x1a6ba9dcfa6da907,
                0x0440fcdfc69fea2c,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x2f89ef57d07367b5,
                0x51f8788a474047a2,
                0x54bf41bb2041512c,
                0x06fcb1df3bf23ff3,
            ],
            y: [
                0x192e02d54478f415,
                0x0e299a71208eba42,
                0x1cf0c9559aa023b9,
                0x00a63df789c962b1,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9228d39840416226,
                0x8d90f116a419d3c1,
                0x2a9484b5cbb51d37,
                0x005299fb2654d8ad,
            ],
            y: [
                0xb310cc1bda5f2ecb,
                0x5e8e3292a2f74f7f,
                0x69a4662e1959b1b7,
                0x02c69d669b0b0749,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xef12e7fa1695d8a4,
                0x559b7f440458c322,
                0xea6f243ca3b58533,
                0x0428f27245faee88,
            ],
            y: [
                0x2afdfaa141701a1c,
                0x39e3d7a6e40ac400,
                0xec02b564a975c574,
                0x0578fd911534f044,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xbd09b73b1f8e1f58,
                0x193d1e33232d21ce,
                0xbcc7bb0e64f83980,
                0x09dfe1ef138f59cf,
            ],
            y: [
                0xd9ecc1fcd7f257b0,
                0x288bcaf8fa477dea,
                0xeaf4b279e3bf273e,
                0x11f47ff86ded28e8,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x780c85fbfea4b3ee,
                0x52f186424cffa161,
                0x629d37c95804e24a,
                0x0b22501d672419c9,
            ],
            y: [
                0x0709999427878e56,
                0xbfa31e37a3cda7f5,
                0x123c88bc7662df8a,
                0x10e0d28373a37cf7,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf8fdfcacf1c7af54,
                0xf80bdbd877e98437,
                0x252c9acf959c61d3,
                0x07aea74cdbd7d558,
            ],
            y: [
                0xb91a1f29b0120967,
                0x1d0cd8ff036550f6,
                0x0ef407e1aa8c9748,
                0x122dcffccc5f6ebe,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb1bd396a3d8a5dec,
                0x52f054ddda02633e,
                0x41999bf30cc5c9ab,
                0x0c77e29fd2a5bf4c,
            ],
            y: [
                0xef0a79ce2c5b9775,
                0xc579e3474c633303,
                0x0fe47e04511c3546,
                0x02df14229b815795,
            ],
        },
    ],
    [
        Bhp512BasePoint {
            x: [
                0xf6a25bdbaa17b37f,
                0xb30681891a403641,
                0x4d0c3b52572e0d36,
                0x05b0351cd9296898,
            ],
            y: [
                0xa1f2e1085d0e7980,
                0x600544b207ef4cba,
                0xc7b2f5dbb7b3cb1b,
                0x0644932f0d28b29d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x91f7014620815ff7,
                0xb30f720483b476b7,
                0x8de3713452bcc482,
                0x10e4439e120c20d7,
            ],
            y: [
                0x2bee077e19171fde,
                0x977727794eef7f91,
                0xe38eaa7cf83384c3,
                0x0332b62c42e9085f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf59cf0726c4dce1d,
                0x443f024c96c25ef1,
                0x705858301f89e579,
                0x04b667f576d31e24,
            ],
            y: [
                0xd5ae65fc4f7bd683,
                0xfdfeb0c590e5666d,
                0x0cc8ea6d38c5d1a2,
                0x0a48a21d4d555589,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xde1545874232403b,
                0xac4a6c432e874aff,
                0xe2ee5a2dcae9ebfc,
                0x0811eca5bd47129d,
            ],
            y: [
                0x385756423ea7f311,
                0x448e2d096c7b1ae1,
                0x9c9ea850b2907b74,
                0x0e0d87fbf670bc52,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb8055f5fee6994f4,
                0xdf084e596f5de56e,
                0xf52bf74c76d83753,
                0x0da5518aeb31ca4c,
            ],
            y: [
                0x0c58028a5151f6bc,
                0x038afe96c000cefd,
                0x50f90e0edeae4abe,
                0x0a46c3718696a296,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5e2d1f140830c750,
                0x16ebbf683af72a17,
                0xd39f03ec51a0d24a,
                0x087cb02ad7eb63fd,
            ],
            y: [
                0x7c949461870b4fb3,
                0x229096928a537824,
                0x797244a884507cf3,
                0x02479c391505acc7,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3bb9ff83ce236fbe,
                0x1e18418f72fe1ce5,
                0xf7028c7b829dcbd8,
                0x04453b817f6dae6c,
            ],
            y: [
                0x7573431729109982,
                0xbd7aa7c9738139b1,
                0x2d3b6be3289d0ce0,
                0x038459a32b3433b8,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x5f467bc30b47978a,
                0x4a0f2d1be521a514,
                0x7b50afa2bc5d2831,
                0x0bb7c67d11e43015,
            ],
            y: [
                0xea936a8940fffb50,
                0x9c446d7bb7c40204,
                0xc35ec8aab7d17df9,
                0x03abd6c5b2b1695d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x13e5968462a29555,
                0xdf925fadfd18c91b,
                0x696d2f9cb3f9ab8a,
                0x0f5ad3711b1a1571,
            ],
            y: [
                0xc8577184ea42a51e,
                0x30f102f35f04d46b,
                0x6190880d88d13ac0,
                0x044e6cdaaf4f450a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xeeb151d2269fa435,
                0x742a6f40ee2d31d1,
                0xdbb1a8929b857ea9,
                0x0dc2cdd3cd0c7340,
            ],
            y: [
                0x92d8d5280e00e4e0,
                0xde2bc9648acbad9e,
                0x339307d23152e9e4,
                0x0e901e78969ef77f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x2d5e5b6bd7a40432,
                0xdd772835db132855,
                0xf3d3dcb5df8c13ff,
                0x11c152c020e61670,
            ],
            y: [
                0x459b3a9315bdfbcd,
                0x975386d634a7cea3,
                0xc66cb124f6017058,
                0x02fc258d598f8c00,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc7347f4f526ccbd2,
                0xee7c796819e4939c,
                0x62a4e57b58e91084,
                0x005b6fca4431264a,
            ],
            y: [
                0xb32bb297813aed6c,
                0xaf77dac477b08e70,
                0xffc3b4f2483021a8,
                0x0c27ce891a827c58,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x7335d0f6d79ea8e6,
                0x27e7224a631a704f,
                0x73c6506d5b40fa59,
                0x08e58fe8a3d90812,
            ],
            y: [
                0xef549c6be04809d6,
                0xd2df6e33aa3ac386,
                0x415eacf3fa2d774f,
                0x11712d4d51fbb92f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x70305bd896d4b1a7,
                0x384ab0256a747cf2,
                0xde13752c1fcccda4,
                0x0dc5577caf22c190,
            ],
            y: [
                0xd698d33e23afdc04,
                0x6781d7861f272643,
                0xa35a23713dff5222,
                0x09dbd0a520a90e70,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd445a7d39845cdfa,
                0x247bc5f0ebc7a1a3,
                0xf02e3de9a848eb7c,
                0x0e6151d82dc76b2c,
            ],
            y: [
                0x9523194c50c9df01,
                0xf0754d9b785f12c7,
                0x5f29d57d7715c7f8,
                0x04a02450f9e9bc3b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xc7f9cd5a0627568d,
                0x9c1630f58f8a4b79,
                0x278d37fea58da780,
                0x0fed1ea06a29044e,
            ],
            y: [
                0x76dbc509302f225b,
                0xb0774f6b211338ce,
                0x194e836a5fdd402d,
                0x02e4dff710794fd6,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xe4304467a002f369,
                0x41036025347126a9,
                0x01ebe79adc7c066e,
                0x11389b81a5e339cb,
            ],
            y: [
                0x177d9542b5fde8f2,
                0x161b8aeabef3fa3d,
                0x741b0a874621ef67,
                0x0d359e2e5eeea063,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x2ed4c0b2a8c18997,
                0x12cd4f185006339a,
                0x53075a60a9f59163,
                0x10bb6df9bfb35aa3,
            ],
            y: [
                0x155bdff0f49479df,
                0xf80fc6c201ccd69c,
                0x124d9416e15e82e9,
                0x10a0d44553512a7a,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x7443a65b65a1d5cd,
                0x787bbaf88c8bddf7,
                0xec4c2ca9abfb9214,
                0x12326cc77e7e0050,
            ],
            y: [
                0x73e13e18081d8ed6,
                0x5b6bb6fc7f727b37,
                0xac967d67b75f0cce,
                0x0724da8928403972,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb0963759bcc2fadd,
                0x94d0c3728fb03884,
                0x35fdd60a47bc4f22,
                0x1111e2f457f09ada,
            ],
            y: [
                0x47db9028461a55a5,
                0xfceabbd9451c360a,
                0xc035e093c01b9f02,
                0x0c906a086297878f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x0c9ef0033372d89d,
                0x5233644c5cd39c4a,
                0x9a0e1593253822b8,
                0x011b9f594a3eec9d,
            ],
            y: [
                0xaeca909d16694c94,
                0xdbb5292a56c65415,
                0x776f851c6d5fdc90,
                0x0ac284512e854e42,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6cdb30f7270aa043,
                0x4ac8d4e5b0285746,
                0xb443c4bc0281a3ec,
                0x0c093cf08c6e7283,
            ],
            y: [
                0xc67f0f4fce7f43f0,
                0x3fbf8ca069189a27,
                0x0ee4350c418f15cd,
                0x0a510952ce555e84,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x3b2ee15fa1c005b6,
                0x2d38f8e6b582cdc7,
                0xedeacdcee8b7a4fa,
                0x123e13968be74de0,
            ],
            y: [
                0xc1f6b849f14144bb,
                0x2a984d41d5a7b364,
                0xa05300f29908cf9c,
                0x0976466c2bdf83ae,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xecdb9c8a727dcdf4,
                0x14b5474543ac9907,
                0x51e1db728e78308d,
                0x121506c5ad2beb4b,
            ],
            y: [
                0x0568e2a1a7fe42c2,
                0x18e2683d848c1a5d,
                0xf8d5ef87794c71da,
                0x0befb1fa1c95f816,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x17ad47ed80ba735b,
                0x824c59ddf6374aa5,
                0xa085018df939d210,
                0x0144e6d65e115b73,
            ],
            y: [
                0x5c78ab696ed7fa9a,
                0xfdb1b878e50d3a97,
                0x1acc30b3a2058cb5,
                0x0c4a63cd937fe18f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xf287953883c4e31a,
                0x2cc5f12e16c963f3,
                0x950dd701095cefe7,
                0x0cc8f74097f24e05,
            ],
            y: [
                0xf346c577704aa4d0,
                0x2bcc83805a267c99,
                0xc09aa55e701e4c88,
                0x0131f3a175f04186,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xda84b11fffa41842,
                0xddafc366d0915906,
                0xb972d29aaff5fbbb,
                0x04e51a2fee29b4da,
            ],
            y: [
                0x3cfa58d0e896d2c2,
                0x3c343bb63e60b548,
                0x612a5dfa40c64be8,
                0x0cd854bf258b1610,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xb93a91ee2c544699,
                0xf31a659e7d5a16c4,
                0x7da3ce9293cbd3f8,
                0x09062b185eba03fd,
            ],
            y: [
                0x35adf6dbfa74f81e,
                0x87cb0ac37003338c,
                0x7c3908c3df65edd3,
                0x05b1ddd13d9643a4,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x200dbc774506ca12,
                0x9cebbd0b41992f88,
                0x2eaf5027cab42f06,
                0x0424d20451e4d227,
            ],
            y: [
                0x329cb71e58a27f24,
                0x35282d42519c30a7,
                0xdf538958376402e1,
                0x073d1285229fb341,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd59779b534cd70df,
                0xf967cfc020ed136b,
                0xf2f73ad0b5d85d6d,
                0x0dea06042c284f32,
            ],
            y: [
                0x13c420f80703446d,
                0xeda81a950b66acb6,
                0x55617c59545875a1,
                0x04abd771302b495e,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xcf6d4771125a9cc1,
                0x4b8bf80fa8470f10,
                0xc5ebcf326c4cd7db,
                0x0a613ab8fd585ae5,
            ],
            y: [
                0xf44c56c78163d635,
                0xe367bd91faefe854,
                0x5eec324cdfe7918b,
                0x1165840f5f505b5f,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x893034a7e4b31edc,
                0x666211c56f3a8ab2,
                0xb170332bbdba830e,
                0x0e53596a9af2a17c,
            ],
            y: [
                0x0be75201ded54fc4,
                0xea5d2476a359325d,
                0xa18645c5db0e3b24,
                0x0b1aff69f6b9d0a4,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x8b25a70727471037,
                0x5f343449666b7bed,
                0xadc14cde072c2994,
                0x0432d9dd65939346,
            ],
            y: [
                0xdefe273a173f6b6e,
                0x4321da649092925a,
                0x73431b03ea155473,
                0x09465d2f125f32bc,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x9be52140e41c5d22,
                0xeea1f8749107cd6f,
                0x177cbc47bc9f2adc,
                0x0c3a4e3ee85ea0f7,
            ],
            y: [
                0xdf0cbd2fd46e04ce,
                0x32c20cf13cd5f0aa,
                0xe217f7d2ee4c910a,
                0x079b1ce0c9287aa2,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x26602438754d41e6,
                0x5d7676fd63bf55ef,
                0x9204bde589b61130,
                0x0113b820dc8b6361,
            ],
            y: [
                0xc0186c429d602b8e,
                0xd92c1d341aad5e15,
                0x5a8c076d7683f817,
                0x12772e378d88abcb,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xfd849c76508364a5,
                0xf16db4cea8b21c65,
                0x1d676c134dee4280,
                0x09d349553a23c50f,
            ],
            y: [
                0xe4134def328a8d4e,
                0x92f43a761847e0d8,
                0xfb735561819fff5c,
                0x09c3786953d43b08,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x341a06890fb3a93a,
                0x5ce2ffd6679265bf,
                0x74ebd1ff4c079a12,
                0x062aedd921027519,
            ],
            y: [
                0x4cf72a3611a9397a,
                0xb434705acbe2928a,
                0x3a157201b1641256,
                0x08bcc0d956b9081b,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x176ef885acf93d86,
                0x96fe1204c11e04f9,
                0xfa82162c844c8503,
                0x10200d28a33dcafc,
            ],
            y: [
                0xfc5aa6420957824f,
                0x238b7a1deade3c42,
                0x43867c95d8905890,
                0x07e9e22015f7d33d,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x464bfde3f824387f,
                0x5ded6056c9e0d6ab,
                0xf53a13a59a4e1b3a,
                0x1162f0694f528f2b,
            ],
            y: [
                0xbece27bb99ab59b8,
                0x8569fdc193ad24eb,
                0x5f52d3557af9f8e8,
                0x016898de284d41ae,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x6a419f8a55314b91,
                0x610fa2dc3d24dcd9,
                0x1c4469416a640e39,
                0x0392ff2cc865ab63,
            ],
            y: [
                0x7f661975b1535be1,
                0x2fb122c87b13ffb9,
                0xc6f9e4a3b4de0933,
                0x0c76dd0164d8e7b3,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x993f3dcddba3e82c,
                0x00abccdac9a54d1b,
                0x8380dda0b4290730,
                0x0f0938ff659e711e,
            ],
            y: [
                0x52bfc9af8ed593db,
                0x05bac01a94549bc6,
                0x18748165cdf04048,
                0x0b7a753d995a7ab4,
            ],
        },
        Bhp512BasePoint {
            x: [
                0xd0605b9712d9a61b,
                0x7c6e1ef61105de06,
                0x153c70a77593ba9a,
                0x0f359939df5cb734,
            ],
            y: [
                0xd648feccd361127d,
                0x7169e02abc67cdfc,
                0x5c26b0dc944fa3ab,
                0x0c9b162f6369f1e1,
            ],
        },
        Bhp512BasePoint {
            x: [
                0x1f22cd6555b35e38,
                0xfa884ddbc0a06b6a,
                0x23340934a6db52a9,
                0x0636a640353536ca,
            ],
            y: [
                0xd442d357a6434919,
                0xd440457d0bea9dc5,
                0xb0efbabe2847a7b4,
                0x0e6ef87fb2936c0f,
            ],
        },
    ],
];
