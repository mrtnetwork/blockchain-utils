



































































use alloc::vec::Vec;

use bu_curves::curve::bls12_377::{Fq, Fr, G1Point};
use bu_curves::curve::traits::CurvePoint;


const RATE: usize = 2;

const T: usize = 3;

const R_F: usize = 8;

const R_P: usize = 31;


const BITS_PER_FQ_ELEM: usize = 376;


const FQ_SKIP_BITS: usize = 8;

const ABSORB_BYTES_CHUNK_BITS: usize = BITS_PER_FQ_ELEM;

const NONNATIVE_LIMB_BITS: usize = 51;

const NONNATIVE_LIMBS: usize = 5;

const NONNATIVE_PAIR_SHIFT: u32 = 53;

const BITS_PER_FR_ELEM: usize = 252;


fn sbox17(x: &Fq) -> Fq {
    let x2 = x.square();
    let x4 = x2.square();
    let x8 = x4.square();
    let x16 = x8.square();
    x16.mul(x)
}


const FQ_ROUND_CONSTANTS: [[u64; 6]; 117] = [
    [0xf4dc414f9133983c, 0x443d479cbce42253, 0x349cad8cff4a47fe, 0xc2fea62bc61f2163, 0x572b550d1b7cd68c, 0x00dc19015a1579a9],
    [0x486b3624cfd9509b, 0x28258e01873f0142, 0xfca2d9fb3871ec78, 0xb158124f4a17efb8, 0x192f6167c026d9c5, 0x015077e016f7c692],
    [0x897390e272041f8d, 0xeb9717bbe9707e82, 0xf20facc01746c208, 0xfaa1d463c68fb202, 0xe8e20237d6ca2c33, 0x011f1eaf223dddf4],
    [0x4f90045a8931277a, 0xfb4bc2085664faaf, 0xc87db4c08dbb1be1, 0x58a3cbf032e43cfc, 0xfbf80d342d4f5fef, 0x0134d722d2323dff],
    [0xbb16f39727192412, 0x1d9726a1e35ef856, 0x0c90cd7c046ad4f6, 0x04b93189aeff58c9, 0xc35ed923a33f25f8, 0x00fe2437b77217c4],
    [0x0456e3f164a20aa7, 0x87606ac6cb794452, 0x04d54447ff771ce4, 0xa5b4513b8b0c1d75, 0xd78d2b5e6b310cbf, 0x00b2a3172cb40f9d],
    [0xbec391d5af6ce22a, 0x72bd8b0dfd13b67b, 0xfa7eaef3c701c5a1, 0x7e1cb5f32e2e2ab1, 0xc3beb6d651179ad4, 0x002e7d4f45bc252a],
    [0xeef56ba8f6ddb75c, 0x38dc7132b04d3ce9, 0x730b1a4ca40991d9, 0x9f22562fcde884f8, 0x01ea753984629831, 0x002742613c46a416],
    [0xf15ec565d8333558, 0x355a03be90a9e4a5, 0x6ee55742bb0d3a80, 0xc1ae45ed42510632, 0xc3877516f61895d3, 0x0085405ae3668545],
    [0xfc1c03c1f730a7f8, 0x219dc38e1a9850ec, 0x001568a70849b4ce, 0x22c407eb8879dba6, 0x161d17d052a30b22, 0x00bc54c1d2d6cf76],
    [0xb0ea2078a02c59e5, 0xfc0986dad2fda495, 0x8222215571fa43bf, 0xe615c533ee77631f, 0xe594050d2987b2e2, 0x00e2e0dd57071b20],
    [0x9f009f5e18c7ba8a, 0xcc879e7818bf1b72, 0x992dc13e183ed7e0, 0x442fa54258f3cbb4, 0xfbad371ce59bc088, 0x01441806c4518a13],
    [0x3d9e683211e1381f, 0x7ce300a503a51f19, 0x00426458c437c29c, 0x6784c7536e7dc444, 0xeb6c1af8273cd857, 0x0161014d80ba5438],
    [0xf6fb2503bf4a1502, 0xc528e5e3d66f89fc, 0xf02544b850672795, 0x0ae2479115ca70c1, 0x3a4f655baf6114d3, 0x0077c0cea9d53cf9],
    [0xc818c1a8afb7a8f1, 0x5c2407a05d39875c, 0x0363649419650572, 0x382a8966bca2dd28, 0x0cc2f7d4778f6528, 0x01728137e2afe2eb],
    [0xef11fda43c6d244a, 0x14e4ebf97ef9ef1b, 0x20c06e5620646157, 0x3b0460db9327c348, 0xdbfc8f40a0b94fd7, 0x01ad7f4f16f9b722],
    [0x9bb5e8de0fa7d7af, 0x20a67de3f4658c28, 0xbe9348a6b6635fb1, 0xb8ed838e42d85059, 0x324988a3998f562d, 0x00c2a6c6781eb4a8],
    [0x84cc50a8435f0398, 0x2fcd2d3e6134ed04, 0xbfcd3493d70e3f6d, 0x3b6ef4c8447694d4, 0x40a2a10867e5b932, 0x008a75e931ecd53d],
    [0xdb19678f591ca113, 0x6db1f68e3f85f321, 0x686bc74a092277f9, 0xe8f75738cc10a065, 0x4a845a3b9e3be850, 0x0076bf5c2f82abe3],
    [0x85e0ebcfbee250c5, 0x7d8f842c1d45f613, 0x278ec7a09e643852, 0x925a074288adf80d, 0x32b6eedf101ccd30, 0x00e99974908f3e49],
    [0xb412677209b4418e, 0x538eba9915322638, 0x4988e4f3dd95f592, 0xe22a20074fe4d8aa, 0x561bd0593a9abfe2, 0x0096646af4509a0d],
    [0x2ee3f6a4a900a4e4, 0x6957becf6a79a1d5, 0xe4b1329192e64f72, 0xa591aaf1bcee2b06, 0xbf8d3d811f34993d, 0x000399e25b09a93a],
    [0xb4cf6d8ca2556205, 0x3e8ddf2954952347, 0x9339fc6c81afac30, 0x448b211db967f2d1, 0xb37938e4f9e246af, 0x013b842258878a5e],
    [0xba3c2b922509cf2d, 0x825f9582ee6d8798, 0xd3f99c1d89cc59f6, 0x30b24bbaa73ac796, 0xc53f80dae38c9f7b, 0x01a09a7578a5a015],
    [0xbe814949db62fbb1, 0xd6597711877ce71a, 0x1cb96db595b3a8c8, 0x810e0012df84ee45, 0x51d70d819e3117b7, 0x0106bd0bcd305ba7],
    [0xae559f622e75e5b0, 0x105243053329a7c4, 0xabd35179a6d0a614, 0xf138121842050f8b, 0xaed9d9dacd7e8d21, 0x00c361871585dff8],
    [0x2c36bc8357cc47aa, 0x941d0ef0adbe4136, 0x9448f7ddb7ce852f, 0x5448e4dc20fe0b13, 0x3cfce35a68cfae20, 0x0047df9972f055a0],
    [0xd948e3736068d6b7, 0x99b725332e68c40f, 0x0016c796e8850227, 0xef7c060bf1198f13, 0x70712b4625ea8a6a, 0x01571dd1684eb912],
    [0x4f22250e838e57bd, 0xe15123ccdb9bdeae, 0xef0a8e17e64c4573, 0xf200a438dbbc168a, 0xbfe002e94360d110, 0x00c4b52faf3b7884],
    [0x08b153ba0a15130e, 0x946f364ff7da1161, 0xfd72034e841be370, 0xf265d5af62667bf6, 0xc3176b358ffb4c55, 0x0090ae53da14401c],
    [0xebb4dd4c96eb4821, 0x8849a82271f170b2, 0xf6101b178d024ce1, 0xeff66235864a5914, 0x5684cc8ae64c56ec, 0x0014ad91f30fa7de],
    [0x0ff9cc19521d4a75, 0xd905e690301be496, 0x50ecebfa12065f4b, 0xa3e0c5059616a3b1, 0xb9fa8697c7223708, 0x017a2e0eee98fb32],
    [0xe24e4ecbe75c83c2, 0x52915195b0631861, 0xb0c370170c9aaaf9, 0xfb846b12fe50ea16, 0xbda5f3c74ed95562, 0x007f7ccea0f1c51f],
    [0xef2b60cf197479aa, 0x57a50411e90cf5df, 0x90be58a0660fda23, 0xc1fe3e8ba80698ae, 0xcbc08b0896ce5a38, 0x00948f87bee91001],
    [0xa1a33bce2899efe1, 0x577fc89cc1e896e4, 0x0ec24e5bdbd858a3, 0x93fc6742a4cbdf53, 0x754ae3e856e9e54f, 0x018e9bde2a8be865],
    [0xfa42b47b84db6da0, 0x900b12bc79b06692, 0x2dd3a75ca7822389, 0x72f3c05b67c76eb6, 0x5632f17364e70b20, 0x0158ab808934a201],
    [0xfee027c351296749, 0x9df66b7c372af925, 0x13b5052c23d5183f, 0x96c2f8cadb151c7c, 0xef563dd751f450ff, 0x008b8cef92923e55],
    [0x6ddef4ff0685b7c2, 0x3714b8adcf0171e8, 0x576b0a63009f85bb, 0xf6c93cc7bfbc7c5e, 0x60b75d2379b18dae, 0x00503847c2b32a87],
    [0x96b44f7f5bb06c82, 0x7384e699ded3d83b, 0x04c5ea8d157a76dc, 0xf4166f5b661f02c5, 0x3bc26e71910d5862, 0x019e23c7a6ec5537],
    [0xd88dbcd685cba0b5, 0x72a78193ba42d6d5, 0x8b8cf6fbd855836d, 0x4429f0ebb4ae7ecd, 0x6f6493a60ee77c90, 0x015a77f037b47d3f],
    [0xf6900e4d4b7542f2, 0xfd0e17332be11249, 0x1ac267ef9c88016a, 0x72cbe767921e663a, 0x808ae72deb9fce8e, 0x009f6d99aeeb3c2a],
    [0x666daf98c70acdc8, 0xf28bd8a7bcb6c916, 0x3004cdb1fff138ad, 0x0c282bcfbc1a07e1, 0x624ed925e5d1e106, 0x0091d788b2e4b01d],
    [0x4ed280133f08203b, 0xd14d532ac61b43ba, 0x3961ff2ed04553da, 0x847b6b2641b43b42, 0xa7c4fa4c849337f0, 0x0113f1387b593ea0],
    [0xea490fde60382723, 0x5b7aa336906e86b7, 0xa6b13cf066b3c3b1, 0xb31961495a07361a, 0x7d84612c362e67bb, 0x0120fe88350a3de9],
    [0x2971a93a2a29b467, 0x79e471533f71e0e8, 0x58ede3012fe38476, 0x51dd16e6c0649007, 0x67272aa19ef8d8a8, 0x00b13a762a9e86bb],
    [0x4d32c1f5d3d07672, 0x012df0734ab925cd, 0x508cb79224bf4a03, 0x2732ef90a3ced1a3, 0x7308233c79e87d77, 0x0105c91fbb8a5415],
    [0xb7b20a0490a16b0f, 0x1cd9377b2a04e647, 0xef5dcf21f8139a6d, 0x3cd13c0770050685, 0x7a883a501a03e521, 0x002fc6f676639905],
    [0x377fa18f75465247, 0x020dd1b47d89d342, 0x645ca3b5d0f73f3f, 0x5bfa6b5bf520ba15, 0x62147a20d2e55a45, 0x013a9f0e75066f59],
    [0x486c9b1f5e11b969, 0x04c2febd2c794fa9, 0x5bd2414748b40023, 0xbfbf104f879b42c8, 0x6ee86f3238d2a302, 0x00d4a37e52d731b2],
    [0x65188ecaf9bf93a9, 0xaba6e8e7b05a4c02, 0xc9b066ab75afef3a, 0xd8de8bd6681f9724, 0xc507bef7a3a9634b, 0x010d2bc154da7429],
    [0xac19994a1eb20b87, 0xf32cbac9d83364e8, 0x55c972c1600b0bcc, 0x2b4314a5d4263bb0, 0xb2831b28f0b00bdc, 0x00c9ff34398838e5],
    [0xb9eedfbedf538539, 0xb13584b9bee4bee7, 0xd575ba9d0d72fd29, 0xc3376cdc29eec248, 0xaf3800cf4e8b1e54, 0x00fde22127bd25ea],
    [0xf5e19993cebce3b2, 0x386f2098af422680, 0x7a8bd5401d375097, 0x39d74ab7e61f20b5, 0xe9bea0cc2e4c243b, 0x010eeea7dcc0c0ef],
    [0xde18751d6f8a5e64, 0x7df7804cf2857a9d, 0x3cff96803bde8f15, 0xa920d897263a8e6c, 0xfb6bcc67eddf94e5, 0x0193bab1ba7803b6],
    [0xc78cad3b99e5419c, 0x0942aba2f6959be0, 0x48fbcfb5544077dc, 0x2c890d67fad90fa2, 0xe598d8ff9764e3e4, 0x002ace3e7d3817e4],
    [0x7c4cd0306a3fa739, 0xcf406868a9e5e2f7, 0xa55c3daff2a2ce9f, 0xa5fd3ad737568c7b, 0xc0d64c881ec27187, 0x01a355441ae11bee],
    [0xc0be3b60d8609223, 0xf350f429569bd74b, 0x58b7c3e9afe209a8, 0xa8c009aafec869d5, 0xe38c942485f8ea2a, 0x007a4da36e5629bd],
    [0x7ad1f089d4ec9833, 0xe5d9b632717de402, 0xe42a3a11df005b7c, 0xae8f1f046bbe1fb4, 0x29b1f88345be03f0, 0x018870f9c71be6d5],
    [0x63480a24e91a8829, 0x3b05e1317667034b, 0x454b92ab32bedcbc, 0xc25c5ce2bd35835f, 0x2c8f5527d2b67214, 0x00fb0be22b03ae9f],
    [0xc0a0d1768665daca, 0xd3a723922c04117c, 0x5b8683c14c612920, 0xd6a67236d427fba7, 0x12f867ccb1b0058b, 0x0186d0d6fd2d5066],
    [0xa10e6f85df7af85a, 0x2f68530a7ab0c617, 0x69311644509f9698, 0xcc2e826ba0040cf4, 0xa803f29a516ceb03, 0x00e0db5a7b248487],
    [0x79423d0991ffc812, 0x08dfba0a12c8a0c1, 0xca20a4e6f4de9397, 0xdf217cba0f0fe3b4, 0xfba08020ba606856, 0x0192f1f74c583098],
    [0xfef7692c9799ef3f, 0x9bd1460d7bdb69bc, 0xb9233817b6ad4bfc, 0xe4e855aeb1eed3c7, 0x8e8dfc72cf92d090, 0x00048028facd96ad],
    [0x5a19e52e3766b84f, 0x5314da5a94ad5573, 0xd060406e85490fd3, 0xc2535ea74e76b244, 0x52810f2f108577b7, 0x000457ed58cbba38],
    [0xd50f575153350295, 0x53edfdbff8098bd7, 0xc9ebcae5875d15c3, 0xb8ce63039556f650, 0xe7047b1ba874557f, 0x008324184f1d91cd],
    [0xf84590938bad7036, 0x439330fd29ea6e38, 0xc4626179e0967189, 0x02afe2af202c50cb, 0xae51cd918be90e3d, 0x00f199d56ddc9f7d],
    [0x225c77bdc049781e, 0x4e7e4d2325ae71ed, 0xcf26e6f9493ca049, 0x921429cf76e06511, 0x2d5b6d9192b72f35, 0x0127f8d7c66c927c],
    [0x075169cf5d43c178, 0xb2953653297e0a03, 0x1a5dd48e1aed5f5a, 0x60c232ea859b1085, 0xb52f9e948de1f998, 0x015050df2410e635],
    [0x009f3e50d695580b, 0x72a9fb50309bd626, 0x7e9d370eff96eb42, 0xb25fb9dfc4258705, 0xd8dc2cd29481f1b9, 0x0072208ed71b9d1a],
    [0xf8929ec4edee39d3, 0x5794083958a140d1, 0x354a1c7e3d4c9472, 0x70375ace9ac0eb03, 0x235a847fc4a68a9d, 0x013ea3ba69920fd7],
    [0xfa006b8db982fb32, 0x92ce238735739b27, 0xcf97edd5d7ec30fd, 0xfd553c98765be73e, 0x54ff14ac60b17b6d, 0x00dfa25abc3613b8],
    [0xd2adbe52b702d99d, 0xcf884432196df6d0, 0xbb03fda4f17354f4, 0x7bad65c7a7e9d6b4, 0x2a6be767f45a7342, 0x0111b866aa4e9de6],
    [0xb7637f262966c96a, 0x89b5a41eefb92c64, 0x68cf51d953d10724, 0x39bc400e3688c5d0, 0xc6993e93b42b027c, 0x01998d063681a27e],
    [0x7148995a86f53f6e, 0xe493bc606f3c6760, 0x289cbafa602d0b36, 0xb3f113690eea9c19, 0x18aca8ba8df4089f, 0x006f8511c7cf471c],
    [0x2fa1a1b22fc1b395, 0x106d40ec4ac1307a, 0x4dcfe0b4aab76cdc, 0x59115f02f3fcbdcc, 0x98642d01765798a9, 0x006e4a5e8c3caa90],
    [0x694fa5c142b02216, 0x51d2828771b2c366, 0xe2255ec13a1e132c, 0x1839d9c368a1eee5, 0x31c7eb54b3c462ed, 0x006ff5a642d0d21c],
    [0x1e382384558b3444, 0xaa2f1c09a5e88e90, 0xdef267b1e86ffba9, 0x0a14da29f2afb5f2, 0x9e933b72d3fde13e, 0x0102a4074bded6ed],
    [0x07fca798f05e0aee, 0xe0e870dd5b6923bc, 0x43cda0b1f2902396, 0x488776351fed05ff, 0x879f38e180fd775b, 0x01652d24fb0c7d3f],
    [0x879e97d5df5dd5cd, 0x22674ca5d0f11078, 0x56e8f7854bd9357f, 0x98e46221d7bba8c7, 0x90bfcd0f04a05fb5, 0x003a9539672ef2da],
    [0x856caf97ce804c4b, 0xaa7407e9abdf20f3, 0x81e7ac22c62afb0f, 0x49c7eae0bc47cbe5, 0xea31b861d3474f8b, 0x014ad2a1d0a796d9],
    [0x617e56aec6a4ffe9, 0x37c2bd55413f9560, 0xce62fa7189da9993, 0xf47ed1aedd591ee7, 0x37812acda7b187b8, 0x00ce13a08b83e781],
    [0x00d0b12d9e7dbba1, 0x4c25045c2b12784b, 0x6eb684fd4559a529, 0x87e0055f8d9efac2, 0x1e0cd68d3221f094, 0x00c065d99c125bbb],
    [0x5e89010285855b22, 0x7c43e4d97db16e9a, 0xc3a65f2397eb73bd, 0x0b951d8f8b0254bc, 0xc188750012ceed65, 0x00d4a43d70854e3c],
    [0xbc57cd2c635f708e, 0x7c12fbf14798f66a, 0xaa015421bdcddb58, 0xf84b3d116411f384, 0x956df34718c77a10, 0x016a9cbb44ad951e],
    [0x002b52e368e56608, 0xa01c71bd0211d5df, 0x4de562427a17233a, 0xc207c05087ad439d, 0x9417fc2cb1fe8abb, 0x007328a7dfe495a4],
    [0xcf7c59ed6f3521ec, 0x9f8403b12b67dce2, 0x0ff4f9eb360b7d5f, 0xfaa4b864a1c11ae6, 0xfed36966c05503cf, 0x0144364b01929306],
    [0x2a61f4e6416fe166, 0x38c78638341b1dfe, 0xfb85522eafb14449, 0x515a47ad91886ce7, 0xbd77ddf8bdbd58fc, 0x0118328ab3948dd2],
    [0x8a88a82c3cd5622f, 0x696d483eb4971317, 0x246d7dff9d672b6a, 0x11bc64c42857bff5, 0x9b44f819d0ec9146, 0x00e07190dc471f59],
    [0x57107d03d24e7e96, 0x8b07b6d5ea0c57b5, 0x5594ebeee90686b0, 0xe202f10859808457, 0x2f5d1feaf7716e07, 0x00272bb30343e9bc],
    [0x242c8545a71e0a0f, 0xcb66829baeabafdc, 0x9d86b606661a1e3e, 0x32f73c0ba2148fb3, 0x8c0b4050f6e5ed99, 0x008dba2db7fa524a],
    [0x29f50ca64319a485, 0x2b2c18b7f3ac649b, 0x9707a5a51b658550, 0x2b9ba65330da6238, 0xe491c60bab62e2a3, 0x01289267bbfb9371],
    [0x67ee0a2d38cf20af, 0x1a8d864a3468ee6c, 0x6b0016c661b974f2, 0xbcfe2eb5fcd673ec, 0x64cf421036e6cf01, 0x01057c31abbe6c2d],
    [0x034b01422eda141b, 0xe9b6e32a543b2cc2, 0xd0b35e8f53ff64bb, 0x4c67e5da3b4f45be, 0x9430b3e77f9353b8, 0x0042fe3fc2e273b9],
    [0x7025d596a1088c77, 0xc8829063c51fae20, 0xf30c90a085097cb6, 0xbd896f558ffdfd55, 0x26441ea93765852f, 0x01115527d3c1447f],
    [0x0fa24cfe1911a196, 0xa16fdc7ac704616a, 0x2fc07c0697790fda, 0xca533a6a18ff129a, 0x898778d80ecbce1e, 0x0020672ebd246624],
    [0x8947c644ac070450, 0xa948b7a0674ecaff, 0xff5a0dc806e27a2a, 0x587e5b0fe038f9c8, 0x42f6d58818f4a140, 0x011a64ccbf2ef626],
    [0x97276173233ca2d0, 0x86630e0f4122b285, 0x48c2584a35bbc427, 0xd0d6d8baaebf6b79, 0xc869c4037716c22c, 0x00373036ea7b830a],
    [0x345fe5104464d4ae, 0x39dab1969275cf7b, 0x39bde10567a17ef6, 0xc9e3bce048d1fb96, 0xa95dc2278e5f3fa0, 0x01243af8283a5331],
    [0x25b3921f40d3bded, 0x51471046260a478a, 0x6075f4706dcfafe5, 0x1ee11fbd9bfebc63, 0x515da3d2caf808bc, 0x008262f542b10d96],
    [0xe248faff68c9ed01, 0x43a5a41f65664d10, 0x709d9806a65e5469, 0x3093a8b25df1782c, 0x5fe37635643eece0, 0x00f4b65d323a436a],
    [0xe7bc73f0f4a0a24f, 0xe8f815157ace4c77, 0x6e1fd3f9d749211d, 0xa569cc33f47ee16a, 0xd886bed030f80145, 0x00d07dc2b9b15a79],
    [0xad72c5f1f2e630c3, 0x510f0d231cd0cce8, 0xfc60e4659e7aa2e2, 0x094aedb33d51ed6d, 0x7ffe20fe5dcd7a75, 0x00b795e8ff5f733d],
    [0x774c1cd21ba3cfaa, 0xe75daf7207c116c2, 0x887478cae00a2192, 0x01830b05ab562613, 0x8a8073576ac38292, 0x00777decf59f18f4],
    [0x8112ff60c313fdc6, 0xf0447cf8ff8e6f06, 0x1e4c9a1ee25af051, 0x6c79bd17b773712d, 0x640e5dd2c795674a, 0x0127cc1ee7f81d87],
    [0x488ca09456ecf268, 0x39befbff09eadc6b, 0xa75767353ff5a16f, 0xfa20638328d63b58, 0xa8fe85c5fd03ed1b, 0x0007edb8d229e2bb],
    [0xe820af40087ad0f0, 0x47f4fb727da26301, 0xda8b3d0abe038892, 0xbb2ccfbee5466df9, 0xa406dc2de3d8c5be, 0x002b5a2d5dfc5eb5],
    [0x7ee0ed622bad8b60, 0xade9053d081ac16e, 0xbbeb4ddf8d1b77bf, 0x2a9863b715fb9e33, 0x3f035ee6d17e590d, 0x0068035c46cdd0fb],
    [0x2da44c142c0f06dd, 0xad32d1f566c1b5ed, 0xde7f016a16130489, 0x500660473896693f, 0x1e71bb5f0ce77770, 0x00cd9a1d3ce3dd13],
    [0x5cce4ae2c5b6c19f, 0x3bbe6b181cc61a68, 0x82be1afccb41a910, 0x87d2864b0aeeb625, 0x200c06b02587ee5a, 0x00f658be08841ef4],
    [0x8dcc87ac9513cb50, 0x7f9def71dfe0c2bb, 0x3d2f2edbce77eec9, 0x149e5e3bfd0d1695, 0xaf98a0a4d207f228, 0x00764f41d804ee3c],
    [0xe44293bbd049da35, 0x65ffe5238332d73c, 0xde493f1ccab40a6b, 0xb591588652365105, 0x007c87f1ea796e42, 0x00dc759987a40c08],
    [0x825116c491c0c560, 0x07d548e288553815, 0x4b7602bab99075d1, 0x33d1ed5a2ff66cdf, 0xa9835de39fa2d130, 0x019eab789c152dea],
    [0x81b6611ca96804dd, 0x172ce1b090548e3e, 0xda6b5b76f7caf7ac, 0xe7322430f7a6a80f, 0xea98f2e1b06ae02d, 0x007cfb32fb21cd31],
    [0x35bc347f1652a969, 0xfc9cdc57b9cc3c37, 0x7d3d778982719615, 0x92613a3c10454526, 0xdbd50445b69806a3, 0x008443b2b6828650],
    [0x74f66ddc6b49e1d1, 0x7c65cf739985b6f8, 0xc7f425b7a24210bc, 0x808c19599236d926, 0x3ede8bf4d6947518, 0x01058fe25558c122],
    [0xb6c804f80d7c35cb, 0x6fe271a9c8de7c8c, 0xc872c553b1e9f9bf, 0xdca4df846a07a72c, 0x8200818355298916, 0x005b354c7a6c04d8],
    [0x9499a5a53db98373, 0xe318d66ccf968655, 0xe31f7f27985538e8, 0x982c84f6cd8ce7da, 0x1fe457a7ebfd5a6d, 0x0172208bfad41e39],
];
const FQ_MDS: [[u64; 6]; 9] = [
    [0x2a477fd195a34e37, 0x8c76fa8f84268d22, 0x2c59a1f35d5520f1, 0xf3c83842be83704d, 0x3db8491301a905cc, 0x00347b50f679fe81],
    [0xedd571c10292f539, 0xcb197356a520a972, 0xf0c0a220e1d632b9, 0x9ce0b519755c50bc, 0x98c52474f69934cd, 0x007ad673415b07a9],
    [0x2443016f7d7e51c4, 0x8030e34f3cfeae5f, 0x713305f79eaed3b6, 0xd244a30723a319cf, 0x117305bb70c845c3, 0x019d51d1067bfeb9],
    [0x3503c0fe1b3891ed, 0x60875af039d059c4, 0xa003970ac7d6af94, 0x13d69870bba72e7a, 0xe7e77b9267e27721, 0x01048785b0cfc09d],
    [0x91900c31718d1363, 0x498e382447a31184, 0x8d5e2e94befcc65d, 0x4943bdb028cd8c73, 0x2890e0c09f872bb6, 0x0196c456c2f2b5ce],
    [0x7d8cd4332cf4fbfe, 0xd69317f0b5e4b26f, 0x7530f8eae262a036, 0x985eb39ef523ddb9, 0x9c76d46a99e86f7b, 0x00053a8a152f2956],
    [0x9b500235c0444800, 0xb0e9f84f3d523701, 0xf966490d202348c0, 0xc9a850d52a1e69b0, 0xfdee053907b35bad, 0x013e63ad228fb698],
    [0xc2b68b1e127c739e, 0xa5fd7c91b2bb73c4, 0x2840d6d71eb59676, 0x8eecfc0bb68d4fc6, 0x6af02b66435802c9, 0x010d30518a7f4a48],
    [0xdd48a38c0a7038d5, 0x00602d731a6060f5, 0x0377a9b8e37ecbe2, 0xc29d0fd0c33e0779, 0x243d97661fe40283, 0x018fba450ebdbedf],
];



#[derive(Clone, Copy)]
enum DuplexMode {

    Absorbing { next_absorb_index: usize },

    Squeezing { next_squeeze_index: usize },
}


















pub struct Transcript {

    capacity: Fq,

    rate: [Fq; RATE],

    mode: DuplexMode,
}

impl Transcript {






    pub fn new_with_parameters() -> Self {
        Self {
            capacity: Fq::zero(),
            rate: [Fq::zero(); RATE],
            mode: DuplexMode::Absorbing { next_absorb_index: 0 },
        }
    }

















    pub fn new(domain: &[u8]) -> Self {
        let mut transcript = Self::new_with_parameters();
        let domain_fq = domain_as_fq(domain);
        transcript.absorb(&domain_fq);
        transcript.absorb(&Fq::from_u64(domain.len() as u64));
        transcript
    }






    pub fn absorb(&mut self, fe: &Fq) {
        self.absorb_native_field_elements(core::slice::from_ref(fe));
    }







    pub fn absorb_native_field_elements(&mut self, input: &[Fq]) {
        if input.is_empty() {
            return;
        }
        match self.mode {
            DuplexMode::Absorbing { next_absorb_index } => {
                let mut start = next_absorb_index;
                if start == RATE {
                    self.permute();
                    start = 0;
                }
                self.absorb_internal(start, input);
            }
            DuplexMode::Squeezing { .. } => {
                self.permute();
                self.absorb_internal(0, input);
            }
        }
    }





    fn absorb_internal(&mut self, mut start: usize, input: &[Fq]) {
        debug_assert!(start < RATE);
        let mut done = 0usize;
        while done < input.len() {
            let take = core::cmp::min(RATE - start, input.len() - done);
            for i in 0..take {
                self.rate[start + i] = self.rate[start + i].add(&input[done + i]);
            }
            done += take;
            start += take;
            if done == input.len() {
                self.mode = DuplexMode::Absorbing { next_absorb_index: start };
                return;
            }
            self.permute();
            start = 0;
        }
    }









    pub fn absorb_native_g1(&mut self, point: &G1Point) {
        if point.ct_is_identity() == 1 {
            self.absorb_native_field_elements(&[Fq::zero(), Fq::one(), Fq::one()]);
        } else {
            let (x, y) = point
                .to_affine()
                .expect("absorb_native_g1: non-identity point has affine coordinates");
            self.absorb_native_field_elements(&[x, y, Fq::zero()]);
        }
    }








    pub fn absorb_bytes(&mut self, bytes: &[u8]) {
        let mut elements: Vec<Fq> = Vec::new();
        let mut acc = Fq::zero();
        let mut nbits = 0usize;
        for &byte in bytes {
            for shift in (0..8).rev() {
                let bit = Fq::from_u64(u64::from((byte >> shift) & 1));
                acc = acc.add(&acc).add(&bit);
                nbits += 1;
                if nbits == ABSORB_BYTES_CHUNK_BITS {
                    elements.push(acc);
                    acc = Fq::zero();
                    nbits = 0;
                }
            }
        }
        if nbits > 0 {
            elements.push(acc);
        }
        self.absorb_native_field_elements(&elements);
    }











    pub fn absorb_nonnative_field_elements(&mut self, elements: &[Fr]) {
        if elements.is_empty() {
            return;
        }
        let mut limbs: Vec<Fq> = Vec::with_capacity(elements.len() * NONNATIVE_LIMBS);
        for elem in elements {
            for limb in fr_limbs_big_first(elem) {
                limbs.push(Fq::from_u64(limb));
            }
        }
        let shift = Fq::from_u64(1u64 << NONNATIVE_PAIR_SHIFT);
        let mut dest: Vec<Fq> = Vec::with_capacity((limbs.len() + 1) / 2);
        let mut iter = limbs.into_iter().peekable();
        while let Some(first) = iter.next() {
            if iter.peek().is_some() {
                let second = iter.next().expect("peeked pair exists");
                dest.push(first.mul(&shift).add(&second));
            } else {
                dest.push(first);
            }
        }
        self.absorb_native_field_elements(&dest);
    }






    pub fn absorb_nonnative_field_element(&mut self, element: &Fr) {
        self.absorb_nonnative_field_elements(core::slice::from_ref(element));
    }









    pub fn squeeze_native_field_elements(&mut self, num: usize) -> Vec<Fq> {
        if num == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(num);
        out.resize(num, Fq::zero());
        match self.mode {
            DuplexMode::Absorbing { .. } => {
                self.permute();
                self.squeeze_internal(0, &mut out);
            }
            DuplexMode::Squeezing { next_squeeze_index } => {
                let mut start = next_squeeze_index;
                if start == RATE {
                    self.permute();
                    start = 0;
                }
                self.squeeze_internal(start, &mut out);
            }
        }
        out
    }





    fn squeeze_internal(&mut self, mut start: usize, out: &mut [Fq]) {
        debug_assert!(start < RATE);
        let mut done = 0usize;
        while done < out.len() {
            let take = core::cmp::min(RATE - start, out.len() - done);
            out[done..done + take].copy_from_slice(&self.rate[start..start + take]);
            done += take;
            start += take;
            if done == out.len() {
                self.mode = DuplexMode::Squeezing { next_squeeze_index: start };
                return;
            }
            self.permute();
            start = 0;
        }
    }













    pub fn squeeze_nonnative_field_elements(&mut self, num: usize) -> Vec<Fr> {
        if num == 0 {
            return Vec::new();
        }
        let total_bits = BITS_PER_FR_ELEM * num;
        let num_fq = total_bits.div_ceil(BITS_PER_FQ_ELEM);
        let elems = self.squeeze_native_field_elements(num_fq);
        let mut result: Vec<Fr> = Vec::with_capacity(num);
        let mut acc = Fr::zero();
        let mut in_chunk = 0usize;
        let mut produced = 0usize;
        'bits: for elem in &elems {
            let mut be = [0u8; 48];
            elem.to_bytes_be(&mut be);

            for &byte in &be[FQ_SKIP_BITS / 8..] {
                for shift in (0..8).rev() {
                    if produced >= total_bits {
                        break 'bits;
                    }
                    acc = acc.add(&acc);
                    if (byte >> shift) & 1 == 1 {
                        acc = acc.add(&Fr::one());
                    }
                    in_chunk += 1;
                    produced += 1;
                    if in_chunk == BITS_PER_FR_ELEM {
                        result.push(acc);
                        acc = Fr::zero();
                        in_chunk = 0;
                    }
                }
            }
        }
        debug_assert_eq!(result.len(), num);
        result
    }








    pub fn squeeze_nonnative_field_element(&mut self) -> Fr {
        self.squeeze_nonnative_field_elements(1)
            .into_iter()
            .next()
            .expect("one element squeezed")
    }





    fn permute(&mut self) {
        let mut state = [self.capacity, self.rate[0], self.rate[1]];
        for round in 0..(R_F + R_P) {
            let full = round < R_F / 2 || round >= R_F / 2 + R_P;
            for lane in 0..T {
                state[lane] = state[lane].add(&Fq::from_mont_limbs(
                    FQ_ROUND_CONSTANTS[round * T + lane],
                ));
                if full || lane == 0 {
                    state[lane] = sbox17(&state[lane]);
                }
            }

            let mut mixed = [Fq::zero(); T];
            for i in 0..T {
                let mut acc = Fq::zero();
                for j in 0..T {
                    acc = acc.add(&Fq::from_mont_limbs(FQ_MDS[i * T + j]).mul(&state[j]));
                }
                mixed[i] = acc;
            }
            state = mixed;
        }
        self.capacity = state[0];
        self.rate = [state[1], state[2]];
    }
}




fn fr_limbs_big_first(x: &Fr) -> [u64; NONNATIVE_LIMBS] {
    let mut be = [0u8; 32];
    x.to_bytes_be(&mut be);
    let bit = |p: usize| -> u64 { u64::from((be[31 - p / 8] >> (p % 8)) & 1) };
    let mut limbs = [0u64; NONNATIVE_LIMBS];
    for (idx, limb) in limbs.iter_mut().enumerate() {
        let j = NONNATIVE_LIMBS - 1 - idx;
        let mut v = 0u64;
        for t in 0..NONNATIVE_LIMB_BITS {
            v |= bit(NONNATIVE_LIMB_BITS * j + t) << t;
        }
        *limb = v;
    }
    limbs
}





fn domain_as_fq(domain: &[u8]) -> Fq {
    let mut value = Fq::zero();
    let mut place = Fq::one();
    let base = Fq::from_u64(256);
    for &byte in domain {
        value = value.add(&Fq::from_u64(u64::from(byte)).mul(&place));
        place = place.mul(&base);
    }
    value
}
