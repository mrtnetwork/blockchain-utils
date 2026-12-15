use std::fs::File;
use std::io::{Read, Seek};

use bu_core::hash::sha256;
use projected_groth16::groth16::{codec::ZcashVkBytes, Groth16Error};
use sapling_streaming_vk::{
    load_published_verifying_key, load_published_verifying_key_from_reader, SaplingParameterKind,
};

const SPEND_KEY_SHA256: [u8; 32] = [
    0x75, 0x7a, 0xfa, 0x44, 0x14, 0xef, 0x38, 0xba, 0x82, 0xbe, 0xd2, 0xd4, 0x4b, 0xaa, 0x32, 0x71,
    0x9f, 0x22, 0x1f, 0x09, 0xf1, 0xe0, 0xb0, 0xe1, 0x42, 0xaf, 0x26, 0x9c, 0xca, 0x40, 0x5e, 0x04,
];
const OUTPUT_KEY_SHA256: [u8; 32] = [
    0xe4, 0x02, 0xf5, 0xc5, 0xf0, 0x49, 0x8b, 0x4e, 0xc7, 0x32, 0x26, 0x3a, 0x31, 0xd0, 0x79, 0xdc,
    0xfe, 0x58, 0x19, 0x6b, 0x0d, 0x91, 0x95, 0xbb, 0xd3, 0x8e, 0x2d, 0xbf, 0xb5, 0x10, 0x6f, 0xdb,
];

fn check_key(
    path_var: &str,
    kind: SaplingParameterKind,
    file_len: usize,
    ic_len: usize,
    key_len: usize,
    expected_digest: [u8; 32],
) {
    let path = std::env::var_os(path_var).expect("published parameter path");
    let mut file = File::open(path).expect("open published parameters");
    let mut read_bytes = 0;
    let mut eof_reads = 0;
    let streamed = load_published_verifying_key_from_reader(
        |out| {
            assert!((1..=4096).contains(&out.len()), "bounded buffer");
            let count = file.read(out).map_err(|_| Groth16Error::InvalidLength)?;
            read_bytes += count;
            if count == 0 {
                assert_eq!(out.len(), 1, "one-byte EOF probe");
                eof_reads += 1;
            }
            Ok(count)
        },
        kind,
    )
    .expect("streamed published verifying key");
    assert_eq!((read_bytes, eof_reads), (file_len, 1));

    file.rewind().expect("rewind published parameters");
    let mut bytes = vec![0; file_len];
    file.read_exact(&mut bytes).expect("read complete file");
    assert_eq!(file.read(&mut [0]).expect("end of file"), 0);
    let sliced = load_published_verifying_key(&bytes, kind).expect("slice published verifying key");
    assert_eq!((streamed.ic.len(), sliced.ic.len()), (ic_len, ic_len));

    let streamed_bytes = ZcashVkBytes::encode(&streamed).expect("encode streamed key");
    let sliced_bytes = ZcashVkBytes::encode(&sliced).expect("encode slice key");
    assert_eq!(streamed_bytes.len(), key_len);
    assert!(
        streamed_bytes == sliced_bytes,
        "streamed and slice key bytes differ"
    );
    let digest = sha256(&streamed_bytes).expect("hash typed key bytes");
    assert!(digest == expected_digest, "unexpected typed key digest");
}

#[test]
fn authentic_published_sapling_verifying_keys_match() {
    check_key(
        "SAPLING_SPEND_PARAMS",
        SaplingParameterKind::Spend,
        47_958_396,
        8,
        724,
        SPEND_KEY_SHA256,
    );
    println!("Matched authentic Sapling Spend streaming and slice verifying keys");
    check_key(
        "SAPLING_OUTPUT_PARAMS",
        SaplingParameterKind::Output,
        3_592_860,
        6,
        628,
        OUTPUT_KEY_SHA256,
    );
    println!("Matched authentic Sapling Output streaming and slice verifying keys");
}
