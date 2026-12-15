extern crate alloc;
extern crate bu_curves as sapling_curves;
extern crate self as bu_curves;

// Reuse the reviewed Pallas projection and the existing Sapling dependency.
#[path = "../../../reddsa/wasm-verify/src/curve/pallas.rs"]
pub mod pallas;
pub mod curve {
    pub use crate::pallas;
    pub use sapling_curves::curve::{bls, error, jubjub, traits};
}

mod shielded;
mod transaction;

use std::{env, fs::File, io::Read, path::Path, process::ExitCode};

use bu_core::hash::sha256;
use zcash_primitives::transaction::{Transaction, TxVersion};
use zcash_protocol::consensus::BranchId;

use transaction::v5_transaction_digests;

// The MIT OR Apache-2.0 zcash_primitives 0.31.0 release packages the public
// zcash-test-vectors ZIP 244 fixtures in this source file.
const FIXTURE_PATH: &str = "zcash_primitives-0.31.0/src/transaction/tests/data.rs";
const FIXTURE_SIZE: usize = 684_908;
const FIXTURE_SHA256: &str = "3042ca1a311022a0149e42e1aae1c4398b0a5596d3ff4042f5fe79a7128ad474";

enum OrchardFixture {
    Empty,
    RemoveBundle,
    Full { actions: usize, flags: u8 },
}

struct Case {
    index: usize,
    source_size: usize,
    source_sha256: &'static str,
    sapling_counts: (usize, usize),
    orchard: OrchardFixture,
    txid: &'static str,
    auth_digest: &'static str,
    marker: &'static str,
}

const CASES: [Case; 5] = [
    Case {
        index: 3,
        source_size: 84,
        source_sha256: "a09ef9571e5fec0770ad87e143b79fda37de2fdc4d0618c5d58193fe3b85e08e",
        sapling_counts: (0, 0),
        orchard: OrchardFixture::Empty,
        txid: "6bf4efe77af69b7219475f60a0f792db0263e4e12fa1d9ee1a1b9a68540590da",
        auth_digest: "993bfca6149975a4013797ead55839a13a0fb152f68372bb0e0fd9499477f903",
        marker: "ZIP244 transparent ok",
    },
    Case {
        index: 1,
        source_size: 1108,
        source_sha256: "a27062ea09e795cee3935cda19a490c88ba3d10ecd81408d5e3745e8ccc6b6f2",
        sapling_counts: (0, 1),
        orchard: OrchardFixture::Empty,
        txid: "a3cbadd7a58d80a4c2f61809c24a2f086c58ceecaf7af9414c38bdbdc4e46e98",
        auth_digest: "ad64580ed3a28a3ba41e2d320b5ff2a07fa19db074afc455e92e0f326be08a6a",
        marker: "ZIP244 Sapling Output ok",
    },
    Case {
        index: 6,
        source_size: 4842,
        source_sha256: "910df8e9fc230eea79a43c7be1103b964c295bf5e9daf505bf688c31bc79d87e",
        sapling_counts: (2, 2),
        orchard: OrchardFixture::RemoveBundle,
        txid: "6efcee9d6da00855b9c27f358e000593648107f2b7e28afbe5f38a7b099f75ad",
        auth_digest: "3ad83c2d1089bd7f71ebb0abfa853b4b1981bb3b8bcf599334afaaa184041584",
        marker: "ZIP244 Sapling Spend ok",
    },
    Case {
        index: 0,
        source_size: 3483,
        source_sha256: "b91277bb10ec58b576ebcab779ecd65cec12112d827b9209b1c2d4393e9ee9a0",
        sapling_counts: (1, 1),
        orchard: OrchardFixture::Full {
            actions: 2,
            flags: 0b11,
        },
        txid: "552c96bd33834ba1a8a3ecd80a2c9cb41187553a3dcfe7928316bb70704b85d0",
        auth_digest: "12767e5f678567360fb3a1cb9cf858613ffe2263b653c6a370ee1f6820abdc57",
        marker: "ZIP244 Orchard vector 0 ok",
    },
    Case {
        index: 6,
        source_size: 4842,
        source_sha256: "910df8e9fc230eea79a43c7be1103b964c295bf5e9daf505bf688c31bc79d87e",
        sapling_counts: (2, 2),
        orchard: OrchardFixture::Full {
            actions: 2,
            flags: 0b11,
        },
        txid: "3f1b9faa405d8270e2d9538e339f919793841691ab033d1830a8dcbeed4afc4d",
        auth_digest: "c90c059feb7c807a6b34777c14a6c028b092d82cd5855ed5fe8defae87d289f7",
        marker: "ZIP244 Orchard vector 6 ok",
    },
];

const ORCHARD_COUNT_OFFSET: usize = 2728;
const DERIVED_SHA256: &str = "237a3ced81567c761fe5fa57d5d3d01172b9d04b307fef1f7c49754fea843f58";

fn matches_hex(actual: &[u8], expected: &str) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    expected.len() == 2 * actual.len()
        && actual
            .iter()
            .zip(expected.as_bytes().chunks_exact(2))
            .all(|(&byte, pair)| pair == [HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]])
}

fn sha256_matches(bytes: &[u8], expected: &str) -> bool {
    sha256(bytes).is_ok_and(|hash| matches_hex(&hash, expected))
}

fn read_fixture_source(path: &Path) -> Result<String, &'static str> {
    let path = path.canonicalize().map_err(|_| "fixture path")?;
    if !path.ends_with(FIXTURE_PATH) {
        return Err("fixture path");
    }
    let file = File::open(path).map_err(|_| "fixture source")?;
    let metadata = file.metadata().map_err(|_| "fixture source")?;
    if !metadata.is_file() || metadata.len() != FIXTURE_SIZE as u64 {
        return Err("fixture source length");
    }
    let mut bytes = Vec::with_capacity(FIXTURE_SIZE);
    file.take(FIXTURE_SIZE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "fixture source")?;
    if bytes.len() != FIXTURE_SIZE || !sha256_matches(&bytes, FIXTURE_SHA256) {
        return Err("fixture source checksum");
    }
    String::from_utf8(bytes).map_err(|_| "fixture source encoding")
}

fn fixture_wire(source_case: &str, case: &Case) -> Result<Vec<u8>, &'static str> {
    let payload = source_case
        .split_once(']')
        .and_then(|(payload, _)| payload.trim().strip_suffix(','))
        .ok_or("fixture transaction")?;
    let mut wire = Vec::with_capacity(case.source_size);
    for literal in payload.split(',').map(str::trim) {
        let digits = literal.strip_prefix("0x").ok_or("fixture literal")?;
        if digits.len() != 2 || wire.len() == case.source_size {
            return Err("fixture literal");
        }
        wire.push(u8::from_str_radix(digits, 16).map_err(|_| "fixture literal")?);
    }
    if wire.len() != case.source_size || !sha256_matches(&wire, case.source_sha256) {
        return Err("fixture transaction checksum");
    }

    if matches!(case.orchard, OrchardFixture::RemoveBundle) {
        // Keep the complete transparent and Sapling wire, including the binding
        // signature. Replace the upstream Orchard bundle with an empty count.
        if wire.get(ORCHARD_COUNT_OFFSET) != Some(&2) {
            return Err("fixture Orchard action count");
        }
        wire.truncate(ORCHARD_COUNT_OFFSET);
        wire.push(0);
        if !sha256_matches(&wire, DERIVED_SHA256) {
            return Err("derived fixture checksum");
        }
    }
    Ok(wire)
}

fn compare_reference(wire: &[u8], case: &Case) -> Result<(), &'static str> {
    let mut remaining = wire;
    let tx = Transaction::read(&mut remaining, BranchId::Nu5).map_err(|_| "reference read")?;
    let sapling_counts = tx.sapling_bundle().map_or((0, 0), |bundle| {
        (
            bundle.shielded_spends().len(),
            bundle.shielded_outputs().len(),
        )
    });
    let orchard_matches = match case.orchard {
        OrchardFixture::Empty | OrchardFixture::RemoveBundle => tx.orchard_bundle().is_none(),
        OrchardFixture::Full { actions, flags } => tx
            .orchard_bundle()
            .is_some_and(|bundle| bundle.actions().len() == actions && bundle.flag_byte() == flags),
    };
    if !remaining.is_empty()
        || tx.version() != TxVersion::V5
        || tx.consensus_branch_id() != BranchId::Nu5
        || !orchard_matches
        || sapling_counts != case.sapling_counts
    {
        return Err("reference framing");
    }

    let mut encoded = vec![0; wire.len()];
    let mut writer = encoded.as_mut_slice();
    tx.write(&mut writer).map_err(|_| "reference write")?;
    if !writer.is_empty() || encoded != wire {
        return Err("reference roundtrip");
    }

    let reference_txid = tx.txid();
    let reference_auth = tx.auth_commitment();
    let ours = v5_transaction_digests(wire).map_err(|_| "product read")?;
    if ours.txid != *reference_txid.as_ref() || !matches_hex(&ours.txid, case.txid) {
        return Err("transaction ID mismatch");
    }
    if ours.auth_digest.as_slice() != reference_auth.as_bytes()
        || !matches_hex(&ours.auth_digest, case.auth_digest)
    {
        return Err("authorization digest mismatch");
    }
    Ok(())
}

fn run() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let path = args.next().ok_or("expected a fixture source path")?;
    let (check_shielded, check_transparent) =
        match (args.next(), args.next(), args.next()) {
            (None, None, None) => (false, false),
            (Some(mode), None, None) if mode == "--shielded" => (true, false),
            (Some(mode), None, None) if mode == "--transparent-sighash" => (false, true),
            (Some(first), Some(second), None)
                if first == "--shielded" && second == "--transparent-sighash" =>
            {
                (true, true)
            }
            _ => return Err(
                "expected a fixture source path and optional --shielded and --transparent-sighash",
            ),
        };
    let source = read_fixture_source(Path::new(&path))?;
    let (_, zip244) = source
        .split_once("\npub mod zip_0244 {\n")
        .ok_or("ZIP 244 fixture module")?;
    let marker = "TestVector {\n                tx: vec![";
    if zip244.matches(marker).count() != 10 {
        return Err("ZIP 244 fixture count");
    }
    for case in &CASES {
        let source_case = zip244
            .split(marker)
            .nth(case.index + 1)
            .ok_or("ZIP 244 fixture index")?;
        compare_reference(&fixture_wire(source_case, case)?, case)?;
    }
    if check_shielded || check_transparent {
        shielded::compare_all(
            zip244.split(marker).skip(1),
            check_shielded,
            check_transparent,
        )?;
    }
    for case in &CASES {
        println!("{}", case.marker);
    }
    println!("ZIP244 oracle ok");
    if check_shielded {
        println!("ZIP244 shielded signature digests for 10 public vectors ok");
    }
    if check_transparent {
        println!("ZIP244 transparent signature digests for 30 published modes and 15 selected prevouts with 6 unmatched SINGLE rejections ok");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("ZIP244 oracle failed ({reason})");
            ExitCode::FAILURE
        }
    }
}
