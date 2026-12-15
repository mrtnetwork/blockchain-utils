use anyhow::{anyhow, ensure, Context, Result};
use bu_core::hash::sha256;

use super::{
    authenticated_params, check_keys, fixture_with_pins, pinned_bytes, pinned_field, prove_upgrade,
    verify_package, CreditsRecordVersion, FixturePins, Process, N,
};

// Public pins from the matching snarkVM 4.12.0 V1 fixture and replay.
const MAIN_PUBLIC: [&str; 14] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "a11fb0533741d4a11d11a07e3a376052b0cc10830f85a93a26f4d69b919c3409",
    "d15a3ee6685ed3f6239b5607a4e89fe92fee5a4dccabddfb0bd3ac626d588403",
    "60f1f6b520f4d1336b9dea2df7e3790c0e23901ab561dddd2bf6a430d7fcb609",
    "f6ea58f449ea52d1477d42981921525b65d477ba49dbb06c1c9e1ad1310a330e",
    "99f5ec74015f621be167c17964b5dd49be6d61aec50da548c0a6648fde113306",
    "681ad2ee6fc6f8d69ea4c81aee76e9786b582307dea3d38fc293593e5725350e",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "f837f27b2255aa7ec934bc0aae7c37e806fa037599c0e148ec79023df6080811",
    "4f286ac16c53911ab0c594b5e2fac8f4f2e2798a32bfa58b536e1da9f8418a08",
    "ef8130bf833f0c0c9535307111c8437c0c70bc83afee2add72f2a96ff3696f00",
    "707385d0d49e98e4b7f77e09a8f8187ad79b4d28263d12a45dd72666fdb51003",
    "0d01e4e3d63a756a0ff93ed1a0c709e8d1d72a9b5120aa3d2d8e099ffc68fe06",
    "504478e0103d32949691d586d3a77f7595b36696007df608f41ff7b4c5e66502",
];
const INCLUSION_PUBLIC: [&str; 6] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "33913656044100f5883931b58ec5257ea5f064da50b32b9b8634ef830ec33503",
    "ba314db260a504bc7ecd5b1364bbe430dfe2769b3b159fec0c8b20041adf1508",
    "99f5ec74015f621be167c17964b5dd49be6d61aec50da548c0a6648fde113306",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "f1e38f0000000000000000000000000000000000000000000000000000000000",
];
const PINS: FixturePins = FixturePins {
    record_version: CreditsRecordVersion::V1,
    request_seed: 112,
    consumed_commitment: "b19b4c199804db710c1b4b8805220eaafba9f40631fd42bde3f6c6fc117d7700",
    transition_id: "876904ce9337aa7722d6a253cd499b8bbd431d76ebe9156d09d8f7e355715a08",
    execution_id: "f70f844c80fed3e2fe83337de4bdab37f7576f07dc0c99b052c8d0343e495304",
    main_public: &MAIN_PUBLIC,
    inclusion_public: &INCLUSION_PUBLIC,
};

const REQUEST_NONCE_SHA256: &str =
    "6cf54a79c92d99d22f111274ff790dc67ecdc141b54a0eccb1c0efb4e97707fa";
const TRANSITION_SHA256: &str = "3f384d2bdd4a776bc9983039bfaca3aaf4d203e5009dc6294ad4a65e87003412";
const EXECUTION_SHA256: &str = "11931885edc84bf03e2988bdfd1885cd19d0603ae4b199292973b00c2d9777ed";
const TRANSACTION_SHA256: &str = "fc4352460829c68135625ee104b982c7f2a7da5e1b0c49c85ae5f9718d191faf";

fn require_digest(bytes: &[u8], expected: &str, label: &str) -> Result<()> {
    let digest = sha256(bytes).map_err(|_| anyhow!("hash V1 fixture {label}"))?;
    ensure!(digest == pinned_bytes(expected)?, "pinned V1 {label}");
    Ok(())
}

pub(crate) fn run() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let (prepared, unproved, unproved_transaction, ()) =
        fixture_with_pins(&process, &PINS, |inputs| {
            let mut nonce = [0; 32];
            inputs.request_nonce.to_bytes_le(&mut nonce);
            require_digest(&nonce, REQUEST_NONCE_SHA256, "request nonce")
        })?;
    require_digest(prepared.main_wire(), TRANSITION_SHA256, "transition")?;
    require_digest(
        prepared.execution_wire(),
        EXECUTION_SHA256,
        "unproved execution",
    )?;
    let unproved_wire = prepared
        .transaction_wire()
        .map_err(|err| anyhow!("encode unproved V1-input upgrade: {err:?}"))?;
    require_digest(&unproved_wire, TRANSACTION_SHA256, "unproved transaction")?;
    println!("UPGRADE_V1_ORACLE pinned V1 record and unproved wires matched");

    let keys = check_keys(&process, unproved.peek()?)?;
    let params = authenticated_params(&prepared, &keys.upgrade, &keys.inclusion)?;
    println!("UPGRADE_V1_ORACLE verifier artifacts and SRS authenticated");

    let entropy: [u8; 32] = rand::random();
    ensure!(entropy != [0; 32]);
    let proved = prove_upgrade(prepared, &params, &keys.keys, &entropy)
        .map_err(|err| anyhow!("prove V1-input upgrade: {err:?}"))?;
    let transaction_wire = proved
        .transaction_wire()
        .map_err(|err| anyhow!("encode proved V1-input upgrade: {err:?}"))?;
    verify_package(
        &process,
        &unproved,
        &unproved_transaction,
        proved.execution_wire(),
        &transaction_wire,
    )?;
    let expected_id = pinned_field(PINS.execution_id)?;
    ensure!(proved.execution_id().ct_eq(&expected_id) == 1);
    ensure!(proved.transaction_id().ct_eq(&expected_id) == 1);
    println!("UPGRADE_V1_ORACLE V1-input upgrade proof and fee-absent transaction verified");
    Ok(())
}
