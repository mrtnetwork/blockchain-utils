use bu_halo2::orchard_halo2::{
    bridge::{self, CIRCUIT_K, INSTANCE_BLOB_LEN, INSTANCE_LIMBS, PROOF_LEN},
    crypto_context::DefaultCryptoContext,
    field::PallasFp,
    orchard::circuit::{OrchardCircuit, OrchardProtocolVersion},
    plonk::key::KNOWN_REPR_INSECURE_PRE_NU6_2,
    proof::verifier::PlonkVerifier,
    rng::BlindRng,
};
use sha2::{Digest, Sha256};

const NATIVE_PROOF: &[u8; PROOF_LEN] = include_bytes!("../fixtures/native.proof");
const NATIVE_INSTANCE: &[u8; INSTANCE_BLOB_LEN] = include_bytes!("../fixtures/native.instance");
const BRIDGE_PROOF: &[u8; PROOF_LEN] = include_bytes!("../fixtures/bridge.proof");
const BRIDGE_INSTANCE: &[u8; INSTANCE_BLOB_LEN] = include_bytes!("../fixtures/bridge.instance");

fn require_sha256(bytes: &[u8], expected: &str) {
    assert_eq!(format!("{:x}", Sha256::digest(bytes)), expected);
}

fn require_flags(instance: &[u8; INSTANCE_BLOB_LEN], row9: u8) {
    for (row, value) in [(7, 1), (8, 1), (9, row9)] {
        let mut expected = [0; 32];
        expected[0] = value;
        assert_eq!(instance[row * 32..(row + 1) * 32], expected);
    }
}

#[test]
fn historical_archived_proof_verifies_natively() {
    require_sha256(
        NATIVE_PROOF,
        "3dc2c8336e1b5846b8a3fef3a611ae8e2eeca6426087b13acc8a1d0ef7855e34",
    );
    require_sha256(
        NATIVE_INSTANCE,
        "07d4a625a8319442621bfdc5da2193ae8604812e3c2b05f45648f4ea8e61597b",
    );
    require_flags(NATIVE_INSTANCE, 0);
    let column: Vec<PallasFp> = NATIVE_INSTANCE
        .chunks_exact(32)
        .map(|limb| PallasFp::from_le_array(limb.try_into().unwrap()).unwrap())
        .collect();
    assert_eq!(column.len(), INSTANCE_LIMBS);

    let verifier = PlonkVerifier::build(
        &DefaultCryptoContext,
        OrchardProtocolVersion::InsecureV1,
        CIRCUIT_K,
    )
    .unwrap();
    assert_eq!(
        verifier.vk.transcript_repr.to_le_bytes(),
        KNOWN_REPR_INSECURE_PRE_NU6_2
    );
    assert!(verifier.verify_sync(NATIVE_PROOF, &[vec![column]]).unwrap());
    println!("\nVerified historical Orchard archive through the native verifier with row 9 zero");
}

struct NoBlindingDraws;

impl BlindRng for NoBlindingDraws {
    fn next_pallas(&mut self) -> PallasFp {
        panic!("historical Orchard proving reached the blinding RNG");
    }
}

#[test]
fn test2_archived_proof_verifies_and_historical_proving_is_blocked() {
    require_sha256(
        BRIDGE_PROOF,
        "6b41b7fa7a80f7913bd190d2d7aa0884f8725214719c7eaf23b66442a2201a37",
    );
    require_sha256(
        BRIDGE_INSTANCE,
        "2a34d18a41214d1af2215287f8a2619195a67f8f50bb4f91ad4ca19ec267eebb",
    );
    assert_eq!(NATIVE_INSTANCE[..9 * 32], BRIDGE_INSTANCE[..9 * 32]);
    require_flags(BRIDGE_INSTANCE, 1);

    let version = bridge::parse_version(0).unwrap();
    assert_eq!(version, OrchardProtocolVersion::InsecureV1);
    let instances = bridge::parse_instances(BRIDGE_INSTANCE, version, false).unwrap();
    let [column] = instances.as_slice() else {
        panic!("expected one Orchard action");
    };
    assert_eq!(column.len(), INSTANCE_LIMBS);
    for (field, original) in column.iter().zip(BRIDGE_INSTANCE.chunks_exact(32)) {
        assert_eq!(field.to_le_bytes(), original);
    }

    let prover = bridge::build_prover(version).unwrap();
    let native = &prover.prover;
    assert_eq!(
        native.proving_key.vk.transcript_repr.to_le_bytes(),
        KNOWN_REPR_INSECURE_PRE_NU6_2
    );
    assert!(bridge::verify_proof(&prover, BRIDGE_PROOF, &instances).unwrap());
    println!("\nVerified historical Orchard test2 through the raw v0 bridge with row 9 one");

    let circuit = OrchardCircuit::default_config(version);
    let err = native
        .create_proof(&[circuit], &[vec![column.clone()]], &mut NoBlindingDraws)
        .expect_err("the historical key must reject proving");
    assert_eq!(err.operation(), "prover::create");
    assert_eq!(
        err.reason(),
        "historical Orchard version is verification-only"
    );
    println!("\nRejected historical Orchard proving before any RNG draw");
}
