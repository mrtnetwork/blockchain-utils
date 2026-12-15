//! Job-local transport for synthetic Sapling Spend proving through compiled WASM.

use std::io::{Error, ErrorKind, Result};

use bu_core::ct::ct_zeroize;
use bu_zcash::sapling::{
    build_spend_witness, SaplingSpendBytes, SpendWitness, GROTH_PROOF_SIZE, MAX_AUTH_PATH,
    MAX_SPEND_VERIFY_INPUTS, SPEND_WITNESS_PACKED_LEN,
};

#[path = "process.rs"]
mod process;

const PARAMETERS_BYTES: usize = 47_958_396;
const FIELD_BYTES: usize = 32;
const RESULT_BYTES: usize = 4 + GROTH_PROOF_SIZE + MAX_SPEND_VERIFY_INPUTS * FIELD_BYTES;

fn check_payment_key(witness: &SpendWitness) -> Result<()> {
    let mut typed = SaplingSpendBytes {
        value: witness.value,
        randomness: witness.rcv,
        ak: witness.ak,
        nsk: witness.nsk,
        payment_address_diversify_hash: witness.g_d,
        commitment_randomness: witness.rcm,
        ar: witness.ar,
        auth_path: witness.auth_path.map(|(sibling, _)| sibling),
        auth_path_pos: witness.auth_path.map(|(_, right)| right),
        anchor: witness.anchor,
    };
    let rebuilt = build_spend_witness(&typed);
    ct_zeroize(&mut typed.randomness);
    ct_zeroize(&mut typed.nsk);
    ct_zeroize(&mut typed.commitment_randomness);
    ct_zeroize(&mut typed.ar);
    let mut rebuilt = rebuilt
        .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid Spend payment key inputs"))?;
    let matched = rebuilt.pk_d == witness.pk_d;
    ct_zeroize(&mut rebuilt.rcv);
    ct_zeroize(&mut rebuilt.nsk);
    ct_zeroize(&mut rebuilt.rcm);
    ct_zeroize(&mut rebuilt.ar);
    if !matched {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "WASM Spend payment key differs from the official fixture",
        ));
    }
    Ok(())
}

fn pack_witness(packed: &mut [u8; SPEND_WITNESS_PACKED_LEN], witness: &SpendWitness) {
    let (value, rest) = packed.split_at_mut(size_of::<u64>());
    value.copy_from_slice(&witness.value.to_le_bytes());
    let fields = [
        &witness.rcv,
        &witness.ak,
        &witness.nsk,
        &witness.g_d,
        &witness.rcm,
        &witness.ar,
    ];
    let (fixed_fields, rest) = rest.split_at_mut(fields.len() * FIELD_BYTES);
    for (field, value) in fixed_fields.chunks_exact_mut(FIELD_BYTES).zip(fields) {
        field.copy_from_slice(value);
    }
    let (siblings, rest) = rest.split_at_mut(MAX_AUTH_PATH * FIELD_BYTES);
    let (positions, anchor) = rest.split_at_mut(MAX_AUTH_PATH);
    for ((sibling, position), (expected_sibling, right)) in siblings
        .chunks_exact_mut(FIELD_BYTES)
        .zip(positions)
        .zip(&witness.auth_path)
    {
        sibling.copy_from_slice(expected_sibling);
        *position = u8::from(*right);
    }
    anchor.copy_from_slice(&witness.anchor);
}

type ProofResult = (
    [u8; GROTH_PROOF_SIZE],
    [[u8; FIELD_BYTES]; MAX_SPEND_VERIFY_INPUTS],
);

#[cfg(not(feature = "prepared-reuse"))]
pub(crate) fn prove(
    parameters: &[u8],
    witness: SpendWitness,
    fixture_seed: &[u8; 32],
) -> Result<ProofResult> {
    prove_with_owner::<1>(parameters, witness, fixture_seed).map(|[proof]| proof)
}

#[cfg(feature = "prepared-reuse")]
pub(crate) fn prove_repeated(
    parameters: &[u8],
    witness: SpendWitness,
    fixture_seed: &[u8; 32],
) -> Result<[ProofResult; 2]> {
    prove_with_owner::<2>(parameters, witness, fixture_seed)
}

fn prove_with_owner<const N: usize>(
    parameters: &[u8],
    mut witness: SpendWitness,
    fixture_seed: &[u8; 32],
) -> Result<[ProofResult; N]> {
    let mut packed = [0; SPEND_WITNESS_PACKED_LEN];
    let packed_result = check_payment_key(&witness).map(|()| pack_witness(&mut packed, &witness));
    ct_zeroize(&mut witness.rcv);
    ct_zeroize(&mut witness.nsk);
    ct_zeroize(&mut witness.rcm);
    ct_zeroize(&mut witness.ar);

    let mut seed = *fixture_seed;
    let received = packed_result.and_then(|()| {
        if parameters.len() != PARAMETERS_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "wrong Spend parameter length",
            ));
        }
        let mut command = process::node_command("prove-spend.cjs")?;
        if N == 2 {
            command.arg("--reuse");
        }
        process::exchange(
            &mut command,
            &[b"SAPS\x01", parameters, &seed, &packed],
            N * RESULT_BYTES,
            "Spend prover",
        )
    });
    ct_zeroize(&mut seed);
    ct_zeroize(&mut packed);

    let received = received?;
    if received.len() != N * RESULT_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "wrong WASM Spend result width",
        ));
    }
    let mut results = [(
        [0; GROTH_PROOF_SIZE],
        [[0; FIELD_BYTES]; MAX_SPEND_VERIFY_INPUTS],
    ); N];
    for (frame, result) in received.chunks_exact(RESULT_BYTES).zip(&mut results) {
        *result = read_result(frame)?;
    }
    Ok(results)
}

fn read_result(frame: &[u8]) -> Result<ProofResult> {
    if frame[..4] != (GROTH_PROOF_SIZE as u32).to_le_bytes() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "wrong WASM Spend proof frame",
        ));
    }
    let (proof, inputs) = frame[4..].split_at(GROTH_PROOF_SIZE);
    let proof = proof.try_into().expect("fixed proof width");
    let inputs = inputs
        .as_chunks::<FIELD_BYTES>()
        .0
        .try_into()
        .expect("fixed public input width");
    Ok((proof, inputs))
}
