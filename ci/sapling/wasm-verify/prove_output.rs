//! Job-local transport for synthetic Sapling Output proving through compiled WASM.

use std::io::{Error, ErrorKind, Result};

use bu_core::ct::ct_zeroize;
use bu_zcash::sapling::{OutputWitness, GROTH_PROOF_SIZE, MAX_OUTPUT_VERIFY_INPUTS};

#[path = "process.rs"]
mod process;

const PARAMETERS_BYTES: usize = 3_592_860;
const FIELD_BYTES: usize = 32;
const WITNESS_BYTES: usize = 8 + 5 * FIELD_BYTES;
const RESULT_BYTES: usize = 4 + GROTH_PROOF_SIZE + MAX_OUTPUT_VERIFY_INPUTS * FIELD_BYTES;

type ProofResult = (
    [u8; GROTH_PROOF_SIZE],
    [[u8; FIELD_BYTES]; MAX_OUTPUT_VERIFY_INPUTS],
);

#[cfg(not(feature = "prepared-reuse"))]
pub(crate) fn prove(
    parameters: &[u8],
    witness: OutputWitness,
    fixture_seed: &[u8; 32],
) -> Result<ProofResult> {
    prove_with_owner::<1>(parameters, witness, fixture_seed).map(|[proof]| proof)
}

#[cfg(feature = "prepared-reuse")]
pub(crate) fn prove_repeated(
    parameters: &[u8],
    witness: OutputWitness,
    fixture_seed: &[u8; 32],
) -> Result<[ProofResult; 2]> {
    prove_with_owner::<2>(parameters, witness, fixture_seed)
}

fn prove_with_owner<const N: usize>(
    parameters: &[u8],
    mut witness: OutputWitness,
    fixture_seed: &[u8; 32],
) -> Result<[ProofResult; N]> {
    let mut packed = [0; WITNESS_BYTES];
    packed[..8].copy_from_slice(&witness.value.to_le_bytes());
    for (field, value) in packed[8..].chunks_exact_mut(FIELD_BYTES).zip([
        &witness.rcv,
        &witness.g_d,
        &witness.pk_d,
        &witness.rcm,
        &witness.esk,
    ]) {
        field.copy_from_slice(value);
    }
    ct_zeroize(&mut witness.rcv);
    ct_zeroize(&mut witness.rcm);
    ct_zeroize(&mut witness.esk);
    let mut seed = *fixture_seed;
    let received = (|| {
        if parameters.len() != PARAMETERS_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "wrong Output parameter length",
            ));
        }
        let mut command = process::node_command("prove-output.cjs")?;
        if N == 2 {
            command.arg("--reuse");
        }
        process::exchange(
            &mut command,
            &[b"SAPO\x01", parameters, &seed, &packed],
            N * RESULT_BYTES,
            "Output prover",
        )
    })();
    ct_zeroize(&mut seed);
    ct_zeroize(&mut packed);

    let received = received?;
    if received.len() != N * RESULT_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "wrong WASM Output result width",
        ));
    }
    let mut results = [(
        [0; GROTH_PROOF_SIZE],
        [[0; FIELD_BYTES]; MAX_OUTPUT_VERIFY_INPUTS],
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
            "wrong WASM Output proof frame",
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
