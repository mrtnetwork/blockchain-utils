//! Synthetic Output ceremony proving through the existing native C ABI.

use std::ptr::{null_mut, NonNull};

use anyhow::{ensure, Context, Result};
use bu_core::ct::ct_zeroize;
use bu_zcash::sapling::{OutputWitness, OUTPUT_WITNESS_PACKED_LEN};

#[cfg(feature = "published-setter")]
use super::{check_proof, Setter, SPEND, SPEND_BYTES};

use super::rng::{bu_rng_is_seeded, bu_rng_seed, BU_RNG_OK};
use super::sapling::{bu_sapling_set_output_params, prove::bu_sapling_prove, BU_SAPLING_OK};
use super::{status, Handle, FIELD_BYTES, GROTH_PROOF_SIZE, MAX_OUTPUT_VERIFY_INPUTS, OUTPUT};

type ProofResult = (
    [u8; GROTH_PROOF_SIZE],
    [[u8; FIELD_BYTES]; MAX_OUTPUT_VERIFY_INPUTS],
);

pub fn prove_output(
    authenticated_parameters: &[u8],
    witness: &OutputWitness,
    fixture_seed: &[u8; 32],
) -> Result<ProofResult> {
    let mut raw = null_mut();
    // This is the same authenticated parameter buffer as the typed runner.
    status(
        unsafe {
            bu_sapling_set_output_params(
                authenticated_parameters.as_ptr(),
                authenticated_parameters.len(),
                &mut raw,
            )
        },
        BU_SAPLING_OK,
        "load authenticated Output parameters",
    )?;
    let handle = Handle(NonNull::new(raw).context("Output setter returned a null handle")?);

    seed(fixture_seed)?;
    prove_with_owner(&handle, witness)
}

#[cfg(feature = "published-setter")]
pub fn prove_output_repeated(
    authenticated_parameters: &[u8],
    witness: &OutputWitness,
    fixture_seed: &[u8; 32],
) -> Result<[ProofResult; 2]> {
    let handle = Handle::load(authenticated_parameters, &Setter::Published(OUTPUT))?;
    seed(fixture_seed)?;
    let mut results = [(
        [0; GROTH_PROOF_SIZE],
        [[0; FIELD_BYTES]; MAX_OUTPUT_VERIFY_INPUTS],
    ); 2];
    for (proof, public) in &mut results {
        (*proof, *public) = prove_with_owner(&handle, witness)?;
        check_proof(&handle, OUTPUT, SPEND, SPEND_BYTES, proof, public)?;
    }
    // Handle's Drop calls the matching C free once, after both proofs and checks.
    Ok(results)
}

fn seed(fixture_seed: &[u8; 32]) -> Result<()> {
    ensure!(
        bu_rng_is_seeded() == 0,
        "Output proof requires a fresh fixture RNG"
    );
    status(
        unsafe { bu_rng_seed(fixture_seed.as_ptr(), fixture_seed.len()) },
        BU_RNG_OK,
        "seed the Output fixture RNG",
    )
}

fn prove_with_owner(handle: &Handle, witness: &OutputWitness) -> Result<ProofResult> {
    let mut packed = [0u8; OUTPUT_WITNESS_PACKED_LEN];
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

    let mut proof = [0u8; GROTH_PROOF_SIZE];
    let mut proof_len = proof.len();
    let mut public = [[0u8; FIELD_BYTES]; MAX_OUTPUT_VERIFY_INPUTS];
    let flattened = public.as_flattened_mut();
    let mut inputs_len = flattened.len();
    // All buffers are fully allocated, nonempty, and disjoint for this single call.
    let code = unsafe {
        bu_sapling_prove(
            handle.0.as_ptr(),
            OUTPUT,
            packed.as_ptr(),
            packed.len(),
            proof.as_mut_ptr(),
            &mut proof_len,
            flattened.as_mut_ptr(),
            &mut inputs_len,
        )
    };
    ct_zeroize(&mut packed);
    status(code, BU_SAPLING_OK, "prove Output using the native C ABI")?;
    ensure!(
        proof_len == proof.len() && inputs_len == flattened.len(),
        "Output prove returned unexpected proof or public input width"
    );
    Ok((proof, public))
}
