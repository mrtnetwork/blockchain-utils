//! One depth-32 Spend ceremony proof through the existing native C ABI.

use std::ptr::{null_mut, NonNull};

use anyhow::{anyhow, ensure, Context, Result};
use bu_core::ct::ct_zeroize;
use bu_zcash::sapling::{
    build_spend_witness, SaplingSpendBytes, SpendWitness, MAX_AUTH_PATH, SPEND_WITNESS_PACKED_LEN,
};

use super::rng::{bu_rng_is_seeded, bu_rng_seed, BU_RNG_OK};
use super::sapling::{bu_sapling_set_spend_params, prove::bu_sapling_prove, BU_SAPLING_OK};
use super::{status, Handle, FIELD_BYTES, GROTH_PROOF_SIZE, MAX_SPEND_VERIFY_INPUTS, SPEND};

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
    // Check the actual typed derivation without decoding a second packed packet.
    let rebuilt = build_spend_witness(&typed);
    ct_zeroize(&mut typed.randomness);
    ct_zeroize(&mut typed.nsk);
    ct_zeroize(&mut typed.commitment_randomness);
    ct_zeroize(&mut typed.ar);
    let mut rebuilt = rebuilt.map_err(|error| anyhow!("native Spend payment key: {error:?}"))?;
    let matched = rebuilt.pk_d == witness.pk_d;
    ct_zeroize(&mut rebuilt.rcv);
    ct_zeroize(&mut rebuilt.nsk);
    ct_zeroize(&mut rebuilt.rcm);
    ct_zeroize(&mut rebuilt.ar);
    ensure!(
        matched,
        "native Spend payment key differs from the official fixture"
    );
    Ok(())
}

pub fn prove_spend(
    authenticated_parameters: &[u8],
    witness: &SpendWitness,
    fixture_seed: &[u8; 32],
) -> Result<(
    [u8; GROTH_PROOF_SIZE],
    [[u8; FIELD_BYTES]; MAX_SPEND_VERIFY_INPUTS],
)> {
    check_payment_key(witness)?;

    let mut raw = null_mut();
    // This is the same authenticated parameter buffer as the typed runner.
    status(
        unsafe {
            bu_sapling_set_spend_params(
                authenticated_parameters.as_ptr(),
                authenticated_parameters.len(),
                &mut raw,
            )
        },
        BU_SAPLING_OK,
        "load authenticated Spend parameters",
    )?;
    let handle = Handle(NonNull::new(raw).context("Spend setter returned a null handle")?);

    ensure!(
        bu_rng_is_seeded() == 0,
        "Spend proof requires a fresh fixture RNG"
    );
    status(
        unsafe { bu_rng_seed(fixture_seed.as_ptr(), fixture_seed.len()) },
        BU_RNG_OK,
        "seed the Spend fixture RNG",
    )?;

    let mut packed = [0u8; SPEND_WITNESS_PACKED_LEN];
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

    let mut proof = [0u8; GROTH_PROOF_SIZE];
    let mut proof_len = proof.len();
    let mut public = [[0u8; FIELD_BYTES]; MAX_SPEND_VERIFY_INPUTS];
    let flattened = public.as_flattened_mut();
    let mut inputs_len = flattened.len();
    // All buffers are fully allocated, nonempty, and disjoint for this single call.
    let code = unsafe {
        bu_sapling_prove(
            handle.0.as_ptr(),
            SPEND,
            packed.as_ptr(),
            packed.len(),
            proof.as_mut_ptr(),
            &mut proof_len,
            flattened.as_mut_ptr(),
            &mut inputs_len,
        )
    };
    ct_zeroize(&mut packed);
    status(code, BU_SAPLING_OK, "prove Spend using the native C ABI")?;
    ensure!(
        proof_len == proof.len() && inputs_len == flattened.len(),
        "Spend prove returned unexpected proof or public input width"
    );
    Ok((proof, public))
}
