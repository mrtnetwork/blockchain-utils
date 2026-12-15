//! Sapling Output proving and verification with loaded ceremony parameters.

use bu_curves::curve::bls::Scalar;
#[cfg(feature = "published-sapling-loader")]
use bu_groth16::groth16::BellmanVerifyingKey;
use bu_groth16::groth16::{
    verify, Groth16Error, Groth16Result, VerifyingKey, ZcashParameters, ZcashProofBytes,
};
use crate::sapling::spend::{pack_output_public_inputs, OutputPublicInputs, OUTPUT_NUM_PUBLIC};

pub fn load_parameters(bytes: &[u8], checked: bool) -> Groth16Result<ZcashParameters> {
    ZcashParameters::decode(bytes, checked)
}

#[cfg(feature = "published-sapling-loader")]
pub fn load_verifying_key(bytes: &[u8], checked: bool) -> Groth16Result<VerifyingKey> {
    let (bvk, _) = BellmanVerifyingKey::decode(bytes, checked)?;
    Ok(bvk.to_verifying_key())
}

pub fn verify_output(
    vk: &VerifyingKey,
    proof_bytes: &[u8],
    public: &OutputPublicInputs,
) -> Groth16Result<()> {
    if vk.ic.len() != OUTPUT_NUM_PUBLIC + 1 {
        return Err(Groth16Error::InputLength);
    }
    let proof = ZcashProofBytes::decode(proof_bytes)?;
    let inputs = pack_output_public_inputs(public);
    verify(vk, &inputs, &proof)
}

/// Ceremony Output prove with explicit Groth16 randomness `(r, s)`.
/// Draw fresh uniform blinders for every production proof.
#[cfg(feature = "groth16-prover")]
pub fn prove_output_under_ceremony_params_with_randomness(
    params: ZcashParameters,
    witness: &crate::sapling::spend::OutputWitness,
    r: &Scalar,
    s: &Scalar,
) -> Groth16Result<(bu_groth16::groth16::Proof, alloc::vec::Vec<Scalar>)> {
    let circuit = super::circuit_output::synthesize_output(witness);
    prove_under_ceremony(circuit, || params.into_proving_key(), r, s)
}

pub fn verify_with_scalars(
    vk: &VerifyingKey,
    proof_bytes: &[u8],
    public: &[Scalar],
) -> Groth16Result<()> {
    if vk.ic.len() != public.len() + 1 {
        return Err(Groth16Error::InputLength);
    }
    let proof = ZcashProofBytes::decode(proof_bytes)?;
    verify(vk, public, &proof)
}

/// Ceremony Spend prove with explicit `(r, s)`.
/// Draw fresh uniform blinders for every production proof.
#[cfg(feature = "groth16-prover")]
pub fn prove_spend_under_ceremony_params_with_randomness(
    params: ZcashParameters,
    witness: &crate::sapling::spend::SpendWitness,
    depth: usize,
    r: &Scalar,
    s: &Scalar,
) -> Groth16Result<(bu_groth16::groth16::Proof, alloc::vec::Vec<Scalar>)> {
    let circuit = super::circuit_spend::synthesize_spend_depth(witness, depth);
    prove_under_ceremony(circuit, || params.into_proving_key(), r, s)
}

#[cfg(feature = "groth16-prover")]
pub(super) fn prove_output_with_proving_key_and_randomness(
    key: &bu_groth16::groth16::ProvingKeyBls,
    witness: &crate::sapling::spend::OutputWitness,
    r: &Scalar,
    s: &Scalar,
) -> Groth16Result<(bu_groth16::groth16::Proof, alloc::vec::Vec<Scalar>)> {
    let circuit = super::circuit_output::synthesize_output(witness);
    prove_under_ceremony(circuit, || key, r, s)
}

#[cfg(feature = "groth16-prover")]
pub(super) fn prove_spend_with_proving_key_and_randomness(
    key: &bu_groth16::groth16::ProvingKeyBls,
    witness: &crate::sapling::spend::SpendWitness,
    depth: usize,
    r: &Scalar,
    s: &Scalar,
) -> Groth16Result<(bu_groth16::groth16::Proof, alloc::vec::Vec<Scalar>)> {
    let circuit = super::circuit_spend::synthesize_spend_depth(witness, depth);
    prove_under_ceremony(circuit, || key, r, s)
}

#[cfg(feature = "groth16-prover")]
fn prove_under_ceremony<K: core::borrow::Borrow<bu_groth16::groth16::ProvingKeyBls>>(
    (r1cs, assignment): (bu_groth16::groth16::R1csBls, alloc::vec::Vec<Scalar>),
    proving_key: impl FnOnce() -> K,
    r: &Scalar,
    s: &Scalar,
) -> Groth16Result<(bu_groth16::groth16::Proof, alloc::vec::Vec<Scalar>)> {
    use bu_groth16::groth16::prove_bls_with_randomness;

    if !r1cs.is_satisfied(&assignment) {
        return Err(Groth16Error::VerificationFailed);
    }
    // The value-taking APIs convert their parameters only after synthesis
    // and satisfaction. Prepared handles supply a borrow at the same point.
    let key = proving_key();
    let pk = key.borrow();
    if pk.a_query.is_empty()
        || pk.l_query.len() != r1cs.num_variables.saturating_sub(1 + r1cs.num_public)
    {
        return Err(Groth16Error::InputLength);
    }
    let public: alloc::vec::Vec<Scalar> = assignment[1..1 + r1cs.num_public].to_vec();
    let proof = prove_bls_with_randomness(pk, &r1cs, &assignment, r, s)?;
    verify(&pk.vk, &public, &proof)?;
    Ok((proof, public))
}
