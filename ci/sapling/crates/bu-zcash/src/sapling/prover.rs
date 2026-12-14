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
    use bu_groth16::groth16::prove_bls_with_randomness;
    use crate::sapling::circuit_output::synthesize_output;
    let (r1cs, assignment) = synthesize_output(witness);
    if !r1cs.is_satisfied(&assignment) {
        return Err(Groth16Error::VerificationFailed);
    }
    let pk = params.into_proving_key();
    if pk.a_query.is_empty()
        || pk.l_query.len() != r1cs.num_variables.saturating_sub(1 + r1cs.num_public)
    {
        return Err(Groth16Error::InputLength);
    }
    let public: alloc::vec::Vec<Scalar> = assignment[1..1 + r1cs.num_public].to_vec();
    let proof = prove_bls_with_randomness(&pk, &r1cs, &assignment, r, s)?;
    verify(&pk.vk, &public, &proof)?;
    Ok((proof, public))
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
    use bu_groth16::groth16::prove_bls_with_randomness;
    use crate::sapling::circuit_spend::synthesize_spend_depth;
    let (r1cs, assignment) = synthesize_spend_depth(witness, depth);
    if !r1cs.is_satisfied(&assignment) {
        return Err(Groth16Error::VerificationFailed);
    }
    let pk = params.into_proving_key();
    if pk.a_query.is_empty()
        || pk.l_query.len() != r1cs.num_variables.saturating_sub(1 + r1cs.num_public)
    {
        return Err(Groth16Error::InputLength);
    }
    let public: alloc::vec::Vec<Scalar> = assignment[1..1 + r1cs.num_public].to_vec();
    let proof = prove_bls_with_randomness(&pk, &r1cs, &assignment, r, s)?;
    verify(&pk.vk, &public, &proof)?;
    Ok((proof, public))
}
