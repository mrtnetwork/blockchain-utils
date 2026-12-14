//! Canonical native verification delegates.

use bu_curves::curve::bls::Scalar;
use bu_groth16::groth16::{Groth16Error, Groth16Result, ZcashParameters};

use super::prover::verify_with_scalars;

pub const MAX_SPEND_VERIFY_INPUTS: usize = 7;
pub const MAX_OUTPUT_VERIFY_INPUTS: usize = 5;
pub const GROTH_PROOF_SIZE: usize = 192;
pub const KIND_SPEND: u8 = 0;
pub const KIND_OUTPUT: u8 = 1;

/// Parse LE limbs to canonical scalars (strict: rejects non-canonical).
pub fn parse_input_scalars<const N: usize>(limbs: &[[u8; 32]; N]) -> Groth16Result<[Scalar; N]> {
    let zero = Scalar::from_bytes_le(&[0u8; 32]).map_err(|_| Groth16Error::InvalidScalar)?;
    let mut out = [zero; N];
    for (i, limb) in limbs.iter().enumerate() {
        out[i] = Scalar::from_bytes_le(limb).map_err(|_| Groth16Error::InvalidScalar)?;
    }
    Ok(out)
}

/// Verify Spend proof + 7 positional inputs under loaded params' VK.
pub fn verify_spend_with_params(
    params: &ZcashParameters,
    proof: &[u8; GROTH_PROOF_SIZE],
    inputs: &[Scalar; MAX_SPEND_VERIFY_INPUTS],
) -> Groth16Result<()> {
    verify_with_scalars(&params.verifying_key(), proof, inputs)
}

/// Verify Output proof + 5 positional inputs under loaded params' VK.
pub fn verify_output_with_params(
    params: &ZcashParameters,
    proof: &[u8; GROTH_PROOF_SIZE],
    inputs: &[Scalar; MAX_OUTPUT_VERIFY_INPUTS],
) -> Groth16Result<()> {
    verify_with_scalars(&params.verifying_key(), proof, inputs)
}
