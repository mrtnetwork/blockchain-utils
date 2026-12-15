//! Verification-only owner projected from the product Sapling connector.

use bu_groth16::groth16::{Groth16Error, Groth16Result, VerifyingKey};
use bu_zcash::sapling::{
    parse_input_scalars, verify_with_scalars, GROTH_PROOF_SIZE, KIND_OUTPUT, KIND_SPEND,
    MAX_OUTPUT_VERIFY_INPUTS, MAX_SPEND_VERIFY_INPUTS,
};
use sapling_streaming_vk::{load_published_verifying_key, SaplingParameterKind};

pub(super) fn kind_from_wire(kind: u32) -> Option<SaplingParameterKind> {
    match kind {
        k if k == u32::from(KIND_SPEND) => Some(SaplingParameterKind::Spend),
        k if k == u32::from(KIND_OUTPUT) => Some(SaplingParameterKind::Output),
        _ => None,
    }
}

pub(super) struct PublishedSaplingVerifyingKey {
    kind: SaplingParameterKind,
    key: VerifyingKey,
}

impl PublishedSaplingVerifyingKey {
    pub(super) fn load(params: &[u8], kind: SaplingParameterKind) -> Groth16Result<Self> {
        let key = load_published_verifying_key(params, kind)?;
        Ok(Self { kind, key })
    }

    pub(super) fn inputs_len(&self) -> usize {
        let count = match self.kind {
            SaplingParameterKind::Spend => MAX_SPEND_VERIFY_INPUTS,
            SaplingParameterKind::Output => MAX_OUTPUT_VERIFY_INPUTS,
        };
        count * 32
    }

    pub(super) fn verify(
        &self,
        proof: &[u8; GROTH_PROOF_SIZE],
        inputs: &[u8],
    ) -> Groth16Result<bool> {
        if inputs.len() != self.inputs_len() {
            return Err(Groth16Error::InvalidLength);
        }
        match self.kind {
            SaplingParameterKind::Spend => {
                verify_positional::<MAX_SPEND_VERIFY_INPUTS>(&self.key, proof, inputs)
            }
            SaplingParameterKind::Output => {
                verify_positional::<MAX_OUTPUT_VERIFY_INPUTS>(&self.key, proof, inputs)
            }
        }
    }
}

fn verify_positional<const N: usize>(
    key: &VerifyingKey,
    proof: &[u8; GROTH_PROOF_SIZE],
    inputs: &[u8],
) -> Groth16Result<bool> {
    let mut limbs = [[0; 32]; N];
    for (limb, bytes) in limbs.iter_mut().zip(inputs.chunks_exact(32)) {
        limb.copy_from_slice(bytes);
    }
    let scalars = parse_input_scalars(&limbs)?;
    Ok(verify_with_scalars(key, proof, &scalars).is_ok())
}
