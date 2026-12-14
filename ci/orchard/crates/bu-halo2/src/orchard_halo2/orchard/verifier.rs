//! Orchard batch verification wrapper.

#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

use crate::orchard_halo2::crypto_context::DefaultCryptoContext;
use crate::orchard_halo2::error::Halo2Result;
use crate::orchard_halo2::field::PallasFp;
use crate::orchard_halo2::orchard::circuit::OrchardProtocolVersion;
use crate::orchard_halo2::plonk::key::PlonkVerifyingKey;
use crate::orchard_halo2::poly::params::PolyParams;
use crate::orchard_halo2::proof::verifier::PlonkVerifier;

pub struct OrchardBatchVerifyProofInputs {
    pub proof_bytes: Vec<u8>,
    pub instances: Vec<Vec<Vec<PallasFp>>>,
}

pub struct DefaultOrchardVerifier {
    pub verifier: PlonkVerifier,
}

impl DefaultOrchardVerifier {
    pub fn build(
        context: &DefaultCryptoContext,
        version: OrchardProtocolVersion,
        k: u32,
    ) -> Halo2Result<Self> {
        Ok(Self {
            verifier: PlonkVerifier::build(context, version, k)?,
        })
    }

    pub fn with_keys(params: PolyParams, vk: PlonkVerifyingKey) -> Self {
        Self {
            verifier: PlonkVerifier::with_keys(params, vk),
        }
    }

    pub fn verify_orchard_proof(&self, args: &OrchardBatchVerifyProofInputs) -> Halo2Result<bool> {
        self.verifier
            .verify_sync(&args.proof_bytes, &args.instances)
    }

    #[cfg(feature = "alloc")]
    pub fn to_debug_string(&self) -> String {
        alloc::string::String::from("DefaultOrchardVerifier")
    }
}
