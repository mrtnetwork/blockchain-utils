//! Implements orchard prover and verifier logic.
//! Thin batch wrappers over `PlonkProver` / `PlonkVerifier`.

#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

use crate::orchard_halo2::crypto_context::DefaultCryptoContext;
use crate::orchard_halo2::error::Halo2Result;
use crate::orchard_halo2::field::PallasFp;
use crate::orchard_halo2::orchard::circuit::{
    OrchardCircuit, OrchardCircuitConfig, OrchardProtocolVersion,
};
use crate::orchard_halo2::plonk::key::{PlonkProvingKey, PlonkVerifyingKey};
use crate::orchard_halo2::poly::params::PolyParams;
use crate::orchard_halo2::proof::prover::PlonkProver;
use crate::orchard_halo2::proof::verifier::PlonkVerifier;

pub struct DefaultOrchardProver {
    pub prover: PlonkProver,
}

impl DefaultOrchardProver {
    pub fn build(
        context: &DefaultCryptoContext,
        version: OrchardProtocolVersion,
        k: u32,
    ) -> Halo2Result<Self> {
        Ok(Self {
            prover: PlonkProver::build(context, version, k)?,
        })
    }

    pub fn with_keys(
        params: PolyParams,
        pk: PlonkProvingKey,
        config: OrchardCircuitConfig,
        context: DefaultCryptoContext,
    ) -> Self {
        Self {
            prover: PlonkProver::with_keys(params, pk, config, context),
        }
    }

    pub fn to_verifier(&self) -> DefaultOrchardVerifier {
        DefaultOrchardVerifier {
            verifier: PlonkVerifier::with_keys(
                self.prover.params.clone(),
                self.prover.proving_key.vk.clone(),
            ),
        }
    }

    #[cfg(feature = "alloc")]
    pub fn to_debug_string(&self) -> String {
        alloc::string::String::from("DefaultOrchardProver")
    }
}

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
