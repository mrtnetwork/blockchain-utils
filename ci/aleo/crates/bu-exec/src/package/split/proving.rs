//! Proof generation for a pinned Mainnet sole split.

use alloc::vec::Vec;

use bu_varuna::aleo::api::AleoParams;

use super::super::{
    inclusion::RECORD_SPEND_BATCH_SIZES,
    ledger::execute_transaction_wire,
    proving::{
        inclusion::{
            prepare_record_spend_execution, required_execution_g1_powers, RecordSpendExecutionKeys,
        },
        proof_seed, VerifierPin,
    },
};
use super::{ExecError, Fr, PreparedSplitPackage};

const EXECUTION_DOMAIN: &[u8] = b"bu/aleo/executeSplit/split/v1";

// snarkvm-parameters 4.12.0 Mainnet split verifier, including wrapper version.
const SPLIT_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0x6c, 0x9d, 0x79, 0xbb, 0xf6, 0xea, 0xbd, 0x59, 0x56, 0xfb, 0xe2, 0xdb, 0x23, 0x19, 0x0b,
        0x7c, 0xc6, 0xa1, 0x8b, 0xa9, 0x81, 0xa9, 0x6a, 0x8b, 0xc0, 0x04, 0xd1, 0x22, 0x28, 0x4c,
        0x5f, 0x8c,
    ],
    circuit_id: [
        0x2f, 0xd5, 0xa8, 0x55, 0x75, 0x73, 0xe2, 0x73, 0xac, 0xf9, 0x32, 0x23, 0xd9, 0xad, 0xec,
        0x9e, 0x86, 0x97, 0x94, 0x5c, 0xfd, 0x35, 0xd3, 0xf0, 0xd0, 0x62, 0x50, 0x45, 0x72, 0x3d,
        0xd1, 0xcb,
    ],
};

/// Approved verifier metadata for the split and its V1 inclusion.
pub struct MainnetSplitProofKeys(RecordSpendExecutionKeys);

impl MainnetSplitProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts for the split and V1 inclusion.
    pub fn from_verifier_bytes(split: &[u8], inclusion_v1: &[u8]) -> Result<Self, ExecError> {
        RecordSpendExecutionKeys::from_verifier_bytes(split, inclusion_v1, &SPLIT_PIN).map(Self)
    }
}

/// Canonical proof-bearing Mainnet sole-split transaction.
pub struct ProvedSplitPackage {
    execution_id: Fr,
    execution_wire: Vec<u8>,
}

impl ProvedSplitPackage {
    pub fn execution_id(&self) -> Fr {
        self.execution_id
    }

    /// The transaction ID equals the execution ID for the sole split.
    pub fn transaction_id(&self) -> Fr {
        self.execution_id
    }

    pub fn execution_wire(&self) -> &[u8] {
        &self.execution_wire
    }

    /// Serialize the proved Execute transaction without a separate fee.
    pub fn transaction_wire(&self) -> Result<Vec<u8>, ExecError> {
        execute_transaction_wire(&self.execution_id, &self.execution_wire, None)
    }
}

impl PreparedSplitPackage {
    /// Minimum unshifted G1 capacity. Supply shifted and gamma powers
    /// separately using the trusted parameter loader.
    pub fn required_prover_g1_powers(&self) -> Result<usize, ExecError> {
        required_execution_g1_powers(&self.main)
    }
}

/// Prove the sole split and its V1 inclusion together in Hiding Varuna V3.
///
/// Supply authenticated Mainnet parameters and fresh, secret, nonzero root
/// entropy. The function consumes the prepared witnesses inside Rust.
pub fn prove_split(
    package: PreparedSplitPackage,
    params: &AleoParams,
    keys: &MainnetSplitProofKeys,
    root_entropy: &[u8; 32],
) -> Result<ProvedSplitPackage, ExecError> {
    let seed = proof_seed(
        params.version,
        root_entropy,
        EXECUTION_DOMAIN,
        &package.main.tcm,
    )?;
    if params.powers_g1.len() < package.required_prover_g1_powers()? {
        return Err(ExecError::InvalidLength);
    }
    let execution = prepare_record_spend_execution(
        package.main.circuit,
        [package.inclusion],
        params,
        &keys.0,
        RECORD_SPEND_BATCH_SIZES,
    )?;
    Ok(ProvedSplitPackage {
        execution_id: package.execution_id,
        execution_wire: execution.prove(package.execution_wire, seed)?,
    })
}
