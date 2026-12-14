//! Proof generation for the pinned Mainnet public-to-private package.

use alloc::vec::Vec;
use bu_varuna::aleo::api::AleoParams;

use super::super::proving::{
    proof_seeds, prove_execution_wire, prove_fee_wire, single_execution_public_fee_capacity,
    ProofDomains, ProvedPackage, SingleExecutionPublicFeeKeys, VerifierPin,
};
use super::{ExecError, Fr, PreparedPublicToPrivatePackage, EXECUTION_BATCH_SIZES};

const PROOF_DOMAINS: ProofDomains = ProofDomains {
    execution: b"bu/aleo/executeTransferPublicToPrivate/transfer_public_to_private/v1",
    fee: b"bu/aleo/executeTransferPublicToPrivate/fee_public/v1",
};

// snarkvm-parameters 4.12.0 Mainnet credits verifier, including wrapper version.
pub(super) const TRANSFER_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0x64, 0x97, 0xc4, 0xd1, 0xb4, 0xa9, 0xd4, 0xf6, 0xb8, 0x33, 0xa9, 0xbc, 0xde, 0x9e, 0x3c,
        0xc1, 0x50, 0x0c, 0x12, 0xb8, 0x43, 0xb4, 0xda, 0x7c, 0xca, 0x26, 0xcb, 0xa4, 0xb7, 0x60,
        0x99, 0x70,
    ],
    circuit_id: [
        0x08, 0x8d, 0x46, 0x67, 0x7e, 0x2a, 0x35, 0xe5, 0x74, 0x9f, 0x2e, 0x9f, 0xc7, 0x70, 0x6c,
        0xac, 0x2c, 0x51, 0xd3, 0x65, 0xa3, 0xaf, 0x93, 0x92, 0x9c, 0x68, 0x6c, 0x6e, 0x71, 0xca,
        0x82, 0x82,
    ],
};

/// Approved verifier metadata for the transfer and public-fee circuits.
pub struct MainnetPublicToPrivateProofKeys(SingleExecutionPublicFeeKeys);

impl MainnetPublicToPrivateProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts for the transfer and fee.
    pub fn from_verifier_bytes(transfer: &[u8], fee: &[u8]) -> Result<Self, ExecError> {
        SingleExecutionPublicFeeKeys::from_verifier_bytes(transfer, fee, &TRANSFER_PIN).map(Self)
    }
}

/// Canonical proof-bearing Mainnet execution and its public fee.
pub struct ProvedPublicToPrivatePackage(ProvedPackage);

impl ProvedPublicToPrivatePackage {
    /// The ledger transaction ID checked when preparing the package.
    pub fn transaction_id(&self) -> Fr {
        self.0.transaction_id()
    }

    pub fn execution_wire(&self) -> &[u8] {
        self.0.execution_wire()
    }

    pub fn fee_wire(&self) -> &[u8] {
        self.0.fee_wire()
    }

    /// Serialize the ledger Execute transaction with the proved execution and fee.
    pub fn transaction_wire(&self) -> Result<Vec<u8>, ExecError> {
        self.0.transaction_wire()
    }
}

impl PreparedPublicToPrivatePackage {
    /// Minimum unshifted G1 capacity for both proofs. Supply shifted and
    /// gamma powers separately using the trusted parameter loader.
    pub fn required_prover_g1_powers(&self) -> Result<usize, ExecError> {
        single_execution_public_fee_capacity(&self.main.circuit, &self.fee.circuit)
    }
}

/// Prove the transfer and public fee separately in Hiding mode with Varuna V3.
///
/// Supply authenticated Mainnet parameters and a fresh, secret, nonzero root
/// entropy value. Witnesses are consumed inside Rust.
pub fn prove_public_to_private(
    package: PreparedPublicToPrivatePackage,
    params: &AleoParams,
    keys: &MainnetPublicToPrivateProofKeys,
    root_entropy: &[u8; 32],
) -> Result<ProvedPublicToPrivatePackage, ExecError> {
    let seeds = proof_seeds(
        params.version,
        root_entropy,
        &PROOF_DOMAINS,
        &package.main.tcm,
        &package.fee.tcm,
    )?;
    let (execution_proof, fee_proof) =
        keys.0
            .prove(params, package.main.circuit, package.fee.circuit, seeds)?;
    let execution_wire = prove_execution_wire(
        package.execution_wire,
        &execution_proof,
        EXECUTION_BATCH_SIZES,
    )?;
    let fee_wire = prove_fee_wire(&package.fee.wire, &package.global_state_root, &fee_proof)?;
    Ok(ProvedPublicToPrivatePackage(ProvedPackage::new(
        package.transaction_id,
        execution_wire,
        fee_wire,
    )))
}
