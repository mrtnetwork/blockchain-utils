//! Proof generation for the pinned Mainnet public transfer and fee.

use alloc::vec::Vec;
use bu_varuna::aleo::api::AleoParams;

use super::super::proving::{
    proof_seeds, prove_execution_wire, prove_fee_wire, single_execution_public_fee_capacity,
    ProofDomains, ProvedPackage, SingleExecutionPublicFeeKeys, VerifierPin,
};
use super::{ExecError, Fr, PreparedTransferPublicPackage, EXECUTION_BATCH_SIZES};

const PROOF_DOMAINS: ProofDomains = ProofDomains {
    execution: b"bu/aleo/executeTransferPublic/transfer_public/v1",
    fee: b"bu/aleo/executeTransferPublic/fee_public/v1",
};

// snarkvm-parameters 4.12.0 Mainnet transfer_public verifier, including wrapper version.
const TRANSFER_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0xea, 0x77, 0xf4, 0x2a, 0x35, 0xb3, 0xf8, 0x91, 0xe7, 0x75, 0x3c, 0x73, 0x33, 0xdf, 0x36,
        0x5f, 0x35, 0x68, 0x83, 0x55, 0x0c, 0x46, 0x02, 0xdf, 0x11, 0xf2, 0x70, 0x23, 0x7b, 0xef,
        0x34, 0x0d,
    ],
    circuit_id: [
        0x85, 0x74, 0x2c, 0x8c, 0x53, 0xd0, 0x61, 0x07, 0x5f, 0x5b, 0x0d, 0x0a, 0x85, 0xe9, 0x2c,
        0xf9, 0xab, 0xd0, 0xe6, 0xb9, 0xb1, 0x2a, 0x33, 0x7d, 0xa6, 0x0d, 0x17, 0x8f, 0xdb, 0x30,
        0xc6, 0x3f,
    ],
};

/// Approved verifier metadata for the public transfer and public fee.
pub struct MainnetTransferPublicProofKeys(SingleExecutionPublicFeeKeys);

impl MainnetTransferPublicProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts in transfer and fee order.
    pub fn from_verifier_bytes(transfer: &[u8], fee: &[u8]) -> Result<Self, ExecError> {
        SingleExecutionPublicFeeKeys::from_verifier_bytes(transfer, fee, &TRANSFER_PIN).map(Self)
    }
}

/// Canonical proof-bearing Mainnet public transfer and public fee.
pub struct ProvedTransferPublicPackage(ProvedPackage);

impl ProvedTransferPublicPackage {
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

impl PreparedTransferPublicPackage {
    /// Minimum unshifted G1 capacity for both proofs. Supply shifted and
    /// gamma powers separately using the trusted parameter loader.
    pub fn required_prover_g1_powers(&self) -> Result<usize, ExecError> {
        single_execution_public_fee_capacity(&self.main.circuit, &self.fee.circuit)
    }
}

/// Prove the public transfer and public fee separately in Hiding Varuna V3.
///
/// Supply authenticated Mainnet parameters and fresh, secret, nonzero root entropy.
/// The function consumes the witnesses inside Rust.
pub fn prove_transfer_public(
    package: PreparedTransferPublicPackage,
    params: &AleoParams,
    keys: &MainnetTransferPublicProofKeys,
    root_entropy: &[u8; 32],
) -> Result<ProvedTransferPublicPackage, ExecError> {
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
    Ok(ProvedTransferPublicPackage(ProvedPackage::new(
        package.transaction_id,
        execution_wire,
        fee_wire,
    )))
}
