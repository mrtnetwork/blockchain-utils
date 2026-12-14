//! Proof generation for the pinned Mainnet private-to-public package.

use alloc::vec::Vec;
use bu_varuna::aleo::api::AleoParams;

use super::super::inclusion::RECORD_SPEND_BATCH_SIZES;
use super::super::proving::{
    inclusion::{
        prove_record_spend, required_g1_powers, InclusionProofKeys, RecordSpendProofPackage,
    },
    ProofDomains, ProvedPackage, VerifierPin,
};
use super::{ExecError, Fr, PreparedPrivateToPublicPackage};

const PROOF_DOMAINS: ProofDomains = ProofDomains {
    execution: b"bu/aleo/executeTransferPrivateToPublic/transfer_private_to_public/v1",
    fee: b"bu/aleo/executeTransferPrivateToPublic/fee_public/v1",
};

// snarkvm-parameters 4.12.0 Mainnet credits verifier artifacts, including wrapper version.
const TRANSFER_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0xa9, 0x07, 0x31, 0xa6, 0x24, 0x1b, 0x7a, 0x3b, 0x7b, 0xa5, 0x1e, 0xd9, 0x77, 0x32, 0x7c,
        0xb5, 0x3c, 0xb2, 0x28, 0xf7, 0x1d, 0x8b, 0x66, 0x10, 0xde, 0x41, 0x85, 0x73, 0x29, 0x42,
        0x7a, 0x1c,
    ],
    circuit_id: [
        0x84, 0xc8, 0x76, 0x89, 0xba, 0x48, 0x88, 0x17, 0x2e, 0x28, 0x5c, 0x71, 0x05, 0xf7, 0x7a,
        0xe9, 0x40, 0xea, 0x4e, 0xfa, 0x1e, 0xa2, 0xcd, 0x33, 0x6d, 0x05, 0x03, 0x32, 0x2c, 0x8a,
        0xae, 0x2f,
    ],
};

/// Approved verifier metadata for the three roles of this Mainnet package.
pub struct MainnetPrivateToPublicProofKeys(InclusionProofKeys);

impl MainnetPrivateToPublicProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts for the transfer,
    /// V1 inclusion, and public fee, in that order.
    pub fn from_verifier_bytes(
        transfer: &[u8],
        inclusion_v1: &[u8],
        fee: &[u8],
    ) -> Result<Self, ExecError> {
        InclusionProofKeys::from_verifier_bytes(transfer, inclusion_v1, fee, &TRANSFER_PIN)
            .map(Self)
    }
}

/// Canonical proof-bearing Mainnet execution and its public fee.
pub struct ProvedPrivateToPublicPackage(ProvedPackage);

impl ProvedPrivateToPublicPackage {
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

impl PreparedPrivateToPublicPackage {
    /// Minimum unshifted G1 capacity for both proofs. Supply shifted and
    /// gamma powers separately using the trusted parameter loader.
    pub fn required_prover_g1_powers(&self) -> Result<usize, ExecError> {
        required_g1_powers(&self.main, &self.fee)
    }
}

/// Prove the prepared package in Hiding mode with Varuna V3.
///
/// Supply authenticated Mainnet parameters and a fresh, secret, nonzero root
/// entropy value. Witnesses are consumed inside Rust. The execution proof covers
/// the transfer and V1 inclusion; the fee is proved separately.
pub fn prove_private_to_public(
    package: PreparedPrivateToPublicPackage,
    params: &AleoParams,
    keys: &MainnetPrivateToPublicProofKeys,
    root_entropy: &[u8; 32],
) -> Result<ProvedPrivateToPublicPackage, ExecError> {
    prove_record_spend(
        RecordSpendProofPackage {
            main: package.main,
            fee: package.fee,
            inclusion: [package.inclusion],
            batch_sizes: RECORD_SPEND_BATCH_SIZES,
            cost: package.cost,
            execution_wire: package.execution_wire,
            transaction_id: package.transaction_id,
        },
        params,
        &keys.0,
        root_entropy,
        &PROOF_DOMAINS,
    )
    .map(ProvedPrivateToPublicPackage)
}
