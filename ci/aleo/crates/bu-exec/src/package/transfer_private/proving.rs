//! Proof generation for the pinned Mainnet private-transfer package.

use alloc::vec::Vec;
use bu_varuna::aleo::api::AleoParams;

use super::super::inclusion::RECORD_SPEND_BATCH_SIZES;
use super::super::proving::{
    inclusion::{
        prove_record_spend, required_g1_powers, InclusionProofKeys, RecordSpendProofPackage,
    },
    ProofDomains, ProvedPackage, VerifierPin,
};
use super::{ExecError, Fr, PreparedTransferPrivatePackage};

const PROOF_DOMAINS: ProofDomains = ProofDomains {
    execution: b"bu/aleo/executeTransferPrivate/transfer_private/v1",
    fee: b"bu/aleo/executeTransferPrivate/fee_public/v1",
};

// snarkvm-parameters 4.12.0 Mainnet credits verifier, including wrapper version.
const TRANSFER_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0x4a, 0xc2, 0xf7, 0x11, 0x14, 0x56, 0xe6, 0xd8, 0xad, 0x6e, 0xfc, 0x90, 0x2a, 0x0c, 0x26,
        0x65, 0x84, 0xdc, 0x86, 0xec, 0x2a, 0xf3, 0x42, 0x88, 0x8e, 0x33, 0xfc, 0x10, 0xde, 0x9a,
        0xf1, 0x26,
    ],
    circuit_id: [
        0x2f, 0x36, 0xfe, 0x47, 0xc0, 0x42, 0xf9, 0x9a, 0xf9, 0xf0, 0x9e, 0xf7, 0x7b, 0x66, 0x8c,
        0xb2, 0x39, 0x20, 0xc8, 0x5d, 0x16, 0x40, 0xed, 0x0b, 0x81, 0xce, 0xe4, 0x61, 0x0c, 0x0d,
        0xdd, 0x42,
    ],
};

/// Approved verifier metadata for the transfer, V1 inclusion, and public fee.
pub struct MainnetTransferPrivateProofKeys(InclusionProofKeys);

impl MainnetTransferPrivateProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts for each proof role.
    pub fn from_verifier_bytes(
        transfer: &[u8],
        inclusion_v1: &[u8],
        fee: &[u8],
    ) -> Result<Self, ExecError> {
        InclusionProofKeys::from_verifier_bytes(transfer, inclusion_v1, fee, &TRANSFER_PIN)
            .map(Self)
    }
}

/// Canonical proof-bearing Mainnet private transfer and its public fee.
pub struct ProvedTransferPrivatePackage(ProvedPackage);

impl ProvedTransferPrivatePackage {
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

impl PreparedTransferPrivatePackage {
    /// Minimum unshifted G1 capacity for both proofs. Supply shifted and
    /// gamma powers separately using the trusted parameter loader.
    pub fn required_prover_g1_powers(&self) -> Result<usize, ExecError> {
        required_g1_powers(&self.main, &self.fee)
    }
}

/// Prove the transfer and V1 inclusion together in Hiding mode with Varuna V3.
/// The public fee is proved separately.
///
/// Supply authenticated Mainnet parameters and a fresh, secret, nonzero root
/// entropy value. Witnesses are consumed inside Rust.
pub fn prove_transfer_private(
    package: PreparedTransferPrivatePackage,
    params: &AleoParams,
    keys: &MainnetTransferPrivateProofKeys,
    root_entropy: &[u8; 32],
) -> Result<ProvedTransferPrivatePackage, ExecError> {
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
    .map(ProvedTransferPrivatePackage)
}
