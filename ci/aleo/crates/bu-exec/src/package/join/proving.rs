//! Proof generation for the pinned Mainnet join package.

use alloc::vec::Vec;
use bu_varuna::aleo::api::AleoParams;

use super::super::proving::{
    inclusion::{
        prove_record_spend, required_g1_powers, InclusionProofKeys, RecordSpendProofPackage,
    },
    ProofDomains, ProvedPackage, VerifierPin,
};
use super::{ExecError, Fr, PreparedJoinPackage, EXECUTION_BATCH_SIZES};

const PROOF_DOMAINS: ProofDomains = ProofDomains {
    execution: b"bu/aleo/executeJoin/join/v1",
    fee: b"bu/aleo/executeJoin/fee_public/v1",
};

// snarkvm-parameters 4.12.0 Mainnet join verifier, including wrapper version.
const JOIN_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0x8c, 0xa0, 0x17, 0x50, 0x3c, 0xec, 0x50, 0xaa, 0xc2, 0xaf, 0x06, 0x19, 0xf5, 0xaf, 0xfc,
        0x32, 0x5b, 0x51, 0x5c, 0x96, 0xeb, 0x69, 0x26, 0x55, 0xa8, 0x6e, 0x00, 0xfd, 0x0d, 0xac,
        0x42, 0xed,
    ],
    circuit_id: [
        0xe3, 0x7e, 0x3c, 0xc4, 0xab, 0xaf, 0x02, 0x12, 0x75, 0xbf, 0x15, 0x90, 0xce, 0x56, 0xbb,
        0x4c, 0xbd, 0x3b, 0x4f, 0x10, 0x52, 0x7f, 0x47, 0x49, 0x94, 0xe4, 0x18, 0x18, 0xa8, 0xa5,
        0x6b, 0x0c,
    ],
};

/// Approved verifier metadata for the join, V1 inclusion, and public fee.
pub struct MainnetJoinProofKeys(InclusionProofKeys);

impl MainnetJoinProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts for each proof role.
    pub fn from_verifier_bytes(
        join: &[u8],
        inclusion_v1: &[u8],
        fee: &[u8],
    ) -> Result<Self, ExecError> {
        InclusionProofKeys::from_verifier_bytes(join, inclusion_v1, fee, &JOIN_PIN).map(Self)
    }
}

/// Canonical proof-bearing Mainnet join and its public fee.
pub struct ProvedJoinPackage(ProvedPackage);

impl ProvedJoinPackage {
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

impl PreparedJoinPackage {
    /// Minimum unshifted G1 capacity for both proofs. Supply shifted and
    /// gamma powers separately using the trusted parameter loader.
    pub fn required_prover_g1_powers(&self) -> Result<usize, ExecError> {
        required_g1_powers(&self.main, &self.fee)
    }
}

/// Prove both V1 inclusion instances and the join together in Hiding Varuna V3.
/// The public fee is proved separately.
///
/// Supply authenticated Mainnet parameters and fresh, secret, nonzero root
/// entropy. The function consumes the prepared witnesses inside Rust.
pub fn prove_join(
    package: PreparedJoinPackage,
    params: &AleoParams,
    keys: &MainnetJoinProofKeys,
    root_entropy: &[u8; 32],
) -> Result<ProvedJoinPackage, ExecError> {
    prove_record_spend(
        RecordSpendProofPackage {
            main: package.main,
            fee: package.fee,
            inclusion: package.inclusion,
            batch_sizes: EXECUTION_BATCH_SIZES,
            cost: package.cost,
            execution_wire: package.execution_wire,
            transaction_id: package.transaction_id,
        },
        params,
        &keys.0,
        root_entropy,
        &PROOF_DOMAINS,
    )
    .map(ProvedJoinPackage)
}
