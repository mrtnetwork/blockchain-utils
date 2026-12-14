//! Proof generation for the pinned Mainnet public-to-private package.

use alloc::vec::Vec;
use bu_varuna::aleo::api::{prepare_proving_key, prove_with_key, AleoMode, AleoParams};
use bu_varuna::aleo::codec::{sonic_proof_to_bytes, AleoVerifyingKey};

use super::super::proving::{
    check_commitments, checked_verifier, hiding_capacity, proof_seeds, prove_execution_wire,
    prove_fee_wire, ProofDomains, ProvedPackage, VerifierPin, FEE_PIN,
};
use super::{constraint, ExecError, Fr, PreparedPublicToPrivatePackage, EXECUTION_BATCH_SIZES};

const PROOF_DOMAINS: ProofDomains = ProofDomains {
    execution: b"bu/aleo/executeTransferPublicToPrivate/transfer_public_to_private/v1",
    fee: b"bu/aleo/executeTransferPublicToPrivate/fee_public/v1",
};

// snarkvm-parameters 4.12.0 Mainnet credits verifier, including wrapper version.
const TRANSFER_PIN: VerifierPin = VerifierPin {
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
pub struct MainnetPublicToPrivateProofKeys {
    transfer: AleoVerifyingKey,
    fee: AleoVerifyingKey,
}

impl MainnetPublicToPrivateProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts for the transfer and fee.
    pub fn from_verifier_bytes(transfer: &[u8], fee: &[u8]) -> Result<Self, ExecError> {
        let transfer = checked_verifier(transfer, &TRANSFER_PIN)?;
        let fee = checked_verifier(fee, &FEE_PIN)?;
        constraint(transfer.id != fee.id)?;
        Ok(Self { transfer, fee })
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
        let main = hiding_capacity(&self.main.circuit)?;
        let fee = hiding_capacity(&self.fee.circuit)?;
        Ok(main.max(fee))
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
    let (execution_seed, fee_seed) = proof_seeds(
        params.version,
        root_entropy,
        &PROOF_DOMAINS,
        &package.main.tcm,
        &package.fee.tcm,
    )?;
    if params.powers_g1.len() < package.required_prover_g1_powers()? {
        return Err(ExecError::InvalidLength);
    }

    let main_key = prepare_proving_key(params, &package.main.circuit.r1cs, AleoMode::Hiding)
        .map_err(|_| ExecError::InvalidLength)?;
    let fee_key = prepare_proving_key(params, &package.fee.circuit.r1cs, AleoMode::Hiding)
        .map_err(|_| ExecError::InvalidLength)?;
    check_commitments(main_key.index_commitments(), &keys.transfer)?;
    check_commitments(fee_key.index_commitments(), &keys.fee)?;

    let execution_proof = prove_with_key(
        &main_key,
        &package.main.circuit.assignment,
        Some(execution_seed.as_bytes()),
    )
    .map_err(|_| ExecError::ConstraintUnsatisfied)?;
    drop(main_key);
    drop(execution_seed);
    drop(package.main);
    let fee_proof = prove_with_key(
        &fee_key,
        &package.fee.circuit.assignment,
        Some(fee_seed.as_bytes()),
    )
    .map_err(|_| ExecError::ConstraintUnsatisfied)?;
    drop(fee_key);
    drop(fee_seed);
    drop(package.fee.circuit);

    let execution_proof =
        sonic_proof_to_bytes(&execution_proof.proof, true).map_err(|_| ExecError::Parse)?;
    let fee_proof = sonic_proof_to_bytes(&fee_proof.proof, true).map_err(|_| ExecError::Parse)?;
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
