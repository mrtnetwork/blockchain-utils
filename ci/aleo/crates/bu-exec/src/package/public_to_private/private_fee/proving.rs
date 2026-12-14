//! Proof generation for the pinned Mainnet public-to-private transfer with a private fee.

use alloc::vec::Vec;

use bu_varuna::aleo::api::{prove_with_key, AleoParams};
use bu_varuna::aleo::codec::{sonic_proof_to_bytes, AleoVerifyingKey};

use crate::package::{
    inclusion::RECORD_SPEND_BATCH_SIZES as FEE_BATCH_SIZES,
    ledger::{checked_base_fee, constraint},
    proving::{
        checked_verifier,
        inclusion::{
            prepare_record_spend_execution, required_g1_powers, RecordSpendExecutionKeys,
            INCLUSION_PIN,
        },
        prepare_pinned_proving_key, proof_seeds, prove_execution_wire, ProofDomains, ProvedPackage,
        VerifierPin,
    },
};

use super::super::{proving::TRANSFER_PIN, EXECUTION_BATCH_SIZES};
use super::{ExecError, Fr, PreparedPublicToPrivateWithPrivateFeePackage};

const PROOF_DOMAINS: ProofDomains = ProofDomains {
    execution:
        b"bu/aleo/executeTransferPublicToPrivateWithPrivateFee/transfer_public_to_private/v1",
    fee: b"bu/aleo/executeTransferPublicToPrivateWithPrivateFee/fee_private/v1",
};

// snarkvm-parameters 4.12.0 Mainnet fee_private verifier, including wrapper version.
const FEE_PRIVATE_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0x27, 0x11, 0x3c, 0x9e, 0x0b, 0xe7, 0x8f, 0x52, 0x7d, 0x66, 0x30, 0x6c, 0x8e, 0xb4, 0xa4,
        0xf7, 0x8f, 0x51, 0x9a, 0x7a, 0x58, 0x2b, 0x74, 0x9d, 0x95, 0xb1, 0xec, 0x24, 0xc2, 0xf3,
        0x8a, 0xb3,
    ],
    circuit_id: [
        0x12, 0x62, 0x8e, 0x20, 0x27, 0x8c, 0x0c, 0x19, 0x80, 0x40, 0x43, 0x79, 0x60, 0xfb, 0xb3,
        0x4f, 0xdf, 0x60, 0xbd, 0x8b, 0x83, 0x97, 0x17, 0x39, 0x05, 0xeb, 0xd0, 0x8f, 0x9e, 0x44,
        0x93, 0x65,
    ],
};

/// Approved verifier metadata for the transfer, private fee, and fee record inclusion.
pub struct MainnetPublicToPrivateWithPrivateFeeProofKeys {
    transfer: AleoVerifyingKey,
    fee: RecordSpendExecutionKeys,
}

impl MainnetPublicToPrivateWithPrivateFeeProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts in transfer, private fee,
    /// and V1 inclusion order.
    pub fn from_verifier_bytes(
        transfer: &[u8],
        private_fee: &[u8],
        inclusion_v1: &[u8],
    ) -> Result<Self, ExecError> {
        let transfer = checked_verifier(transfer, &TRANSFER_PIN)?;
        let fee = RecordSpendExecutionKeys::from_verifier_bytes(
            private_fee,
            inclusion_v1,
            &FEE_PRIVATE_PIN,
        )?;
        constraint(
            transfer.id != FEE_PRIVATE_PIN.circuit_id && transfer.id != INCLUSION_PIN.circuit_id,
        )?;
        Ok(Self { transfer, fee })
    }
}

/// Canonical proof-bearing Mainnet transfer and its private fee.
pub struct ProvedPublicToPrivateWithPrivateFeePackage(ProvedPackage);

impl ProvedPublicToPrivateWithPrivateFeePackage {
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

impl PreparedPublicToPrivateWithPrivateFeePackage {
    /// Minimum unshifted G1 capacity for both proofs. Supply shifted and gamma powers
    /// separately using the trusted parameter loader.
    pub fn required_prover_g1_powers(&self) -> Result<usize, ExecError> {
        required_g1_powers(&self.fee, &self.execution.main)
    }
}

/// Prove the transfer separately from the private fee and its V1 inclusion, using
/// Hiding Varuna V3. Supply authenticated Mainnet parameters and fresh, secret,
/// nonzero root entropy. The function consumes both sets of witnesses inside Rust.
pub fn prove_public_to_private_with_private_fee(
    package: PreparedPublicToPrivateWithPrivateFeePackage,
    params: &AleoParams,
    keys: &MainnetPublicToPrivateWithPrivateFeeProofKeys,
    root_entropy: &[u8; 32],
) -> Result<ProvedPublicToPrivateWithPrivateFeePackage, ExecError> {
    let (execution_seed, fee_seed) = proof_seeds(
        params.version,
        root_entropy,
        &PROOF_DOMAINS,
        &package.execution.main.tcm,
        &package.fee.tcm,
    )?;
    if params.powers_g1.len() < package.required_prover_g1_powers()? {
        return Err(ExecError::InvalidLength);
    }
    let unproved_size =
        u64::try_from(package.execution.wire.len()).map_err(|_| ExecError::Overflow)?;
    let cost = package.execution.cost;
    constraint(checked_base_fee(unproved_size, EXECUTION_BATCH_SIZES, cost.finalize)? == cost)?;
    let unproved_fee = package.fee_envelope_wire()?;
    let execution_key =
        prepare_pinned_proving_key(params, &package.execution.main.circuit, &keys.transfer)?;
    let fee = prepare_record_spend_execution(
        package.fee.circuit,
        [package.fee_inclusion],
        params,
        &keys.fee,
        FEE_BATCH_SIZES,
    )?;

    let execution_proof = prove_with_key(
        &execution_key,
        &package.execution.main.circuit.assignment,
        Some(execution_seed.as_bytes()),
    )
    .map_err(|_| ExecError::ConstraintUnsatisfied)?;
    drop(execution_key);
    drop(execution_seed);
    drop(package.execution.main.circuit);

    let execution_proof =
        sonic_proof_to_bytes(&execution_proof.proof, true).map_err(|_| ExecError::Parse)?;
    let execution_wire = prove_execution_wire(
        package.execution.wire,
        &execution_proof,
        EXECUTION_BATCH_SIZES,
    )?;
    let fee_wire = fee.prove(unproved_fee, fee_seed)?;
    Ok(ProvedPublicToPrivateWithPrivateFeePackage(
        ProvedPackage::new(package.transaction_id, execution_wire, fee_wire),
    ))
}
