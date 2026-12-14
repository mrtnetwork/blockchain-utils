//! Proof generation for the pinned Mainnet private-to-public package.

use alloc::vec::Vec;
use bu_varuna::aleo::api::{
    prepare_batch_proving_key, prepare_proving_key, prove_batch_with_keys, prove_with_key,
    AleoMode, AleoParams, BatchCircuit, BatchInstance,
};
use bu_varuna::aleo::codec::{sonic_proof_to_bytes, AleoVerifyingKey};

use super::super::proving::{
    check_commitments, checked_verifier, hiding_capacity, proof_seeds, prove_execution_wire,
    prove_fee_wire, ProofDomains, ProvedPackage, VerifierPin, FEE_PIN,
};
use super::{
    constraint, public_assignment, BuiltCircuit, ExecError, Fr, PreparedPrivateToPublicPackage,
    EXECUTION_BATCH_SIZES,
};

const INCLUDED_G1_POWERS: usize = 524_290;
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
const INCLUSION_PIN: VerifierPin = VerifierPin {
    artifact_sha256: [
        0x01, 0x83, 0x90, 0xd5, 0x5a, 0xca, 0x70, 0xc3, 0xf4, 0xa0, 0x8a, 0x20, 0x48, 0xf0, 0x71,
        0x3b, 0xf5, 0x3a, 0x48, 0xbb, 0xda, 0x1b, 0xdc, 0x6b, 0x81, 0xf9, 0xbf, 0x97, 0xc6, 0x9a,
        0xf2, 0xeb,
    ],
    circuit_id: [
        0x6a, 0x02, 0x31, 0x6a, 0xd8, 0x0a, 0x13, 0x51, 0x0d, 0x33, 0x9b, 0x7b, 0x51, 0xcc, 0xab,
        0xb8, 0x27, 0x63, 0xb7, 0x3f, 0xb7, 0x9d, 0xcb, 0xc7, 0xeb, 0x92, 0x85, 0x3d, 0x2e, 0xe3,
        0xdd, 0x28,
    ],
};
/// Approved verifier metadata for the three roles of this Mainnet package.
pub struct MainnetPrivateToPublicProofKeys {
    transfer: AleoVerifyingKey,
    inclusion: AleoVerifyingKey,
    fee: AleoVerifyingKey,
}

impl MainnetPrivateToPublicProofKeys {
    /// Load the exact versioned Mainnet verifier artifacts for the transfer,
    /// V1 inclusion, and public fee, in that order.
    pub fn from_verifier_bytes(
        transfer: &[u8],
        inclusion_v1: &[u8],
        fee: &[u8],
    ) -> Result<Self, ExecError> {
        let transfer = checked_verifier(transfer, &TRANSFER_PIN)?;
        let inclusion = checked_verifier(inclusion_v1, &INCLUSION_PIN)?;
        let fee = checked_verifier(fee, &FEE_PIN)?;
        constraint(transfer.id != inclusion.id && transfer.id != fee.id && inclusion.id != fee.id)?;
        Ok(Self {
            transfer,
            inclusion,
            fee,
        })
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
        let main = hiding_capacity(&self.main.circuit)?;
        let fee = hiding_capacity(&self.fee.circuit)?;
        Ok(main.max(fee).max(INCLUDED_G1_POWERS))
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
    let inclusion = package.inclusion_circuit()?;
    constraint(hiding_capacity(&inclusion)? == INCLUDED_G1_POWERS)?;
    let root = package.inclusion.path.global_state_root;
    let mut ordered = [
        (&keys.transfer, package.main.circuit),
        (&keys.inclusion, inclusion),
    ];
    ordered.sort_by_key(|(vk, _)| vk.id);
    let [(first_vk, first), (second_vk, second)] = ordered;
    constraint(first_vk.id != second_vk.id)?;

    let (first_system, first_instance) = batch_parts(first)?;
    let (second_system, second_instance) = batch_parts(second)?;
    let systems = [first_system, second_system];
    let execution_key = prepare_batch_proving_key(params, AleoMode::Hiding, &systems)
        .map_err(|_| ExecError::InvalidLength)?;
    let fee_key = prepare_proving_key(params, &package.fee.circuit.r1cs, AleoMode::Hiding)
        .map_err(|_| ExecError::InvalidLength)?;

    for (computed, trusted) in execution_key.index_commitments().zip([first_vk, second_vk]) {
        check_commitments(computed, trusted)?;
    }
    check_commitments(fee_key.index_commitments(), &keys.fee)?;

    let execution_circuits: Vec<_> = systems
        .into_iter()
        .zip([first_instance, second_instance])
        .map(|(r1cs, instance)| BatchCircuit {
            r1cs,
            instances: alloc::vec![instance],
        })
        .collect();
    let execution_proof =
        prove_batch_with_keys(&execution_key, &execution_circuits, execution_seed.as_bytes())
            .map_err(|_| ExecError::ConstraintUnsatisfied)?;
    drop(execution_circuits);
    drop(execution_key);
    drop(execution_seed);
    let fee_proof = prove_with_key(&fee_key, &package.fee.circuit.assignment, Some(fee_seed.as_bytes()))
        .map_err(|_| ExecError::ConstraintUnsatisfied)?;
    drop(fee_key);
    drop(fee_seed);

    let execution_proof =
        sonic_proof_to_bytes(&execution_proof.proof, true).map_err(|_| ExecError::Parse)?;
    let fee_proof = sonic_proof_to_bytes(&fee_proof.proof, true).map_err(|_| ExecError::Parse)?;
    let execution_wire =
        prove_execution_wire(package.execution_wire, &execution_proof, EXECUTION_BATCH_SIZES)?;
    let fee_wire = prove_fee_wire(&package.fee.wire, &root, &fee_proof)?;
    Ok(ProvedPrivateToPublicPackage(ProvedPackage::new(
        package.transaction_id,
        execution_wire,
        fee_wire,
    )))
}

fn batch_parts(
    circuit: BuiltCircuit,
) -> Result<(bu_varuna::aleo::r1cs::R1cs, BatchInstance), ExecError> {
    let public = public_assignment(&circuit)?;
    constraint(public[0].ct_eq(&Fr::one()) == 1)?;
    let publics = public[1..].to_vec();
    Ok((
        circuit.r1cs,
        BatchInstance {
            assignment: circuit.assignment,
            publics,
        },
    ))
}
