//! Mainnet Hiding V3 proving for one transfer with a global V1 record spend.

use alloc::vec::Vec;
use bu_varuna::aleo::api::{
    prepare_batch_proving_key, prepare_proving_key, prove_batch_with_keys, prove_with_key,
    AleoMode, AleoParams, BatchCircuit, BatchInstance,
};
use bu_varuna::aleo::codec::{sonic_proof_to_bytes, AleoVerifyingKey};

use crate::builder::{BuiltCircuit, ExecError};

use super::super::inclusion::{InclusionWitness, RECORD_SPEND_BATCH_SIZES};
use super::super::ledger::{constraint, public_assignment, PreparedTransition};
use super::{
    check_commitments, checked_verifier, hiding_capacity, proof_seeds, prove_execution_wire,
    prove_fee_wire, Fr, ProofDomains, ProvedPackage, VerifierPin, FEE_PIN,
};

const INCLUDED_G1_POWERS: usize = 524_290;

// snarkvm-parameters 4.12.0 Mainnet V1 inclusion verifier, including wrapper version.
pub(in crate::package) const INCLUSION_PIN: VerifierPin = VerifierPin {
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

pub(in crate::package) struct InclusionProofKeys {
    transfer: AleoVerifyingKey,
    inclusion: AleoVerifyingKey,
    fee: AleoVerifyingKey,
}

impl InclusionProofKeys {
    pub(in crate::package) fn from_verifier_bytes(
        transfer: &[u8],
        inclusion_v1: &[u8],
        fee: &[u8],
        transfer_pin: &VerifierPin,
    ) -> Result<Self, ExecError> {
        let transfer = checked_verifier(transfer, transfer_pin)?;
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

pub(in crate::package) struct RecordSpendProofPackage {
    pub(in crate::package) main: PreparedTransition,
    pub(in crate::package) fee: PreparedTransition,
    pub(in crate::package) inclusion: InclusionWitness,
    pub(in crate::package) execution_wire: Vec<u8>,
    pub(in crate::package) transaction_id: Fr,
}

pub(in crate::package) fn required_g1_powers(
    main: &PreparedTransition,
    fee: &PreparedTransition,
) -> Result<usize, ExecError> {
    Ok(hiding_capacity(&main.circuit)?
        .max(hiding_capacity(&fee.circuit)?)
        .max(INCLUDED_G1_POWERS))
}

pub(in crate::package) fn prove_record_spend(
    package: RecordSpendProofPackage,
    params: &AleoParams,
    keys: &InclusionProofKeys,
    root_entropy: &[u8; 32],
    domains: &ProofDomains,
) -> Result<ProvedPackage, ExecError> {
    let (execution_seed, fee_seed) = proof_seeds(
        params.version,
        root_entropy,
        domains,
        &package.main.tcm,
        &package.fee.tcm,
    )?;
    if params.powers_g1.len() < required_g1_powers(&package.main, &package.fee)? {
        return Err(ExecError::InvalidLength);
    }
    let inclusion = package.inclusion.synthesize()?;
    constraint(hiding_capacity(&inclusion)? == INCLUDED_G1_POWERS)?;
    let root = package.inclusion.global_root();
    drop(package.inclusion);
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

    let trusted = [first_vk, second_vk];
    let computed = execution_key.index_commitments();
    constraint(computed.len() == trusted.len())?;
    for (computed, trusted) in computed.zip(trusted) {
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
    let execution_proof = prove_batch_with_keys(
        &execution_key,
        &execution_circuits,
        execution_seed.as_bytes(),
    )
    .map_err(|_| ExecError::ConstraintUnsatisfied)?;
    drop(execution_circuits);
    drop(execution_key);
    drop(execution_seed);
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
        RECORD_SPEND_BATCH_SIZES,
    )?;
    let fee_wire = prove_fee_wire(&package.fee.wire, &root, &fee_proof)?;
    Ok(ProvedPackage::new(
        package.transaction_id,
        execution_wire,
        fee_wire,
    ))
}

pub(in crate::package) fn batch_parts(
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
