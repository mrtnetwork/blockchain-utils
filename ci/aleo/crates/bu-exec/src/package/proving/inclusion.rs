//! Mainnet Hiding V3 proving for credits operations with global V1 record spends.

use alloc::vec::Vec;
use bu_varuna::aleo::api::{
    prepare_batch_proving_key, prepare_proving_key, prove_batch_with_keys, prove_with_key,
    AleoBatchProvingKey, AleoMode, AleoParams, BatchCircuit, BatchInstance,
};
use bu_varuna::aleo::codec::{sonic_proof_to_bytes, AleoVerifyingKey};
use bu_varuna::aleo::r1cs::R1cs;

use crate::builder::{BuiltCircuit, ExecError};
use crate::cost::CostBreakdown;

use super::super::inclusion::InclusionWitness;
use super::super::ledger::{checked_base_fee, constraint, public_assignment, PreparedTransition};
use super::{
    check_commitments, checked_verifier, hiding_capacity, proof_seeds, prove_execution_wire,
    prove_fee_wire, Fr, ProofDomains, ProofSeed, ProvedPackage, VerifierPin, FEE_PIN,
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

pub(in crate::package) struct RecordSpendExecutionKeys {
    main: AleoVerifyingKey,
    inclusion: AleoVerifyingKey,
}

impl RecordSpendExecutionKeys {
    pub(in crate::package) fn from_verifier_bytes(
        main: &[u8],
        inclusion_v1: &[u8],
        main_pin: &VerifierPin,
    ) -> Result<Self, ExecError> {
        let main = checked_verifier(main, main_pin)?;
        let inclusion = checked_verifier(inclusion_v1, &INCLUSION_PIN)?;
        constraint(main.id != inclusion.id)?;
        Ok(Self { main, inclusion })
    }
}

pub(in crate::package) struct InclusionProofKeys {
    execution: RecordSpendExecutionKeys,
    fee: AleoVerifyingKey,
}

impl InclusionProofKeys {
    pub(in crate::package) fn from_verifier_bytes(
        main: &[u8],
        inclusion_v1: &[u8],
        fee: &[u8],
        main_pin: &VerifierPin,
    ) -> Result<Self, ExecError> {
        let execution =
            RecordSpendExecutionKeys::from_verifier_bytes(main, inclusion_v1, main_pin)?;
        let fee = checked_verifier(fee, &FEE_PIN)?;
        constraint(fee.id != execution.main.id && fee.id != execution.inclusion.id)?;
        Ok(Self { execution, fee })
    }
}

pub(in crate::package) struct RecordSpendProofPackage<const N: usize> {
    pub(in crate::package) main: PreparedTransition,
    pub(in crate::package) fee: PreparedTransition,
    pub(in crate::package) inclusion: [InclusionWitness; N],
    pub(in crate::package) batch_sizes: &'static [usize],
    pub(in crate::package) cost: CostBreakdown,
    pub(in crate::package) execution_wire: Vec<u8>,
    pub(in crate::package) transaction_id: Fr,
}

pub(in crate::package) fn required_g1_powers(
    main: &PreparedTransition,
    fee: &PreparedTransition,
) -> Result<usize, ExecError> {
    Ok(required_execution_g1_powers(main)?.max(hiding_capacity(&fee.circuit)?))
}

pub(in crate::package) fn required_execution_g1_powers(
    main: &PreparedTransition,
) -> Result<usize, ExecError> {
    Ok(hiding_capacity(&main.circuit)?.max(INCLUDED_G1_POWERS))
}

pub(in crate::package) fn prove_record_spend<const N: usize>(
    package: RecordSpendProofPackage<N>,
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
    let unproved_len =
        u64::try_from(package.execution_wire.len()).map_err(|_| ExecError::Overflow)?;
    constraint(
        checked_base_fee(unproved_len, package.batch_sizes, package.cost.finalize)? == package.cost,
    )?;
    let execution = prepare_record_spend_execution(
        package.main.circuit,
        package.inclusion,
        params,
        &keys.execution,
        package.batch_sizes,
    )?;
    let fee_key = prepare_proving_key(params, &package.fee.circuit.r1cs, AleoMode::Hiding)
        .map_err(|_| ExecError::InvalidLength)?;
    check_commitments(fee_key.index_commitments(), &keys.fee)?;

    let root = execution.root;
    let execution_wire = execution.prove(package.execution_wire, execution_seed)?;
    let fee_proof = prove_with_key(
        &fee_key,
        &package.fee.circuit.assignment,
        Some(fee_seed.as_bytes()),
    )
    .map_err(|_| ExecError::ConstraintUnsatisfied)?;
    drop(fee_key);
    drop(fee_seed);
    drop(package.fee.circuit);

    let fee_proof = sonic_proof_to_bytes(&fee_proof.proof, true).map_err(|_| ExecError::Parse)?;
    let fee_wire = prove_fee_wire(&package.fee.wire, &root, &fee_proof)?;
    Ok(ProvedPackage::new(
        package.transaction_id,
        execution_wire,
        fee_wire,
    ))
}

pub(in crate::package) struct RecordSpendExecution {
    root: Fr,
    key: AleoBatchProvingKey,
    circuits: [BatchCircuit; 2],
    batch_sizes: [usize; 2],
}

impl RecordSpendExecution {
    pub(in crate::package) fn prove(
        self,
        unproved: Vec<u8>,
        seed: ProofSeed,
    ) -> Result<Vec<u8>, ExecError> {
        let proof = prove_batch_with_keys(&self.key, &self.circuits, seed.as_bytes())
            .map_err(|_| ExecError::ConstraintUnsatisfied)?;
        let batch_sizes = self.batch_sizes;
        drop(self);
        drop(seed);
        let proof = sonic_proof_to_bytes(&proof.proof, true).map_err(|_| ExecError::Parse)?;
        prove_execution_wire(unproved, &proof, &batch_sizes)
    }
}

pub(in crate::package) fn prepare_record_spend_execution<const N: usize>(
    main: BuiltCircuit,
    witnesses: [InclusionWitness; N],
    params: &AleoParams,
    keys: &RecordSpendExecutionKeys,
    expected_batch_sizes: &[usize],
) -> Result<RecordSpendExecution, ExecError> {
    let (root, inclusion_system, inclusion_instances) = inclusion_batch(witnesses)?;
    let (main_system, main_instance) = batch_parts(main)?;
    let mut ordered = [
        (&keys.main, main_system, alloc::vec![main_instance]),
        (&keys.inclusion, inclusion_system, inclusion_instances),
    ];
    ordered.sort_by_key(|(vk, _, _)| vk.id);
    let [(first_vk, first_system, first_instances), (second_vk, second_system, second_instances)] =
        ordered;
    let batch_sizes = [first_instances.len(), second_instances.len()];
    constraint(batch_sizes == expected_batch_sizes)?;
    let systems = [first_system, second_system];
    let execution_key = prepare_batch_proving_key(params, AleoMode::Hiding, &systems)
        .map_err(|_| ExecError::InvalidLength)?;
    let trusted = [first_vk, second_vk];
    let computed = execution_key.index_commitments();
    constraint(computed.len() == trusted.len())?;
    for (computed, trusted) in computed.zip(trusted) {
        check_commitments(computed, trusted)?;
    }
    let [first_system, second_system] = systems;
    let execution_circuits = [
        BatchCircuit {
            r1cs: first_system,
            instances: first_instances,
        },
        BatchCircuit {
            r1cs: second_system,
            instances: second_instances,
        },
    ];
    Ok(RecordSpendExecution {
        root,
        key: execution_key,
        circuits: execution_circuits,
        batch_sizes,
    })
}

pub(in crate::package) fn inclusion_batch<const N: usize>(
    witnesses: [InclusionWitness; N],
) -> Result<(Fr, R1cs, Vec<BatchInstance>), ExecError> {
    let mut witnesses = witnesses.into_iter();
    let first = witnesses.next().ok_or(ExecError::InvalidLength)?;
    let root = first.global_root();
    let circuit = first.synthesize()?;
    constraint(hiding_capacity(&circuit)? == INCLUDED_G1_POWERS)?;
    let (system, first_instance) = batch_parts(circuit)?;
    let mut instances = Vec::with_capacity(N);
    instances.push(first_instance);
    for witness in witnesses {
        constraint(witness.global_root().ct_eq(&root) == 1)?;
        let (next_system, instance) = batch_parts(witness.synthesize()?)?;
        constraint(system.structurally_eq(&next_system))?;
        instances.push(instance);
    }
    Ok((root, system, instances))
}

pub(in crate::package) fn batch_parts(
    circuit: BuiltCircuit,
) -> Result<(R1cs, BatchInstance), ExecError> {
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
