use std::{collections::BTreeSet, io::Cursor};

use anyhow::{ensure, Context, Result};
use snarkvm_algorithms::snark::varuna::{AHPForR1CS, VarunaHidingMode, VarunaVersion};
use snarkvm_console_network::{ConsensusVersion, Network};
use snarkvm_curves::bls12_377::Fr;
use snarkvm_ledger_block::{Execution, Transaction};
use snarkvm_parameters::mainnet::{InclusionVerifier, SplitVerifier};
use snarkvm_synthesizer_process::{InclusionVersion, Process};
use snarkvm_synthesizer_snark::{proof_size, VerifyingKey};
use snarkvm_utilities::{FromBytes, ToBytes};

use super::reference::{Fixture, N};

pub const G1_CAPACITY: usize = 524_290;
const SHIFT_BOUNDS: [usize; 4] = [65_534, 131_070, 262_142, 524_286];

pub struct Verifiers {
    pub split_bytes: Vec<u8>,
    pub inclusion_bytes: Vec<u8>,
    pub split: VerifyingKey<N>,
    pub inclusion: VerifyingKey<N>,
}

pub fn verifiers(process: &Process<N>, fixture: &Fixture) -> Result<Verifiers> {
    let split_bytes = SplitVerifier::load_bytes()?;
    let inclusion_bytes = InclusionVerifier::load_bytes()?;
    ensure!(split_bytes.len() == 673 && inclusion_bytes.len() == 673);
    let split: VerifyingKey<N> = decode(&split_bytes)?;
    let inclusion: VerifyingKey<N> = decode(&inclusion_bytes)?;
    let transition = fixture.execution.peek()?;
    ensure!(transition.is_split());
    let split_process =
        process.get_verifying_key(*transition.program_id(), *transition.function_name())?;
    let inclusion_network = N::inclusion_verifying_key();

    ensure!(split.num_variables() == 78_319 && split_process.num_variables() == 60_686);
    ensure!(inclusion.num_variables() == 165_619);
    ensure!(
        split_process.num_variables() == split.circuit_info.num_public_and_private_variables as u64
    );
    ensure!(
        *split == *split_process,
        "split Varuna key differs from the reference process"
    );
    ensure!(
        &*inclusion == inclusion_network.as_ref(),
        "inclusion Varuna key differs from the reference network"
    );
    ensure!(
        split.id < inclusion.id,
        "execution must order split before V1 inclusion"
    );

    type Ahp = AHPForR1CS<Fr, VarunaHidingMode>;
    let mut bounds = BTreeSet::new();
    let mut minimum = 0;
    for (key, expected_shape) in [
        (&split, [32, 60_686, 60_716, 115_093, 125_119, 92_561]),
        (&inclusion, [8, 134_635, 134_839, 290_348, 173_864, 241_147]),
    ] {
        ensure!(key.circuit_commitments.len() == 12);
        let shape = key.circuit_info;
        ensure!(
            [
                shape.num_public_inputs,
                shape.num_public_and_private_variables,
                shape.num_constraints,
                shape.num_non_zero_a,
                shape.num_non_zero_b,
                shape.num_non_zero_c,
            ] == expected_shape
        );
        bounds.extend(Ahp::get_degree_bounds(&shape)?);
        minimum = minimum.max(shape.max_degree::<Fr, VarunaHidingMode>()? + 1);
    }
    ensure!(bounds.into_iter().eq(SHIFT_BOUNDS));
    ensure!(minimum == 524_289);
    Ok(Verifiers {
        split_bytes,
        inclusion_bytes,
        split,
        inclusion,
    })
}

pub fn verify_package(
    process: &Process<N>,
    fixture: &Fixture,
    execution_wire: &[u8],
    transaction_wire: &[u8],
) -> Result<Transaction<N>> {
    let execution: Execution<N> = decode(execution_wire)?;
    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id == fixture.execution.to_execution_id()?);
    ensure!(execution.global_state_root() == fixture.path.global_state_root());
    ensure!(execution.len() == 1 && execution.peek()?.is_split());
    let batch_sizes = [1, 1];
    let proof = execution.proof().context("missing execution proof")?;
    ensure!(proof.is_hiding() && proof.batch_sizes() == batch_sizes);
    let proof_bytes = proof.to_bytes_le()?;
    ensure!(proof_bytes.first() == Some(&1));
    let size = proof_size::<N>(&batch_sizes, VarunaVersion::V3, true)?;
    ensure!(size == 1445 && size == proof_bytes.len());

    let mut unproved = fixture.execution.to_bytes_le()?;
    ensure!(unproved.pop() == Some(0));
    unproved.push(1);
    unproved.extend_from_slice(&proof_bytes);
    ensure!(unproved == execution_wire);
    ensure!(execution_wire.len() == 2197);
    Process::verify_execution(
        ConsensusVersion::V21,
        VarunaVersion::V3,
        InclusionVersion::V1,
        &execution,
        &process.get_stacks(execution.transitions(), false)?,
    )
    .context("snarkVM rejected the sole-split execution proof")?;

    let expected = Transaction::from_execution(execution, None)?;
    let actual: Transaction<N> = decode(transaction_wire)?;
    ensure!(actual.is_execute() && actual.contains_split() && actual.fee_transition().is_none());
    ensure!(actual.execution().context("missing split execution")?.len() == 1);
    ensure!(actual.id().to_bytes_le()? == execution_id.to_bytes_le()?);
    ensure!(actual.id() == expected.id() && actual.id() == fixture.transaction.id());
    ensure!(expected.to_bytes_le()? == transaction_wire);
    ensure!(transaction_wire.last() == Some(&0) && transaction_wire.len() == 2232);
    Ok(actual)
}

fn decode<T: FromBytes + ToBytes>(bytes: &[u8]) -> Result<T> {
    let mut reader = Cursor::new(bytes);
    let value = T::read_le(&mut reader)?;
    ensure!(reader.position() == bytes.len() as u64);
    ensure!(value.to_bytes_le()? == bytes);
    Ok(value)
}
