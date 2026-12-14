use std::{collections::BTreeSet, io::Cursor};

use anyhow::{ensure, Context, Result};
use snarkvm_algorithms::snark::varuna::{AHPForR1CS, VarunaHidingMode, VarunaVersion};
use snarkvm_console_network::Network;
use snarkvm_curves::bls12_377::Fr;
use snarkvm_ledger_block::{Execution, Fee, Transaction};
use snarkvm_parameters::mainnet::{FeePublicVerifier, InclusionVerifier, TransferPrivateVerifier};
use snarkvm_synthesizer_process::{execution_cost, InclusionVersion, Process};
use snarkvm_synthesizer_snark::{Proof, VerifyingKey};
use snarkvm_utilities::{FromBytes, ToBytes};

use crate::reference::{Fixture, BASE_FEE, CONSENSUS, FINALIZE_FEE, N, PRIORITY, STORAGE_FEE};

pub const G1_CAPACITY: usize = 524_290;
const SHIFT_BOUNDS: [usize; 6] = [16_382, 32_766, 65_534, 131_070, 262_142, 524_286];

pub struct Verifiers {
    pub transfer_bytes: Vec<u8>,
    pub inclusion_bytes: Vec<u8>,
    pub fee_bytes: Vec<u8>,
    pub transfer: VerifyingKey<N>,
    pub inclusion: VerifyingKey<N>,
    pub fee: VerifyingKey<N>,
}

pub fn verifiers(process: &Process<N>, fixture: &Fixture) -> Result<Verifiers> {
    let transfer_bytes = TransferPrivateVerifier::load_bytes()?;
    let inclusion_bytes = InclusionVerifier::load_bytes()?;
    let fee_bytes = FeePublicVerifier::load_bytes()?;
    let transfer: VerifyingKey<N> = decode(&transfer_bytes)?;
    let inclusion: VerifyingKey<N> = decode(&inclusion_bytes)?;
    let fee: VerifyingKey<N> = decode(&fee_bytes)?;
    let transition = fixture.execution.peek()?;
    let transfer_process =
        process.get_verifying_key(*transition.program_id(), *transition.function_name())?;
    let inclusion_network = N::inclusion_verifying_key();
    let fee_process =
        process.get_verifying_key(*fixture.fee.program_id(), *fixture.fee.function_name())?;

    ensure!(transfer.num_variables() == 80_412 && transfer_process.num_variables() == 62_433);
    ensure!(fee.num_variables() == 17_465 && fee_process.num_variables() == 12_939);
    ensure!(inclusion.num_variables() == 165_619);
    ensure!(
        transfer_process.num_variables()
            == transfer.circuit_info.num_public_and_private_variables as u64
            && fee_process.num_variables()
                == fee.circuit_info.num_public_and_private_variables as u64
    );
    ensure!(
        *transfer == *transfer_process,
        "transfer Varuna key differs from the reference process"
    );
    ensure!(
        &*inclusion == inclusion_network.as_ref(),
        "inclusion Varuna key differs from the reference network"
    );
    ensure!(
        *fee == *fee_process,
        "fee Varuna key differs from the reference process"
    );
    ensure!(
        transfer.id < inclusion.id,
        "execution must order transfer before V1 inclusion"
    );
    ensure!(fee.id != transfer.id && fee.id != inclusion.id);

    type Ahp = AHPForR1CS<Fr, VarunaHidingMode>;
    let mut bounds = BTreeSet::new();
    let mut minimum = 0;
    for (key, expected_shape) in [
        (&transfer, [32, 62_433, 62_462, 121_400, 135_545, 94_474]),
        (&inclusion, [8, 134_635, 134_839, 290_348, 173_864, 241_147]),
        (&fee, [16, 12_939, 12_931, 30_588, 41_289, 17_214]),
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
        transfer_bytes,
        inclusion_bytes,
        fee_bytes,
        transfer,
        inclusion,
        fee,
    })
}

pub fn verify_package(
    process: &Process<N>,
    fixture: &Fixture,
    execution_wire: &[u8],
    fee_wire: &[u8],
    transaction_wire: &[u8],
) -> Result<Transaction<N>> {
    let execution: Execution<N> = decode(execution_wire)?;
    let fee: Fee<N> = decode(fee_wire)?;
    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id == fixture.execution.to_execution_id()?);
    ensure!(fee.deployment_or_execution_id()? == execution_id);
    ensure!(execution.global_state_root() == fixture.path.global_state_root());
    ensure!(fee.global_state_root() == execution.global_state_root());
    ensure!(execution.size_in_bytes()? == fixture.proved_execution_size);
    ensure!(execution.len() == 1);
    check_proof_frame(
        fixture.execution.to_bytes_le()?,
        execution.proof(),
        execution_wire,
        &[1, 1],
    )
    .context("execution proof framing")?;
    check_proof_frame(fixture.fee.to_bytes_le()?, fee.proof(), fee_wire, &[1])
        .context("fee proof framing")?;
    let (minimum, (storage, finalize)) = execution_cost(process, &execution, CONSENSUS)?;
    ensure!((minimum, storage, finalize) == (BASE_FEE, STORAGE_FEE, FINALIZE_FEE));
    ensure!(*fee.base_amount()? == minimum);
    ensure!(*fee.priority_amount()? == PRIORITY);
    ensure!(*fee.amount()? == minimum + PRIORITY);

    Process::verify_execution(
        CONSENSUS,
        VarunaVersion::V3,
        InclusionVersion::V1,
        &execution,
        &process.get_stacks(execution.transitions(), false)?,
    )
    .context("snarkVM rejected the private transfer execution proof")?;
    process
        .verify_fee(
            CONSENSUS,
            VarunaVersion::V3,
            InclusionVersion::V1,
            &fee,
            execution_id,
        )
        .context("snarkVM rejected the public fee proof")?;

    let expected = Transaction::from_execution(execution, Some(fee))?;
    let actual: Transaction<N> = decode(transaction_wire)?;
    ensure!(actual.id() == expected.id());
    ensure!(expected.to_bytes_le()? == transaction_wire);
    ensure!(actual.id() == fixture.transaction.id());
    Ok(actual)
}

fn decode<T: FromBytes + ToBytes>(bytes: &[u8]) -> Result<T> {
    let mut reader = Cursor::new(bytes);
    let value = T::read_le(&mut reader)?;
    ensure!(reader.position() == bytes.len() as u64);
    ensure!(value.to_bytes_le()? == bytes);
    Ok(value)
}

fn check_proof_frame(
    mut unproved: Vec<u8>,
    proof: Option<&Proof<N>>,
    wire: &[u8],
    expected_batch: &[usize],
) -> Result<()> {
    let proof = proof.context("missing proof")?;
    ensure!(proof.is_hiding() && proof.batch_sizes() == expected_batch);
    let proof = proof.to_bytes_le()?;
    ensure!(
        proof.first() == Some(&1),
        "unexpected proof wrapper version"
    );
    ensure!(unproved.pop() == Some(0), "expected absent proof tag");
    unproved.push(1);
    unproved.extend_from_slice(&proof);
    ensure!(unproved == wire, "canonical proof-bearing bytes differ");
    Ok(())
}
