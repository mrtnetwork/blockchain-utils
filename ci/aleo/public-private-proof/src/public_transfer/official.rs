use std::collections::BTreeSet;

use anyhow::{ensure, Context, Result};
use snarkvm_algorithms::snark::varuna::{AHPForR1CS, VarunaHidingMode, VarunaVersion};
use snarkvm_curves::bls12_377::Fr as SnarkFr;
use snarkvm_ledger_block::{Execution, Fee, Transaction};
use snarkvm_parameters::mainnet::{FeePublicVerifier, TransferPublicVerifier};
use snarkvm_synthesizer_process::{execution_cost, InclusionVersion, Process};
use snarkvm_synthesizer_snark::{Proof, VerifyingKey};
use snarkvm_utilities::ToBytes;

use super::super::{canonical, N};
use super::reference::{Fixture, BASE_FEE, CONSENSUS, FINALIZE_FEE, PRIORITY, STORAGE_FEE};

pub(crate) const G1_CAPACITY: usize = 65_536;
const SHIFT_BOUNDS: [usize; 3] = [16_382, 32_766, 65_534];

pub(crate) struct Verifiers {
    pub transfer_bytes: Vec<u8>,
    pub fee_bytes: Vec<u8>,
    pub(super) transfer: VerifyingKey<N>,
    pub(super) fee: VerifyingKey<N>,
}

pub(crate) fn verifiers(process: &Process<N>, fixture: &Fixture) -> Result<Verifiers> {
    let transfer_bytes = TransferPublicVerifier::load_bytes()?;
    let fee_bytes = FeePublicVerifier::load_bytes()?;
    ensure!(transfer_bytes.len() == 673 && fee_bytes.len() == 673);
    let transfer: VerifyingKey<N> = canonical(&transfer_bytes)?;
    let fee: VerifyingKey<N> = canonical(&fee_bytes)?;
    let main = fixture.execution.peek()?;
    check_process_verifier(
        "public transfer",
        &transfer,
        &process.get_verifying_key(*main.program_id(), *main.function_name())?,
        17_012,
        [16, 12_337, 12_326, 28_244, 38_007, 16_680],
    )?;
    check_process_verifier(
        "public fee",
        &fee,
        &process.get_verifying_key(*fixture.fee.program_id(), *fixture.fee.function_name())?,
        17_465,
        [16, 12_939, 12_931, 30_588, 41_289, 17_214],
    )?;
    ensure!(transfer.id != fee.id);
    let mut bounds = BTreeSet::new();
    for key in [&transfer, &fee] {
        let shape = key.circuit_info;
        ensure!(shape.max_degree::<SnarkFr, VarunaHidingMode>()? + 1 == G1_CAPACITY);
        bounds.extend(AHPForR1CS::<SnarkFr, VarunaHidingMode>::get_degree_bounds(
            &shape,
        )?);
    }
    ensure!(bounds.into_iter().eq(SHIFT_BOUNDS));
    Ok(Verifiers {
        transfer_bytes,
        fee_bytes,
        transfer,
        fee,
    })
}

pub(crate) fn verify_package(
    process: &Process<N>,
    fixture: &Fixture,
    execution_wire: &[u8],
    fee_wire: &[u8],
    transaction_wire: &[u8],
) -> Result<Transaction<N>> {
    let execution: Execution<N> = canonical(execution_wire)?;
    let fee: Fee<N> = canonical(fee_wire)?;
    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id == fixture.execution.to_execution_id()?);
    ensure!(execution.global_state_root() == fixture.execution.global_state_root());
    ensure!(fee.global_state_root() == execution.global_state_root());
    ensure!(fee.deployment_or_execution_id()? == execution_id);
    ensure!(fee.is_fee_public() && fee.payer() == Some(fixture.payer));
    ensure!(execution.size_in_bytes()? == STORAGE_FEE);
    ensure!(fee_wire.len() == 1_416);
    check_proof_frame(
        fixture.execution.to_bytes_le()?,
        execution.proof(),
        execution_wire,
    )
    .context("public transfer proof framing")?;
    check_proof_frame(fixture.fee.to_bytes_le()?, fee.proof(), fee_wire)
        .context("public fee proof framing")?;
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
    .context("snarkVM rejected the public transfer execution proof")?;
    process
        .verify_fee(
            CONSENSUS,
            VarunaVersion::V3,
            InclusionVersion::V1,
            &fee,
            execution_id,
        )
        .context("snarkVM rejected the public fee proof")?;

    let transaction = Transaction::from_execution(execution, Some(fee))?;
    ensure!(transaction_wire.len() == 2_871);
    let decoded: Transaction<N> = canonical(transaction_wire)?;
    ensure!(transaction.to_bytes_le()? == transaction_wire);
    ensure!(decoded.id() == transaction.id() && decoded.id() == fixture.transaction.id());
    Ok(decoded)
}

pub(crate) fn check_process_verifier(
    role: &str,
    artifact: &VerifyingKey<N>,
    process_key: &VerifyingKey<N>,
    artifact_variables: u64,
    expected_shape: [usize; 6],
) -> Result<()> {
    // Process::load wraps the published built-in Varuna key with the number of
    // public and private variables, excluding constants.
    let shape = process_key.circuit_info;
    ensure!(artifact.num_variables() == artifact_variables);
    ensure!(process_key.num_variables() == shape.num_public_and_private_variables as u64);
    ensure!(
        &**artifact == &**process_key && process_key.circuit_commitments.len() == 12,
        "{role} Varuna verifier differs from the reference process key"
    );
    ensure!(
        [
            shape.num_public_inputs,
            shape.num_public_and_private_variables,
            shape.num_constraints,
            shape.num_non_zero_a,
            shape.num_non_zero_b,
            shape.num_non_zero_c,
        ] == expected_shape,
        "{role} circuit shape differs from the pinned verifier"
    );
    Ok(())
}

pub(crate) fn check_proof_frame(
    mut unproved: Vec<u8>,
    proof: Option<&Proof<N>>,
    wire: &[u8],
) -> Result<()> {
    let proof = proof.context("missing proof")?;
    ensure!(proof.is_hiding() && proof.batch_sizes() == [1]);
    let proof = proof.to_bytes_le()?;
    ensure!(proof.first() == Some(&1), "unexpected proof version");
    ensure!(unproved.pop() == Some(0), "expected absent proof tag");
    unproved.push(1);
    unproved.extend_from_slice(&proof);
    ensure!(unproved == wire, "canonical proof-bearing bytes differ");
    Ok(())
}
