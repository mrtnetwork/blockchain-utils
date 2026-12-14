mod reference;

use std::collections::BTreeSet;

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::{bls12_377::Fr, CurvePoint, EdwardsBls12Point};
use bu_exec::{
    package::{
        prepare_transfer_public, prove_transfer_public, MainnetTransferPublicProofKeys,
        PreparedTransferPublicPackage, TransferPublicPackageInputs,
    },
    program::parse_program,
};
use bu_varuna::keys::aleo::AleoPrivateKey;
use snarkvm_algorithms::snark::varuna::{AHPForR1CS, VarunaHidingMode, VarunaVersion};
use snarkvm_curves::bls12_377::Fr as SnarkFr;
use snarkvm_ledger_block::{Execution, Fee, Transaction};
use snarkvm_parameters::mainnet::{FeePublicVerifier, TransferPublicVerifier};
use snarkvm_synthesizer_process::{execution_cost, InclusionVersion, Process};
use snarkvm_synthesizer_program::Program;
use snarkvm_synthesizer_snark::VerifyingKey;
use snarkvm_utilities::ToBytes;

use super::{canonical, check_process_verifier, check_proof_frame, field, support, N};
use reference::{
    Fixture, AMOUNT, BASE_FEE, CONSENSUS, FINALIZE_FEE, PRIORITY, STORAGE_FEE, TRUSTED_STATE_ROOT,
};

const G1_CAPACITY: usize = 65_536;
const SHIFT_BOUNDS: [usize; 3] = [16_382, 32_766, 65_534];

pub(super) fn verify() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let fixture = reference::fixture(&process)?;
    let package = prepare(&fixture)?;
    let transfer_bytes = TransferPublicVerifier::load_bytes()?;
    let fee_bytes = FeePublicVerifier::load_bytes()?;
    let keys = MainnetTransferPublicProofKeys::from_verifier_bytes(&transfer_bytes, &fee_bytes)
        .map_err(|err| anyhow!("load pinned public transfer and fee verifier keys: {err:?}"))?;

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
    let capacity = package
        .required_prover_g1_powers()
        .map_err(|err| anyhow!("native package SRS capacity: {err:?}"))?;
    ensure!(capacity == G1_CAPACITY);
    let mut bounds = BTreeSet::new();
    for key in [&transfer, &fee] {
        let shape = key.circuit_info;
        ensure!(shape.max_degree::<SnarkFr, VarunaHidingMode>()? + 1 == G1_CAPACITY);
        bounds.extend(AHPForR1CS::<SnarkFr, VarunaHidingMode>::get_degree_bounds(
            &shape,
        )?);
    }
    ensure!(bounds.into_iter().eq(SHIFT_BOUNDS));
    let params = support::official_params_for_keys(&[&transfer, &fee], capacity)?;
    ensure!(params.powers_g1.len() == G1_CAPACITY);

    let entropy: [u8; 32] = rand::random();
    let proved = prove_transfer_public(package, &params, &keys, &entropy)
        .map_err(|err| anyhow!("prove native public transfer package: {err:?}"))?;
    let execution: Execution<N> = canonical(proved.execution_wire())?;
    let fee: Fee<N> = canonical(proved.fee_wire())?;
    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id == fixture.execution.to_execution_id()?);
    ensure!(execution.global_state_root() == fixture.execution.global_state_root());
    ensure!(fee.global_state_root() == execution.global_state_root());
    ensure!(fee.deployment_or_execution_id()? == execution_id);
    ensure!(fee.is_fee_public() && fee.payer() == Some(fixture.payer));
    ensure!(execution.size_in_bytes()? == STORAGE_FEE);
    ensure!(proved.fee_wire().len() == 1_416);
    check_proof_frame(
        fixture.execution.to_bytes_le()?,
        execution.proof(),
        proved.execution_wire(),
    )
    .context("public transfer proof framing")?;
    check_proof_frame(fixture.fee.to_bytes_le()?, fee.proof(), proved.fee_wire())
        .context("public fee proof framing")?;
    let (minimum, (storage, finalize)) = execution_cost(&process, &execution, CONSENSUS)?;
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
    let transaction_wire = proved
        .transaction_wire()
        .map_err(|err| anyhow!("encode native proved public transfer transaction: {err:?}"))?;
    ensure!(transaction_wire.len() == 2_871);
    let decoded: Transaction<N> = canonical(&transaction_wire)?;
    ensure!(transaction.to_bytes_le()? == transaction_wire);
    ensure!(decoded.id() == transaction.id() && decoded.id() == fixture.transaction.id());
    ensure!(proved.transaction_id().ct_eq(&field(&decoded.id())?) == 1);
    println!("Mainnet public transfer execution and fee proofs verified");
    Ok(())
}

fn prepare(fixture: &Fixture) -> Result<PreparedTransferPublicPackage> {
    let program = parse_program(&Program::<N>::credits()?.to_string())
        .map_err(|err| anyhow!("parse reference credits program: {err:?}"))?;
    let private_key = AleoPrivateKey::from_seed(Fr::one())
        .map_err(|err| anyhow!("derive synthetic native signer: {err:?}"))?;
    let recipient = EdwardsBls12Point::from_bytes(&fixture.recipient.to_bytes_le()?)
        .map_err(|err| anyhow!("decode reference Edwards recipient: {err:?}"))?;
    let (main_nonce, fee_nonce) = reference::request_nonces()?;
    let expected_global_state_root = Fr::from_u64(TRUSTED_STATE_ROOT);
    ensure!(expected_global_state_root.ct_eq(&field(&fixture.execution.global_state_root())?) == 1);
    let package = prepare_transfer_public(
        &TransferPublicPackageInputs {
            private_key: &private_key,
            recipient,
            amount: AMOUNT,
            priority_fee: PRIORITY,
            main_nonce,
            fee_nonce,
            expected_global_state_root,
        },
        &program,
    )
    .map_err(|err| anyhow!("prepare native public transfer package: {err:?}"))?;

    let main = fixture.execution.peek()?;
    let fee = fixture.fee.transition();
    ensure!(package.main_wire() == main.to_bytes_le()?);
    ensure!(package.fee_wire() == fee.to_bytes_le()?);
    ensure!(package.execution_wire() == fixture.execution.to_bytes_le()?);
    ensure!(
        package
            .fee_envelope_wire()
            .map_err(|err| anyhow!("encode unproved fee: {err:?}"))?
            == fixture.fee.to_bytes_le()?
    );
    ensure!(
        package
            .transaction_wire()
            .map_err(|err| anyhow!("encode unproved transfer: {err:?}"))?
            == fixture.transaction.to_bytes_le()?
    );
    ensure!(package.main_transition_id().ct_eq(&field(main.id())?) == 1);
    ensure!(package.fee_transition_id().ct_eq(&field(fee.id())?) == 1);
    ensure!(
        package
            .execution_id()
            .ct_eq(&field(&fixture.execution.to_execution_id()?)?)
            == 1
    );
    ensure!(
        package
            .transaction_id()
            .ct_eq(&field(&fixture.transaction.id())?)
            == 1
    );
    let cost = package.cost();
    ensure!((cost.total, cost.storage, cost.finalize) == (BASE_FEE, STORAGE_FEE, FINALIZE_FEE));
    package
        .check_reference_public_inputs(&fixture.main_public_inputs, &fixture.fee_public_inputs)
        .map_err(|err| {
            anyhow!("public transfer or fee assignment differs from snarkVM: {err:?}")
        })?;
    Ok(package)
}
