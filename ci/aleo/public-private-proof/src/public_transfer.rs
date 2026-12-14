pub(super) mod official;
mod reference;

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
use snarkvm_synthesizer_process::Process;
use snarkvm_synthesizer_program::Program;
use snarkvm_utilities::ToBytes;

use super::{field, support, N};
use reference::{
    Fixture, AMOUNT, BASE_FEE, FINALIZE_FEE, PRIORITY, STORAGE_FEE, TRUSTED_STATE_ROOT,
};

pub(super) fn verify() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let fixture = reference::fixture(&process)?;
    let package = prepare(&fixture)?;
    let verifiers = official::verifiers(&process, &fixture)?;
    let keys = MainnetTransferPublicProofKeys::from_verifier_bytes(
        &verifiers.transfer_bytes,
        &verifiers.fee_bytes,
    )
    .map_err(|err| anyhow!("load pinned public transfer and fee verifier keys: {err:?}"))?;
    let capacity = package
        .required_prover_g1_powers()
        .map_err(|err| anyhow!("native package SRS capacity: {err:?}"))?;
    ensure!(capacity == official::G1_CAPACITY);

    let params =
        support::official_params_for_keys(&[&verifiers.transfer, &verifiers.fee], capacity)?;
    ensure!(params.powers_g1.len() == official::G1_CAPACITY);

    let entropy: [u8; 32] = rand::random();
    let proved = prove_transfer_public(package, &params, &keys, &entropy)
        .map_err(|err| anyhow!("prove native public transfer package: {err:?}"))?;
    let transaction_wire = proved
        .transaction_wire()
        .map_err(|err| anyhow!("encode native proved public transfer transaction: {err:?}"))?;
    let decoded = official::verify_package(
        &process,
        &fixture,
        proved.execution_wire(),
        proved.fee_wire(),
        &transaction_wire,
    )?;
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
