mod official;
mod reference;
#[path = "../../inclusion-proof/src/support.rs"]
#[allow(dead_code)]
mod support;

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::{bls12_377::Fr, CurvePoint, EdwardsBls12Point};
use bu_exec::{
    credits_record::{CreditsPlaintextRecord, CreditsRecordVersion},
    package::{
        prepare_public_to_private_with_private_fee, prove_public_to_private_with_private_fee,
        MainnetPublicToPrivateWithPrivateFeeProofKeys,
        PreparedPublicToPrivateWithPrivateFeePackage, PublicToPrivatePackageInputs,
        PublicToPrivateWithPrivateFeeInputs,
    },
    program::parse_program,
    StatePathValue,
};
use bu_varuna::keys::aleo::AleoPrivateKey;
use snarkvm_synthesizer_process::Process;
use snarkvm_synthesizer_program::Program;
use snarkvm_utilities::ToBytes;

use reference::{
    field, Fixture, AMOUNT, BASE_FEE, FEE_BALANCE, FINALIZE_FEE, N, PRIORITY, STORAGE_FEE,
};

fn main() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let fixture = reference::fixture(&process)?;
    let package = prepare(&fixture)?;
    let verifiers = official::verifiers(&process, &fixture)?;
    let keys = MainnetPublicToPrivateWithPrivateFeeProofKeys::from_verifier_bytes(
        &verifiers.transfer_bytes,
        &verifiers.fee_bytes,
        &verifiers.inclusion_bytes,
    )
    .map_err(|err| anyhow!("load pinned native verifier keys: {err:?}"))?;
    let capacity = package
        .required_prover_g1_powers()
        .map_err(|err| anyhow!("native package SRS capacity: {err:?}"))?;
    ensure!(capacity == official::G1_CAPACITY);
    let params = support::official_params_for_keys(
        &[&verifiers.transfer, &verifiers.fee, &verifiers.inclusion],
        capacity,
    )?;
    ensure!(params.powers_g1.len() == capacity);
    let entropy: [u8; 32] = rand::random();
    let proved = prove_public_to_private_with_private_fee(package, &params, &keys, &entropy)
        .map_err(|err| anyhow!("prove native transfer and private fee: {err:?}"))?;
    let transaction_wire = proved
        .transaction_wire()
        .map_err(|err| anyhow!("encode native proved transaction: {err:?}"))?;
    let decoded = official::verify_package(
        &process,
        &fixture,
        proved.execution_wire(),
        proved.fee_wire(),
        &transaction_wire,
    )?;
    ensure!(proved.transaction_id().ct_eq(&field(&decoded.id())?) == 1);
    println!("Mainnet public-to-private execution and private fee proofs verified");
    Ok(())
}

fn prepare(fixture: &Fixture) -> Result<PreparedPublicToPrivateWithPrivateFeePackage> {
    let program = parse_program(&Program::<N>::credits()?.to_string())
        .map_err(|err| anyhow!("parse reference credits program: {err:?}"))?;
    let private_key = AleoPrivateKey::from_seed(Fr::one())
        .map_err(|err| anyhow!("derive synthetic native key: {err:?}"))?;
    let (main_nonce, fee_nonce) = reference::request_nonces()?;
    let state_path = StatePathValue::from_bytes_le(&fixture.path.to_bytes_le()?)
        .map_err(|err| anyhow!("decode synthetic state path: {err:?}"))?;
    let record = CreditsPlaintextRecord {
        owner: point(&fixture.owner)?,
        microcredits: FEE_BALANCE,
        nonce: point(fixture.record.nonce())?,
        version: CreditsRecordVersion::V1,
    };
    let package = prepare_public_to_private_with_private_fee(
        &PublicToPrivateWithPrivateFeeInputs {
            transfer: PublicToPrivatePackageInputs {
                private_key: &private_key,
                recipient: point(&fixture.recipient)?,
                amount: AMOUNT,
                priority_fee: PRIORITY,
                main_nonce,
                fee_nonce,
                expected_global_state_root: reference::trusted_global_state_root()?,
            },
            fee_record: &record,
            fee_state_path: &state_path,
        },
        &program,
    )
    .map_err(|err| anyhow!("prepare native transfer and private fee: {err:?}"))?;
    let main = fixture.execution.peek()?;
    let fee = fixture.fee.transition();
    ensure!(package.main_wire() == main.to_bytes_le()?);
    ensure!(package.fee_wire() == fee.to_bytes_le()?);
    ensure!(package.execution_wire() == fixture.execution.to_bytes_le()?);
    ensure!(
        package
            .fee_envelope_wire()
            .map_err(|err| anyhow!("encode native unproved private fee: {err:?}"))?
            == fixture.fee.to_bytes_le()?
    );
    ensure!(
        package
            .transaction_wire()
            .map_err(|err| anyhow!("encode native unproved transaction: {err:?}"))?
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
    ensure!(package.priority_fee() == PRIORITY);
    ensure!(equal_fields(
        package.main_public_inputs(),
        &fixture.main_public
    ));
    ensure!(equal_fields(
        package.fee_public_inputs(),
        &fixture.fee_public
    ));
    ensure!(equal_fields(
        &package.fee_inclusion_public_inputs(),
        &fixture.fee_inclusion_public,
    ));
    println!("Canonical unproved transfer, private fee and all three public vectors match snarkVM");
    Ok(package)
}

fn equal_fields(left: &[Fr], right: &[Fr]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(a, b)| a.ct_eq(b) == 1)
}

fn point(value: &impl ToBytes) -> Result<EdwardsBls12Point> {
    EdwardsBls12Point::from_bytes(&value.to_bytes_le()?)
        .map_err(|err| anyhow!("decode reference Edwards point: {err:?}"))
}
