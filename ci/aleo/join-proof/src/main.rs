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
        prepare_join, prove_join, JoinPackageInputs, MainnetJoinProofKeys, PreparedJoinPackage,
    },
    program::parse_program,
    StatePathValue,
};
use bu_varuna::keys::aleo::AleoPrivateKey;
use snarkvm_synthesizer_process::Process;
use snarkvm_synthesizer_program::Program;
use snarkvm_utilities::ToBytes;

use reference::{field, Fixture, BALANCES, BASE_FEE, FINALIZE_FEE, N, PRIORITY, STORAGE_FEE};

fn main() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let fixture = reference::fixture(&process)?;
    let package = prepare(&fixture)?;
    let verifiers = official::verifiers(&process, &fixture)?;
    let keys = MainnetJoinProofKeys::from_verifier_bytes(
        &verifiers.join_bytes,
        &verifiers.inclusion_bytes,
        &verifiers.fee_bytes,
    )
    .map_err(|err| anyhow!("load pinned native verifier keys: {err:?}"))?;
    let capacity = package
        .required_prover_g1_powers()
        .map_err(|err| anyhow!("native package SRS capacity: {err:?}"))?;
    ensure!(capacity == official::G1_CAPACITY);
    let params = support::official_params_for_keys(
        &[&verifiers.join, &verifiers.inclusion, &verifiers.fee],
        capacity,
    )?;
    ensure!(params.powers_g1.len() == capacity);
    println!("Proving the synthetic Mainnet join, two V1 memberships, and public fee");
    let entropy: [u8; 32] = rand::random();
    let proved = prove_join(package, &params, &keys, &entropy)
        .map_err(|err| anyhow!("prove native package: {err:?}"))?;
    let transaction_wire = proved
        .transaction_wire()
        .map_err(|err| anyhow!("encode native proved transaction: {err:?}"))?;
    let transaction = official::verify_package(
        &process,
        &fixture,
        proved.execution_wire(),
        proved.fee_wire(),
        &transaction_wire,
    )?;
    ensure!(proved.transaction_id().ct_eq(&field(&transaction.id())?) == 1);
    println!("Mainnet join execution and fee proofs verified");
    Ok(())
}

fn prepare(fixture: &Fixture) -> Result<PreparedJoinPackage> {
    let program = parse_program(&Program::<N>::credits()?.to_string())
        .map_err(|err| anyhow!("parse reference credits program: {err:?}"))?;
    let private_key = AleoPrivateKey::from_seed(Fr::one())
        .map_err(|err| anyhow!("derive synthetic native key: {err:?}"))?;
    let record = |index: usize| -> Result<CreditsPlaintextRecord> {
        Ok(CreditsPlaintextRecord {
            owner: point(&fixture.payer)?,
            microcredits: BALANCES[index],
            nonce: point(fixture.consumed[index].nonce())?,
            version: CreditsRecordVersion::V1,
        })
    };
    let records = [record(0)?, record(1)?];
    let path = |index: usize| -> Result<StatePathValue> {
        StatePathValue::from_bytes_le(&fixture.paths[index].to_bytes_le()?)
            .map_err(|err| anyhow!("decode synthetic state path: {err:?}"))
    };
    let paths = [path(0)?, path(1)?];
    let (main_nonce, fee_nonce) = reference::request_nonces()?;
    let expected_global_state_root = reference::trusted_global_state_root()?;
    let package = prepare_join(
        &JoinPackageInputs {
            private_key: &private_key,
            records: [(&records[0], &paths[0]), (&records[1], &paths[1])],
            priority_fee: PRIORITY,
            main_nonce,
            fee_nonce,
            expected_global_state_root,
        },
        &program,
    )
    .map_err(|err| anyhow!("prepare native package: {err:?}"))?;
    let main_transition = fixture.execution.peek()?;
    let fee_transition = fixture.fee.transition();
    ensure!(package.main_wire() == main_transition.to_bytes_le()?);
    ensure!(package.fee_wire() == fee_transition.to_bytes_le()?);
    ensure!(package.execution_wire() == fixture.execution.to_bytes_le()?);
    ensure!(
        package
            .main_transition_id()
            .ct_eq(&field(main_transition.id())?)
            == 1
    );
    ensure!(
        package
            .fee_transition_id()
            .ct_eq(&field(fee_transition.id())?)
            == 1
    );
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
    ensure!(package.priority_fee() == PRIORITY);
    let cost = package.cost();
    ensure!((cost.total, cost.storage, cost.finalize) == (BASE_FEE, STORAGE_FEE, FINALIZE_FEE));
    ensure!(equal_fields(
        package.main_public_inputs(),
        &fixture.main_public
    ));
    ensure!(equal_fields(
        package.fee_public_inputs(),
        &fixture.fee_public
    ));
    let inclusion = package.inclusion_public_inputs();
    for (index, (actual, expected)) in inclusion.iter().zip(&fixture.inclusion_public).enumerate() {
        ensure!(
            equal_fields(actual, expected),
            "inclusion instance {index} public inputs differ"
        );
    }
    println!("Canonical join transition, fee, and all four public vectors match snarkVM");
    Ok(package)
}

fn equal_fields(left: &[Fr], right: &[Fr]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(a, b)| a.ct_eq(b) == 1)
}

fn point(value: &impl ToBytes) -> Result<EdwardsBls12Point> {
    EdwardsBls12Point::from_bytes(&value.to_bytes_le()?)
        .map_err(|err| anyhow!("decode reference Edwards point: {err:?}"))
}
