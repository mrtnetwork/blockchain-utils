extern crate alloc;

mod connector;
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
        prepare_split, prove_split, MainnetSplitProofKeys, PreparedSplitPackage, SplitPackageInputs,
    },
    StatePathValue,
};
use bu_varuna::keys::aleo::AleoPrivateKey;
use snarkvm_synthesizer_process::Process;
use snarkvm_utilities::ToBytes;

use reference::{field, Fixture, AMOUNT, BALANCE, N};

fn main() -> Result<()> {
    let mut arguments = std::env::args().skip(1);
    match (arguments.next().as_deref(), arguments.next()) {
        (None, None) => {}
        (Some("upgrade"), None) => return reference::upgrade::run(),
        (Some("upgrade-v1"), None) => return reference::upgrade::v1::run(),
        (Some("upgrade-native-c"), None) => return reference::upgrade::native::run(),
        (Some("upgrade-wasm-material"), Some(path)) if arguments.next().is_none() => {
            return reference::upgrade::wasm::material(path.as_ref());
        }
        (Some("upgrade-wasm-verify"), Some(path)) if arguments.next().is_none() => {
            return reference::upgrade::wasm::verify(path.as_ref());
        }
        _ => anyhow::bail!("unknown oracle mode or argument count"),
    }

    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let fixture = reference::fixture(&process)?;
    let prepared = prepare(&fixture)?;
    let verifiers = official::verifiers(&process, &fixture)?;
    let keys = MainnetSplitProofKeys::from_verifier_bytes(
        &verifiers.split_bytes,
        &verifiers.inclusion_bytes,
    )
    .map_err(|err| anyhow!("load pinned native split verifier keys: {err:?}"))?;
    let capacity = prepared
        .required_prover_g1_powers()
        .map_err(|err| anyhow!("native split SRS capacity: {err:?}"))?;
    ensure!(capacity == official::G1_CAPACITY);
    let params =
        support::official_params_for_keys(&[&verifiers.split, &verifiers.inclusion], capacity)?;
    ensure!(params.powers_g1.len() == capacity);
    let entropy: [u8; 32] = rand::random();
    let proved = prove_split(prepared, &params, &keys, &entropy)
        .map_err(|err| anyhow!("prove native split: {err:?}"))?;
    let transaction = proved
        .transaction_wire()
        .map_err(|err| anyhow!("encode native proved split transaction: {err:?}"))?;
    let decoded =
        official::verify_package(&process, &fixture, proved.execution_wire(), &transaction)?;
    ensure!(
        proved
            .execution_id()
            .ct_eq(&field(&fixture.execution.to_execution_id()?)?)
            == 1
    );
    ensure!(proved.transaction_id().ct_eq(&field(&decoded.id())?) == 1);
    println!("Mainnet sole-split execution proof and fee-absent transaction verified");
    Ok(())
}

fn prepare(fixture: &Fixture) -> Result<PreparedSplitPackage> {
    let private_key = AleoPrivateKey::from_seed(Fr::one())
        .map_err(|err| anyhow!("derive synthetic native key: {err:?}"))?;
    let state_path = StatePathValue::from_bytes_le(&fixture.path.to_bytes_le()?)
        .map_err(|err| anyhow!("decode synthetic state path: {err:?}"))?;
    let record = CreditsPlaintextRecord {
        owner: point(&fixture.owner)?,
        microcredits: BALANCE,
        nonce: point(fixture.record.nonce())?,
        version: CreditsRecordVersion::V1,
    };
    let package = prepare_split(&SplitPackageInputs {
        private_key: &private_key,
        record: &record,
        amount: AMOUNT,
        request_nonce: reference::request_nonce()?,
        state_path: &state_path,
        expected_global_state_root: reference::trusted_global_state_root()?,
    })
    .map_err(|err| anyhow!("prepare native sole split: {err:?}"))?;
    let transition = fixture.execution.peek()?;
    ensure!(package.main_wire() == transition.to_bytes_le()?);
    ensure!(package.execution_wire() == fixture.execution.to_bytes_le()?);
    ensure!(
        package
            .transaction_wire()
            .map_err(|err| anyhow!("encode unproved split: {err:?}"))?
            == fixture.transaction.to_bytes_le()?
    );
    ensure!(package.main_transition_id().ct_eq(&field(transition.id())?) == 1);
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
    ensure!(equal_fields(
        package.main_public_inputs(),
        &fixture.main_public
    ));
    ensure!(equal_fields(
        &package.inclusion_public_inputs(),
        &fixture.inclusion_public
    ));
    println!("Canonical unproved sole split and both public vectors match snarkVM");
    Ok(package)
}

fn equal_fields(left: &[Fr], right: &[Fr]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(a, b)| a.ct_eq(b) == 1)
}

fn point(value: &impl ToBytes) -> Result<EdwardsBls12Point> {
    EdwardsBls12Point::from_bytes(&value.to_bytes_le()?)
        .map_err(|err| anyhow!("decode reference Edwards point: {err:?}"))
}
