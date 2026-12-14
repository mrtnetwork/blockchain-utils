mod reference;
#[path = "../../inclusion-proof/src/support.rs"]
#[allow(dead_code)]
mod support;

use std::io::Cursor;

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::{bls12_377::Fr, CurvePoint, EdwardsBls12Point};
use bu_exec::{
    credits_record::{CreditsPlaintextRecord, CreditsRecordVersion},
    package::{
        prepare_private_to_public, prove_private_to_public, MainnetPrivateToPublicProofKeys,
        PreparedPrivateToPublicPackage, PrivateToPublicPackageInputs,
    },
    program::parse_program,
    StatePathValue,
};
use bu_varuna::keys::aleo::AleoPrivateKey;
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_console_account::Address;
use snarkvm_console_network::Network;
use snarkvm_ledger_block::{Execution, Fee, Transaction};
use snarkvm_parameters::mainnet::{
    FeePublicVerifier, InclusionVerifier, TransferPrivateToPublicVerifier,
};
use snarkvm_synthesizer_process::{execution_cost, InclusionVersion, Process};
use snarkvm_synthesizer_program::Program;
use snarkvm_synthesizer_snark::{Proof, VerifyingKey};
use snarkvm_utilities::{FromBytes, ToBytes};

use reference::{field, Fixture, AMOUNT, BALANCE, CONSENSUS, N, PRIORITY};

fn main() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let fixture = reference::fixture(&process)?;
    let package = prepare(&process, &fixture)?;

    let transfer_bytes = TransferPrivateToPublicVerifier::load_bytes()?;
    let inclusion_bytes = InclusionVerifier::load_bytes()?;
    let fee_bytes = FeePublicVerifier::load_bytes()?;
    let keys = MainnetPrivateToPublicProofKeys::from_verifier_bytes(
        &transfer_bytes,
        &inclusion_bytes,
        &fee_bytes,
    )
    .map_err(|err| anyhow!("load pinned native verifier keys: {err:?}"))?;
    let transfer: VerifyingKey<N> = canonical(&transfer_bytes)?;
    let inclusion: VerifyingKey<N> = canonical(&inclusion_bytes)?;
    let fee: VerifyingKey<N> = canonical(&fee_bytes)?;
    check_process_verifier(
        "transfer",
        &transfer,
        &process.get_verifying_key(
            *fixture.main_request.program_id(),
            *fixture.main_request.function_name(),
        )?,
    )?;
    ensure!(
        &*inclusion == N::inclusion_verifying_key().as_ref(),
        "inclusion verifier differs from the reference network key"
    );
    check_process_verifier(
        "fee",
        &fee,
        &process.get_verifying_key(
            *fixture.fee_request.program_id(),
            *fixture.fee_request.function_name(),
        )?,
    )?;
    ensure!(
        inclusion.id < transfer.id && fee.id != inclusion.id && fee.id != transfer.id,
        "reference package verifier circuit order differs"
    );
    for key in [&inclusion, &transfer, &fee] {
        ensure!(key.circuit_commitments.len() == 12);
    }
    let capacity = package
        .required_prover_g1_powers()
        .map_err(|err| anyhow!("native package SRS capacity: {err:?}"))?;
    let params = support::official_params_for_keys(&[&inclusion, &transfer, &fee], capacity)?;
    println!("Proving the synthetic Mainnet transfer, V1 inclusion, and public fee");
    let entropy: [u8; 32] = rand::random();
    let proved = prove_private_to_public(package, &params, &keys, &entropy)
        .map_err(|err| anyhow!("prove native package: {err:?}"))?;
    let execution: Execution<N> = canonical(proved.execution_wire())?;
    let fee: Fee<N> = canonical(proved.fee_wire())?;
    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id == fixture.execution.to_execution_id()?);
    ensure!(fee.deployment_or_execution_id()? == execution_id);
    ensure!(execution.global_state_root() == fixture.path.global_state_root());
    ensure!(fee.global_state_root() == execution.global_state_root());
    check_proof_frame(
        fixture.execution.to_bytes_le()?,
        execution.proof(),
        proved.execution_wire(),
    )
    .context("execution proof framing")?;
    check_proof_frame(fixture.fee.to_bytes_le()?, fee.proof(), proved.fee_wire())
        .context("fee proof framing")?;
    let (minimum, (storage, finalize)) = execution_cost(&process, &execution, CONSENSUS)?;
    ensure!((minimum, storage, finalize) == (fixture.base_fee, 2174, 652));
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
    .context("snarkVM rejected the execution proof")?;
    process
        .verify_fee(
            CONSENSUS,
            VarunaVersion::V3,
            InclusionVersion::V1,
            &fee,
            execution_id,
        )
        .context("snarkVM rejected the fee proof")?;
    let transaction = Transaction::from_execution(execution, Some(fee))?;
    let transaction_wire = proved
        .transaction_wire()
        .map_err(|err| anyhow!("encode native proved transaction: {err:?}"))?;
    let decoded: Transaction<N> = canonical(&transaction_wire)?;
    ensure!(transaction.to_bytes_le()? == transaction_wire);
    ensure!(decoded.id() == transaction.id());
    ensure!(proved.transaction_id().ct_eq(&field(&transaction.id())?) == 1);
    println!("Mainnet package execution and fee proofs verified");
    Ok(())
}

fn check_process_verifier(
    role: &str,
    artifact: &VerifyingKey<N>,
    process_key: &VerifyingKey<N>,
) -> Result<()> {
    // For built-in credits functions, Process::load counts public and private
    // variables without constants when it wraps the published Varuna key.
    ensure!(
        process_key.num_variables()
            == process_key.circuit_info.num_public_and_private_variables as u64,
        "{role} process verifier variable count differs from its circuit"
    );
    ensure!(
        &**artifact == &**process_key,
        "{role} Varuna verifier differs from the reference process key"
    );
    Ok(())
}

fn prepare(process: &Process<N>, fixture: &Fixture) -> Result<PreparedPrivateToPublicPackage> {
    let program = parse_program(&Program::<N>::credits()?.to_string())
        .map_err(|err| anyhow!("parse reference credits program: {err:?}"))?;
    let private_key = AleoPrivateKey::from_seed(Fr::one())
        .map_err(|err| anyhow!("derive synthetic native key: {err:?}"))?;
    let owner = Address::try_from(&fixture.owner_key)?;
    let record = CreditsPlaintextRecord {
        owner: point(&owner)?,
        microcredits: BALANCE,
        nonce: point(fixture.spend.nonce())?,
        version: CreditsRecordVersion::V1,
    };
    let state_path = StatePathValue::from_bytes_le(&fixture.path.to_bytes_le()?)
        .map_err(|err| anyhow!("decode synthetic state path: {err:?}"))?;
    let (main_nonce, fee_nonce) = reference::request_nonces()?;
    let expected_global_state_root = reference::trusted_global_state_root()?;
    ensure!(expected_global_state_root.ct_eq(&field(&fixture.path.global_state_root())?) == 1);
    let package = prepare_private_to_public(
        &PrivateToPublicPackageInputs {
            private_key: &private_key,
            record: &record,
            recipient: point(&fixture.recipient)?,
            amount: AMOUNT,
            priority_fee: PRIORITY,
            main_nonce,
            fee_nonce,
            state_path: &state_path,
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
    let transaction =
        Transaction::from_execution(fixture.execution.clone(), Some(fixture.fee.clone()))?;
    ensure!(package.transaction_id().ct_eq(&field(&transaction.id())?) == 1);
    let cost = package.cost();
    ensure!((cost.total, cost.storage, cost.finalize) == (fixture.base_fee, 2174, 652));
    ensure!(package.priority_fee() == PRIORITY);

    let transfer_inputs =
        reference::transition_public_inputs(process, &fixture.owner_key, &fixture.main_request)?;
    let fee_inputs =
        reference::transition_public_inputs(process, &fixture.owner_key, &fixture.fee_request)?;
    let inclusion_inputs = reference::inclusion_public_inputs(fixture)?;
    ensure!(equal_fields(package.main_public_inputs(), &transfer_inputs));
    ensure!(equal_fields(package.fee_public_inputs(), &fee_inputs));
    ensure!(equal_fields(
        &package.inclusion_public_inputs(),
        &inclusion_inputs
    ));
    println!("Canonical transitions, fee, and all three circuit public inputs match snarkVM");
    Ok(package)
}

fn equal_fields(left: &[Fr], right: &[Fr]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(a, b)| a.ct_eq(b) == 1)
}

fn point(value: &impl ToBytes) -> Result<EdwardsBls12Point> {
    EdwardsBls12Point::from_bytes(&value.to_bytes_le()?)
        .map_err(|err| anyhow!("decode reference Edwards point: {err:?}"))
}

fn canonical<T: FromBytes + ToBytes>(bytes: &[u8]) -> Result<T> {
    let mut reader = Cursor::new(bytes);
    let value = T::read_le(&mut reader)?;
    ensure!(reader.position() == bytes.len() as u64);
    ensure!(value.to_bytes_le()? == bytes);
    Ok(value)
}

fn check_proof_frame(mut unproved: Vec<u8>, proof: Option<&Proof<N>>, wire: &[u8]) -> Result<()> {
    let proof = proof.context("missing proof")?.to_bytes_le()?;
    ensure!(proof.first() == Some(&1), "unexpected proof version");
    ensure!(unproved.pop() == Some(0), "expected absent proof tag");
    unproved.push(1);
    unproved.extend_from_slice(&proof);
    ensure!(unproved == wire, "canonical proof-bearing bytes differ");
    Ok(())
}
