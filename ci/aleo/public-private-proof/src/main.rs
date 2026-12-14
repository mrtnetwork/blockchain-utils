mod public_transfer;
mod reference;
#[path = "../../inclusion-proof/src/support.rs"]
#[allow(dead_code)]
mod support;

use std::io::Cursor;

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::{bls12_377::Fr, CurvePoint, EdwardsBls12Point};
use bu_exec::{
    package::{
        prepare_public_to_private, prove_public_to_private, MainnetPublicToPrivateProofKeys,
        PreparedPublicToPrivatePackage, PublicToPrivatePackageInputs,
    },
    program::parse_program,
};
use bu_varuna::keys::aleo::AleoPrivateKey;
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_ledger_block::{Execution, Fee, Transaction};
use snarkvm_parameters::mainnet::{FeePublicVerifier, TransferPublicToPrivateVerifier};
use snarkvm_synthesizer_process::{execution_cost, InclusionVersion, Process};
use snarkvm_synthesizer_program::Program;
use snarkvm_synthesizer_snark::{Proof, VerifyingKey};
use snarkvm_utilities::{FromBytes, ToBytes};

use reference::{
    field, Fixture, AMOUNT, BASE_FEE, CONSENSUS, FINALIZE_FEE, N, PRIORITY, STORAGE_FEE,
};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let Some(case) = args.next() else {
        return public_to_private();
    };
    ensure!(
        case == "transfer-public" && args.next().is_none(),
        "unknown proof case"
    );
    public_transfer::verify()
}

fn public_to_private() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let fixture = reference::fixture(&process)?;
    let package = prepare(&fixture)?;

    let transfer_bytes = TransferPublicToPrivateVerifier::load_bytes()?;
    let fee_bytes = FeePublicVerifier::load_bytes()?;
    let keys = MainnetPublicToPrivateProofKeys::from_verifier_bytes(&transfer_bytes, &fee_bytes)
        .map_err(|err| anyhow!("load pinned native verifier keys: {err:?}"))?;
    let transfer: VerifyingKey<N> = canonical(&transfer_bytes)?;
    let fee: VerifyingKey<N> = canonical(&fee_bytes)?;
    let transition = fixture.execution.peek()?;
    check_process_verifier(
        "transfer",
        &transfer,
        &process.get_verifying_key(*transition.program_id(), *transition.function_name())?,
        38_267,
        [16, 29_071, 29_080, 61_741, 73_726, 43_091],
    )?;
    check_process_verifier(
        "fee",
        &fee,
        &process.get_verifying_key(*fixture.fee.program_id(), *fixture.fee.function_name())?,
        17_465,
        [16, 12_939, 12_931, 30_588, 41_289, 17_214],
    )?;
    ensure!(transfer.id != fee.id);
    let capacity = package
        .required_prover_g1_powers()
        .map_err(|err| anyhow!("native package SRS capacity: {err:?}"))?;
    let params = support::official_params_for_keys(&[&transfer, &fee], capacity)?;
    println!("Proving the synthetic Mainnet public-to-private transfer and public fee");
    let entropy: [u8; 32] = rand::random();
    let proved = prove_public_to_private(package, &params, &keys, &entropy)
        .map_err(|err| anyhow!("prove native package: {err:?}"))?;
    let execution: Execution<N> = canonical(proved.execution_wire())?;
    let fee: Fee<N> = canonical(proved.fee_wire())?;
    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id == fixture.execution.to_execution_id()?);
    ensure!(fee.deployment_or_execution_id()? == execution_id);
    ensure!(execution.global_state_root() == fixture.execution.global_state_root());
    ensure!(fee.global_state_root() == execution.global_state_root());
    ensure!(execution.size_in_bytes()? == fixture.proved_execution_size);
    check_proof_frame(
        fixture.execution.to_bytes_le()?,
        execution.proof(),
        proved.execution_wire(),
    )
    .context("execution proof framing")?;
    check_proof_frame(fixture.fee.to_bytes_le()?, fee.proof(), proved.fee_wire())
        .context("fee proof framing")?;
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
    println!("Mainnet public-to-private execution and fee proofs verified");
    Ok(())
}

fn check_process_verifier(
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

fn prepare(fixture: &Fixture) -> Result<PreparedPublicToPrivatePackage> {
    let program = parse_program(&Program::<N>::credits()?.to_string())
        .map_err(|err| anyhow!("parse reference credits program: {err:?}"))?;
    let private_key = AleoPrivateKey::from_seed(Fr::one())
        .map_err(|err| anyhow!("derive synthetic native key: {err:?}"))?;
    let recipient = EdwardsBls12Point::from_bytes(&fixture.recipient.to_bytes_le()?)
        .map_err(|err| anyhow!("decode reference Edwards recipient: {err:?}"))?;
    let (main_nonce, fee_nonce) = reference::request_nonces()?;
    let expected_global_state_root = Fr::from_u64(19);
    ensure!(expected_global_state_root.ct_eq(&field(&fixture.execution.global_state_root())?) == 1);
    let package = prepare_public_to_private(
        &PublicToPrivatePackageInputs {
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
    ensure!(transaction.to_bytes_le()?.len() == 1_189);
    ensure!(package.transaction_id().ct_eq(&field(&transaction.id())?) == 1);
    let cost = package.cost();
    ensure!((cost.total, cost.storage, cost.finalize) == (BASE_FEE, STORAGE_FEE, FINALIZE_FEE));
    ensure!(package.priority_fee() == PRIORITY);
    ensure!(equal_fields(
        package.main_public_inputs(),
        &fixture.main_public_inputs
    ));
    ensure!(equal_fields(
        package.fee_public_inputs(),
        &fixture.fee_public_inputs
    ));
    println!("Canonical package transitions, fee, and both circuit public vectors match snarkVM");
    Ok(package)
}

fn equal_fields(left: &[Fr], right: &[Fr]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(a, b)| a.ct_eq(b) == 1)
}

fn canonical<T: FromBytes + ToBytes>(bytes: &[u8]) -> Result<T> {
    let mut reader = Cursor::new(bytes);
    let value = T::read_le(&mut reader)?;
    ensure!(reader.position() == bytes.len() as u64);
    ensure!(value.to_bytes_le()? == bytes);
    Ok(value)
}

fn check_proof_frame(mut unproved: Vec<u8>, proof: Option<&Proof<N>>, wire: &[u8]) -> Result<()> {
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
