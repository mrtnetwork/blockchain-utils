extern crate alloc;
extern crate self as bu_exec;

pub use baseline_exec::{
    build_inclusion_v1, builder, credits_record, BuiltCircuit, InclusionV1Inputs, StatePathValue,
};

pub mod state_path {
    pub use baseline_exec::state_path::StatePathValue;

    // The baseline already encodes this exact version 1 width.
    pub const STATE_PATH_WIRE_BYTES: usize = 2448;
}

mod aleo_transactions;
#[path = "../../join-proof/src"]
mod join_fixture {
    #[allow(dead_code)]
    pub(super) mod official;
    #[allow(dead_code)]
    pub(super) mod reference;
}
#[path = "../../private-fee-proof/src"]
mod private_fee_fixture {
    #[allow(dead_code)]
    pub(super) mod official;
    #[allow(dead_code)]
    pub(super) mod reference;
}
#[path = "program_adapter.rs"]
pub mod package;
#[path = "../../private-public-proof/src/reference.rs"]
#[allow(dead_code)]
mod private_public;
#[path = "../../transfer-private-proof/src/reference.rs"]
#[allow(dead_code)]
mod private_transfer;
#[path = "../../public-private-proof/src/reference.rs"]
#[allow(dead_code)]
mod public_private;
#[path = "../../split-proof/src"]
mod split_fixture {
    #[allow(dead_code)]
    pub(super) mod official;
    #[allow(dead_code)]
    pub(super) mod reference;
}
#[path = "../../public-private-proof/src/public_transfer"]
mod transfer_public_fixture {
    #[allow(dead_code)]
    pub(super) mod official;
    #[allow(dead_code)]
    pub(super) mod reference;
}
#[path = "../../inclusion-proof/src/support.rs"]
#[allow(dead_code)]
mod support;

use std::io::Cursor;

use aleo_transactions::{prove_transaction, Operation};
use anyhow::{anyhow, ensure, Context, Result};
use bu_core::ct::ct_zeroize;
use bu_curves::curve::bls12_377::Fr;
use join_fixture::{official as join_official, reference, reference::field};
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_console_account::Address;
use snarkvm_console_network::{ConsensusVersion, MainnetV0 as N};
use snarkvm_ledger_block::{Execution, Fee, Transaction};
use snarkvm_parameters::mainnet::{
    FeePublicVerifier, InclusionVerifier, TransferPrivateToPublicVerifier, TransferPrivateVerifier,
    TransferPublicToPrivateVerifier,
};
use snarkvm_synthesizer_process::{execution_cost, InclusionVersion, Process};
use snarkvm_synthesizer_program::Program;
use snarkvm_synthesizer_snark::{Proof, VerifyingKey};
use snarkvm_utilities::{FromBytes, ToBytes};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let case = args.next().context("expected one transaction case")?;
    ensure!(args.next().is_none(), "expected one transaction case");
    ensure!(
        matches!(
            case.as_str(),
            "private-to-public"
                | "public-to-private"
                | "transfer-private"
                | "join"
                | "split"
                | "public-to-private-with-private-fee"
                | "transfer-public"
        ),
        "unknown transaction case"
    );
    let program = baseline_exec::program::parse_program(&Program::<N>::credits()?.to_string())
        .map_err(|err| anyhow!("parse pinned credits program: {err:?}"))?;
    package::install_program(program).map_err(|err| anyhow!("install fixture program: {err:?}"))?;
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    match case.as_str() {
        "private-to-public" => private_to_public(&process)?,
        "public-to-private" => public_to_private(&process)?,
        "transfer-private" => {
            transfer_private(&process)?;
            println!("Mainnet transfer-private bridge transaction, execution and fee verified");
            return Ok(());
        }
        "join" => {
            join(&process)?;
            println!("Mainnet join bridge transaction, execution and fee verified");
            return Ok(());
        }
        "split" => {
            split(&process)?;
            println!(
                "Mainnet sole-split bridge execution proof and fee-absent transaction verified"
            );
            return Ok(());
        }
        "public-to-private-with-private-fee" => {
            public_to_private_with_private_fee(&process)?;
            println!("Mainnet private-fee bridge transaction, execution and fee verified");
            return Ok(());
        }
        "transfer-public" => {
            transfer_public(&process)?;
            println!("Mainnet public transfer bridge transaction, execution and fee verified");
            return Ok(());
        }
        _ => unreachable!(),
    }
    println!("Mainnet conversion bridge {case} transaction, execution and fee verified");
    Ok(())
}

fn private_to_public(process: &Process<N>) -> Result<()> {
    let fixture = private_public::fixture(process)?;
    let root = private_public::trusted_global_state_root()?;
    ensure!(root.ct_eq(&private_public::field(&fixture.path.global_state_root())?) == 1);
    let (main_nonce, fee_nonce) = private_public::request_nonces()?;
    let mut packet = common_inputs(
        &fixture.recipient,
        private_public::AMOUNT,
        private_public::PRIORITY,
        main_nonce,
        fee_nonce,
        root,
    )?;
    packet.push(1); // V1 spent record.
    packet.extend_from_slice(&Address::try_from(&fixture.owner_key)?.to_bytes_le()?);
    packet.extend_from_slice(&fixture.spend.nonce().to_bytes_le()?);
    packet.extend_from_slice(&private_public::BALANCE.to_le_bytes());
    packet.extend_from_slice(&fixture.path.to_bytes_le()?);
    ensure!(packet.len() == 2698);

    let verifiers = [
        TransferPrivateToPublicVerifier::load_bytes()?,
        InclusionVerifier::load_bytes()?,
        FeePublicVerifier::load_bytes()?,
    ];
    let wire = run_bridge(Operation::PrivateToPublic, packet, &verifiers, 524_290)?;
    let expected = Expected {
        transaction_id_le: "3a452b7be4477592df4fa4fad135a4c9e6513e715bdce5a9312041c70e3ba20c",
        batches: &[1, 1],
        fee: (fixture.base_fee, 2174, 652),
        priority: private_public::PRIORITY,
        consensus: private_public::CONSENSUS,
    };
    verify_transaction(process, &wire, &fixture.execution, &fixture.fee, expected)
}

fn public_to_private(process: &Process<N>) -> Result<()> {
    let fixture = public_private::fixture(process)?;
    let root = Fr::from_u64(19);
    ensure!(
        root.ct_eq(&public_private::field(
            &fixture.execution.global_state_root()
        )?) == 1
    );
    let (main_nonce, fee_nonce) = public_private::request_nonces()?;
    let packet = common_inputs(
        &fixture.recipient,
        public_private::AMOUNT,
        public_private::PRIORITY,
        main_nonce,
        fee_nonce,
        root,
    )?;
    let verifiers = [
        TransferPublicToPrivateVerifier::load_bytes()?,
        FeePublicVerifier::load_bytes()?,
    ];
    let wire = run_bridge(Operation::PublicToPrivate, packet, &verifiers, 131_072)?;
    let expected = Expected {
        transaction_id_le: "f869c7c91fea7f84ef4ada6afe81ef86a43c14f0f02e46adab769eac69d3220c",
        batches: &[1],
        fee: (
            public_private::BASE_FEE,
            public_private::STORAGE_FEE,
            public_private::FINALIZE_FEE,
        ),
        priority: public_private::PRIORITY,
        consensus: public_private::CONSENSUS,
    };
    verify_transaction(process, &wire, &fixture.execution, &fixture.fee, expected)
}

fn transfer_private(process: &Process<N>) -> Result<()> {
    let fixture = private_transfer::fixture(process)?;
    let root = private_transfer::trusted_global_state_root()?;
    ensure!(root.ct_eq(&private_transfer::field(&fixture.path.global_state_root())?) == 1);
    let (main_nonce, fee_nonce) = private_transfer::request_nonces()?;
    let mut packet = common_inputs(
        &fixture.recipient,
        private_transfer::AMOUNT,
        private_transfer::PRIORITY,
        main_nonce,
        fee_nonce,
        root,
    )?;
    packet.push(1); // V1 spent record.
    packet.extend_from_slice(&fixture.payer.to_bytes_le()?);
    packet.extend_from_slice(&fixture.consumed.nonce().to_bytes_le()?);
    packet.extend_from_slice(&private_transfer::BALANCE.to_le_bytes());
    packet.extend_from_slice(&fixture.path.to_bytes_le()?);
    ensure!(packet.len() == 2698);

    let verifiers = [
        TransferPrivateVerifier::load_bytes()?,
        InclusionVerifier::load_bytes()?,
        FeePublicVerifier::load_bytes()?,
    ];
    let wire = run_bridge(Operation::TransferPrivate, packet, &verifiers, 524_290)?;
    let expected = Expected {
        transaction_id_le: "1961fcda5f76fff982f50d85cb5e448ce36c8cf7704a92212653dde710fc3b06",
        batches: &[1, 1],
        fee: (
            private_transfer::BASE_FEE,
            private_transfer::STORAGE_FEE,
            private_transfer::FINALIZE_FEE,
        ),
        priority: private_transfer::PRIORITY,
        consensus: private_transfer::CONSENSUS,
    };
    verify_transaction(process, &wire, &fixture.execution, &fixture.fee, expected)
}

fn join(process: &Process<N>) -> Result<()> {
    let fixture = reference::fixture(process)?;
    let root = reference::trusted_global_state_root()?;
    let (main_nonce, fee_nonce) = reference::request_nonces()?;
    let mut packet = vec![1];
    push_field(&mut packet, Fr::one());
    packet.extend_from_slice(&reference::PRIORITY.to_le_bytes());
    for field in [main_nonce, fee_nonce, root] {
        push_field(&mut packet, field);
    }
    ensure!(packet.len() == 137);
    let owner = fixture.payer.to_bytes_le()?;
    for ((record, path), balance) in fixture
        .consumed
        .iter()
        .zip(&fixture.paths)
        .zip(reference::BALANCES)
    {
        ensure!(root.ct_eq(&reference::field(&path.global_state_root())?) == 1);
        let start = packet.len();
        packet.push(1);
        packet.extend_from_slice(&owner);
        packet.extend_from_slice(&record.nonce().to_bytes_le()?);
        packet.extend_from_slice(&balance.to_le_bytes());
        packet.extend_from_slice(&path.to_bytes_le()?);
        ensure!(packet.len() == start + 2521);
    }
    ensure!(packet.len() == 5179);

    let keys = join_official::verifiers(process, &fixture)?;
    let verifiers = [keys.join_bytes, keys.inclusion_bytes, keys.fee_bytes];
    let wire = run_bridge(
        Operation::Join,
        packet,
        &verifiers,
        join_official::G1_CAPACITY,
    )?;
    ensure!(wire.len() == 3571);
    let transaction: Transaction<N> = canonical(&wire)?;
    let Transaction::Execute(_, _, execution, Some(fee)) = transaction else {
        anyhow::bail!("expected the join bridge transaction with its public fee");
    };
    join_official::verify_package(
        process,
        &fixture,
        &execution.to_bytes_le()?,
        &fee.to_bytes_le()?,
        &wire,
    )?;
    Ok(())
}

fn split(process: &Process<N>) -> Result<()> {
    use split_fixture::{official, reference};

    let fixture = reference::fixture(process)?;
    let root = reference::trusted_global_state_root()?;
    ensure!(root.ct_eq(&reference::field(&fixture.path.global_state_root())?) == 1);
    let mut packet = vec![1];
    push_field(&mut packet, Fr::one());
    packet.extend_from_slice(&reference::AMOUNT.to_le_bytes());
    push_field(&mut packet, reference::request_nonce()?);
    push_field(&mut packet, root);
    ensure!(packet.len() == 105);
    packet.push(1);
    packet.extend_from_slice(&fixture.owner.to_bytes_le()?);
    packet.extend_from_slice(&fixture.record.nonce().to_bytes_le()?);
    packet.extend_from_slice(&reference::BALANCE.to_le_bytes());
    packet.extend_from_slice(&fixture.path.to_bytes_le()?);
    ensure!(packet.len() == 2626);

    let keys = official::verifiers(process, &fixture)?;
    let verifiers = [keys.split_bytes, keys.inclusion_bytes];
    let wire = run_bridge(Operation::Split, packet, &verifiers, official::G1_CAPACITY)?;
    ensure!(wire.len() == 2232);
    let transaction: Transaction<N> = canonical(&wire)?;
    let Transaction::Execute(_, _, execution, None) = transaction else {
        anyhow::bail!("expected the sole-split bridge transaction with an absent fee");
    };
    official::verify_package(process, &fixture, &execution.to_bytes_le()?, &wire)?;
    Ok(())
}

fn public_to_private_with_private_fee(process: &Process<N>) -> Result<()> {
    use private_fee_fixture::{official, reference};

    let fixture = reference::fixture(process)?;
    let root = reference::trusted_global_state_root()?;
    ensure!(root.ct_eq(&reference::field(&fixture.path.global_state_root())?) == 1);
    let (main_nonce, fee_nonce) = reference::request_nonces()?;
    let mut packet = common_inputs(
        &fixture.recipient,
        reference::AMOUNT,
        reference::PRIORITY,
        main_nonce,
        fee_nonce,
        root,
    )?;
    packet.push(1);
    packet.extend_from_slice(&fixture.owner.to_bytes_le()?);
    packet.extend_from_slice(&fixture.record.nonce().to_bytes_le()?);
    packet.extend_from_slice(&reference::FEE_BALANCE.to_le_bytes());
    packet.extend_from_slice(&fixture.path.to_bytes_le()?);
    ensure!(packet.len() == 2698);

    let keys = official::verifiers(process, &fixture)?;
    let verifiers = [keys.transfer_bytes, keys.fee_bytes, keys.inclusion_bytes];
    let wire = run_bridge(
        Operation::PublicToPrivateWithPrivateFee,
        packet,
        &verifiers,
        official::G1_CAPACITY,
    )?;
    ensure!(wire.len() == 3763);
    let transaction: Transaction<N> = canonical(&wire)?;
    let Transaction::Execute(_, _, execution, Some(fee)) = transaction else {
        anyhow::bail!("expected a bridge Execute transaction with its private fee");
    };
    official::verify_package(
        process,
        &fixture,
        &execution.to_bytes_le()?,
        &fee.to_bytes_le()?,
        &wire,
    )?;
    Ok(())
}

fn transfer_public(process: &Process<N>) -> Result<()> {
    use transfer_public_fixture::{official, reference};

    let fixture = reference::fixture(process)?;
    let root = Fr::from_u64(reference::TRUSTED_STATE_ROOT);
    ensure!(root.ct_eq(&field(&fixture.execution.global_state_root())?) == 1);
    let (main_nonce, fee_nonce) = reference::request_nonces()?;
    let packet = common_inputs(
        &fixture.recipient,
        reference::AMOUNT,
        reference::PRIORITY,
        main_nonce,
        fee_nonce,
        root,
    )?;

    let keys = official::verifiers(process, &fixture)?;
    let artifacts = [keys.transfer_bytes, keys.fee_bytes];
    let wire = run_bridge(
        Operation::TransferPublic,
        packet,
        &artifacts,
        official::G1_CAPACITY,
    )?;
    let transaction: Transaction<N> = canonical(&wire)?;
    let Transaction::Execute(_, _, execution, Some(fee)) = transaction else {
        anyhow::bail!("expected a public transfer bridge transaction with its public fee");
    };
    official::verify_package(
        process,
        &fixture,
        &execution.to_bytes_le()?,
        &fee.to_bytes_le()?,
        &wire,
    )?;
    Ok(())
}

fn common_inputs(
    recipient: &Address<N>,
    amount: u64,
    priority: u64,
    main_nonce: Fr,
    fee_nonce: Fr,
    root: Fr,
) -> Result<Vec<u8>> {
    let mut packet = vec![1];
    push_field(&mut packet, Fr::one()); // Synthetic Mainnet signer seed.
    packet.extend_from_slice(&recipient.to_bytes_le()?);
    packet.extend_from_slice(&amount.to_le_bytes());
    packet.extend_from_slice(&priority.to_le_bytes());
    for field in [main_nonce, fee_nonce, root] {
        push_field(&mut packet, field);
    }
    ensure!(packet.len() == 177);
    Ok(packet)
}

fn push_field(packet: &mut Vec<u8>, field: Fr) {
    let mut bytes = [0; 32];
    field.to_bytes_le(&mut bytes);
    packet.extend_from_slice(&bytes);
}

fn run_bridge(
    operation: Operation,
    mut packet: Vec<u8>,
    artifacts: &[Vec<u8>],
    capacity: usize,
) -> Result<Vec<u8>> {
    let keys: Vec<VerifyingKey<N>> = artifacts
        .iter()
        .map(|bytes| canonical(bytes))
        .collect::<Result<_>>()?;
    let inner_keys: Vec<_> = keys.iter().map(|key| &**key).collect();
    let params = support::official_params_for_keys(&inner_keys, capacity)?;
    let mut entropy: [u8; 32] = rand::random();
    let wire = prove_transaction(operation, &params, &packet, &artifacts.concat(), &entropy);
    ct_zeroize(&mut packet);
    ct_zeroize(&mut entropy);
    wire.map_err(|err| anyhow!("canonical transaction bridge failed: {err:?}"))
}

struct Expected {
    transaction_id_le: &'static str,
    batches: &'static [usize],
    fee: (u64, u64, u64),
    priority: u64,
    consensus: ConsensusVersion,
}

fn verify_transaction(
    process: &Process<N>,
    wire: &[u8],
    unproved_execution: &Execution<N>,
    unproved_fee: &Fee<N>,
    expected: Expected,
) -> Result<()> {
    let transaction: Transaction<N> = canonical(wire)?;
    let Transaction::Execute(id, _, execution, Some(fee)) = &transaction else {
        anyhow::bail!("expected an Execute transaction with a public fee");
    };
    let expected_id =
        Transaction::from_execution(unproved_execution.clone(), Some(unproved_fee.clone()))?.id();
    ensure!(*id == expected_id);
    let id_le: String = id
        .to_bytes_le()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    ensure!(id_le == expected.transaction_id_le);

    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id == unproved_execution.to_execution_id()?);
    ensure!(fee.deployment_or_execution_id()? == execution_id);
    ensure!(fee.is_fee_public());
    ensure!(execution.global_state_root() == unproved_execution.global_state_root());
    ensure!(fee.global_state_root() == execution.global_state_root());
    check_proof_frame(
        unproved_execution,
        execution,
        execution.proof(),
        expected.batches,
    )?;
    check_proof_frame(unproved_fee, fee, fee.proof(), &[1])?;

    let (minimum, (storage, finalize)) = execution_cost(process, execution, expected.consensus)?;
    ensure!((minimum, storage, finalize) == expected.fee);
    ensure!(execution.size_in_bytes()? == storage);
    ensure!(*fee.base_amount()? == minimum);
    ensure!(*fee.priority_amount()? == expected.priority);
    ensure!(*fee.amount()? == minimum + expected.priority);

    Process::verify_execution(
        expected.consensus,
        VarunaVersion::V3,
        InclusionVersion::V1,
        execution,
        &process.get_stacks(execution.transitions(), false)?,
    )
    .context("snarkVM rejected the bridge execution proof")?;
    process
        .verify_fee(
            expected.consensus,
            VarunaVersion::V3,
            InclusionVersion::V1,
            fee,
            execution_id,
        )
        .context("snarkVM rejected the bridge fee proof")?;
    let reconstructed = Transaction::from_execution(execution.as_ref().clone(), Some(fee.clone()))?;
    ensure!(reconstructed.id() == expected_id && reconstructed.to_bytes_le()? == wire);
    Ok(())
}

fn canonical<T: FromBytes + ToBytes>(wire: &[u8]) -> Result<T> {
    let mut reader = Cursor::new(wire);
    let value = T::read_le(&mut reader)?;
    ensure!(reader.position() == wire.len() as u64 && value.to_bytes_le()? == wire);
    Ok(value)
}

fn check_proof_frame<T: ToBytes>(
    unproved: &T,
    proved: &T,
    proof: Option<&Proof<N>>,
    batches: &[usize],
) -> Result<()> {
    let proof = proof.context("missing bridge proof")?;
    ensure!(proof.is_hiding() && proof.batch_sizes() == batches);
    let proof = proof.to_bytes_le()?;
    ensure!(
        proof.first() == Some(&1),
        "unexpected synthesizer proof wrapper"
    );
    let mut expected = unproved.to_bytes_le()?;
    ensure!(
        expected.pop() == Some(0),
        "expected an absent proof in the reference"
    );
    expected.push(1);
    expected.extend_from_slice(&proof);
    ensure!(
        expected == proved.to_bytes_le()?,
        "bridge proof envelope differs from the reference"
    );
    Ok(())
}
