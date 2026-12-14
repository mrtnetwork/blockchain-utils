//! Independently synthesized Mainnet transfer and private fee fixture.

#[path = "../../split-proof/src/reference/membership.rs"]
mod membership;

use std::{io::Cursor, sync::Arc};

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::bls12_377::Fr;
use snarkvm_console_account::{Address, PrivateKey, ViewKey};
use snarkvm_console_network::{prelude::ToBits, ConsensusVersion, MainnetV0, Network};
use snarkvm_console_program::{
    compute_function_id, Argument, Entry, Field, Future, InputID, Literal, Owner, Plaintext,
    Record, Register, Request, Response, Scalar, StatePath, Value, ValueType, U64, U8,
};
use snarkvm_ledger_block::{Execution, Fee, Input, Output, Transaction, Transition};
use snarkvm_synthesizer_process::{
    execution_cost_for_authorization, Assignments, Authorization, CallStack, InclusionAssignment,
    Process,
};
use snarkvm_utilities::{rand::TestRng, FromBytes, ToBytes, Uniform};

pub type N = MainnetV0;
const TRANSFER: &str = "transfer_public_to_private";
const FEE: &str = "fee_private";
pub const AMOUNT: u64 = 250;
pub const PRIORITY: u64 = 7;
const TRANSFER_SEED: u64 = 102;
const FEE_SEED: u64 = 109;
pub const FEE_BALANCE: u64 = 10_000;
pub const CONSENSUS: ConsensusVersion = ConsensusVersion::V21;
pub const BASE_FEE: u64 = 2_304;
pub const STORAGE_FEE: u64 = 1_652;
pub const FINALIZE_FEE: u64 = 652;

const TRUSTED_ROOT: [u8; 32] = [
    0x02, 0xc2, 0x76, 0x49, 0x70, 0xf7, 0x76, 0x5b, 0x27, 0x5b, 0x36, 0x18, 0x87, 0x7b, 0x35, 0x1d,
    0x89, 0x1f, 0x87, 0xc7, 0x8c, 0xa3, 0x76, 0x0e, 0x9a, 0xfd, 0x94, 0xbf, 0xcb, 0x01, 0xf9, 0x05,
];
const EXECUTION_ID: [u8; 32] = [
    0x63, 0xb9, 0xab, 0x72, 0x7e, 0x09, 0xb6, 0x18, 0xf4, 0xb0, 0xe7, 0x48, 0x28, 0x04, 0xf2, 0x64,
    0x96, 0x18, 0x7a, 0x0d, 0x9e, 0xfd, 0x8b, 0xf4, 0xea, 0x87, 0xef, 0x43, 0xad, 0xc4, 0xd1, 0x03,
];
const FEE_RECORD_COMMITMENT: [u8; 32] = [
    0x8b, 0xb1, 0x9c, 0x7a, 0x0c, 0x21, 0xee, 0xe0, 0xae, 0x29, 0x20, 0x17, 0x0f, 0x31, 0x7e, 0x40,
    0x76, 0xa7, 0xea, 0x64, 0x8e, 0x26, 0x9e, 0x93, 0xb1, 0xb9, 0xac, 0x64, 0x3c, 0xee, 0x09, 0x12,
];

pub struct Fixture {
    pub owner: Address<N>,
    pub recipient: Address<N>,
    pub record: Record<N, Plaintext<N>>,
    pub path: StatePath<N>,
    pub execution: Execution<N>,
    pub fee: Fee<N>,
    pub transaction: Transaction<N>,
    pub main_public: Vec<Fr>,
    pub fee_public: Vec<Fr>,
    pub fee_inclusion_public: [Fr; 6],
}

pub fn field(value: &impl ToBytes) -> Result<Fr> {
    let bytes = value
        .to_bytes_le()?
        .try_into()
        .map_err(|_| anyhow!("expected a field value"))?;
    Fr::from_bytes_le(&bytes).map_err(|_| anyhow!("noncanonical field"))
}

pub fn trusted_global_state_root() -> Result<Fr> {
    Fr::from_bytes_le(&TRUSTED_ROOT).map_err(|_| anyhow!("noncanonical trusted root"))
}

pub fn request_nonces() -> Result<(Fr, Fr)> {
    Ok((
        field(&Field::<N>::rand(&mut TestRng::from_seed(TRANSFER_SEED)))?,
        field(&Field::<N>::rand(&mut TestRng::from_seed(FEE_SEED)))?,
    ))
}

fn plain(literal: Literal<N>) -> Value<N> {
    Value::Plaintext(Plaintext::from(literal))
}

fn record(
    owner: Address<N>,
    balance: u64,
    randomizer: Scalar<N>,
) -> Result<Record<N, Plaintext<N>>> {
    Record::<N, Plaintext<N>>::from_plaintext(
        Owner::Private(Plaintext::from(Literal::Address(owner))),
        [(
            "microcredits".parse()?,
            Entry::Private(Plaintext::from(Literal::U64(U64::new(balance)))),
        )]
        .into_iter()
        .collect(),
        N::g_scalar_multiply(&randomizer),
        U8::new(1),
    )
}

fn sign(
    key: &PrivateKey<N>,
    function: &str,
    inputs: Vec<Value<N>>,
    types: &[&str],
    rng_seed: u64,
) -> Result<Request<N>> {
    let types = types
        .iter()
        .map(|ty| ty.parse::<ValueType<N>>())
        .collect::<Result<Vec<_>>>()?;
    let request = Request::sign(
        key,
        "credits.aleo".parse()?,
        function.parse()?,
        inputs.into_iter(),
        &types,
        None,
        true,
        None,
        false,
        &mut TestRng::from_seed(rng_seed),
    )?;
    ensure!(request.verify(&types, true, None));
    Ok(request)
}

fn transition(
    request: &Request<N>,
    outputs: Vec<Value<N>>,
    types: &[&str],
    registers: &[u64],
) -> Result<Transition<N>> {
    let types = types
        .iter()
        .map(|ty| ty.parse::<ValueType<N>>())
        .collect::<Result<Vec<_>>>()?;
    let registers: Vec<_> = registers
        .iter()
        .map(|&locator| Some(Register::Locator(locator)))
        .collect();
    let response = Response::new(
        request.signer(),
        request.network_id(),
        request.program_id(),
        request.function_name(),
        request.inputs().len(),
        request.tvk(),
        request.tcm(),
        outputs,
        &types,
        &registers,
    )?;
    Transition::from(request, &response, &types, &registers)
}

fn future(function: &str, address: Address<N>, amount: u64) -> Result<Value<N>> {
    Ok(Value::Future(Future::new(
        "credits.aleo".parse()?,
        function.parse()?,
        vec![
            Argument::Plaintext(Plaintext::from(Literal::Address(address))),
            Argument::Plaintext(Plaintext::from(Literal::U64(U64::new(amount)))),
        ],
    )))
}

fn circuit_transition(
    process: &Process<N>,
    key: &PrivateKey<N>,
    request: &Request<N>,
    types: &[&str],
    registers: &[u64],
) -> Result<(Transition<N>, Vec<Fr>)> {
    type A = snarkvm_circuit::AleoV0;
    let stack = process.get_stack(request.program_id())?;
    let assignments: Assignments<N> = Arc::new(parking_lot::RwLock::new(Vec::new()));
    let call_stack = CallStack::PackageRun(vec![request.clone()], key.clone(), assignments.clone());
    let response = stack
        .execute_function::<A, _>(call_stack, None, None, &mut TestRng::from_seed(53))
        .map_err(|_| anyhow::anyhow!("reference execution did not complete"))?;
    let response = response.context("missing reference response")?;
    let assignments = assignments.read();
    let [(assignment, _)] = assignments.as_slice() else {
        anyhow::bail!("expected one reference assignment");
    };
    let fields = assignment
        .public_inputs()
        .iter()
        .map(|input| field(&input.index_value().1))
        .collect::<Result<Vec<_>>>()?;
    let types = types
        .iter()
        .map(|ty| ty.parse::<ValueType<N>>())
        .collect::<Result<Vec<_>>>()?;
    let registers: Vec<_> = registers
        .iter()
        .map(|&locator| Some(Register::Locator(locator)))
        .collect();
    Ok((
        Transition::from(request, &response, &types, &registers)?,
        fields,
    ))
}

fn canonical<T: FromBytes + ToBytes>(value: &T) -> Result<Vec<u8>> {
    let bytes = value.to_bytes_le()?;
    let mut reader = Cursor::new(&bytes);
    ensure!(T::read_le(&mut reader)?.to_bytes_le()? == bytes);
    ensure!(reader.position() == bytes.len() as u64);
    Ok(bytes)
}

pub fn fixture(process: &Process<N>) -> Result<Fixture> {
    let payer_key = PrivateKey::<N>::try_from(Field::from_u64(1))?;
    let payer = Address::try_from(&payer_key)?;
    let recipient = Address::try_from(&PrivateKey::<N>::try_from(Field::from_u64(2))?)?;
    let main = sign(
        &payer_key,
        TRANSFER,
        vec![
            plain(Literal::Address(recipient)),
            plain(Literal::U64(U64::new(AMOUNT))),
        ],
        &["address.private", "u64.public"],
        TRANSFER_SEED,
    )?;
    let randomizer = N::hash_to_scalar_psd2(&[*main.tvk(), Field::from_u64(2)])?;
    let main_types = [
        "credits.record",
        "credits.aleo/transfer_public_to_private.future",
    ];
    let main_registers = [2, 3];
    let main_transition = transition(
        &main,
        vec![
            Value::Record(record(recipient, AMOUNT, randomizer)?),
            future(TRANSFER, payer, AMOUNT)?,
        ],
        &main_types,
        &main_registers,
    )?;
    let (evaluated_main, main_inputs) =
        circuit_transition(process, &payer_key, &main, &main_types, &main_registers)?;
    ensure!(canonical(&main_transition)? == canonical(&evaluated_main)?);
    ensure!(main_transition
        .inputs()
        .iter()
        .all(|input| input.serial_number().is_none()));

    ensure!(main_inputs.len() == 14 && main_inputs[0].ct_eq(&Fr::one()) == 1);

    let fee_record = record(
        payer,
        FEE_BALANCE,
        Scalar::from_field_lossy(&Field::from_u64(6)),
    )?;
    let view_key = ViewKey::try_from(&payer_key)?;
    let fee_record_view_key = (*fee_record.nonce() * *view_key).to_x_coordinate();
    let commitment = fee_record.to_commitment(
        &"credits.aleo".parse()?,
        &"credits".parse()?,
        &fee_record_view_key,
    )?;
    ensure!(commitment.to_bytes_le()? == FEE_RECORD_COMMITMENT);
    let height = N::INCLUSION_UPGRADE_HEIGHT()?
        .checked_add(1)
        .context("height overflow")?;
    ensure!(height == 9_430_001);
    let path = membership::verified_global_path(commitment, height)?;
    ensure!(*path.block_path().leaf_index() == u64::from(height));
    ensure!(*path.transition_path().leaf_index() == 2);
    let state_root = path.global_state_root();
    ensure!(field(&state_root)?.ct_eq(&trusted_global_state_root()?) == 1);
    let local_root = *N::merkle_tree_bhp::<5>(&[])?.root();
    path.verify(true, local_root)?;

    let execution = Execution::from([main_transition.clone()].into_iter(), state_root, None)?;
    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id.to_bytes_le()? == EXECUTION_ID);
    let authorization = Authorization::try_from((vec![main], vec![main_transition.clone()]))?;
    let quote = execution_cost_for_authorization(process, &authorization, CONSENSUS)?;
    ensure!(
        quote == execution_cost_for_authorization(process, &authorization, ConsensusVersion::V10)?
    );
    let (base_fee, (storage_fee, finalize_fee)) = quote;
    ensure!((base_fee, storage_fee, finalize_fee) == (BASE_FEE, STORAGE_FEE, FINALIZE_FEE));
    let total_fee = base_fee.checked_add(PRIORITY).context("fee overflow")?;
    let change = FEE_BALANCE
        .checked_sub(total_fee)
        .context("fee balance insufficient")?;
    ensure!((total_fee, change) == (2_311, 7_689));
    let fee_request = sign(
        &payer_key,
        FEE,
        vec![
            Value::Record(fee_record.clone()),
            plain(Literal::U64(U64::new(base_fee))),
            plain(Literal::U64(U64::new(PRIORITY))),
            plain(Literal::Field(execution_id)),
        ],
        &["credits.record", "u64.public", "u64.public", "field.public"],
        FEE_SEED,
    )?;
    let [InputID::Record(signed_commitment, gamma, _, signed_serial, signed_tag), InputID::Public(signed_base), InputID::Public(signed_priority), InputID::Public(signed_target)] =
        fee_request.input_ids()
    else {
        anyhow::bail!("expected one private fee record and three public authorization IDs");
    };
    ensure!(*signed_commitment == commitment);
    let registers = [6];
    let types = ["credits.record"];
    let change_randomizer =
        N::hash_to_scalar_psd2(&[*fee_request.tvk(), Field::from_u64(registers[0])])?;
    let change_record = record(payer, change, change_randomizer)?;
    let fee_transition = transition(
        &fee_request,
        vec![Value::Record(change_record.clone())],
        &types,
        &registers,
    )?;
    ensure!(fee_transition.is_fee_private() && !fee_transition.is_fee_public());
    let [Input::Record(serial, tag), Input::Public(base_id, Some(_)), Input::Public(priority_id, Some(_)), Input::Public(fee_target_id, Some(_))] =
        fee_transition.inputs()
    else {
        anyhow::bail!("expected the signed record and public base, priority, and target");
    };
    ensure!(
        (serial, tag, base_id, priority_id, fee_target_id)
            == (
                signed_serial,
                signed_tag,
                signed_base,
                signed_priority,
                signed_target
            )
    );
    let function = compute_function_id(
        fee_request.network_id(),
        fee_request.program_id(),
        fee_request.function_name(),
    )?;
    ensure!(fee_transition
        .inputs()
        .iter()
        .enumerate()
        .all(|(index, input)| input.verify(function, fee_transition.tcm(), index)));
    let [Output::Record(
        change_commitment,
        change_checksum,
        Some(change_ciphertext),
        Some(change_sender),
    )] = fee_transition.outputs()
    else {
        anyhow::bail!("expected one V1 change record at r6");
    };
    ensure!(**change_ciphertext.version() == 1 && change_ciphertext.to_bytes_le()?.len() == 118);
    ensure!(fee_transition.outputs()[0].verify(function, fee_transition.tcm(), 4));
    let (expected_ciphertext, change_view_key) =
        change_record.encrypt_symmetric(change_randomizer)?;
    ensure!(canonical(change_ciphertext)? == canonical(&expected_ciphertext)?);
    ensure!(
        change_record.to_commitment(
            fee_request.program_id(),
            &"credits".parse()?,
            &change_view_key
        )? == *change_commitment
    );
    ensure!(N::hash_bhp1024(&change_ciphertext.to_bits_le())? == *change_checksum);
    let sender_mask = N::hash_psd4(&[N::encryption_domain(), change_view_key, Field::from_u64(1)])?;
    ensure!(*change_sender - sender_mask == payer.to_group().to_x_coordinate());
    ensure!(change_ciphertext.decrypt(&view_key)?.to_bytes_le()? == change_record.to_bytes_le()?);

    let (evaluated_fee, fee_public) =
        circuit_transition(process, &payer_key, &fee_request, &types, &registers)?;
    let fee_transition_wire = canonical(&fee_transition)?;
    ensure!(fee_transition_wire == canonical(&evaluated_fee)?);
    let fee = Fee::from(fee_transition.clone(), state_root, None)?;
    ensure!(fee.is_fee_private() && fee.payer().is_none());
    ensure!(fee.deployment_or_execution_id()? == execution_id);
    ensure!(fee.global_state_root() == execution.global_state_root());
    ensure!(
        (*fee.base_amount()?, *fee.priority_amount()?, *fee.amount()?)
            == (base_fee, PRIORITY, total_fee)
    );
    let transaction = Transaction::from_execution(execution.clone(), Some(fee.clone()))?;
    let execution_wire = canonical(&execution)?;
    let fee_wire = canonical(&fee)?;
    let transaction_wire = canonical(&transaction)?;
    let mut expected_transaction = vec![1, 1];
    expected_transaction.extend_from_slice(&transaction.id().to_bytes_le()?);
    expected_transaction.extend_from_slice(&execution_wire);
    expected_transaction.push(1);
    expected_transaction.extend_from_slice(&fee_wire);
    ensure!(expected_transaction == transaction_wire);
    let decoded = Transaction::<N>::read_le(transaction_wire.as_slice())?;
    let Some(decoded_fee) = decoded.fee_transition() else {
        anyhow::bail!("missing canonical private fee")
    };
    ensure!(
        decoded_fee.is_fee_private() && decoded_fee.deployment_or_execution_id()? == execution_id
    );
    ensure!(decoded_fee.proof().is_none());
    let decoded_execution = decoded.execution().context("missing canonical execution")?;
    ensure!(decoded_execution.proof().is_none());
    ensure!(decoded_execution.global_state_root() == decoded_fee.global_state_root());

    let expected_fee_inclusion = [
        Field::from_u64(1),
        *state_root,
        local_root,
        *serial,
        Field::from_u64(1),
        Field::from_u64(u64::from(height)),
    ];
    let inclusion = InclusionAssignment::new(
        path.clone(),
        commitment,
        *gamma,
        *serial,
        true,
        height,
        local_root.into(),
        true,
    )
    .to_circuit_assignment::<snarkvm_circuit::AleoV0>()?;
    let fee_inclusion: [Fr; 6] = inclusion
        .public_inputs()
        .iter()
        .map(|input| field(&input.index_value().1))
        .collect::<Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| anyhow!("invalid reference fee inclusion width"))?;
    for (actual, expected) in fee_inclusion.iter().zip(expected_fee_inclusion) {
        ensure!(actual.ct_eq(&field(&expected)?) == 1);
    }
    ensure!(fee_public.len() == 16 && fee_public[0].ct_eq(&Fr::one()) == 1);
    ensure!(main_transition.to_bytes_le()?.len() == 660 && fee_transition_wire.len() == 597);
    ensure!((execution_wire.len(), fee_wire.len(), transaction_wire.len()) == (695, 631, 1361));
    Ok(Fixture {
        owner: payer,
        recipient,
        record: fee_record,
        path,
        execution,
        fee,
        transaction,
        main_public: main_inputs,
        fee_public,
        fee_inclusion_public: fee_inclusion,
    })
}
