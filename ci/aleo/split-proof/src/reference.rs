//! Synthetic Mainnet split reference values and verification inputs.

mod membership;
pub(super) mod upgrade;

use std::{io::Cursor, sync::Arc};

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::bls12_377::Fr;
use snarkvm_console_account::{Address, PrivateKey, ViewKey};
use snarkvm_console_network::{prelude::ToBits, MainnetV0, Network};
use snarkvm_console_program::{
    compute_function_id, Entry, Field, InputID, Literal, Owner, Plaintext, Record, Register,
    Request, Response, Scalar, Value, ValueType, U64, U8,
};
use snarkvm_ledger_block::{Execution, Input, Output, Transaction, Transition};
use snarkvm_synthesizer_process::{Assignments, CallStack, Process};
use snarkvm_utilities::{rand::TestRng, FromBytes, ToBytes, Uniform};

pub type N = MainnetV0;
const SPLIT: &str = "split";
pub const AMOUNT: u64 = 25_000;
pub const BALANCE: u64 = 100_000;
const DEDUCTION: u64 = 10_000;
const SEED: u64 = 108;

pub struct Fixture {
    pub owner: Address<N>,
    pub record: Record<N, Plaintext<N>>,
    pub path: snarkvm_console_program::StatePath<N>,
    pub execution: Execution<N>,
    pub transaction: Transaction<N>,
    pub main_public: Vec<Fr>,
    pub inclusion_public: [Fr; 6],
}

pub fn field(value: &impl ToBytes) -> Result<Fr> {
    let bytes = value
        .to_bytes_le()?
        .try_into()
        .map_err(|_| anyhow!("expected a field value"))?;
    Fr::from_bytes_le(&bytes).map_err(|_| anyhow!("noncanonical field"))
}

pub fn trusted_global_state_root() -> Result<Fr> {
    const ROOT: [u8; 32] = [
        0xd1, 0xb6, 0xb0, 0xbb, 0xf2, 0x5b, 0x20, 0x5f, 0x8c, 0xec, 0xf9, 0x32, 0xdd, 0x6a, 0xe6,
        0xa4, 0x40, 0x72, 0xfe, 0xeb, 0x95, 0xf3, 0x62, 0x5b, 0xb4, 0xf8, 0x4a, 0x28, 0x16, 0x61,
        0x31, 0x0a,
    ];
    Fr::from_bytes_le(&ROOT).map_err(|_| anyhow!("noncanonical trusted root"))
}

pub fn request_nonce() -> Result<Fr> {
    field(&Field::<N>::rand(&mut TestRng::from_seed(SEED)))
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
    let key = PrivateKey::<N>::try_from(Field::from_u64(1))?;
    let owner = Address::try_from(&key)?;
    let view_key = ViewKey::try_from(&key)?;
    let consumed = record(
        owner,
        BALANCE,
        Scalar::from_field_lossy(&Field::from_u64(5)),
    )?;
    let private_amount = Plaintext::from(Literal::U64(U64::new(AMOUNT)));
    let main = sign(
        &key,
        SPLIT,
        vec![
            Value::Record(consumed.clone()),
            Value::Plaintext(private_amount.clone()),
        ],
        &["credits.record", "u64.private"],
        SEED,
    )?;
    let remainder = BALANCE
        .checked_sub(AMOUNT)
        .and_then(|balance| balance.checked_sub(DEDUCTION))
        .context("split amount or deduction exceeds balance")?;
    ensure!((AMOUNT, remainder) == (25_000, 65_000));
    let registers = [4, 5];
    let first_randomizer = N::hash_to_scalar_psd2(&[*main.tvk(), Field::from_u64(registers[0])])?;
    let change_randomizer = N::hash_to_scalar_psd2(&[*main.tvk(), Field::from_u64(registers[1])])?;
    let first_record = record(owner, AMOUNT, first_randomizer)?;
    let change_record = record(owner, remainder, change_randomizer)?;
    let types = ["credits.record", "credits.record"];
    let transition = transition(
        &main,
        vec![
            Value::Record(first_record.clone()),
            Value::Record(change_record.clone()),
        ],
        &types,
        &registers,
    )?;
    ensure!(transition.is_split());
    ensure!(transition.is_credits() && !transition.is_upgrade());

    let [InputID::Record(commitment, _, _, request_serial, request_tag), InputID::Private(request_amount_id)] =
        main.input_ids()
    else {
        anyhow::bail!("expected one record and one private amount authorization");
    };
    let [Input::Record(serial, tag), Input::Private(amount_id, Some(input_ciphertext))] =
        transition.inputs()
    else {
        anyhow::bail!("expected the record and index-1 private ciphertext");
    };
    ensure!((serial, tag, amount_id) == (request_serial, request_tag, request_amount_id));
    ensure!(input_ciphertext.len() == 1);
    ensure!(N::hash_psd8(input_ciphertext)? == *amount_id);
    let function_id =
        compute_function_id(main.network_id(), main.program_id(), main.function_name())?;
    ensure!(transition.inputs()[1].verify(function_id, main.tcm(), 1));
    let input_view_key = N::hash_psd4(&[function_id, *main.tvk(), Field::from_u64(1)])?;
    ensure!(input_ciphertext.decrypt_symmetric(input_view_key)? == private_amount);

    let [Output::Record(
        first_commitment,
        first_checksum,
        Some(first_ciphertext),
        Some(first_sender),
    ), Output::Record(
        change_commitment,
        change_checksum,
        Some(change_ciphertext),
        Some(change_sender),
    )] = transition.outputs()
    else {
        anyhow::bail!("expected V1 records in r4 and r5 order");
    };
    let record_name = "credits".parse()?;
    for (i, (record, randomizer, id, checksum, ciphertext, sender)) in [
        (
            first_record,
            first_randomizer,
            first_commitment,
            first_checksum,
            first_ciphertext,
            first_sender,
        ),
        (
            change_record,
            change_randomizer,
            change_commitment,
            change_checksum,
            change_ciphertext,
            change_sender,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        ensure!(**ciphertext.version() == 1 && ciphertext.to_bytes_le()?.len() == 118);
        let (expected_ciphertext, record_view_key) = record.encrypt_symmetric(randomizer)?;
        ensure!(canonical(ciphertext)? == canonical(&expected_ciphertext)?);
        ensure!(record.to_commitment(main.program_id(), &record_name, &record_view_key)? == *id);
        ensure!(N::hash_bhp1024(&ciphertext.to_bits_le())? == *checksum);
        let mask = N::hash_psd4(&[N::encryption_domain(), record_view_key, Field::from_u64(1)])?;
        ensure!(*sender - mask == owner.to_group().to_x_coordinate());
        ensure!(ciphertext.decrypt(&view_key)?.to_bytes_le()? == record.to_bytes_le()?);
        ensure!(transition.outputs()[i].verify(function_id, main.tcm(), main.inputs().len() + i));
    }

    let height = N::INCLUSION_UPGRADE_HEIGHT()?
        .checked_add(1)
        .context("height overflow")?;
    ensure!(height == 9_430_001);
    let path = membership::verified_global_path(*commitment, height)?;
    let state_root = path.global_state_root();
    ensure!(trusted_global_state_root()?.ct_eq(&field(&state_root)?) == 1);
    ensure!(*path.transition_path().leaf_index() == 2);
    ensure!(*path.block_path().leaf_index() == u64::from(height));
    let local_root = *N::merkle_tree_bhp::<5>(&[])?.root();
    path.verify(true, local_root)?;
    let inclusion = [
        Fr::one(),
        field(&state_root)?,
        field(&local_root)?,
        field(serial)?,
        Fr::one(),
        Fr::from_u64(u64::from(height)),
    ];
    let (evaluated_transition, public) =
        circuit_transition(process, &key, &main, &types, &registers)?;
    let transition_wire = canonical(&transition)?;
    ensure!(transition_wire == canonical(&evaluated_transition)?);

    let execution = Execution::from([transition.clone()].into_iter(), state_root, None)?;
    let execution_id = execution.to_execution_id()?;
    let execution_wire = canonical(&execution)?;
    let transaction = Transaction::from_execution(execution.clone(), None)?;
    let transaction_wire = canonical(&transaction)?;
    let decoded = Transaction::<N>::read_le(transaction_wire.as_slice())?;
    ensure!(decoded.is_execute() && decoded.contains_split() && decoded.fee_transition().is_none());
    let Transaction::Execute(_, decoded_execution_id, inner, None) = &decoded else {
        anyhow::bail!("expected execute envelope without fee");
    };
    ensure!(*decoded_execution_id == execution_id);
    ensure!(inner.len() == 1 && inner.peek()?.is_split() && inner.proof().is_none());
    ensure!(canonical(inner.as_ref())? == execution_wire);
    ensure!(decoded.id().to_bytes_le()? == execution_id.to_bytes_le()?);
    let mut expected_wire = vec![1, 1];
    expected_wire.extend_from_slice(&decoded.id().to_bytes_le()?);
    expected_wire.extend_from_slice(&execution_wire);
    expected_wire.push(0);
    ensure!(expected_wire == transaction_wire);

    ensure!(public.len() == 17);
    ensure!(transition_wire.len() == 717);
    ensure!(execution_wire.len() == 752);
    ensure!(transaction_wire.len() == 787);
    Ok(Fixture {
        owner,
        record: consumed,
        path,
        execution,
        transaction,
        main_public: public,
        inclusion_public: inclusion,
    })
}
