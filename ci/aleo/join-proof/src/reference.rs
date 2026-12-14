//! Synthetic Mainnet join reference values and verification inputs.

mod membership;

use std::{io::Cursor, sync::Arc};

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::bls12_377::Fr;
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_console_account::{Address, PrivateKey, ViewKey};
use snarkvm_console_network::{prelude::ToBits, ConsensusVersion, MainnetV0, Network};
use snarkvm_console_program::{
    compute_function_id, Argument, Entry, Field, Future, InputID, Literal, Owner, Plaintext,
    Record, Register, Request, Response, Scalar, Value, ValueType, U64, U8,
};
use snarkvm_ledger_block::{Execution, Fee, Input, Output, Transaction, Transition};
use snarkvm_synthesizer_process::{
    execution_cost_for_authorization, Assignments, Authorization, CallStack, Process,
};
use snarkvm_synthesizer_snark::proof_size;
use snarkvm_utilities::{rand::TestRng, FromBytes, ToBytes, Uniform};

pub type N = MainnetV0;
const JOIN: &str = "join";
const FEE: &str = "fee_public";
pub const BALANCES: [u64; 2] = [1000, 600];
pub const PRIORITY: u64 = 7;
const JOIN_SEED: u64 = 106;
const FEE_SEED: u64 = 107;
const FEE_CONSENSUS: ConsensusVersion = ConsensusVersion::V10;
pub const CONSENSUS: ConsensusVersion = ConsensusVersion::V21;
pub const BASE_FEE: u64 = 2120;
pub const STORAGE_FEE: u64 = 2120;
pub const FINALIZE_FEE: u64 = 0;

pub struct Fixture {
    pub payer: Address<N>,
    pub consumed: [Record<N, Plaintext<N>>; 2],
    pub paths: [snarkvm_console_program::StatePath<N>; 2],
    pub execution: Execution<N>,
    pub fee: Fee<N>,
    pub transaction: Transaction<N>,
    pub main_public: Vec<Fr>,
    pub fee_public: Vec<Fr>,
    pub inclusion_public: [[Fr; 6]; 2],
    pub proved_execution_size: u64,
}

pub fn field(value: &impl ToBytes) -> Result<Fr> {
    let bytes = value
        .to_bytes_le()?
        .try_into()
        .map_err(|_| anyhow!("expected a field value"))?;
    Fr::from_bytes_le(&bytes).map_err(|_| anyhow!("noncanonical field"))
}

/// Trusted root from the independently generated two-record synthetic history.
pub fn trusted_global_state_root() -> Result<Fr> {
    const ROOT: [u8; 32] = [
        0xfd, 0x20, 0x7b, 0x6f, 0xab, 0x62, 0xd3, 0x64, 0x1d, 0x94, 0xcc, 0xf6, 0x21, 0x18, 0xe8,
        0xdf, 0x05, 0x1c, 0x1f, 0xae, 0xff, 0xcc, 0xf1, 0xf7, 0x23, 0xed, 0xf6, 0xf1, 0xb1, 0x0c,
        0x4b, 0x11,
    ];
    Fr::from_bytes_le(&ROOT).map_err(|_| anyhow!("noncanonical trusted root"))
}

pub fn request_nonces() -> Result<(Fr, Fr)> {
    let sample = |seed| field(&Field::<N>::rand(&mut TestRng::from_seed(seed)));
    Ok((sample(JOIN_SEED)?, sample(FEE_SEED)?))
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
    let first = record(
        payer,
        BALANCES[0],
        Scalar::from_field_lossy(&Field::from_u64(3)),
    )?;
    let second = record(
        payer,
        BALANCES[1],
        Scalar::from_field_lossy(&Field::from_u64(4)),
    )?;
    ensure!(first.nonce() != second.nonce());

    let main = sign(
        &payer_key,
        JOIN,
        vec![Value::Record(first.clone()), Value::Record(second.clone())],
        &["credits.record", "credits.record"],
        JOIN_SEED,
    )?;
    let combined = BALANCES[0]
        .checked_add(BALANCES[1])
        .context("join amount overflow")?;
    let output_register = 3;
    let output_randomizer =
        N::hash_to_scalar_psd2(&[*main.tvk(), Field::from_u64(output_register)])?;
    let combined_record = record(payer, combined, output_randomizer)?;
    let main_types = ["credits.record"];
    let main_registers = [output_register];
    let main_transition = transition(
        &main,
        vec![Value::Record(combined_record.clone())],
        &main_types,
        &main_registers,
    )?;
    ensure!(main_transition.is_credits() && !main_transition.is_upgrade());

    let [InputID::Record(first_commit, _, _, first_request_serial, first_request_tag), InputID::Record(second_commit, _, _, second_request_serial, second_request_tag)] =
        main.input_ids()
    else {
        anyhow::bail!("expected two ordered record authorization IDs");
    };
    let [Input::Record(first_serial, first_tag), Input::Record(second_serial, second_tag)] =
        main_transition.inputs()
    else {
        anyhow::bail!("expected two ordered record inputs");
    };
    ensure!(
        (first_serial, first_tag, second_serial, second_tag)
            == (
                first_request_serial,
                first_request_tag,
                second_request_serial,
                second_request_tag
            )
    );
    ensure!(first_serial != second_serial && first_tag != second_tag);

    let height = N::INCLUSION_UPGRADE_HEIGHT()?
        .checked_add(1)
        .context("inclusion height overflow")?;
    ensure!(height == 9_430_001);
    let [first_path, second_path] = membership::paths([*first_commit, *second_commit], height)?;
    let state_root = first_path.global_state_root();
    ensure!(state_root == second_path.global_state_root());
    ensure!(trusted_global_state_root()?.ct_eq(&field(&state_root)?) == 1);
    let local_root = *N::merkle_tree_bhp::<5>(&[])?.root();
    let inclusion = |path: &snarkvm_console_program::StatePath<N>,
                     index,
                     serial: &Field<N>|
     -> Result<[Fr; 6]> {
        ensure!(*path.block_path().leaf_index() == u64::from(height));
        ensure!(*path.transition_path().leaf_index() == index);
        path.verify(true, local_root)?;
        Ok([
            Fr::one(),
            field(&path.global_state_root())?,
            field(&local_root)?,
            field(serial)?,
            Fr::one(),
            Fr::from_u64(u64::from(height)),
        ])
    };
    let first_inclusion = inclusion(&first_path, 2, first_serial)?;
    let second_inclusion = inclusion(&second_path, 3, second_serial)?;

    let [Output::Record(
        output_commitment,
        output_checksum,
        Some(output_ciphertext),
        Some(output_sender),
    )] = main_transition.outputs()
    else {
        anyhow::bail!("expected one V1 record at r3");
    };
    ensure!(**output_ciphertext.version() == 1 && output_ciphertext.to_bytes_le()?.len() == 118);
    let record_name = "credits".parse()?;
    let (expected_ciphertext, output_view_key) =
        combined_record.encrypt_symmetric(output_randomizer)?;
    ensure!(canonical(output_ciphertext)? == canonical(&expected_ciphertext)?);
    ensure!(
        combined_record.to_commitment(main.program_id(), &record_name, &output_view_key)?
            == *output_commitment
    );
    ensure!(N::hash_bhp1024(&output_ciphertext.to_bits_le())? == *output_checksum);
    let mask = N::hash_psd4(&[N::encryption_domain(), output_view_key, Field::from_u64(1)])?;
    ensure!(*output_sender - mask == payer.to_group().to_x_coordinate());
    ensure!(
        output_ciphertext
            .decrypt(&ViewKey::try_from(&payer_key)?)?
            .to_bytes_le()?
            == combined_record.to_bytes_le()?
    );
    let function = compute_function_id(main.network_id(), main.program_id(), main.function_name())?;
    ensure!(main_transition.outputs()[0].verify(function, main.tcm(), main.inputs().len()));

    let (evaluated_main, main_public) =
        circuit_transition(process, &payer_key, &main, &main_types, &main_registers)?;
    ensure!(canonical(&main_transition)? == canonical(&evaluated_main)?);
    let batch_sizes = [2, 1];
    let proof_size_v3 = proof_size::<N>(&batch_sizes, VarunaVersion::V3, true)?;
    ensure!(proof_size_v3 == proof_size::<N>(&[1, 2], VarunaVersion::V2, true)?);

    let execution = Execution::from([main_transition.clone()].into_iter(), state_root, None)?;
    let execution_id = execution.to_execution_id()?;
    let authorization =
        Authorization::try_from((vec![main.clone()], vec![main_transition.clone()]))?;
    let quote = execution_cost_for_authorization(process, &authorization, FEE_CONSENSUS)?;
    ensure!(quote == execution_cost_for_authorization(process, &authorization, CONSENSUS)?);
    let (base_fee, (storage_fee, finalize_fee)) = quote;
    ensure!((base_fee, storage_fee, finalize_fee) == (BASE_FEE, STORAGE_FEE, FINALIZE_FEE));
    ensure!(proof_size_v3 == 1589);
    let execution_len = execution.size_in_bytes()?;
    let proved_execution_len = execution_len
        .checked_add(proof_size_v3 as u64)
        .context("proved size overflow")?;
    ensure!(finalize_fee == 0 && base_fee == storage_fee && storage_fee == proved_execution_len);
    let fee_total = base_fee.checked_add(PRIORITY).context("fee overflow")?;
    let fee_request = sign(
        &payer_key,
        FEE,
        vec![
            plain(Literal::U64(U64::new(base_fee))),
            plain(Literal::U64(U64::new(PRIORITY))),
            plain(Literal::Field(execution_id)),
        ],
        &["u64.public", "u64.public", "field.public"],
        FEE_SEED,
    )?;
    let fee_types = ["credits.aleo/fee_public.future"];
    let fee_registers = [4];
    let fee_transition = transition(
        &fee_request,
        vec![future(FEE, payer, fee_total)?],
        &fee_types,
        &fee_registers,
    )?;
    let (evaluated_fee, fee_public) = circuit_transition(
        &process,
        &payer_key,
        &fee_request,
        &fee_types,
        &fee_registers,
    )?;
    ensure!(canonical(&fee_transition)? == canonical(&evaluated_fee)?);
    let fee = Fee::from(fee_transition.clone(), state_root, None)?;
    ensure!(fee.global_state_root() == execution.global_state_root());
    ensure!(fee.deployment_or_execution_id()? == execution_id);
    ensure!(
        (*fee.base_amount()?, *fee.priority_amount()?, *fee.amount()?)
            == (base_fee, PRIORITY, fee_total)
    );
    let transaction = Transaction::from_execution(execution.clone(), Some(fee.clone()))?;

    ensure!(main_public.len() == 15 && fee_public.len() == 12);
    ensure!(canonical(&main_transition)?.len() == 496);
    ensure!(canonical(&fee_transition)?.len() == 425);
    ensure!(canonical(&execution)?.len() == 531);
    ensure!(canonical(&fee)?.len() == 459);
    ensure!(canonical(&transaction)?.len() == 1025);
    Ok(Fixture {
        payer,
        consumed: [first, second],
        paths: [first_path, second_path],
        execution,
        fee,
        transaction,
        main_public,
        fee_public,
        inclusion_public: [first_inclusion, second_inclusion],
        proved_execution_size: proved_execution_len,
    })
}
