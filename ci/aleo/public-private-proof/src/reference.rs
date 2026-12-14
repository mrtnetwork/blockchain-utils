//! Synthetic Mainnet reference values and verification inputs.

use std::sync::Arc;

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::bls12_377::Fr;
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_console_account::{Address, PrivateKey};
use snarkvm_console_network::{ConsensusVersion, MainnetV0, Network};
use snarkvm_console_program::{
    Argument, Entry, Field, Future, Literal, Owner, Plaintext, Record, Register, Request, Response,
    Scalar, Value, ValueType, U64, U8,
};
use snarkvm_ledger_block::{Execution, Fee, Transition};
use snarkvm_synthesizer_process::{
    execution_cost_for_authorization, Assignments, Authorization, CallStack, Process,
};
use snarkvm_synthesizer_snark::proof_size;
use snarkvm_utilities::{rand::TestRng, ToBytes, Uniform};

pub type N = MainnetV0;
const TRANSFER: &str = "transfer_public_to_private";
const FEE: &str = "fee_public";
pub const AMOUNT: u64 = 250;
pub const PRIORITY: u64 = 7;
const TRANSFER_SEED: u64 = 102;
const FEE_SEED: u64 = 103;
const FEE_CONSENSUS: ConsensusVersion = ConsensusVersion::V10;
pub const CONSENSUS: ConsensusVersion = ConsensusVersion::V21;
pub const BASE_FEE: u64 = 2304;
pub const STORAGE_FEE: u64 = 1652;
pub const FINALIZE_FEE: u64 = 652;

pub struct Fixture {
    pub recipient: Address<N>,
    pub execution: Execution<N>,
    pub fee: Fee<N>,
    pub main_public_inputs: Vec<Fr>,
    pub fee_public_inputs: Vec<Fr>,
    pub proved_execution_size: u64,
}

pub fn field(value: &impl ToBytes) -> Result<Fr> {
    let bytes = value.to_bytes_le()?;
    let bytes = bytes
        .try_into()
        .map_err(|_| anyhow!("expected a field value"))?;
    Fr::from_bytes_le(&bytes).map_err(|_| anyhow!("noncanonical field"))
}

pub fn request_nonces() -> Result<(Fr, Fr)> {
    let sample = |seed| field(&Field::<N>::rand(&mut TestRng::from_seed(seed)));
    Ok((sample(TRANSFER_SEED)?, sample(FEE_SEED)?))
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
    ensure!(main_transition.to_bytes_le()? == evaluated_main.to_bytes_le()?);
    ensure!(main_transition
        .inputs()
        .iter()
        .all(|input| input.serial_number().is_none()));

    let state_root = Field::<N>::from_u64(19).into();
    let execution = Execution::from([main_transition.clone()].into_iter(), state_root, None)?;
    let execution_id = execution.to_execution_id()?;
    let authorization = Authorization::try_from((vec![main], vec![main_transition.clone()]))?;
    let quote = execution_cost_for_authorization(process, &authorization, FEE_CONSENSUS)?;
    ensure!(quote == execution_cost_for_authorization(process, &authorization, CONSENSUS)?);
    let (base_fee, (storage_fee, finalize_fee)) = quote;
    ensure!((base_fee, storage_fee, finalize_fee) == (BASE_FEE, STORAGE_FEE, FINALIZE_FEE));
    let proof_size_v3 = proof_size::<N>(&[1], VarunaVersion::V3, true)?;
    ensure!(proof_size_v3 == proof_size::<N>(&[1], VarunaVersion::V2, true)?);
    ensure!(proof_size_v3 == 957);
    let proved_execution_size = execution.size_in_bytes()? + proof_size_v3 as u64;
    ensure!(storage_fee == proved_execution_size);
    let total_fee = base_fee.checked_add(PRIORITY).context("fee overflow")?;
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
        vec![future(FEE, payer, total_fee)?],
        &fee_types,
        &fee_registers,
    )?;
    let (evaluated_fee, fee_inputs) = circuit_transition(
        &process,
        &payer_key,
        &fee_request,
        &fee_types,
        &fee_registers,
    )?;
    ensure!(fee_transition.to_bytes_le()? == evaluated_fee.to_bytes_le()?);
    let fee = Fee::from(fee_transition.clone(), state_root, None)?;
    ensure!(
        fee.global_state_root() == execution.global_state_root()
            && fee.deployment_or_execution_id()? == execution_id
    );
    ensure!(
        (*fee.base_amount()?, *fee.priority_amount()?, *fee.amount()?)
            == (base_fee, PRIORITY, total_fee)
    );
    ensure!(main_transition.to_bytes_le()?.len() == 660);
    ensure!(fee_transition.to_bytes_le()?.len() == 425);
    ensure!(execution.size_in_bytes()? == 695);
    ensure!(fee.to_bytes_le()?.len() == 459);
    ensure!(main_inputs.len() == 14 && fee_inputs.len() == 12);
    Ok(Fixture {
        recipient,
        execution,
        fee,
        main_public_inputs: main_inputs,
        fee_public_inputs: fee_inputs,
        proved_execution_size,
    })
}
