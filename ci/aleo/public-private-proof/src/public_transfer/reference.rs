//! Independent synthetic Mainnet public transfer fixture.

use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use bu_curves::curve::bls12_377::Fr;
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_console_account::{Address, PrivateKey};
use snarkvm_console_network::ConsensusVersion;
use snarkvm_console_program::{
    Argument, Field, Future, Literal, Plaintext, Register, Request, Response, Value, ValueType, U64,
};
use snarkvm_ledger_block::{Execution, Fee, Transaction, Transition};
use snarkvm_synthesizer_process::{
    execution_cost_for_authorization, Assignments, Authorization, CallStack, Process,
};
use snarkvm_synthesizer_snark::proof_size;
use snarkvm_utilities::{rand::TestRng, ToBytes, Uniform};

use super::super::{canonical, field, N};
const TRANSFER: &str = "transfer_public";
const FEE: &str = "fee_public";
pub const AMOUNT: u64 = 250;
pub const PRIORITY: u64 = 7;
const TRANSFER_SEED: u64 = 110;
const FEE_SEED: u64 = 111;
const FEE_CONSENSUS: ConsensusVersion = ConsensusVersion::V10;
pub const CONSENSUS: ConsensusVersion = ConsensusVersion::V21;
pub const BASE_FEE: u64 = 2_725;
pub const STORAGE_FEE: u64 = 1_420;
pub const FINALIZE_FEE: u64 = 1_305;
pub const TRUSTED_STATE_ROOT: u64 = 19;

pub struct Fixture {
    pub recipient: Address<N>,
    pub payer: Address<N>,
    pub execution: Execution<N>,
    pub fee: Fee<N>,
    pub transaction: Transaction<N>,
    pub main_public_inputs: Vec<Fr>,
    pub fee_public_inputs: Vec<Fr>,
}

pub fn request_nonces() -> Result<(Fr, Fr)> {
    let sample = |seed| field(&Field::<N>::rand(&mut TestRng::from_seed(seed)));
    Ok((sample(TRANSFER_SEED)?, sample(FEE_SEED)?))
}

fn plain(literal: Literal<N>) -> Value<N> {
    Value::Plaintext(Plaintext::from(literal))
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

fn future(function: &str, literals: Vec<Literal<N>>) -> Result<Value<N>> {
    let arguments = literals
        .into_iter()
        .map(|literal| Argument::Plaintext(Plaintext::from(literal)))
        .collect();
    Ok(Value::Future(Future::new(
        "credits.aleo".parse()?,
        function.parse()?,
        arguments,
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
        &["address.public", "u64.public"],
        TRANSFER_SEED,
    )?;
    let main_types = ["credits.aleo/transfer_public.future"];
    let main_registers = [2];
    let main_transition = transition(
        &main,
        vec![future(
            TRANSFER,
            vec![
                Literal::Address(payer),
                Literal::Address(recipient),
                Literal::U64(U64::new(AMOUNT)),
            ],
        )?],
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

    let state_root = Field::<N>::from_u64(TRUSTED_STATE_ROOT).into();
    let execution = Execution::from([main_transition.clone()].into_iter(), state_root, None)?;
    let execution_id = execution.to_execution_id()?;
    let authorization = Authorization::try_from((vec![main], vec![main_transition.clone()]))?;
    let quote = execution_cost_for_authorization(process, &authorization, FEE_CONSENSUS)?;
    ensure!(quote == execution_cost_for_authorization(process, &authorization, CONSENSUS)?);
    let (base_fee, (storage_fee, finalize_fee)) = quote;
    ensure!(quote == (BASE_FEE, (STORAGE_FEE, FINALIZE_FEE)));
    let proof_size_v3 = proof_size::<N>(&[1], VarunaVersion::V3, true)?;
    ensure!(proof_size_v3 == 957);
    let proved_execution_size = execution.size_in_bytes()? + proof_size_v3 as u64;
    ensure!(storage_fee == proved_execution_size && finalize_fee == FINALIZE_FEE);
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
        vec![future(
            FEE,
            vec![Literal::Address(payer), Literal::U64(U64::new(total_fee))],
        )?],
        &fee_types,
        &fee_registers,
    )?;
    let (evaluated_fee, fee_inputs) = circuit_transition(
        process,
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
    ensure!(fee.is_fee_public() && fee.payer() == Some(payer));
    ensure!(fee_transition
        .inputs()
        .iter()
        .all(|input| input.serial_number().is_none()));
    ensure!(main_inputs.len() == 11 && fee_inputs.len() == 12);
    ensure!(main_inputs[0].ct_eq(&Fr::one()) == 1 && fee_inputs[0].ct_eq(&Fr::one()) == 1);
    let transaction = Transaction::from_execution(execution.clone(), Some(fee.clone()))?;
    let Transaction::Execute(_, target, included_execution, Some(included_fee)) = &transaction
    else {
        anyhow::bail!("expected an Execute transaction with a public fee");
    };
    ensure!(*target == execution_id);
    ensure!(included_execution.proof().is_none() && included_fee.proof().is_none());
    ensure!(included_execution.global_state_root() == state_root);
    ensure!(included_fee.global_state_root() == state_root);
    for (actual, expected) in [
        (
            main_transition.id().to_bytes_le()?,
            [
                0xb2, 0xaa, 0x83, 0x56, 0x82, 0xae, 0xb0, 0xb2, 0xbc, 0x38, 0xbe, 0xea, 0xeb, 0x1b,
                0x9d, 0xb4, 0x38, 0xab, 0xc9, 0x37, 0xf0, 0x6d, 0x20, 0x07, 0x61, 0x1c, 0xc2, 0x1d,
                0x9c, 0x1a, 0xe1, 0x01,
            ],
        ),
        (
            fee_transition.id().to_bytes_le()?,
            [
                0x02, 0x91, 0x93, 0x49, 0xa5, 0x93, 0x5f, 0x61, 0x0d, 0xc1, 0x1b, 0xb9, 0x14, 0x61,
                0x6f, 0x2b, 0xb9, 0x5c, 0x70, 0xc2, 0xd6, 0x2b, 0x8e, 0xdf, 0x89, 0x2c, 0xc3, 0xd9,
                0x29, 0xf3, 0xab, 0x11,
            ],
        ),
        (
            execution_id.to_bytes_le()?,
            [
                0x73, 0xac, 0x56, 0x34, 0x52, 0xa2, 0xb9, 0xc8, 0x0f, 0x57, 0x06, 0x60, 0x6d, 0x6a,
                0xe0, 0x4f, 0x9c, 0x60, 0x9d, 0x5f, 0xa2, 0xa8, 0xdd, 0xca, 0xd5, 0x92, 0x11, 0xa9,
                0xbb, 0xb4, 0x5c, 0x12,
            ],
        ),
        (
            transaction.id().to_bytes_le()?,
            [
                0x58, 0x0b, 0x42, 0x3b, 0xea, 0xc0, 0x05, 0x29, 0x2c, 0x49, 0x35, 0x53, 0xf2, 0x06,
                0x72, 0xd9, 0xf8, 0x79, 0xa6, 0xb0, 0xd5, 0x58, 0x82, 0xe8, 0x08, 0x93, 0x3a, 0xd7,
                0xca, 0x2e, 0xa8, 0x05,
            ],
        ),
    ] {
        ensure!(actual == expected);
    }
    let transaction_wire = transaction.to_bytes_le()?;
    ensure!(canonical::<Transaction<N>>(&transaction_wire)?.id() == transaction.id());
    ensure!(main_transition.to_bytes_le()?.len() == 428);
    ensure!(fee_transition.to_bytes_le()?.len() == 425);
    ensure!(execution.to_bytes_le()?.len() == 463);
    ensure!(fee.to_bytes_le()?.len() == 459);
    ensure!(transaction_wire.len() == 957);
    Ok(Fixture {
        recipient,
        payer,
        execution,
        fee,
        transaction,
        main_public_inputs: main_inputs,
        fee_public_inputs: fee_inputs,
    })
}
