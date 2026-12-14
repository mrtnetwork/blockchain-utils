//! Synthetic Mainnet reference values and verification inputs.

use std::sync::Arc;

use anyhow::{ensure, Result};
use bu_curves::curve::bls12_377::Fr;
use snarkvm_console_account::{Address, PrivateKey};
use snarkvm_console_network::{prelude::ToBits, ConsensusVersion, MainnetV0, Network};
use snarkvm_console_program::{
    Argument, Entry, Field, Future, HeaderLeaf, InputID, Literal, Owner, Plaintext, Record,
    Register, Request, Response, Scalar, StatePath, TransactionLeaf, TransitionLeaf, Value,
    ValueType, U64, U8,
};
use snarkvm_ledger_block::{Execution, Fee, Transition};
use snarkvm_synthesizer_process::{
    execution_cost_for_authorization, Assignments, Authorization, CallStack, Process,
};
use snarkvm_utilities::{rand::TestRng, ToBytes, Uniform};

pub type N = MainnetV0;
pub const AMOUNT: u64 = 250;
pub const BALANCE: u64 = 1000;
pub const PRIORITY: u64 = 7;
const TRANSFER_SEED: u64 = 100;
const FEE_SEED: u64 = 101;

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

fn path_data(index: u64, salt: u64, depth: u64) -> (U64<N>, Vec<Field<N>>) {
    (
        U64::new(index),
        (0..depth).map(|i| Field::from_u64(salt + i)).collect(),
    )
}

fn path_root(bits: Vec<bool>, path: &(U64<N>, Vec<Field<N>>)) -> Result<Field<N>> {
    let mut leaf = vec![false];
    leaf.extend(bits);
    let mut current = N::hash_bhp1024(&leaf)?;
    for (i, sibling) in path.1.iter().enumerate() {
        let (left, right) = if ((*path.0 >> i) & 1) == 0 {
            (current, *sibling)
        } else {
            (*sibling, current)
        };
        let mut preimage = vec![true];
        preimage.extend((left, right).to_bits_le());
        current = N::hash_bhp512(&preimage)?;
    }
    Ok(current)
}

fn verified_global_path(commitment: Field<N>, block_height: u32) -> Result<StatePath<N>> {
    let transition_leaf = TransitionLeaf::new(2, 3, commitment);
    let transition_path = path_data(2, 100, 5);
    let transition_root = path_root(transition_leaf.to_bits_le(), &transition_path)?;
    let tcm = Field::from_u64(23);
    let historic_transition_id = N::hash_bhp512(&(transition_root, tcm).to_bits_le())?;
    let transaction_leaf = TransactionLeaf::new_execution(0, historic_transition_id);
    let transaction_path = path_data(0, 200, 5);
    let transaction_id = path_root(transaction_leaf.to_bits_le(), &transaction_path)?;
    let transactions_path = path_data(1, 300, 20);
    let transactions_root = path_root(transaction_id.to_bits_le(), &transactions_path)?;
    let header_leaf = HeaderLeaf::new(1, transactions_root);
    let header_path = path_data(1, 400, 3);
    let header_root = path_root(header_leaf.to_bits_le(), &header_path)?;
    let previous_block = Field::<N>::from_u64(31);
    let block_hash = N::hash_bhp1024(&(previous_block, header_root).to_bits_le())?;
    let blocks_path = path_data(u64::from(block_height), 500, 32);
    let global_root = path_root(block_hash.to_bits_le(), &blocks_path)?;

    let reference_path = StatePath::<N>::from(
        global_root.into(),
        blocks_path.try_into()?,
        block_hash.into(),
        previous_block.into(),
        header_root,
        header_path.try_into()?,
        header_leaf,
        transactions_path.try_into()?,
        transaction_id.into(),
        transaction_path.try_into()?,
        transaction_leaf,
        transition_root,
        tcm,
        transition_path.try_into()?,
        transition_leaf,
    );
    reference_path.verify(true, *N::merkle_tree_bhp::<5>(&[])?.root())?;
    Ok(reference_path)
}

pub const CONSENSUS: ConsensusVersion = ConsensusVersion::V21;

pub struct Fixture {
    pub owner_key: PrivateKey<N>,
    pub recipient: Address<N>,
    pub spend: Record<N, Plaintext<N>>,
    pub main_request: Request<N>,
    pub fee_request: Request<N>,
    pub execution: Execution<N>,
    pub fee: Fee<N>,
    pub path: StatePath<N>,
    pub base_fee: u64,
}

pub fn fixture(process: &Process<N>) -> Result<Fixture> {
    let owner_key = PrivateKey::<N>::try_from(Field::from_u64(1))?;
    let owner = Address::try_from(&owner_key)?;
    let recipient = Address::try_from(&PrivateKey::<N>::try_from(Field::from_u64(2))?)?;
    let spend = record(
        owner,
        BALANCE,
        Scalar::from_field_lossy(&Field::from_u64(3)),
    )?;
    let main = sign(
        &owner_key,
        "transfer_private_to_public",
        vec![
            Value::Record(spend.clone()),
            plain(Literal::Address(recipient)),
            plain(Literal::U64(U64::new(AMOUNT))),
        ],
        &["credits.record", "address.public", "u64.public"],
        TRANSFER_SEED,
    )?;
    let change_randomizer = N::hash_to_scalar_psd2(&[*main.tvk(), Field::from_u64(4)])?;
    let main_transition = transition(
        &main,
        vec![
            Value::Record(record(owner, BALANCE - AMOUNT, change_randomizer)?),
            future("transfer_private_to_public", recipient, AMOUNT)?,
        ],
        &[
            "credits.record",
            "credits.aleo/transfer_private_to_public.future",
        ],
        &[4, 5],
    )?;

    let Some(InputID::Record(commitment, ..)) = main.input_ids().first() else {
        anyhow::bail!("transfer authorization has no record input");
    };
    let boundary_height = N::INCLUSION_UPGRADE_HEIGHT()?
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("invalid reference inclusion height"))?;
    ensure!(main_transition.is_credits() && !main_transition.is_upgrade());
    ensure!(boundary_height == 9_430_001);
    let path = verified_global_path(*commitment, boundary_height)?;
    ensure!(*path.block_path().leaf_index() >= u64::from(boundary_height));
    let state_root = path.global_state_root();
    let execution = Execution::from([main_transition.clone()].into_iter(), state_root, None)?;
    let execution_id = execution.to_execution_id()?;
    let authorization =
        Authorization::try_from((vec![main.clone()], vec![main_transition.clone()]))?;
    let (base_fee, (storage_fee, finalize_fee)) =
        execution_cost_for_authorization(process, &authorization, CONSENSUS)?;
    ensure!(
        (base_fee, storage_fee, finalize_fee) == (2826, 2174, 652),
        "fee quote mismatch"
    );
    let total_fee = base_fee.checked_add(PRIORITY).unwrap();
    let fee_request = sign(
        &owner_key,
        "fee_public",
        vec![
            plain(Literal::U64(U64::new(base_fee))),
            plain(Literal::U64(U64::new(PRIORITY))),
            plain(Literal::Field(execution_id)),
        ],
        &["u64.public", "u64.public", "field.public"],
        FEE_SEED,
    )?;
    let fee_transition = transition(
        &fee_request,
        vec![future("fee_public", owner, total_fee)?],
        &["credits.aleo/fee_public.future"],
        &[4],
    )?;
    let fee = Fee::from(fee_transition.clone(), state_root, None)?;
    ensure!(execution.global_state_root() == state_root && fee.global_state_root() == state_root);

    Ok(Fixture {
        owner_key,
        recipient,
        spend,
        main_request: main,
        fee_request,
        execution,
        fee,
        path,
        base_fee,
    })
}

pub fn field(value: &impl ToBytes) -> Result<Fr> {
    let bytes = value.to_bytes_le()?;
    let bytes = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected a field value"))?;
    Fr::from_bytes_le(&bytes).map_err(|_| anyhow::anyhow!("noncanonical field"))
}

/// Trusted root of the synthetic Mainnet history at the V1 inclusion boundary.
pub fn trusted_global_state_root() -> Result<Fr> {
    const ROOT: [u8; 32] = [
        0x8c, 0xe9, 0x37, 0x46, 0x54, 0xe5, 0x15, 0x84, 0xf6, 0x30, 0x69, 0xd0, 0xf7, 0x84, 0x3d,
        0x72, 0xe2, 0x26, 0x2d, 0x89, 0xb4, 0x61, 0x4a, 0x6c, 0x49, 0xe0, 0x85, 0x42, 0xce, 0xec,
        0x91, 0x0e,
    ];
    Fr::from_bytes_le(&ROOT).map_err(|_| anyhow::anyhow!("noncanonical trusted root"))
}

pub fn request_nonces() -> Result<(Fr, Fr)> {
    let draw = |seed| field(&Field::<N>::rand(&mut TestRng::from_seed(seed)));
    Ok((draw(TRANSFER_SEED)?, draw(FEE_SEED)?))
}

pub fn transition_public_inputs(
    process: &Process<N>,
    key: &PrivateKey<N>,
    request: &Request<N>,
) -> Result<Vec<Fr>> {
    type A = snarkvm_circuit::AleoV0;
    let stack = process.get_stack(request.program_id())?;
    let assignments: Assignments<N> = Arc::new(parking_lot::RwLock::new(Vec::new()));
    let call_stack = CallStack::PackageRun(vec![request.clone()], key.clone(), assignments.clone());
    let response = stack
        .execute_function::<A, _>(call_stack, None, None, &mut TestRng::from_seed(53))
        .map_err(|_| anyhow::anyhow!("reference execution did not complete"))?;
    ensure!(response.is_some(), "missing reference response");
    let assignments = assignments.read();
    let [(assignment, _)] = assignments.as_slice() else {
        anyhow::bail!("expected one reference assignment");
    };
    assignment
        .public_inputs()
        .iter()
        .map(|input| field(&input.index_value().1))
        .collect()
}

pub fn inclusion_public_inputs(fixture: &Fixture) -> Result<[Fr; 6]> {
    let Some(InputID::Record(_, _, _, serial, _)) = fixture.main_request.input_ids().first() else {
        anyhow::bail!("reference transfer has no record input");
    };
    let local_root = *N::merkle_tree_bhp::<5>(&[])?.root();
    let height = N::INCLUSION_UPGRADE_HEIGHT()?.saturating_add(1);
    Ok([
        Fr::one(),
        field(&fixture.path.global_state_root())?,
        field(&local_root)?,
        field(serial)?,
        Fr::one(),
        Fr::from_u64(u64::from(height)),
    ])
}
