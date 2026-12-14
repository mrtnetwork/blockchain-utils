//! Synthetic Mainnet reference values and verification inputs.

use std::{io::Cursor, sync::Arc};

use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::bls12_377::Fr;
use snarkvm_algorithms::snark::varuna::VarunaVersion;
use snarkvm_console_account::{Address, PrivateKey, ViewKey};
use snarkvm_console_network::{prelude::ToBits, ConsensusVersion, MainnetV0, Network};
use snarkvm_console_program::{
    compute_function_id, Argument, Entry, Field, Future, HeaderLeaf, InputID, Literal, Owner,
    Plaintext, Record, Register, Request, Response, Scalar, StatePath, TransactionLeaf,
    TransitionLeaf, Value, ValueType, U64, U8,
};
use snarkvm_ledger_block::{Execution, Fee, Input, Output, Transaction, Transition};
use snarkvm_synthesizer_process::{
    execution_cost_for_authorization, Assignments, Authorization, CallStack, Process,
};
use snarkvm_synthesizer_snark::proof_size;
use snarkvm_utilities::{rand::TestRng, FromBytes, ToBytes, Uniform};

pub type N = MainnetV0;
const TRANSFER: &str = "transfer_private";
const FEE: &str = "fee_public";
pub const AMOUNT: u64 = 250;
pub const BALANCE: u64 = 1000;
pub const PRIORITY: u64 = 7;
const TRANSFER_SEED: u64 = 104;
const FEE_SEED: u64 = 105;
const FEE_CONSENSUS: ConsensusVersion = ConsensusVersion::V10;
pub const CONSENSUS: ConsensusVersion = ConsensusVersion::V21;
pub const BASE_FEE: u64 = 2308;
pub const STORAGE_FEE: u64 = 2308;
pub const FINALIZE_FEE: u64 = 0;

pub struct Fixture {
    pub payer: Address<N>,
    pub recipient: Address<N>,
    pub consumed: Record<N, Plaintext<N>>,
    pub path: StatePath<N>,
    pub execution: Execution<N>,
    pub fee: Fee<N>,
    pub transaction: Transaction<N>,
    pub main_public: Vec<Fr>,
    pub fee_public: Vec<Fr>,
    pub inclusion_public: [Fr; 6],
    pub proved_execution_size: u64,
}

pub fn field(value: &impl ToBytes) -> Result<Fr> {
    let bytes = value
        .to_bytes_le()?
        .try_into()
        .map_err(|_| anyhow!("expected a field value"))?;
    Fr::from_bytes_le(&bytes).map_err(|_| anyhow!("noncanonical field"))
}

/// Trusted root of the synthetic Mainnet history at the V1 inclusion boundary.
pub fn trusted_global_state_root() -> Result<Fr> {
    const ROOT: [u8; 32] = [
        0x8c, 0xe9, 0x37, 0x46, 0x54, 0xe5, 0x15, 0x84, 0xf6, 0x30, 0x69, 0xd0, 0xf7, 0x84, 0x3d,
        0x72, 0xe2, 0x26, 0x2d, 0x89, 0xb4, 0x61, 0x4a, 0x6c, 0x49, 0xe0, 0x85, 0x42, 0xce, 0xec,
        0x91, 0x0e,
    ];
    Fr::from_bytes_le(&ROOT).map_err(|_| anyhow!("noncanonical trusted root"))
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

pub fn canonical<T: FromBytes + ToBytes>(value: &T) -> Result<Vec<u8>> {
    let bytes = value.to_bytes_le()?;
    let mut reader = Cursor::new(&bytes);
    ensure!(T::read_le(&mut reader)?.to_bytes_le()? == bytes);
    ensure!(reader.position() == bytes.len() as u64);
    Ok(bytes)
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

pub fn fixture(process: &Process<N>) -> Result<Fixture> {
    let payer_key = PrivateKey::<N>::try_from(Field::from_u64(1))?;
    let recipient_key = PrivateKey::<N>::try_from(Field::from_u64(2))?;
    let payer = Address::try_from(&payer_key)?;
    let recipient = Address::try_from(&recipient_key)?;
    let consumed = record(
        payer,
        BALANCE,
        Scalar::from_field_lossy(&Field::from_u64(3)),
    )?;
    let recipient_input = Plaintext::from(Literal::Address(recipient));
    let amount_input = Plaintext::from(Literal::U64(U64::new(AMOUNT)));
    let main = sign(
        &payer_key,
        TRANSFER,
        vec![
            Value::Record(consumed.clone()),
            Value::Plaintext(recipient_input.clone()),
            Value::Plaintext(amount_input.clone()),
        ],
        &["credits.record", "address.private", "u64.private"],
        TRANSFER_SEED,
    )?;
    let recipient_randomizer = N::hash_to_scalar_psd2(&[*main.tvk(), Field::from_u64(4)])?;
    let change_randomizer = N::hash_to_scalar_psd2(&[*main.tvk(), Field::from_u64(5)])?;
    let recipient_record = record(recipient, AMOUNT, recipient_randomizer)?;
    let change_record = record(payer, BALANCE - AMOUNT, change_randomizer)?;
    let main_types = ["credits.record", "credits.record"];
    let main_registers = [4, 5];
    let main_transition = transition(
        &main,
        vec![
            Value::Record(recipient_record.clone()),
            Value::Record(change_record.clone()),
        ],
        &main_types,
        &main_registers,
    )?;
    ensure!(main_transition.is_credits() && !main_transition.is_upgrade());
    let (evaluated_main, main_public) =
        circuit_transition(process, &payer_key, &main, &main_types, &main_registers)?;
    ensure!(canonical(&main_transition)? == canonical(&evaluated_main)?);

    let [InputID::Record(consumed_commitment, _, _, request_serial, request_tag), InputID::Private(request_recipient_id), InputID::Private(request_amount_id)] =
        main.input_ids()
    else {
        anyhow::bail!("expected record, private address, and private amount authorization");
    };
    let [Input::Record(serial, tag), Input::Private(recipient_id, Some(recipient_input_ciphertext)), Input::Private(amount_id, Some(amount_input_ciphertext))] =
        main_transition.inputs()
    else {
        anyhow::bail!("expected record, private address ciphertext, and private amount ciphertext");
    };
    ensure!(
        (serial, tag, recipient_id, amount_id)
            == (
                request_serial,
                request_tag,
                request_recipient_id,
                request_amount_id
            )
    );
    let function = compute_function_id(main.network_id(), main.program_id(), main.function_name())?;
    for (index, field_count, ciphertext, id, expected) in [
        (
            1,
            2,
            recipient_input_ciphertext,
            recipient_id,
            recipient_input,
        ),
        (2, 1, amount_input_ciphertext, amount_id, amount_input),
    ] {
        ensure!(ciphertext.len() == field_count);
        ensure!(N::hash_psd8(ciphertext)? == *id);
        ensure!(main_transition.inputs()[index].verify(function, main.tcm(), index));
        let input_view_key = N::hash_psd4(&[function, *main.tvk(), Field::from_u64(index as u64)])?;
        ensure!(ciphertext.decrypt_symmetric(input_view_key)? == expected);
    }

    let record_name = "credits".parse()?;
    let [Output::Record(
        recipient_commitment,
        recipient_checksum,
        Some(recipient_ciphertext),
        Some(recipient_sender),
    ), Output::Record(
        change_commitment,
        change_checksum,
        Some(change_ciphertext),
        Some(change_sender),
    )] = main_transition.outputs()
    else {
        anyhow::bail!("expected V1 recipient and change outputs, in register order");
    };
    for (
        index,
        register,
        record,
        randomizer,
        recipient_key,
        commitment,
        checksum,
        ciphertext,
        sender,
    ) in [
        (
            0,
            4,
            recipient_record,
            recipient_randomizer,
            &recipient_key,
            recipient_commitment,
            recipient_checksum,
            recipient_ciphertext,
            recipient_sender,
        ),
        (
            1,
            5,
            change_record,
            change_randomizer,
            &payer_key,
            change_commitment,
            change_checksum,
            change_ciphertext,
            change_sender,
        ),
    ] {
        ensure!(main_registers[index] == register);
        ensure!(**ciphertext.version() == 1 && ciphertext.to_bytes_le()?.len() == 118);
        ensure!(main_transition.outputs()[index].verify(
            function,
            main.tcm(),
            main.inputs().len() + index
        ));
        let (encrypted, record_view_key) = record.encrypt_symmetric(randomizer)?;
        ensure!(encrypted.to_bytes_le()? == ciphertext.to_bytes_le()?);
        ensure!(
            record.to_commitment(main.program_id(), &record_name, &record_view_key)? == *commitment
        );
        ensure!(N::hash_bhp1024(&ciphertext.to_bits_le())? == *checksum);
        let sender_mask =
            N::hash_psd4(&[N::encryption_domain(), record_view_key, Field::from_u64(1)])?;
        ensure!(*sender - sender_mask == payer.to_group().to_x_coordinate());
        ensure!(
            ciphertext
                .decrypt(&ViewKey::try_from(recipient_key)?)?
                .to_bytes_le()?
                == record.to_bytes_le()?
        );
    }

    let height = N::INCLUSION_UPGRADE_HEIGHT()?
        .checked_add(1)
        .context("inclusion height overflow")?;
    ensure!(height == 9_430_001);
    let path = verified_global_path(*consumed_commitment, height)?;
    ensure!(*path.block_path().leaf_index() == u64::from(height));
    let state_root = path.global_state_root();
    ensure!(trusted_global_state_root()?.ct_eq(&field(&state_root)?) == 1);
    let execution = Execution::from([main_transition.clone()].into_iter(), state_root, None)?;
    let execution_id = execution.to_execution_id()?;
    let authorization =
        Authorization::try_from((vec![main.clone()], vec![main_transition.clone()]))?;
    let quote = execution_cost_for_authorization(process, &authorization, FEE_CONSENSUS)?;
    ensure!(quote == execution_cost_for_authorization(process, &authorization, CONSENSUS)?);
    let (base_fee, (storage_fee, finalize_fee)) = quote;
    ensure!((base_fee, storage_fee, finalize_fee) == (BASE_FEE, STORAGE_FEE, FINALIZE_FEE));
    let proof_size_v3 = proof_size::<N>(&[1, 1], VarunaVersion::V3, true)?;
    ensure!(proof_size_v3 == proof_size::<N>(&[1, 1], VarunaVersion::V2, true)?);
    ensure!(proof_size_v3 == 1445);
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
            == (base_fee, PRIORITY, total_fee)
    );
    let transaction = Transaction::from_execution(execution.clone(), Some(fee.clone()))?;

    let local_root = *N::merkle_tree_bhp::<5>(&[])?.root();
    let inclusion_public = [
        Fr::one(),
        field(&state_root)?,
        field(&local_root)?,
        field(serial)?,
        Fr::one(),
        Fr::from_u64(u64::from(height)),
    ];
    ensure!(main_public.len() == 18 && fee_public.len() == 12);
    ensure!(canonical(&main_transition)?.len() == 828);
    ensure!(canonical(&fee_transition)?.len() == 425);
    ensure!(canonical(&execution)?.len() == 863);
    ensure!(canonical(&fee)?.len() == 459);
    ensure!(canonical(&transaction)?.len() == 1357);
    Ok(Fixture {
        payer,
        recipient,
        consumed,
        path,
        execution,
        fee,
        transaction,
        main_public,
        fee_public,
        inclusion_public,
        proved_execution_size,
    })
}
