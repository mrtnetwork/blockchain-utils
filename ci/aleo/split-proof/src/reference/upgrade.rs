use anyhow::{anyhow, ensure, Context, Result};
use bu_curves::curve::CurvePoint;
use bu_exec::package::{
    prepare_upgrade, prove_upgrade, MainnetUpgradeProofKeys, PreparedUpgradePackage,
    UpgradePackageInputs,
};
use bu_exec::{credits_record::CreditsRecordVersion, CreditsPlaintextRecord, StatePathValue};
use bu_varuna::{aleo::api::AleoParams, keys::aleo::AleoPrivateKey};
use snarkvm_algorithms::snark::varuna::{VarunaHidingMode, VarunaVersion};
use snarkvm_console_network::ConsensusVersion;
use snarkvm_console_program::{Argument, Future};
use snarkvm_parameters::mainnet::{InclusionVerifier, UpgradeVerifier};
use snarkvm_synthesizer_process::InclusionVersion;
use snarkvm_synthesizer_snark::{proof_size, VerifyingKey};

use super::{
    canonical, circuit_transition, field, membership, record, sign, transition, Address, Execution,
    Field, Fr, FromBytes, Input, InputID, Literal, Network, Plaintext, PrivateKey, Process, Record,
    Scalar, TestRng, ToBytes, Transaction, Transition, Uniform, Value, BALANCE, N, U64, U8,
};

pub(crate) mod native;
pub(crate) mod v1;
pub(crate) mod wasm;

const SEED: u64 = 110;
const UPGRADE: &str = "upgrade";
const CREATION_HEIGHT: u32 = 9_430_000;
const UPGRADE_HEIGHT: u32 = 9_430_001;
const BATCH_SIZES: [usize; 2] = [1, 1];
const SRS_CAPACITY: usize = 524_290;
const SHIFT_BOUNDS: [usize; 4] = [65_534, 131_070, 262_142, 524_286];
const CONSUMED_COMMITMENT: &str =
    "22ed5512661e6ea13f7fe6826f0dfa78628a1dbbbd1b09192bf2ea2c0cab6b08";
const TRANSITION_ID: &str = "6e59ea4dcecf6ec9de5e0f2f28f5609bb1ae00efc313441c6d02e4c7cafa7702";
const EXECUTION_ID: &str = "ba73ac7daaef4bf3490d1c20b8103db533485d6c3adc0047c91814fa836d7f0d";
const UPGRADE_CIRCUIT_ID: &str = "212038b6ea07015abf17581d2f243048d934766599348b4ca252f9a0ad9af7e5";
const INCLUSION_CIRCUIT_ID: &str =
    "6a02316ad80a13510d339b7b51ccabb82763b73fb79dcbc7eb92853d2ee3dd28";

const MAIN_PUBLIC: [&str; 14] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "acdc0e1d76820d1aef92de7f9f48ea54c604cea39aa80564fb6d11169a1fd805",
    "fe0fbe0d572daff01fd94366333f5ea434f1f14db71c6fc707b16e721aa9120f",
    "9f702de17ad91e815ca0b3294e9b404c807662c89cdace906aef6390754ff710",
    "0fed2b7747214784950a6d6733250ab2a79b33e6cdb92f60b22d53fc6909380b",
    "a4911f53b0e8cccac6a44d9aef22e53f6b0d09ab913c917b76ad30ca66faa507",
    "cf9a5436cb06d845ee2d3262081856fa80b8badb3c74a03d1c032c8815e26810",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "f837f27b2255aa7ec934bc0aae7c37e806fa037599c0e148ec79023df6080811",
    "4f286ac16c53911ab0c594b5e2fac8f4f2e2798a32bfa58b536e1da9f8418a08",
    "3f3921a205c4c2ea7e58999a2f9493604b90ef29cddcd07d362b55559c81fa0a",
    "be611f711ea7c1a82be50fb6f37397e61d82fed2ef92b5e995a3e7251d49750b",
    "97e374e8266c74715f994c4286a8193c8aac344fcbe0747b603f11222976c306",
    "8f04d98574ad85067c38553e9ef8fd6e16ec82376f9dbbe7e8c5a67b98549401",
];
const INCLUSION_PUBLIC: [&str; 6] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "de1e72a7a2f0d0d5706054ad4925dd79e19b77ef84ce0fdf27b30eded2595704",
    "ba314db260a504bc7ecd5b1364bbe430dfe2769b3b159fec0c8b20041adf1508",
    "a4911f53b0e8cccac6a44d9aef22e53f6b0d09ab913c917b76ad30ca66faa507",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "f1e38f0000000000000000000000000000000000000000000000000000000000",
];

struct FixturePins {
    record_version: CreditsRecordVersion,
    request_seed: u64,
    consumed_commitment: &'static str,
    transition_id: &'static str,
    execution_id: &'static str,
    main_public: &'static [&'static str; 14],
    inclusion_public: &'static [&'static str; 6],
}

const V0_PINS: FixturePins = FixturePins {
    record_version: CreditsRecordVersion::V0,
    request_seed: SEED,
    consumed_commitment: CONSUMED_COMMITMENT,
    transition_id: TRANSITION_ID,
    execution_id: EXECUTION_ID,
    main_public: &MAIN_PUBLIC,
    inclusion_public: &INCLUSION_PUBLIC,
};

fn pinned_bytes(hex: &str) -> Result<[u8; 32]> {
    ensure!(hex.len() == 64 && hex.is_ascii());
    let mut bytes = [0; 32];
    for (pair, byte) in hex.as_bytes().chunks_exact(2).zip(&mut bytes) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(bytes)
}

fn pinned_field(hex: &str) -> Result<Fr> {
    Fr::from_bytes_le(&pinned_bytes(hex)?).map_err(|_| anyhow!("noncanonical pinned field"))
}

fn public_fields_match(actual: &[Fr], expected: &[&str]) -> Result<()> {
    ensure!(actual.len() == expected.len());
    for (actual, expected) in actual.iter().zip(expected) {
        ensure!(actual.ct_eq(&pinned_field(expected)?) == 1);
    }
    Ok(())
}

fn fixture<T>(
    process: &Process<N>,
    inspect: impl FnOnce(&UpgradePackageInputs<'_>) -> Result<T>,
) -> Result<(PreparedUpgradePackage, Execution<N>, Transaction<N>, T)> {
    fixture_with_pins(process, &V0_PINS, inspect)
}

fn fixture_with_pins<T>(
    process: &Process<N>,
    pins: &FixturePins,
    inspect: impl FnOnce(&UpgradePackageInputs<'_>) -> Result<T>,
) -> Result<(PreparedUpgradePackage, Execution<N>, Transaction<N>, T)> {
    ensure!(N::INCLUSION_UPGRADE_HEIGHT()?.checked_add(1) == Some(UPGRADE_HEIGHT));
    ensure!(CREATION_HEIGHT.checked_add(1) == Some(UPGRADE_HEIGHT));
    let key = PrivateKey::<N>::try_from(Field::from_u64(1))?;
    let owner = Address::try_from(&key)?;
    let material = record(
        owner,
        BALANCE,
        Scalar::from_field_lossy(&Field::from_u64(5)),
    )?;
    let consumed = match pins.record_version {
        CreditsRecordVersion::V0 => Record::<N, Plaintext<N>>::from_plaintext(
            material.owner().clone(),
            material.data().clone(),
            *material.nonce(),
            U8::new(0),
        )?,
        CreditsRecordVersion::V1 => {
            ensure!(**material.version() == 1 && canonical(&material)?.first() == Some(&3));
            material
        }
    };
    let request = sign(
        &key,
        UPGRADE,
        vec![Value::Record(consumed.clone())],
        &["credits.record"],
        pins.request_seed,
    )?;
    let [InputID::Record(commitment, _, _, serial, tag)] = request.input_ids() else {
        anyhow::bail!("expected one record authorization");
    };
    ensure!(field(commitment)?.ct_eq(&pinned_field(pins.consumed_commitment)?) == 1);

    let output_nonce = N::hash_to_scalar_psd2(&[*request.tvk(), Field::from_u64(2)])?;
    let future = Future::new(
        *request.program_id(),
        *request.function_name(),
        vec![Argument::Plaintext(Plaintext::from(Literal::U64(
            U64::new(BALANCE),
        )))],
    );
    let types = ["credits.record", "credits.aleo/upgrade.future"];
    let registers = [2, 3];
    let reference = transition(
        &request,
        vec![
            Value::Record(record(owner, BALANCE, output_nonce)?),
            Value::Future(future),
        ],
        &types,
        &registers,
    )?;
    let (evaluated, main_public) = circuit_transition(process, &key, &request, &types, &registers)?;
    ensure!(reference.is_credits() && reference.is_upgrade());
    let [Input::Record(serial_id, tag_id)] = reference.inputs() else {
        anyhow::bail!("expected one ledger record input");
    };
    ensure!((serial_id, tag_id) == (serial, tag));
    let main_wire = canonical(&reference)?;
    ensure!(canonical(&evaluated)? == main_wire && main_wire.len() == 504);
    ensure!(field(reference.id())?.ct_eq(&pinned_field(pins.transition_id)?) == 1);
    public_fields_match(&main_public, pins.main_public)?;

    let path = membership::verified_global_path(*commitment, CREATION_HEIGHT)?;
    ensure!(*path.block_path().leaf_index() == u64::from(CREATION_HEIGHT));
    let root = path.global_state_root();
    let trusted_root = pinned_field(pins.inclusion_public[1])?;
    ensure!(field(&root)?.ct_eq(&trusted_root) == 1);
    let local_root = *N::merkle_tree_bhp::<5>(&[])?.root();
    let inclusion_public = [
        field(&Field::<N>::from_u64(1))?,
        field(&root)?,
        field(&local_root)?,
        field(serial)?,
        field(&Field::<N>::from_u64(0))?,
        field(&Field::<N>::from_u64(u64::from(UPGRADE_HEIGHT)))?,
    ];
    public_fields_match(&inclusion_public, pins.inclusion_public)?;

    let execution = Execution::from([reference].into_iter(), root, None)?;
    let transaction = Transaction::from_execution(execution.clone(), None)?;
    let execution_wire = canonical(&execution)?;
    let transaction_wire = canonical(&transaction)?;
    ensure!(execution_wire.len() == 539 && transaction_wire.len() == 574);
    let expected_id = pinned_field(pins.execution_id)?;
    ensure!(field(&execution.to_execution_id()?)?.ct_eq(&expected_id) == 1);
    ensure!(field(&transaction.id())?.ct_eq(&expected_id) == 1);

    let private_key = AleoPrivateKey::from_seed(Fr::one())
        .map_err(|err| anyhow!("derive synthetic native key: {err:?}"))?;
    let record = CreditsPlaintextRecord {
        owner: crate::point(&owner)?,
        microcredits: BALANCE,
        nonce: crate::point(consumed.nonce())?,
        version: pins.record_version,
    };
    let state_path = StatePathValue::from_bytes_le(&path.to_bytes_le()?)
        .map_err(|err| anyhow!("decode synthetic state path: {err:?}"))?;
    let inputs = UpgradePackageInputs {
        private_key: &private_key,
        record: &record,
        request_nonce: field(&Field::<N>::rand(&mut TestRng::from_seed(pins.request_seed)))?,
        state_path: &state_path,
        expected_global_state_root: trusted_root,
    };
    let prepared =
        prepare_upgrade(&inputs).map_err(|err| anyhow!("prepare native upgrade: {err:?}"))?;
    ensure!(prepared.main_wire() == main_wire);
    ensure!(prepared.execution_wire() == execution_wire);
    ensure!(
        prepared
            .transaction_wire()
            .map_err(|err| anyhow!("encode unproved upgrade: {err:?}"))?
            == transaction_wire
    );
    ensure!(
        prepared
            .main_transition_id()
            .ct_eq(&pinned_field(pins.transition_id)?)
            == 1
    );
    ensure!(prepared.execution_id().ct_eq(&expected_id) == 1);
    ensure!(prepared.transaction_id().ct_eq(&expected_id) == 1);
    public_fields_match(prepared.main_public_inputs(), pins.main_public)?;
    public_fields_match(&prepared.inclusion_public_inputs(), pins.inclusion_public)?;
    Ok((prepared, execution, transaction, inspect(&inputs)?))
}

struct UpgradeVerifiers {
    keys: MainnetUpgradeProofKeys,
    upgrade: VerifyingKey<N>,
    inclusion: VerifyingKey<N>,
    upgrade_bytes: Vec<u8>,
    inclusion_bytes: Vec<u8>,
}

fn check_keys(
    process: &Process<N>,
    transition: &Transition<N>,
) -> Result<UpgradeVerifiers> {
    let upgrade_bytes = UpgradeVerifier::load_bytes()?;
    let inclusion_bytes = InclusionVerifier::load_bytes()?;
    let keys = MainnetUpgradeProofKeys::from_verifier_bytes(&upgrade_bytes, &inclusion_bytes)
        .map_err(|err| anyhow!("authenticate native verifier artifacts: {err:?}"))?;

    let upgrade = VerifyingKey::<N>::read_le(upgrade_bytes.as_slice())?;
    let inclusion = VerifyingKey::<N>::read_le(inclusion_bytes.as_slice())?;
    ensure!(canonical(&upgrade)? == upgrade_bytes && canonical(&inclusion)? == inclusion_bytes);
    ensure!(upgrade.num_variables() == 57_937 && inclusion.num_variables() == 165_619);
    ensure!(upgrade.id < inclusion.id);
    ensure!(upgrade.id.0 == pinned_bytes(UPGRADE_CIRCUIT_ID)?);
    ensure!(inclusion.id.0 == pinned_bytes(INCLUSION_CIRCUIT_ID)?);
    let upgrade_process =
        process.get_verifying_key(*transition.program_id(), *transition.function_name())?;
    ensure!(upgrade_process.num_variables() == 43_804);
    ensure!(*upgrade == *upgrade_process);
    ensure!(&*inclusion == N::inclusion_verifying_key().as_ref());

    let mut official_capacity = 0;
    for (key, expected) in [
        (&upgrade, [16, 43_804, 43_829, 80_943, 88_775, 66_091]),
        (&inclusion, [8, 134_635, 134_839, 290_348, 173_864, 241_147]),
    ] {
        let info = key.circuit_info;
        ensure!(
            [
                info.num_public_inputs,
                info.num_public_and_private_variables,
                info.num_constraints,
                info.num_non_zero_a,
                info.num_non_zero_b,
                info.num_non_zero_c,
            ] == expected
        );
        ensure!(key.circuit_commitments.len() == 12);
        official_capacity = official_capacity
            .max(info.max_degree::<snarkvm_curves::bls12_377::Fr, VarunaHidingMode>()? + 1);
    }
    ensure!(official_capacity == 524_289);
    Ok(UpgradeVerifiers {
        keys,
        upgrade,
        inclusion,
        upgrade_bytes,
        inclusion_bytes,
    })
}

fn authenticated_params(
    prepared: &PreparedUpgradePackage,
    upgrade: &VerifyingKey<N>,
    inclusion: &VerifyingKey<N>,
) -> Result<AleoParams> {
    let capacity = prepared
        .required_prover_g1_powers()
        .map_err(|err| anyhow!("native upgrade SRS capacity: {err:?}"))?;
    ensure!(capacity == SRS_CAPACITY);
    let params = crate::support::official_params_for_keys(&[upgrade, inclusion], capacity)?;
    ensure!(params.powers_g1.len() == SRS_CAPACITY);
    ensure!(params
        .shifted_powers_g1
        .iter()
        .map(|(bound, _)| *bound)
        .eq(SHIFT_BOUNDS));
    Ok(params)
}

fn encode_packet(inputs: &UpgradePackageInputs<'_>) -> Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(2_618);
    packet.push(1);
    let mut field = [0; 32];
    inputs.private_key.seed_to_bytes_le(&mut field);
    packet.extend_from_slice(&field);
    for value in [inputs.request_nonce, inputs.expected_global_state_root] {
        value.to_bytes_le(&mut field);
        packet.extend_from_slice(&field);
    }
    packet.push(match inputs.record.version {
        CreditsRecordVersion::V0 => 0,
        CreditsRecordVersion::V1 => 1,
    });
    for point in [inputs.record.owner, inputs.record.nonce] {
        point
            .to_bytes_compressed(&mut field)
            .map_err(|_| anyhow!("encode upgrade record point"))?;
        packet.extend_from_slice(&field);
    }
    packet.extend_from_slice(&inputs.record.microcredits.to_le_bytes());
    packet.extend_from_slice(&inputs.state_path.to_bytes_le());
    ensure!(packet.len() == 2_618);
    Ok(packet)
}

fn verify_package(
    process: &Process<N>,
    unproved: &Execution<N>,
    unproved_transaction: &Transaction<N>,
    execution_wire: &[u8],
    transaction_wire: &[u8],
) -> Result<()> {
    let execution = Execution::<N>::read_le(execution_wire)?;
    ensure!(canonical(&execution)? == execution_wire && execution_wire.len() == 1_984);
    ensure!(execution.len() == 1 && execution.peek()?.is_upgrade());
    ensure!(execution.global_state_root() == unproved.global_state_root());
    let execution_id = execution.to_execution_id()?;
    ensure!(execution_id == unproved.to_execution_id()?);
    let proof = execution.proof().context("missing execution proof")?;
    ensure!(proof.is_hiding() && proof.batch_sizes() == BATCH_SIZES);
    let proof_bytes = proof.to_bytes_le()?;
    ensure!(proof_bytes.first() == Some(&1) && proof_bytes.len() == 1_445);
    ensure!(proof_size::<N>(&BATCH_SIZES, VarunaVersion::V3, true)? == proof_bytes.len());

    let mut reconstructed = unproved.to_bytes_le()?;
    ensure!(reconstructed.pop() == Some(0));
    reconstructed.push(1);
    reconstructed.extend_from_slice(&proof_bytes);
    ensure!(reconstructed == execution_wire);
    Process::verify_execution(
        ConsensusVersion::V21,
        VarunaVersion::V3,
        InclusionVersion::V1,
        &execution,
        &process.get_stacks(execution.transitions(), false)?,
    )
    .context("snarkVM rejected the sole-upgrade execution proof")?;

    let expected = Transaction::from_execution(execution, None)?;
    let actual = Transaction::<N>::read_le(transaction_wire)?;
    ensure!(canonical(&actual)? == transaction_wire);
    ensure!(transaction_wire.len() == 2_019 && transaction_wire.last() == Some(&0));
    ensure!(actual.is_execute() && actual.contains_upgrade() && actual.fee_transition().is_none());
    ensure!(
        actual
            .execution()
            .context("missing upgrade execution")?
            .len()
            == 1
    );
    ensure!(actual.id().to_bytes_le()? == execution_id.to_bytes_le()?);
    ensure!(actual.id() == expected.id() && actual.id() == unproved_transaction.id());
    ensure!(expected.to_bytes_le()? == transaction_wire);
    Ok(())
}

pub(crate) fn run() -> Result<()> {
    let process = Process::<N>::load().context("load pinned Mainnet process")?;
    let (prepared, unproved, unproved_transaction, ()) = fixture(&process, |_| Ok(()))?;
    println!("UPGRADE_ORACLE unproved package matched");

    let UpgradeVerifiers {
        keys,
        upgrade,
        inclusion,
        ..
    } = check_keys(&process, unproved.peek()?)?;
    let params = authenticated_params(&prepared, &upgrade, &inclusion)?;
    println!("UPGRADE_ORACLE verifier artifacts and SRS authenticated");

    let entropy: [u8; 32] = rand::random();
    let proved = prove_upgrade(prepared, &params, &keys, &entropy)
        .map_err(|err| anyhow!("prove native upgrade: {err:?}"))?;
    let transaction_wire = proved
        .transaction_wire()
        .map_err(|err| anyhow!("encode proved upgrade transaction: {err:?}"))?;
    verify_package(
        &process,
        &unproved,
        &unproved_transaction,
        proved.execution_wire(),
        &transaction_wire,
    )?;
    let expected_id = pinned_field(EXECUTION_ID)?;
    ensure!(proved.execution_id().ct_eq(&expected_id) == 1);
    ensure!(proved.transaction_id().ct_eq(&expected_id) == 1);
    println!("UPGRADE_ORACLE sole execution proof and fee-absent transaction verified");
    Ok(())
}
