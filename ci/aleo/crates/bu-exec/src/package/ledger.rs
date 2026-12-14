//! Checked ledger assembly shared by credits execution packages.

use alloc::vec::Vec;
use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
    CurvePoint,
};
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, BuiltCircuit, ExecError};
use crate::cost::{
    proof_size_estimate, CostBreakdown, EXECUTION_STORAGE_SCALING, EXECUTION_STORAGE_THRESHOLD,
};
use crate::credits_record::{
    point_coordinates, CCreditsRecord, CCreditsRecordOutputId, CreditsPlaintextRecord,
    CreditsRecordCiphertext, CreditsRecordOutputId, CreditsRecordVersion,
};
use crate::fee_public::build_fee_public;
use crate::finalize::FValue;
use crate::generator_g_table::GENERATOR_G;
use crate::interpreter::CValue;
use crate::poseidon::network_hash_to_scalar_value;
use crate::program::Program;
use crate::request::{CInputValue, RequestAuthorization};
use crate::response::CFuture;
use crate::transition::{
    LedgerTransition, TransitionArgument, TransitionFuture, TransitionInput, TransitionOutput,
};

use super::{
    authorization::encrypt_private_input, authorize_with_r, program_parent_point, request_inputs,
};

pub(super) const PROGRAM_ID: &str = "credits.aleo";
const FEE_FUNCTION: &str = "fee_public";

pub(super) struct PreparedTransition {
    pub(super) wire: Vec<u8>,
    pub(super) id: Fr,
    pub(super) tcm: Fr,
    pub(super) circuit: BuiltCircuit,
}

pub(super) fn checked_private_input_ciphertext(
    authorization: &RequestAuthorization,
    value: &CInputValue,
    index: u16,
    expected_id: &Fr,
) -> Result<Vec<Fr>, ExecError> {
    let (fields, id) =
        encrypt_private_input(&authorization.function_id, value, &authorization.tvk, index)?;
    constraint(id.ct_eq(expected_id) == 1)?;
    Ok(fields)
}

pub(super) fn prepare_v1_record_output(
    authorization: &RequestAuthorization,
    owner: EdwardsBls12Point,
    amount: u64,
    register: u64,
    assigned_record: &CCreditsRecord,
    assigned_id: &CCreditsRecordOutputId,
) -> Result<(CreditsRecordCiphertext, CreditsRecordOutputId, Fr), ExecError> {
    let randomizer =
        network_hash_to_scalar_value::<2>(&[authorization.tvk, Fr::from_u64(register)])?;
    let record = CreditsPlaintextRecord {
        owner,
        microcredits: amount,
        nonce: GENERATOR_G[0].point().mul(&randomizer),
        version: CreditsRecordVersion::V1,
    };
    let (ciphertext, id) = record.encrypt_output(&randomizer, Some(&authorization.signer))?;
    constraint(
        same_point(&record.owner, &assigned_record.owner().group().value())?
            && same_point(&record.nonce, &assigned_record.nonce().value())?
            && amount == assigned_record.microcredits().value()
            && assigned_record
                .version_bits_le()
                .iter()
                .enumerate()
                .all(|(i, bit)| bit.value() == (i == 0)),
    )?;
    let sender = id
        .sender_ciphertext
        .ok_or(ExecError::ConstraintUnsatisfied)?;
    constraint(
        id.commitment.ct_eq(&assigned_id.commitment.value()) == 1
            && id.checksum.ct_eq(&assigned_id.checksum.value()) == 1
            && sender.ct_eq(&assigned_id.sender_ciphertext.value()) == 1,
    )?;
    Ok((ciphertext, id, sender))
}

pub(super) fn prepare_fee(
    program: &Program,
    private_key: &AleoPrivateKey,
    r: &EdwardsBls12Scalar,
    base: u64,
    priority: u64,
    execution_id: Fr,
) -> Result<PreparedTransition, ExecError> {
    let total = base.checked_add(priority).ok_or(ExecError::Overflow)?;
    let function_id = crate::compute_function_id_value(0, PROGRAM_ID, "aleo", FEE_FUNCTION);
    let plaintexts = [
        CInputValue::U64(base),
        CInputValue::U64(priority),
        CInputValue::Field(execution_id),
    ];
    let authorized = authorize_with_r(private_key, r, &plaintexts, &function_id, true)?;
    let request = request_inputs(
        &program_parent_point(PROGRAM_ID)?,
        &authorized,
        &plaintexts,
        &function_id,
    );
    let mut builder = Builder::new();
    let circuit = build_fee_public(&mut builder, program, &request)?;
    check_future(&circuit.future, FEE_FUNCTION, &authorized.signer, total)?;
    let inputs = [
        FValue::U64(base),
        FValue::U64(priority),
        FValue::Field(execution_id),
    ];
    let ledger_inputs: Vec<_> = authorized
        .input_ids
        .iter()
        .zip(&inputs)
        .map(|(id, plaintext)| TransitionInput::Public {
            id: *id,
            plaintext: Some(plaintext),
        })
        .collect();
    let signer = FValue::Address(authorized.signer);
    let total = FValue::U64(total);
    let args = [
        TransitionArgument::Plaintext(&signer),
        TransitionArgument::Plaintext(&total),
    ];
    let future = TransitionFuture {
        program_id: PROGRAM_ID,
        function_name: FEE_FUNCTION,
        arguments: &args,
    };
    let output_id = circuit.output_id.value();
    finish_transition(
        builder.finish(),
        &RequestAuthorization::from(&request),
        FEE_FUNCTION,
        &ledger_inputs,
        &[TransitionOutput::Future {
            id: output_id,
            future: Some(&future),
        }],
        &authorized.input_ids,
        &[output_id],
    )
}

pub(super) fn finish_transition(
    circuit: BuiltCircuit,
    authorization: &RequestAuthorization,
    function_name: &str,
    inputs: &[TransitionInput<'_>],
    outputs: &[TransitionOutput<'_>],
    input_ids: &[Fr],
    output_ids: &[Fr],
) -> Result<PreparedTransition, ExecError> {
    let (tpk_x, tpk_y) = point_coordinates(&authorization.tpk)?;
    let (parent_x, parent_y) = point_coordinates(&authorization.parent)?;
    let mut expected = alloc::vec![
        Fr::one(),
        tpk_x,
        tpk_y,
        authorization.tcm,
        authorization.scm
    ];
    expected.extend_from_slice(input_ids);
    expected.extend_from_slice(&[Fr::one(), parent_x, parent_y]); // Both calls are roots.
    expected.extend_from_slice(output_ids);
    check_assignment(&circuit, &expected)?;

    let ledger = LedgerTransition {
        program_id: PROGRAM_ID,
        function_name,
        inputs,
        outputs,
        tpk: authorization.tpk,
        tcm: authorization.tcm,
        scm: authorization.scm,
    };
    ledger.validate_ciphertext_digests()?;
    Ok(PreparedTransition {
        wire: ledger.to_bytes_le()?,
        id: ledger.id()?,
        tcm: authorization.tcm,
        circuit,
    })
}

pub(super) fn public_assignment(circuit: &BuiltCircuit) -> Result<&[Fr], ExecError> {
    let len = circuit
        .r1cs
        .num_public
        .checked_add(1)
        .ok_or(ExecError::Overflow)?;
    circuit
        .assignment
        .get(..len)
        .ok_or(ExecError::InvalidLength)
}

pub(super) fn check_assignment(circuit: &BuiltCircuit, expected: &[Fr]) -> Result<(), ExecError> {
    let assigned = public_assignment(circuit)?;
    constraint(assigned.len() == expected.len())?;
    constraint(
        assigned
            .iter()
            .zip(expected)
            .all(|(actual, expected)| actual.ct_eq(expected) == 1),
    )?;
    constraint(circuit.r1cs.is_satisfied(&circuit.assignment))
}

pub(super) fn check_future(
    future: &CFuture,
    function: &str,
    address: &EdwardsBls12Point,
    amount: u64,
) -> Result<(), ExecError> {
    let [CValue::Address(actual_address), CValue::U64(actual_amount)] = future.arguments.as_slice()
    else {
        return Err(ExecError::ConstraintUnsatisfied);
    };
    constraint(
        future.program_id == PROGRAM_ID
            && future.function_name == function
            && same_point(&actual_address.group().value(), address)?
            && actual_amount.value() == amount,
    )
}

pub(super) fn same_point(
    left: &EdwardsBls12Point,
    right: &EdwardsBls12Point,
) -> Result<bool, ExecError> {
    let (left_x, left_y) = point_coordinates(left)?;
    let (right_x, right_y) = point_coordinates(right)?;
    Ok((left_x.ct_eq(&right_x) & left_y.ct_eq(&right_y)) == 1)
}

pub(super) fn constraint(valid: bool) -> Result<(), ExecError> {
    if valid {
        Ok(())
    } else {
        Err(ExecError::ConstraintUnsatisfied)
    }
}

pub(super) fn execution_wire(main_wire: &[u8], root: &Fr) -> Result<Vec<u8>, ExecError> {
    const VERSION_AND_COUNT: [u8; 2] = [1, 1];
    const NO_PROOF: u8 = 0;
    let mut root_bytes = [0; 32];
    root.to_bytes_le(&mut root_bytes);
    let size = main_wire
        .len()
        .checked_add(VERSION_AND_COUNT.len() + root_bytes.len() + 1)
        .ok_or(ExecError::Overflow)?;
    let mut wire = Vec::new();
    wire.try_reserve_exact(size)
        .map_err(|_| ExecError::Overflow)?;
    wire.extend_from_slice(&VERSION_AND_COUNT);
    wire.extend_from_slice(main_wire);
    wire.extend_from_slice(&root_bytes);
    wire.push(NO_PROOF);
    Ok(wire)
}

pub(super) fn unproved_fee_wire(transition: &[u8], root: &Fr) -> Result<Vec<u8>, ExecError> {
    let mut root_bytes = [0; 32];
    root.to_bytes_le(&mut root_bytes);
    let size = transition
        .len()
        .checked_add(1 + root_bytes.len() + 1)
        .ok_or(ExecError::Overflow)?;
    let mut wire = Vec::new();
    wire.try_reserve_exact(size).map_err(|_| ExecError::Overflow)?;
    wire.push(1); // Fee version.
    wire.extend_from_slice(transition);
    wire.extend_from_slice(&root_bytes);
    wire.push(0); // Absent proof.
    Ok(wire)
}

pub(super) fn execute_transaction_wire(
    transaction_id: &Fr,
    execution: &[u8],
    fee: Option<&[u8]>,
) -> Result<Vec<u8>, ExecError> {
    const VERSION_AND_VARIANT: [u8; 2] = [1, 1];
    let mut id = [0; 32];
    transaction_id.to_bytes_le(&mut id);
    let size = execution
        .len()
        .checked_add(fee.map_or(0, <[u8]>::len))
        .and_then(|len| len.checked_add(VERSION_AND_VARIANT.len() + id.len() + 1))
        .ok_or(ExecError::Overflow)?;
    let mut wire = Vec::new();
    wire.try_reserve_exact(size)
        .map_err(|_| ExecError::Overflow)?;
    wire.extend_from_slice(&VERSION_AND_VARIANT);
    wire.extend_from_slice(&id);
    wire.extend_from_slice(execution);
    wire.push(u8::from(fee.is_some()));
    if let Some(fee) = fee {
        wire.extend_from_slice(fee);
    }
    Ok(wire)
}

pub(super) fn expected_proved_execution_size(
    unproved_size: u64,
    batch_sizes: &[usize],
) -> Result<u64, ExecError> {
    let proof_size =
        u64::try_from(proof_size_estimate(batch_sizes)).map_err(|_| ExecError::Overflow)?;
    unproved_size
        .checked_add(proof_size)
        .ok_or(ExecError::Overflow)
}

pub(super) fn checked_base_fee(
    unproved_size: u64,
    batch_sizes: &[usize],
    finalize: u64,
) -> Result<CostBreakdown, ExecError> {
    let size = expected_proved_execution_size(unproved_size, batch_sizes)?;
    let storage = if size > EXECUTION_STORAGE_THRESHOLD {
        size.checked_mul(size).ok_or(ExecError::Overflow)? / EXECUTION_STORAGE_SCALING
    } else {
        size
    };
    let total = storage.checked_add(finalize).ok_or(ExecError::Overflow)?;
    Ok(CostBreakdown {
        storage,
        finalize,
        total,
    })
}
