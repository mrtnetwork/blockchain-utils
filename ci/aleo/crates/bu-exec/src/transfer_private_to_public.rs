//! Execution circuit for Mainnet's `credits.aleo/transfer_private_to_public`.

use alloc::string::String;

use crate::bhp1024::compute_function_id_value;
use crate::builder::{Builder, CField, ExecError};
use crate::credits_record::{CCreditsRecord, CCreditsRecordOutputId};
use crate::interpreter::CValue;
use crate::request::{
    build_credits_request, CInputValue, CreditsRequestInput, CreditsRequestInputs,
    InjectedCreditsRequestInput, InjectedInput, RequestCircuit,
};
use crate::response::{response_future_output_id, CFuture};
use crate::values::{CAddress, CU64};

const PROGRAM_ID: &str = "credits.aleo";
const FUNCTION_NAME: &str = "transfer_private_to_public";
const CHANGE_REGISTER: u64 = 4;
const NUM_INPUTS: usize = 3;
const FUTURE_OUTPUT_INDEX: usize = 1;

/// The authorized request, change record, finalize future, and public output IDs.
pub struct TransferPrivateToPublicCircuit {
    pub request: RequestCircuit<InjectedCreditsRequestInput>,
    pub change_record: CCreditsRecord,
    pub record_output_id: CCreditsRecordOutputId,
    pub future: CFuture,
    pub future_output_id: CField,
    /// The numbers of constraints appended by the request, function, and response.
    pub segment_constraints: [usize; 3],
}

struct ResponseContext<'a> {
    signer: &'a CAddress,
    tvk: &'a CField,
    tcm: &'a CField,
    function_id: &'a CField,
}

struct TransferOutputs {
    change_record: CCreditsRecord,
    record_output_id: CCreditsRecordOutputId,
    future: CFuture,
    future_output_id: CField,
    function_constraints: usize,
    response_constraints: usize,
}

fn build_outputs(
    b: &mut Builder,
    record: &CCreditsRecord,
    recipient: &CAddress,
    amount: &CU64,
    context: ResponseContext<'_>,
) -> Result<TransferOutputs, ExecError> {
    let function_start = b.num_constraints();
    let change = record.microcredits().sub_checked(b, amount)?;
    let change_record = CCreditsRecord::cast(
        b,
        record.owner().clone(),
        change,
        context.tvk,
        CHANGE_REGISTER,
    )?;

    let future = CFuture {
        program_id: String::from(PROGRAM_ID),
        function_name: String::from(FUNCTION_NAME),
        arguments: alloc::vec![
            CValue::Address(recipient.clone()),
            CValue::U64(amount.clone())
        ],
    };
    let response_start = b.num_constraints();
    let record_output_id = change_record
        .to_output_id(b, context.tvk, CHANGE_REGISTER, context.signer)?
        .allocate_public(b)?;
    let future_output_id = response_future_output_id(
        b,
        context.function_id,
        &future,
        context.tcm,
        NUM_INPUTS,
        FUTURE_OUTPUT_INDEX,
    )?;
    Ok(TransferOutputs {
        change_record,
        record_output_id,
        future,
        future_output_id,
        function_constraints: response_start - function_start,
        response_constraints: b.num_constraints() - response_start,
    })
}

/// Synthesize the request and compute the change record and public finalize future.
///
/// The signed request must target Mainnet's transfer function and contain the credits
/// record, public recipient and public amount in that order. If the private balance
/// is insufficient, the resulting assignment fails the subtraction constraint.
pub fn build_transfer_private_to_public(
    b: &mut Builder,
    inputs: &CreditsRequestInputs,
) -> Result<TransferPrivateToPublicCircuit, ExecError> {
    if !matches!(
        inputs.inputs.as_slice(),
        [
            CreditsRequestInput::Record(_),
            CreditsRequestInput::Public {
                value: CInputValue::Address(_),
                ..
            },
            CreditsRequestInput::Public {
                value: CInputValue::U64(_),
                ..
            }
        ]
    ) {
        return Err(ExecError::InvalidLength);
    }

    let expected_function_id = compute_function_id_value(0, PROGRAM_ID, "aleo", FUNCTION_NAME);
    if inputs
        .authorization
        .function_id
        .ct_eq(&expected_function_id)
        != 1
    {
        return Err(ExecError::ConstraintUnsatisfied);
    }

    let request_start = b.num_constraints();
    let request = build_credits_request(b, inputs)?;
    let request_constraints = b.num_constraints() - request_start;
    let [InjectedCreditsRequestInput::Record(record), InjectedCreditsRequestInput::Public(InjectedInput::Address(recipient)), InjectedCreditsRequestInput::Public(InjectedInput::U64(amount))] =
        request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };

    let outputs = build_outputs(
        b,
        record,
        recipient,
        amount,
        ResponseContext {
            signer: &request.signer,
            tvk: &request.tvk,
            tcm: &request.tcm,
            function_id: &request.function_id,
        },
    )?;
    Ok(TransferPrivateToPublicCircuit {
        request,
        change_record: outputs.change_record,
        record_output_id: outputs.record_output_id,
        future: outputs.future,
        future_output_id: outputs.future_output_id,
        segment_constraints: [
            request_constraints,
            outputs.function_constraints,
            outputs.response_constraints,
        ],
    })
}
