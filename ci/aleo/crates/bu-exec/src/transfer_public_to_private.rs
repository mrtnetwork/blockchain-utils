//! Execution circuit for Mainnet's `credits.aleo/transfer_public_to_private`.

use alloc::string::String;

use crate::bhp1024::compute_function_id_value;
use crate::builder::{Builder, CField, ExecError};
use crate::credits_record::{CCreditsRecord, CCreditsRecordOutputId};
use crate::interpreter::CValue;
use crate::request::{
    build_credits_request, CInputValue, CreditsRequestInput, CreditsRequestInputs,
    InjectedCreditsRequestInput, InjectedInput, RequestCircuit,
};
use crate::response::{response_record_then_future_ids, CFuture};
use crate::values::CAddress;

const PROGRAM_ID: &str = "credits.aleo";
const FUNCTION_NAME: &str = "transfer_public_to_private";
pub(crate) const RECORD_REGISTER: u64 = 2;

/// The authorized request, recipient record, finalize future, and public output IDs.
pub struct TransferPublicToPrivateCircuit {
    pub request: RequestCircuit<InjectedCreditsRequestInput>,
    pub recipient_record: CCreditsRecord,
    pub record_output_id: CCreditsRecordOutputId,
    pub future: CFuture,
    pub future_output_id: CField,
    /// Numbers of constraints appended by the request, function, and response.
    pub segment_constraints: [usize; 3],
}

/// Synthesizes a Mainnet request with a private recipient and public amount,
/// then produces the recipient record and the caller's public finalize debit.
pub fn build_transfer_public_to_private(
    b: &mut Builder,
    inputs: &CreditsRequestInputs,
) -> Result<TransferPublicToPrivateCircuit, ExecError> {
    if !matches!(
        inputs.inputs.as_slice(),
        [
            CreditsRequestInput::Private {
                value: CInputValue::Address(_),
                ..
            },
            CreditsRequestInput::Public {
                value: CInputValue::U64(_),
                ..
            },
        ]
    ) {
        return Err(ExecError::InvalidLength);
    }
    let expected = compute_function_id_value(0, PROGRAM_ID, "aleo", FUNCTION_NAME);
    if inputs.authorization.function_id.ct_eq(&expected) != 1 {
        return Err(ExecError::ConstraintUnsatisfied);
    }

    let request_start = b.num_constraints();
    let request = build_credits_request(b, inputs)?;
    let function_start = b.num_constraints();
    let [InjectedCreditsRequestInput::Private(InjectedInput::Address(recipient)), InjectedCreditsRequestInput::Public(InjectedInput::U64(amount))] =
        request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };
    let recipient_record = CCreditsRecord::cast(
        b,
        recipient.clone(),
        amount.clone(),
        &request.tvk,
        RECORD_REGISTER,
    )?;
    let future = CFuture {
        program_id: String::from(PROGRAM_ID),
        function_name: String::from(FUNCTION_NAME),
        arguments: alloc::vec![
            CValue::Address(CAddress::from_group(request.caller.clone())),
            CValue::U64(amount.clone()),
        ],
    };
    let response_start = b.num_constraints();
    let (record_output_id, future_output_id) =
        response_record_then_future_ids(b, &request, &recipient_record, RECORD_REGISTER, &future)?;
    Ok(TransferPublicToPrivateCircuit {
        request,
        recipient_record,
        record_output_id,
        future,
        future_output_id,
        segment_constraints: [
            function_start - request_start,
            response_start - function_start,
            b.num_constraints() - response_start,
        ],
    })
}
