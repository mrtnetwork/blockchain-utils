//! Execution circuit for Mainnet's `credits.aleo/transfer_private`.

use crate::builder::{Builder, ExecError};
use crate::credits_record::{CCreditsRecord, CCreditsRecordOutputId};
use crate::credits_record_execution::{build_checked_credits_request, CreditsInputKind};
use crate::request::{
    CreditsRequestInputs, InjectedCreditsRequestInput, InjectedInput, RequestCircuit,
};
use crate::response::response_two_credits_record_ids;

const FUNCTION_NAME: &str = "transfer_private";
pub(crate) const RECIPIENT_REGISTER: u64 = 4;
pub(crate) const CHANGE_REGISTER: u64 = 5;

/// The request and two records produced by a private transfer.
pub struct TransferPrivateCircuit {
    pub request: RequestCircuit<InjectedCreditsRequestInput>,
    pub recipient_record: CCreditsRecord,
    pub change_record: CCreditsRecord,
    /// The public IDs of the recipient and change records, in output order.
    pub output_ids: [CCreditsRecordOutputId; 2],
    /// The numbers of constraints appended by the request, function, and response.
    pub segment_constraints: [usize; 3],
}

/// Synthesize a Mainnet private transfer from a V0 or V1 input record.
///
/// The request carries the credits record, private recipient, and private amount.
/// The function creates two V1 records. If the balance is insufficient, the
/// synthesized assignment fails the checked subtraction constraint.
pub fn build_transfer_private(
    b: &mut Builder,
    inputs: &CreditsRequestInputs,
) -> Result<TransferPrivateCircuit, ExecError> {
    use CreditsInputKind::{PrivateAddress, PrivateU64, Record};
    let request_start = b.num_constraints();
    let request = build_checked_credits_request(
        b,
        inputs,
        FUNCTION_NAME,
        &[Record, PrivateAddress, PrivateU64],
    )?;
    let function_start = b.num_constraints();
    let [InjectedCreditsRequestInput::Record(record), InjectedCreditsRequestInput::Private(InjectedInput::Address(recipient)), InjectedCreditsRequestInput::Private(InjectedInput::U64(amount))] =
        request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };

    let change = record.microcredits().sub_checked(b, amount)?;
    let recipient_record = CCreditsRecord::cast(
        b,
        recipient.clone(),
        amount.clone(),
        &request.tvk,
        RECIPIENT_REGISTER,
    )?;
    let change_record = CCreditsRecord::cast(
        b,
        record.owner().clone(),
        change,
        &request.tvk,
        CHANGE_REGISTER,
    )?;

    let response_start = b.num_constraints();
    let output_ids = response_two_credits_record_ids(
        b,
        &request,
        [
            (&recipient_record, RECIPIENT_REGISTER),
            (&change_record, CHANGE_REGISTER),
        ],
    )?;

    Ok(TransferPrivateCircuit {
        request,
        recipient_record,
        change_record,
        output_ids,
        segment_constraints: [
            function_start - request_start,
            response_start - function_start,
            b.num_constraints() - response_start,
        ],
    })
}
