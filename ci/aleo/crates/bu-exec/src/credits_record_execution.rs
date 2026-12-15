//! Mainnet join, split, upgrade, and private fee circuits for credits records.

use alloc::string::String;

use crate::bhp1024::compute_function_id_value;
use crate::builder::{Builder, CField, ExecError};
use crate::credits_record::{CCreditsRecord, CCreditsRecordOutputId};
use crate::interpreter::CValue;
use crate::request::{
    build_credits_request, CInputValue, CreditsRequestInput, CreditsRequestInputs,
    InjectedCreditsRequestInput, InjectedInput, RequestCircuit,
};
use crate::response::{
    response_credits_record_id, response_record_then_future_ids, response_two_credits_record_ids,
    CFuture,
};
use crate::values::CU64;

pub(crate) const SPLIT_FEE: u64 = 10_000;
pub(crate) const SPLIT_FIRST_REGISTER: u64 = 4;
pub(crate) const SPLIT_CHANGE_REGISTER: u64 = 5;
pub(crate) const JOIN_RECORD_REGISTER: u64 = 3;
pub(crate) const FEE_PRIVATE_CHANGE_REGISTER: u64 = 6;
pub(crate) const UPGRADE_FUNCTION: &str = "upgrade";
pub(crate) const UPGRADE_RECORD_REGISTER: u64 = 2;
pub(crate) const MAX_UPGRADE_MICROCREDITS: u64 = 1_000_000_000_000;

/// The request and record outputs of a credits operation.
pub struct CreditsRecordCircuit<const N: usize> {
    pub request: RequestCircuit<InjectedCreditsRequestInput>,
    /// The computed records in function output order.
    pub records: [CCreditsRecord; N],
    /// The corresponding publicly constrained output IDs.
    pub output_ids: [CCreditsRecordOutputId; N],
    /// The numbers of constraints appended by the request, function, and response.
    pub segment_constraints: [usize; 3],
}

#[derive(Clone, Copy)]
pub(crate) enum CreditsInputKind {
    Record,
    PrivateAddress,
    PrivateU64,
    PublicU64,
    PublicField,
}

impl CreditsInputKind {
    fn matches(self, input: &CreditsRequestInput) -> bool {
        use CreditsInputKind::*;
        use CreditsRequestInput::{Private, Public};
        matches!(
            (self, input),
            (Record, CreditsRequestInput::Record(_))
                | (
                    PrivateAddress,
                    Private {
                        value: CInputValue::Address(_),
                        ..
                    }
                )
                | (
                    PrivateU64,
                    Private {
                        value: CInputValue::U64(_),
                        ..
                    }
                )
                | (
                    PublicU64,
                    Public {
                        value: CInputValue::U64(_),
                        ..
                    }
                )
                | (
                    PublicField,
                    Public {
                        value: CInputValue::Field(_),
                        ..
                    }
                )
        )
    }
}

pub(crate) fn build_checked_credits_request(
    b: &mut Builder,
    inputs: &CreditsRequestInputs,
    function: &str,
    expected: &[CreditsInputKind],
) -> Result<RequestCircuit<InjectedCreditsRequestInput>, ExecError> {
    if inputs.inputs.len() != expected.len()
        || !expected
            .iter()
            .zip(&inputs.inputs)
            .all(|(&kind, input)| kind.matches(input))
    {
        return Err(ExecError::InvalidLength);
    }

    let function_id = compute_function_id_value(0, "credits", "aleo", function);
    if inputs.authorization.function_id.ct_eq(&function_id) != 1 {
        return Err(ExecError::ConstraintUnsatisfied);
    }
    build_credits_request(b, inputs)
}

/// Join two credits records into a V1 record owned by the first record's owner.
pub fn build_join(
    b: &mut Builder,
    inputs: &CreditsRequestInputs,
) -> Result<CreditsRecordCircuit<1>, ExecError> {
    use CreditsInputKind::Record;
    use InjectedCreditsRequestInput::Record as InjectedRecord;

    let request_start = b.num_constraints();
    let request = build_checked_credits_request(b, inputs, "join", &[Record, Record])?;
    let function_start = b.num_constraints();
    let [InjectedRecord(first), InjectedRecord(second)] = request.inputs.as_slice() else {
        return Err(ExecError::InvalidLength);
    };

    let amount = first.microcredits().add_checked(b, second.microcredits())?;
    let record = CCreditsRecord::cast(
        b,
        first.owner().clone(),
        amount,
        &request.tvk,
        JOIN_RECORD_REGISTER,
    )?;
    let response_start = b.num_constraints();
    let id = response_credits_record_id(b, &request, &record, JOIN_RECORD_REGISTER)?;

    Ok(CreditsRecordCircuit {
        request,
        records: [record],
        output_ids: [id],
        segment_constraints: [
            function_start - request_start,
            response_start - function_start,
            b.num_constraints() - response_start,
        ],
    })
}

fn split_change(b: &mut Builder, balance: &CU64, amount: &CU64) -> Result<CU64, ExecError> {
    let remaining = balance.sub_checked(b, amount)?;
    remaining.sub_checked(b, &CU64::new_constant(b, SPLIT_FEE))
}

/// Split a credits record into the requested amount and change after the split fee.
pub fn build_split(
    b: &mut Builder,
    inputs: &CreditsRequestInputs,
) -> Result<CreditsRecordCircuit<2>, ExecError> {
    use CreditsInputKind::{PrivateU64, Record};
    use InjectedCreditsRequestInput::{Private, Record as InjectedRecord};

    let request_start = b.num_constraints();
    let request = build_checked_credits_request(b, inputs, "split", &[Record, PrivateU64])?;
    let function_start = b.num_constraints();
    let [InjectedRecord(input), Private(InjectedInput::U64(amount))] = request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };

    let change = split_change(b, input.microcredits(), amount)?;
    let first = CCreditsRecord::cast(
        b,
        input.owner().clone(),
        amount.clone(),
        &request.tvk,
        SPLIT_FIRST_REGISTER,
    )?;
    let second = CCreditsRecord::cast(
        b,
        input.owner().clone(),
        change,
        &request.tvk,
        SPLIT_CHANGE_REGISTER,
    )?;
    let response_start = b.num_constraints();
    let output_ids = response_two_credits_record_ids(
        b,
        &request,
        [(&first, SPLIT_FIRST_REGISTER), (&second, SPLIT_CHANGE_REGISTER)],
    )?;

    Ok(CreditsRecordCircuit {
        request,
        records: [first, second],
        output_ids,
        segment_constraints: [
            function_start - request_start,
            response_start - function_start,
            b.num_constraints() - response_start,
        ],
    })
}

pub(crate) struct UpgradeCircuit {
    pub(crate) record: CCreditsRecord,
    pub(crate) record_id: CCreditsRecordOutputId,
    pub(crate) future: CFuture,
    pub(crate) future_id: CField,
}

pub(crate) fn build_upgrade(
    b: &mut Builder,
    inputs: &CreditsRequestInputs,
) -> Result<UpgradeCircuit, ExecError> {
    let request =
        build_checked_credits_request(b, inputs, UPGRADE_FUNCTION, &[CreditsInputKind::Record])?;
    let [InjectedCreditsRequestInput::Record(input)] = request.inputs.as_slice() else {
        return Err(ExecError::InvalidLength);
    };
    let cap = CU64::new_constant(b, MAX_UPGRADE_MICROCREDITS);
    let at_most_cap = cap.is_less_than(b, input.microcredits())?.not();
    b.enforce_equal(&at_most_cap.to_field(), &b.one())?;

    let record = CCreditsRecord::cast(
        b,
        input.owner().clone(),
        input.microcredits().clone(),
        &request.tvk,
        UPGRADE_RECORD_REGISTER,
    )?;
    let future = CFuture {
        program_id: String::from("credits.aleo"),
        function_name: String::from(UPGRADE_FUNCTION),
        arguments: alloc::vec![CValue::U64(input.microcredits().clone())],
    };
    let (record_id, future_id) =
        response_record_then_future_ids(b, &request, &record, UPGRADE_RECORD_REGISTER, &future)?;
    Ok(UpgradeCircuit {
        record,
        record_id,
        future,
        future_id,
    })
}

fn fee_change(
    b: &mut Builder,
    balance: &CU64,
    base_fee: &CU64,
    priority_fee: &CU64,
    transaction_id: &CField,
) -> Result<CU64, ExecError> {
    let zero_u64 = CU64::new_constant(b, 0);
    let base_fee_nonzero = base_fee.is_not_equal(b, &zero_u64)?;
    b.enforce_equal(&base_fee_nonzero.to_field(), &b.one())?;
    let id_nonzero = b.is_not_equal(transaction_id, &b.zero())?;
    b.enforce_equal(&id_nonzero.to_field(), &b.one())?;
    let total = base_fee.add_checked(b, priority_fee)?;
    balance.sub_checked(b, &total)
}

/// Pay the public base and priority fees from a credits record and return the change.
pub fn build_fee_private(
    b: &mut Builder,
    inputs: &CreditsRequestInputs,
) -> Result<CreditsRecordCircuit<1>, ExecError> {
    use CreditsInputKind::{PublicField, PublicU64, Record};
    use InjectedCreditsRequestInput::{Public, Record as InjectedRecord};

    let request_start = b.num_constraints();
    let request = build_checked_credits_request(
        b,
        inputs,
        "fee_private",
        &[Record, PublicU64, PublicU64, PublicField],
    )?;
    let function_start = b.num_constraints();
    let [InjectedRecord(input), Public(InjectedInput::U64(base_fee)), Public(InjectedInput::U64(priority_fee)), Public(InjectedInput::Field(deployment_or_execution_id))] =
        request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };

    let change = fee_change(
        b,
        input.microcredits(),
        base_fee,
        priority_fee,
        deployment_or_execution_id,
    )?;
    let record = CCreditsRecord::cast(
        b,
        input.owner().clone(),
        change,
        &request.tvk,
        FEE_PRIVATE_CHANGE_REGISTER,
    )?;
    let response_start = b.num_constraints();
    let id = response_credits_record_id(b, &request, &record, FEE_PRIVATE_CHANGE_REGISTER)?;

    Ok(CreditsRecordCircuit {
        request,
        records: [record],
        output_ids: [id],
        segment_constraints: [
            function_start - request_start,
            response_start - function_start,
            b.num_constraints() - response_start,
        ],
    })
}
