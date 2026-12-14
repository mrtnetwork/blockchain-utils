//! Prepare a Mainnet private transfer and its public fee.

mod proving;

pub use proving::{
    prove_transfer_private, MainnetTransferPrivateProofKeys, ProvedTransferPrivatePackage,
};

use alloc::vec::Vec;
use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
};
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, ExecError};
use crate::cost::CostBreakdown;
use crate::credits_record::CreditsPlaintextRecord;
use crate::ids::{execution_id, transaction_id};
use crate::program::Program;
use crate::request::{CInputValue, CreditsRequestInput};
use crate::state_path::StatePathValue;
use crate::transfer_private::{build_transfer_private, CHANGE_REGISTER, RECIPIENT_REGISTER};
use crate::transition::{TransitionInput, TransitionOutput};

use super::{
    authorization::{authorize_credits_with_r, distinct_request_randomizers},
    inclusion::{InclusionWitness, RECORD_SPEND_BATCH_SIZES},
    ledger::{
        checked_base_fee, checked_private_input_ciphertext, constraint, execution_wire,
        finish_transition, prepare_fee, prepare_v1_record_output, public_assignment, same_point,
        PreparedTransition,
    },
    CreditsCall,
};

const MAIN_FUNCTION: &str = "transfer_private";

/// Inputs to a Mainnet transfer from an owned credits record.
pub struct TransferPrivatePackageInputs<'a> {
    pub private_key: &'a AleoPrivateKey,
    pub record: &'a CreditsPlaintextRecord,
    pub recipient: EdwardsBls12Point,
    pub amount: u64,
    pub priority_fee: u64,
    /// Fresh, secret, nonzero request nonce.
    pub main_nonce: Fr,
    /// Fresh, secret, nonzero request nonce distinct from the main nonce.
    pub fee_nonce: Fr,
    pub state_path: &'a StatePathValue,
    /// Nonzero global state root obtained independently of the supplied path.
    pub expected_global_state_root: Fr,
}

/// An unproved private transfer and public fee with private witnesses held in Rust.
pub struct PreparedTransferPrivatePackage {
    main: PreparedTransition,
    fee: PreparedTransition,
    inclusion: InclusionWitness,
    execution_wire: Vec<u8>,
    execution_id: Fr,
    transaction_id: Fr,
    cost: CostBreakdown,
    priority_fee: u64,
}

impl PreparedTransferPrivatePackage {
    /// The canonical transfer transition.
    pub fn main_wire(&self) -> &[u8] {
        &self.main.wire
    }

    /// The canonical public-fee transition.
    pub fn fee_wire(&self) -> &[u8] {
        &self.fee.wire
    }

    /// The ledger execution with one main transition and no proof.
    pub fn execution_wire(&self) -> &[u8] {
        &self.execution_wire
    }

    pub fn main_transition_id(&self) -> Fr {
        self.main.id
    }

    pub fn fee_transition_id(&self) -> Fr {
        self.fee.id
    }

    pub fn execution_id(&self) -> Fr {
        self.execution_id
    }

    pub fn transaction_id(&self) -> Fr {
        self.transaction_id
    }

    pub fn cost(&self) -> CostBreakdown {
        self.cost
    }

    pub fn priority_fee(&self) -> u64 {
        self.priority_fee
    }

    /// Assigned public values including the constant-one slot.
    pub fn main_public_inputs(&self) -> &[Fr] {
        public_assignment(&self.main.circuit).expect("checked main public assignment")
    }

    /// Assigned public values including the constant-one slot.
    pub fn fee_public_inputs(&self) -> &[Fr] {
        public_assignment(&self.fee.circuit).expect("checked fee public assignment")
    }

    /// Inclusion public values including the constant-one slot.
    pub fn inclusion_public_inputs(&self) -> [Fr; 6] {
        self.inclusion.public_inputs()
    }
}

/// Check both transition assignments and the global inclusion path, then quote
/// the Mainnet V3 fee schedule used from consensus V10 onward.
pub fn prepare_transfer_private(
    inputs: &TransferPrivatePackageInputs<'_>,
    program: &Program,
) -> Result<PreparedTransferPrivatePackage, ExecError> {
    let (main_r, fee_r) =
        distinct_request_randomizers(inputs.private_key, &inputs.main_nonce, &inputs.fee_nonce)?;
    let remaining = inputs
        .record
        .microcredits
        .checked_sub(inputs.amount)
        .ok_or(ExecError::Overflow)?;

    let (main, inclusion) = prepare_main(inputs, &main_r, remaining)?;
    let execution_id = execution_id(&[main.id]);
    let execution_wire = execution_wire(&main.wire, &inclusion.global_root())?;
    let size = u64::try_from(execution_wire.len()).map_err(|_| ExecError::Overflow)?;
    constraint(program.finalize(MAIN_FUNCTION).is_none())?;
    let cost = checked_base_fee(size, RECORD_SPEND_BATCH_SIZES, 0)?;
    let fee = prepare_fee(
        program,
        inputs.private_key,
        &fee_r,
        cost.total,
        inputs.priority_fee,
        execution_id,
    )?;
    let transaction_id = transaction_id(&[main.id], &fee.id);
    Ok(PreparedTransferPrivatePackage {
        main,
        fee,
        inclusion,
        execution_wire,
        execution_id,
        transaction_id,
        cost,
        priority_fee: inputs.priority_fee,
    })
}

fn prepare_main(
    inputs: &TransferPrivatePackageInputs<'_>,
    r: &EdwardsBls12Scalar,
    remaining: u64,
) -> Result<(PreparedTransition, InclusionWitness), ExecError> {
    let request = authorize_credits_with_r(
        inputs.private_key,
        r,
        &CreditsCall::TransferPrivate {
            record: inputs.record.clone(),
            recipient: inputs.recipient,
            amount: inputs.amount,
        },
    )?;
    let authorization = &request.authorization;
    let [CreditsRequestInput::Record(record), CreditsRequestInput::Private {
        value: recipient_value @ CInputValue::Address(recipient),
        id: recipient_id,
    }, CreditsRequestInput::Private {
        value: amount_value @ CInputValue::U64(amount),
        id: amount_id,
    }] = request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };
    constraint(same_point(recipient, &inputs.recipient)? && *amount == inputs.amount)?;
    let inclusion = InclusionWitness::new(
        inputs.state_path,
        &inputs.expected_global_state_root,
        &record.id,
    )?;
    let recipient_ciphertext =
        checked_private_input_ciphertext(authorization, recipient_value, 1, recipient_id)?;
    let amount_ciphertext =
        checked_private_input_ciphertext(authorization, amount_value, 2, amount_id)?;

    let mut builder = Builder::new();
    let circuit = build_transfer_private(&mut builder, &request)?;
    let (recipient_record, recipient_output_id, recipient_sender) = prepare_v1_record_output(
        authorization,
        *recipient,
        *amount,
        RECIPIENT_REGISTER,
        &circuit.recipient_record,
        &circuit.output_ids[0],
    )?;
    let (change_record, change_output_id, change_sender) = prepare_v1_record_output(
        authorization,
        record.owner,
        remaining,
        CHANGE_REGISTER,
        &circuit.change_record,
        &circuit.output_ids[1],
    )?;

    let ledger_inputs = [
        TransitionInput::Record {
            serial_number: record.id.serial_number,
            tag: record.id.tag,
        },
        TransitionInput::Private {
            ciphertext_hash: *recipient_id,
            ciphertext: Some(&recipient_ciphertext),
        },
        TransitionInput::Private {
            ciphertext_hash: *amount_id,
            ciphertext: Some(&amount_ciphertext),
        },
    ];
    let response_fields = [
        recipient_output_id.commitment,
        recipient_output_id.checksum,
        recipient_sender,
        change_output_id.commitment,
        change_output_id.checksum,
        change_sender,
    ];
    let ledger_outputs = [
        TransitionOutput::Record {
            id: recipient_output_id,
            ciphertext: Some(&recipient_record),
        },
        TransitionOutput::Record {
            id: change_output_id,
            ciphertext: Some(&change_record),
        },
    ];
    let main = finish_transition(
        builder.finish(),
        authorization,
        MAIN_FUNCTION,
        &ledger_inputs,
        &ledger_outputs,
        &[
            record.id.serial_number,
            record.id.tag,
            *recipient_id,
            *amount_id,
        ],
        &response_fields,
    )?;
    Ok((main, inclusion))
}
