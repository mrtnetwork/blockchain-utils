//! Prepare a public-to-private transfer with a record-funded fee.

mod proving;

pub use proving::{
    prove_public_to_private_with_private_fee, MainnetPublicToPrivateWithPrivateFeeProofKeys,
    ProvedPublicToPrivateWithPrivateFeePackage,
};

use alloc::vec::Vec;

use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Scalar};

use crate::builder::{Builder, ExecError};
use crate::cost::CostBreakdown;
use crate::credits_record::CreditsPlaintextRecord;
use crate::credits_record_execution::{build_fee_private, FEE_PRIVATE_CHANGE_REGISTER};
use crate::finalize::FValue;
use crate::ids::transaction_id;
use crate::program::Program;
use crate::request::{CInputValue, CreditsRequestInput};
use crate::state_path::StatePathValue;
use crate::transition::{TransitionInput, TransitionOutput};

use super::super::{
    authorization::{authorize_credits_with_r, distinct_request_randomizers},
    inclusion::InclusionWitness,
    ledger::{
        constraint, execute_transaction_wire, finish_transition, prepare_v1_record_output,
        public_assignment, unproved_fee_wire, PreparedTransition,
    },
    CreditsCall,
};
use super::{prepare_execution, PreparedExecution, PublicToPrivatePackageInputs};

const FEE_FUNCTION: &str = "fee_private";

/// Inputs to a Mainnet public-to-private transfer with a private fee.
pub struct PublicToPrivateWithPrivateFeeInputs<'a> {
    /// Transfer inputs, including distinct request nonces and the shared trusted root.
    pub transfer: PublicToPrivatePackageInputs<'a>,
    /// A credits record owned by the same signer and used to pay the fee.
    pub fee_record: &'a CreditsPlaintextRecord,
    /// The fee record's global inclusion path under the transfer's trusted root.
    pub fee_state_path: &'a StatePathValue,
}

/// An unproved transfer and private fee, with private witnesses held in Rust.
pub struct PreparedPublicToPrivateWithPrivateFeePackage {
    execution: PreparedExecution,
    fee: PreparedTransition,
    fee_inclusion: InclusionWitness,
    transaction_id: Fr,
    priority_fee: u64,
}

impl PreparedPublicToPrivateWithPrivateFeePackage {
    /// The canonical transfer transition.
    pub fn main_wire(&self) -> &[u8] {
        &self.execution.main.wire
    }

    /// The canonical private-fee transition.
    pub fn fee_wire(&self) -> &[u8] {
        &self.fee.wire
    }

    /// The canonical execution with no proof.
    pub fn execution_wire(&self) -> &[u8] {
        &self.execution.wire
    }

    /// Serialize the canonical Fee envelope with no proof.
    pub fn fee_envelope_wire(&self) -> Result<Vec<u8>, ExecError> {
        unproved_fee_wire(&self.fee.wire, &self.fee_inclusion.global_root())
    }

    /// Serialize the canonical unproved Execute transaction with its private fee.
    pub fn transaction_wire(&self) -> Result<Vec<u8>, ExecError> {
        let fee = self.fee_envelope_wire()?;
        execute_transaction_wire(&self.transaction_id, &self.execution.wire, Some(&fee))
    }

    pub fn main_transition_id(&self) -> Fr {
        self.execution.main.id
    }

    pub fn fee_transition_id(&self) -> Fr {
        self.fee.id
    }

    pub fn execution_id(&self) -> Fr {
        self.execution.id
    }

    pub fn transaction_id(&self) -> Fr {
        self.transaction_id
    }

    pub fn cost(&self) -> CostBreakdown {
        self.execution.cost
    }

    pub fn priority_fee(&self) -> u64 {
        self.priority_fee
    }

    /// Transfer public values including the constant-one slot.
    pub fn main_public_inputs(&self) -> &[Fr] {
        public_assignment(&self.execution.main.circuit).expect("checked main public assignment")
    }

    /// Private-fee public values including the constant-one slot.
    pub fn fee_public_inputs(&self) -> &[Fr] {
        public_assignment(&self.fee.circuit).expect("checked private fee public assignment")
    }

    /// Fee record inclusion values including the constant-one slot.
    pub fn fee_inclusion_public_inputs(&self) -> [Fr; 6] {
        self.fee_inclusion.public_inputs()
    }
}

/// Prepare the shared Mainnet V3 execution quote and bind the private fee to
/// the execution ID. The fee record and both assignments stay inside Rust.
pub fn prepare_public_to_private_with_private_fee(
    inputs: &PublicToPrivateWithPrivateFeeInputs<'_>,
    program: &Program,
) -> Result<PreparedPublicToPrivateWithPrivateFeePackage, ExecError> {
    let transfer = &inputs.transfer;
    constraint(!transfer.expected_global_state_root.is_zero())?;
    let (main_r, fee_r) = distinct_request_randomizers(
        transfer.private_key,
        &transfer.main_nonce,
        &transfer.fee_nonce,
    )?;
    let execution = prepare_execution(transfer, &main_r, program)?;
    let (fee, fee_inclusion) =
        prepare_private_fee(inputs, &fee_r, execution.cost.total, execution.id)?;
    let transaction_id = transaction_id(&[execution.main.id], &fee.id);
    Ok(PreparedPublicToPrivateWithPrivateFeePackage {
        execution,
        fee,
        fee_inclusion,
        transaction_id,
        priority_fee: transfer.priority_fee,
    })
}

fn prepare_private_fee(
    inputs: &PublicToPrivateWithPrivateFeeInputs<'_>,
    r: &EdwardsBls12Scalar,
    base_fee: u64,
    execution_id: Fr,
) -> Result<(PreparedTransition, InclusionWitness), ExecError> {
    let transfer = &inputs.transfer;
    constraint(base_fee != 0 && !execution_id.is_zero())?;
    let total = base_fee
        .checked_add(transfer.priority_fee)
        .ok_or(ExecError::Overflow)?;
    let change = inputs
        .fee_record
        .microcredits
        .checked_sub(total)
        .ok_or(ExecError::Overflow)?;
    let request = authorize_credits_with_r(
        transfer.private_key,
        r,
        &CreditsCall::FeePrivate {
            record: inputs.fee_record.clone(),
            base_fee,
            priority_fee: transfer.priority_fee,
            deployment_or_execution_id: execution_id,
        },
    )?;
    let [CreditsRequestInput::Record(record), CreditsRequestInput::Public {
        value: CInputValue::U64(base),
        id: base_id,
    }, CreditsRequestInput::Public {
        value: CInputValue::U64(priority),
        id: priority_id,
    }, CreditsRequestInput::Public {
        value: CInputValue::Field(target),
        id: target_id,
    }] = request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };
    constraint(
        *base == base_fee && *priority == transfer.priority_fee && target.ct_eq(&execution_id) == 1,
    )?;
    let inclusion = InclusionWitness::new(
        inputs.fee_state_path,
        &transfer.expected_global_state_root,
        &record.id,
    )?;
    let mut builder = Builder::new();
    let circuit = build_fee_private(&mut builder, &request)?;
    let (ciphertext, output_id, sender) = prepare_v1_record_output(
        &request.authorization,
        record.owner,
        change,
        FEE_PRIVATE_CHANGE_REGISTER,
        &circuit.records[0],
        &circuit.output_ids[0],
    )?;
    let response = [output_id.commitment, output_id.checksum, sender];
    let fee = finish_transition(
        builder.finish(),
        &request.authorization,
        FEE_FUNCTION,
        &[
            TransitionInput::Record {
                serial_number: record.id.serial_number,
                tag: record.id.tag,
            },
            TransitionInput::Public {
                id: *base_id,
                plaintext: Some(&FValue::U64(*base)),
            },
            TransitionInput::Public {
                id: *priority_id,
                plaintext: Some(&FValue::U64(*priority)),
            },
            TransitionInput::Public {
                id: *target_id,
                plaintext: Some(&FValue::Field(*target)),
            },
        ],
        &[TransitionOutput::Record {
            id: output_id,
            ciphertext: Some(&ciphertext),
        }],
        &[
            record.id.serial_number,
            record.id.tag,
            *base_id,
            *priority_id,
            *target_id,
        ],
        &response,
    )?;
    Ok((fee, inclusion))
}
