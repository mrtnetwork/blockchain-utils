//! Prepare a Mainnet transaction containing one credits split.

mod proving;

pub use proving::{prove_split, MainnetSplitProofKeys, ProvedSplitPackage};

use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, ExecError};
use crate::credits_record::CreditsPlaintextRecord;
use crate::credits_record_execution::{
    build_split, SPLIT_CHANGE_REGISTER, SPLIT_FEE, SPLIT_FIRST_REGISTER,
};
use crate::ids::execution_id;
use crate::request::{CInputValue, CreditsRequestInput};
use crate::state_path::StatePathValue;
use crate::transition::{TransitionInput, TransitionOutput};

use super::{
    authorize_credits,
    inclusion::InclusionWitness,
    ledger::{
        checked_private_input_ciphertext, execute_transaction_wire, execution_wire,
        finish_transition, prepare_v1_record_output, public_assignment, PreparedTransition,
    },
    CreditsCall,
};

/// Inputs to a Mainnet split of an owned credits record.
pub struct SplitPackageInputs<'a> {
    pub private_key: &'a AleoPrivateKey,
    pub record: &'a CreditsPlaintextRecord,
    /// The amount in the first output record, in microcredits.
    pub amount: u64,
    /// Fresh, secret, nonzero request nonce.
    pub request_nonce: Fr,
    pub state_path: &'a StatePathValue,
    /// The nonzero global state root obtained independently of the path.
    pub expected_global_state_root: Fr,
}

/// An unproved sole-split package with private witnesses held in Rust.
pub struct PreparedSplitPackage {
    main: PreparedTransition,
    inclusion: InclusionWitness,
    execution_wire: Vec<u8>,
    execution_id: Fr,
}

impl PreparedSplitPackage {
    /// The canonical split transition.
    pub fn main_wire(&self) -> &[u8] {
        &self.main.wire
    }

    /// The canonical ledger execution with the split transition and no proof.
    pub fn execution_wire(&self) -> &[u8] {
        &self.execution_wire
    }

    /// Serialize the unproved Execute transaction without a separate fee.
    pub fn transaction_wire(&self) -> Result<Vec<u8>, ExecError> {
        execute_transaction_wire(&self.execution_id, &self.execution_wire, None)
    }

    pub fn main_transition_id(&self) -> Fr {
        self.main.id
    }

    pub fn execution_id(&self) -> Fr {
        self.execution_id
    }

    /// The transaction ID equals the execution ID for the sole split.
    pub fn transaction_id(&self) -> Fr {
        self.execution_id
    }

    /// Assigned public values including the constant-one slot.
    pub fn main_public_inputs(&self) -> &[Fr] {
        public_assignment(&self.main.circuit).expect("checked split public assignment")
    }

    /// Inclusion public values including the constant-one slot.
    pub fn inclusion_public_inputs(&self) -> [Fr; 6] {
        self.inclusion.public_inputs()
    }
}

/// Check the membership and split assignment, applying the protocol's 10,000
/// microcredit deduction to the change record. The sole split has no separate fee.
pub fn prepare_split(inputs: &SplitPackageInputs<'_>) -> Result<PreparedSplitPackage, ExecError> {
    let change = inputs
        .record
        .microcredits
        .checked_sub(inputs.amount)
        .and_then(|balance| balance.checked_sub(SPLIT_FEE))
        .ok_or(ExecError::Overflow)?;
    let request = authorize_credits(
        inputs.private_key,
        &inputs.request_nonce,
        &CreditsCall::Split {
            record: inputs.record.clone(),
            amount: inputs.amount,
        },
    )?;
    let [CreditsRequestInput::Record(record), CreditsRequestInput::Private {
        value: amount_value @ CInputValue::U64(amount),
        id: amount_id,
    }] = request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };
    let auth = &request.authorization;
    let inclusion = InclusionWitness::new(
        inputs.state_path,
        &inputs.expected_global_state_root,
        &record.id,
    )?;
    let amount_ciphertext = checked_private_input_ciphertext(auth, amount_value, 1, amount_id)?;
    let mut builder = Builder::new();
    let circuit = build_split(&mut builder, &request)?;
    let (first, first_id, first_sender) = prepare_v1_record_output(
        auth,
        record.owner,
        *amount,
        SPLIT_FIRST_REGISTER,
        &circuit.records[0],
        &circuit.output_ids[0],
    )?;
    let (second, second_id, second_sender) = prepare_v1_record_output(
        auth,
        record.owner,
        change,
        SPLIT_CHANGE_REGISTER,
        &circuit.records[1],
        &circuit.output_ids[1],
    )?;
    let response_fields = [
        first_id.commitment,
        first_id.checksum,
        first_sender,
        second_id.commitment,
        second_id.checksum,
        second_sender,
    ];
    let main = finish_transition(
        builder.finish(),
        auth,
        "split",
        &[
            TransitionInput::Record {
                serial_number: record.id.serial_number,
                tag: record.id.tag,
            },
            TransitionInput::Private {
                ciphertext_hash: *amount_id,
                ciphertext: Some(&amount_ciphertext),
            },
        ],
        &[
            TransitionOutput::Record {
                id: first_id,
                ciphertext: Some(&first),
            },
            TransitionOutput::Record {
                id: second_id,
                ciphertext: Some(&second),
            },
        ],
        &[record.id.serial_number, record.id.tag, *amount_id],
        &response_fields,
    )?;
    let execution_id = execution_id(&[main.id]);
    let execution_wire = execution_wire(&main.wire, &inclusion.global_root())?;
    Ok(PreparedSplitPackage {
        main,
        inclusion,
        execution_wire,
        execution_id,
    })
}
