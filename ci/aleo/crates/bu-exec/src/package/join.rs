//! Prepare a Mainnet credits join and its public fee.

mod proving;

pub use proving::{prove_join, MainnetJoinProofKeys, ProvedJoinPackage};

use alloc::vec::Vec;
use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Scalar};
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, ExecError};
use crate::cost::CostBreakdown;
use crate::credits_record::CreditsPlaintextRecord;
use crate::credits_record_execution::{build_join, JOIN_RECORD_REGISTER};
use crate::ids::{execution_id, transaction_id};
use crate::program::Program;
use crate::request::CreditsRequestInput;
use crate::state_path::StatePathValue;
use crate::transition::{TransitionInput, TransitionOutput};

use super::{
    authorization::{authorize_credits_with_r, distinct_request_randomizers},
    inclusion::InclusionWitness,
    ledger::{
        checked_base_fee, constraint, execution_wire, finish_transition, prepare_fee,
        prepare_v1_record_output, public_assignment, PreparedTransition,
    },
    CreditsCall,
};

const MAIN_FUNCTION: &str = "join";
// The official CircuitId order puts the two inclusion instances before join.
const EXECUTION_BATCH_SIZES: &[usize] = &[2, 1];

/// Inputs to a Mainnet join of two credits records owned by the signer.
pub struct JoinPackageInputs<'a> {
    /// The signer and public fee payer.
    pub private_key: &'a AleoPrivateKey,
    /// The two distinct records and their global inclusion paths in request input order.
    pub records: [(&'a CreditsPlaintextRecord, &'a StatePathValue); 2],
    /// The nonzero global state root obtained independently of both paths.
    pub expected_global_state_root: Fr,
    pub priority_fee: u64,
    /// Fresh, secret, nonzero join request nonce.
    pub main_nonce: Fr,
    /// Fresh, secret, nonzero fee request nonce distinct from the join nonce.
    pub fee_nonce: Fr,
}

/// An unproved join and public fee with private witnesses held in Rust.
pub struct PreparedJoinPackage {
    main: PreparedTransition,
    fee: PreparedTransition,
    inclusion: [InclusionWitness; 2],
    execution_wire: Vec<u8>,
    execution_id: Fr,
    transaction_id: Fr,
    cost: CostBreakdown,
    priority_fee: u64,
}

impl PreparedJoinPackage {
    /// The canonical join transition.
    pub fn main_wire(&self) -> &[u8] {
        &self.main.wire
    }

    /// The canonical public-fee transition.
    pub fn fee_wire(&self) -> &[u8] {
        &self.fee.wire
    }

    /// The canonical ledger execution with the join transition and no proof.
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
        public_assignment(&self.main.circuit).expect("checked join public assignment")
    }

    /// Assigned public values including the constant-one slot.
    pub fn fee_public_inputs(&self) -> &[Fr] {
        public_assignment(&self.fee.circuit).expect("checked fee public assignment")
    }

    /// Inclusion public values in record input order, including each constant-one slot.
    pub fn inclusion_public_inputs(&self) -> [[Fr; 6]; 2] {
        self.inclusion
            .each_ref()
            .map(InclusionWitness::public_inputs)
    }
}

/// Check both record memberships and transition assignments, then quote the
/// Mainnet V3 fee schedule used from consensus V10 onward.
pub fn prepare_join(
    inputs: &JoinPackageInputs<'_>,
    program: &Program,
) -> Result<PreparedJoinPackage, ExecError> {
    let [(first, _), (second, _)] = inputs.records;
    let combined = first
        .microcredits
        .checked_add(second.microcredits)
        .ok_or(ExecError::Overflow)?;
    let (main_r, fee_r) =
        distinct_request_randomizers(inputs.private_key, &inputs.main_nonce, &inputs.fee_nonce)?;

    let (main, inclusion) = prepare_main(inputs, &main_r, combined)?;
    let execution_id = execution_id(&[main.id]);
    let execution_wire = execution_wire(&main.wire, &inputs.expected_global_state_root)?;
    let size = u64::try_from(execution_wire.len()).map_err(|_| ExecError::Overflow)?;
    constraint(program.finalize(MAIN_FUNCTION).is_none())?;
    let cost = checked_base_fee(size, EXECUTION_BATCH_SIZES, 0)?;
    let fee = prepare_fee(
        program,
        inputs.private_key,
        &fee_r,
        cost.total,
        inputs.priority_fee,
        execution_id,
    )?;
    let transaction_id = transaction_id(&[main.id], &fee.id);
    Ok(PreparedJoinPackage {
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
    inputs: &JoinPackageInputs<'_>,
    r: &EdwardsBls12Scalar,
    combined: u64,
) -> Result<(PreparedTransition, [InclusionWitness; 2]), ExecError> {
    let [(first, first_path), (second, second_path)] = inputs.records;
    let request = authorize_credits_with_r(
        inputs.private_key,
        r,
        &CreditsCall::Join {
            first: first.clone(),
            second: second.clone(),
        },
    )?;
    let [CreditsRequestInput::Record(first), CreditsRequestInput::Record(second)] =
        request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };
    let root = &inputs.expected_global_state_root;
    let inclusion = [
        InclusionWitness::new(first_path, root, &first.id)?,
        InclusionWitness::new(second_path, root, &second.id)?,
    ];

    let mut builder = Builder::new();
    let circuit = build_join(&mut builder, &request)?;
    let (ciphertext, output_id, sender) = prepare_v1_record_output(
        &request.authorization,
        first.owner,
        combined,
        JOIN_RECORD_REGISTER,
        &circuit.records[0],
        &circuit.output_ids[0],
    )?;
    let ledger_inputs = [first, second].map(|record| TransitionInput::Record {
        serial_number: record.id.serial_number,
        tag: record.id.tag,
    });
    let response_fields = [output_id.commitment, output_id.checksum, sender];
    let main = finish_transition(
        builder.finish(),
        &request.authorization,
        MAIN_FUNCTION,
        &ledger_inputs,
        &[TransitionOutput::Record {
            id: output_id,
            ciphertext: Some(&ciphertext),
        }],
        &[
            first.id.serial_number,
            first.id.tag,
            second.id.serial_number,
            second.id.tag,
        ],
        &response_fields,
    )?;
    Ok((main, inclusion))
}
