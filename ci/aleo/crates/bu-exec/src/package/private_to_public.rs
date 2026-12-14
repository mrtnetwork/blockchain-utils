//! Prepare a Mainnet private-to-public transfer and its public fee.

mod proving;

pub use proving::{
    prove_private_to_public, MainnetPrivateToPublicProofKeys, ProvedPrivateToPublicPackage,
};

use alloc::vec::Vec;
use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
};
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, BuiltCircuit, ExecError};
use crate::cost::{finalize_cost_v3, CostBreakdown};
use crate::credits_record::{CreditsPlaintextRecord, CreditsRecordInputId};
use crate::finalize::FValue;
use crate::ids::{execution_id, transaction_id};
use crate::inclusion::{build_inclusion_v1, InclusionV1Inputs};
use crate::program::Program;
use crate::record_circuit::serial_number_from_gamma_value;
use crate::request::{CInputValue, CreditsRequestInput};
use crate::state_path::StatePathValue;
use crate::transfer_private_to_public::{build_transfer_private_to_public, CHANGE_REGISTER};
use crate::transition::{TransitionArgument, TransitionFuture, TransitionInput, TransitionOutput};

use super::{
    authorization::{authorize_credits_with_r, distinct_request_randomizers},
    ledger::{
        check_assignment, check_future, checked_base_fee, constraint, execution_wire,
        finish_transition, prepare_fee, prepare_v1_record_output, public_assignment, same_point,
        PreparedTransition, PROGRAM_ID,
    },
    CreditsCall,
};

const MAIN_FUNCTION: &str = "transfer_private_to_public";
const EXECUTION_BATCH_SIZES: &[usize] = &[1, 1];

/// Mainnet V1 uses the V8 upgrade height plus one.
pub const MAINNET_V1_INCLUSION_HEIGHT: u32 = 9_430_001;

/// Inputs to the Mainnet package. Obtain the expected root independently of the path.
pub struct PrivateToPublicPackageInputs<'a> {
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
    pub expected_global_state_root: Fr,
}

/// An unproved execution with a public fee and private witnesses held in Rust.
pub struct PreparedPrivateToPublicPackage {
    main: PreparedTransition,
    fee: PreparedTransition,
    inclusion: InclusionWitness,
    execution_wire: Vec<u8>,
    execution_id: Fr,
    transaction_id: Fr,
    cost: CostBreakdown,
    priority_fee: u64,
}

impl PreparedPrivateToPublicPackage {
    pub fn main_wire(&self) -> &[u8] {
        &self.main.wire
    }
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
        public_assignment(self.main_circuit()).expect("checked main public assignment")
    }

    /// Assigned public values including the constant-one slot.
    pub fn fee_public_inputs(&self) -> &[Fr] {
        public_assignment(self.fee_circuit()).expect("checked fee public assignment")
    }

    /// Inclusion public values including the constant-one slot.
    pub fn inclusion_public_inputs(&self) -> [Fr; 6] {
        self.inclusion.public_inputs()
    }

    pub(crate) fn main_circuit(&self) -> &BuiltCircuit {
        &self.main.circuit
    }

    pub(crate) fn fee_circuit(&self) -> &BuiltCircuit {
        &self.fee.circuit
    }

    /// The in-crate prover synthesizes this witness on demand.
    pub(crate) fn inclusion_circuit(&self) -> Result<BuiltCircuit, ExecError> {
        let witness = &self.inclusion;
        let built = build_inclusion_v1(&InclusionV1Inputs {
            state_path: &witness.path,
            commitment: witness.commitment,
            gamma: witness.gamma,
            serial_number: witness.serial_number,
            is_record_block_height_reached: true,
            upgrade_block_height: MAINNET_V1_INCLUSION_HEIGHT,
            local_state_root: witness.local_root,
            is_global: true,
        })?;
        check_assignment(&built, &witness.public_inputs())?;
        Ok(built)
    }
}

struct InclusionWitness {
    path: StatePathValue,
    commitment: Fr,
    gamma: EdwardsBls12Point,
    serial_number: Fr,
    local_root: Fr,
}

impl InclusionWitness {
    fn new(
        inputs: &PrivateToPublicPackageInputs<'_>,
        record_id: &CreditsRecordInputId,
    ) -> Result<Self, ExecError> {
        inputs
            .state_path
            .verify_global_record(&inputs.expected_global_state_root, &record_id.commitment)?;
        let serial = serial_number_from_gamma_value(&record_id.gamma, &record_id.commitment)?;
        constraint(serial.ct_eq(&record_id.serial_number) == 1)?;
        let record_height = u32::try_from(inputs.state_path.block_path.leaf_index)
            .map_err(|_| ExecError::InvalidLength)?;
        // The supported credits call spends an existing record through the
        // non-upgrade V1 route and must meet the reference height predicate.
        constraint(record_height >= MAINNET_V1_INCLUSION_HEIGHT)?;
        Ok(Self {
            path: inputs.state_path.clone(),
            commitment: record_id.commitment,
            gamma: record_id.gamma,
            serial_number: record_id.serial_number,
            local_root: execution_id(&[]),
        })
    }

    fn public_inputs(&self) -> [Fr; 6] {
        [
            Fr::one(),
            self.path.global_state_root,
            self.local_root,
            self.serial_number,
            Fr::one(),
            Fr::from_u64(u64::from(MAINNET_V1_INCLUSION_HEIGHT)),
        ]
    }
}

/// Checks both transition assignments and the global inclusion path. Computes
/// fees under the Mainnet V3 schedule used from consensus V10 onward.
pub fn prepare_private_to_public(
    inputs: &PrivateToPublicPackageInputs<'_>,
    program: &Program,
) -> Result<PreparedPrivateToPublicPackage, ExecError> {
    let (main_r, fee_r) =
        distinct_request_randomizers(inputs.private_key, &inputs.main_nonce, &inputs.fee_nonce)?;

    let remaining = inputs
        .record
        .microcredits
        .checked_sub(inputs.amount)
        .ok_or(ExecError::Overflow)?;
    let (main, inclusion) = prepare_main(inputs, &main_r, remaining)?;
    let execution_id = execution_id(&[main.id]);
    let execution_wire = execution_wire(&main.wire, &inputs.expected_global_state_root)?;
    let size = u64::try_from(execution_wire.len()).map_err(|_| ExecError::Overflow)?;
    let cost = checked_base_fee(
        size,
        EXECUTION_BATCH_SIZES,
        finalize_cost_v3(program, MAIN_FUNCTION)?,
    )?;
    let fee = prepare_fee(
        program,
        inputs.private_key,
        &fee_r,
        cost.total,
        inputs.priority_fee,
        execution_id,
    )?;
    let transaction_id = transaction_id(&[main.id], &fee.id);
    Ok(PreparedPrivateToPublicPackage {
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
    inputs: &PrivateToPublicPackageInputs<'_>,
    r: &EdwardsBls12Scalar,
    remaining: u64,
) -> Result<(PreparedTransition, InclusionWitness), ExecError> {
    let call = CreditsCall::TransferPrivateToPublic {
        record: inputs.record.clone(),
        recipient: inputs.recipient,
        amount: inputs.amount,
    };
    let request = authorize_credits_with_r(inputs.private_key, r, &call)?;
    let authorization = &request.authorization;
    let [CreditsRequestInput::Record(record), CreditsRequestInput::Public {
        value: CInputValue::Address(recipient),
        id: recipient_id,
    }, CreditsRequestInput::Public {
        value: CInputValue::U64(amount),
        id: amount_id,
    }] = request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };
    constraint(same_point(recipient, &inputs.recipient)? && *amount == inputs.amount)?;
    let inclusion = InclusionWitness::new(inputs, &record.id)?;
    let mut builder = Builder::new();
    let circuit = build_transfer_private_to_public(&mut builder, &request)?;

    let (change_ciphertext, change_id, sender) = prepare_v1_record_output(
        authorization,
        record.owner,
        remaining,
        CHANGE_REGISTER,
        &circuit.change_record,
        &circuit.record_output_id,
    )?;
    check_future(&circuit.future, MAIN_FUNCTION, recipient, *amount)?;

    let addr = FValue::Address(*recipient);
    let amount = FValue::U64(*amount);
    let future_arguments = [
        TransitionArgument::Plaintext(&addr),
        TransitionArgument::Plaintext(&amount),
    ];
    let future = TransitionFuture {
        program_id: PROGRAM_ID,
        function_name: MAIN_FUNCTION,
        arguments: &future_arguments,
    };
    let future_id = circuit.future_output_id.value();
    let response_fields = [change_id.commitment, change_id.checksum, sender, future_id];
    let ledger_inputs = [
        TransitionInput::Record {
            serial_number: record.id.serial_number,
            tag: record.id.tag,
        },
        TransitionInput::Public {
            id: *recipient_id,
            plaintext: Some(&addr),
        },
        TransitionInput::Public {
            id: *amount_id,
            plaintext: Some(&amount),
        },
    ];
    let ledger_outputs = [
        TransitionOutput::Record {
            id: change_id,
            ciphertext: Some(&change_ciphertext),
        },
        TransitionOutput::Future {
            id: future_id,
            future: Some(&future),
        },
    ];

    let transition = finish_transition(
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
    Ok((transition, inclusion))
}
