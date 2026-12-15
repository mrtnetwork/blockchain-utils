//! Prepare a Mainnet transaction containing one credits upgrade.

mod proving;

pub use proving::{prove_upgrade, MainnetUpgradeProofKeys, ProvedUpgradePackage};

use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, ExecError};
use crate::credits_record::CreditsPlaintextRecord;
use crate::credits_record_execution::{
    build_upgrade, MAX_UPGRADE_MICROCREDITS, UPGRADE_FUNCTION, UPGRADE_RECORD_REGISTER,
};
use crate::finalize::FValue;
use crate::ids::execution_id;
use crate::interpreter::CValue;
use crate::request::CreditsRequestInput;
use crate::state_path::StatePathValue;
use crate::transition::{TransitionArgument, TransitionFuture, TransitionInput, TransitionOutput};

use super::{
    authorization::authorize_upgrade,
    inclusion::InclusionWitness,
    ledger::{
        constraint, execute_transaction_wire, execution_wire, finish_transition,
        prepare_v1_record_output, public_assignment, PreparedTransition, PROGRAM_ID,
    },
};

/// Inputs to a Mainnet upgrade of an owned record.
///
/// The state path must authenticate creation before [`crate::MAINNET_V1_INCLUSION_HEIGHT`].
pub struct UpgradePackageInputs<'a> {
    pub private_key: &'a AleoPrivateKey,
    /// The record in its original V0 or V1 encoding.
    pub record: &'a CreditsPlaintextRecord,
    /// Fresh, secret, nonzero request nonce.
    pub request_nonce: Fr,
    /// Global Mainnet path for the record's creation block.
    pub state_path: &'a StatePathValue,
    /// Nonzero global root obtained independently of the state path.
    pub expected_global_state_root: Fr,
}

/// An unproved transaction containing a single upgrade and no separate fee.
pub struct PreparedUpgradePackage {
    main: PreparedTransition,
    inclusion: InclusionWitness,
    execution_wire: Vec<u8>,
    execution_id: Fr,
}

impl PreparedUpgradePackage {
    /// Canonical upgrade transition with the replacement record and finalize future.
    pub fn main_wire(&self) -> &[u8] {
        &self.main.wire
    }

    /// The execution envelope without a proof.
    pub fn execution_wire(&self) -> &[u8] {
        &self.execution_wire
    }

    /// Serialize the unproved Execute envelope without a fee.
    pub fn transaction_wire(&self) -> Result<Vec<u8>, ExecError> {
        execute_transaction_wire(&self.execution_id, &self.execution_wire, None)
    }

    pub fn main_transition_id(&self) -> Fr {
        self.main.id
    }

    pub fn execution_id(&self) -> Fr {
        self.execution_id
    }

    pub fn transaction_id(&self) -> Fr {
        self.execution_id
    }

    /// Assigned public values including the constant-one slot.
    pub fn main_public_inputs(&self) -> &[Fr] {
        public_assignment(&self.main.circuit).expect("checked upgrade public assignment")
    }

    /// Inclusion public values including the constant-one slot.
    pub fn inclusion_public_inputs(&self) -> [Fr; 6] {
        self.inclusion.public_inputs()
    }
}

/// Prepare a Mainnet upgrade that preserves the record owner and amount.
///
/// The V1 inclusion assignment requires a creation height below
/// [`crate::MAINNET_V1_INCLUSION_HEIGHT`] for either supported record encoding.
pub fn prepare_upgrade(
    inputs: &UpgradePackageInputs<'_>,
) -> Result<PreparedUpgradePackage, ExecError> {
    constraint(inputs.record.microcredits <= MAX_UPGRADE_MICROCREDITS)?;
    let request = authorize_upgrade(inputs.private_key, &inputs.request_nonce, inputs.record)?;
    let [CreditsRequestInput::Record(record)] = request.inputs.as_slice() else {
        return Err(ExecError::InvalidLength);
    };
    let inclusion = InclusionWitness::new_upgrade(
        inputs.state_path,
        &inputs.expected_global_state_root,
        &record.id,
    )?;

    let mut builder = Builder::new();
    let circuit = build_upgrade(&mut builder, &request)?;
    let (ciphertext, id, sender) = prepare_v1_record_output(
        &request.authorization,
        record.owner,
        record.microcredits,
        UPGRADE_RECORD_REGISTER,
        &circuit.record,
        &circuit.record_id,
    )?;
    let [CValue::U64(amount)] = circuit.future.arguments.as_slice() else {
        return Err(ExecError::ConstraintUnsatisfied);
    };
    constraint(
        circuit.future.program_id == PROGRAM_ID
            && circuit.future.function_name == UPGRADE_FUNCTION
            && amount.value() == record.microcredits,
    )?;
    let amount = FValue::U64(record.microcredits);
    let arguments = [TransitionArgument::Plaintext(&amount)];
    let future = TransitionFuture {
        program_id: PROGRAM_ID,
        function_name: UPGRADE_FUNCTION,
        arguments: &arguments,
    };
    let future_id = circuit.future_id.value();
    let response_ids = [id.commitment, id.checksum, sender, future_id];
    let main = finish_transition(
        builder.finish(),
        &request.authorization,
        UPGRADE_FUNCTION,
        &[TransitionInput::Record {
            serial_number: record.id.serial_number,
            tag: record.id.tag,
        }],
        &[
            TransitionOutput::Record {
                id,
                ciphertext: Some(&ciphertext),
            },
            TransitionOutput::Future {
                id: future_id,
                future: Some(&future),
            },
        ],
        &[record.id.serial_number, record.id.tag],
        &response_ids,
    )?;
    let execution_id = execution_id(&[main.id]);
    let execution_wire = execution_wire(&main.wire, &inclusion.global_root())?;
    Ok(PreparedUpgradePackage {
        main,
        inclusion,
        execution_wire,
        execution_id,
    })
}
