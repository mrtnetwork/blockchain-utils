//! Prepare a Mainnet public-to-private transfer and its fee.

mod private_fee;
mod proving;

pub use private_fee::{
    prepare_public_to_private_with_private_fee, prove_public_to_private_with_private_fee,
    MainnetPublicToPrivateWithPrivateFeeProofKeys, PreparedPublicToPrivateWithPrivateFeePackage,
    ProvedPublicToPrivateWithPrivateFeePackage, PublicToPrivateWithPrivateFeeInputs,
};
pub use proving::{
    prove_public_to_private, MainnetPublicToPrivateProofKeys, ProvedPublicToPrivatePackage,
};

use alloc::vec::Vec;
use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
};
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, ExecError};
use crate::cost::{finalize_cost_v3, CostBreakdown};
use crate::finalize::FValue;
use crate::ids::{execution_id, transaction_id};
use crate::program::Program;
use crate::request::{CInputValue, CreditsRequestInput};
use crate::transfer_public_to_private::{build_transfer_public_to_private, RECORD_REGISTER};
use crate::transition::{TransitionArgument, TransitionFuture, TransitionInput, TransitionOutput};

use super::{
    authorization::{authorize_credits_with_r, distinct_request_randomizers},
    ledger::{
        check_future, checked_base_fee, checked_private_input_ciphertext, constraint,
        execution_wire, finish_transition, prepare_fee, prepare_v1_record_output,
        public_assignment, same_point, PreparedTransition, PROGRAM_ID,
    },
    CreditsCall,
};

const MAIN_FUNCTION: &str = "transfer_public_to_private";
const EXECUTION_BATCH_SIZES: &[usize] = &[1];

struct PreparedExecution {
    main: PreparedTransition,
    wire: Vec<u8>,
    id: Fr,
    cost: CostBreakdown,
}

/// Inputs to a Mainnet transfer from the signer's public balance into a private record.
pub struct PublicToPrivatePackageInputs<'a> {
    pub private_key: &'a AleoPrivateKey,
    pub recipient: EdwardsBls12Point,
    pub amount: u64,
    pub priority_fee: u64,
    /// Fresh, secret, nonzero request nonce.
    pub main_nonce: Fr,
    /// Fresh, secret, nonzero request nonce distinct from the main nonce.
    pub fee_nonce: Fr,
    /// Nonzero global state root obtained independently from trusted Mainnet state.
    pub expected_global_state_root: Fr,
}

/// An unproved execution and public fee with private circuit witnesses held in Rust.
pub struct PreparedPublicToPrivatePackage {
    main: PreparedTransition,
    fee: PreparedTransition,
    global_state_root: Fr,
    execution_wire: Vec<u8>,
    execution_id: Fr,
    transaction_id: Fr,
    cost: CostBreakdown,
    priority_fee: u64,
}

impl PreparedPublicToPrivatePackage {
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
}

/// Checks both transition assignments and quotes the Mainnet V3 fee schedule
/// used from consensus V10 onward. The transfer does not spend a record.
pub fn prepare_public_to_private(
    inputs: &PublicToPrivatePackageInputs<'_>,
    program: &Program,
) -> Result<PreparedPublicToPrivatePackage, ExecError> {
    constraint(!inputs.expected_global_state_root.is_zero())?;
    let (main_r, fee_r) =
        distinct_request_randomizers(inputs.private_key, &inputs.main_nonce, &inputs.fee_nonce)?;
    let PreparedExecution {
        main,
        wire: execution_wire,
        id: execution_id,
        cost,
    } = prepare_execution(inputs, &main_r, program)?;
    let fee = prepare_fee(
        program,
        inputs.private_key,
        &fee_r,
        cost.total,
        inputs.priority_fee,
        execution_id,
    )?;
    let transaction_id = transaction_id(&[main.id], &fee.id);
    Ok(PreparedPublicToPrivatePackage {
        main,
        fee,
        global_state_root: inputs.expected_global_state_root,
        execution_wire,
        execution_id,
        transaction_id,
        cost,
        priority_fee: inputs.priority_fee,
    })
}

fn prepare_execution(
    inputs: &PublicToPrivatePackageInputs<'_>,
    r: &EdwardsBls12Scalar,
    program: &Program,
) -> Result<PreparedExecution, ExecError> {
    let main = prepare_main(inputs, r)?;
    let id = execution_id(&[main.id]);
    let wire = execution_wire(&main.wire, &inputs.expected_global_state_root)?;
    let size = u64::try_from(wire.len()).map_err(|_| ExecError::Overflow)?;
    let cost = checked_base_fee(
        size,
        EXECUTION_BATCH_SIZES,
        finalize_cost_v3(program, MAIN_FUNCTION)?,
    )?;
    Ok(PreparedExecution {
        main,
        wire,
        id,
        cost,
    })
}

fn prepare_main(
    inputs: &PublicToPrivatePackageInputs<'_>,
    r: &EdwardsBls12Scalar,
) -> Result<PreparedTransition, ExecError> {
    let call = CreditsCall::TransferPublicToPrivate {
        recipient: inputs.recipient,
        amount: inputs.amount,
    };
    let request = authorize_credits_with_r(inputs.private_key, r, &call)?;
    let authorization = &request.authorization;
    let [CreditsRequestInput::Private {
        value: recipient_value @ CInputValue::Address(recipient),
        id: recipient_id,
    }, CreditsRequestInput::Public {
        value: CInputValue::U64(amount),
        id: amount_id,
    }] = request.inputs.as_slice()
    else {
        return Err(ExecError::InvalidLength);
    };
    constraint(same_point(recipient, &inputs.recipient)? && *amount == inputs.amount)?;
    let recipient_ciphertext =
        checked_private_input_ciphertext(authorization, recipient_value, 0, recipient_id)?;

    let mut builder = Builder::new();
    let circuit = build_transfer_public_to_private(&mut builder, &request)?;
    let (record_ciphertext, record_id, sender) = prepare_v1_record_output(
        authorization,
        *recipient,
        *amount,
        RECORD_REGISTER,
        &circuit.recipient_record,
        &circuit.record_output_id,
    )?;
    check_future(
        &circuit.future,
        MAIN_FUNCTION,
        &authorization.signer,
        *amount,
    )?;

    let caller = FValue::Address(authorization.signer);
    let amount = FValue::U64(*amount);
    let future_arguments = [
        TransitionArgument::Plaintext(&caller),
        TransitionArgument::Plaintext(&amount),
    ];
    let future = TransitionFuture {
        program_id: PROGRAM_ID,
        function_name: MAIN_FUNCTION,
        arguments: &future_arguments,
    };
    let future_id = circuit.future_output_id.value();
    let response_fields = [record_id.commitment, record_id.checksum, sender, future_id];
    let ledger_inputs = [
        TransitionInput::Private {
            ciphertext_hash: *recipient_id,
            ciphertext: Some(&recipient_ciphertext),
        },
        TransitionInput::Public {
            id: *amount_id,
            plaintext: Some(&amount),
        },
    ];
    let ledger_outputs = [
        TransitionOutput::Record {
            id: record_id,
            ciphertext: Some(&record_ciphertext),
        },
        TransitionOutput::Future {
            id: future_id,
            future: Some(&future),
        },
    ];
    finish_transition(
        builder.finish(),
        authorization,
        MAIN_FUNCTION,
        &ledger_inputs,
        &ledger_outputs,
        &[*recipient_id, *amount_id],
        &response_fields,
    )
}
