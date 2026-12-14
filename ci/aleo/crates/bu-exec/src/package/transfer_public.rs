//! Prepare a Mainnet public transfer and its public fee.

mod proving;

pub use proving::{
    prove_transfer_public, MainnetTransferPublicProofKeys, ProvedTransferPublicPackage,
};

use alloc::vec::Vec;
use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
};
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, ExecError};
use crate::compute_function_id_value;
use crate::cost::{finalize_cost_v3, CostBreakdown};
use crate::finalize::FValue;
use crate::ids::{execution_id, transaction_id};
use crate::interpreter::CValue;
use crate::program::Program;
use crate::request::{CInputValue, RequestAuthorization};
use crate::transfer::build_transfer_public;
use crate::transition::{TransitionArgument, TransitionFuture, TransitionInput, TransitionOutput};

use super::{
    authorization::distinct_request_randomizers,
    authorize_with_r,
    ledger::{
        check_assignment, checked_base_fee, constraint, execute_transaction_wire, execution_wire,
        finish_transition, prepare_fee, same_point, unproved_fee_wire, PreparedTransition,
        PROGRAM_ID,
    },
    program_parent_point, request_inputs,
};

const MAIN_FUNCTION: &str = "transfer_public";
const EXECUTION_BATCH_SIZES: &[usize] = &[1];

/// Inputs to a Mainnet transfer between public credits balances.
pub struct TransferPublicPackageInputs<'a> {
    pub private_key: &'a AleoPrivateKey,
    pub recipient: EdwardsBls12Point,
    pub amount: u64,
    pub priority_fee: u64,
    /// A fresh, secret, nonzero request nonce for the transfer.
    pub main_nonce: Fr,
    /// A fresh, secret, nonzero request nonce distinct from the transfer nonce.
    pub fee_nonce: Fr,
    /// The nonzero global state root obtained independently from trusted Mainnet state.
    pub expected_global_state_root: Fr,
}

/// Canonical unproved public transfer and fee, with private witnesses held in Rust.
pub struct PreparedTransferPublicPackage {
    main: PreparedTransition,
    fee: PreparedTransition,
    global_state_root: Fr,
    execution_wire: Vec<u8>,
    execution_id: Fr,
    transaction_id: Fr,
    cost: CostBreakdown,
}

impl PreparedTransferPublicPackage {
    /// The canonical public transfer transition.
    pub fn main_wire(&self) -> &[u8] {
        &self.main.wire
    }

    /// The canonical public-fee transition.
    pub fn fee_wire(&self) -> &[u8] {
        &self.fee.wire
    }

    /// The ledger execution with the transfer and an absent proof.
    pub fn execution_wire(&self) -> &[u8] {
        &self.execution_wire
    }

    /// Serialize the canonical Fee envelope with an absent proof.
    pub fn fee_envelope_wire(&self) -> Result<Vec<u8>, ExecError> {
        unproved_fee_wire(&self.fee.wire, &self.global_state_root)
    }

    /// Serialize the canonical Execute transaction with its unproved public fee.
    pub fn transaction_wire(&self) -> Result<Vec<u8>, ExecError> {
        let fee = self.fee_envelope_wire()?;
        execute_transaction_wire(&self.transaction_id, &self.execution_wire, Some(&fee))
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

    /// Compare the two public prefixes and their satisfied assignments with the reference.
    pub fn check_reference_public_inputs(&self, main: &[Fr], fee: &[Fr]) -> Result<(), ExecError> {
        check_assignment(&self.main.circuit, main)?;
        check_assignment(&self.fee.circuit, fee)
    }

    /// Mainnet V3 base fee breakdown for the one-transition execution.
    pub fn cost(&self) -> CostBreakdown {
        self.cost
    }
}

/// Check both transition assignments, quote the Mainnet V3 fee schedule used from
/// consensus V10 onward, and prepare the canonical unproved transaction.
pub fn prepare_transfer_public(
    inputs: &TransferPublicPackageInputs<'_>,
    program: &Program,
) -> Result<PreparedTransferPublicPackage, ExecError> {
    let root = inputs.expected_global_state_root;
    constraint(!root.is_zero())?;
    let (main_r, fee_r) =
        distinct_request_randomizers(inputs.private_key, &inputs.main_nonce, &inputs.fee_nonce)?;
    let main = prepare_main(inputs, &main_r, program)?;
    let execution_id = execution_id(&[main.id]);
    let execution_wire = execution_wire(&main.wire, &root)?;
    let unproved_size = u64::try_from(execution_wire.len()).map_err(|_| ExecError::Overflow)?;
    let cost = checked_base_fee(
        unproved_size,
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
    Ok(PreparedTransferPublicPackage {
        main,
        fee,
        global_state_root: root,
        execution_wire,
        execution_id,
        transaction_id,
        cost,
    })
}

fn prepare_main(
    inputs: &TransferPublicPackageInputs<'_>,
    r: &EdwardsBls12Scalar,
    program: &Program,
) -> Result<PreparedTransition, ExecError> {
    let function_id = compute_function_id_value(0, PROGRAM_ID, "aleo", MAIN_FUNCTION);
    let plaintexts = [
        CInputValue::Address(inputs.recipient),
        CInputValue::U64(inputs.amount),
    ];
    let authorized = authorize_with_r(inputs.private_key, r, &plaintexts, &function_id, true)?;
    let [recipient_id, amount_id] = authorized.input_ids.as_slice() else {
        return Err(ExecError::InvalidLength);
    };
    let request = request_inputs(
        &program_parent_point(PROGRAM_ID)?,
        &authorized,
        &plaintexts,
        &function_id,
    );
    let mut builder = Builder::new();
    let circuit = build_transfer_public(&mut builder, program, &request)?;
    let [CValue::Address(caller), CValue::Address(recipient), CValue::U64(amount)] =
        circuit.future.arguments.as_slice()
    else {
        return Err(ExecError::ConstraintUnsatisfied);
    };
    constraint(
        circuit.future.program_id == PROGRAM_ID
            && circuit.future.function_name == MAIN_FUNCTION
            && same_point(&caller.group().value(), &authorized.signer)?
            && same_point(&recipient.group().value(), &inputs.recipient)?
            && amount.value() == inputs.amount,
    )?;

    let caller = FValue::Address(authorized.signer);
    let recipient = FValue::Address(inputs.recipient);
    let amount = FValue::U64(inputs.amount);
    let arguments = [
        TransitionArgument::Plaintext(&caller),
        TransitionArgument::Plaintext(&recipient),
        TransitionArgument::Plaintext(&amount),
    ];
    let future = TransitionFuture {
        program_id: PROGRAM_ID,
        function_name: MAIN_FUNCTION,
        arguments: &arguments,
    };
    let output_id = circuit.output_id.value();
    finish_transition(
        builder.finish(),
        &RequestAuthorization::from(&request),
        MAIN_FUNCTION,
        &[
            TransitionInput::Public {
                id: *recipient_id,
                plaintext: Some(&recipient),
            },
            TransitionInput::Public {
                id: *amount_id,
                plaintext: Some(&amount),
            },
        ],
        &[TransitionOutput::Future {
            id: output_id,
            future: Some(&future),
        }],
        &authorized.input_ids,
        &[output_id],
    )
}
