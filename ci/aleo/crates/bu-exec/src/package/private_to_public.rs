//! Prepare a Mainnet private-to-public transfer and its public fee.

mod proving;

pub use proving::{
    prove_private_to_public, MainnetPrivateToPublicProofKeys, ProvedPrivateToPublicPackage,
};

use alloc::vec::Vec;
use bu_curves::curve::{
    bls12_377::Fr,
    edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar},
    CurvePoint,
};
use bu_varuna::keys::aleo::AleoPrivateKey;

use crate::builder::{Builder, BuiltCircuit, ExecError};
use crate::cost::{
    finalize_cost_v3, proof_size_estimate, CostBreakdown, EXECUTION_STORAGE_SCALING,
    EXECUTION_STORAGE_THRESHOLD,
};
use crate::credits_record::{
    point_coordinates, CreditsPlaintextRecord, CreditsRecordInputId, CreditsRecordVersion,
};
use crate::fee_public::build_fee_public;
use crate::finalize::FValue;
use crate::generator_g_table::GENERATOR_G;
use crate::ids::{execution_id, transaction_id};
use crate::inclusion::{build_inclusion_v1, InclusionV1Inputs};
use crate::interpreter::CValue;
use crate::poseidon::network_hash_to_scalar_value;
use crate::program::Program;
use crate::record_circuit::serial_number_from_gamma_value;
use crate::request::{CInputValue, CreditsRequestInput, RequestAuthorization};
use crate::response::CFuture;
use crate::state_path::StatePathValue;
use crate::transfer_private_to_public::{build_transfer_private_to_public, CHANGE_REGISTER};
use crate::transition::{
    LedgerTransition, TransitionArgument, TransitionFuture, TransitionInput, TransitionOutput,
};

use super::{
    authorization::authorize_credits_with_r, authorize_with_r, program_parent_point, r_from_nonce,
    request_inputs, CreditsCall,
};

const PROGRAM_ID: &str = "credits.aleo";
const MAIN_FUNCTION: &str = "transfer_private_to_public";
const FEE_FUNCTION: &str = "fee_public";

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

struct PreparedTransition {
    wire: Vec<u8>,
    id: Fr,
    tcm: Fr,
    circuit: BuiltCircuit,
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
    if inputs.main_nonce.ct_eq(&inputs.fee_nonce) == 1 {
        return Err(ExecError::InvalidLength);
    }
    let main_r = r_from_nonce(inputs.private_key, &inputs.main_nonce)?;
    let fee_r = r_from_nonce(inputs.private_key, &inputs.fee_nonce)?;
    if main_r.ct_eq(&fee_r) == 1 {
        return Err(ExecError::InvalidLength);
    }

    let remaining = inputs
        .record
        .microcredits
        .checked_sub(inputs.amount)
        .ok_or(ExecError::Overflow)?;
    let (main, inclusion) = prepare_main(inputs, &main_r, remaining)?;
    let execution_id = execution_id(&[main.id]);
    let execution_wire = execution_wire(&main.wire, &inputs.expected_global_state_root)?;
    let size = u64::try_from(execution_wire.len()).map_err(|_| ExecError::Overflow)?;
    let cost = checked_base_fee(size, finalize_cost_v3(program, MAIN_FUNCTION)?)?;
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

    let randomizer =
        network_hash_to_scalar_value::<2>(&[authorization.tvk, Fr::from_u64(CHANGE_REGISTER)])?;
    let change = CreditsPlaintextRecord {
        owner: record.owner,
        microcredits: remaining,
        nonce: GENERATOR_G[0].point().mul(&randomizer),
        version: CreditsRecordVersion::V1,
    };
    let (change_ciphertext, change_id) =
        change.encrypt_output(&randomizer, Some(&authorization.signer))?;
    constraint(
        same_point(
            &change.owner,
            &circuit.change_record.owner().group().value(),
        )? && same_point(&change.nonce, &circuit.change_record.nonce().value())?
            && change.microcredits == circuit.change_record.microcredits().value()
            && circuit
                .change_record
                .version_bits_le()
                .iter()
                .enumerate()
                .all(|(i, bit)| bit.value() == (i == 0)),
    )?;
    let sender = change_id
        .sender_ciphertext
        .ok_or(ExecError::ConstraintUnsatisfied)?;
    constraint(
        change_id
            .commitment
            .ct_eq(&circuit.record_output_id.commitment.value())
            == 1
            && change_id
                .checksum
                .ct_eq(&circuit.record_output_id.checksum.value())
                == 1
            && sender.ct_eq(&circuit.record_output_id.sender_ciphertext.value()) == 1,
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

fn prepare_fee(
    program: &Program,
    private_key: &AleoPrivateKey,
    r: &EdwardsBls12Scalar,
    base: u64,
    priority: u64,
    execution_id: Fr,
) -> Result<PreparedTransition, ExecError> {
    let total = base.checked_add(priority).ok_or(ExecError::Overflow)?;
    let function_id = crate::compute_function_id_value(0, PROGRAM_ID, "aleo", FEE_FUNCTION);
    let plaintexts = [
        CInputValue::U64(base),
        CInputValue::U64(priority),
        CInputValue::Field(execution_id),
    ];
    let authorized = authorize_with_r(private_key, r, &plaintexts, &function_id, true)?;
    let request = request_inputs(
        &program_parent_point(PROGRAM_ID)?,
        &authorized,
        &plaintexts,
        &function_id,
    );
    let mut builder = Builder::new();
    let circuit = build_fee_public(&mut builder, program, &request)?;
    check_future(&circuit.future, FEE_FUNCTION, &authorized.signer, total)?;
    let inputs = [
        FValue::U64(base),
        FValue::U64(priority),
        FValue::Field(execution_id),
    ];
    let ledger_inputs: Vec<_> = authorized
        .input_ids
        .iter()
        .zip(&inputs)
        .map(|(id, plaintext)| TransitionInput::Public {
            id: *id,
            plaintext: Some(plaintext),
        })
        .collect();
    let signer = FValue::Address(authorized.signer);
    let total = FValue::U64(total);
    let args = [
        TransitionArgument::Plaintext(&signer),
        TransitionArgument::Plaintext(&total),
    ];
    let future = TransitionFuture {
        program_id: PROGRAM_ID,
        function_name: FEE_FUNCTION,
        arguments: &args,
    };
    let output_id = circuit.output_id.value();
    finish_transition(
        builder.finish(),
        &RequestAuthorization::from(&request),
        FEE_FUNCTION,
        &ledger_inputs,
        &[TransitionOutput::Future {
            id: output_id,
            future: Some(&future),
        }],
        &authorized.input_ids,
        &[output_id],
    )
}

fn finish_transition(
    circuit: BuiltCircuit,
    authorization: &RequestAuthorization,
    function_name: &str,
    inputs: &[TransitionInput<'_>],
    outputs: &[TransitionOutput<'_>],
    input_ids: &[Fr],
    output_ids: &[Fr],
) -> Result<PreparedTransition, ExecError> {
    let (tpk_x, tpk_y) = point_coordinates(&authorization.tpk)?;
    let (parent_x, parent_y) = point_coordinates(&authorization.parent)?;
    let mut expected = alloc::vec![
        Fr::one(),
        tpk_x,
        tpk_y,
        authorization.tcm,
        authorization.scm
    ];
    expected.extend_from_slice(input_ids);
    expected.extend_from_slice(&[Fr::one(), parent_x, parent_y]); // Both calls are roots.
    expected.extend_from_slice(output_ids);
    check_assignment(&circuit, &expected)?;

    let ledger = LedgerTransition {
        program_id: PROGRAM_ID,
        function_name,
        inputs,
        outputs,
        tpk: authorization.tpk,
        tcm: authorization.tcm,
        scm: authorization.scm,
    };
    ledger.validate_ciphertext_digests()?;
    Ok(PreparedTransition {
        wire: ledger.to_bytes_le()?,
        id: ledger.id()?,
        tcm: authorization.tcm,
        circuit,
    })
}

fn public_assignment(circuit: &BuiltCircuit) -> Result<&[Fr], ExecError> {
    let len = circuit
        .r1cs
        .num_public
        .checked_add(1)
        .ok_or(ExecError::Overflow)?;
    circuit
        .assignment
        .get(..len)
        .ok_or(ExecError::InvalidLength)
}

fn check_assignment(circuit: &BuiltCircuit, expected: &[Fr]) -> Result<(), ExecError> {
    let assigned = public_assignment(circuit)?;
    constraint(assigned.len() == expected.len())?;
    constraint(
        assigned
            .iter()
            .zip(expected)
            .all(|(actual, expected)| actual.ct_eq(expected) == 1),
    )?;
    constraint(circuit.r1cs.is_satisfied(&circuit.assignment))
}

fn check_future(
    future: &CFuture,
    function: &str,
    address: &EdwardsBls12Point,
    amount: u64,
) -> Result<(), ExecError> {
    let [CValue::Address(actual_address), CValue::U64(actual_amount)] = future.arguments.as_slice()
    else {
        return Err(ExecError::ConstraintUnsatisfied);
    };
    constraint(
        future.program_id == PROGRAM_ID
            && future.function_name == function
            && same_point(&actual_address.group().value(), address)?
            && actual_amount.value() == amount,
    )
}

fn same_point(left: &EdwardsBls12Point, right: &EdwardsBls12Point) -> Result<bool, ExecError> {
    let (left_x, left_y) = point_coordinates(left)?;
    let (right_x, right_y) = point_coordinates(right)?;
    Ok((left_x.ct_eq(&right_x) & left_y.ct_eq(&right_y)) == 1)
}

fn constraint(valid: bool) -> Result<(), ExecError> {
    if valid {
        Ok(())
    } else {
        Err(ExecError::ConstraintUnsatisfied)
    }
}

fn execution_wire(main_wire: &[u8], root: &Fr) -> Result<Vec<u8>, ExecError> {
    const VERSION_AND_COUNT: [u8; 2] = [1, 1];
    const NO_PROOF: u8 = 0;
    let mut root_bytes = [0; 32];
    root.to_bytes_le(&mut root_bytes);
    let size = main_wire
        .len()
        .checked_add(VERSION_AND_COUNT.len() + root_bytes.len() + 1)
        .ok_or(ExecError::Overflow)?;
    let mut wire = Vec::new();
    wire.try_reserve_exact(size)
        .map_err(|_| ExecError::Overflow)?;
    wire.extend_from_slice(&VERSION_AND_COUNT);
    wire.extend_from_slice(main_wire);
    wire.extend_from_slice(&root_bytes);
    wire.push(NO_PROOF);
    Ok(wire)
}

fn expected_proved_execution_size(unproved_size: u64) -> Result<u64, ExecError> {
    // One execution and one inclusion circuit in hiding mode.
    let proof_size =
        u64::try_from(proof_size_estimate(&[1, 1])).map_err(|_| ExecError::Overflow)?;
    unproved_size
        .checked_add(proof_size)
        .ok_or(ExecError::Overflow)
}

fn checked_base_fee(unproved_size: u64, finalize: u64) -> Result<CostBreakdown, ExecError> {
    let size = expected_proved_execution_size(unproved_size)?;
    let storage = if size > EXECUTION_STORAGE_THRESHOLD {
        size.checked_mul(size).ok_or(ExecError::Overflow)? / EXECUTION_STORAGE_SCALING
    } else {
        size
    };
    let total = storage.checked_add(finalize).ok_or(ExecError::Overflow)?;
    Ok(CostBreakdown {
        storage,
        finalize,
        total,
    })
}
