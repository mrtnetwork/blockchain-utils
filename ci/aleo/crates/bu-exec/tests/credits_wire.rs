#[path = "credits_wire/fixtures.rs"]
mod fixtures;

use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point, CurvePoint};
use bu_exec::credits_record::{
    CreditsRecordCiphertext, CreditsRecordOutputId, CreditsRecordVersion,
};
use bu_exec::{
    execution_id, merkle_root_bhp, transaction_id, FValue, LedgerTransition, TransitionArgument,
    TransitionFuture, TransitionInput, TransitionOutput,
};
use fixtures::*;

fn bytes(encoded: &str) -> Vec<u8> {
    assert_eq!(encoded.len() % 2, 0);
    encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn field(encoded: &str) -> Fr {
    Fr::from_bytes_le(&bytes(encoded).try_into().unwrap()).unwrap()
}

fn point(encoded: &str) -> EdwardsBls12Point {
    EdwardsBls12Point::from_bytes(&bytes(encoded)).unwrap()
}

fn assert_transition(
    transition: &LedgerTransition<'_>,
    expected_id: &str,
    expected_bytes: &str,
    expected_size: usize,
) -> Fr {
    transition.validate_ciphertext_digests().unwrap();
    assert_eq!(transition.size_bytes().unwrap(), expected_size);
    assert_eq!(transition.to_bytes_le().unwrap(), bytes(expected_bytes));
    let id = transition.id().unwrap();
    assert_eq!(id.ct_eq(&field(expected_id)), 1);
    id
}

fn transfer_id() -> Fr {
    let recipient = FValue::Address(point(RECIPIENT));
    let amount = FValue::U64(250);
    let inputs = [
        TransitionInput::Record {
            serial_number: field(SERIAL),
            tag: field(TAG),
        },
        TransitionInput::Public {
            id: field(RECIPIENT_INPUT_ID),
            plaintext: Some(&recipient),
        },
        TransitionInput::Public {
            id: field(AMOUNT_INPUT_ID),
            plaintext: Some(&amount),
        },
    ];
    let arguments = [
        TransitionArgument::Plaintext(&recipient),
        TransitionArgument::Plaintext(&amount),
    ];
    let future = TransitionFuture {
        program_id: "credits.aleo",
        function_name: "transfer_private_to_public",
        arguments: &arguments,
    };
    let change_bytes = bytes(CHANGE_RECORD);
    let change = CreditsRecordCiphertext::from_bytes_le(&change_bytes).unwrap();
    assert_eq!(change.version(), CreditsRecordVersion::V1);
    assert_eq!(change.to_bytes_le().unwrap(), change_bytes);
    let outputs = [
        TransitionOutput::Record {
            id: CreditsRecordOutputId {
                commitment: field(CHANGE_COMMITMENT),
                checksum: field(CHANGE_CHECKSUM),
                sender_ciphertext: Some(field(ENCRYPTED_SENDER)),
            },
            ciphertext: Some(&change),
        },
        TransitionOutput::Future {
            id: field(MAIN_FUTURE_ID),
            future: Some(&future),
        },
    ];
    let transfer = LedgerTransition {
        program_id: future.program_id,
        function_name: future.function_name,
        inputs: &inputs,
        outputs: &outputs,
        tpk: point(MAIN_TPK),
        tcm: field(MAIN_TCM),
        scm: field(MAIN_SCM),
    };
    assert_transition(&transfer, MAIN_TRANSITION_ID, MAIN_TRANSITION, 694)
}

#[test]
fn private_to_public_transition_matches_reference() {
    let main_id = transfer_id();
    assert_eq!(execution_id(&[main_id]).ct_eq(&field(EXECUTION_ID)), 1);
}

#[test]
fn public_fee_transition_and_transaction_root_match_reference() {
    let main_id = transfer_id();
    let execution = execution_id(&[main_id]);
    let owner = FValue::Address(point(OWNER));
    let base = FValue::U64(2826);
    let priority = FValue::U64(7);
    let total = FValue::U64(2833);
    let target = FValue::Field(execution);
    let inputs = [
        TransitionInput::Public {
            id: field(BASE_INPUT_ID),
            plaintext: Some(&base),
        },
        TransitionInput::Public {
            id: field(PRIORITY_INPUT_ID),
            plaintext: Some(&priority),
        },
        TransitionInput::Public {
            id: field(FEE_TARGET_INPUT_ID),
            plaintext: Some(&target),
        },
    ];
    let arguments = [
        TransitionArgument::Plaintext(&owner),
        TransitionArgument::Plaintext(&total),
    ];
    let future = TransitionFuture {
        program_id: "credits.aleo",
        function_name: "fee_public",
        arguments: &arguments,
    };
    let outputs = [TransitionOutput::Future {
        id: field(FEE_FUTURE_ID),
        future: Some(&future),
    }];
    let fee = LedgerTransition {
        program_id: future.program_id,
        function_name: future.function_name,
        inputs: &inputs,
        outputs: &outputs,
        tpk: point(FEE_TPK),
        tcm: field(FEE_TCM),
        scm: field(FEE_SCM),
    };
    let fee_id = assert_transition(&fee, FEE_TRANSITION_ID, FEE_TRANSITION, 425);
    assert_eq!(
        transaction_id(&[main_id], &fee_id).ct_eq(&field(TRANSACTION_ID)),
        1
    );
}

#[test]
fn record_bytes_and_versioned_checksums_match_reference() {
    for (variant, version, ledger_checksum, response_checksum) in [
        (
            1,
            CreditsRecordVersion::V0,
            RECORD_V0_LEDGER_CHECKSUM,
            RECORD_V0_RESPONSE_CHECKSUM,
        ),
        (
            3,
            CreditsRecordVersion::V1,
            RECORD_V1_CHECKSUM,
            RECORD_V1_CHECKSUM,
        ),
    ] {
        let mut encoded = bytes(RECORD_V0);
        encoded[0] = variant;
        let ciphertext = CreditsRecordCiphertext::from_bytes_le(&encoded).unwrap();
        assert_eq!(ciphertext.version(), version);
        assert_eq!(ciphertext.size_bytes(), 118);
        assert_eq!(ciphertext.to_bytes_le().unwrap(), encoded);
        assert_eq!(
            ciphertext
                .ledger_checksum()
                .unwrap()
                .ct_eq(&field(ledger_checksum)),
            1
        );
        assert_eq!(
            ciphertext
                .response_checksum()
                .unwrap()
                .ct_eq(&field(response_checksum)),
            1
        );
    }
}

#[test]
fn empty_execution_prefix_matches_reference() {
    assert_eq!(
        merkle_root_bhp(5, &[]).ct_eq(&field(EMPTY_EXECUTION_PREFIX)),
        1
    );
}
