use super::*;
use crate::credits_record::CreditsRecordVersion;
use crate::request::{
    build_credits_request, tests::private_to_public_fixture, tests::public_to_private_fixture,
};
use crate::Builder;

fn test_key() -> AleoPrivateKey {
    AleoPrivateKey::from_seed(Fr::one()).expect("synthetic signer")
}

fn test_record(key: &AleoPrivateKey, version: CreditsRecordVersion) -> CreditsPlaintextRecord {
    CreditsPlaintextRecord {
        owner: key.address().expect("synthetic address").point(),
        microcredits: 25_000,
        nonce: EdwardsBls12Point::generator().double(),
        version,
    }
}

fn assert_point_eq(actual: &EdwardsBls12Point, expected: &EdwardsBls12Point) {
    let (ax, ay) = point_coordinates(actual).unwrap();
    let (ex, ey) = point_coordinates(expected).unwrap();
    assert_eq!(ax.ct_eq(&ex) & ay.ct_eq(&ey), 1);
}

fn assert_authorization_eq(actual: &RequestAuthorization, expected: &RequestAuthorization) {
    for (actual, expected) in [
        (&actual.signer, &expected.signer),
        (&actual.parent, &expected.parent),
        (&actual.tpk, &expected.tpk),
        (&actual.pk_sig, &expected.pk_sig),
        (&actual.pr_sig, &expected.pr_sig),
    ] {
        assert_point_eq(actual, expected);
    }
    for (actual, expected) in [
        (&actual.sk_tag, &expected.sk_tag),
        (&actual.tvk, &expected.tvk),
        (&actual.tcm, &expected.tcm),
        (&actual.scm, &expected.scm),
        (&actual.function_id, &expected.function_id),
    ] {
        assert_eq!(actual.ct_eq(expected), 1);
    }
    assert_eq!(actual.challenge.ct_eq(&expected.challenge), 1);
    assert_eq!(actual.response.ct_eq(&expected.response), 1);
    assert_eq!(actual.is_root, expected.is_root);
}

fn assert_input_ids_eq(actual: &CreditsRequestInputs, expected: &CreditsRequestInputs) {
    assert_eq!(actual.inputs.len(), expected.inputs.len());
    for (actual, expected) in actual.inputs.iter().zip(&expected.inputs) {
        match (actual, expected) {
            (CreditsRequestInput::Record(actual), CreditsRequestInput::Record(expected)) => {
                assert_point_eq(&actual.id.gamma, &expected.id.gamma);
                for (a, e) in [
                    (actual.id.commitment, expected.id.commitment),
                    (actual.id.record_view_key, expected.id.record_view_key),
                    (actual.id.serial_number, expected.id.serial_number),
                    (actual.id.tag, expected.id.tag),
                ] {
                    assert_eq!(a.ct_eq(&e), 1);
                }
            }
            (
                CreditsRequestInput::Public { id: actual, .. },
                CreditsRequestInput::Public { id: expected, .. },
            )
            | (
                CreditsRequestInput::Private { id: actual, .. },
                CreditsRequestInput::Private { id: expected, .. },
            ) => {
                assert_eq!(actual.ct_eq(expected), 1);
            }
            _ => panic!("unexpected input ID kind"),
        }
    }
}

#[test]
fn typed_authorization_matches_pinned_requests() {
    let key = test_key();
    let expected_private = private_to_public_fixture();
    let expected_public = public_to_private_fixture();
    let [CreditsRequestInput::Record(record), CreditsRequestInput::Public {
        value: CInputValue::Address(recipient),
        ..
    }, CreditsRequestInput::Public {
        value: CInputValue::U64(amount),
        ..
    }] = expected_private.inputs.as_slice()
    else {
        panic!("unexpected fixture arguments");
    };
    let record = CreditsPlaintextRecord {
        owner: record.owner,
        microcredits: record.microcredits,
        nonce: record.nonce,
        version: record.version,
    };

    // The pinned snarkVM fixture contains the signature but not its RNG draw.
    // Recover the transition scalar using the known synthetic account secret.
    let (challenge, response) = (
        expected_private.authorization.challenge,
        expected_private.authorization.response,
    );
    let r = response.add(&challenge.mul(&key.sk_sig()));
    for (call, expected) in [
        (
            CreditsCall::TransferPrivateToPublic {
                record,
                recipient: *recipient,
                amount: *amount,
            },
            &expected_private,
        ),
        (
            CreditsCall::TransferPublicToPrivate {
                recipient: *recipient,
                amount: *amount,
            },
            &expected_public,
        ),
    ] {
        let actual = authorize_credits_with_r(&key, &r, &call).expect("authorize fixture");
        assert_authorization_eq(&actual.authorization, &expected.authorization);
        assert_input_ids_eq(&actual, expected);
    }
}

#[test]
fn typed_authorization_satisfies_v0_and_v1_requests() {
    let key = test_key();
    let recipient = AleoPrivateKey::from_seed(Fr::from_u64(2))
        .unwrap()
        .address()
        .unwrap()
        .point();
    for (version, nonce) in [
        (CreditsRecordVersion::V0, 11),
        (CreditsRecordVersion::V1, 12),
    ] {
        let record = test_record(&key, version);
        let call = CreditsCall::TransferPrivate {
            record,
            recipient,
            amount: 500,
        };
        let request = authorize_credits(&key, &Fr::from_u64(nonce), &call).expect("authorize");
        let mut builder = Builder::new();
        build_credits_request(&mut builder, &request).expect("inject authorized request");
        let circuit = builder.finish();
        assert!(circuit.r1cs.is_satisfied(&circuit.assignment));
    }
}

#[test]
fn typed_authorization_rejects_wrong_or_malformed_points_and_duplicate_spends() {
    let key = test_key();
    let nonce = Fr::from_u64(13);
    let record = test_record(&key, CreditsRecordVersion::V1);
    let invalid = EdwardsBls12Point::from_affine_coords(Fr::zero(), Fr::zero());
    let (x, y) = point_coordinates(&record.owner).unwrap();
    let wrong_owners = [
        EdwardsBls12Point::generator(),
        EdwardsBls12Point::from_affine_coords(x, y.neg()),
        invalid,
    ];
    for owner in wrong_owners {
        let record = CreditsPlaintextRecord {
            owner,
            ..record.clone()
        };
        assert!(matches!(
            authorize_credits(&key, &nonce, &CreditsCall::Split { record, amount: 1 }),
            Err(ExecError::ConstraintUnsatisfied)
        ));
    }
    let invalid_nonce = CreditsPlaintextRecord {
        nonce: invalid,
        ..record.clone()
    };
    assert!(matches!(
        authorize_credits(
            &key,
            &nonce,
            &CreditsCall::Split {
                record: invalid_nonce,
                amount: 1
            }
        ),
        Err(ExecError::ConstraintUnsatisfied)
    ));
    assert!(matches!(
        authorize_credits(
            &key,
            &nonce,
            &CreditsCall::TransferPublicToPrivate {
                recipient: invalid,
                amount: 1
            }
        ),
        Err(ExecError::ConstraintUnsatisfied)
    ));
    assert!(matches!(
        authorize_credits(
            &key,
            &nonce,
            &CreditsCall::Join {
                first: record.clone(),
                second: record
            }
        ),
        Err(ExecError::ConstraintUnsatisfied)
    ));
}

#[test]
fn authorizers_reject_zero_nonce_or_randomizer() {
    let key = test_key();
    let zero = Fr::zero();
    let r = EdwardsBls12Scalar::zero();
    let recipient = key.address().unwrap().point();
    assert!(matches!(
        authorize_with_r(&key, &r, &[], &zero, true),
        Err(ExecError::InvalidLength)
    ));
    assert!(matches!(
        authorize(&key, &zero, &[], &zero),
        Err(ExecError::InvalidLength)
    ));
    let call = CreditsCall::TransferPublicToPrivate {
        recipient,
        amount: 1,
    };
    assert!(matches!(
        authorize_credits(&key, &zero, &call),
        Err(ExecError::InvalidLength)
    ));
}
