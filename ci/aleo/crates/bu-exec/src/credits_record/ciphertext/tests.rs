use super::*;
use crate::poseidon::network_hash_to_scalar_value;
use crate::request::tests::public_to_private_fixture;
use bu_varuna::keys::aleo::AleoPrivateKey;

fn hex(bytes: &[u8]) -> alloc::string::String {
    bytes
        .iter()
        .map(|byte| alloc::format!("{byte:02x}"))
        .collect()
}

fn field_hex(field: &Fr) -> alloc::string::String {
    let mut bytes = [0; 32];
    field.to_bytes_be(&mut bytes);
    hex(&bytes)
}

fn view_key(seed: u64) -> AleoViewKey {
    AleoPrivateKey::from_seed(Fr::from_u64(seed))
        .expect("synthetic account")
        .view_key()
        .expect("derive view key")
}

fn sender() -> EdwardsBls12Point {
    view_key(1).address().unwrap().point()
}

fn recipient_record(version: CreditsRecordVersion) -> (CreditsPlaintextRecord, EdwardsBls12Scalar) {
    let auth = public_to_private_fixture().authorization;
    let r = network_hash_to_scalar_value::<2>(&[auth.tvk, Fr::from_u64(2)])
        .expect("output nonce randomizer");
    (
        CreditsPlaintextRecord {
            owner: view_key(2).address().unwrap().point(),
            microcredits: 250,
            nonce: GENERATOR_G[0].point().mul(&r),
            version,
        },
        r,
    )
}

#[test]
fn opens_owned_v0_and_v1_and_recovers_the_v1_sender() {
    let owner_key = view_key(2);
    let wrong_key = view_key(3);
    let sender = sender();
    for version in [CreditsRecordVersion::V0, CreditsRecordVersion::V1] {
        let (record, r) = recipient_record(version);
        let (ciphertext, id) = record
            .encrypt_output(&r, (version == CreditsRecordVersion::V1).then_some(&sender))
            .unwrap();
        let bytes = ciphertext.to_bytes_le().unwrap();
        let decoded = CreditsRecordCiphertext::from_bytes_le(&bytes).unwrap();
        assert!(decoded.open(&wrong_key, &id).unwrap().is_none());
        let opened = decoded.open(&owner_key, &id).unwrap().unwrap();
        assert_eq!(opened.record.microcredits, 250);
        assert_eq!(opened.record.version, version);
        let (owner_x, owner_y) = point_coordinates(&opened.record.owner).unwrap();
        let (expected_x, expected_y) = point_coordinates(&record.owner).unwrap();
        assert_eq!(owner_x.ct_eq(&expected_x) & owner_y.ct_eq(&expected_y), 1);
        if version == CreditsRecordVersion::V1 {
            assert_eq!(
                field_hex(&id.commitment),
                "090643f5785ce56dc5303ade03866c198d0e5462fe983f476318f39a21227079"
            );
            assert_eq!(
                field_hex(&id.checksum),
                "00f8417ab509de560ac6397984eaed7e5c23917f8a9c65725de9d75f916b860f"
            );
            assert_eq!(
                field_hex(&id.sender_ciphertext.unwrap()),
                "05f35929d5b137a610afa5f5013c6c13e604c1035261d5c3035362a4f73fb13e"
            );
            assert_eq!(
                point_x(&opened.sender.unwrap())
                    .unwrap()
                    .ct_eq(&point_x(&sender).unwrap()),
                1
            );
        } else {
            assert!(opened.sender.is_none());
        }
    }
}

#[test]
fn encryption_bytes_and_both_checksums_match_snarkvm() {
    // snarkVM 4.12.0 MainnetV0. Owner is Group::generator(), sender is twice
    // that point, with transition view key 42 and output register 3.
    let owner = EdwardsBls12Point::generator();
    let sender = owner.double();
    let r = network_hash_to_scalar_value::<2>(&[Fr::from_u64(42), Fr::from_u64(3)]).unwrap();
    let nonce = GENERATOR_G[0].point().mul(&r);
    for (version, variant, commitment, response_checksum, ledger_checksum) in [
        (
            CreditsRecordVersion::V0,
            "01",
            "025f436720202a90cbfdd25368a00adaa7790722508b255c5dd6c041a559d213",
            "1028ebdabfa1ed1bcce53c984c57b0779bcecafbaca0493a50a18f15959f63b4",
            "1264eb7238db568bf25e874b3495ca77e6ed2a87a595ad0aba9a5cfa8c4a0941",
        ),
        (
            CreditsRecordVersion::V1,
            "03",
            "0417d7368bb80ce4d2d7cb89fdcc5ad25d2ac220d06cc6d88473b2b5b1f45ac9",
            "030a9413d88d1cd222b304f5f238e9a04f9cc8a794dcd50c1aa3087350f82b6f",
            "030a9413d88d1cd222b304f5f238e9a04f9cc8a794dcd50c1aa3087350f82b6f",
        ),
    ] {
        let record = CreditsPlaintextRecord {
            owner,
            microcredits: 0x0102_0304_0506_0789,
            nonce,
            version,
        };
        let (ciphertext, id) = record
            .encrypt_output(&r, (version == CreditsRecordVersion::V1).then_some(&sender))
            .unwrap();
        assert_eq!(field_hex(&id.commitment), commitment);
        assert_eq!(field_hex(&id.checksum), ledger_checksum);
        assert_eq!(
            field_hex(&ciphertext.response_checksum().unwrap()),
            response_checksum
        );
        assert_eq!(
            field_hex(ciphertext.owner_field()),
            "0c5de5e5a238b2a33fc273684e959c3df6d0c0ecb45a12bf0b90e3e1cd36512b"
        );
        assert_eq!(
            field_hex(ciphertext.microcredits_field()),
            "0c660ff9990d1c5547ede9fff60ab81f17a75bf57b27baeeec612798657e9a03"
        );
        if version == CreditsRecordVersion::V1 {
            assert_eq!(
                field_hex(&id.sender_ciphertext.unwrap()),
                "0e84e06e3504db4755d8304fc63be14e3fd05450a9e7d396bd351ac4102296b5"
            );
        } else {
            assert!(id.sender_ciphertext.is_none());
        }

        let expected = alloc::format!(
            "{variant}0100{}010c6d6963726f637265646974732300020100{}{}",
            "2b5136cde1e3900bbf125ab4ecc0d0f63d9c954e6873c23fa3b238a2e5e55d0c",
            "039a7e65982761eceeba277bf55ba7171fb80af6ffe9ed47551c0d99f90f660c",
            "348d7894711f2bf93276dd860d8c39f2a4fa513b18d365d99fa5016eec495903",
        );
        let bytes = ciphertext.to_bytes_le().unwrap();
        assert_eq!(ciphertext.size_bytes(), 118);
        assert_eq!(hex(&bytes), expected);
        let decoded = CreditsRecordCiphertext::from_bytes_le(&bytes).unwrap();
        assert_eq!(decoded.version(), version);
        assert_eq!(decoded.to_bytes_le().unwrap(), bytes);
        assert_eq!(
            field_hex(&decoded.ledger_checksum().unwrap()),
            ledger_checksum
        );
    }
}

#[test]
fn encryption_rejects_wrong_and_malformed_points() {
    let (record, r) = recipient_record(CreditsRecordVersion::V1);
    let sender = sender();
    let (x, y) = point_coordinates(&record.nonce).unwrap();
    for nonce in [
        record.nonce.double(),
        EdwardsBls12Point::from_affine_coords(x, y.neg()),
    ] {
        let invalid = CreditsPlaintextRecord {
            nonce,
            ..record.clone()
        };
        assert!(matches!(
            invalid.encrypt_output(&r, Some(&sender)),
            Err(ExecError::ConstraintUnsatisfied)
        ));
    }
    let malformed = EdwardsBls12Point::from_affine_coords(Fr::zero(), Fr::zero());
    let bad_owner = CreditsPlaintextRecord {
        owner: malformed,
        ..record.clone()
    };
    assert!(matches!(
        bad_owner.encrypt_output(&r, Some(&sender)),
        Err(ExecError::ConstraintUnsatisfied)
    ));
    assert!(matches!(
        record.encrypt_output(&r, Some(&malformed)),
        Err(ExecError::ConstraintUnsatisfied)
    ));
    assert!(matches!(
        record.encrypt_output(&EdwardsBls12Scalar::zero(), Some(&sender)),
        Err(ExecError::InvalidLength)
    ));
}

#[test]
fn opening_rejects_tampered_checksum_commitment_and_amount_packing() {
    let (record, r) = recipient_record(CreditsRecordVersion::V1);
    let (ciphertext, mut id) = record.encrypt_output(&r, Some(&sender())).unwrap();
    let key = view_key(2);

    id.checksum = id.checksum.add(&Fr::one());
    assert!(matches!(
        ciphertext.open(&key, &id),
        Err(ExecError::ConstraintUnsatisfied)
    ));
    id.checksum = ciphertext.ledger_checksum().unwrap();

    for (bit, remove) in [(0, false), (AMOUNT_TERMINATOR_BIT, true), (100, false)] {
        let mut modified = ciphertext.clone();
        let bit = Fr::from_u64(2).pow_u64(bit as u64);
        modified.microcredits = if remove {
            modified.microcredits.sub(&bit)
        } else {
            modified.microcredits.add(&bit)
        };
        id.checksum = modified.ledger_checksum().unwrap();
        assert!(matches!(modified.open(&key, &id), Err(ExecError::Parse)));
    }

    let mut changed_amount = ciphertext.clone();
    changed_amount.microcredits = changed_amount
        .microcredits
        .add(&Fr::from_u64(2).pow_u64(LITERAL_PREFIX_BITS as u64));
    id.checksum = changed_amount.ledger_checksum().unwrap();
    assert!(matches!(
        changed_amount.open(&key, &id),
        Err(ExecError::ConstraintUnsatisfied)
    ));
}

#[test]
fn sender_metadata_is_validated_by_version() {
    let key = view_key(2);
    let sender = sender();
    let (record, r) = recipient_record(CreditsRecordVersion::V0);
    let (ciphertext, mut id) = record.encrypt_output(&r, None).unwrap();
    id.sender_ciphertext = Some(Fr::one());
    assert!(matches!(
        ciphertext.open(&key, &id),
        Err(ExecError::ConstraintUnsatisfied)
    ));
    assert!(matches!(
        record.encrypt_output(&r, Some(&sender)),
        Err(ExecError::ConstraintUnsatisfied)
    ));

    let (record, r) = recipient_record(CreditsRecordVersion::V1);
    let (ciphertext, mut id) = record.encrypt_output(&r, Some(&sender)).unwrap();
    assert!(matches!(
        record.encrypt_output(&r, None),
        Err(ExecError::ConstraintUnsatisfied)
    ));
    for invalid in [None, Some(Fr::zero())] {
        id.sender_ciphertext = invalid;
        assert!(matches!(
            ciphertext.open(&key, &id),
            Err(ExecError::ConstraintUnsatisfied)
        ));
    }
}

#[test]
fn wallet_opening_rejects_wrong_nonce_and_legacy_response_checksum() {
    let key = view_key(2);
    let (record, r) = recipient_record(CreditsRecordVersion::V0);
    let (ciphertext, mut id) = record.encrypt_output(&r, None).unwrap();
    id.checksum = ciphertext.response_checksum().unwrap();
    assert!(matches!(
        ciphertext.open(&key, &id),
        Err(ExecError::ConstraintUnsatisfied)
    ));

    let wrong_nonce = CreditsRecordCiphertext {
        nonce: ciphertext.nonce.double(),
        ..ciphertext
    };
    id.checksum = wrong_nonce.ledger_checksum().unwrap();
    assert!(wrong_nonce.open(&key, &id).unwrap().is_none());
}

#[test]
fn decoding_rejects_noncanonical_record_bytes() {
    let (record, r) = recipient_record(CreditsRecordVersion::V0);
    let (ciphertext, _) = record.encrypt_output(&r, None).unwrap();
    let wire = ciphertext.to_bytes_le().unwrap();
    assert!(matches!(
        CreditsRecordCiphertext::from_bytes_le(&wire[..wire.len() - 1]),
        Err(ExecError::InvalidLength)
    ));
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(matches!(
        CreditsRecordCiphertext::from_bytes_le(&trailing),
        Err(ExecError::InvalidLength)
    ));

    for offset in [0, 1, ENTRY_OFFSET + 2, AMOUNT_OFFSET - 4] {
        let mut bytes = wire.clone();
        bytes[offset] ^= 0x80;
        assert!(matches!(
            CreditsRecordCiphertext::from_bytes_le(&bytes),
            Err(ExecError::Parse)
        ));
    }
    for offset in [OWNER_OFFSET, AMOUNT_OFFSET, NONCE_OFFSET] {
        let mut bytes = wire.clone();
        bytes[offset..offset + FIELD_BYTES].fill(0xff);
        assert!(matches!(
            CreditsRecordCiphertext::from_bytes_le(&bytes),
            Err(ExecError::Parse)
        ));
    }
}

#[test]
fn wallet_opening_rejects_sender_outside_the_prime_subgroup() {
    let key = view_key(2);
    let (record, r) = recipient_record(CreditsRecordVersion::V1);
    let (ciphertext, mut id) = record.encrypt_output(&r, Some(&sender())).unwrap();
    let record_view_key = point_x(&ciphertext.nonce.mul(&key.scalar())).unwrap();
    id.sender_ciphertext = Some(Fr::from_u64(9).add(&sender_mask(&record_view_key).unwrap()));
    assert!(!id.sender_ciphertext.unwrap().is_zero());
    assert!(matches!(
        ciphertext.open(&key, &id),
        Err(ExecError::ConstraintUnsatisfied)
    ));
}
