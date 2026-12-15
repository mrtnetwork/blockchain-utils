use core::ptr;

use mina_schnorr_verify::mina_schnorr::{
    fields_from_le_bytes, packed_from_bytes, verify, verifying_key_from_bytes, HashInput, Network,
    Signature,
};
use mina_schnorr_verify::signature::error::SignatureError;

// Resolve the exact exported symbol through its public C signature.
extern "C" {
    fn bu_mina_schnorr_verify(
        pk: *const u8,
        fields: *const u8,
        fields_len: usize,
        packed: *const u8,
        packed_len: usize,
        network_id: u8,
        legacy: u8,
        sig: *const u8,
    ) -> i32;
}

#[test]
fn o1js_testnet_fields_verify() {
    let fixture = include_bytes!("../fixtures/o1js-testnet-fields.bin");
    let (key_bytes, rest) = fixture.split_at(32);
    let (message_bytes, signature_bytes) = rest.split_at(96);
    let key_bytes: &[u8; 32] = key_bytes.try_into().expect("32-byte key");
    let signature_bytes: &[u8; 64] = signature_bytes.try_into().expect("64-byte signature");

    let mut changed_bytes = [0u8; 96];
    changed_bytes.copy_from_slice(message_bytes);
    assert_eq!(changed_bytes[64], 3);
    changed_bytes[64] = 4;

    let verifying_key = verifying_key_from_bytes(key_bytes).expect("fixed public key");
    let signature = Signature::from_bytes(signature_bytes).expect("fixed signature");
    let fields = fields_from_le_bytes(message_bytes).expect("three canonical message fields");
    let changed_fields = fields_from_le_bytes(&changed_bytes).expect("canonical changed message");
    let packed = packed_from_bytes(&[]).expect("empty packed input");
    let message = HashInput {
        fields: &fields,
        packed: &packed,
    };
    let changed_message = HashInput {
        fields: &changed_fields,
        packed: &packed,
    };
    assert_eq!(
        verify(
            &verifying_key,
            &message,
            &signature,
            Network::Testnet,
            false
        ),
        Ok(())
    );
    assert_eq!(
        verify(
            &verifying_key,
            &changed_message,
            &signature,
            Network::Testnet,
            false
        ),
        Err(SignatureError::VerificationFailed),
    );
    assert_eq!(
        verify(
            &verifying_key,
            &message,
            &signature,
            Network::Mainnet,
            false
        ),
        Err(SignatureError::VerificationFailed),
    );

    let mut long_key = key_bytes.to_vec();
    long_key.push(0);
    for wrong_width in [&key_bytes[..31], &long_key] {
        assert!(matches!(
            verifying_key_from_bytes(wrong_width),
            Err(SignatureError::InvalidLength)
        ));
    }
    let mut long_signature = signature_bytes.to_vec();
    long_signature.push(0);
    for wrong_width in [&signature_bytes[..63], &long_signature] {
        assert!(matches!(
            Signature::from_bytes(wrong_width),
            Err(SignatureError::InvalidLength)
        ));
    }
    assert_eq!(
        fields_from_le_bytes(&message_bytes[..95]),
        Err(SignatureError::InvalidLength)
    );
    println!(
        "Verified fixed o1js testnet signature through typed Rust and checked rejection cases"
    );

    let c_verify = |key: &[u8; 32], fields: &[u8], network_id| {
        // The key and signature arguments have readable backing of their fixed ABI widths.
        unsafe {
            bu_mina_schnorr_verify(
                key.as_ptr(),
                fields.as_ptr(),
                fields.len(),
                ptr::null(),
                0,
                network_id,
                0,
                signature_bytes.as_ptr(),
            )
        }
    };
    assert_eq!(c_verify(key_bytes, message_bytes, 0), 0);
    assert_eq!(c_verify(key_bytes, &changed_bytes, 0), 4);
    assert_eq!(c_verify(key_bytes, message_bytes, 1), 4);
    assert_eq!(c_verify(key_bytes, &message_bytes[..95], 0), 2);
    assert_eq!(c_verify(&[0; 32], message_bytes, 0), 4);
    println!("Verified fixed o1js testnet signature through native C and checked rejection cases");
}
