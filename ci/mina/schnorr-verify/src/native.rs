// Exact verification export from crates/bu-connector/src/connector/ffi/mina.rs.

use bu_signatures::signature::error::SignatureError;

/// Success.
pub const BU_MINA_OK: i32 = 0;
/// Null pointer (including a null out-parameter or params handle).
pub const BU_MINA_ERR_NULL: i32 = 1;
/// Invalid length for a supplied buffer.
pub const BU_MINA_ERR_LENGTH: i32 = 2;
/// SRS / index / proof failed to parse.
pub const BU_MINA_ERR_PARSE: i32 = 3;
/// Kimchi verifier returned an error.
pub const BU_MINA_ERR_VERIFY: i32 = 4;

/// Borrow `len` bytes at `ptr`; `None` only for a null pointer with a
/// non-zero length (mirrors `connector::ffi::aleo::input_slice`).
///
/// # Safety
/// If `ptr` is non-null it must address `len` readable bytes.
unsafe fn input_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        if len == 0 {
            Some(&[])
        } else {
            None
        }
    } else {
        Some(core::slice::from_raw_parts(ptr, len))
    }
}

/// Parse the Schnorr wire network/legacy selectors: network `0` is
/// the devnet/testnet family, `1` is mainnet; anything else (or a
/// legacy flag above 1) is [`BU_MINA_ERR_PARSE`].
fn schnorr_network(network_id: u8, legacy: u8) -> Option<(bu_kimchi::mina_schnorr::Network, bool)> {
    if legacy > 1 {
        return None;
    }
    Some((
        bu_kimchi::mina_schnorr::Network::from_wire_id(network_id)?,
        legacy == 1,
    ))
}
/// Verify a 64-byte `r` LE || `s` LE signature on a hash input under
/// a 32-byte compressed public key. Returns [`BU_MINA_OK`] when the
/// signature is valid; every public-key/signature decode failure and
/// every verification failure is [`BU_MINA_ERR_VERIFY`]. Blob length
/// failures are [`BU_MINA_ERR_LENGTH`]; an out-of-range selector or a
/// non-canonical input field is [`BU_MINA_ERR_PARSE`].
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_mina_schnorr_verify(
    pk_le32: *const u8,
    fields: *const u8,
    fields_len: usize,
    packed: *const u8,
    packed_len: usize,
    network_id: u8,
    legacy: u8,
    sig64: *const u8,
) -> i32 {
    if pk_le32.is_null() || sig64.is_null() {
        return BU_MINA_ERR_NULL;
    }
    let (network, legacy) = match schnorr_network(network_id, legacy) {
        Some(v) => v,
        None => return BU_MINA_ERR_PARSE,
    };
    let fields_bytes = match input_slice(fields, fields_len) {
        Some(b) => b,
        None => return BU_MINA_ERR_NULL,
    };
    let packed_bytes = match input_slice(packed, packed_len) {
        Some(b) => b,
        None => return BU_MINA_ERR_NULL,
    };
    let fields_vec = match bu_kimchi::mina_schnorr::fields_from_le_bytes(fields_bytes) {
        Ok(v) => v,
        Err(SignatureError::InvalidLength) => return BU_MINA_ERR_LENGTH,
        Err(_) => return BU_MINA_ERR_PARSE,
    };
    let packed_vec = match bu_kimchi::mina_schnorr::packed_from_bytes(packed_bytes) {
        Ok(v) => v,
        Err(SignatureError::InvalidLength) => return BU_MINA_ERR_LENGTH,
        Err(_) => return BU_MINA_ERR_PARSE,
    };
    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(core::slice::from_raw_parts(pk_le32, 32));
    let verifying_key = match bu_kimchi::mina_schnorr::verifying_key_from_bytes(&pk_bytes[..]) {
        Ok(vk) => vk,
        Err(_) => return BU_MINA_ERR_VERIFY,
    };
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(core::slice::from_raw_parts(sig64, 64));
    let signature = match bu_kimchi::mina_schnorr::Signature::from_bytes(&sig_bytes[..]) {
        Ok(s) => s,
        Err(_) => return BU_MINA_ERR_VERIFY,
    };
    let input = bu_kimchi::mina_schnorr::HashInput {
        fields: &fields_vec,
        packed: &packed_vec,
    };
    match bu_kimchi::mina_schnorr::verify(&verifying_key, &input, &signature, network, legacy) {
        Ok(()) => BU_MINA_OK,
        Err(_) => BU_MINA_ERR_VERIFY,
    }
}
