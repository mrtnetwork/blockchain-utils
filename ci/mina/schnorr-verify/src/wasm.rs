// Exact verification export from crates/bu-connector/src/connector/wasm/mina.rs.

use wasm_bindgen::prelude::wasm_bindgen;

/// Verify a 64-byte `r` LE || `s` LE signature on a hash input under
/// a 32-byte compressed public key; returns bool. Bad lengths, bad
/// selectors, non-canonical values, decode failures and
/// verification failures are all `false`.
#[wasm_bindgen(js_name = minaSchnorrVerify)]
pub fn mina_schnorr_verify(
    pk: &[u8],
    fields: &[u8],
    packed: &[u8],
    network_id: u8,
    legacy: u8,
    sig: &[u8],
) -> bool {
    let Some(network) = bu_kimchi::mina_schnorr::Network::from_wire_id(network_id) else {
        return false;
    };
    if legacy > 1 || sig.len() != 64 {
        return false;
    }
    let fields_vec = match bu_kimchi::mina_schnorr::fields_from_le_bytes(fields) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let packed_vec = match bu_kimchi::mina_schnorr::packed_from_bytes(packed) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let verifying_key = match bu_kimchi::mina_schnorr::verifying_key_from_bytes(pk) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    let signature = match bu_kimchi::mina_schnorr::Signature::from_bytes(sig) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let input = bu_kimchi::mina_schnorr::HashInput {
        fields: &fields_vec,
        packed: &packed_vec,
    };
    bu_kimchi::mina_schnorr::verify(&verifying_key, &input, &signature, network, legacy == 1)
        .is_ok()
}
