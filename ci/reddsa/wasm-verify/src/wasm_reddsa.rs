//! RedDSA WASM exports.
#![cfg(all(feature = "wasm", feature = "alloc"))]
use bu_core::ct::ct_zeroize;
use bu_zcash::reddsa;
use wasm_bindgen::prelude::*;

fn sk32(sk: &[u8]) -> Result<&[u8; 32], &'static str> {
    sk.try_into().map_err(|_| "sk")
}

/// Empty or missing rand is rejected: signing randomness is
/// caller-supplied (80 bytes), never generated here.
fn sign_with_randomness(
    sk: &[u8],
    msg: &[u8],
    rand80: &mut Option<Vec<u8>>,
    sign: fn(&[u8; 32], &[u8], &[u8; 80]) -> reddsa::ReddsaResult<reddsa::Signature>,
) -> Result<reddsa::Signature, &'static str> {
    let result = (|| {
        let key = sk32(sk)?;
        let randomness = rand80
            .as_deref()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("rand must be 80 bytes")?;
        sign(key, msg, randomness).map_err(|_| "sign")
    })();
    if let Some(bytes) = rand80 {
        ct_zeroize(bytes);
    }
    result
}

/// Jubjub SpendAuth sign `msg` with 32-byte sk (+ optional 80-byte rand) → 64-byte sig; `Err("sk"|"sign")`.
#[wasm_bindgen(js_name = reddsaJubjubAuthSign)]
pub fn jubjub_auth_sign(
    sk: &[u8],
    msg: &[u8],
    mut rand80: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsValue> {
    sign_with_randomness(sk, msg, &mut rand80, reddsa::jubjub_auth_sign)
        .map(|s| s.to_vec())
        .map_err(JsValue::from_str)
}
/// Jubjub SpendAuth verify 32-byte pk + 64-byte sig over `msg`; returns bool.
#[wasm_bindgen(js_name = reddsaJubjubAuthVerify)]
pub fn jubjub_auth_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 32 || sig.len() != 64 {
        return false;
    }
    let mut p = [0u8; 32];
    p.copy_from_slice(pk);
    let mut s = [0u8; 64];
    s.copy_from_slice(sig);
    reddsa::jubjub_auth_verify(&p, msg, &s)
}
/// Jubjub Binding sign `msg` with 32-byte sk (+ optional 80-byte rand) → 64-byte sig; `Err("sk"|"sign")`.
#[wasm_bindgen(js_name = reddsaJubjubBindingSign)]
pub fn jubjub_binding_sign(
    sk: &[u8],
    msg: &[u8],
    mut rand80: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsValue> {
    sign_with_randomness(sk, msg, &mut rand80, reddsa::jubjub_binding_sign)
        .map(|s| s.to_vec())
        .map_err(JsValue::from_str)
}
/// Jubjub Binding verify 32-byte pk + 64-byte sig over `msg`; returns bool.
#[wasm_bindgen(js_name = reddsaJubjubBindingVerify)]
pub fn jubjub_binding_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 32 || sig.len() != 64 {
        return false;
    }
    let mut p = [0u8; 32];
    p.copy_from_slice(pk);
    let mut s = [0u8; 64];
    s.copy_from_slice(sig);
    reddsa::jubjub_binding_verify(&p, msg, &s)
}
/// Pallas SpendAuth sign `msg` with 32-byte sk (+ optional 80-byte rand) → 64-byte sig; `Err("sk"|"sign")`.
#[wasm_bindgen(js_name = reddsaPallasAuthSign)]
pub fn pallas_auth_sign(
    sk: &[u8],
    msg: &[u8],
    mut rand80: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsValue> {
    sign_with_randomness(sk, msg, &mut rand80, reddsa::pallas_auth_sign)
        .map(|s| s.to_vec())
        .map_err(JsValue::from_str)
}
/// Pallas SpendAuth verify 32-byte pk + 64-byte sig over `msg`; returns bool.
#[wasm_bindgen(js_name = reddsaPallasAuthVerify)]
pub fn pallas_auth_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 32 || sig.len() != 64 {
        return false;
    }
    let mut p = [0u8; 32];
    p.copy_from_slice(pk);
    let mut s = [0u8; 64];
    s.copy_from_slice(sig);
    reddsa::pallas_auth_verify(&p, msg, &s)
}
/// Pallas Binding sign `msg` with 32-byte sk (+ optional 80-byte rand) → 64-byte sig; `Err("sk"|"sign")`.
#[wasm_bindgen(js_name = reddsaPallasBindingSign)]
pub fn pallas_binding_sign(
    sk: &[u8],
    msg: &[u8],
    mut rand80: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsValue> {
    sign_with_randomness(sk, msg, &mut rand80, reddsa::pallas_binding_sign)
        .map(|s| s.to_vec())
        .map_err(JsValue::from_str)
}
/// Pallas Binding verify 32-byte pk + 64-byte sig over `msg`; returns bool.
#[wasm_bindgen(js_name = reddsaPallasBindingVerify)]
pub fn pallas_binding_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 32 || sig.len() != 64 {
        return false;
    }
    let mut p = [0u8; 32];
    p.copy_from_slice(pk);
    let mut s = [0u8; 64];
    s.copy_from_slice(sig);
    reddsa::pallas_binding_verify(&p, msg, &s)
}

/// Jubjub SpendAuth public key (32 bytes) from 32-byte secret; `Err("sk"|"pk")`.
#[wasm_bindgen(js_name = reddsaJubjubAuthPk)]
pub fn jubjub_auth_pk(sk: &[u8]) -> Result<Vec<u8>, JsValue> {
    let ska = sk32(sk).map_err(JsValue::from_str)?;
    let base = reddsa::jubjub_spend_auth_generator();
    reddsa::jubjub_public_from_secret(ska, &base)
        .map(|p| p.to_vec())
        .map_err(|_| JsValue::from_str("pk"))
}
/// Jubjub Binding public key (32 bytes) from 32-byte secret; `Err("sk"|"pk")`.
#[wasm_bindgen(js_name = reddsaJubjubBindingPk)]
pub fn jubjub_binding_pk(sk: &[u8]) -> Result<Vec<u8>, JsValue> {
    let ska = sk32(sk).map_err(JsValue::from_str)?;
    let base = reddsa::jubjub_binding_generator();
    reddsa::jubjub_public_from_secret(ska, &base)
        .map(|p| p.to_vec())
        .map_err(|_| JsValue::from_str("pk"))
}
/// Pallas SpendAuth public key (32 bytes) from 32-byte secret; `Err("sk"|"pk")`.
#[wasm_bindgen(js_name = reddsaPallasAuthPk)]
pub fn pallas_auth_pk(sk: &[u8]) -> Result<Vec<u8>, JsValue> {
    let ska = sk32(sk).map_err(JsValue::from_str)?;
    let base = reddsa::pallas_spend_auth_generator();
    reddsa::pallas_public_from_secret(ska, &base)
        .map(|p| p.to_vec())
        .map_err(|_| JsValue::from_str("pk"))
}
/// Pallas Binding public key (32 bytes) from 32-byte secret; `Err("sk"|"pk")`.
#[wasm_bindgen(js_name = reddsaPallasBindingPk)]
pub fn pallas_binding_pk(sk: &[u8]) -> Result<Vec<u8>, JsValue> {
    let ska = sk32(sk).map_err(JsValue::from_str)?;
    let base = reddsa::pallas_binding_generator();
    reddsa::pallas_public_from_secret(ska, &base)
        .map(|p| p.to_vec())
        .map_err(|_| JsValue::from_str("pk"))
}
