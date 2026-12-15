//! Generated WASM verification-only exports from the product Sapling connector.

use bu_groth16::groth16::Groth16Error;
use wasm_bindgen::prelude::*;

use crate::sapling_verifying_key::{kind_from_wire, PublishedSaplingVerifyingKey};

/// Owns the verifying key for one published Sapling circuit. Pass it to
/// `saplingVerifyWithKey` and call the generated `.free()` once when done.
/// The numeric parameter handles have their own parameter and proof APIs.
#[wasm_bindgen]
pub struct SaplingVerifyingKey {
    inner: PublishedSaplingVerifyingKey,
}

/// Authenticate a complete published parameter file (0 Spend, 1 Output)
/// and return its owned verifying key. Throws `bad kind` or `bad params`.
#[wasm_bindgen(js_name = saplingSetPublishedVerifyingKey)]
pub fn sapling_set_published_verifying_key(
    kind: u32,
    params: &[u8],
) -> Result<SaplingVerifyingKey, JsValue> {
    let kind = kind_from_wire(kind).ok_or_else(|| JsValue::from_str("bad kind"))?;
    let inner = PublishedSaplingVerifyingKey::load(params, kind)
        .map_err(|_| JsValue::from_str("bad params"))?;
    Ok(SaplingVerifyingKey { inner })
}

/// Verify a 192-byte proof and positional LE public inputs for the key's
/// circuit. Throws `bad proof length`, `bad inputs length` or `bad inputs`
/// for malformed framing or inputs. A rejected proof returns `false`.
#[wasm_bindgen(js_name = saplingVerifyWithKey)]
pub fn sapling_verify_with_key(
    key: &SaplingVerifyingKey,
    proof: &[u8],
    inputs: &[u8],
) -> Result<bool, JsValue> {
    let proof = proof
        .try_into()
        .map_err(|_| JsValue::from_str("bad proof length"))?;
    match key.inner.verify(proof, inputs) {
        Ok(valid) => Ok(valid),
        Err(Groth16Error::InvalidLength) => Err(JsValue::from_str("bad inputs length")),
        Err(_) => Err(JsValue::from_str("bad inputs")),
    }
}
