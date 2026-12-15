//! WASM Sapling parameter handles and verification exports.

#![cfg(all(
    feature = "wasm",
    any(feature = "zcash-sapling", feature = "groth16-prover")
))]

use std::cell::RefCell;
use std::collections::HashMap;

use wasm_bindgen::prelude::*;

use super::handles::alloc_id;
use bu_groth16::groth16::ZcashParameters;
#[cfg(feature = "published-setter")]
use bu_zcash::sapling::{load_published_parameters, SaplingParameterKind};
use bu_zcash::sapling::{
    load_parameters, parse_input_scalars, verify_output_with_params, verify_spend_with_params,
    GROTH_PROOF_SIZE, KIND_OUTPUT, KIND_SPEND, MAX_OUTPUT_VERIFY_INPUTS, MAX_SPEND_VERIFY_INPUTS,
};

thread_local! {
    static PARAMS: RefCell<HashMap<u32, (ZcashParameters, bool)>> =
        RefCell::new(HashMap::new());
}

fn copy(u: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; u.len() as usize];
    v.copy_from_slice(u);
    v
}

fn with_params<T>(
    handle: u32,
    f: impl FnOnce(&(ZcashParameters, bool)) -> Result<T, JsValue>,
) -> Result<T, JsValue> {
    PARAMS.with(|m| {
        let m = m.borrow();
        match m.get(&handle) {
            Some(p) => f(p),
            None => Err(JsValue::from_str("bad params handle")),
        }
    })
}

fn store_params(loaded: ZcashParameters, is_spend: bool) -> u32 {
    let id = alloc_id();
    PARAMS.with(|m| {
        m.borrow_mut().insert(id, (loaded, is_spend));
    });
    id
}

/// Load Spend ceremony params bytes; returns a handle. Err `bad params` on parse failure.
#[wasm_bindgen(js_name = saplingSetSpendParams)]
pub fn sapling_set_spend_params(params: &[u8]) -> Result<u32, JsValue> {
    let bytes = copy(params);
    let loaded = load_parameters(&bytes, false).map_err(|_| JsValue::from_str("bad params"))?;
    Ok(store_params(loaded, true))
}

/// Load Output ceremony params bytes; returns a handle. Err `bad params` on parse failure.
#[wasm_bindgen(js_name = saplingSetOutputParams)]
pub fn sapling_set_output_params(params: &[u8]) -> Result<u32, JsValue> {
    let bytes = copy(params);
    let loaded = load_parameters(&bytes, false).map_err(|_| JsValue::from_str("bad params"))?;
    Ok(store_params(loaded, false))
}

/// Authenticate and load the complete published Sapling ceremony file for
/// `kind` (0 = Spend, 1 = Output). Free a successful handle with
/// `saplingParamsFree`.
///
/// Throws `bad kind` for an unknown kind or `bad params` for a length, digest
/// or decoding failure.
#[cfg(feature = "published-setter")]
#[wasm_bindgen(js_name = saplingSetPublishedParams)]
pub fn sapling_set_published_params(kind: u32, params: &[u8]) -> Result<u32, JsValue> {
    let kind = match kind {
        k if k == KIND_SPEND as u32 => SaplingParameterKind::Spend,
        k if k == KIND_OUTPUT as u32 => SaplingParameterKind::Output,
        _ => return Err(JsValue::from_str("bad kind")),
    };
    let loaded = load_published_parameters(params, kind).map_err(|_| JsValue::from_str("bad params"))?;
    Ok(store_params(loaded, kind == SaplingParameterKind::Spend))
}

/// Free a params handle.
#[wasm_bindgen(js_name = saplingParamsFree)]
pub fn sapling_params_free(handle: u32) {
    PARAMS.with(|m| {
        m.borrow_mut().remove(&handle);
    });
}

/// Verify a 192-byte proof against positional inputs (7×32B Spend, 5×32B Output); returns validity.
/// Err `bad proof length`/`kind/length mismatch` on bad sizes, `bad inputs` on bad scalars.
#[wasm_bindgen(js_name = saplingVerify)]
pub fn sapling_verify(
    handle: u32,
    kind: u32,
    proof: &[u8],
    inputs: &[u8],
) -> Result<bool, JsValue> {
    let proof_bytes = copy(proof);
    if proof_bytes.len() != GROTH_PROOF_SIZE {
        return Err(JsValue::from_str("bad proof length"));
    }
    let mut proof_arr = [0u8; GROTH_PROOF_SIZE];
    proof_arr.copy_from_slice(&proof_bytes);
    let inst_bytes = copy(inputs);
    with_params(handle, |(params, is_spend)| match kind {
        k if k == KIND_SPEND as u32 => {
            if !is_spend || inst_bytes.len() != MAX_SPEND_VERIFY_INPUTS * 32 {
                return Err(JsValue::from_str("kind/length mismatch"));
            }
            let mut limbs = [[0u8; 32]; MAX_SPEND_VERIFY_INPUTS];
            for (i, limb) in limbs.iter_mut().enumerate() {
                limb.copy_from_slice(&inst_bytes[i * 32..(i + 1) * 32]);
            }
            let scalars =
                parse_input_scalars(&limbs).map_err(|_| JsValue::from_str("bad inputs"))?;
            Ok(verify_spend_with_params(params, &proof_arr, &scalars).is_ok())
        }
        k if k == KIND_OUTPUT as u32 => {
            if *is_spend || inst_bytes.len() != MAX_OUTPUT_VERIFY_INPUTS * 32 {
                return Err(JsValue::from_str("kind/length mismatch"));
            }
            let mut limbs = [[0u8; 32]; MAX_OUTPUT_VERIFY_INPUTS];
            for (i, limb) in limbs.iter_mut().enumerate() {
                limb.copy_from_slice(&inst_bytes[i * 32..(i + 1) * 32]);
            }
            let scalars =
                parse_input_scalars(&limbs).map_err(|_| JsValue::from_str("bad inputs"))?;
            Ok(verify_output_with_params(params, &proof_arr, &scalars).is_ok())
        }
        _ => Err(JsValue::from_str("bad kind")),
    })
}

/// Presence probe for a params handle (legacy `has_*_params` equivalent).
#[wasm_bindgen(js_name = saplingHasSpendParams)]
pub fn sapling_has_spend_params(handle: u32) -> bool {
    PARAMS.with(|m| {
        m.borrow()
            .get(&handle)
            .map(|(_, is_spend)| *is_spend)
            .unwrap_or(false)
    })
}

/// Presence probe for a params handle (legacy `has_*_params` equivalent).
#[wasm_bindgen(js_name = saplingHasOutputParams)]
pub fn sapling_has_output_params(handle: u32) -> bool {
    PARAMS.with(|m| {
        m.borrow()
            .get(&handle)
            .map(|(_, is_spend)| !is_spend)
            .unwrap_or(false)
    })
}
