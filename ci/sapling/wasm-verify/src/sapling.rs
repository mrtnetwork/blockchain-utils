//! WASM Sapling parameter handles and verification exports.

#![cfg(all(
    feature = "wasm",
    any(feature = "zcash-sapling", feature = "groth16-prover")
))]

use std::cell::RefCell;
use std::collections::HashMap;
#[cfg(feature = "output-prove")]
use std::rc::Rc;

use wasm_bindgen::prelude::*;

use super::handles::alloc_id;
use bu_groth16::groth16::ZcashParameters;
#[cfg(feature = "published-setter")]
use bu_zcash::sapling::{load_published_parameters, SaplingParameterKind};
use bu_zcash::sapling::{
    load_parameters, parse_input_scalars,
    GROTH_PROOF_SIZE, KIND_OUTPUT, KIND_SPEND, MAX_OUTPUT_VERIFY_INPUTS, MAX_SPEND_VERIFY_INPUTS,
};

#[cfg(not(feature = "output-prove"))]
use bu_zcash::sapling::{verify_output_with_params, verify_spend_with_params};
#[cfg(feature = "output-prove")]
use bu_zcash::sapling::{
    build_output_witness, build_spend_witness, verify_with_scalars, SaplingOutputBytes,
    SaplingProvingParameters, SaplingSpendBytes, MAX_AUTH_PATH, OUTPUT_WITNESS_PACKED_LEN,
    SPEND_WITNESS_PACKED_LEN,
};

#[cfg(feature = "output-prove")]
type ParamsEntry = (SaplingProvingParameters, bool);

#[cfg(feature = "output-prove")]
thread_local! {
    static PARAMS: RefCell<HashMap<u32, Rc<ParamsEntry>>> = RefCell::new(HashMap::new());
}

#[cfg(not(feature = "output-prove"))]
thread_local! {
    static PARAMS: RefCell<HashMap<u32, (ZcashParameters, bool)>> =
        RefCell::new(HashMap::new());
}

fn copy(u: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; u.len() as usize];
    v.copy_from_slice(u);
    v
}

#[cfg(feature = "output-prove")]
fn to_js(v: &[u8]) -> Vec<u8> {
    (v).to_vec()
}

#[cfg(feature = "output-prove")]
fn parse_spend_witness(buf: &[u8]) -> Result<SaplingSpendBytes, JsValue> {
    let err = || JsValue::from_str("bad spend witness");
    if buf.len() < SPEND_WITNESS_PACKED_LEN {
        return Err(err());
    }
    let mut o = 0usize;
    let mut v8 = [0u8; 8];
    v8.copy_from_slice(&buf[o..o + 8]);
    let value = u64::from_le_bytes(v8);
    o += 8;
    let mut take = |o: &mut usize| -> Result<[u8; 32], JsValue> {
        if *o + 32 > buf.len() {
            return Err(err());
        }
        let mut a = [0u8; 32];
        a.copy_from_slice(&buf[*o..*o + 32]);
        *o += 32;
        Ok(a)
    };
    let randomness = take(&mut o)?;
    let ak = take(&mut o)?;
    let nsk = take(&mut o)?;
    let payment_address_diversify_hash = take(&mut o)?;
    let commitment_randomness = take(&mut o)?;
    let ar = take(&mut o)?;
    let mut auth_path = [[0u8; 32]; MAX_AUTH_PATH];
    for i in 0..MAX_AUTH_PATH {
        auth_path[i] = take(&mut o)?;
    }
    if o + MAX_AUTH_PATH > buf.len() {
        return Err(err());
    }
    let mut auth_path_pos = [false; MAX_AUTH_PATH];
    for i in 0..MAX_AUTH_PATH {
        match buf[o] {
            0 => auth_path_pos[i] = false,
            1 => auth_path_pos[i] = true,
            _ => return Err(err()),
        }
        o += 1;
    }
    let anchor = take(&mut o)?;
    Ok(SaplingSpendBytes {
        value,
        randomness,
        ak,
        nsk,
        payment_address_diversify_hash,
        commitment_randomness,
        ar,
        auth_path,
        auth_path_pos,
        anchor,
    })
}

#[cfg(feature = "output-prove")]
fn parse_output_witness(buf: &[u8]) -> Result<SaplingOutputBytes, JsValue> {
    let err = || JsValue::from_str("bad output witness");
    if buf.len() < OUTPUT_WITNESS_PACKED_LEN {
        return Err(err());
    }
    let mut o = 0usize;
    let mut v8 = [0u8; 8];
    v8.copy_from_slice(&buf[o..o + 8]);
    let value = u64::from_le_bytes(v8);
    o += 8;
    let mut take = |o: &mut usize| -> Result<[u8; 32], JsValue> {
        if *o + 32 > buf.len() {
            return Err(err());
        }
        let mut a = [0u8; 32];
        a.copy_from_slice(&buf[*o..*o + 32]);
        *o += 32;
        Ok(a)
    };
    let randomness = take(&mut o)?;
    let recipient_address_diversify_hash = take(&mut o)?;
    let recipient_address_pk_d = take(&mut o)?;
    let commitment_randomness = take(&mut o)?;
    let esk = take(&mut o)?;
    Ok(SaplingOutputBytes {
        value,
        randomness,
        recipient_address_diversify_hash,
        recipient_address_pk_d,
        commitment_randomness,
        esk,
    })
}

#[cfg(feature = "output-prove")]
fn lookup_params(handle: u32) -> Option<Rc<ParamsEntry>> {
    PARAMS.with(|m| m.borrow().get(&handle).cloned())
}

#[cfg(feature = "output-prove")]
fn with_params<T>(
    handle: u32,
    f: impl FnOnce(&ParamsEntry) -> Result<T, JsValue>,
) -> Result<T, JsValue> {
    // The operation keeps the key alive after the table borrow ends.
    let params = lookup_params(handle).ok_or_else(|| JsValue::from_str("bad params handle"))?;
    f(&params)
}

#[cfg(not(feature = "output-prove"))]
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

#[cfg(feature = "output-prove")]
fn scalar_le_bytes(s: &bu_curves::curve::bls::Scalar) -> [u8; 32] {
    let mut b = [0u8; 32];
    s.to_bytes_le(&mut b);
    b
}

#[cfg(feature = "output-prove")]
fn store_params(loaded: ZcashParameters, is_spend: bool) -> u32 {
    let params = Rc::new((SaplingProvingParameters::from_decoded(loaded), is_spend));
    let id = alloc_id();
    PARAMS.with(|m| {
        m.borrow_mut().insert(id, params);
    });
    id
}

#[cfg(not(feature = "output-prove"))]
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
    let loaded = load_parameters(params, false).map_err(|_| JsValue::from_str("bad params"))?;
    Ok(store_params(loaded, true))
}

/// Load Output ceremony params bytes; returns a handle. Err `bad params` on parse failure.
#[wasm_bindgen(js_name = saplingSetOutputParams)]
pub fn sapling_set_output_params(params: &[u8]) -> Result<u32, JsValue> {
    let loaded = load_parameters(params, false).map_err(|_| JsValue::from_str("bad params"))?;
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
    drop(PARAMS.with(|m| m.borrow_mut().remove(&handle)));
}

/// Prove under a params handle (`kind` 0 Spend / 1 Output); returns `proof_len_u32le ‖ proof ‖ inputs`.
/// Err `bad spend witness`/`bad output witness` on bad witness, `kind/handle mismatch` on wrong handle, `prove` on failure.
#[cfg(feature = "output-prove")]
#[wasm_bindgen(js_name = saplingProve)]
pub fn sapling_prove(handle: u32, kind: u32, witness: &[u8]) -> Result<Vec<u8>, JsValue> {
    let buf = copy(witness);
    with_params(handle, |(params, is_spend)| match kind {
        k if k == KIND_SPEND as u32 => {
            if !is_spend {
                return Err(JsValue::from_str("kind/handle mismatch"));
            }
            let w = parse_spend_witness(&buf)?;
            let full = build_spend_witness(&w).map_err(|_| JsValue::from_str("bad witness"))?;
            let (out, _) =
                params.prove_spend(&full).map_err(|_| JsValue::from_str("prove"))?;
            let mut packed =
                Vec::with_capacity(4 + GROTH_PROOF_SIZE + out.public_inputs.len() * 32);
            packed.extend_from_slice(&(out.proof.len() as u32).to_le_bytes());
            packed.extend_from_slice(&out.proof);
            for s in &out.public_inputs {
                packed.extend_from_slice(&scalar_le_bytes(s));
            }
            Ok(to_js(&packed))
        }
        k if k == KIND_OUTPUT as u32 => {
            if *is_spend {
                return Err(JsValue::from_str("kind/handle mismatch"));
            }
            let w = parse_output_witness(&buf)?;
            let full = build_output_witness(&w);
            let (out, _) =
                params.prove_output(&full).map_err(|_| JsValue::from_str("prove"))?;
            let mut packed =
                Vec::with_capacity(4 + GROTH_PROOF_SIZE + out.public_inputs.len() * 32);
            packed.extend_from_slice(&(out.proof.len() as u32).to_le_bytes());
            packed.extend_from_slice(&out.proof);
            for s in &out.public_inputs {
                packed.extend_from_slice(&scalar_le_bytes(s));
            }
            Ok(to_js(&packed))
        }
        _ => Err(JsValue::from_str("bad kind")),
    })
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
            #[cfg(feature = "output-prove")]
            let result = verify_with_scalars(params.verifying_key(), &proof_arr, &scalars);
            #[cfg(not(feature = "output-prove"))]
            let result = verify_spend_with_params(params, &proof_arr, &scalars);
            Ok(result.is_ok())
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
            #[cfg(feature = "output-prove")]
            let result = verify_with_scalars(params.verifying_key(), &proof_arr, &scalars);
            #[cfg(not(feature = "output-prove"))]
            let result = verify_output_with_params(params, &proof_arr, &scalars);
            Ok(result.is_ok())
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
            .map(|entry| entry.1)
            .unwrap_or(false)
    })
}

/// Presence probe for a params handle (legacy `has_*_params` equivalent).
#[wasm_bindgen(js_name = saplingHasOutputParams)]
pub fn sapling_has_output_params(handle: u32) -> bool {
    PARAMS.with(|m| {
        m.borrow()
            .get(&handle)
            .map(|entry| !entry.1)
            .unwrap_or(false)
    })
}
