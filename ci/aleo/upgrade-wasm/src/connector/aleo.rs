//! WASM parameter ownership for the sole Mainnet upgrade oracle.

use std::{cell::RefCell, collections::HashMap};

use bu_varuna::aleo::{api::AleoParams, codec::params_from_bytes};
use wasm_bindgen::prelude::*;

use super::handles::alloc_id;

mod transactions;

thread_local! {
    static PARAMS: RefCell<HashMap<u32, AleoParams>> = RefCell::new(HashMap::new());
}

fn copy(u: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; u.len() as usize];
    v.copy_from_slice(u);
    v
}

fn with_params<T>(
    handle: u32,
    f: impl FnOnce(&AleoParams) -> Result<T, JsValue>,
) -> Result<T, JsValue> {
    PARAMS.with(|m| {
        let m = m.borrow();
        match m.get(&handle) {
            Some(p) => f(p),
            None => Err(JsValue::from_str("bad params handle")),
        }
    })
}

/// Load SRS official-parts codec bytes; returns a handle.
/// Err `bad params` on parse failure.
#[wasm_bindgen(js_name = aleoSetParams)]
pub fn aleo_set_params(params: &[u8]) -> Result<u32, JsValue> {
    let bytes = copy(params);
    let loaded = params_from_bytes(&bytes).map_err(|_| JsValue::from_str("bad params"))?;
    let id = alloc_id();
    PARAMS.with(|m| {
        m.borrow_mut().insert(id, loaded);
    });
    Ok(id)
}

/// Free a params handle.
#[wasm_bindgen(js_name = aleoParamsFree)]
pub fn aleo_params_free(handle: u32) {
    PARAMS.with(|m| {
        m.borrow_mut().remove(&handle);
    });
}
