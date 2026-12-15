//! Isolated generated-binding check for the Zcash transaction digest export.
#![forbid(unsafe_code)]

extern crate alloc;
extern crate bu_curves as sapling_curves;
extern crate self as bu_curves;
extern crate self as bu_zcash;

#[path = "../../../reddsa/wasm-verify/src/curve/pallas.rs"]
pub mod pallas;

pub mod curve {
    pub use crate::pallas;
    pub use sapling_curves::curve::{bls, error, jubjub, traits};
}

mod transaction;
use wasm_bindgen::prelude::*;

/// Compute the NU5 V5 transaction digests from the complete transaction wire bytes.
/// The owned 64-byte result contains the transaction ID followed by the authorization
/// digest, both in native hash byte order.
#[wasm_bindgen(js_name = zcashV5TransactionDigests)]
pub fn zcash_v5_transaction_digests_js(transaction: &[u8]) -> Result<Vec<u8>, JsValue> {
    let digests = bu_zcash::transaction::v5_transaction_digests(transaction)
        .map_err(|error| JsValue::from_str(error.as_str()))?;
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&digests.txid);
    bytes.extend_from_slice(&digests.auth_digest);
    Ok(bytes)
}

mod connector {
    pub(super) mod wasm {
        pub(crate) mod hash;
    }
    mod zcash_v5_sighash;
}

pub use connector::wasm::hash::zcash_v5_signature_digest_js;
