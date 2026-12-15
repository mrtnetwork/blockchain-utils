use wasm_bindgen::prelude::*;

/// Compute a NU5 V5 ZIP 244 signature digest and return 32 owned bytes in native hash order.
///
/// The V1 request starts with version 1 and kind 0 for shielded ordered, 1 for
/// transparent ordered, or 2 for transparent selected-only. Kinds 1 and 2 carry
/// a hash type byte and LE u32 input index. Kinds 0 and 1 carry an LE u16 record
/// count, while kind 2 implies one record and requires ANYONECANPAY.
/// Then supply an LE u64 pool length, the records, and exactly that many pool
/// bytes. Each record contains the 36-byte wire outpoint, LE u64 zatoshis,
/// LE u64 pool offset, and LE u32 raw scriptPubKey length. Records may share
/// ranges inside the pool. The digest uses only the referenced pool bytes.
/// Obtain all supplied previous-output amounts and scripts from a trusted source.
/// The digest binds each supplied outpoint to the transaction.
/// Both input buffers must fit the generated binding and Wasm linear memory.
#[wasm_bindgen(js_name = zcashV5SignatureDigest)]
pub fn zcash_v5_signature_digest_js(transaction: &[u8], request: &[u8]) -> Result<Vec<u8>, JsValue> {
    let digest = super::super::zcash_v5_sighash::signature_digest(transaction, request)
        .map_err(|error| JsValue::from_str(error.as_str()))?;
    Ok(digest.to_vec())
}
