//! WASM exports for the transaction-only Mainnet credits prover.

use super::with_params;
use crate::connector::aleo_transactions::{prove_transaction, Operation, TransactionError};
use bu_core::ct::ct_zeroize;
use wasm_bindgen::prelude::*;

fn js_error(error: TransactionError) -> JsValue {
    JsValue::from_str(match error {
        TransactionError::Length => "bad transaction input length",
        TransactionError::Kind => "bad transaction version or params version",
        TransactionError::Parse => "invalid transaction input",
        TransactionError::InvalidPoint => "invalid transaction point",
        TransactionError::Prove => "transaction proof failed",
        TransactionError::Internal => "transaction preparation failed",
    })
}

fn prove(
    operation: Operation,
    handle: u32,
    mut inputs: Vec<u8>,
    verifiers: &[u8],
    mut entropy: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let result = with_params(handle, |params| {
        prove_transaction(operation, params, &inputs, verifiers, &entropy).map_err(js_error)
    });
    ct_zeroize(&mut inputs);
    ct_zeroize(&mut entropy);
    result
}

/// Prove a sole Mainnet credits upgrade with an authenticated V3 SRS.
/// Supply the 2,618-byte V1 packet containing the version byte, 32-byte LE
/// account seed, fresh nonzero request nonce and independently trusted global
/// state root, then the V0 (0) or V1 (1) record version, two 32-byte LE compressed
/// x-coordinates (owner and record nonce), u64 LE balance and 2,448-byte state path.
/// The record must have been created below Mainnet height 9,430,001. Supply
/// the two 673-byte Mainnet verifier artifacts in upgrade, V1 inclusion order,
/// and separate fresh, nonzero 32-byte proof entropy.
/// Returns owned canonical public Execute transaction bytes with no fee.
#[wasm_bindgen(js_name = aleoProveUpgradeTransaction)]
pub fn aleo_prove_upgrade_transaction(
    handle: u32,
    inputs: Vec<u8>,
    verifiers: &[u8],
    entropy: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    prove(Operation::Upgrade, handle, inputs, verifiers, entropy)
}
