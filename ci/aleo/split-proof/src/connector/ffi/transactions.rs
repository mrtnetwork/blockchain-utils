//! C ABI for the transaction-only Mainnet credits prover.

use alloc::{boxed::Box, vec::Vec};

use super::{
    emit_bytes, BuAleoParams, BU_ALEO_ERR_INTERNAL, BU_ALEO_ERR_INVALID_POINT, BU_ALEO_ERR_KIND,
    BU_ALEO_ERR_LENGTH, BU_ALEO_ERR_NULL, BU_ALEO_ERR_PARSE, BU_ALEO_ERR_PROVE, BU_ALEO_OK,
};
use crate::connector::aleo_transactions::{prove_transaction, Operation, TransactionError};

/// Owned canonical public transaction bytes. Free with `bu_aleo_transaction_result_free`.
pub struct BuAleoTransactionResult(Vec<u8>);

fn status(error: TransactionError) -> i32 {
    match error {
        TransactionError::Length => BU_ALEO_ERR_LENGTH,
        TransactionError::Kind => BU_ALEO_ERR_KIND,
        TransactionError::Parse => BU_ALEO_ERR_PARSE,
        TransactionError::InvalidPoint => BU_ALEO_ERR_INVALID_POINT,
        TransactionError::Prove => BU_ALEO_ERR_PROVE,
        TransactionError::Internal => BU_ALEO_ERR_INTERNAL,
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn prove(
    operation: Operation,
    params: *const BuAleoParams,
    inputs: *const u8,
    inputs_len: usize,
    verifiers: *const u8,
    verifiers_len: usize,
    entropy: *const u8,
    entropy_len: usize,
    out: *mut *mut BuAleoTransactionResult,
) -> i32 {
    if params.is_null()
        || inputs.is_null()
        || verifiers.is_null()
        || entropy.is_null()
        || out.is_null()
    {
        return BU_ALEO_ERR_NULL;
    }
    if let Err(error) = operation.check_lengths(inputs_len, verifiers_len, entropy_len) {
        return status(error);
    }
    match prove_transaction(
        operation,
        &(*params).inner,
        core::slice::from_raw_parts(inputs, inputs_len),
        core::slice::from_raw_parts(verifiers, verifiers_len),
        core::slice::from_raw_parts(entropy, entropy_len),
    ) {
        Ok(bytes) => {
            out.write(Box::into_raw(Box::new(BuAleoTransactionResult(bytes))));
            BU_ALEO_OK
        }
        Err(error) => status(error),
    }
}

/// Prove a sole Mainnet credits upgrade with an authenticated V3 SRS.
/// The 2,618-byte V1 packet contains the version byte, account seed, fresh
/// nonzero request nonce, independently trusted global state root, and one
/// spent record and state path. The seed, nonce and root are 32-byte LE fields.
/// The spent record begins with its V0 (0) or V1 (1) version byte, followed by
/// the two 32-byte LE compressed x-coordinates (owner and record nonce), the u64 LE
/// balance and the 2,448-byte state path.
/// The record must have been created below Mainnet height 9,430,001. Supply
/// the two 673-byte Mainnet verifier artifacts in upgrade, V1 inclusion order,
/// and separate fresh, nonzero 32-byte proof entropy.
/// Success writes an owned canonical public Execute transaction with no fee.
///
/// # Safety
/// Supply a live params handle, readable input buffers of the indicated lengths,
/// and a writable output slot. Free a successful result exactly once.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn bu_aleo_prove_upgrade_transaction(
    params: *const BuAleoParams,
    inputs: *const u8,
    inputs_len: usize,
    verifiers: *const u8,
    verifiers_len: usize,
    entropy: *const u8,
    entropy_len: usize,
    out: *mut *mut BuAleoTransactionResult,
) -> i32 {
    prove(
        Operation::Upgrade,
        params,
        inputs,
        inputs_len,
        verifiers,
        verifiers_len,
        entropy,
        entropy_len,
        out,
    )
}

/// Return the length of a previously proved public transaction.
///
/// # Safety
/// A non-null result must be live, and a non-null output must be writable.
#[no_mangle]
pub unsafe extern "C" fn bu_aleo_transaction_result_len(
    result: *const BuAleoTransactionResult,
    out_len: *mut usize,
) -> i32 {
    if result.is_null() || out_len.is_null() {
        return BU_ALEO_ERR_NULL;
    }
    out_len.write((&*result).0.len());
    BU_ALEO_OK
}

/// Copy the checked public transaction. `out_len` carries input capacity and receives
/// the required length. A null or short buffer returns `BU_ALEO_ERR_LENGTH`.
///
/// # Safety
/// A non-null result must be live. A non-null `out_len` must be readable and writable.
/// A non-null output must be writable for its declared capacity and may not alias the result.
#[no_mangle]
pub unsafe extern "C" fn bu_aleo_transaction_result_copy(
    result: *const BuAleoTransactionResult,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    if result.is_null() {
        return BU_ALEO_ERR_NULL;
    }
    emit_bytes(out, out_len, &(*result).0)
}

/// Release the owned transaction. A null result is accepted.
///
/// # Safety
/// A non-null result must be live and uniquely owned. Do not use it after freeing.
#[no_mangle]
pub unsafe extern "C" fn bu_aleo_transaction_result_free(result: *mut BuAleoTransactionResult) {
    if !result.is_null() {
        drop(Box::from_raw(result));
    }
}
