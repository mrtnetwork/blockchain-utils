//! Native Aleo params ownership and byte helpers used by the proof oracle.

use alloc::boxed::Box;
use bu_varuna::aleo::{api::AleoParams, codec::params_from_bytes};

pub(crate) use transactions::*;
mod transactions;

pub const BU_ALEO_OK: i32 = 0;
pub const BU_ALEO_ERR_NULL: i32 = 1;
pub const BU_ALEO_ERR_LENGTH: i32 = 2;
pub const BU_ALEO_ERR_PARSE: i32 = 3;
pub const BU_ALEO_ERR_PROVE: i32 = 4;
pub const BU_ALEO_ERR_INTERNAL: i32 = 6;
pub const BU_ALEO_ERR_KIND: i32 = 7;
pub const BU_ALEO_ERR_INVALID_POINT: i32 = 9;

/// Opaque loaded-params handle (SRS official-parts carrier).
pub struct BuAleoParams {
    inner: AleoParams,
}

/// Borrow `len` bytes at `ptr`; `None` only for a null pointer with a
/// non-zero length (a null pointer with length 0 yields an empty
/// slice so the downstream strict parser reports the failure).
///
/// # Safety
/// If `ptr` is non-null it must address `len` readable bytes.
unsafe fn input_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        if len == 0 {
            Some(&[])
        } else {
            None
        }
    } else {
        Some(core::slice::from_raw_parts(ptr, len))
    }
}

fn emit_bytes(out: *mut u8, out_len: *mut usize, data: &[u8]) -> i32 {
    if out_len.is_null() {
        return BU_ALEO_ERR_NULL;
    }
    unsafe {
        if out.is_null() || *out_len < data.len() {
            *out_len = data.len();
            return BU_ALEO_ERR_LENGTH;
        }
        core::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len());
        *out_len = data.len();
    }
    BU_ALEO_OK
}

/// Load SRS official-parts codec bytes into an opaque handle.
/// Caller must `bu_aleo_params_free`.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_aleo_set_params(
    params: *const u8,
    params_len: usize,
    out_handle: *mut *mut BuAleoParams,
) -> i32 {
    if out_handle.is_null() {
        return BU_ALEO_ERR_NULL;
    }
    let bytes = match input_slice(params, params_len) {
        Some(b) => b,
        None => return BU_ALEO_ERR_NULL,
    };
    match params_from_bytes(bytes) {
        Ok(inner) => {
            *out_handle = Box::into_raw(Box::new(BuAleoParams { inner }));
            BU_ALEO_OK
        }
        Err(_) => BU_ALEO_ERR_PARSE,
    }
}

/// Free a params handle.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_aleo_params_free(handle: *mut BuAleoParams) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}
