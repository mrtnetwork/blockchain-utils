//! Native Sapling verification exports.

#![cfg(all(
    feature = "ffi",
    any(feature = "zcash-sapling", feature = "groth16-prover")
))]

use alloc::boxed::Box;
use bu_groth16::groth16::ZcashParameters;
#[cfg(any(feature = "output-prove", feature = "spend-prove"))]
use bu_zcash::sapling::{verify_with_scalars, SaplingProvingParameters};
#[cfg(feature = "published-setter")]
use bu_zcash::sapling::{load_published_parameters, SaplingParameterKind};
use bu_zcash::sapling::{
    load_parameters, GROTH_PROOF_SIZE, KIND_OUTPUT, KIND_SPEND, MAX_OUTPUT_VERIFY_INPUTS,
    MAX_SPEND_VERIFY_INPUTS,
};

pub const BU_SAPLING_OK: i32 = 0;
pub const BU_SAPLING_ERR_NULL: i32 = 1;
pub const BU_SAPLING_ERR_LENGTH: i32 = 2;
pub const BU_SAPLING_ERR_PARSE: i32 = 3;
pub const BU_SAPLING_ERR_VERIFY: i32 = 5;
pub const BU_SAPLING_ERR_KIND: i32 = 7;

/// Opaque loaded-params handle (spend or output ceremony parameters).
pub struct BuSaplingParams {
    #[cfg(any(feature = "output-prove", feature = "spend-prove"))]
    inner: SaplingProvingParameters,
    #[cfg(not(any(feature = "output-prove", feature = "spend-prove")))]
    inner: ZcashParameters,
    is_spend: bool,
}

#[cfg(any(feature = "output-prove", feature = "spend-prove"))]
fn new_params_handle(inner: ZcashParameters, is_spend: bool) -> *mut BuSaplingParams {
    Box::into_raw(Box::new(BuSaplingParams {
        inner: SaplingProvingParameters::from_decoded(inner),
        is_spend,
    }))
}

#[cfg(not(any(feature = "output-prove", feature = "spend-prove")))]
fn new_params_handle(inner: ZcashParameters, is_spend: bool) -> *mut BuSaplingParams {
    Box::into_raw(Box::new(BuSaplingParams { inner, is_spend }))
}

unsafe fn load_handle(
    params: *const u8,
    params_len: usize,
    is_spend: bool,
    out: *mut *mut BuSaplingParams,
) -> i32 {
    if params.is_null() || out.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    // Non-null buffers must meet the setter's safety contract.
    let bytes = unsafe { core::slice::from_raw_parts(params, params_len) };
    match load_parameters(bytes, false) {
        Ok(params) => {
            unsafe { *out = new_params_handle(params, is_spend) };
            BU_SAPLING_OK
        }
        Err(_) => BU_SAPLING_ERR_PARSE,
    }
}

/// Load Sapling Spend ceremony parameters (`sapling-spend.params` bytes).
/// Caller must `bu_sapling_params_free`.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_sapling_set_spend_params(
    params: *const u8,
    params_len: usize,
    out_handle: *mut *mut BuSaplingParams,
) -> i32 {
    unsafe { load_handle(params, params_len, true, out_handle) }
}

/// Load Sapling Output ceremony parameters (`sapling-output.params` bytes).
/// Caller must `bu_sapling_params_free`.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_sapling_set_output_params(
    params: *const u8,
    params_len: usize,
    out_handle: *mut *mut BuSaplingParams,
) -> i32 {
    unsafe { load_handle(params, params_len, false, out_handle) }
}

/// Authenticate and load the complete published Sapling ceremony file for
/// `kind` (0 = Spend, 1 = Output). Free a successful handle with
/// `bu_sapling_params_free`.
///
/// Returns `BU_SAPLING_ERR_NULL` for null pointers, `BU_SAPLING_ERR_KIND` for
/// an unknown kind, or `BU_SAPLING_ERR_PARSE` for a length, digest or decoding
/// failure. `out_handle` is written only on success.
///
/// # Safety
/// A non-null `params` must address `params_len` initialized readable bytes in
/// one allocation, with length at most `isize::MAX`, valid and unmodified
/// during this call. A non-null `out_handle` must be aligned and writable and
/// must not overlap the input.
#[cfg(feature = "published-setter")]
#[no_mangle]
pub unsafe extern "C" fn bu_sapling_set_published_params(
    kind: u32,
    params: *const u8,
    params_len: usize,
    out_handle: *mut *mut BuSaplingParams,
) -> i32 {
    if params.is_null() || out_handle.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    let kind = match kind {
        k if k == KIND_SPEND as u32 => SaplingParameterKind::Spend,
        k if k == KIND_OUTPUT as u32 => SaplingParameterKind::Output,
        _ => return BU_SAPLING_ERR_KIND,
    };
    let bytes = unsafe { core::slice::from_raw_parts(params, params_len) };
    let Ok(loaded) = load_published_parameters(bytes, kind) else {
        return BU_SAPLING_ERR_PARSE;
    };
    unsafe { *out_handle = new_params_handle(loaded, kind == SaplingParameterKind::Spend) };
    BU_SAPLING_OK
}

#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_sapling_params_free(handle: *mut BuSaplingParams) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Verify under a loaded params handle.
///
/// - `kind`: 0 = Spend (inputs 7×32B), 1 = Output (inputs 5×32B)
/// - `proof`: 192 bytes; `inputs`: positional LE limbs.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_sapling_verify(
    handle: *const BuSaplingParams,
    kind: u32,
    proof: *const u8,
    proof_len: usize,
    inputs: *const u8,
    inputs_len: usize,
) -> i32 {
    if handle.is_null() || proof.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    if proof_len != GROTH_PROOF_SIZE {
        return BU_SAPLING_ERR_LENGTH;
    }
    let proof_sl = core::slice::from_raw_parts(proof, proof_len);
    let mut proof_arr = [0u8; GROTH_PROOF_SIZE];
    proof_arr.copy_from_slice(proof_sl);
    let params = &(*handle).inner;
    match kind {
        KIND_SPEND_U32 => {
            if !(*handle).is_spend || inputs_len != MAX_SPEND_VERIFY_INPUTS * 32 {
                return if (*handle).is_spend {
                    BU_SAPLING_ERR_LENGTH
                } else {
                    BU_SAPLING_ERR_KIND
                };
            }
            if inputs.is_null() {
                return BU_SAPLING_ERR_NULL;
            }
            let ib = core::slice::from_raw_parts(inputs, inputs_len);
            let mut limbs = [[0u8; 32]; MAX_SPEND_VERIFY_INPUTS];
            for (i, limb) in limbs.iter_mut().enumerate() {
                limb.copy_from_slice(&ib[i * 32..(i + 1) * 32]);
            }
            match bu_zcash::sapling::parse_input_scalars(&limbs) {
                Ok(scalars) => {
                    #[cfg(any(feature = "output-prove", feature = "spend-prove"))]
                    let result = verify_with_scalars(params.verifying_key(), &proof_arr, &scalars);
                    #[cfg(not(any(feature = "output-prove", feature = "spend-prove")))]
                    let result =
                        bu_zcash::sapling::verify_spend_with_params(params, &proof_arr, &scalars);
                    match result {
                        Ok(()) => BU_SAPLING_OK,
                        Err(_) => BU_SAPLING_ERR_VERIFY,
                    }
                }
                Err(_) => BU_SAPLING_ERR_PARSE,
            }
        }
        KIND_OUTPUT_U32 => {
            if (*handle).is_spend || inputs_len != MAX_OUTPUT_VERIFY_INPUTS * 32 {
                return if (*handle).is_spend {
                    BU_SAPLING_ERR_KIND
                } else {
                    BU_SAPLING_ERR_LENGTH
                };
            }
            if inputs.is_null() {
                return BU_SAPLING_ERR_NULL;
            }
            let ib = core::slice::from_raw_parts(inputs, inputs_len);
            let mut limbs = [[0u8; 32]; MAX_OUTPUT_VERIFY_INPUTS];
            for (i, limb) in limbs.iter_mut().enumerate() {
                limb.copy_from_slice(&ib[i * 32..(i + 1) * 32]);
            }
            match bu_zcash::sapling::parse_input_scalars(&limbs) {
                Ok(scalars) => {
                    #[cfg(any(feature = "output-prove", feature = "spend-prove"))]
                    let result = verify_with_scalars(params.verifying_key(), &proof_arr, &scalars);
                    #[cfg(not(any(feature = "output-prove", feature = "spend-prove")))]
                    let result =
                        bu_zcash::sapling::verify_output_with_params(params, &proof_arr, &scalars);
                    match result {
                        Ok(()) => BU_SAPLING_OK,
                        Err(_) => BU_SAPLING_ERR_VERIFY,
                    }
                }
                Err(_) => BU_SAPLING_ERR_PARSE,
            }
        }
        _ => BU_SAPLING_ERR_KIND,
    }
}

const KIND_SPEND_U32: u32 = KIND_SPEND as u32;
const KIND_OUTPUT_U32: u32 = KIND_OUTPUT as u32;

/// Presence probe: 1 if `handle` is a live params handle, else 0.
/// (Legacy `has_spend_params`/`has_output_params` equivalent for handles.)
fn has_handle(handle: *const BuSaplingParams) -> i32 {
    if handle.is_null() {
        BU_SAPLING_ERR_NULL
    } else {
        // Touch the handle validity only (no deref of params needed).
        unsafe {
            let _ = (*handle).is_spend;
        }
        BU_SAPLING_OK
    }
}

/// Returns 1 in `out` when the spend params handle is live.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_sapling_has_spend_params(
    handle: *const BuSaplingParams,
    out_live: *mut u32,
) -> i32 {
    if out_live.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    let rc = has_handle(handle);
    if rc != BU_SAPLING_OK {
        return rc;
    }
    *out_live = u32::from((*handle).is_spend);
    BU_SAPLING_OK
}

/// Returns 1 in `out` when the output params handle is live.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_sapling_has_output_params(
    handle: *const BuSaplingParams,
    out_live: *mut u32,
) -> i32 {
    if out_live.is_null() {
        return BU_SAPLING_ERR_NULL;
    }
    let rc = has_handle(handle);
    if rc != BU_SAPLING_OK {
        return rc;
    }
    *out_live = u32::from(!(*handle).is_spend);
    BU_SAPLING_OK
}

#[cfg(any(feature = "output-prove", feature = "spend-prove"))]
pub(crate) mod prove;
