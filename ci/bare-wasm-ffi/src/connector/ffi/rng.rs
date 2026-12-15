//! Global RNG seeding FFI.
#![cfg(feature = "ffi")]

use bu_core::ct::ct_is_zero_slice;
use bu_core::rng::{is_global_seeded, seed_global, try_global_fill};
use core::slice;

pub const BU_RNG_OK: i32 = 0;
pub const BU_RNG_ERR: i32 = 1;
pub const BU_RNG_ALREADY: i32 = 2;

/// Seed the global ChaCha20 RNG with 32 nonzero seed bytes.
/// A subsequent valid seed returns `BU_RNG_ALREADY`.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_rng_seed(seed: *const u8, seed_len: usize) -> i32 {
    if seed.is_null() || seed_len != 32 {
        return BU_RNG_ERR;
    }
    let seed = &*seed.cast::<[u8; 32]>();
    if ct_is_zero_slice(seed) == 1 {
        return BU_RNG_ERR;
    }
    if seed_global(seed) {
        BU_RNG_OK
    } else if is_global_seeded() {
        BU_RNG_ALREADY
    } else {
        BU_RNG_ERR
    }
}

#[no_mangle]
pub extern "C" fn bu_rng_is_seeded() -> i32 {
    if is_global_seeded() {
        1
    } else {
        0
    }
}

/// Fill `out` from the initialized global RNG. If unavailable, return
/// `BU_RNG_ERR` and leave the buffer untouched.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_rng_fill(out: *mut u8, out_len: usize) -> i32 {
    if out.is_null() || out_len == 0 {
        return BU_RNG_ERR;
    }
    let dest = slice::from_raw_parts_mut(out, out_len);
    if try_global_fill(dest) {
        BU_RNG_OK
    } else {
        BU_RNG_ERR
    }
}
