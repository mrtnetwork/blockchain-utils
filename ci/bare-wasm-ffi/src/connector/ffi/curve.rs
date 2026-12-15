pub const BU_CURVE_OK: i32 = 0;
pub const BU_CURVE_ERR_NULL: i32 = 1;
pub const BU_CURVE_ERR_BUFFER: i32 = 5;
/// Monero / Ed25519 `sc_reduce` / `sc_reduce64`: 64-byte LE integer → 32-byte scalar mod L.
#[no_mangle]
/// # Safety
/// Pointer arguments must be non-null and address readable/writable
/// memory of at least the documented lengths. Null pointers are
/// rejected with an error code; short or invalid buffers are the
/// caller’s responsibility.
pub unsafe extern "C" fn bu_ed25519_sc_reduce64(
    scalar: *const u8,
    scalar_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if scalar.is_null() || out.is_null() {
        return BU_CURVE_ERR_NULL;
    }
    if scalar_len != 64 || out_len < 32 {
        return BU_CURVE_ERR_BUFFER;
    }
    let mut inn = [0u8; 64];
    inn.copy_from_slice(core::slice::from_raw_parts(scalar, 64));
    let s = bu_curves::curve::ed25519::Scalar::sc_reduce64(&inn);
    let mut o = [0u8; 32];
    s.to_bytes_le(&mut o);
    core::slice::from_raw_parts_mut(out, 32).copy_from_slice(&o);
    BU_CURVE_OK
}
