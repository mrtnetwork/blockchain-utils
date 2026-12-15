/// Returns `1u8` if `x == 0`, otherwise `0u8`, in constant time.
#[inline]
pub fn ct_is_zero(x: u8) -> u8 {
    let y = x as u16;
    (((y.wrapping_sub(1)) >> 8) & 1) as u8
}
/// Constant-time check that all bytes are zero. Returns `1` if all zero.
#[inline]
pub fn ct_is_zero_slice(buf: &[u8]) -> u8 {
    let mut acc: u8 = 0;
    for b in buf {
        acc |= *b;
    }
    ct_is_zero(acc)
}
