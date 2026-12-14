

















#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    ct_is_zero(diff)
}


#[inline]
pub fn ct_eq_bool(a: &[u8], b: &[u8]) -> bool {
    ct_eq(a, b) == 1
}


#[inline]
pub fn ct_is_zero(x: u8) -> u8 {
    let y = x as u16;
    (((y.wrapping_sub(1)) >> 8) & 1) as u8
}


#[inline]
pub fn ct_is_nonzero(x: u8) -> u8 {
    1u8 ^ ct_is_zero(x)
}


#[inline]
pub fn ct_eq_u8(a: u8, b: u8) -> u8 {
    ct_is_zero(a ^ b)
}


#[inline]
pub fn ct_eq_u64(a: u64, b: u64) -> u8 {
    let x = a ^ b;
    let x = x | x.wrapping_shr(32);
    let x = x | x.wrapping_shr(16);
    let x = x | x.wrapping_shr(8);
    ct_is_zero(x as u8)
}


#[inline]
pub fn ct_lt_u8(a: u8, b: u8) -> u8 {
    let diff = (a as u16).wrapping_sub(b as u16);
    ((diff >> 8) & 1) as u8
}



#[inline]
pub fn ct_select_u8(choice: u8, a: u8, b: u8) -> u8 {

    let choice = core::hint::black_box(choice) & 1;
    let mask = (choice as i8).wrapping_neg() as u8;
    (a & mask) | (b & !mask)
}


#[inline]
pub fn ct_select_u64(choice: u8, a: u64, b: u64) -> u64 {
    let choice = core::hint::black_box(choice) & 1;
    let mask = (choice as i8).wrapping_neg() as u64;
    (a & mask) | (b & !mask)
}


#[inline]
pub fn ct_assign_u8(choice: u8, dst: &mut u8, src: u8) {
    *dst = ct_select_u8(choice, src, *dst);
}





#[inline]
pub fn ct_assign_bytes(choice: u8, dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let choice = core::hint::black_box(choice) & 1;
    let mask = (choice as i8).wrapping_neg() as u8;
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = (*d & !mask) | (*s & mask);
    }
}


#[inline]
pub fn ct_copy(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = *s;
    }
}







#[inline(never)]
pub fn ct_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }

    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    core::hint::black_box(buf.as_ptr());
}


#[inline]
pub fn ct_is_zero_slice(buf: &[u8]) -> u8 {
    let mut acc: u8 = 0;
    for b in buf {
        acc |= *b;
    }
    ct_is_zero(acc)
}





#[inline]
pub fn ct_verify(a: &[u8], b: &[u8]) -> Result<(), crate::error::Error> {
    if ct_eq(a, b) == 1 {
        Ok(())
    } else {
        Err(crate::error::Error::VerificationFailed)
    }
}
