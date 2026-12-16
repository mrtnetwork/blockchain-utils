//! Public RedPallas verification bodies from crates/bu-zcash/src/reddsa/mod.rs.
//! The Orchard test projection uses the same Pallas and BLAKE2b arithmetic.

#![allow(dead_code)]

use bu_core::hash::blake2b::Blake2b;
use bu_curves::curve::error::CurveError;
use bu_curves::curve::pallas::{self, from_bytes_pasta, PallasPoint, Scalar as PallasScalar};
use bu_curves::curve::traits::CurvePoint;

pub type Signature = [u8; 64];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReddsaError {
    InvalidLength,
    InvalidPoint,
    InvalidScalar,
    ZeroScalar,
    SigningFailed,
    VerifyFailed,
}

pub type ReddsaResult<T> = Result<T, ReddsaError>;

fn map_curve(e: CurveError) -> ReddsaError {
    match e {
        CurveError::InvalidLength => ReddsaError::InvalidLength,
        CurveError::InvalidScalar => ReddsaError::InvalidScalar,
        CurveError::InvalidPoint | CurveError::InvalidEncoding => ReddsaError::InvalidPoint,
        _ => ReddsaError::SigningFailed,
    }
}

fn blake2b512_personal(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Blake2b::new(64, None, None, Some(personal));
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 64];
    h.finalize_into(&mut out);
    out
}

const PERS_PALLAS: [u8; 16] = *b"Zcash_RedPallasH";

fn le_to_be32(le: &[u8; 32]) -> [u8; 32] {
    let mut be = [0u8; 32];
    for i in 0..32 {
        be[i] = le[31 - i];
    }
    be
}

fn pallas_scalar_from_le32(le: &[u8; 32]) -> ReddsaResult<PallasScalar> {
    let be = le_to_be32(le);
    PallasScalar::from_bytes_be(&be).map_err(map_curve)
}

fn pallas_scalar_from_wide_le(wide: &[u8; 64]) -> ReddsaResult<PallasScalar> {
    Ok(pallas::Scalar::sc_reduce64_le(wide))
}

pub fn pallas_spend_auth_generator() -> PallasPoint {
    const BYTES: [u8; 32] = [
        99, 201, 117, 184, 132, 114, 26, 141, 12, 161, 112, 123, 227, 12, 127, 12, 95, 68, 95, 62,
        124, 24, 141, 59, 6, 214, 241, 40, 179, 35, 85, 183,
    ];
    from_bytes_pasta(&BYTES).expect("Orchard SpendAuth basepoint")
}

pub fn pallas_binding_generator() -> PallasPoint {
    const BYTES: [u8; 32] = [
        145, 90, 60, 136, 104, 198, 195, 14, 47, 128, 144, 238, 69, 215, 110, 64, 72, 32, 141, 234,
        91, 35, 102, 79, 187, 9, 164, 15, 85, 68, 244, 7,
    ];
    from_bytes_pasta(&BYTES).expect("Orchard Binding basepoint")
}

fn pallas_is_small_order(p: &PallasPoint) -> bool {
    p.ct_is_identity() == 1
}

fn reddsa_hash_pallas(parts: &[&[u8]]) -> PallasScalar {
    let mut digest = blake2b512_personal(&PERS_PALLAS, parts);
    let scalar = pallas_scalar_from_wide_le(&digest).unwrap_or(PallasScalar::zero());
    bu_core::ct::ct_zeroize(&mut digest);
    scalar
}

pub fn pallas_verify(
    pk_bytes: &[u8; 32],
    message: &[u8],
    sig: &Signature,
    base: &PallasPoint,
) -> bool {
    pallas_verify_inner(pk_bytes, message, sig, base, true)
}

/// Orchard RedPallas checks canonical encodings and the signature equation.
/// Its Action decoder enforces nonidentity spend authorization keys.
#[cfg(feature = "signed-v6")]
pub(crate) fn pallas_orchard_verify(
    pk_bytes: &[u8; 32],
    message: &[u8],
    sig: &Signature,
    base: &PallasPoint,
) -> bool {
    pallas_verify_inner(pk_bytes, message, sig, base, false)
}

fn pallas_verify_inner(
    pk_bytes: &[u8; 32],
    message: &[u8],
    sig: &Signature,
    base: &PallasPoint,
    reject_identity_r_or_zero_s: bool,
) -> bool {
    let mut r_b = [0u8; 32];
    let mut s_b = [0u8; 32];
    r_b.copy_from_slice(&sig[0..32]);
    s_b.copy_from_slice(&sig[32..64]);
    let Ok(r) = from_bytes_pasta(&r_b) else {
        return false;
    };
    if reject_identity_r_or_zero_s && r.ct_is_identity() == 1 {
        return false;
    }
    let Ok(s) = pallas_scalar_from_le32(&s_b) else {
        return false;
    };
    if reject_identity_r_or_zero_s && s.is_zero() {
        return false;
    }
    let Ok(pk) = from_bytes_pasta(pk_bytes) else {
        return false;
    };
    let c = reddsa_hash_pallas(&[&r_b, pk_bytes, message]);
    let sb = base.mul(&s);
    let ca = pk.mul(&c);
    let n = sb.add(&ca.neg()).add(&r.neg());
    n.ct_is_identity() == 1 || pallas_is_small_order(&n)
}

pub fn pallas_auth_verify(pk: &[u8; 32], message: &[u8], sig: &Signature) -> bool {
    pallas_verify(pk, message, sig, &pallas_spend_auth_generator())
}

pub fn pallas_binding_verify(pk: &[u8; 32], message: &[u8], sig: &Signature) -> bool {
    pallas_verify(pk, message, sig, &pallas_binding_generator())
}
