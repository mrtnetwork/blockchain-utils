//! RedDSA (Zcash RedJubjub / RedPallas) — Auth and Binding variants.
//!
//! - **Jubjub Auth** — Sapling spend-auth basepoint, personalization `Zcash_RedJubjubH`
//! - **Jubjub Binding** — Sapling value-commitment binding basepoint, same personalization
//! - **Pallas Auth** — Orchard spend-auth basepoint, personalization `Zcash_RedPallasH`
//! - **Pallas Binding** — Orchard binding basepoint, same personalization
//!
//! Encoding matches Zcash / Ref: LE scalars and compressed points.

#![cfg(feature = "alloc")]

use bu_curves::curve::error::CurveError;
use bu_curves::curve::jubjub::{self, JubJubPoint, Scalar as JubScalar};
use bu_curves::curve::pallas::{
    self, from_bytes_pasta, to_bytes_pasta, PallasPoint, Scalar as PallasScalar,
};
use bu_curves::curve::traits::CurvePoint;
use bu_core::hash::blake2b::Blake2b;

/// 64-byte RedDSA signature: `R || s` (32 + 32).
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

// —— Blake2b-512 with 16-byte personalization ——

fn blake2b512_personal(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Blake2b::new(64, None, None, Some(personal));
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 64];
    h.finalize_into(&mut out);
    out
}

const PERS_JUBJUB: [u8; 16] = *b"Zcash_RedJubjubH";
const PERS_PALLAS: [u8; 16] = *b"Zcash_RedPallasH";

// —— LE helpers ——

fn le_to_be32(le: &[u8; 32]) -> [u8; 32] {
    let mut be = [0u8; 32];
    for i in 0..32 {
        be[i] = le[31 - i];
    }
    be
}

fn be_to_le32(be: &[u8; 32]) -> [u8; 32] {
    le_to_be32(be)
}

/// RedJubjub signing historically accepts a little-endian secret reduced mod r.
/// Signature parsing uses the separate canonical scalar decoder.
fn jub_scalar_from_le32(le: &[u8; 32]) -> JubScalar {
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(le);
    let scalar = JubScalar::sc_reduce64_le(&wide);
    bu_core::ct::ct_zeroize(&mut wide);
    scalar
}

fn jub_scalar_to_le32(s: &JubScalar) -> [u8; 32] {
    let mut le = [0u8; 32];
    s.to_bytes_le(&mut le);
    le
}

fn pallas_scalar_from_le32(le: &[u8; 32]) -> ReddsaResult<PallasScalar> {
    let be = le_to_be32(le);
    PallasScalar::from_bytes_be(&be).map_err(map_curve)
}

fn pallas_scalar_to_le32(s: &PallasScalar) -> [u8; 32] {
    let mut be = [0u8; 32];
    s.to_bytes_be(&mut be);
    be_to_le32(&be)
}

fn pallas_scalar_from_wide_le(wide: &[u8; 64]) -> ReddsaResult<PallasScalar> {
    Ok(pallas::Scalar::sc_reduce64_le(wide))
}

// —— Domain generators (Zcash constants, affine LE u||v / x||y) ——

// —— Official reddsa basepoint encodings (compressed) ——

/// Sapling SpendAuth basepoint (from ZcashFoundation/reddsa `SPENDAUTHSIG_BASEPOINT_BYTES`).
/// Sapling SpendAuth basepoint from protocol coordinates (u,v).
pub fn jubjub_spend_auth_generator() -> JubJubPoint {
    // u,v from Zcash Sapling spend-auth generator
    let u = jubjub::Fe::from_bytes_be(&[
        0x09, 0x26, 0xd4, 0xf3, 0x20, 0x59, 0xc7, 0x12, 0xd4, 0x18, 0xa7, 0xff, 0x26, 0x75, 0x3b,
        0x6a, 0xd5, 0xb9, 0xa7, 0xd3, 0xef, 0x8e, 0x28, 0x27, 0x47, 0xbf, 0x46, 0x92, 0x0a, 0x95,
        0xa7, 0x53,
    ])
    .expect("spend u");
    let v = jubjub::Fe::from_bytes_be(&[
        0x57, 0xa1, 0x01, 0x9e, 0x6d, 0xe9, 0xb6, 0x75, 0x53, 0xbb, 0x37, 0xd0, 0xc2, 0x1c, 0xfd,
        0x05, 0x6d, 0x65, 0x67, 0x4d, 0xce, 0xdb, 0xdd, 0xbc, 0x30, 0x56, 0x32, 0xad, 0xaa, 0xf2,
        0xb5, 0x30,
    ])
    .expect("spend v");
    JubJubPoint::from_affine_coords(u, v)
}

/// Sapling Binding basepoint from protocol coordinates (u,v)
/// (from reddsa `BINDINGSIG_BASEPOINT_BYTES`).
pub fn jubjub_binding_generator() -> JubJubPoint {
    let u = jubjub::Fe::from_bytes_be(&[
        0x68, 0x00, 0xf4, 0xfa, 0x0f, 0x00, 0x1c, 0xfc, 0x7f, 0xf6, 0x82, 0x6a, 0xd5, 0x80, 0x04,
        0xb4, 0xd1, 0xd8, 0xda, 0x41, 0xaf, 0x03, 0x74, 0x4e, 0x3b, 0xce, 0x3b, 0x77, 0x93, 0x66,
        0x43, 0x37,
    ])
    .expect("bind u");
    let v = jubjub::Fe::from_bytes_be(&[
        0x6d, 0x81, 0xd3, 0xa9, 0xcb, 0x45, 0xde, 0xdb, 0xe6, 0xfb, 0x2a, 0x6e, 0x1e, 0x22, 0xab,
        0x50, 0xad, 0x46, 0xf1, 0xb0, 0x47, 0x3b, 0x80, 0x3b, 0x3c, 0xae, 0xfa, 0xb9, 0x38, 0x0b,
        0x6a, 0x8b,
    ])
    .expect("bind v");
    JubJubPoint::from_affine_coords(u, v)
}

/// Orchard SpendAuth basepoint bytes from ZcashFoundation/reddsa.
pub fn pallas_spend_auth_generator() -> PallasPoint {
    const BYTES: [u8; 32] = [
        99, 201, 117, 184, 132, 114, 26, 141, 12, 161, 112, 123, 227, 12, 127, 12, 95, 68, 95, 62,
        124, 24, 141, 59, 6, 214, 241, 40, 179, 35, 85, 183,
    ];
    from_bytes_pasta(&BYTES).expect("Orchard SpendAuth basepoint")
}

/// Orchard Binding basepoint bytes from ZcashFoundation/reddsa.
pub fn pallas_binding_generator() -> PallasPoint {
    const BYTES: [u8; 32] = [
        145, 90, 60, 136, 104, 198, 195, 14, 47, 128, 144, 238, 69, 215, 110, 64, 72, 32, 141, 234,
        91, 35, 102, 79, 187, 9, 164, 15, 85, 68, 244, 7,
    ];
    from_bytes_pasta(&BYTES).expect("Orchard Binding basepoint")
}

fn jub_is_small_order(p: &JubJubPoint) -> bool {
    p.double().double().double().ct_is_identity() == 1
}

/// Decode the compressed RedJubjub wire form with ZIP 216 enabled.
fn jubjub_wire_point(bytes: &[u8; 32]) -> Result<JubJubPoint, CurveError> {
    let point = JubJubPoint::from_bytes(bytes)?;
    // A zero u-coordinate occurs exactly at the points of order 1 or 2,
    // where a set sign bit is noncanonical.
    if bytes[31] & 0x80 != 0 && point.double().ct_is_identity() == 1 {
        return Err(CurveError::InvalidEncoding);
    }
    Ok(point)
}

fn pallas_is_small_order(p: &PallasPoint) -> bool {
    p.ct_is_identity() == 1
}

// —— Shared RedDSA sign/verify ——

fn reddsa_hash_jub(parts: &[&[u8]]) -> JubScalar {
    let mut digest = blake2b512_personal(&PERS_JUBJUB, parts);
    let scalar = JubScalar::sc_reduce64_le(&digest);
    bu_core::ct::ct_zeroize(&mut digest);
    scalar
}

fn reddsa_hash_pallas(parts: &[&[u8]]) -> PallasScalar {
    let mut digest = blake2b512_personal(&PERS_PALLAS, parts);
    let scalar = pallas_scalar_from_wide_le(&digest).unwrap_or(PallasScalar::zero());
    bu_core::ct::ct_zeroize(&mut digest);
    scalar
}

/// Jubjub RedDSA sign with an explicit basepoint.
pub fn jubjub_sign(
    sk: &[u8; 32],
    message: &[u8],
    pk_bytes: &[u8; 32],
    rand80: &[u8; 80],
    base: &JubJubPoint,
) -> ReddsaResult<Signature> {
    let scalar = jub_scalar_from_le32(sk);
    if scalar.is_zero() {
        return Err(ReddsaError::ZeroScalar);
    }
    let nonce = reddsa_hash_jub(&[rand80, pk_bytes, message]);
    let r_pt = base.mul(&nonce);
    let mut r_bytes = [0u8; 32];
    r_pt.to_bytes_compressed(&mut r_bytes).map_err(map_curve)?;
    let c = reddsa_hash_jub(&[&r_bytes, pk_bytes, message]);
    let s = nonce.add(&c.mul(&scalar));
    let s_bytes = jub_scalar_to_le32(&s);
    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    Ok(sig)
}

/// Check the RedJubjub signature equation. Sapling SpendAuth additionally
/// requires a key outside the small-order subgroup.
pub fn jubjub_verify(
    pk_bytes: &[u8; 32],
    message: &[u8],
    sig: &Signature,
    base: &JubJubPoint,
) -> bool {
    jubjub_verify_inner(pk_bytes, message, sig, base, false)
}

fn jubjub_verify_inner(
    pk_bytes: &[u8; 32],
    message: &[u8],
    sig: &Signature,
    base: &JubJubPoint,
    spend_auth: bool,
) -> bool {
    let mut r_b = [0u8; 32];
    let mut s_b = [0u8; 32];
    r_b.copy_from_slice(&sig[..32]);
    s_b.copy_from_slice(&sig[32..]);
    let Ok(s) = JubScalar::from_bytes_le(&s_b) else {
        return false;
    };
    let Ok(r) = jubjub_wire_point(&r_b) else {
        return false;
    };
    let Ok(pk) = jubjub_wire_point(pk_bytes) else {
        return false;
    };
    if spend_auth && jub_is_small_order(&pk) {
        return false;
    }
    let c = reddsa_hash_jub(&[&r_b, pk_bytes, message]);
    let check = base.mul(&s).add(&pk.mul(&c).neg()).add(&r.neg());
    jub_is_small_order(&check)
}

pub fn pallas_sign(
    sk: &[u8; 32],
    message: &[u8],
    pk_bytes: &[u8; 32],
    rand80: &[u8; 80],
    base: &PallasPoint,
) -> ReddsaResult<Signature> {
    let scalar = pallas_scalar_from_le32(sk)?;
    if scalar.is_zero() {
        return Err(ReddsaError::ZeroScalar);
    }
    let nonce = reddsa_hash_pallas(&[rand80, pk_bytes, message]);
    let r_pt = base.mul(&nonce);
    let r_bytes = to_bytes_pasta(&r_pt);
    let c = reddsa_hash_pallas(&[&r_bytes, pk_bytes, message]);
    let s = nonce.add(&c.mul(&scalar));
    let s_bytes = pallas_scalar_to_le32(&s);
    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    Ok(sig)
}

pub fn pallas_verify(
    pk_bytes: &[u8; 32],
    message: &[u8],
    sig: &Signature,
    base: &PallasPoint,
) -> bool {
    let mut r_b = [0u8; 32];
    let mut s_b = [0u8; 32];
    r_b.copy_from_slice(&sig[0..32]);
    s_b.copy_from_slice(&sig[32..64]);
    let Ok(r) = from_bytes_pasta(&r_b) else {
        return false;
    };
    if r.ct_is_identity() == 1 {
        return false;
    }
    let Ok(s) = pallas_scalar_from_le32(&s_b) else {
        return false;
    };
    if s.is_zero() {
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

// —— Public key from secret (domain basepoint) ——

pub fn jubjub_public_from_secret(sk: &[u8; 32], base: &JubJubPoint) -> ReddsaResult<[u8; 32]> {
    let s = jub_scalar_from_le32(sk);
    let p = base.mul(&s);
    let mut out = [0u8; 32];
    p.to_bytes_compressed(&mut out).map_err(map_curve)?;
    Ok(out)
}

pub fn pallas_public_from_secret(sk: &[u8; 32], base: &PallasPoint) -> ReddsaResult<[u8; 32]> {
    let s = pallas_scalar_from_le32(sk)?;
    let p = base.mul(&s);
    Ok(to_bytes_pasta(&p))
}

// —— Named APIs ——

pub fn jubjub_auth_sign(
    sk: &[u8; 32],
    message: &[u8],
    rand80: &[u8; 80],
) -> ReddsaResult<Signature> {
    let base = jubjub_spend_auth_generator();
    let pk = jubjub_public_from_secret(sk, &base)?;
    jubjub_sign(sk, message, &pk, rand80, &base)
}

/// Verify a Sapling SpendAuth signature, including the non-small-order key rule.
pub fn jubjub_auth_verify(pk: &[u8; 32], message: &[u8], sig: &Signature) -> bool {
    jubjub_verify_inner(pk, message, sig, &jubjub_spend_auth_generator(), true)
}

pub fn jubjub_binding_sign(
    sk: &[u8; 32],
    message: &[u8],
    rand80: &[u8; 80],
) -> ReddsaResult<Signature> {
    let base = jubjub_binding_generator();
    let pk = jubjub_public_from_secret(sk, &base)?;
    jubjub_sign(sk, message, &pk, rand80, &base)
}

pub fn jubjub_binding_verify(pk: &[u8; 32], message: &[u8], sig: &Signature) -> bool {
    jubjub_verify(pk, message, sig, &jubjub_binding_generator())
}

pub fn pallas_auth_sign(
    sk: &[u8; 32],
    message: &[u8],
    rand80: &[u8; 80],
) -> ReddsaResult<Signature> {
    let base = pallas_spend_auth_generator();
    let pk = pallas_public_from_secret(sk, &base)?;
    pallas_sign(sk, message, &pk, rand80, &base)
}

pub fn pallas_auth_verify(pk: &[u8; 32], message: &[u8], sig: &Signature) -> bool {
    pallas_verify(pk, message, sig, &pallas_spend_auth_generator())
}

pub fn pallas_binding_sign(
    sk: &[u8; 32],
    message: &[u8],
    rand80: &[u8; 80],
) -> ReddsaResult<Signature> {
    let base = pallas_binding_generator();
    let pk = pallas_public_from_secret(sk, &base)?;
    pallas_sign(sk, message, &pk, rand80, &base)
}

pub fn pallas_binding_verify(pk: &[u8; 32], message: &[u8], sig: &Signature) -> bool {
    pallas_verify(pk, message, sig, &pallas_binding_generator())
}
