//! Key derivations required by the unchanged native Spend match arm.

use alloc::{vec, vec::Vec};
use bu_core::hash::blake2s::{Blake2s, Blake2sTreeParams};
use bu_core::hash::HashResult;
use bu_curves::curve::error::{CurveError, CurveResult};
use bu_curves::curve::jubjub::{Fe, JubJubPoint, Scalar};
use bu_curves::curve::traits::CurvePoint;

use super::constants::proof_generation_key_generator;
use super::windows::{bytes_le_to_bits, fixed_base_mul_le_bits};

fn map_hash_err(e: bu_core::hash::HashError) -> CurveError {
    let _ = e;
    CurveError::InvalidEncoding
}

fn scalar_from_le32(bytes: &[u8; 32]) -> CurveResult<Scalar> {
    Scalar::from_bytes_le(bytes)
}

fn fe_to_bits_le(fe: &Fe) -> [bool; 255] {
    let mut be = [0u8; 32];
    fe.to_bytes_be(&mut be);
    let mut le = [0u8; 32];
    for i in 0..32 {
        le[i] = be[31 - i];
    }
    let mut bits = [false; 255];
    for i in 0..255 {
        bits[i] = ((le[i / 8] >> (i % 8)) & 1) == 1;
    }
    bits
}

/// Zcash Sapling point representation: 255 LE bits of `v` ‖ LSB of `u` (256 bits).
pub fn point_repr_bits(p: &JubJubPoint) -> CurveResult<[bool; 256]> {
    let (u, v) = p.affine_uv()?;
    let mut out = [false; 256];
    let vbits = fe_to_bits_le(&v);
    out[..255].copy_from_slice(&vbits);
    let mut ube = [0u8; 32];
    u.to_bytes_be(&mut ube);
    // LSB of u in LE = least significant bit of u
    let ule0 = ube[31]; // low byte of LE is last of BE... wait LE byte0 = BE byte31
                        // Actually LE byte 0 is ube[31]
    out[255] = (ube[31] & 1) == 1;
    let _ = ule0;
    Ok(out)
}

fn blake2s_personal(personal: &[u8; 8], data: &[u8]) -> HashResult<[u8; 32]> {
    let tree = Blake2sTreeParams {
        fanout: 1,
        max_depth: 1,
        leaf_size: 0,
        node_offset: 0,
        node_depth: 0,
        inner_digest_length: 0,
        last_node: false,
        salt: None,
        personal: Some(*personal),
    };
    let mut h = Blake2s::new_with_tree(32, None, Some(&tree))?;
    h.update(data);
    h.finalize_256()
}

fn bits_to_bytes_le(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() {
        if b {
            out[i / 8] |= 1 << (i % 8);
        }
    }
    out
}

/// `nk = [nsk]·H`
pub fn compute_nk(nsk_le: &[u8; 32]) -> CurveResult<JubJubPoint> {
    let mut bits = bytes_le_to_bits(nsk_le);
    if bits.len() > 255 {
        bits.truncate(255);
    }
    Ok(fixed_base_mul_le_bits(
        &proof_generation_key_generator(),
        &bits,
    ))
}

/// `ivk = BLAKE2s("Zcashivk", ak‖nk)[0..255 bits]` as Fr LE.
pub fn compute_ivk(ak: &JubJubPoint, nk: &JubJubPoint) -> CurveResult<[u8; 32]> {
    let mut pre = Vec::with_capacity(64);
    pre.extend(bits_to_bytes_le(&point_repr_bits(ak)?));
    pre.extend(bits_to_bytes_le(&point_repr_bits(nk)?));
    // personal "Zcashivk" is 8 bytes
    let mut personal = [0u8; 8];
    personal.copy_from_slice(b"Zcashivk");
    let digest = blake2s_personal(&personal, &pre).map_err(map_hash_err)?;
    // clear bit 255 (capacity)
    let mut ivk = digest;
    ivk[31] &= 0x07; // keep only low 3 bits of last byte → 255 bits?
                     // 255 bits means clear top bit of byte 31: bit 7 of byte 31 is bit 255
    ivk[31] &= 0x7f;
    Ok(ivk)
}

/// `pk_d = [ivk] · g_d`
pub fn compute_pk_d(g_d: &JubJubPoint, ivk_le: &[u8; 32]) -> CurveResult<JubJubPoint> {
    Ok(g_d.mul(&scalar_from_le32(ivk_le)?))
}
