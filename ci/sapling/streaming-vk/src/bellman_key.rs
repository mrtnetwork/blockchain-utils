//! Checked verifying-key excerpts from the product Bellman codec.

use crate::groth16::verify::{Groth16Error, Groth16Result, VerifyingKey};
use bu_curves::curve::bls::{G1Point, G2Point};
use bu_curves::curve::traits::CurvePoint;

const G1_U: usize = 96;
const G2_U: usize = 192;

/// Full Bellman verifying key (includes β/δ in G1 used by the prover).
#[derive(Clone, Debug)]
pub struct BellmanVerifyingKey {
    pub alpha_g1: G1Point,
    pub beta_g1: G1Point,
    pub beta_g2: G2Point,
    pub gamma_g2: G2Point,
    pub delta_g1: G1Point,
    pub delta_g2: G2Point,
    pub ic: Vec<G1Point>,
}

impl BellmanVerifyingKey {
    /// Subset used by the pairing verifier.
    pub fn to_verifying_key(&self) -> VerifyingKey {
        VerifyingKey::new(
            self.alpha_g1,
            self.beta_g2,
            self.gamma_g2,
            self.delta_g2,
            self.ic.clone(),
        )
    }

    /// Decode the Bellman verifying-key prefix and return its length in bytes.
    /// With `checked`, every point must be finite, on its curve, and in the
    /// prime-order subgroup. Use `checked = false` only for trusted bytes.
    pub fn decode(bytes: &[u8], checked: bool) -> Groth16Result<(Self, usize)> {
        let mut off = 0usize;
        let alpha_g1 = read_vk_g1(bytes, &mut off, checked)?;
        let beta_g1 = read_vk_g1(bytes, &mut off, checked)?;
        let beta_g2 = read_vk_g2(bytes, &mut off, checked)?;
        let gamma_g2 = read_vk_g2(bytes, &mut off, checked)?;
        let delta_g1 = read_vk_g1(bytes, &mut off, checked)?;
        let delta_g2 = read_vk_g2(bytes, &mut off, checked)?;
        let ic = read_point_vec(bytes, &mut off, checked, G1_U, read_vk_g1)?;
        if ic.is_empty() {
            return Err(Groth16Error::InvalidLength);
        }
        Ok((
            Self {
                alpha_g1,
                beta_g1,
                beta_g2,
                gamma_g2,
                delta_g1,
                delta_g2,
                ic,
            },
            off,
        ))
    }
}

fn read_u32_be(bytes: &[u8], off: &mut usize) -> Groth16Result<u32> {
    if *off + 4 > bytes.len() {
        return Err(Groth16Error::InvalidLength);
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&bytes[*off..*off + 4]);
    *off += 4;
    Ok(u32::from_be_bytes(b))
}

fn read_point_vec<T>(
    bytes: &[u8],
    off: &mut usize,
    checked: bool,
    wire_width: usize,
    read_point: impl Fn(&[u8], &mut usize, bool) -> Groth16Result<T>,
) -> Groth16Result<Vec<T>> {
    let raw_count = read_u32_be(bytes, off)?;
    let count = usize::try_from(raw_count).map_err(|_| Groth16Error::InvalidLength)?;
    if count > (bytes.len() - *off) / wire_width {
        return Err(Groth16Error::InvalidLength);
    }
    let mut points = Vec::new();
    points
        .try_reserve_exact(count)
        .map_err(|_| Groth16Error::InvalidLength)?;
    for _ in 0..count {
        points.push(read_point(bytes, off, checked)?);
    }
    Ok(points)
}

fn read_g1(bytes: &[u8], off: &mut usize, checked: bool) -> Groth16Result<G1Point> {
    if *off + G1_U > bytes.len() {
        return Err(Groth16Error::InvalidLength);
    }
    let raw = &bytes[*off..*off + G1_U];
    *off += G1_U;
    let p = G1Point::from_bytes(raw).map_err(|_| Groth16Error::InvalidPoint)?;
    if checked && p.ct_is_identity() == 1 {
        return Err(Groth16Error::InvalidPoint);
    }
    Ok(p)
}

fn read_g2(bytes: &[u8], off: &mut usize, checked: bool) -> Groth16Result<G2Point> {
    if *off + G2_U > bytes.len() {
        return Err(Groth16Error::InvalidLength);
    }
    let raw = &bytes[*off..*off + G2_U];
    *off += G2_U;
    if raw.iter().all(|&b| b == 0) {
        return Ok(G2Point::identity());
    }
    // Bellman / zkcrypto / reference / our from_bytes uncompressed G2 order is
    // x.c1‖x.c0‖y.c1‖y.c0 (most-significant Fp limb first, same as
    // compressed). Pass through without any c0/c1 swap: swapping here
    // silently loads wrong (generally off-curve) points because the
    // 192-byte uncompressed decoder does not check the curve equation.
    // That exact swap broke ceremony prove→verify (MSMs ran, pairing failed).
    let p = G2Point::from_bytes(raw).map_err(|_| Groth16Error::InvalidPoint)?;
    if checked && p.ct_is_identity() == 1 {
        return Err(Groth16Error::InvalidPoint);
    }
    Ok(p)
}

fn read_vk_g1(bytes: &[u8], off: &mut usize, checked: bool) -> Groth16Result<G1Point> {
    let p = read_g1(bytes, off, false)?;
    if checked && !p.is_valid_nonidentity() {
        return Err(Groth16Error::InvalidPoint);
    }
    Ok(p)
}

fn read_vk_g2(bytes: &[u8], off: &mut usize, checked: bool) -> Groth16Result<G2Point> {
    let p = read_g2(bytes, off, false)?;
    if checked && !p.is_valid_nonidentity() {
        return Err(Groth16Error::InvalidPoint);
    }
    Ok(p)
}
