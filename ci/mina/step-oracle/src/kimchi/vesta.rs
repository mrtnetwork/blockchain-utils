//! Reference Vesta SRS, Poseidon transcript, and IPA verification.

#[cfg(all(feature = "alloc", not(feature = "std")))]
use alloc::vec;
#[cfg(all(feature = "alloc", not(feature = "std")))]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::vec::Vec;

use super::constants::{FieldOps, Fp, Fq};
use super::{KimchiError, Result};
use bu_curves::curve::vesta::{self, VestaPoint};
use bu_core::hash::Blake2b;

/// A powers-of-tau SRS for IPA commitments over Vesta.
#[derive(Clone, Debug)]
pub struct VestaSrs {
    /// Commitment bases `[τ^i]G`.
    pub g: Vec<VestaPoint>,
    /// Blinding base `H`.
    pub h: VestaPoint,
}

impl VestaSrs {
    /// Build an SRS from explicit points.
    pub fn new(g: Vec<VestaPoint>, h: VestaPoint) -> Result<Self> {
        if g.is_empty() {
            return Err(KimchiError::InvalidLength);
        }
        Ok(Self { g, h })
    }

    /// Number of commitment bases.
    pub fn len(&self) -> usize {
        self.g.len()
    }

    /// Whether the SRS is empty.
    pub fn is_empty(&self) -> bool {
        self.g.is_empty()
    }

    /// The reference deterministic SRS used by `proof-systems`
    /// (`SRS::<Vesta>::create`): `g[i] = map(Blake2b512(i.to_be_bytes()))`
    /// and `h = map(Blake2b512("srs_misc" || 0u32))`.
    ///
    /// This is a test/regression SRS.  Production deployments must load the
    /// canonical Mina SRS through the connector/API instead.
    pub fn create_reference(depth: usize) -> Result<Self> {
        if depth == 0 || !depth.is_power_of_two() {
            return Err(KimchiError::InvalidDomain);
        }
        let map = SvdwMap::new()?;
        let mut g = Vec::with_capacity(depth);
        for i in 0..depth {
            let mut hasher = Blake2b::new_512();
            hasher.update(&(i as u32).to_be_bytes());
            let digest = hasher.finalize();
            g.push(map.point_from_bytes(&digest)?);
        }
        let mut hasher = Blake2b::new_512();
        hasher.update(b"srs_misc");
        hasher.update(&0u32.to_be_bytes());
        let digest = hasher.finalize();
        let h = map.point_from_bytes(&digest)?;
        Ok(Self { g, h })
    }
}

/// The SvdW06 map used by o1-labs' `groupmap` crate for Vesta.
///
/// Vesta is `y² = x³ + 5` over `Fq`; the first valid `u` in the reference
/// construction is `u = 1`, `f(u) = 6`.
#[derive(Clone, Copy, Debug)]
pub struct SvdwMap {
    u: Fq,
    fu: Fq,
    sqrt_neg_three_u_squared_minus_u_over_2: Fq,
    sqrt_neg_three_u_squared: Fq,
    inv_three_u_squared: Fq,
}

impl SvdwMap {
    /// Build the map parameters.
    pub fn new() -> Result<Self> {
        let one = Fq::one();
        let two = Fq::from_u64(2);
        let three = Fq::from_u64(3);
        let u = one;
        let fu = curve_eqn(u);
        if fu.is_zero() {
            return Err(KimchiError::InvalidValue);
        }
        let three_u_squared = u.square().mul(&three);
        let inv_three_u_squared = three_u_squared
            .inverse()
            .map_err(|_| KimchiError::NotInvertible)?;
        let sqrt_neg_three_u_squared = three_u_squared
            .neg()
            .sqrt()
            .map_err(|_| KimchiError::InvalidValue)?;
        let two_inv = two.inverse().map_err(|_| KimchiError::NotInvertible)?;
        let sqrt_neg_three_u_squared_minus_u_over_2 =
            sqrt_neg_three_u_squared.sub(&u).mul(&two_inv);
        Ok(Self {
            u,
            fu,
            sqrt_neg_three_u_squared_minus_u_over_2,
            sqrt_neg_three_u_squared,
            inv_three_u_squared,
        })
    }

    /// Map a field element to a curve point via the reference `to_group`.
    pub fn to_group(&self, t: Fq) -> Result<VestaPoint> {
        let t2 = t.square();
        let mut alpha_inv = t2.add(&self.fu);
        alpha_inv = alpha_inv.mul(&t2);
        let alpha = alpha_inv
            .inverse()
            .unwrap_or_else(|_| Fq::zero());
        let xs = self.potential_xs(t2, alpha);
        for x in xs.iter() {
            let fx = curve_eqn(*x);
            if let Some(y) = reference_sqrt(&fx) {
                return VestaPoint::from_affine_le(&x.to_le_bytes(), &y.to_le_bytes())
                    .map_err(|_| KimchiError::InvalidPoint);
            }
        }
        Err(KimchiError::InvalidPoint)
    }

    /// Map 64 bytes of hash output to a point, matching the reference
    /// `point_of_random_bytes` (31 little-endian bytes are interpreted as a
    /// base-field element).
    pub fn point_from_bytes(&self, bytes: &[u8; 64]) -> Result<VestaPoint> {
        // The reference packs the 248 hash bits LSB-first and then feeds them
        // to `BigInt::from_bits_be`, i.e. the 248-bit string is reversed.
        let mut field_bytes = [0u8; 32];
        for position in 0..248usize {
            let source = 247 - position;
            let bit = (bytes[source / 8] >> (source % 8)) & 1;
            field_bytes[position / 8] |= bit << (position % 8);
        }
        let t = Fq::from_le_bytes_checked(&field_bytes)
            .map_err(|_| KimchiError::InvalidEncoding)?;
        self.to_group(t)
    }

    fn potential_xs(&self, t2: Fq, alpha: Fq) -> [Fq; 3] {
        let mut temp = t2.square();
        temp = temp.mul(&alpha);
        temp = temp.mul(&self.sqrt_neg_three_u_squared);
        let x1 = self.sqrt_neg_three_u_squared_minus_u_over_2.sub(&temp);
        let x2 = self.u.neg().sub(&x1);
        let t2_plus_fu = t2.add(&self.fu);
        let mut t3 = t2_plus_fu.square();
        t3 = t3.mul(&alpha).mul(&t2_plus_fu);
        t3 = t3.mul(&self.inv_three_u_squared);
        let x3 = self.u.sub(&t3);
        [x1, x2, x3]
    }
}

fn curve_eqn(x: Fq) -> Fq {
    let mut res = x.square();
    res = res.mul(&x);
    res.add(&Fq::from_u64(5))
}

/// o1-labs/arkworks Tonelli–Shanks, including its exact root choice.
fn reference_sqrt(value: &Fq) -> Option<Fq> {
    if value.is_zero() {
        return Some(Fq::zero());
    }
    if value.legendre() != 1 {
        return None;
    }
    // exponent = (Q - 1) / 2 with Q = (p - 1) / 2^32.
    let mut exponent = <Fq as FieldOps>::ODD_PART_BE;
    let mut borrow = 1u16;
    for byte in exponent.iter_mut().rev() {
        let v = *byte as u16;
        if v >= borrow {
            *byte = (v - borrow) as u8;
            borrow = 0;
        } else {
            *byte = (v + 256 - borrow) as u8;
            borrow = 1;
        }
    }
    let mut carry = 0u8;
    for byte in exponent.iter_mut() {
        let v = *byte;
        *byte = (v >> 1) | (carry << 7);
        carry = v & 1;
    }
    let one = Fq::one();
    let mut z = <Fq as FieldOps>::root_of_unity().ok()?;
    let w = value.pow_be(&exponent);
    let mut x = w.mul(value);
    let mut b = x.mul(&w);
    let mut v = 32u32;
    while !b.equals(&one) {
        let mut k = 0u32;
        let mut b2k = b;
        while !b2k.equals(&one) {
            b2k = b2k.square();
            k += 1;
            if k > 32 {
                return None;
            }
        }
        if k == 32 {
            return None;
        }
        let j = v - k;
        let mut wj = z;
        for _ in 1..j {
            wj = wj.square();
        }
        z = wj.square();
        b = b.mul(&z);
        x = x.mul(&wj);
        v = k;
    }
    if x.square().equals(value) {
        Some(x)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Fiat–Shamir sponges
// ---------------------------------------------------------------------------

/// The 128-bit Mina scalar challenge, mapped through the Vesta endomorphism.
fn challenge_from_limbs(limbs: [u64; 2]) -> bu_curves::curve::vesta::Scalar {
    let lambda = super::constants::vesta_endo_scalar();
    let mut a = <bu_curves::curve::vesta::Scalar as FieldOps>::from_u64(2);
    let mut b = a;
    let one = <bu_curves::curve::vesta::Scalar as FieldOps>::one();
    let neg_one = one.neg();
    for i in (0..64u32).rev() {
        a = a.add(&a);
        b = b.add(&b);
        let low = bit(limbs, 2 * i as usize);
        let sign = if low == 0 { neg_one } else { one };
        if bit(limbs, 2 * i as usize + 1) == 0 {
            b = b.add(&sign);
        } else {
            a = a.add(&sign);
        }
    }
    a.mul(&lambda).add(&b)
}

fn bit(limbs: [u64; 2], index: usize) -> u64 {
    if index < 64 {
        (limbs[0] >> index) & 1
    } else if index < 128 {
        (limbs[1] >> (index - 64)) & 1
    } else {
        0
    }
}

fn field_limbs(value: &Fq) -> [u64; 2] {
    let bytes = value.to_le_bytes();
    let mut out = [0u64; 2];
    for (dst, chunk) in out.iter_mut().zip(bytes.chunks(8)) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        *dst = u64::from_le_bytes(b);
    }
    out
}

fn fp_from_fq(value: &Fq) -> Fp {
    <Fp as FieldOps>::from_bytes_le(&value.to_le_bytes()).unwrap_or_else(|_| Fp::zero())
}

fn fq_from_fp(value: &Fp) -> Fq {
    <Fq as FieldOps>::from_bytes_le(&<Fp as FieldOps>::to_bytes_le(value))
        .unwrap_or_else(|_| Fq::zero())
}

fn fp_to_scalar(value: &Fp) -> bu_curves::curve::vesta::Scalar {
    let bytes = <Fp as FieldOps>::to_bytes_le(value);
    bu_curves::curve::vesta::Scalar::from_bytes_le(&bytes)
        .unwrap_or_else(|_| bu_curves::curve::vesta::Scalar::zero())
}

/// Fq sponge used for commitments and the first Fiat–Shamir phase.
#[derive(Clone)]
pub struct FqSponge {
    sponge: crate::mina_poseidon::Sponge<Fq>,
}

impl FqSponge {
    /// Fresh sponge over the Vesta base field.
    pub fn new() -> Self {
        Self {
            sponge: crate::mina_poseidon::Sponge::new(&crate::mina_poseidon::Fq::new()),
        }
    }

    /// Absorb affine points (`(0, 0)` for the identity, matching o1-labs).
    pub fn absorb_g(&mut self, points: &[VestaPoint]) {
        for point in points {
            if point.is_identity() {
                self.sponge.absorb(&Fq::zero());
                self.sponge.absorb(&Fq::zero());
            } else if let Ok((x, y)) = point.to_affine_coords() {
                self.sponge.absorb(&x);
                self.sponge.absorb(&y);
            }
        }
    }

    /// Absorb base-field elements.
    pub fn absorb_fq(&mut self, values: &[Fq]) {
        for value in values {
            self.sponge.absorb(value);
        }
    }

    /// Absorb scalar-field elements (Fp fits canonically in Fq).
    pub fn absorb_fr(&mut self, values: &[Fp]) {
        for value in values {
            self.sponge.absorb(&fq_from_fp(value));
        }
    }

    /// Squeeze the low 128 bits of one base-field element and map them to Fp.
    pub fn challenge(&mut self) -> Fp {
        self.challenge_limbs().0
    }

    /// Squeeze the low 128 bits of one base-field element and return both the
    /// mapped Fp challenge and the raw 128-bit limbs (the `Limb_vector` the
    /// reference stores in the wire statement).
    pub fn challenge_limbs(&mut self) -> (Fp, [u64; 2]) {
        let value = self.sponge.squeeze();
        let limbs = field_limbs(&value);
        let scalar = challenge_from_limbs(limbs);
        let fp = <Fp as FieldOps>::from_bytes_le(
            &<bu_curves::curve::vesta::Scalar as FieldOps>::to_bytes_le(&scalar),
        )
        .unwrap_or_else(|_| Fp::zero());
        (fp, limbs)
    }

    /// Squeeze one base-field element (used for the IPA `U` base).
    pub fn challenge_fq(&mut self) -> Fq {
        self.sponge.squeeze()
    }

    /// Digest the sponge into a scalar (zero when the base-field value is out
    /// of range, matching o1-labs).
    pub fn digest(&self) -> Fp {
        let mut copy = self.clone();
        let value = copy.sponge.squeeze();
        fp_from_fq(&value)
    }
}

/// Fr sponge over Fp, used after the Fq transcript commits the evaluations.
#[derive(Clone)]
pub struct FrSponge {
    sponge: crate::mina_poseidon::Sponge<Fp>,
}

impl FrSponge {
    /// Fresh sponge over the scalar field.
    pub fn new() -> Self {
        Self {
            sponge: crate::mina_poseidon::Sponge::new(&crate::mina_poseidon::Fp::new()),
        }
    }

    /// Absorb one scalar.
    pub fn absorb(&mut self, value: &Fp) {
        self.sponge.absorb(value);
    }

    /// Absorb several scalars.
    pub fn absorb_multiple(&mut self, values: &[Fp]) {
        for value in values {
            self.sponge.absorb(value);
        }
    }

    /// Squeeze a 128-bit scalar challenge mapped through the endomorphism.
    pub fn challenge(&mut self) -> Fp {
        let bytes = self.sponge.squeeze().to_le_bytes();
        let mut lo = [0u8; 8];
        let mut hi = [0u8; 8];
        lo.copy_from_slice(&bytes[..8]);
        hi.copy_from_slice(&bytes[8..16]);
        let scalar = challenge_from_limbs([
            u64::from_le_bytes(lo),
            u64::from_le_bytes(hi),
        ]);
        <Fp as FieldOps>::from_bytes_le(
            &<bu_curves::curve::vesta::Scalar as FieldOps>::to_bytes_le(&scalar),
        )
        .unwrap_or_else(|_| Fp::zero())
    }

    /// Squeeze the digest scalar.
    pub fn digest(&self) -> Fp {
        let mut copy = self.clone();
        copy.sponge.squeeze()
    }
}

// ---------------------------------------------------------------------------
// Kimchi IPA over Vesta
// ---------------------------------------------------------------------------

/// A single-opening IPA proof in Mina's Kimchi shape.
#[derive(Clone, Debug)]
pub struct IpaOpening {
    /// One `(L, R)` pair per folding round.
    pub lr: Vec<(VestaPoint, VestaPoint)>,
    /// Blinded final commitment.
    pub delta: VestaPoint,
    /// Schnorr response for the folded polynomial.
    pub z1: Fp,
    /// Schnorr response for the folded blinder.
    pub z2: Fp,
    /// Final folded generator.
    pub sg: VestaPoint,
}

impl VestaSrs {
    /// Commit to a polynomial in coefficient form with the given blinder.
    pub fn commit(&self, coeffs: &[Fp], blinder: &Fp) -> Result<VestaPoint> {
        if coeffs.len() > self.g.len() {
            return Err(KimchiError::InvalidDegree);
        }
        let scalars: Vec<bu_curves::curve::vesta::Scalar> = coeffs.iter().map(fp_to_scalar).collect();
        let main = vesta::pippenger_msm(&self.g[..coeffs.len()], &scalars);
        let blind = self.h.mul_vartime(&fp_to_scalar(blinder));
        Ok(main.add_vartime(&blind))
    }
}

/// Shift a scalar into the range expected by the recursive IPA encoding.
pub fn shift_scalar(value: &Fp) -> Fp {
    // Vesta's scalar field (Fp) is smaller than its base field (Fq).
    let two_pow = Fp::from_u64(2).pow_u64(255);
    let two = Fp::from_u64(2);
    let inv_two = two.inverse().unwrap_or_else(|_| Fp::zero());
    value
        .sub(&two_pow.add(&Fp::one()))
        .mul(&inv_two)
}

/// Evaluate the Halo challenge polynomial `b(X)` at `x`.
pub fn b_poly(chals: &[Fp], x: &Fp) -> Fp {
    let mut pow_twos = Vec::with_capacity(chals.len());
    let mut current = *x;
    for _ in 0..chals.len() {
        pow_twos.push(current);
        current = current.square();
    }
    let mut acc = Fp::one();
    for (i, challenge) in chals.iter().enumerate() {
        let term = challenge.mul(&pow_twos[chals.len() - 1 - i]);
        acc = acc.mul(&Fp::one().add(&term));
    }
    acc
}

/// Coefficients of the challenge polynomial `b(X)`.
pub fn b_poly_coefficients(chals: &[Fp]) -> Vec<Fp> {
    let rounds = chals.len();
    let s_length = 1usize << rounds;
    let mut s = vec![Fp::one(); s_length];
    let mut k: usize = 0;
    let mut pow: usize = 1;
    for i in 1..s_length {
        if i == pow {
            k += 1;
            pow <<= 1;
        }
        s[i] = s[i - (pow >> 1)].mul(&chals[rounds - 1 - (k - 1)]);
    }
    s
}

/// Verify one aggregated IPA opening.
#[allow(clippy::too_many_arguments)]
pub fn verify_opening(
    srs: &VestaSrs,
    group_map: &SvdwMap,
    opening: &IpaOpening,
    combined_commitment: &VestaPoint,
    combined_inner_product: &Fp,
    zeta: &Fp,
    zeta_omega: &Fp,
    evalscale: &Fp,
    sponge: &mut FqSponge,
) -> Result<bool> {
    let rounds = srs.g.len().trailing_zeros() as usize;
    if opening.lr.len() != rounds {
        return Err(KimchiError::InvalidLength);
    }
    sponge.absorb_fr(&[shift_scalar(combined_inner_product)]);
    let u_base_t = sponge.challenge_fq();
    let u_base = group_map.to_group(u_base_t)?;
    let mut chals = Vec::with_capacity(rounds);
    let mut chal_invs = Vec::with_capacity(rounds);
    for (left, right) in opening.lr.iter() {
        sponge.absorb_g(&[*left, *right]);
        let u = sponge.challenge();
        let inv = u.inverse().map_err(|_| KimchiError::NotInvertible)?;
        chals.push(u);
        chal_invs.push(inv);
    }
    sponge.absorb_g(&[opening.delta]);
    let c = sponge.challenge();

    let b0 = b_poly(&chals, zeta).add(&evalscale.mul(&b_poly(&chals, zeta_omega)));
    let s = b_poly_coefficients(&chals);

    // sg must equal <s, g>.
    let s_scalars: Vec<bu_curves::curve::vesta::Scalar> = s.iter().map(fp_to_scalar).collect();
    let expected_sg = vesta_msm_prefix(srs, &s_scalars);
    if expected_sg != opening.sg {
        return Ok(false);
    }

    let mut q = combined_commitment
        .add_vartime(&u_base.mul_vartime(&fp_to_scalar(combined_inner_product)));
    for ((left, right), (u_inv, u)) in opening
        .lr
        .iter()
        .zip(chal_invs.iter().zip(chals.iter()))
    {
        q = q
            .add_vartime(&left.mul_vartime(&fp_to_scalar(u_inv)))
            .add_vartime(&right.mul_vartime(&fp_to_scalar(u)));
    }

    let lhs = q
        .mul_vartime(&fp_to_scalar(&c))
        .add_vartime(&opening.delta);
    let rhs = opening
        .sg
        .add_vartime(&u_base.mul_vartime(&fp_to_scalar(&b0)))
        .mul_vartime(&fp_to_scalar(&opening.z1))
        .add_vartime(&srs.h.mul_vartime(&fp_to_scalar(&opening.z2)));
    Ok(lhs == rhs)
}

fn vesta_msm_prefix(
    srs: &VestaSrs,
    scalars: &[bu_curves::curve::vesta::Scalar],
) -> VestaPoint {
    let n = core::cmp::min(srs.g.len(), scalars.len());
    vesta::pippenger_msm(&srs.g[..n], &scalars[..n])
}
