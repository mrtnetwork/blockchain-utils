//! EdwardsBLS12 twisted Edwards curve (Aleo, feature `aleo`).
//!
//! Base field = BLS12-377 scalar field `Fr` (253 bits).
//! Curve: `a x² + y² = 1 + d x² y²` with `a = −1`, `d = 3021`, cofactor 4.
//! The prime subgroup has order
//! `n = 0x04aad957a68b2955982d1347970dec005293a3afc43c8afeb95aee9ac33fd9ff`
//! (251 bits, [`scalar::Scalar`]). Full extended-coordinate arithmetic
//! with complete addition formulas (Hisil–Wong–Carter–Dawson, `a = −1`,
//! as in the in-crate JubJub template) and constant-time scalar mul.
//!
//! The generator is on the curve and satisfies `n·G = identity`.
//!
//! ## Point encoding
//!
//! The compressed encoding is the 32-byte little-endian canonical `x`.
//! On decode, `y` is recovered as the unique square
//! root such that `(x, y)` lies in the prime-order subgroup (for the
//! identity `x = 0`, the roots are `±1` and the subgroup selects `1`).
//! The identity encodes as 32 zero bytes.
//!
//! The uncompressed encoding is 64 bytes, with little-endian `x` followed
//! by little-endian `y`.
//!
//! Decode (both paths) validates prime-subgroup membership and rejects
//! points outside the prime-order subgroup with `InvalidPoint` (see
//! `prime_subgroup_mask`); compressed decode additionally rejects
//! `x ≥ p` (`InvalidEncoding`) and `x` with no on-curve `y`
//! (`InvalidPoint`), and uncompressed decode validates the curve
//! equation. These are public-input decode checks.

pub mod scalar;

use bu_core::ct::ct_eq_u8;
use crate::curve::bls12_377::Fr;
use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::CurvePoint;

/// EdwardsBLS12 subgroup scalar, re-exported under a curated alias
/// (the type itself is [`scalar::Scalar`]).
pub use scalar::Scalar as EdwardsBls12Scalar;

/// Edwards `d = 3021` in Montgomery form (`3021 · R mod r`).
const D_MONT: [u64; 4] = [
    0xd047ffffffff5e30,
    0xf0a91026ffff57d2,
    0x09013f560d102582,
    0x09fd242ca7be5700,
];

fn fe_d() -> Fr {
    Fr::from_mont_limbs(D_MONT)
}

/// `n − 1` (big-endian), the canonical subgroup order minus one.
/// Used only by the public-input decode subgroup check below.
const N_MINUS_1_BE: [u8; 32] = [
    0x04, 0xaa, 0xd9, 0x57, 0xa6, 0x8b, 0x29, 0x55, 0x98, 0x2d, 0x13, 0x47, 0x97, 0x0d, 0xec, 0x00,
    0x52, 0x93, 0xa3, 0xaf, 0xc4, 0x3c, 0x8a, 0xfe, 0xb9, 0x5a, 0xee, 0x9a, 0xc3, 0x3f, 0xd9, 0xfe,
];

/// Prime-subgroup membership mask computed as `(n−1)·P + P == identity`.
fn prime_subgroup_mask(point: &Extended) -> u8 {
    let n_minus_1 =
        scalar::Scalar::from_bytes_be(&N_MINUS_1_BE).expect("edwards_bls12 n-1 canonical");
    point.mul(&n_minus_1).add(point).ct_is_identity()
}

// ---------------------------------------------------------------------------
// Extended twisted Edwards point (a = −1)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Extended {
    x: Fr,
    y: Fr,
    z: Fr,
    t: Fr,
}

impl Extended {
    fn identity() -> Self {
        Self {
            x: Fr::zero(),
            y: Fr::one(),
            z: Fr::one(),
            t: Fr::zero(),
        }
    }

    fn ct_is_identity(&self) -> u8 {
        self.x.ct_eq(&Fr::zero()) & self.y.ct_eq(&self.z)
    }

    fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        Self {
            x: Fr::ct_select(choice, &a.x, &b.x),
            y: Fr::ct_select(choice, &a.y, &b.y),
            z: Fr::ct_select(choice, &a.z, &b.z),
            t: Fr::ct_select(choice, &a.t, &b.t),
        }
    }

    /// Prime-subgroup generator (big-endian `x`/`y`), with
    /// `z = 1`, `t = x·y`.
    fn generator() -> Self {
        let gx = Fr::from_bytes_be(&[
            0x03, 0x68, 0x24, 0xeb, 0x02, 0x47, 0x50, 0x07, 0x16, 0xb2, 0x94, 0xb8, 0x0d, 0x90, 0x50,
            0x06, 0xe7, 0x60, 0x88, 0x33, 0xa9, 0xdd, 0x83, 0xf3, 0x13, 0x7e, 0x82, 0x84, 0x4b, 0xbe,
            0x49, 0xc5,
        ])
        .expect("edwards_bls12 G.x");
        let gy = Fr::from_bytes_be(&[
            0x11, 0xb1, 0xd8, 0xd5, 0xc1, 0xd8, 0x97, 0xa3, 0x37, 0xc0, 0xa8, 0x1e, 0x81, 0x0a, 0xbc,
            0xe5, 0x7f, 0x67, 0x58, 0xf4, 0xc0, 0x8b, 0xc2, 0x55, 0xd5, 0x0d, 0xce, 0x7d, 0x8b, 0xcd,
            0xa9, 0xd4,
        ])
        .expect("edwards_bls12 G.y");
        Self {
            x: gx,
            y: gy,
            z: Fr::one(),
            t: gx.mul(&gy),
        }
    }

    fn double(&self) -> Self {
        // Hisil–Wong–Carter–Dawson a=-1 (JubJub template formulas):
        // A=X², B=Y², C=2Z², D=−A, E=(X+Y)²−A−B, G=D+B, F=G−C, H=D−B.
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().add(&self.z.square()); // 2 Z²
        let d = a.neg(); // a = -1 → a·X² = -X²
        let e = self.x.add(&self.y).square().sub(&a).sub(&b);
        let g = d.add(&b);
        let f = g.sub(&c);
        let h = d.sub(&b);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    fn add(&self, other: &Self) -> Self {
        // Unified addition in extended coords, a = −1 (HWCD):
        // A=X1X2, B=Y1Y2, C=d T1 T2, D=Z1Z2
        // E=(X1+Y1)(X2+Y2)−A−B, F=D−C, G=D+C, H=B−aA = B+A
        let a = self.x.mul(&other.x);
        let b = self.y.mul(&other.y);
        let c = fe_d().mul(&self.t).mul(&other.t);
        let d = self.z.mul(&other.z);
        let e = self
            .x
            .add(&self.y)
            .mul(&other.x.add(&other.y))
            .sub(&a)
            .sub(&b);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a); // a_curve = −1 → H = B − (−A) = B + A
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// 4-bit fixed-window CT scalar mul (table select via `ct_eq_u8` +
    /// masked coordinate selects), JubJub template schedule: 64 windows
    /// over a fixed 256-bit span (top 5 bits of the 251-bit scalar are
    /// always zero, the schedule is value-independent). Scalar limbs
    /// are Montgomery form, so canonical bits are taken from a single
    /// `to_bytes_be` conversion up front; window indices are public.
    fn mul(&self, scalar: &scalar::Scalar) -> Self {
        let mut scal_be = [0u8; 32];
        scalar.to_bytes_be(&mut scal_be);
        // Bit b (LSB numbering over the canonical value): byte 31 − b/8.
        let bit = |b: usize| -> u8 { (scal_be[31 - b / 8] >> (b % 8)) & 1 };

        let mut table = [Self::identity(); 16];
        table[1] = *self;
        for i in 2..16 {
            if i & 1 == 0 {
                table[i] = table[i / 2].double();
            } else {
                table[i] = table[i - 1].add(self);
            }
        }
        let mut r = Self::identity();
        for w in (0..64).rev() {
            r = r.double().double().double().double();
            let mut bits = 0u8;
            for b in 0..4 {
                bits |= (bit(w * 4 + b) & 1) << b;
            }
            let mut t = Self::identity();
            for (i, ti) in table.iter().enumerate() {
                let eq = ct_eq_u8(bits, i as u8);
                t = Self::ct_select(eq, ti, &t);
            }
            r = r.add(&t);
        }
        r
    }

    #[allow(clippy::wrong_self_convention)] // `to_affine(&self)` keeps the crate-wide point API; renaming would churn audited call sites.
    fn to_affine(&self) -> CurveResult<(Fr, Fr)> {
        let z_inv = self.z.invert()?;
        Ok((self.x.mul(&z_inv), self.y.mul(&z_inv)))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EdwardsBls12Point {
    inner: Extended,
}

impl EdwardsBls12Point {
    /// Prime-subgroup generator (04 §3 coordinates).
    pub fn generator() -> Self {
        Self {
            inner: Extended::generator(),
        }
    }

    /// Construct from affine (`x`, `y`) field elements (already reduced).
    /// Does not check that the point is on the curve (JubJub template);
    /// callers constructing from untrusted coordinates should use
    /// [`CurvePoint::from_bytes`] instead.
    pub fn from_affine_coords(x: Fr, y: Fr) -> Self {
        Self {
            inner: Extended {
                x,
                y,
                z: Fr::one(),
                t: x.mul(&y),
            },
        }
    }

    /// Recovers the prime-subgroup point for an affine x-coordinate.
    /// Both y candidates are checked before an invalid point is reported.
    pub fn from_x_coordinate(x: Fr) -> CurveResult<Self> {
        let one = Fr::one();
        let x2 = x.square();
        let denominator = one.sub(&fe_d().mul(&x2));
        let y2 = one.add(&x2).mul(&denominator.invert_or_zero());
        let (y, square) = y2.sqrt_even();
        let positive = Self::from_affine_coords(x, y);
        let negative = Self::from_affine_coords(x, y.neg());
        let positive_ok = prime_subgroup_mask(&positive.inner);
        let negative_ok = prime_subgroup_mask(&negative.inner);
        let point = Self::ct_select(positive_ok, &positive, &negative);
        let denominator_ok = denominator.ct_eq(&Fr::zero()) ^ 1;
        if (denominator_ok & square & (positive_ok | negative_ok)) == 1 {
            Ok(point)
        } else {
            Err(CurveError::InvalidPoint)
        }
    }

    /// Affine `(x, y)` coordinates.
    pub fn affine_xy(&self) -> CurveResult<(Fr, Fr)> {
        self.inner.to_affine()
    }

    /// Selects `a` for choice 1 and `b` for choice 0 in constant time.
    pub fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        Self { inner: Extended::ct_select(choice, &a.inner, &b.inner) }
    }
}

impl CurvePoint for EdwardsBls12Point {
    type Scalar = scalar::Scalar;
    const COMPRESSED_BYTES: usize = 32;
    const UNCOMPRESSED_BYTES: usize = 64;

    fn identity() -> Self {
        Self {
            inner: Extended::identity(),
        }
    }

    fn ct_is_identity(&self) -> u8 {
        self.inner.ct_is_identity()
    }

    fn double(&self) -> Self {
        Self {
            inner: self.inner.double(),
        }
    }

    fn add(&self, other: &Self) -> Self {
        Self {
            inner: self.inner.add(&other.inner),
        }
    }

    fn neg(&self) -> Self {
        Self {
            inner: self.inner.neg(),
        }
    }

    fn mul(&self, scalar: &Self::Scalar) -> Self {
        Self {
            inner: self.inner.mul(scalar),
        }
    }

    fn from_bytes(bytes: &[u8]) -> CurveResult<Self> {
        // Compressed form is a canonical little-endian x-coordinate.
        if let Ok(encoded) = <&[u8; 32]>::try_from(bytes) {
            let x = Fr::from_bytes_le(encoded).map_err(|_| CurveError::InvalidEncoding)?;
            return Self::from_x_coordinate(x);
        }
        // Uncompressed format: LE x followed by LE y.
        if bytes.len() == 64 {
            let mut x_be = [0u8; 32];
            let mut y_be = [0u8; 32];
            for i in 0..32 {
                x_be[i] = bytes[31 - i];
                y_be[i] = bytes[63 - i];
            }
            let x = Fr::from_bytes_be(&x_be).map_err(|_| CurveError::InvalidEncoding)?;
            let y = Fr::from_bytes_be(&y_be).map_err(|_| CurveError::InvalidEncoding)?;
            // Validate the curve equation (unlike the JubJub template's
            // unchecked uncompressed path): −x² + y² == 1 + d·x²·y².
            let x2 = x.square();
            let y2 = y.square();
            let lhs = y2.sub(&x2);
            let rhs = Fr::one().add(&fe_d().mul(&x2).mul(&y2));
            if lhs.ct_eq(&rhs) == 0 {
                return Err(CurveError::InvalidPoint);
            }
            let p = Extended {
                x,
                y,
                z: Fr::one(),
                t: x.mul(&y),
            };
            if prime_subgroup_mask(&p) == 0 {
                return Err(CurveError::InvalidPoint);
            }
            return Ok(Self { inner: p });
        }
        Err(CurveError::InvalidLength)
    }

    fn to_bytes_compressed(&self, out: &mut [u8]) -> CurveResult<()> {
        // PINNED x-only convention (see module docs): 32-byte LE `x`,
        // no sign bit. The identity (x = 0) encodes as 32 zero bytes.
        if out.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        let (x, _) = self.inner.to_affine()?;
        let mut x_be = [0u8; 32];
        x.to_bytes_be(&mut x_be);
        for i in 0..32 {
            out[i] = x_be[31 - i];
        }
        Ok(())
    }

    fn to_bytes_uncompressed(&self, out: &mut [u8]) -> CurveResult<()> {
        // Uncompressed format: LE x followed by LE y.
        if out.len() != 64 {
            return Err(CurveError::InvalidLength);
        }
        let (x, y) = self.inner.to_affine()?;
        let mut x_be = [0u8; 32];
        let mut y_be = [0u8; 32];
        x.to_bytes_be(&mut x_be);
        y.to_bytes_be(&mut y_be);
        for i in 0..32 {
            out[i] = x_be[31 - i];
            out[32 + i] = y_be[31 - i];
        }
        Ok(())
    }
}

#[cfg(test)]
mod compressed_tests {
    use super::*;

    #[test]
    fn compressed_recovery_preserves_generator_and_identity() {
        let generator = EdwardsBls12Point::generator();
        let generator_encoding = [
            0xc5, 0x49, 0xbe, 0x4b, 0x84, 0x82, 0x7e, 0x13, 0xf3, 0x83, 0xdd, 0xa9, 0x33, 0x88,
            0x60, 0xe7, 0x06, 0x50, 0x90, 0x0d, 0xb8, 0x94, 0xb2, 0x16, 0x07, 0x50, 0x47, 0x02,
            0xeb, 0x24, 0x68, 0x03,
        ];
        let mut encoded = [0; 32];
        generator.to_bytes_compressed(&mut encoded).unwrap();
        assert_eq!(encoded, generator_encoding);

        for (expected, encoded) in [
            (generator, generator_encoding),
            (EdwardsBls12Point::identity(), [0; 32]),
        ] {
            let point = EdwardsBls12Point::from_bytes(&encoded).unwrap();
            let (x, y) = expected.affine_xy().unwrap();
            let (decoded_x, decoded_y) = point.affine_xy().unwrap();
            assert_eq!(decoded_x.ct_eq(&x) & decoded_y.ct_eq(&y), 1);
            let recovered = EdwardsBls12Point::from_x_coordinate(x).unwrap();
            let (recovered_x, recovered_y) = recovered.affine_xy().unwrap();
            assert_eq!(recovered_x.ct_eq(&x) & recovered_y.ct_eq(&y), 1);
        }
    }

    #[test]
    fn compressed_recovery_rejects_invalid_fields_and_points() {
        assert!(matches!(
            EdwardsBls12Point::from_bytes(&[0xff; 32]),
            Err(CurveError::InvalidEncoding)
        ));
        assert!(matches!(
            EdwardsBls12Point::from_bytes(&[0; 31]),
            Err(CurveError::InvalidLength)
        ));

        // x=1 has no curve root. At x=9 both roots lie outside the prime subgroup.
        for invalid in [1, 9] {
            let x = Fr::from_u64(invalid);
            let mut bytes = [0; 32];
            x.to_bytes_le(&mut bytes);
            assert!(matches!(
                EdwardsBls12Point::from_bytes(&bytes),
                Err(CurveError::InvalidPoint)
            ));
            assert!(matches!(
                EdwardsBls12Point::from_x_coordinate(x),
                Err(CurveError::InvalidPoint)
            ));
        }
    }
}
