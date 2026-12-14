//! Field constants and the field-operations trait for the Pasta cycle.
//!
//! Roots of unity, beta values and endomorphism scalars are
//! generated programmatically from the field moduli (verified
//! entry-by-entry against execution dumps; see K4 report), not
//! embedded as tables.

use bu_curves::curve::pallas::{self, Fe as PallasFe, Scalar as PallasScalar};
use bu_curves::curve::vesta::{self, Fe as VestaFe, Scalar as VestaScalar};
use crate::kimchi::{KimchiError, Result};

/// The Pallas base field (circuit field for native Kimchi proofs).
pub type Fp = PallasFe;
/// The Vesta base field (wrap field).
pub type Fq = VestaFe;

fn limbs_of_be(bytes: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for i in 0..4 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
        out[3 - i] = u64::from_be_bytes(b);
    }
    out
}

fn sub_one(mut limbs: [u64; 4]) -> [u64; 4] {
    let mut borrow = 1u64;
    for limb in limbs.iter_mut() {
        let (next, b) = limb.overflowing_sub(borrow);
        *limb = next;
        borrow = u64::from(b);
        if borrow == 0 {
            break;
        }
    }
    limbs
}

fn sub_small(mut limbs: [u64; 4], k: u64) -> [u64; 4] {
    let mut borrow = k as u128;
    for limb in limbs.iter_mut() {
        let cur = *limb as u128;
        if cur >= borrow {
            *limb = (cur - borrow) as u64;
            borrow = 0;
        } else {
            *limb = ((1u128 << 64) + cur - borrow) as u64;
            borrow = 1;
        }
        if borrow == 0 {
            break;
        }
    }
    limbs
}

fn shr_limbs(limbs: [u64; 4], shift: u32) -> [u64; 4] {
    let words = (shift / 64) as usize;
    let bits = shift % 64;
    let mut out = [0u64; 4];
    for i in 0..4 {
        let src = i + words;
        if src >= 4 {
            continue;
        }
        out[i] = limbs[src] >> bits;
        if bits != 0 && src + 1 < 4 {
            out[i] |= limbs[src + 1] << (64 - bits);
        }
    }
    out
}

fn div3_limbs(mut limbs: [u64; 4]) -> [u64; 4] {
    let mut rem = 0u128;
    for i in (0..4).rev() {
        let cur = (rem << 64) | limbs[i] as u128;
        limbs[i] = (cur / 3) as u64;
        rem = cur % 3;
    }
    debug_assert_eq!(rem, 0);
    limbs
}

/// Field operations for the Pasta fields and their scalar fields.
pub trait FieldOps: Sized + Copy {
    /// Field modulus, big-endian bytes.
    const MODULUS_BE: [u8; 32];
    /// Odd part of `modulus - 1`, big-endian bytes.
    const ODD_PART_BE: [u8; 32];
    /// Additive identity.
    fn zero() -> Self;
    /// Multiplicative identity.
    fn one() -> Self;
    /// Embed a `u64`.
    fn from_u64(value: u64) -> Self;
    /// Addition.
    fn add(&self, rhs: &Self) -> Self;
    /// Subtraction.
    fn sub(&self, rhs: &Self) -> Self;
    /// Multiplication.
    fn mul(&self, rhs: &Self) -> Self;
    /// Negation.
    fn neg(&self) -> Self;
    /// Squaring.
    fn square(&self) -> Self {
        self.mul(self)
    }
    /// Multiplicative inverse; error on zero.
    fn invert(&self) -> Result<Self>;
    /// Multiplicative inverse (alias used by scalar consumers).
    fn inverse(&self) -> Result<Self> {
        self.invert()
    }
    /// `self^e` for a `u32` exponent.
    fn pow_u32(&self, e: u32) -> Self {
        self.pow_u64(u64::from(e))
    }
    /// Whether this is zero.
    fn is_zero(&self) -> bool;
    /// Equality.
    fn equals(&self, rhs: &Self) -> bool {
        self.sub(rhs).is_zero()
    }
    /// `self^e` for a `u64` exponent.
    fn pow_u64(&self, mut e: u64) -> Self {
        let mut acc = Self::one();
        let mut base = *self;
        while e > 0 {
            if e & 1 == 1 {
                acc = acc.mul(&base);
            }
            base = base.square();
            e >>= 1;
        }
        acc
    }
    /// Square root; error when no root exists (Tonelli-Shanks).
    fn sqrt(&self) -> Result<Self> {
        if self.is_zero() {
            return Ok(Self::zero());
        }
        let modulus = limbs_of_be(&Self::MODULUS_BE);
        let minus_one = sub_one(modulus);
        let legendre_exp = shr_limbs(minus_one, 1);
        let legendre = Self::pow_limbs(*self, &legendre_exp);
        if !legendre.equals(&Self::one()) {
            return Err(KimchiError::InvalidValue);
        }
        let mut s = 0u32;
        while s < 256 {
            let bit = (minus_one[(s / 64) as usize] >> (s % 64)) & 1;
            if bit == 1 {
                break;
            }
            s += 1;
        }
        let q = shr_limbs(minus_one, s);
        if s == 1 {
            return Err(KimchiError::InvalidValue);
        }
        let mut z = Self::from_u64(2);
        loop {
            let lz = Self::pow_limbs(z, &legendre_exp);
            if !lz.equals(&Self::one()) {
                break;
            }
            z = z.add(&Self::one());
        }
        let mut m = s;
        let mut c = Self::pow_limbs(z, &q);
        let q_plus_one_half = {
            let mut e = q;
            let mut carry = 1u64;
            for limb in e.iter_mut() {
                let (next, b) = limb.overflowing_add(carry);
                *limb = next;
                carry = u64::from(b);
            }
            shr_limbs(e, 1)
        };
        let mut r = Self::pow_limbs(*self, &q_plus_one_half);
        let mut tt = Self::pow_limbs(*self, &q);
        while !tt.equals(&Self::one()) {
            let mut i = 1u32;
            let mut t2 = tt.square();
            while !t2.equals(&Self::one()) {
                t2 = t2.square();
                i += 1;
            }
            let mut b = c;
            for _ in 0..(m - i - 1) {
                b = b.square();
            }
            m = i;
            c = b.square();
            tt = tt.mul(&c);
            r = r.mul(&b);
        }
        Ok(r)
    }
    /// Little-endian bytes.
    fn to_bytes_le(&self) -> [u8; 32];
    /// Canonical little-endian decode; error when non-canonical.
    fn from_bytes_le(bytes: &[u8; 32]) -> Result<Self>;

    /// `base^exponent` for a 256-bit exponent supplied as limbs.
    fn pow_limbs(base: Self, exponent: &[u64; 4]) -> Self {
        let mut acc = Self::one();
        let mut started = false;
        for i in (0..256).rev() {
            if started {
                acc = acc.square();
            }
            let bit = (exponent[i / 64] >> (i % 64)) & 1;
            if bit == 1 {
                acc = if started { acc.mul(&base) } else { base };
                started = true;
            }
        }
        if started {
            acc
        } else {
            Self::one()
        }
    }

    /// `self^exponent` for a big-endian 256-bit exponent.
    fn pow_be(&self, exponent: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            limbs[i] = u64::from_be_bytes(exponent[24 - 8 * i..32 - 8 * i].try_into().unwrap());
        }
        Self::pow_limbs(*self, &limbs)
    }

    /// Primitive `2^log`-th root of unity: `5^((modulus-1)/2^log)`.
    fn domain_root(log: u32) -> Result<Self> {
        if log > 32 {
            return Err(KimchiError::InvalidDomain);
        }
        let exp = shr_limbs(sub_one(limbs_of_be(&Self::MODULUS_BE)), log);
        Ok(Self::pow_limbs(Self::from_u64(5), &exp))
    }

    /// Odd-order coset generator: `5^((modulus-1)/2^32)`.
    fn coset_generator() -> Self {
        let exp = shr_limbs(sub_one(limbs_of_be(&Self::MODULUS_BE)), 32);
        Self::pow_limbs(Self::from_u64(5), &exp)
    }

    /// Primitive `2^32`-th root of unity.
    fn root_of_unity() -> Result<Self> {
        Self::domain_root(32)
    }
}

const ODD_P: [u8; 32] = [0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 34, 70, 152, 252, 9, 76, 249, 27, 153, 45, 48, 237];
const ODD_Q: [u8; 32] = [0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 34, 70, 152, 252, 9, 148, 168, 221, 140, 70, 235, 33];

macro_rules! impl_field_ops {
    ($ty:ty, $modulus:expr, $odd:expr) => {
        impl FieldOps for $ty {
            const MODULUS_BE: [u8; 32] = $modulus;
            const ODD_PART_BE: [u8; 32] = $odd;
            fn zero() -> Self {
                <$ty>::zero()
            }
            fn one() -> Self {
                <$ty>::one()
            }
            fn from_u64(value: u64) -> Self {
                <$ty>::from_u64(value)
            }
            fn add(&self, rhs: &Self) -> Self {
                <$ty>::add(self, rhs)
            }
            fn sub(&self, rhs: &Self) -> Self {
                <$ty>::sub(self, rhs)
            }
            fn mul(&self, rhs: &Self) -> Self {
                <$ty>::mul(self, rhs)
            }
            fn neg(&self) -> Self {
                <$ty>::neg(self)
            }
            fn square(&self) -> Self {
                <$ty>::square(self)
            }
            fn invert(&self) -> Result<Self> {
                <$ty>::invert(self).map_err(|_| KimchiError::InvalidValue)
            }
            fn is_zero(&self) -> bool {
                <$ty>::is_zero(self)
            }
            fn pow_u64(&self, e: u64) -> Self {
                <$ty>::pow_u64(self, e)
            }
            fn sqrt(&self) -> Result<Self> {
                <$ty>::sqrt(self).map_err(|_| KimchiError::InvalidValue)
            }
            fn to_bytes_le(&self) -> [u8; 32] {
                self.to_le_bytes()
            }
            fn from_bytes_le(bytes: &[u8; 32]) -> Result<Self> {
                <$ty>::from_le_array(bytes).map_err(|_| KimchiError::InvalidValue)
            }
        }
    };
}

impl_field_ops!(PallasFe, pallas::P_BE, ODD_P);
impl_field_ops!(VestaFe, vesta::P_BE, ODD_Q);

macro_rules! impl_scalar_field_ops {
    ($ty:ty, $modulus:expr, $odd:expr) => {
        impl FieldOps for $ty {
            const MODULUS_BE: [u8; 32] = $modulus;
            const ODD_PART_BE: [u8; 32] = $odd;
            fn zero() -> Self {
                <$ty>::zero()
            }
            fn one() -> Self {
                <$ty>::one()
            }
            fn from_u64(value: u64) -> Self {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&value.to_le_bytes());
                <$ty>::from_bytes_le(&bytes).expect("small scalar")
            }
            fn add(&self, rhs: &Self) -> Self {
                <$ty>::add(self, rhs)
            }
            fn sub(&self, rhs: &Self) -> Self {
                self.add(&rhs.neg())
            }
            fn mul(&self, rhs: &Self) -> Self {
                <$ty>::mul(self, rhs)
            }
            fn neg(&self) -> Self {
                <$ty>::neg(self)
            }
            fn square(&self) -> Self {
                self.mul(self)
            }
            fn invert(&self) -> Result<Self> {
                if self.is_zero() {
                    return Err(KimchiError::InvalidValue);
                }
                let exp = sub_small(limbs_of_be(&Self::MODULUS_BE), 2);
                Ok(Self::pow_limbs(*self, &exp))
            }
            fn is_zero(&self) -> bool {
                <$ty>::is_zero(self)
            }
            fn pow_u64(&self, e: u64) -> Self {
                let mut acc = Self::one();
                let mut base = *self;
                let mut e = e;
                while e > 0 {
                    if e & 1 == 1 {
                        acc = acc.mul(&base);
                    }
                    base = base.mul(&base);
                    e >>= 1;
                }
                acc
            }
            fn to_bytes_le(&self) -> [u8; 32] {
                let mut out = [0u8; 32];
                self.to_bytes_le(&mut out);
                out
            }
            fn from_bytes_le(bytes: &[u8; 32]) -> Result<Self> {
                <$ty>::from_bytes_le(bytes).map_err(|_| KimchiError::InvalidValue)
            }
        }
    };
}

impl_scalar_field_ops!(PallasScalar, vesta::P_BE, ODD_Q);
impl_scalar_field_ops!(VestaScalar, pallas::P_BE, ODD_P);

/// Primitive cube root of unity for a Pasta field: `2^((modulus-1)/3)`.
pub trait Beta: FieldOps {
    /// The primitive cube root of unity.
    fn beta() -> Self {
        let exp = div3_limbs(sub_one(limbs_of_be(&Self::MODULUS_BE)));
        Self::pow_limbs(Self::from_u64(2), &exp)
    }
}

impl Beta for PallasFe {}
impl Beta for VestaFe {}

/// Primitive cube root of unity in `Fp`.
pub fn fp_beta() -> Fp {
    <Fp as Beta>::beta()
}

/// Primitive cube root of unity in `Fq`.
pub fn fq_beta() -> Fq {
    <Fq as Beta>::beta()
}

/// Endomorphism scalar for the Pallas scalar field: `7^((q-1)/3) mod q`,
/// where `q` is the `Fq` modulus.
pub fn endo_scalar() -> PallasScalar {
    let exp = div3_limbs(sub_one(limbs_of_be(&<VestaFe as FieldOps>::MODULUS_BE)));
    <PallasScalar as FieldOps>::pow_limbs(<PallasScalar as FieldOps>::from_u64(7), &exp)
}

/// Endomorphism scalar for the Vesta scalar field: `7^((p-1)/3) mod p`,
/// where `p` is the `Fp` modulus.
pub fn vesta_endo_scalar() -> VestaScalar {
    let exp = div3_limbs(sub_one(limbs_of_be(&<PallasFe as FieldOps>::MODULUS_BE)));
    <VestaScalar as FieldOps>::pow_limbs(<VestaScalar as FieldOps>::from_u64(7), &exp)
}
