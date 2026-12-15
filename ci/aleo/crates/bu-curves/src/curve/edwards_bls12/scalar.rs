















use bu_core::ct::ct_eq;
use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::Scalar as ScalarTrait;





const MODULUS: [u64; 4] = [
    0xb95aee9ac33fd9ff,
    0x5293a3afc43c8afe,
    0x982d1347970dec00,
    0x04aad957a68b2955,
];
const MODULUS_R2: [u64; 4] = [
    0x375699cd6a55d45e,
    0xf639c3f57a73da73,
    0xca06049ccd027a21,
    0x047ada1eef02d841,
];
const MOD0INV: u64 = 0x860efbdd70e3da01;



#[derive(Clone, Copy, Debug)]
pub struct Scalar {
    n: [u64; 4],
}

#[inline]
fn mac(a: u64, b: u64, c: u64, acc: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) * (c as u128) + (acc as u128);
    (t as u64, (t >> 64) as u64)
}

fn mont_mul_n(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u64;
        for j in 0..4 {
            let (lo, hi) = mac(t[i + j], a[i], b[j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        t[i + 4] = carry;
    }
    for i in 0..4 {
        let m_i = t[i].wrapping_mul(MOD0INV);
        let mut carry = 0u64;
        for j in 0..4 {
            let (lo, hi) = mac(t[i + j], m_i, MODULUS[j], carry);
            t[i + j] = lo;
            carry = hi;
        }

        for tk in t.iter_mut().skip(i + 4) {
            let (lo, hi) = tk.overflowing_add(carry);
            *tk = lo;
            carry = u64::from(hi);
        }
    }
    let r = [t[4], t[5], t[6], t[7]];
    sub_branchless(&r, &MODULUS)
}


fn ge_mask(a: &[u64; 4], b: &[u64; 4]) -> u64 {
    let mut borrow: u64 = 0;
    for i in 0..4 {
        let sv = a[i] as u128;
        let pv = b[i] as u128 + borrow as u128;
        borrow = (sv < pv) as u64;
    }
    borrow ^ 1
}


fn sub_branchless(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = u64::from(b1 | b2);
    }


    let ge = ge_mask(a, b);
    let m = ge.wrapping_neg();
    [0, 1, 2, 3].map(|i| (r[i] & m) | (a[i] & !m))
}

fn sub_limbs(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut borrow = 0u64;
    let mut n = [0u64; 4];
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        n[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    n
}

fn add_limbs(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut carry = 0u64;
    let mut n = [0u64; 4];
    for i in 0..4 {
        let t = a[i] as u128 + b[i] as u128 + carry as u128;
        n[i] = t as u64;
        carry = (t >> 64) as u64;
    }
    n
}

impl Scalar {
    pub const fn zero() -> Self {
        Self { n: [0; 4] }
    }
    /// Best-effort erasure of this value's Montgomery limbs. Copies of this
    /// value retain their own limbs.
    #[inline(never)]
    pub fn zeroize(&mut self) {
        for limb in &mut self.n {
            *limb = 0;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(&mut self.n);
    }

    pub fn one() -> Self {
        Self {
            n: mont_mul_n(&[1, 0, 0, 0], &MODULUS_R2),
        }
    }
    pub fn from_u64(v: u64) -> Self {
        Self {
            n: mont_mul_n(&[v, 0, 0, 0], &MODULUS_R2),
        }
    }

    pub fn from_bytes_be(bytes: &[u8; 32]) -> CurveResult<Self> {
        let mut n = [0u64; 4];
        for (i, ni) in n.iter_mut().enumerate() {
            let o = 24 - i * 8;
            *ni = u64::from_be_bytes(bytes[o..o + 8].try_into().unwrap());
        }
        if ge_mask(&n, &MODULUS) == 1 {
            return Err(CurveError::InvalidScalar);
        }
        Ok(Self {
            n: mont_mul_n(&n, &MODULUS_R2),
        })
    }

    pub fn to_bytes_be(&self, out: &mut [u8; 32]) {
        let n = mont_mul_n(&self.n, &[1, 0, 0, 0]);
        for (i, &ni) in n.iter().enumerate() {
            let o = 24 - i * 8;
            out[o..o + 8].copy_from_slice(&ni.to_be_bytes());
        }
    }




    pub fn to_mont_limbs(&self) -> [u64; 4] {
        self.n
    }





    pub const fn from_mont_limbs(n: [u64; 4]) -> Self {
        Self { n }
    }

    pub fn add(&self, o: &Self) -> Self {

        let n = add_limbs(&self.n, &o.n);
        Self {
            n: sub_branchless(&n, &MODULUS),
        }
    }
    pub fn neg(&self) -> Self {


        let sub = sub_limbs(&MODULUS, &self.n);
        let is_z = (self.n.iter().fold(0u64, |a, &x| a | x) == 0) as u8;
        let c = core::hint::black_box(is_z) & 1;
        let m = (c as u64).wrapping_neg();
        let mut out = [0u64; 4];
        for i in 0..4 {
            out[i] = (self.n[i] & m) | (sub[i] & !m);
        }
        Self { n: out }
    }
    pub fn mul(&self, o: &Self) -> Self {
        Self {
            n: mont_mul_n(&self.n, &o.n),
        }
    }
    pub fn sub(&self, o: &Self) -> Self {
        self.add(&o.neg())
    }
    pub fn square(&self) -> Self {
        self.mul(self)
    }
    pub fn is_zero(&self) -> bool {
        self.n.iter().fold(0u64, |a, &x| a | x) == 0
    }
    pub fn ct_eq(&self, o: &Self) -> u8 {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        self.to_bytes_be(&mut a);
        o.to_bytes_be(&mut b);
        ct_eq(&a, &b)
    }
    pub fn invert(&self) -> CurveResult<Self> {
        if self.is_zero() {
            return Err(CurveError::NotInvertible);
        }

        let mut e = MODULUS;

        let (lo, borrow) = e[0].overflowing_sub(2);
        e[0] = lo;
        let mut b = borrow as u64;
        for limb in e.iter_mut().skip(1) {
            let (lo, borrow) = limb.overflowing_sub(b);
            *limb = lo;
            b = borrow as u64;
        }
        Ok(self.pow_le(&e))
    }

    pub fn pow_le(&self, exp: &[u64; 4]) -> Self {

        let mut base = *self;
        let mut r = Self::one();
        for limb in exp.iter() {
            for i in 0..64 {
                let sq = base.square();
                let mulled = r.mul(&base);
                let bit_set = ((limb >> i) & 1) as u8;
                let c = core::hint::black_box(bit_set) & 1;
                let m = (c as u64).wrapping_neg();
                let mut n = [0u64; 4];
                for ((ni, &mi), &ri) in n.iter_mut().zip(mulled.n.iter()).zip(r.n.iter()) {
                    *ni = (mi & m) | (ri & !m);
                }
                r = Self { n };
                base = sq;
            }
        }
        r
    }
    pub fn pow_u64(&self, mut e: u64) -> Self {


        let mut base = *self;
        let mut r = Self::one();
        for _ in 0..64 {
            let sq = base.square();
            let mulled = r.mul(&base);
            let bit_set = (e & 1) as u8;
            let c = core::hint::black_box(bit_set) & 1;
            let m = (c as u64).wrapping_neg();
            let mut n = [0u64; 4];
            for ((ni, &mi), &ri) in n.iter_mut().zip(mulled.n.iter()).zip(r.n.iter()) {
                *ni = (mi & m) | (ri & !m);
            }
            r = Self { n };
            base = sq;
            e >>= 1;
        }
        r
    }




}

impl ScalarTrait for Scalar {
    const BYTES: usize = 32;
    fn zero() -> Self {
        Self::zero()
    }
    fn one() -> Self {
        Self::one()
    }
    fn add(&self, rhs: &Self) -> Self {
        Scalar::add(self, rhs)
    }
    fn mul(&self, rhs: &Self) -> Self {
        Scalar::mul(self, rhs)
    }
    fn neg(&self) -> Self {
        Scalar::neg(self)
    }
    fn from_bytes(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(bytes);
        Scalar::from_bytes_be(&b)
    }
    fn to_bytes(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        let mut b = [0u8; 32];
        self.to_bytes_be(&mut b);
        out.copy_from_slice(&b);
        Ok(())
    }
    fn ct_eq(&self, other: &Self) -> u8 {
        Scalar::ct_eq(self, other)
    }
    fn is_zero(&self) -> bool {
        Scalar::is_zero(self)
    }
}
