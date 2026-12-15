//! BLS12-377 scalar field `Fr` (group order), Montgomery form.
//!
//! Modulus `r = 0x12ab655e9a2ca55660b44d1e5c37b00159aa76fed00000010a11800000000001`
//! (253 bits, 4 x u64 little-endian limbs), `R = 2^256`. Arithmetic clones
//! the BN254 `Scalar` CIOS pattern (`src/curve/bn254/mod.rs`) with these
//! parameters. Constant-time posture: add/sub/neg use masked conditional
//! subtraction (no branch on value), `pow_le`/`pow_u64` are fixed-schedule
//! branchless ladders over the public exponent, and `invert` is Fermat
//! `a^(r-2)` with the existing zero-input reject. No vartime methods.

use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::Scalar as ScalarTrait;

// r (LE limbs), R2 = 2^512 mod r, R0INV = -r^-1 mod 2^64.
const R_ORDER: [u64; 4] = [
    0xa11800000000001,
    0x59aa76fed0000001,
    0x60b44d1e5c37b001,
    0x12ab655e9a2ca556,
];
const R2_ORDER: [u64; 4] = [
    0x25d577bab861857b,
    0xcc2c27b58860591f,
    0xa7cc008fe5dc8593,
    0x11fdae7eff1c939,
];
const R0INV: u64 = 0xa117fffffffffff; // -r^{-1} mod 2^64

/// BLS12-377 scalar field element, stored in Montgomery form (`value * R mod r`).
#[derive(Clone, Copy, Debug)]
pub struct Fr {
    n: [u64; 4],
}

#[inline]
fn mac(a: u64, b: u64, c: u64, acc: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) * (c as u128) + (acc as u128);
    (t as u64, (t >> 64) as u64)
}

fn mont_mul_r(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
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
        let m_i = t[i].wrapping_mul(R0INV);
        let mut carry = 0u64;
        for j in 0..4 {
            let (lo, hi) = mac(t[i + j], m_i, R_ORDER[j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        // Fixed drain over public index range.
        for tk in t.iter_mut().skip(i + 4) {
            let (lo, hi) = tk.overflowing_add(carry);
            *tk = lo;
            carry = u64::from(hi);
        }
    }
    let r = [t[4], t[5], t[6], t[7]];
    sub_branchless(&r, &R_ORDER)
}

/// Branchless `a >= b ? 1 : 0` (flag accumulation, no early exit).
fn ge_mask(a: &[u64; 4], b: &[u64; 4]) -> u64 {
    let mut borrow: u64 = 0;
    for i in 0..4 {
        let sv = a[i] as u128;
        let pv = b[i] as u128 + borrow as u128;
        borrow = (sv < pv) as u64;
    }
    borrow ^ 1
}

/// Branchless select: `a - b` if `a >= b` else `a` (straight-line sbb + mask).
fn sub_branchless(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    // borrow==0 means a>=b (no underflow) → take r; else keep a.
    // ge_mask is the canonical flag; combine without branching.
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

/// Returns the limb sum and carry-out for the conditional reduction.
fn add_limbs(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut carry = 0u64;
    let mut n = [0u64; 4];
    for i in 0..4 {
        let t = a[i] as u128 + b[i] as u128 + carry as u128;
        n[i] = t as u64;
        carry = (t >> 64) as u64;
    }
    (n, carry)
}

impl Fr {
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
            n: mont_mul_r(&[1, 0, 0, 0], &R2_ORDER),
        }
    }
    pub fn from_u64(v: u64) -> Self {
        Self {
            n: mont_mul_r(&[v, 0, 0, 0], &R2_ORDER),
        }
    }

    pub fn from_bytes_be(bytes: &[u8; 32]) -> CurveResult<Self> {
        let mut n = [0u64; 4];
        for (i, ni) in n.iter_mut().enumerate() {
            let o = 24 - i * 8;
            *ni = u64::from_be_bytes(bytes[o..o + 8].try_into().unwrap());
        }
        if ge_mask(&n, &R_ORDER) == 1 {
            return Err(CurveError::InvalidScalar);
        }
        Ok(Self {
            n: mont_mul_r(&n, &R2_ORDER),
        })
    }

    pub fn to_bytes_be(&self, out: &mut [u8; 32]) {
        let n = mont_mul_r(&self.n, &[1, 0, 0, 0]);
        for (i, &ni) in n.iter().enumerate() {
            let o = 24 - i * 8;
            out[o..o + 8].copy_from_slice(&ni.to_be_bytes());
        }
    }

    /// Canonical little-endian decoding uses
    /// the official snarkVM `Fr` wire form (`write_le`); rejects
    /// non-canonical values `>= r` exactly like [`Fr::from_bytes_be`].
    pub fn from_bytes_le(bytes: &[u8; 32]) -> CurveResult<Self> {
        let mut n = [0u64; 4];
        for (i, ni) in n.iter_mut().enumerate() {
            let o = i * 8;
            *ni = u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap());
        }
        if ge_mask(&n, &R_ORDER) == 1 {
            return Err(CurveError::InvalidScalar);
        }
        Ok(Self {
            n: mont_mul_r(&n, &R2_ORDER),
        })
    }

    /// Canonical little-endian encoding uses
    /// the official snarkVM `Fr` wire form (`write_le`); the exact
    /// byte-reverse of [`Fr::to_bytes_be`].
    pub fn to_bytes_le(&self, out: &mut [u8; 32]) {
        let n = mont_mul_r(&self.n, &[1, 0, 0, 0]);
        for (i, &ni) in n.iter().enumerate() {
            let o = i * 8;
            out[o..o + 8].copy_from_slice(&ni.to_le_bytes());
        }
    }

    /// Raw Montgomery limbs, for `@generated` constant tables only
    /// (consumed by [`Fr::from_mont_limbs`]). Additive API; the CT
    /// field ops are untouched.
    pub fn to_mont_limbs(&self) -> [u64; 4] {
        self.n
    }

    /// Assemble from raw Montgomery limbs produced by
    /// [`Fr::to_mont_limbs`]. No reduction or validation is performed:
    /// the caller guarantees canonical Montgomery form (generated
    /// constants). Additive API.
    pub const fn from_mont_limbs(n: [u64; 4]) -> Self {
        Self { n }
    }

    /// Selects `a` for choice 1 and `b` for choice 0 in constant time.
    pub fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        let choice = core::hint::black_box(choice) & 1;
        let mask = u64::from(choice).wrapping_neg();
        Self { n: core::array::from_fn(|i| (a.n[i] & mask) | (b.n[i] & !mask)) }
    }

    /// Constant-time addition. One add pass over the
    /// fixed 4 limbs, one subtract-`r` pass whose final borrow
    /// (with the add carry-out) forms the select mask, then a
    /// masked select — replacing the former `add_limbs` +
    /// `sub_branchless` (sub pass + separate `ge_mask` compare
    /// pass + select). Limb-identical for every canonical input.
    /// CT argument: loop counts are type-fixed (4), no early exit,
    /// no branch or secret-dependent indexing; value-dependent
    /// carry/borrow bits flow only into a wrapping-negation mask
    /// and bitwise selects. On canonical reps `a, b < r < 2^253`,
    /// so `a + b < 2^254` and the carry-out is always 0; it is kept
    /// in the flag (`carry | !borrow`, subtract iff the true sum
    /// is `>= r`).
    pub fn add(&self, o: &Self) -> Self {
        let (s, carry) = add_limbs(&self.n, &o.n);
        let mut d = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = s[i].overflowing_sub(R_ORDER[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            d[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        let ge = carry | (borrow ^ 1);
        let m = ge.wrapping_neg();
        let mut n = [0u64; 4];
        for i in 0..4 {
            n[i] = (d[i] & m) | (s[i] & !m);
        }
        Self { n }
    }
    pub fn neg(&self) -> Self {
        // Always compute R-self, select self only when zero (no early return).
        let sub = sub_limbs(&R_ORDER, &self.n);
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
            n: mont_mul_r(&self.n, &o.n),
        }
    }
    /// Constant-time subtraction.
    /// One subtract pass `a - b`, one conditional-add-`r` pass, and
    /// a masked select by the final borrow — the same branchless
    /// structure as [`Fr::add`]; limb-identical to the former
    /// `add(neg)` form for every canonical input. CT
    /// argument: fixed 4-limb loops, no early exit, no branch or
    /// secret-dependent indexing; the borrow bit selects via a
    /// wrapping-negation mask and bitwise selects only. (If
    /// `a >= b` the borrow is 0 and the select keeps `a - b`; else
    /// `(a - b mod 2^256) + r mod 2^256 = r - (b - a)`, in `[0, r)`.)
    pub fn sub(&self, o: &Self) -> Self {
        let mut d = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = self.n[i].overflowing_sub(o.n[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            d[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        let mut e = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            let t = d[i] as u128 + R_ORDER[i] as u128 + carry as u128;
            e[i] = t as u64;
            carry = (t >> 64) as u64;
        }
        let m = borrow.wrapping_neg();
        let mut n = [0u64; 4];
        for i in 0..4 {
            n[i] = (e[i] & m) | (d[i] & !m);
        }
        Self { n }
    }
    pub fn square(&self) -> Self {
        self.mul(self)
    }
    pub fn is_zero(&self) -> bool {
        self.n.iter().fold(0u64, |a, &x| a | x) == 0
    }
    /// Constant-time equality uses a fixed four-limb
    /// xor-fold into one accumulator, then a branchless sign-bit
    /// fold to `1` iff the accumulator is zero. CT argument: the
    /// loop bound is type-fixed (4), every limb is always examined
    /// (no early exit), and there is no branch or secret-dependent
    /// indexing — only xor/or arithmetic and one shift/xor.
    /// Semantics: canonical Montgomery representation (`< r`; every
    /// constructor/op reduces mod `r`, and `from_mont_limbs`
    /// documents canonical input) is bijective, so limb equality
    /// is field equality — identical results to the former
    /// decode-and-compare on every value the invariant admits.
    pub fn ct_eq(&self, o: &Self) -> u8 {
        let mut d = 0u64;
        for i in 0..4 {
            d |= self.n[i] ^ o.n[i];
        }
        (((d | d.wrapping_neg()) >> 63) as u8) ^ 1
    }
    pub fn invert(&self) -> CurveResult<Self> {
        if self.is_zero() {
            return Err(CurveError::NotInvertible);
        }
        Ok(self.invert_or_zero())
    }

    /// Inverts the element on a fixed schedule and maps zero to zero.
    pub fn invert_or_zero(&self) -> Self {
        // Fermat: a^{r-2}
        let mut e = R_ORDER;
        // subtract 2
        let (lo, borrow) = e[0].overflowing_sub(2);
        e[0] = lo;
        let mut b = borrow as u64;
        for limb in e.iter_mut().skip(1) {
            let (lo, borrow) = limb.overflowing_sub(b);
            *limb = lo;
            b = borrow as u64;
        }
        self.pow_le(&e)
    }
    /// Returns the even square root and a validity bit using fixed-schedule Tonelli–Shanks.
    /// The validity bit is one for squares, including zero. Callers use the root
    /// only when that bit is set.
    pub fn sqrt_even(&self) -> (Self, u8) {
        const TS_S: u32 = 47;
        const TS_EXP_Q: [u64; 4] = [
            0xedfda00000021423,
            0x9a3cb86f6002b354,
            0xcabd34594aacc168,
            0x0000000000002556,
        ];
        const TS_EXP_Q1H: [u64; 4] = [
            0x76fed00000010a12,
            0x4d1e5c37b00159aa,
            0x655e9a2ca55660b4,
            0x00000000000012ab,
        ];
        const TS_C0_BE: [u8; 32] = [
            0x0f, 0x4f, 0x58, 0xd6, 0xb3, 0x38, 0xdb, 0x36, 0x48, 0x0b, 0x0d, 0xa0, 0x8d, 0x4f,
            0xf3, 0x9b, 0xe5, 0xc1, 0xf1, 0xb8, 0x40, 0x59, 0xd4, 0xcd, 0x72, 0x68, 0x69, 0xaa,
            0xa6, 0x23, 0x87, 0x5c,
        ];

        let one = Self::one();
        let mut root = self.pow_le(&TS_EXP_Q1H);
        let mut t = self.pow_le(&TS_EXP_Q);
        let mut c = Self::from_bytes_be(&TS_C0_BE).expect("canonical root of unity");

        // At level k, `c` has order 2^(k+1). For nonzero squares, multiplying
        // by `c²` conditionally lowers the order of `t` below 2^k and the
        // update to `root` preserves `root² = input * t`.
        for level in (1..TS_S).rev() {
            let mut probe = t;
            for _ in 1..level {
                probe = probe.square();
            }
            let update = probe.ct_eq(&one) ^ 1;
            root = Self::ct_select(update, &root.mul(&c), &root);
            c = c.square();
            t = Self::ct_select(update, &t.mul(&c), &t);
        }

        let valid = root.square().ct_eq(self);
        let mut bytes = [0; 32];
        root.to_bytes_le(&mut bytes);
        (Self::ct_select(bytes[0] & 1, &root.neg(), &root), valid)
    }

    /// Branchless exponentiation; `exp` limbs are little-endian.
    pub fn pow_le(&self, exp: &[u64; 4]) -> Self {
        // Branchless ladder (public exponent, secret base).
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
        // Branchless fixed 64-iteration ladder (e is usually public, but keep
        // CT so a secret exponent never leaks via mul-skip).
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

impl ScalarTrait for Fr {
    const BYTES: usize = 32;
    fn zero() -> Self {
        Self::zero()
    }
    fn one() -> Self {
        Self::one()
    }
    fn add(&self, rhs: &Self) -> Self {
        Fr::add(self, rhs)
    }
    fn mul(&self, rhs: &Self) -> Self {
        Fr::mul(self, rhs)
    }
    fn neg(&self) -> Self {
        Fr::neg(self)
    }
    fn from_bytes(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(bytes);
        Fr::from_bytes_be(&b)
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
        Fr::ct_eq(self, other)
    }
    fn is_zero(&self) -> bool {
        Fr::is_zero(self)
    }
}
