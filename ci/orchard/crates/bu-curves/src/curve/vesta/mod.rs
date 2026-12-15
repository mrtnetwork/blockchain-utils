//! Vesta curve (Pasta pair with Pallas).
//!
//! Short Weierstrass: y² = x³ + 5 over Fp where p = Pallas group order.
//! Full Jacobian arithmetic, constant-time scalar multiplication.

use bu_core::ct::{ct_eq, ct_select_u8};
use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::{CurvePoint, FieldElement, Scalar as ScalarTrait};

/// Vesta base field = Pallas group order (big-endian).
pub const P_BE: [u8; 32] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x94, 0xa8, 0xdd, 0x8c, 0x46, 0xeb, 0x21, 0x00, 0x00, 0x00, 0x01,
];

/// Vesta group order = Pallas base field.
pub const N_BE: [u8; 32] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x4c, 0xf9, 0x1b, 0x99, 0x2d, 0x30, 0xed, 0x00, 0x00, 0x00, 0x01,
];

fn p_limbs() -> [u64; 4] {
    [
        0x8c46_eb21_0000_0001,
        0x2246_98fc_0994_a8dd,
        0x0000_0000_0000_0000,
        0x4000_0000_0000_0000,
    ]
}

/// `(p - 1) >> 32`: the odd part of the multiplicative group (2-adicity 32).
fn odd_part() -> [u64; 4] {
    let p = p_limbs();
    let l0 = p[0].wrapping_sub(1);
    [
        (l0 >> 32) | (p[1] << 32),
        (p[1] >> 32) | (p[2] << 32),
        (p[2] >> 32) | (p[3] << 32),
        p[3] >> 32,
    ]
}


fn r256_p() -> [u64; 4] {
    [
        0x5b2b_3e9c_ffff_fffd,
        0x992c_350b_e342_0567,
        0xffff_ffff_ffff_ffff,
        0x3fff_ffff_ffff_ffff,
    ]
}

const P_INV: u64 = 0x8c46_eb20_ffff_ffff;

fn r2_p() -> [u64; 4] {
    [
        0xfc96_78ff_0000_000f,
        0x67bb_433d_891a_16e3,
        0x7fae_2310_04cc_f590,
        0x096d_41af_7ccf_daa9,
    ]
}

fn n_limbs() -> [u64; 4] {
    [
        0x992d_30ed_0000_0001,
        0x2246_98fc_094c_f91b,
        0x0000_0000_0000_0000,
        0x4000_0000_0000_0000,
    ]
}

fn r256_n() -> [u64; 4] {
    [
        0x3478_6d38_ffff_fffd,
        0x992c_350b_e419_14ad,
        0xffff_ffff_ffff_ffff,
        0x3fff_ffff_ffff_ffff,
    ]
}

#[derive(Clone, Copy, Debug)]
pub struct Fe {
    pub(crate) n: [u64; 4],
}

impl Fe {
    pub const fn zero() -> Self {
        Self { n: [0; 4] }
    }
    /// Construct from Montgomery limbs (no reduction). For const tables only.
    pub const fn from_raw_mont(n: [u64; 4]) -> Self {
        Self { n }
    }
    /// Raw Montgomery limbs (for const emission).
    pub const fn to_raw_mont(self) -> [u64; 4] {
        self.n
    }
    pub fn one() -> Self {
        Self { n: r256_p() }
    }

    fn cmp_p(&self) -> i8 {
        let p = p_limbs();
        for i in (0..4).rev() {
            if self.n[i] < p[i] {
                return -1;
            }
            if self.n[i] > p[i] {
                return 1;
            }
        }
        0
    }
    /// Branchless `self >= p ? 1 : 0` (flag accumulation, no early exit).
    /// Mirrors Pallas `ge_p`; used by the constant-time [`Fe::add`].
    fn ge_p(&self) -> u8 {
        let p = p_limbs();
        let mut gt = 0u8;
        let mut eq = 1u8;
        for i in (0..4).rev() {
            gt |= eq & u8::from(self.n[i] > p[i]);
            eq &= u8::from(self.n[i] == p[i]);
        }
        gt | eq
    }
    fn sub_p(&self) -> Self {
        let p = p_limbs();
        let mut borrow = 0u64;
        let mut n = [0u64; 4];
        for i in 0..4 {
            let (d1, b1) = self.n[i].overflowing_sub(p[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            n[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        Self { n }
    }
    fn reduce(&self) -> Self {
        // Branchless CT: mirrors Pallas (ge_p + ct_select). The old
        // `if cmp_p >= 0` branched on secret limbs.
        let need = self.ge_p();
        Fe::ct_select(need, &self.sub_p(), self)
    }
    fn sub_mod(&self, m: &[u64; 4]) -> Self {
        let mut borrow = 0u64;
        let mut n = [0u64; 4];
        for i in 0..4 {
            let (d1, b1) = self.n[i].overflowing_sub(m[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            n[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        Self { n }
    }
    /// Branchless `self >= m ? 1 : 0` for secret paths (mirrors `ge_p`).
    fn ge_mod_ct(&self, m: &[u64; 4]) -> u8 {
        let mut gt = 0u8;
        let mut eq = 1u8;
        for i in (0..4).rev() {
            gt |= eq & u8::from(self.n[i] > m[i]);
            eq &= u8::from(self.n[i] == m[i]);
        }
        gt | eq
    }
    pub fn from_bytes_be(bytes: &[u8; 32]) -> CurveResult<Self> {
        let mut n = [0u64; 4];
        for (i, ni) in n.iter_mut().enumerate() {
            let o = 24 - i * 8;
            *ni = u64::from_be_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
                bytes[o + 4],
                bytes[o + 5],
                bytes[o + 6],
                bytes[o + 7],
            ]);
        }
        let fe = Self { n };
        if fe.cmp_p() >= 0 {
            return Err(CurveError::InvalidEncoding);
        }
        Ok(Self::mont_mul_raw(&fe.n, &r2_p()))
    }
    pub fn to_bytes_be(&self, out: &mut [u8; 32]) {
        let r = Self::mont_mul_raw(&self.n, &[1, 0, 0, 0]).reduce();
        for i in 0..4 {
            let o = 24 - i * 8;
            out[o..o + 8].copy_from_slice(&r.n[i].to_be_bytes());
        }
    }

    // ---- Orchard LE conveniences (fallible, no panics) ----

    /// Canonical LE decode with range check.
    pub fn from_le_array(bytes: &[u8; 32]) -> CurveResult<Self> {
        let mut be = [0u8; 32];
        for i in 0..32 {
            be[i] = bytes[31 - i];
        }
        Self::from_bytes_be(&be)
    }

    /// Canonical LE decode from a slice.
    pub fn from_le_bytes_checked(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(bytes);
        Self::from_le_array(&b)
    }

    /// Build from raw LE limbs with range check.
    pub fn from_le_limbs(limbs: &[u64; 4]) -> CurveResult<Self> {
        let mut be = [0u8; 32];
        for i in 0..4 {
            be[i * 8..(i + 1) * 8].copy_from_slice(&limbs[3 - i].to_be_bytes());
        }
        Self::from_bytes_be(&be)
    }

    /// Wrapping 64-byte LE decode: reduce mod m into Montgomery form.
    pub fn from_le_bytes64_wrapping(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 64 {
            return Err(CurveError::InvalidLength);
        }
        let mut limbs = [0u64; 8];
        for (i, li) in limbs.iter_mut().enumerate() {
            let o = i * 8;
            *li = u64::from_le_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
                bytes[o + 4],
                bytes[o + 5],
                bytes[o + 6],
                bytes[o + 7],
            ]);
        }
        let c = reduce_512_via_r(&limbs, &r256_p(), &p_limbs());
        Ok(Self::mont_mul_raw(&c.n, &r2_p()))
    }

    /// Small integer (always `< m`).
    pub fn from_u64(v: u64) -> Self {
        Self::mont_mul_raw(&[v, 0, 0, 0], &r2_p())
    }

    /// Canonical LE encoding.
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let r = Self::mont_mul_raw(&self.n, &[1, 0, 0, 0]).reduce();
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&r.n[i].to_le_bytes());
        }
        out
    }

    /// Canonical LE bits (bit `i` = coefficient of `2^i`).
    pub fn to_bits_le(&self, out: &mut [bool; 256]) {
        let le = self.to_le_bytes();
        for i in 0..32 {
            for j in 0..8 {
                out[i * 8 + j] = ((le[i] >> j) & 1) == 1;
            }
        }
    }

    /// Low 32 bits of the canonical value.
    pub fn get_lower_32(&self) -> u32 {
        let le = self.to_le_bytes();
        u32::from_le_bytes([le[0], le[1], le[2], le[3]])
    }

    /// Binary power by `u64` exponent.
    /// Variable-time in the exponent (see Pallas `pow_u64` docs).
    /// Public exponents only; never on secrets.
    pub fn pow_u64(&self, mut e: u64) -> Self {
        let mut acc = Self::one();
        let mut b = *self;
        while e > 0 {
            if (e & 1) == 1 {
                acc = acc.mul(&b);
            }
            b = b.square();
            e >>= 1;
        }
        acc
    }

    /// Double via add.
    pub fn double(&self) -> Self {
        self.add(self)
    }

    /// Debug hex: BE `0x`-prefixed canonical encoding.
    pub fn to_debug_string(&self) -> alloc::string::String {
        let mut be = [0u8; 32];
        self.to_bytes_be(&mut be);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = alloc::string::String::from("0x");
        for b in be.iter() {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 15) as usize] as char);
        }
        s
    }

    /// Selects `a` when the low bit of `choice` is one and `b` otherwise.
    pub fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        // Keep the completed mask opaque to avoid folding the limb selection
        // into a choice between operand addresses.
        let mask = core::hint::black_box(u64::from(choice & 1).wrapping_neg());
        let mut n = [0u64; 4];
        for ((ni, ai), bi) in n.iter_mut().zip(a.n.iter()).zip(b.n.iter()) {
            *ni = (*ai & mask) | (*bi & !mask);
        }
        Self { n }
    }
    pub fn add(&self, other: &Self) -> Self {
        let mut carry = 0u64;
        let mut n = [0u64; 4];
        for ((ni, si), oi) in n.iter_mut().zip(self.n.iter()).zip(other.n.iter()) {
            let t = *si as u128 + *oi as u128 + carry as u128;
            *ni = t as u64;
            carry = (t >> 64) as u64;
        }
        // Branchless conditional subtract (was `if carry || cmp_p`; the
        // branch direction leaked secret limb values). Mirrors Pallas.
        let mut r = Self { n };
        let need = (carry != 0) as u8 | r.ge_p();
        r = Fe::ct_select(need, &r.sub_p(), &r);
        r.reduce()
    }
    pub fn neg(&self) -> Self {
        let p = p_limbs();
        let mut borrow = 0u64;
        let mut n = [0u64; 4];
        for i in 0..4 {
            let (d1, b1) = p[i].overflowing_sub(self.n[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            n[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        let raw = Self { n };
        Fe::ct_select(self.is_zero() as u8, &Fe::zero(), &raw)
    }
    pub fn sub(&self, other: &Self) -> Self {
        // Direct branchless subtraction: borrow, then add the modulus back
        // under a mask (one pass instead of add + neg + a second reduction).
        let p = p_limbs();
        let mut borrow = 0u64;
        let mut n = [0u64; 4];
        for i in 0..4 {
            let (d1, b1) = self.n[i].overflowing_sub(other.n[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            n[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        let mask = borrow.wrapping_neg();
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let t = n[i] as u128 + ((p[i] & mask) as u128) + carry;
            out[i] = t as u64;
            carry = t >> 64;
        }
        Self { n: out }
    }
    pub fn mul(&self, other: &Self) -> Self {
        Self::mont_mul_raw(&self.n, &other.n)
    }

    /// Variable-time addition: same value as [`add`](Self::add), single
    /// conditional subtract (canonical inputs only: `a + b < 2p < 2^256`
    /// since Vesta order < 2^255, so carry is impossible). Batching paths
    /// only; [`add`](Self::add) is unchanged.
    #[inline]
    pub fn add_vartime(&self, other: &Self) -> Self {
        let mut carry = 0u64;
        let mut n = [0u64; 4];
        for ((ni, si), oi) in n.iter_mut().zip(self.n.iter()).zip(other.n.iter()) {
            let t = *si as u128 + *oi as u128 + carry as u128;
            *ni = t as u64;
            carry = (t >> 64) as u64;
        }
        let mut r = Self { n };
        if carry != 0 || r.cmp_p() >= 0 {
            r = r.sub_p();
        }
        r
    }

    /// Variable-time subtraction (canonical inputs only). See [`add_vartime`](Self::add_vartime).
    #[inline]
    pub fn sub_vartime(&self, other: &Self) -> Self {
        self.add_vartime(&other.neg())
    }

    /// Variable-time Montgomery multiplication: same value as [`mul`](Self::mul).
    /// Straight-line schoolbook + SOS reduction: 32 `mac` chains fully
    /// unrolled, single sbb-chain final subtract. Canonical inputs,
    /// canonical output. Batching paths only; [`mul`](Self::mul) is unchanged.
    #[inline(always)]
    pub fn mul_vartime(&self, other: &Self) -> Self {
        #[inline(always)]
        fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
            let ret = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
            (ret as u64, (ret >> 64) as u64)
        }
        #[inline(always)]
        fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
            let ret = (a as u128) + (b as u128) + (carry as u128);
            (ret as u64, (ret >> 64) as u64)
        }
        #[inline(always)]
        fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
            let ret = (a as u128).wrapping_sub((b as u128) + ((borrow >> 63) as u128));
            (ret as u64, (ret >> 64) as u64)
        }
        let a = self.n;
        let b = other.n;
        let p = p_limbs();
        let (r0, carry) = mac(0, a[0], b[0], 0);
        let (r1, carry) = mac(0, a[0], b[1], carry);
        let (r2, carry) = mac(0, a[0], b[2], carry);
        let (r3, r4) = mac(0, a[0], b[3], carry);
        let (r1, carry) = mac(r1, a[1], b[0], 0);
        let (r2, carry) = mac(r2, a[1], b[1], carry);
        let (r3, carry) = mac(r3, a[1], b[2], carry);
        let (r4, r5) = mac(r4, a[1], b[3], carry);
        let (r2, carry) = mac(r2, a[2], b[0], 0);
        let (r3, carry) = mac(r3, a[2], b[1], carry);
        let (r4, carry) = mac(r4, a[2], b[2], carry);
        let (r5, r6) = mac(r5, a[2], b[3], carry);
        let (r3, carry) = mac(r3, a[3], b[0], 0);
        let (r4, carry) = mac(r4, a[3], b[1], carry);
        let (r5, carry) = mac(r5, a[3], b[2], carry);
        let (r6, r7) = mac(r6, a[3], b[3], carry);
        let k = r0.wrapping_mul(P_INV);
        let (_, carry) = mac(r0, k, p[0], 0);
        let (r1, carry) = mac(r1, k, p[1], carry);
        let (r2, carry) = mac(r2, k, p[2], carry);
        let (r3, carry) = mac(r3, k, p[3], carry);
        let (r4, carry2) = adc(r4, 0, carry);
        let k = r1.wrapping_mul(P_INV);
        let (_, carry) = mac(r1, k, p[0], 0);
        let (r2, carry) = mac(r2, k, p[1], carry);
        let (r3, carry) = mac(r3, k, p[2], carry);
        let (r4, carry) = mac(r4, k, p[3], carry);
        let (r5, carry2) = adc(r5, carry2, carry);
        let k = r2.wrapping_mul(P_INV);
        let (_, carry) = mac(r2, k, p[0], 0);
        let (r3, carry) = mac(r3, k, p[1], carry);
        let (r4, carry) = mac(r4, k, p[2], carry);
        let (r5, carry) = mac(r5, k, p[3], carry);
        let (r6, carry2) = adc(r6, carry2, carry);
        let k = r3.wrapping_mul(P_INV);
        let (_, carry) = mac(r3, k, p[0], 0);
        let (r4, carry) = mac(r4, k, p[1], carry);
        let (r5, carry) = mac(r5, k, p[2], carry);
        let (r6, carry) = mac(r6, k, p[3], carry);
        let (r7, _) = adc(r7, carry2, carry);
        let (d0, b) = sbb(r4, p[0], 0);
        let (d1, b) = sbb(r5, p[1], b);
        let (d2, b) = sbb(r6, p[2], b);
        let (d3, b) = sbb(r7, p[3], b);
        let (d0, c) = adc(d0, p[0] & b, 0);
        let (d1, c) = adc(d1, p[1] & b, c);
        let (d2, c) = adc(d2, p[2] & b, c);
        let (d3, _) = adc(d3, p[3] & b, c);
        Self {
            n: [d0, d1, d2, d3],
        }
    }

    #[inline]
    fn mont_mul_raw(a: &[u64; 4], b: &[u64; 4]) -> Self {
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let z = t[i + j] as u128 + (a[i] as u128) * (b[j] as u128) + carry;
                t[i + j] = z as u64;
                carry = z >> 64;
            }
            let z = t[i + 4] as u128 + carry;
            t[i + 4] = z as u64;
            // Fixed drain over public index range (no `while c != 0`).
            let mut c = z >> 64;
            for tk in t.iter_mut().skip(i + 5) {
                let z = *tk as u128 + c;
                *tk = z as u64;
                c = z >> 64;
            }
        }
        // REDC (Montgomery reduction), shared with squaring.
        Self::mont_reduce(&mut t)
    }

    /// Montgomery REDC over `t` followed by the masked final subtract.
    #[inline]
    fn mont_reduce(t: &mut [u64; 8]) -> Self {
        let p = p_limbs();
        for i in 0..4 {
            let m = t[i].wrapping_mul(P_INV);
            let mut carry = 0u128;
            for j in 0..4 {
                let z = t[i + j] as u128 + (m as u128) * (p[j] as u128) + carry;
                t[i + j] = z as u64;
                carry = z >> 64;
            }
            for tk in t.iter_mut().skip(i + 4) {
                let z = *tk as u128 + carry;
                *tk = z as u64;
                carry = z >> 64;
            }
        }
        let r = Self {
            n: [t[4], t[5], t[6], t[7]],
        };
        // Branchless final subtract (was `if cmp_p >= 0` on secrets).
        let need = r.ge_p();
        Fe::ct_select(need, &r.sub_p(), &r)
    }

    pub fn square(&self) -> Self {
        self.mul(self)
    }
    pub fn invert(&self) -> CurveResult<Self> {
        if self.is_zero() {
            return Err(CurveError::NotInvertible);
        }
        // Fixed addition chain for the public exponent p - 2:
        //   p - 2 = (odd - 1) * 2^32 + (2^32 - 1),  odd = (p - 1) / 2^32.
        // Branches are on public modulus bits only, never on `self`.
        // x = self^(2^32 - 1), built from a^(2^k - 1) by k squarings + 1 mul.
        let mut x = *self;
        for k in [1usize, 2, 4, 8, 16] {
            let mut acc = x;
            for _ in 0..k {
                acc = acc.square();
            }
            x = acc.mul(&x);
        }
        // y = self^(odd - 1) by left-to-right square-and-multiply.
        let mut e = odd_part();
        e[0] &= !1u64;
        let mut y = Self::one();
        for bit in (0..224).rev() {
            y = y.square();
            if (e[bit / 64] >> (bit % 64)) & 1 == 1 {
                y = y.mul(self);
            }
        }
        // self^(p-2) = y^(2^32) * x.
        for _ in 0..32 {
            y = y.square();
        }
        Ok(y.mul(&x))
    }


    /// Variable-time square: same value as [`square`](Self::square).
    /// Canonical-input contract, prover/batch paths only.
    pub fn square_vartime(&self) -> Self {
        self.mul_vartime(self)
    }
    pub fn is_zero(&self) -> bool {
        self.reduce().n.iter().fold(0u64, |a, &x| a | x) == 0
    }
}

/// Reduce 8×u64 product via R = 2^256 mod modulus.
/// Handles carry from low+high*R fully (no dropped overflow).
fn reduce_512_via_r(limbs: &[u64; 8], _r: &[u64; 4], modulus: &[u64; 4]) -> Fe {
    // result = (...((0 * 2^64 + limbs[7]) * 2^64 + limbs[6]) ...) + limbs[0]  mod p
    let mut acc = Fe { n: [0; 4] };
    for i in (0..8).rev() {
        // acc = acc * 2^64 + limbs[i]
        // shift left 64 bits
        let mut shifted = [0u64; 5];
        shifted[1] = acc.n[0];
        shifted[2] = acc.n[1];
        shifted[3] = acc.n[2];
        shifted[4] = acc.n[3];
        // add limbs[i] into shifted[0]
        let (s0, _c0) = (limbs[i] as u128).overflowing_add(0);
        let _ = s0;
        shifted[0] = limbs[i];
        // reduce 5-limb number mod p: take low 4 + high * 2^256 ≡ high * R, but
        // simpler: subtract p while >= 2^256 or >= p
        // Convert shifted to Fe-sized by folding shifted[4]
        let mut n = [shifted[0], shifted[1], shifted[2], shifted[3]];
        let mut hi = shifted[4] as u128;
        // Fixed-iteration residual fold (bound covers worst-case carry chain).
        // Was `while hi != 0` (secret-dependent trip count).
        for _ in 0..32 {
            let h = (hi & 0xffff_ffff_ffff_ffff) as u64;
            hi >>= 64;
            let mut carry = 0u128;
            for j in 0..4 {
                let t = n[j] as u128 + (h as u128) * (_r[j] as u128) + carry;
                n[j] = t as u64;
                carry = t >> 64;
            }
            hi += carry;
        }
        acc = Fe { n };
        // Fixed 8x masked subtracts (was `for 0..3 { if >= {sub} else break }`).
        for _ in 0..8 {
            let need = acc.ge_mod_ct(modulus);
            acc = Fe::ct_select(need, &acc.sub_mod(modulus), &acc);
        }
    }
    acc
}

impl PartialEq for Fe {
    fn eq(&self, other: &Self) -> bool {
        self.to_le_bytes() == other.to_le_bytes()
    }
}
impl Eq for Fe {}

impl PartialOrd for Fe {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Fe {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        // Numeric order: canonical bytes compared MSB-first.
        let a = self.to_le_bytes();
        let b = other.to_le_bytes();
        for i in (0..32).rev() {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        core::cmp::Ordering::Equal
    }
}

impl FieldElement for Fe {
    const BYTES: usize = 32;
    fn zero() -> Self {
        Fe::zero()
    }
    fn one() -> Self {
        Fe::one()
    }
    fn add(&self, rhs: &Self) -> Self {
        Fe::add(self, rhs)
    }
    fn sub(&self, rhs: &Self) -> Self {
        Fe::sub(self, rhs)
    }
    fn neg(&self) -> Self {
        Fe::neg(self)
    }
    fn mul(&self, rhs: &Self) -> Self {
        Fe::mul(self, rhs)
    }
    fn square(&self) -> Self {
        Fe::square(self)
    }
    fn invert(&self) -> CurveResult<Self> {
        Fe::invert(self)
    }
    fn from_bytes(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(bytes);
        Fe::from_bytes_be(&b)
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
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        self.to_bytes_be(&mut a);
        other.to_bytes_be(&mut b);
        ct_eq(&a, &b)
    }
    fn is_zero(&self) -> bool {
        Fe::is_zero(self)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Scalar {
    pub(crate) n: [u64; 4],
}


/// `-n^{-1} mod 2^64` for the scalar field (Montgomery reduction constant).
const SCALAR_N_INV: u64 = 0x992d30ecffffffff;
/// `2^512 mod n`, the Montgomery square of the radix.
const SCALAR_R2: [u64; 4] = [
    0x8c78ecb30000000f,
    0xd7d30dbd8b0de0e7,
    0x7797a99bc3c95d18,
    0x096d41af7b9cb714,
];

/// Fixed-schedule CIOS Montgomery multiplication over the scalar modulus.
fn scalar_mont_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let nm = n_limbs();
    let mut t = [0u64; 6];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let z = t[j] as u128 + (a[j] as u128) * (b[i] as u128) + carry;
            t[j] = z as u64;
            carry = z >> 64;
        }
        let z = t[4] as u128 + carry;
        t[4] = z as u64;
        t[5] = (z >> 64) as u64;
        let m = t[0].wrapping_mul(SCALAR_N_INV);
        let mut carry = 0u128;
        for j in 0..4 {
            let z = t[j] as u128 + (m as u128) * (nm[j] as u128) + carry;
            t[j] = z as u64;
            carry = z >> 64;
        }
        let z = t[4] as u128 + carry;
        t[4] = z as u64;
        t[5] += (z >> 64) as u64;
        t[0] = t[1];
        t[1] = t[2];
        t[2] = t[3];
        t[3] = t[4];
        t[4] = t[5];
        t[5] = 0;
    }
    let mut r = [t[0], t[1], t[2], t[3]];
    let mut gt = 0u8;
    let mut eq = 1u8;
    for i in (0..4).rev() {
        gt |= eq & u8::from(r[i] > nm[i]);
        eq &= u8::from(r[i] == nm[i]);
    }
    let need = (gt | eq) | (t[4] as u8 & 1);
    let mask = (need as u64).wrapping_neg();
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = r[i].overflowing_sub(nm[i] & mask);
        let (d2, b2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    r
}

impl Scalar {
    pub const fn zero() -> Self {
        Self { n: [0; 4] }
    }
    pub const fn one() -> Self {
        Self { n: [1, 0, 0, 0] }
    }

    /// Best-effort wipe (type is `Copy`; call explicitly after use).
    #[inline(never)]
    pub fn zeroize(&mut self) {
        for limb in self.n.iter_mut() {
            *limb = 0;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(self.n);
    }
    fn cmp_n(&self) -> i8 {
        let ord = n_limbs();
        for i in (0..4).rev() {
            if self.n[i] < ord[i] {
                return -1;
            }
            if self.n[i] > ord[i] {
                return 1;
            }
        }
        0
    }
    fn ge_n_ct(&self) -> u8 {
        let ord = n_limbs();
        let mut gt = 0u8;
        let mut eq = 1u8;
        for i in (0..4).rev() {
            gt |= eq & u8::from(self.n[i] > ord[i]);
            eq &= u8::from(self.n[i] == ord[i]);
        }
        gt | eq
    }
    fn sub_n(&self) -> Self {
        let ord = n_limbs();
        let mut borrow = 0u64;
        let mut n = [0u64; 4];
        for i in 0..4 {
            let (d1, b1) = self.n[i].overflowing_sub(ord[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            n[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        Self { n }
    }
    fn ct_select_ct(choice: u8, a: &Self, b: &Self) -> Self {
        let c = core::hint::black_box(choice) & 1;
        let mask = (c as u64).wrapping_neg();
        let mut n = [0u64; 4];
        for ((ni, ai), bi) in n.iter_mut().zip(a.n.iter()).zip(b.n.iter()) {
            *ni = (*ai & mask) | (*bi & !mask);
        }
        Self { n }
    }
    fn reduce(&self) -> Self {
        // Branchless CT (was `if cmp_n >= 0`). Mirrors Pallas.
        let need = self.ge_n_ct();
        Self::ct_select_ct(need, &self.sub_n(), self)
    }
    pub fn from_bytes_be(bytes: &[u8; 32]) -> CurveResult<Self> {
        let mut n = [0u64; 4];
        for (i, ni) in n.iter_mut().enumerate() {
            let o = 24 - i * 8;
            *ni = u64::from_be_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
                bytes[o + 4],
                bytes[o + 5],
                bytes[o + 6],
                bytes[o + 7],
            ]);
        }
        let s = Self { n };
        if s.cmp_n() >= 0 {
            return Err(CurveError::InvalidScalar);
        }
        Ok(s)
    }
    pub fn to_bytes_be(&self, out: &mut [u8; 32]) {
        let r = self.reduce();
        for i in 0..4 {
            let o = 24 - i * 8;
            out[o..o + 8].copy_from_slice(&r.n[i].to_be_bytes());
        }
    }
    pub fn add(&self, other: &Self) -> Self {
        let mut carry = 0u64;
        let mut n = [0u64; 4];
        for ((ni, si), oi) in n.iter_mut().zip(self.n.iter()).zip(other.n.iter()) {
            let t = *si as u128 + *oi as u128 + carry as u128;
            *ni = t as u64;
            carry = (t >> 64) as u64;
        }
        // Branchless CT: double-subtract via mask (was `if carry||cmp_n`).
        // Mirrors Pallas `add`: need + sub + reduce.
        let r = Self { n };
        let need = ((carry != 0) as u8) | r.ge_n_ct();
        let subbed = r.sub_n();
        let r2 = Self::ct_select_ct(need, &subbed, &r);
        r2.reduce()
    }
    pub fn neg(&self) -> Self {
        // Always compute ord-self, select zero when input is zero (no early return).
        let ord = n_limbs();
        let mut borrow = 0u64;
        let mut n = [0u64; 4];
        for i in 0..4 {
            let (d1, b1) = ord[i].overflowing_sub(self.n[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            n[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        let raw = Self { n };
        Self::ct_select_ct(self.is_zero() as u8, &Self::zero(), &raw)
    }
    pub fn mul(&self, other: &Self) -> Self {
        // Two Montgomery products with the canonical-storage bridge:
        // mont(a,b) = a*b/R, then mont(mont(a,b), R2) = a*b mod n.
        let ab = scalar_mont_mul(&self.n, &other.n);
        Self {
            n: scalar_mont_mul(&ab, &SCALAR_R2),
        }
    }

    /// Canonical `u64` scalar. `v < 2^64 < n`, so no reduction is needed.
    pub fn from_u64(v: u64) -> Self {
        Self { n: [v, 0, 0, 0] }
    }

    pub fn bit(&self, i: usize) -> u8 {
        if i >= 256 {
            return 0;
        }
        ((self.n[i / 64] >> (i % 64)) & 1) as u8
    }
    pub fn is_zero(&self) -> bool {
        self.n.iter().fold(0u64, |a, &x| a | x) == 0
    }

    /// Reduce 64-byte LE integer mod Vesta scalar order → 32-byte LE scalar.
    /// Matches `VestaFq.fromBytes64` (LE BigInt mod r).
    /// Branchless CT (masked add, no `if bit==1`). Proof-hot callers with
    /// public inputs should use `sc_reduce64_le_vartime` for speed.
    pub fn sc_reduce64_le(wide64: &[u8; 64]) -> Self {
        // Bit-by-bit: process 512-bit LE integer from MSB to LSB.
        // limbs[0] is least-significant 64 bits of the LE encoding.
        let mut limbs = [0u64; 8];
        for (i, li) in limbs.iter_mut().enumerate() {
            let o = i * 8;
            *li = u64::from_le_bytes([
                wide64[o],
                wide64[o + 1],
                wide64[o + 2],
                wide64[o + 3],
                wide64[o + 4],
                wide64[o + 5],
                wide64[o + 6],
                wide64[o + 7],
            ]);
        }
        let one = Self::one();
        let mut acc = Self::zero();
        // MSB is bit 511 of the integer = bit 63 of limbs[7]
        for limb_idx in (0..8).rev() {
            for bit in (0..64).rev() {
                acc = acc.add(&acc); // *2
                let b = ((limbs[limb_idx] >> bit) & 1) as u8;
                let added = acc.add(&one);
                acc = Self::ct_select_ct(b, &added, &acc);
            }
        }
        acc
    }

    /// Variable-time twin for proof/transcript paths (public inputs only).
    /// Same value as `sc_reduce64_le`, skips zero-bit adds. Never on secrets.
    pub fn sc_reduce64_le_vartime(wide64: &[u8; 64]) -> Self {
        let mut limbs = [0u64; 8];
        for (i, li) in limbs.iter_mut().enumerate() {
            let o = i * 8;
            *li = u64::from_le_bytes([
                wide64[o],
                wide64[o + 1],
                wide64[o + 2],
                wide64[o + 3],
                wide64[o + 4],
                wide64[o + 5],
                wide64[o + 6],
                wide64[o + 7],
            ]);
        }
        let mut acc = Self::zero();
        for limb_idx in (0..8).rev() {
            for bit in (0..64).rev() {
                acc = acc.add(&acc);
                if ((limbs[limb_idx] >> bit) & 1) == 1 {
                    acc = acc.add(&Self::one());
                }
            }
        }
        acc
    }
    pub fn to_bytes_le(&self, out: &mut [u8; 32]) {
        let r = self.reduce();
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&r.n[i].to_le_bytes());
        }
    }

    pub fn from_bytes_le(bytes: &[u8; 32]) -> CurveResult<Self> {
        let mut n = [0u64; 4];
        for i in 0..4 {
            n[i] = u64::from_le_bytes([
                bytes[i * 8],
                bytes[i * 8 + 1],
                bytes[i * 8 + 2],
                bytes[i * 8 + 3],
                bytes[i * 8 + 4],
                bytes[i * 8 + 5],
                bytes[i * 8 + 6],
                bytes[i * 8 + 7],
            ]);
        }
        let s = Self { n };
        if s.cmp_n() >= 0 {
            return Err(CurveError::InvalidScalar);
        }
        Ok(s)
    }
}

impl ScalarTrait for Scalar {
    const BYTES: usize = 32;
    fn zero() -> Self {
        Scalar::zero()
    }
    fn one() -> Self {
        Scalar::one()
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
        Scalar::from_bytes_le(&b)
    }
    fn to_bytes(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        let mut b = [0u8; 32];
        self.to_bytes_le(&mut b);
        out.copy_from_slice(&b);
        Ok(())
    }
    fn ct_eq(&self, other: &Self) -> u8 {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        self.to_bytes_le(&mut a);
        other.to_bytes_le(&mut b);
        ct_eq(&a, &b)
    }
    fn is_zero(&self) -> bool {
        Scalar::is_zero(self)
    }
}

#[derive(Clone, Copy, Debug)]
struct Jac {
    x: Fe,
    y: Fe,
    z: Fe,
    /// 1 = point at infinity, 0 = finite. Stored as u8 for CT select.
    infinity: u8,
}

impl Jac {
    fn identity() -> Self {
        Self {
            x: Fe::zero(),
            y: Fe::one(),
            z: Fe::zero(),
            infinity: 1,
        }
    }
    fn ct_is_identity(&self) -> u8 {
        self.infinity | self.z.ct_eq(&Fe::zero())
    }
    fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        let c = choice & 1;
        Self {
            x: Fe::ct_select(c, &a.x, &b.x),
            y: Fe::ct_select(c, &a.y, &b.y),
            z: Fe::ct_select(c, &a.z, &b.z),
            infinity: ct_select_u8(c, a.infinity, b.infinity),
        }
    }
    fn generator() -> Self {
        let x = Fe::one().neg();
        let y = Fe::one().add(&Fe::one());
        Self {
            x,
            y,
            z: Fe::one(),
            infinity: 0,
        }
    }
    fn double(&self) -> Self {
        // Jacobian doubling for a=0 (inversion-free), same as Pallas.
        let yy = self.y.square();
        let mut s = self.x.mul(&yy);
        s = s.add(&s);
        s = s.add(&s); // 4 X Y²
        let xx = self.x.square();
        let m = xx.add(&xx).add(&xx); // 3 X²
        let x3 = m.square().sub(&s).sub(&s);
        let mut y4 = yy.square();
        y4 = y4.add(&y4);
        y4 = y4.add(&y4);
        y4 = y4.add(&y4); // 8 Y⁴
        let y3 = m.mul(&s.sub(&x3)).sub(&y4);
        let yz = self.y.mul(&self.z);
        let z3 = yz.add(&yz); // 2 Y Z
        let computed = Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        };
        let y_zero = self.y.ct_eq(&Fe::zero());
        Self::ct_select(self.infinity | y_zero, &Self::identity(), &computed)
    }
    fn add(&self, other: &Self) -> Self {
        let z1sq = self.z.square();
        let z2sq = other.z.square();
        let u1 = self.x.mul(&z2sq);
        let u2 = other.x.mul(&z1sq);
        let z1cu = z1sq.mul(&self.z);
        let z2cu = z2sq.mul(&other.z);
        let s1 = self.y.mul(&z2cu);
        let s2 = other.y.mul(&z1cu);
        let h = u2.sub(&u1);
        let r = s2.sub(&s1);
        let h2 = h.square();
        let h3 = h2.mul(&h);
        let u1h2 = u1.mul(&h2);
        let x3 = r.square().sub(&h3).sub(&u1h2).sub(&u1h2);
        let y3 = r.mul(&u1h2.sub(&x3)).sub(&s1.mul(&h3));
        let z3 = self.z.mul(&other.z).mul(&h);
        let mixed = Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        };
        let dbl = self.double();
        let eq_x = u1.ct_eq(&u2);
        let eq_y = s1.ct_eq(&s2);
        let both = eq_x & eq_y;
        let opp = eq_x & (eq_y ^ 1);
        let mut out = Self::ct_select(both, &dbl, &mixed);
        out = Self::ct_select(opp, &Self::identity(), &out);
        out = Self::ct_select(self.infinity, other, &out);
        out = Self::ct_select(other.infinity & (self.infinity ^ 1), self, &out);
        out
    }
    fn neg(&self) -> Self {
        let n = Self {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
            infinity: self.infinity,
        };
        Self::ct_select(self.infinity, self, &n)
    }

    /// Variable-time mixed addition: `self` arbitrary Jacobian, `other` AFFINE
    /// (`z == 1`). Same sum as [`add`](Self::add) when the contract holds;
    /// falls back to the full formula on `H == 0` (doubling/edge case).
    /// Batching/MSM paths only: all Pippenger bases decode from compressed
    /// bytes (affine). The constant-time [`add`](Self::add) is unchanged.
    fn add_mixed_vartime(&self, other: &Self) -> Self {
        if self.infinity == 1 {
            return *other;
        }
        if other.infinity == 1 {
            return *self;
        }
        let z1sq = self.z.mul_vartime(&self.z);
        let u2 = other.x.mul_vartime(&z1sq);
        let s2 = other.y.mul_vartime(&z1sq).mul_vartime(&self.z);
        let h = u2.sub_vartime(&self.x);
        if h.is_zero() {
            return self.add(other);
        }
        let r = s2.sub_vartime(&self.y);
        let h2 = h.mul_vartime(&h);
        let h3 = h2.mul_vartime(&h);
        let u1h2 = self.x.mul_vartime(&h2);
        let x3 = r
            .mul_vartime(&r)
            .sub_vartime(&h3)
            .sub_vartime(&u1h2)
            .sub_vartime(&u1h2);
        let y3 = r
            .mul_vartime(&u1h2.sub_vartime(&x3))
            .sub_vartime(&self.y.mul_vartime(&h3));
        let z3 = self.z.mul_vartime(&h);
        Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        }
    }

    /// Variable-time addition used by batching code paths only.
    /// Skips identity inputs; otherwise the exact [`add`] formula with
    /// variable-time field ops (same sums; all batching values canonical).
    /// See [`VestaPoint::add_vartime`] for the timing contract.
    fn add_vartime(&self, other: &Self) -> Self {
        if self.infinity == 1 {
            return *other;
        }
        if other.infinity == 1 {
            return *self;
        }
        let z1sq = self.z.mul_vartime(&self.z);
        let z2sq = other.z.mul_vartime(&other.z);
        let u1 = self.x.mul_vartime(&z2sq);
        let u2 = other.x.mul_vartime(&z1sq);
        let z1cu = z1sq.mul_vartime(&self.z);
        let z2cu = z2sq.mul_vartime(&other.z);
        let s1 = self.y.mul_vartime(&z2cu);
        let s2 = other.y.mul_vartime(&z1cu);
        let h = u2.sub_vartime(&u1);
        // Variable-time: branch on the exceptional cases instead of paying a
        // doubling plus four masked selects on every addition. Same outputs.
        if h.is_zero() {
            return if s2.sub_vartime(&s1).is_zero() {
                self.double_vartime()
            } else {
                Self::identity()
            };
        }
        let r = s2.sub_vartime(&s1);
        let h2 = h.mul_vartime(&h);
        let h3 = h2.mul_vartime(&h);
        let u1h2 = u1.mul_vartime(&h2);
        let x3 = r
            .mul_vartime(&r)
            .sub_vartime(&h3)
            .sub_vartime(&u1h2)
            .sub_vartime(&u1h2);
        let y3 = r
            .mul_vartime(&u1h2.sub_vartime(&x3))
            .sub_vartime(&s1.mul_vartime(&h3));
        let z3 = self.z.mul_vartime(&other.z).mul_vartime(&h);
        Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        }
    }

    /// Variable-time doubling used by batching code paths only.
    /// Same formula as [`double`](Self::double) with variable-time field
    /// ops (same sums). See [`VestaPoint::add_vartime`] for the timing contract.
    fn double_vartime(&self) -> Self {
        if self.infinity == 1 {
            return Self::identity();
        }
        // Jacobian doubling for a=0 (inversion-free), same as Pallas.
        let yy = self.y.mul_vartime(&self.y);
        let mut s = self.x.mul_vartime(&yy);
        s = s.add_vartime(&s);
        s = s.add_vartime(&s); // 4 X Y²
        let xx = self.x.mul_vartime(&self.x);
        let m = xx.add_vartime(&xx).add_vartime(&xx); // 3 X²
        let x3 = m.mul_vartime(&m).sub_vartime(&s).sub_vartime(&s);
        let mut y4 = yy.mul_vartime(&yy);
        y4 = y4.add_vartime(&y4);
        y4 = y4.add_vartime(&y4);
        y4 = y4.add_vartime(&y4); // 8 Y⁴
        let y3 = m.mul_vartime(&s.sub_vartime(&x3)).sub_vartime(&y4);
        let yz = self.y.mul_vartime(&self.z);
        let z3 = yz.add_vartime(&yz); // 2 Y Z
        let computed = Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        };
        let y_zero = self.y.ct_eq(&Fe::zero());
        Self::ct_select(self.infinity | y_zero, &Self::identity(), &computed)
    }

    /// 4-bit signed fixed-window CT scalar mul (table select via ct_eq_u8).
    ///
    /// Digits are recoded to [-8, 8] (branchless, carry propagated from the
    /// least significant window), so the table holds only 8 magnitudes and the
    /// sign is applied to y under a mask.
    fn mul(&self, scalar: &Scalar) -> Self {
        let mut table = [Self::identity(); 9];
        table[1] = *self;
        for i in 2..9 {
            if i & 1 == 0 {
                table[i] = table[i / 2].double();
            } else {
                table[i] = table[i - 1].add(self);
            }
        }
        // Signed-digit recoding, LSB to MSB (indices are public).
        let mut digits = [0i8; 64];
        let mut carry = 0u8;
        for w in 0..64 {
            let mut window = 0u8;
            for b in 0..4 {
                window |= (scalar.bit(w * 4 + b) & 1) << b;
            }
            let d = window + carry;
            // ge8 = (d >= 8); d <= 16 so the wrapped comparison is exact.
            let ge8 = (((d as u16).wrapping_sub(8) >> 15) as u8) ^ 1;
            digits[w] = (d as i16 - 16 * (ge8 as i16)) as i8;
            carry = ge8;
        }
        let mut r = Self::identity();
        // 65 windows (0..=64): window 64 holds the residual carry, so its
        // contribution is scaled by 16^64 = 2^256 through the Horner loop.
        // Canonical scalars have a zero final carry.
        for w in (0..=64).rev() {
            r = r.double().double().double().double();
            let dd = if w == 64 { carry as i8 } else { digits[w] };
            let neg = ((dd >> 7) & 1) as u8;
            let abs = ((dd ^ -((neg as i8))) + (neg as i8)) as u8;
            let mut t = Self::identity();
            for (i, ti) in table.iter().enumerate() {
                let eq = bu_core::ct::ct_eq_u8(abs, i as u8);
                t = Self::ct_select(eq, ti, &t);
            }
            t.y = Fe::ct_select(neg, &t.y.neg(), &t.y);
            r = r.add(&t);
        }
        r
    }
    #[allow(clippy::wrong_self_convention)] // `to_affine(&self)` keeps the crate-wide point API; renaming would churn audited call sites.
    fn to_affine(&self) -> CurveResult<(Fe, Fe)> {
        if self.infinity == 1 {
            return Err(CurveError::InvalidPoint);
        }
        let z_inv = self.z.invert()?;
        let z2 = z_inv.square();
        let z3 = z2.mul(&z_inv);
        Ok((self.x.mul(&z2), self.y.mul(&z3)))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct VestaPoint {
    inner: Jac,
}

impl VestaPoint {
    pub fn generator() -> Self {
        Self {
            inner: Jac::generator(),
        }
    }

    /// Variable-time point addition (for MSM batching, never secret paths).
    ///
    /// Same group law as the constant-time [`add`][CurvePoint::add]; the only
    /// difference is operational: identity inputs short-circuit instead of
    /// flowing through `ct_select`. Timing therefore varies with input
    /// triviality — use only where that is public information (e.g. bucket
    /// warmup) or a negligible-probability event (uniform blinds that happen
    /// to be exactly zero). The constant-time methods are unchanged.
    pub fn add_vartime(&self, other: &Self) -> Self {
        Self {
            inner: self.inner.add_vartime(&other.inner),
        }
    }

    /// Variable-time mixed addition: `other` must be AFFINE (all Pippenger
    /// bases decode from compressed bytes). Same contract as [`add_vartime`].
    pub fn add_mixed_vartime(&self, other: &Self) -> Self {
        Self {
            inner: self.inner.add_mixed_vartime(&other.inner),
        }
    }

    /// Variable-time single-scalar multiplication (4-bit window, direct
    /// table indexing — no per-nibble selects).
    /// Same point as [`mul`][CurvePoint::mul] (same group law, only the
    /// evaluation schedule differs; affine outputs are identical).
    /// Batching/prover paths only — e.g. IPA generator folds with public
    /// challenges. The constant-time [`mul`][CurvePoint::mul] is unchanged.
    pub fn mul_vartime(&self, scalar: &Scalar) -> Self {
        let mut table = [Self::identity(); 16];
        table[1] = *self;
        for i in 2..16 {
            if i & 1 == 0 {
                table[i] = table[i / 2].double_vartime();
            } else {
                table[i] = table[i - 1].add_vartime(self);
            }
        }
        let mut sb = [0u8; 32];
        scalar.to_bytes_le(&mut sb);
        let mut r = Self::identity();
        for w in (0..64).rev() {
            r = r.double_vartime();
            r = r.double_vartime();
            r = r.double_vartime();
            r = r.double_vartime();
            let nib = (sb[w / 2] >> ((w % 2) * 4)) & 0xf;
            if nib != 0 {
                r = r.add_vartime(&table[nib as usize]);
            }
        }
        r
    }

    /// Variable-time point doubling (same contract as [`add_vartime`]).
    pub fn double_vartime(&self) -> Self {
        Self {
            inner: self.inner.double_vartime(),
        }
    }
}

/// Legacy variable-time Pippenger MSM over the shared prefix of the slices.
/// For length checking, use [`try_pippenger_msm_vartime`].
pub fn pippenger_msm(bases: &[VestaPoint], scalars: &[Scalar]) -> VestaPoint {
    pippenger_msm_vartime(bases, scalars)
}

/// Variable-time Pippenger MSM over equal-length point and scalar slices.
///
/// Unequal lengths return [`CurveError::InvalidLength`] before any MSM work.
/// Two empty slices return the identity.
///
/// # Timing
///
/// Execution depends on point and scalar values. Secret inputs require a
/// separate path when timing or memory accesses can be observed.
pub fn try_pippenger_msm_vartime(
    bases: &[VestaPoint],
    scalars: &[Scalar],
) -> CurveResult<VestaPoint> {
    if bases.len() != scalars.len() {
        return Err(CurveError::InvalidLength);
    }
    Ok(pippenger_msm_vartime(bases, scalars))
}

/// Variable-time Pippenger MSM with legacy prefix semantics.
/// It uses `min(bases.len(), scalars.len())` pairs. See
/// [`try_pippenger_msm_vartime`] for timing guidance and length checking.
pub fn pippenger_msm_vartime(bases: &[VestaPoint], scalars: &[Scalar]) -> VestaPoint {
    let n = core::cmp::min(bases.len(), scalars.len());
    if n < 32 {
        // Small sizes: naive loop with variable-time single mul (fast path).
        let mut acc = VestaPoint::identity();
        for i in 0..n {
            if scalars[i].is_zero() {
                continue;
            }
            acc = acc.add_vartime(&bases[i].mul_vartime(&scalars[i]));
        }
        return acc;
    }
    // Window width tuned for `n` (see `pippenger_window_bits`).
    let wbits = pippenger_window_bits(n);
    let nw = 256usize.div_ceil(wbits);
    let half_bits = 1u32 << (wbits - 1);
    // Signed-digit recoding (VT: derived from prover scalars). Digits lie in
    // [-2^(w-1), 2^(w-1)], so buckets store magnitudes only: half the bucket
    // scan of the unsigned form, and the sign is folded into the point.
    let mut digits: alloc::vec::Vec<i16> = alloc::vec![0i16; n * nw];
    let mut final_carry: alloc::vec::Vec<u8> = alloc::vec![0u8; n];
    for i in 0..n {
        let mut bytes = [0u8; 32];
        scalars[i].to_bytes_le(&mut bytes);
        let mut carry = 0u8;
        for j in 0..nw {
            let d = window_value(&bytes, j, wbits) + carry as u32;
            let (digit, next) = if d >= half_bits {
                (d as i32 - (1i32 << wbits), 1u8)
            } else {
                (d as i32, 0u8)
            };
            digits[j * n + i] = digit as i16;
            carry = next;
        }
        final_carry[i] = carry;
    }
    let all_affine = bases
        .iter()
        .take(n)
        .all(|b| b.inner.z.ct_eq(&Fe::one()) == 1);
    let mut result = VestaPoint::identity();
    // Worker count for window fan-out (1 = sequential; no threads spawned).
    let mut nworkers = bu_core::multicore::num_threads().min(nw);
    if n < 256 {
        nworkers = 1;
    }
    if nworkers <= 1 {
        for j in (0..nw).rev() {
            for _ in 0..wbits {
                result = result.double_vartime();
            }
            result = result.add_vartime(&vesta_window_sum(
                j, wbits, bases, &digits, all_affine, n,
            ));
        }
    } else {
        // Parallel windows, sequential combine (identical sums either way).
        let mut sums = alloc::vec![VestaPoint::identity(); nw];
        let chunk = nw.div_ceil(nworkers);
        bu_core::multicore::scope(|s| {
            let mut guards = alloc::vec::Vec::new();
            for (ci, slot) in sums.chunks_mut(chunk).enumerate() {
                let start = ci * chunk;
                let (bases, digits) = (&bases[..n], &digits[..]);
                guards.push(s.spawn(move || {
                    for (k, dst) in slot.iter_mut().enumerate() {
                        *dst = vesta_window_sum(start + k, wbits, bases, digits, all_affine, n);
                    }
                }));
            }
            for g in guards {
                bu_core::multicore::Scope::join(g);
            }
        });
        for j in (0..nw).rev() {
            for _ in 0..wbits {
                result = result.double_vartime();
            }
            result = result.add_vartime(&sums[j]);
        }
    }
    // A final carry means +1 at position w*nw (unreachable for canonical
    // scalars < 2^255; kept exact for arbitrary 256-bit inputs).
    for i in 0..n {
        if final_carry[i] == 1 {
            result = result.add_vartime(&bases[i]);
        }
    }
    result
}

/// Per-window independent bucket sum for [`pippenger_msm`] (no cross-window
/// state, so windows evaluate in any order or in parallel).
fn vesta_window_sum(
    j: usize,
    wbits: usize,
    bases: &[VestaPoint],
    digits: &[i16],
    all_affine: bool,
    n: usize,
) -> VestaPoint {
    let half = 1usize << (wbits - 1);
    let mut buckets = alloc::vec![VestaPoint::identity(); half + 1];
    let row = &digits[j * n..(j + 1) * n];
    for i in 0..n {
        let d = row[i];
        if d == 0 {
            continue;
        }
        let (mag, base) = if d < 0 {
            ((-(d as i32)) as usize, bases[i].neg())
        } else {
            (d as usize, bases[i])
        };
        buckets[mag] = if all_affine {
            buckets[mag].add_mixed_vartime(&base)
        } else {
            buckets[mag].add_vartime(&base)
        };
    }
    // Normalize buckets once: the running sum then uses mixed adds.
    // If batch normalization fails, buckets are still Jacobian,
    // so the suffix must use general adds (never misread as affine).
    let normalized = normalize_buckets(&mut buckets);
    let mut running = VestaPoint::identity();
    let mut sum = VestaPoint::identity();
    // Signed buckets: sum = sum_d d*B_d = sum_k (sum_{d>=k} B_d).
    for d in (1..=half).rev() {
        running = if normalized {
            running.add_mixed_vartime(&buckets[d])
        } else {
            running.add_vartime(&buckets[d])
        };
        sum = sum.add_vartime(&running);
    }
    sum
}

/// Window width minimizing the Pippenger add count `(256/w) * (n + 2^w)`,
/// clamped to `[8, 14]` (memory: `2^w` buckets per window).
fn pippenger_window_bits(n: usize) -> usize {
    let mut best_w = 8;
    let mut best = u128::MAX;
    for w in 8..=14usize {
        let windows = 256usize.div_ceil(w);
        let cost = (windows as u128) * (n as u128 + (1u128 << w));
        if cost < best {
            best = cost;
            best_w = w;
        }
    }
    best_w
}

/// Extract the `w`-bit window `j` of an LE scalar byte array.
#[inline]
fn window_value(bytes: &[u8; 32], j: usize, w: usize) -> u32 {
    let start = j * w;
    let byte = start / 8;
    let shift = start % 8;
    let mut v = bytes[byte] as u32;
    if byte + 1 < 32 {
        v |= (bytes[byte + 1] as u32) << 8;
    }
    if byte + 2 < 32 {
        v |= (bytes[byte + 2] as u32) << 16;
    }
    (v >> shift) & ((1u32 << w) - 1)
}

/// Batch-normalize a bucket array to affine (non-identity entries). One
/// inversion plus a few multiplies per bucket, instead of one per bucket.
/// Returns `false` (leaving buckets unmodified) if a non-identity bucket
/// has `z == 0` or the accumulated inversion fails; callers must then use
/// general `add_vartime` for the suffix instead of mixed adds.
fn normalize_buckets(buckets: &mut [VestaPoint]) -> bool {
    let mut acc = Fe::one();
    let mut prefix = alloc::vec::Vec::with_capacity(buckets.len());
    for b in buckets.iter() {
        prefix.push(acc);
        if !b.is_identity() {
            if b.inner.z.is_zero() {
                return false;
            }
            acc = acc.mul_vartime(&b.inner.z);
        }
    }
    let mut inv = match acc.invert() {
        Ok(v) => v,
        Err(_) => return false,
    };
    for (b, pre) in buckets.iter_mut().zip(prefix.iter()).rev() {
        if b.is_identity() {
            continue;
        }
        let zinv = inv.mul_vartime(pre);
        inv = inv.mul_vartime(&b.inner.z);
        let zinv2 = zinv.square();
        b.inner.x = b.inner.x.mul_vartime(&zinv2);
        b.inner.y = b.inner.y.mul_vartime(&zinv2).mul_vartime(&zinv);
        b.inner.z = Fe::one();
    }
    true
}

impl VestaPoint {
    /// Affine point from Montgomery limbs (unchecked: no on-curve check,
    /// no conversion). Caller must supply trusted `x*R/y*R` limbs, `z = R`.
    /// Mirrors the Pallas version; for compile-time generator tables.
    pub const fn from_affine_mont_limbs(x: [u64; 4], y: [u64; 4]) -> Self {
        const Z_ONE: [u64; 4] = [
            0x5b2b_3e9c_ffff_fffd,
            0x992c_350b_e342_0567,
            0xffff_ffff_ffff_ffff,
            0x3fff_ffff_ffff_ffff,
        ];
        Self {
            inner: Jac {
                x: Fe::from_raw_mont(x),
                y: Fe::from_raw_mont(y),
                z: Fe::from_raw_mont(Z_ONE),
                infinity: 0,
            },
        }
    }

    /// Affine Montgomery (x, y) limbs; errors on identity.
    pub fn to_affine_mont_limbs(&self) -> CurveResult<([u64; 4], [u64; 4])> {
        let (x, y) = self.inner.to_affine()?;
        Ok((x.to_raw_mont(), y.to_raw_mont()))
    }
}

impl VestaPoint {
    /// Inherent identity (same as trait).
    pub fn identity() -> Self {
        Self {
            inner: Jac::identity(),
        }
    }

    /// Inherent identity test (same as trait).
    pub fn is_identity(&self) -> bool {
        self.inner.infinity == 1 || self.inner.z.is_zero()
    }

    /// Inherent doubling (same as trait CT version; cheap).
    pub fn double(&self) -> Self {
        Self {
            inner: self.inner.double(),
        }
    }

    /// Inherent negation (same as trait).
    pub fn neg(&self) -> Self {
        Self {
            inner: self.inner.neg(),
        }
    }

    /// Build from LE affine coordinates, by value (checks on-curve).
    pub fn from_le_xy(x_le: [u8; 32], y_le: [u8; 32]) -> CurveResult<Self> {
        Self::from_affine_le(&x_le, &y_le)
    }

    /// Build from LE affine coordinates (checks on-curve `y^2 == x^3 + 5`).
    pub fn from_affine_le(x_le: &[u8; 32], y_le: &[u8; 32]) -> CurveResult<Self> {
        let x = Fe::from_le_array(x_le)?;
        let y = Fe::from_le_array(y_le)?;
        let y2 = y.square();
        let x3 = x.square().mul(&x);
        let rhs = x3.add(&CURVE_B);
        if y2.ct_eq(&rhs) != 1 {
            return Err(CurveError::InvalidPoint);
        }
        Ok(Self {
            inner: Jac {
                x,
                y,
                z: Fe::one(),
                infinity: 0,
            },
        })
    }

    /// Affine coordinates directly (no bytes roundtrip): `x = X/Z^2`, `y = Y/Z^3`.
    /// Same values as [`to_affine_le`](Self::to_affine_le); errors on identity.
    /// Fast path for affine inputs (`z == 1`): no inversion.
    pub fn to_affine_coords(&self) -> CurveResult<(Fe, Fe)> {
        if self.is_identity() {
            return Err(CurveError::InvalidPoint);
        }
        if self.inner.z == Fe::one() {
            return Ok((self.inner.x, self.inner.y));
        }
        self.inner.to_affine()
    }

    /// LE affine coordinates + identity flag.
    pub fn to_affine_le(&self) -> CurveResult<([u8; 32], [u8; 32], bool)> {
        if self.is_identity() {
            return Ok(([0u8; 32], [0u8; 32], true));
        }
        let (x, y) = self.inner.to_affine()?;
        Ok((x.to_le_bytes(), y.to_le_bytes(), false))
    }

    /// Pasta compressed decode from a slice (all-zero → identity).
    pub fn from_compressed(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        let mut xbytes = [0u8; 32];
        xbytes.copy_from_slice(bytes);
        let sign = xbytes[31] >> 7;
        xbytes[31] &= 0x7f;
        let x = Fe::from_le_array(&xbytes).map_err(|_| CurveError::InvalidEncoding)?;
        if x.is_zero() {
            if sign == 1 {
                return Err(CurveError::InvalidPoint);
            }
            return Ok(Self::identity());
        }
        let y2 = x.square().mul(&x).add(&Fe::from_u64(5));
        let y = y2.sqrt().map_err(|_| CurveError::InvalidEncoding)?;
        let y = if (sign == 1) == (y.to_le_bytes()[0] & 1 == 1) { y } else { y.neg() };
        Self::from_affine_le(&x.to_le_bytes(), &y.to_le_bytes())
    }

    pub fn to_compressed(&self) -> CurveResult<[u8; 32]> {
        let (x, y, _) = match self.to_affine_le() {
            Ok(coords) => coords,
            Err(_) => return Ok([0u8; 32]),
        };
        let mut out = x;
        if y[0] & 1 == 1 {
            out[31] |= 0x80;
        }
        Ok(out)
    }

    /// Identity conversion (single point type).
    pub fn to_projective(&self) -> CurveResult<Self> {
        Ok(*self)
    }

    /// Debug string in Halo2 format `Vesta(x: 0x.., y: 0x..)`.
    pub fn to_debug_string(&self) -> alloc::string::String {
        fn hex_be_le(le: &[u8; 32]) -> alloc::string::String {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut s = alloc::string::String::from("0x");
            for i in (0..32).rev() {
                s.push(HEX[(le[i] >> 4) as usize] as char);
                s.push(HEX[(le[i] & 15) as usize] as char);
            }
            s
        }
        if self.is_identity() {
            return alloc::string::String::from("Vesta(identity)");
        }
        let (x, y, _) = match self.to_affine_le() {
            Ok(v) => v,
            Err(_) => return alloc::string::String::from("Vesta(identity)"),
        };
        let mut s = alloc::string::String::from("Vesta(x: ");
        s.push_str(&hex_be_le(&x));
        s.push_str(", y: ");
        s.push_str(&hex_be_le(&y));
        s.push(')');
        s
    }
}

impl PartialEq for VestaPoint {
    fn eq(&self, other: &Self) -> bool {
        // Canonical compressed encoding (affine-normalized; identity → zeros).
        self.to_compressed().unwrap_or([0u8; 32]) == other.to_compressed().unwrap_or([0u8; 32])
    }
}
impl Eq for VestaPoint {}

impl CurvePoint for VestaPoint {
    type Scalar = Scalar;
    const COMPRESSED_BYTES: usize = 32;
    const UNCOMPRESSED_BYTES: usize = 64;

    fn identity() -> Self {
        Self {
            inner: Jac::identity(),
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
        // Pasta-style: LE x with y-sign in high bit of last byte.
        if bytes.len() == 32 {
            if bytes.iter().all(|&b| b == 0) {
                return Ok(Self::identity());
            }
            let sign = (bytes[31] >> 7) & 1;
            let mut le = [0u8; 32];
            le.copy_from_slice(bytes);
            le[31] &= 0x7f;
            let mut be = [0u8; 32];
            for i in 0..32 {
                be[i] = le[31 - i];
            }
            let x = Fe::from_bytes_be(&be)?;
            let y2 = x.square().mul(&x).add(&CURVE_B);
            let mut y = y2.sqrt().map_err(|_| CurveError::InvalidPoint)?;
            y = Fe::ct_select(sign ^ y.is_odd(), &y.neg(), &y);
            return Ok(Self {
                inner: Jac {
                    x,
                    y,
                    z: Fe::one(),
                    infinity: 0,
                },
            });
        }
        if bytes.len() == 64 {
            let mut xb = [0u8; 32];
            let mut yb = [0u8; 32];
            for i in 0..32 {
                xb[i] = bytes[31 - i];
                yb[i] = bytes[32 + 31 - i];
            }
            let x = Fe::from_bytes_be(&xb)?;
            let y = Fe::from_bytes_be(&yb)?;
            return Ok(Self {
                inner: Jac {
                    x,
                    y,
                    z: Fe::one(),
                    infinity: 0,
                },
            });
        }
        Err(CurveError::InvalidLength)
    }
    fn to_bytes_compressed(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 32 {
            return Err(CurveError::InvalidLength);
        }
        if self.ct_is_identity() == 1 {
            out.fill(0);
            return Ok(());
        }
        let (x, y) = self
            .inner
            .to_affine()
            .map_err(|_| CurveError::InvalidPoint)?;
        let mut xb = [0u8; 32];
        let mut yb = [0u8; 32];
        x.to_bytes_be(&mut xb);
        y.to_bytes_be(&mut yb);
        for i in 0..32 {
            out[i] = xb[31 - i];
        }
        out[31] |= (yb[31] & 1) << 7;
        Ok(())
    }
    fn to_bytes_uncompressed(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 64 {
            return Err(CurveError::InvalidLength);
        }
        if self.ct_is_identity() == 1 {
            out.fill(0);
            return Ok(());
        }
        let (x, y) = self
            .inner
            .to_affine()
            .map_err(|_| CurveError::InvalidPoint)?;
        let mut xb = [0u8; 32];
        let mut yb = [0u8; 32];
        x.to_bytes_be(&mut xb);
        y.to_bytes_be(&mut yb);
        for i in 0..32 {
            out[i] = xb[31 - i];
            out[32 + i] = yb[31 - i];
        }
        Ok(())
    }
}

impl Fe {
    pub fn legendre(&self) -> i8 {
        if self.is_zero() {
            return 0;
        }
        let mut exp = P_BE;
        let mut carry = 0u8;
        for e in exp.iter_mut() {
            let v = *e;
            *e = (v >> 1) | (carry << 7);
            carry = v & 1;
        }
        let base = *self;
        let mut result = Fe::one();
        for byte in exp.iter() {
            for bit in (0..8).rev() {
                result = result.square();
                if (byte >> bit) & 1 == 1 {
                    result = result.mul(&base);
                }
            }
        }
        if result.ct_eq(&Fe::one()) == 1 {
            1
        } else {
            -1
        }
    }

    pub fn sqrt(&self) -> CurveResult<Self> {
        if self.is_zero() {
            return Ok(Fe::zero());
        }
        if self.legendre() != 1 {
            return Err(CurveError::NotInvertible);
        }
        // 5 is the smallest quadratic non-residue in this field. It used to
        // be searched at runtime, costing several full exponentiations per
        // square root.
        let z = Fe::from_u64(5);
        let s = 32u32;
        let mut q_bytes = P_BE;
        let mut borrow = 1u32;
        for i in (0..32).rev() {
            let v = q_bytes[i] as u32;
            if v >= borrow {
                q_bytes[i] = (v - borrow) as u8;
                borrow = 0;
            } else {
                q_bytes[i] = (v + 256 - borrow) as u8;
                borrow = 1;
            }
        }
        for i in (4..32).rev() {
            q_bytes[i] = q_bytes[i - 4];
        }
        for q in q_bytes.iter_mut().take(4) {
            *q = 0;
        }
        let mut c = Fe::one();
        let base_z = z;
        for byte in q_bytes.iter() {
            for bit in (0..8).rev() {
                c = c.square();
                if (byte >> bit) & 1 == 1 {
                    c = c.mul(&base_z);
                }
            }
        }
        let mut qp1 = q_bytes;
        let mut carry = 1u32;
        for i in (0..32).rev() {
            let v = qp1[i] as u32 + carry;
            qp1[i] = (v & 0xff) as u8;
            carry = v >> 8;
        }
        let mut carry_b = 0u8;
        for q in qp1.iter_mut() {
            let v = *q;
            *q = (v >> 1) | (carry_b << 7);
            carry_b = v & 1;
        }
        let mut r = Fe::one();
        let base_a = *self;
        for byte in qp1.iter() {
            for bit in (0..8).rev() {
                r = r.square();
                if (byte >> bit) & 1 == 1 {
                    r = r.mul(&base_a);
                }
            }
        }
        let mut t = Fe::one();
        for byte in q_bytes.iter() {
            for bit in (0..8).rev() {
                t = t.square();
                if (byte >> bit) & 1 == 1 {
                    t = t.mul(&base_a);
                }
            }
        }
        let mut m = s;
        while t.ct_eq(&Fe::one()) != 1 {
            let mut i = 1u32;
            let mut t2i = t.square();
            while t2i.ct_eq(&Fe::one()) != 1 && i < m {
                t2i = t2i.square();
                i += 1;
            }
            let mut b = c;
            for _ in 0..(m - i - 1) {
                b = b.square();
            }
            r = r.mul(&b);
            c = b.square();
            t = t.mul(&c);
            m = i;
        }
        Ok(r)
    }

    pub fn is_odd(&self) -> u8 {
        let c = Self::mont_mul_raw(&self.n, &[1, 0, 0, 0]).reduce();
        (c.n[0] & 1) as u8
    }

    pub fn sqrt_ratio(num: &Self, div: &Self) -> (u8, Self) {
        if num.is_zero() {
            return (1, Self::zero());
        }
        if div.is_zero() {
            return (0, Self::zero());
        }
        let alpha = num.mul(&div.invert().unwrap_or_else(|_| Self::zero()));
        match alpha.sqrt() {
            Ok(r) => (1, r),
            Err(_) => {
                let zeta = Self::from_raw_mont([0x218077428c9942de, 0xcc49578921b60494, 0xac2e5d27b2efbee2, 0xb79fa897f2db056]);
                match alpha.mul(&zeta).sqrt() {
                    Ok(r) => (0, r),
                    Err(_) => (0, Self::zero()),
                }
            }
        }
    }
}

const CURVE_B: Fe = Fe::from_raw_mont([0x96bc8c8cffffffed, 0x74c2a54b49f7778e, 0xfffffffffffffffd, 0x3fffffffffffffff]);
