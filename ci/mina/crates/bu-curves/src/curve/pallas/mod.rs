//! Pallas curve (Pasta / Halo2).
//!
//! Short Weierstrass: y² = x³ + 5 over Fq.
//! Full Jacobian arithmetic, constant-time scalar multiplication.

use bu_core::ct::ct_eq;
use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::{FieldElement, Scalar as ScalarTrait};

/// Pallas base field p (big-endian).
pub const P_BE: [u8; 32] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x4c, 0xf9, 0x1b, 0x99, 0x2d, 0x30, 0xed, 0x00, 0x00, 0x00, 0x01,
];

/// Pallas group order q (big-endian) = Vesta base field.
pub const N_BE: [u8; 32] = [
    0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x46, 0x98, 0xfc, 0x09, 0x94, 0xa8, 0xdd, 0x8c, 0x46, 0xeb, 0x21, 0x00, 0x00, 0x00, 0x01,
];

fn p_limbs() -> [u64; 4] {
    // LE: p = 0x4000…0000224698fc094cf91b992d30ed00000001
    [
        0x992d_30ed_0000_0001,
        0x2246_98fc_094c_f91b,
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
        0x3478_6d38_ffff_fffd,
        0x992c_350b_e419_14ad,
        0xffff_ffff_ffff_ffff,
        0x3fff_ffff_ffff_ffff,
    ]
}

/// -p^{-1} mod 2^{64} for Montgomery reduction (constant-time CIOS).
const P_INV: u64 = 0x992d_30ec_ffff_ffff;

/// R² = (2^{256})² mod p — used to map canonical → Montgomery.
fn r2_p() -> [u64; 4] {
    [
        0x8c78_ecb3_0000_000f,
        0xd7d3_0dbd_8b0d_e0e7,
        0x7797_a99b_c3c9_5d18,
        0x096d_41af_7b9c_b714,
    ]
}

fn n_limbs() -> [u64; 4] {
    // Pallas order = Vesta base field
    [
        0x8c46_eb21_0000_0001,
        0x2246_98fc_0994_a8dd,
        0x0000_0000_0000_0000,
        0x4000_0000_0000_0000,
    ]
}

fn r256_n() -> [u64; 4] {
    [
        0x5b2b_3e9c_ffff_fffd,
        0x992c_350b_e342_0567,
        0xffff_ffff_ffff_ffff,
        0x3fff_ffff_ffff_ffff,
    ]
}

// ---------------------------------------------------------------------------
// Field
// ---------------------------------------------------------------------------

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
    /// Montgomery one = R mod p (not integer 1).
    pub fn one() -> Self {
        Self { n: r256_p() }
    }

    /// Reduce 64 uniform LE bytes mod p (halo2 `from_uniform_bytes`
    /// semantics): 8 LE u64 limbs reduced via R, into Montgomery domain.
    /// Used for the official Halo2-Verify-Key transcript repr.
    pub fn from_uniform_bytes64(uniform: &[u8; 64]) -> Self {
        let mut limbs = [0u64; 8];
        for (i, li) in limbs.iter_mut().enumerate() {
            let o = i * 8;
            *li = u64::from_le_bytes([
                uniform[o],
                uniform[o + 1],
                uniform[o + 2],
                uniform[o + 3],
                uniform[o + 4],
                uniform[o + 5],
                uniform[o + 6],
                uniform[o + 7],
            ]);
        }
        let c = reduce_512_via_r(&limbs, &r256_p(), &p_limbs());
        Self::mont_mul_raw(&c.n, &r2_p())
    }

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
        let need = self.ge_p();
        Fe::ct_select(need, &self.sub_p(), self)
    }

    fn ge_mod(&self, m: &[u64; 4]) -> u8 {
        let mut gt = 0u8;
        let mut eq = 1u8;
        for i in (0..4).rev() {
            gt |= eq & u8::from(self.n[i] > m[i]);
            eq &= u8::from(self.n[i] == m[i]);
        }
        gt | eq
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
        if fe.ge_p() == 1 {
            return Err(CurveError::InvalidEncoding);
        }
        // Canonical → Montgomery: c · R² · R^{−1} = cR
        Ok(Self::mont_mul_raw(&fe.n, &r2_p()))
    }

    pub fn to_bytes_be(&self, out: &mut [u8; 32]) {
        // Montgomery → canonical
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
    /// Variable-time in the exponent (mul-skip + early exit on bit-length).
    /// All in-repo callers pass public constants (powers of two, domain
    /// sizes); never use with a secret exponent. Secret paths use Fermat
    /// `invert`/`pow` ladders above, which are branchless.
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

    // ---- Pasta domain constants (Montgomery limbs, precomputed) ----

    /// 2^32-th root of unity.
    pub fn root_of_unity() -> Self {
        Self {
            n: [
                11713220832667294704,
                10413392179731184095,
                18133385229535560846,
                4524191781424318170,
            ],
        }
    }

    /// Coset generator `zeta`.
    pub fn zeta() -> Self {
        Self {
            n: [
                144709982554297661,
                11424548785947195278,
                3055531117462046310,
                1574013144934742134,
            ],
        }
    }

    /// `2^-1 mod p`.
    pub fn two_inv() -> Self {
        Self {
            n: [
                7409212017489215487,
                15976914419795035876,
                18446744073709551615,
                4611686018427387903,
            ],
        }
    }

    /// Permutation separator `delta`.
    pub fn delta() -> Self {
        Self {
            n: [
                6441811782492557681,
                14395083426726340918,
                2822291232967272332,
                642607708868163409,
            ],
        }
    }

    /// Small integer `< 2^128` (always `< m`).
    pub fn from_u128_reduce(v: u128) -> Self {
        let l = [v as u64, (v >> 64) as u64, 0, 0];
        Self::mont_mul_raw(&l, &r2_p())
    }

    pub fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        let c = core::hint::black_box(choice) & 1;
        let mask = (c as u64).wrapping_neg();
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

    /// Constant-time Montgomery multiplication: returns a·b·R^{−1} mod p.
    pub fn mul(&self, other: &Self) -> Self {
        Self::mont_mul_raw(&self.n, &other.n)
    }

    /// Variable-time field addition: same value as [`add`](Self::add).
    ///
    /// Separate function for prover/batch paths only. Single conditional
    /// subtract instead of [`add`](Self::add)'s double reduction: valid
    /// because every in-repo producer emits canonical limbs (< p), and for
    /// `a, b < p` we have `a + b < 2p < 2^256` (carry impossible), so one
    /// subtract always suffices. Callers MUST pass canonical inputs; the
    /// 156-word assembly oracle guards every switched call site.
    /// The constant-time [`add`](Self::add) is unchanged.
    #[inline]
    pub fn add_vartime(&self, other: &Self) -> Self {
        let mut n = [0u64; 4];
        let mut carry = 0u64;
        for ((ni, si), oi) in n.iter_mut().zip(self.n.iter()).zip(other.n.iter()) {
            let t = *si as u128 + *oi as u128 + carry as u128;
            *ni = t as u64;
            carry = (t >> 64) as u64;
        }
        let mut r = Self { n };
        // Canonical inputs => carry == 0; single subtract suffices.
        let need = (carry != 0) as u8 | r.ge_p();
        r = Fe::ct_select(need, &r.sub_p(), &r);
        r
    }

    /// Variable-time field subtraction: same value as [`sub`](Self::sub).
    /// Same canonical-input contract as [`add_vartime`](Self::add_vartime).
    #[inline]
    pub fn sub_vartime(&self, other: &Self) -> Self {
        self.add_vartime(&other.neg())
    }

    /// Variable-time Montgomery multiplication: same value as [`mul`](Self::mul).
    ///
    /// Straight-line schoolbook + SOS reduction (HAC Algorithm 14.32 shape):
    /// 16 `mac` chains fully unrolled, `#[inline(always)]` helpers, no
    /// data-dependent branches or loop-carried index arithmetic. Separate
    /// function for prover/batch paths only; the constant-time
    /// [`mul`](Self::mul) is unchanged. Inputs must be canonical (< p);
    /// output is canonical.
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
        // Schoolbook rows (16 macs).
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
        // SOS reduction rows (16 macs + 4 adcs).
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
        // Single conditional subtract (< 2p input): sbb chain (borrow is
        // 0 or all-ones mask) + masked add-back.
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

    /// Variable-time fused multiply-add: `(self * other + addend) mod p`.
    ///
    /// Separate function for batch/prover paths only. Computes the exact same
    /// value as `self.mul(other).add(addend)` via the proven primitives.
    /// NOTE: a "single REDC with the addend folded into the unreduced
    /// product" is NOT correct in Montgomery form: the product `T = A·B`
    /// needs `REDC(T) = X·Y·R`, but folding `C = Z·R` in as an integer gives
    /// `REDC(T + C) = X·Y·R + Z` (missing one factor R on the addend).
    /// Correct fusion would add `C·R`, which costs more than it saves, so
    /// this stays as REDC-then-add (the add itself has no REDC).
    /// Makes no constant-time claims; never use on secret-dependent
    /// branches. The constant-time [`mul`] is unchanged.
    pub fn mul_vartime_add(&self, other: &Self, addend: &Self) -> Self {
        self.mul_vartime(other).add_vartime(addend)
    }

    /// Montgomery product of two raw limb arrays (CIOS-style REDC).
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
            // Fixed drain over the public index range: the loop length no
            // longer depends on the carry (constant-time).
            let mut c = z >> 64;
            for tk in t.iter_mut().skip(i + 5) {
                let z = *tk as u128 + c;
                *tk = z as u64;
                c = z >> 64;
            }
        }
        // REDC: for i in 0..4, add (t[i]*INV)*p shifted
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
        let mut r = Self { n: [t[4], t[5], t[6], t[7]] };
        // CT conditional subtract p
        let need = r.ge_p();
        r = Fe::ct_select(need, &r.sub_p(), &r);
        r
    }

    pub fn square(&self) -> Self {
        self.mul(self)
    }

    /// Variable-time square: same value as [`square`](Self::square).
    /// Canonical-input contract, prover/batch paths only.
    pub fn square_vartime(&self) -> Self {
        self.mul_vartime(self)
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


    pub fn is_zero(&self) -> bool {
        self.reduce().n.iter().fold(0u64, |a, &x| a | x) == 0
    }
}

/// Reduce 8×u64 product via R = 2^256 mod modulus (no i128 overflow).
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
        // while hi > 0: add hi * (2^256 mod p) = hi * R into n
        // R provided as _r
        // Fixed-iteration residual fold (bound covers worst-case carry chain).
        for _ in 0..32 {
            let h = hi & 0xffff_ffff_ffff_ffff;
            hi >>= 64;
            let mut carry = 0u128;
            for j in 0..4 {
                let t = n[j] as u128 + h * (_r[j] as u128) + carry;
                n[j] = t as u64;
                carry = t >> 64;
            }
            hi += carry;
        }
        acc = Fe { n };
        // conditional subtract p until < p
        for _ in 0..8 {
            let need = acc.ge_mod(modulus);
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

// ---------------------------------------------------------------------------
// Scalar
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct Scalar {
    pub(crate) n: [u64; 4],
}


/// `-n^{-1} mod 2^64` for the scalar field (Montgomery reduction constant).
const SCALAR_N_INV: u64 = 0x8c46eb20ffffffff;
/// `2^512 mod n`, the Montgomery square of the radix.
const SCALAR_R2: [u64; 4] = [
    0xfc9678ff0000000f,
    0x67bb433d891a16e3,
    0x7fae231004ccf590,
    0x096d41af7ccfdaa9,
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

    /// Reduce 64 uniform LE bytes mod r (halo2 `from_uniform_bytes`
    /// semantics, e.g. `ToScalar` / PRF-expand outputs). Horner with 2^64.
    pub fn from_uniform_bytes64(uniform: &[u8; 64]) -> Self {
        let mut two64 = Self::one();
        for _ in 0..64 {
            two64 = two64.add(&two64);
        }
        let mut acc = Self::zero();
        for i in (0..8).rev() {
            let o = i * 8;
            let limb = u64::from_le_bytes([
                uniform[o],
                uniform[o + 1],
                uniform[o + 2],
                uniform[o + 3],
                uniform[o + 4],
                uniform[o + 5],
                uniform[o + 6],
                uniform[o + 7],
            ]);
            // acc = acc * 2^64 + limb (limb < 2^64 < r, fits directly).
            acc = acc.mul(&two64);
            let mut l = Self::zero();
            l.n[0] = limb;
            acc = acc.add(&l);
        }
        acc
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

    fn ge_n(&self) -> u8 {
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
    fn reduce(&self) -> Self {
        let need = self.ge_n();
        let subbed = self.sub_n();
        let mask = ((need & 1) as u64).wrapping_neg();
        let mut n = [0u64; 4];
        for ((ni, si), slf) in n.iter_mut().zip(subbed.n.iter()).zip(self.n.iter()) {
            *ni = (*si & mask) | (*slf & !mask);
        }
        Self { n }
    }
    /// Selects `a` when the low bit of `choice` is one and `b` otherwise.
    #[inline]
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
        if s.ge_n() == 1 {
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
        let mut r = Self { n };
        let need = (carry != 0) as u8 | r.ge_n();
        let subbed = r.sub_n();
        let mask = ((need & 1) as u64).wrapping_neg();
        for i in 0..4 {
            r.n[i] = (subbed.n[i] & mask) | (r.n[i] & !mask);
        }
        r.reduce()
    }
    pub fn neg(&self) -> Self {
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
        let z = self.is_zero() as u8;
        let mask = (z as u64).wrapping_neg();
        for ((ni, si), ri) in n.iter_mut().zip(self.n.iter()).zip(raw.n.iter()) {
            *ni = (*si & mask) | (*ri & !mask);
        }
        Self { n }
    }
    pub fn mul(&self, other: &Self) -> Self {
        // Two Montgomery products with the canonical-storage bridge:
        // mont(a,b) = a*b/R, then mont(mont(a,b), R2) = a*b mod n.
        // (A full Montgomery-storage migration is tracked in PERF_PHASES P1.2.)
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

    /// Reduce 64-byte little-endian integer modulo the Pallas scalar order.
    /// Output is 32-byte **little-endian** canonical scalar.
    /// Matches `PallasFq.fromBytes64` (LE BigInt mod r).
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
        let mut acc = Self::zero();
        // MSB is bit 511 of the integer = bit 63 of limbs[7]
        // Branchless: always add, select between acc+1 and acc via mask
        // (no `if bit==1` skip). Secret-safe; public-input callers pay one
        // extra masked add per bit (negligible vs MSM). Proof-hot loops that
        // need raw speed must call `sc_reduce64_le_vartime` instead.
        let one = Self::one();
        for limb_idx in (0..8).rev() {
            for bit in (0..64).rev() {
                acc = acc.add(&acc); // *2
                let b = ((limbs[limb_idx] >> bit) & 1) as u8;
                let added = acc.add(&one);
                acc = Self::ct_select(b, &added, &acc);
            }
        }
        acc
    }

    /// Variable-time twin of [`sc_reduce64_le`](Self::sc_reduce64_le) for
    /// proof/transcript paths only (public 64-byte inputs). Skips the
    /// zero-bit add. Same value, faster. Never use on secrets.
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
        if s.ge_n() == 1 {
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

impl Fe {
    /// Legendre symbol via Euler: a^((p-1)/2) → 1 square, p-1 nonsquare, 0 zero.
    /// Variable-time Legendre symbol. **Public input only.**
    pub fn legendre(&self) -> i8 {
        if self.is_zero() {
            return 0;
        }
        // (p-1)/2 exponent
        let mut exp = P_BE;
        // divide by 2: shift right 1 bit from BE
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

    /// Tonelli–Shanks sqrt for p ≡ 1 (mod 16), 2-adicity 32.
    /// Variable-time Tonelli-Shanks. **Public input only.**
    pub fn sqrt(&self) -> CurveResult<Self> {
        if self.is_zero() {
            return Ok(Fe::zero());
        }
        if self.legendre() != 1 {
            return Err(CurveError::NotInvertible);
        }
        // 5 is the smallest quadratic non-residue in this field (constant;
        // the old runtime search cost several exponentiations per sqrt).
        let z = Fe::from_u64(5);
        // p-1 = 2^S * Q, S=32
        let s = 32u32;
        // Q = (p-1)/2^32
        let mut q_bytes = P_BE;
        // subtract 1 then shift right 32 bits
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
        // shift right 32 bits = 4 bytes
        for i in (4..32).rev() {
            q_bytes[i] = q_bytes[i - 4];
        }
        for q in q_bytes.iter_mut().take(4) {
            *q = 0;
        }
        // m = S, c = z^Q, r = a^((Q+1)/2), t = a^Q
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
        // (Q+1)/2
        let mut qp1 = q_bytes;
        // add 1 then /2
        let mut carry = 1u32;
        for i in (0..32).rev() {
            let v = qp1[i] as u32 + carry;
            qp1[i] = (v & 0xff) as u8;
            carry = v >> 8;
        }
        // shift right 1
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
            // find least i such that t^(2^i) = 1
            let mut i = 1u32;
            let mut t2i = t.square();
            while t2i.ct_eq(&Fe::one()) != 1 && i < m {
                t2i = t2i.square();
                i += 1;
            }
            // b = c^(2^(m-i-1))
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
        // Sign bit of the *canonical* representative (Montgomery → normal form)
        let c = Self::mont_mul_raw(&self.n, &[1, 0, 0, 0]).reduce();
        (c.n[0] & 1) as u8
    }

    /// Pasta-compatible `sqrt_ratio(num, div)`:
    /// - if num/div is square → (1, sqrt)
    /// - if nonsquare → (0, sqrt(ROOT_OF_UNITY * num/div)) for SSWU y2 path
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
                let zeta = Self::from_raw_mont([0xa28db849bad6dbf0, 0x9083cd03d3b539df, 0xfba6b9ca9dc8448e, 0x3ec928747b89c6da]);
                match alpha.mul(&zeta).sqrt() {
                    Ok(r) => (0, r),
                    Err(_) => (0, Self::zero()),
                }
            }
        }
    }
}
