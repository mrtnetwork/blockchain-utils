/// Group order L (little-endian bytes).
pub const L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// 2^256 mod L (little-endian) = 2^256 - L.
const LAMBDA_LE: [u8; 32] = [
    0x1d, 0x95, 0x98, 0x8d, 0x74, 0x31, 0xec, 0xd6, 0x70, 0xcf, 0x7d, 0x73, 0xf4, 0x5b, 0xef, 0xc6,
    0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f,
];

#[derive(Clone, Copy, Debug)]
pub struct Scalar {
    pub d: [u32; 8],
}

impl Scalar {
    /// Reduce 64-byte LE integer mod L (SHA-512 digest → scalar).
    ///
    /// Same as Monero / ref10 [`sc_reduce`] / `sc_reduce64`: 64-byte little-endian
    /// integer → canonical 32-byte scalar mod L.
    pub fn from_bytes_wide(bytes: &[u8; 64]) -> Self {
        let mut acc = [0u64; 64];
        for i in 0..64 {
            acc[i] = bytes[i] as u64;
        }
        reduce_64_bytes_mod_l(&acc)
    }

    /// Monero `sc_reduce` / `sc_reduce64`: reduce a 64-byte little-endian integer modulo L.
    #[inline]
    pub fn sc_reduce64(bytes: &[u8; 64]) -> Self {
        Self::from_bytes_wide(bytes)
    }

    pub fn to_bytes_le(&self, out: &mut [u8; 32]) {
        for i in 0..8 {
            let o = i * 4;
            out[o..o + 4].copy_from_slice(&self.d[i].to_le_bytes());
        }
    }

    fn limbs_l() -> [u32; 8] {
        let mut d = [0u32; 8];
        for (i, di) in d.iter_mut().enumerate() {
            let o = i * 4;
            *di = u32::from_le_bytes([L_LE[o], L_LE[o + 1], L_LE[o + 2], L_LE[o + 3]]);
        }
        d
    }

    /// Constant-time compare ≥ L → 1 if ≥, 0 otherwise.
    /// Branchless flag accumulation (no `if` on secret limbs).
    fn ct_gte_l(&self) -> u8 {
        let l = Self::limbs_l();
        let mut gt = 0u8;
        let mut eq = 1u8;
        for i in (0..8).rev() {
            let a = self.d[i];
            let b = l[i];
            let a_gt_b = u8::from(a > b);
            let a_eq_b = u8::from(a == b);
            gt |= eq & a_gt_b;
            eq &= a_eq_b;
        }
        gt | eq
    }

    fn sub_l(&self) -> Self {
        let l = Self::limbs_l();
        let mut borrow = 0i64;
        let mut d = [0u32; 8];
        for i in 0..8 {
            let t = self.d[i] as i64 - l[i] as i64 - borrow;
            d[i] = t as u32;
            // Branchless borrow: 1 if t < 0 else 0 (arithmetic shift, no `if`).
            borrow = (t >> 63) & 1;
            // i64::from(t<0) compiles to setcc (branchless) but keep explicit
            // arithmetic form so the intent survives opt-level changes.
        }
        Self { d }
    }

    /// Conditional subtract L if ≥ L (branching on public reduction flag is avoided via select).
    fn reduce_once(&self) -> Self {
        let need = self.ct_gte_l();
        let subbed = self.sub_l();
        Self::ct_select(need, &subbed, self)
    }

    pub fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        let choice = core::hint::black_box(choice) & 1;
        let mut d = [0u32; 8];
        let mask = (choice as u32).wrapping_neg();
        for ((di, ai), bi) in d.iter_mut().zip(a.d.iter()).zip(b.d.iter()) {
            *di = (*ai & mask) | (*bi & !mask);
        }
        Self { d }
    }
}

fn reduce_64_bytes_mod_l(acc: &[u64; 64]) -> Scalar {
    let mut limbs = [0u64; 8];
    for (i, li) in limbs.iter_mut().enumerate() {
        let o = i * 8;
        *li = u64::from_le_bytes([
            acc[o] as u8,
            acc[o + 1] as u8,
            acc[o + 2] as u8,
            acc[o + 3] as u8,
            acc[o + 4] as u8,
            acc[o + 5] as u8,
            acc[o + 6] as u8,
            acc[o + 7] as u8,
        ]);
    }
    let mut lam = [0u64; 4];
    for (i, li) in lam.iter_mut().enumerate() {
        let o = i * 8;
        *li = u64::from_le_bytes([
            LAMBDA_LE[o],
            LAMBDA_LE[o + 1],
            LAMBDA_LE[o + 2],
            LAMBDA_LE[o + 3],
            LAMBDA_LE[o + 4],
            LAMBDA_LE[o + 5],
            LAMBDA_LE[o + 6],
            LAMBDA_LE[o + 7],
        ]);
    }
    for _ in 0..96 {
        let lo = [limbs[0], limbs[1], limbs[2], limbs[3]];
        let hi = [limbs[4], limbs[5], limbs[6], limbs[7]];
        let mut prod = [0u128; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let t = prod[i + j] + (hi[i] as u128) * (lam[j] as u128) + carry;
                prod[i + j] = t & 0xffff_ffff_ffff_ffff;
                carry = t >> 64;
            }
            for pr in prod.iter_mut().skip(i + 4) {
                let t = *pr + carry;
                *pr = t & 0xffff_ffff_ffff_ffff;
                carry = t >> 64;
            }
        }
        let mut carry = 0u128;
        for i in 0..4 {
            let t = prod[i] + lo[i] as u128 + carry;
            prod[i] = t & 0xffff_ffff_ffff_ffff;
            carry = t >> 64;
        }
        for pr in prod.iter_mut().skip(4) {
            let t = *pr + carry;
            *pr = t & 0xffff_ffff_ffff_ffff;
            carry = t >> 64;
        }
        for i in 0..8 {
            limbs[i] = prod[i] as u64;
        }
    }
    let mut d = [0u32; 8];
    for i in 0..4 {
        let v = limbs[i];
        d[i * 2] = v as u32;
        d[i * 2 + 1] = (v >> 32) as u32;
    }
    let mut r = Scalar { d };
    for _ in 0..16 {
        r = r.reduce_once();
    }
    r
}
