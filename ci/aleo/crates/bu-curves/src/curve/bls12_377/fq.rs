












use bu_core::ct::{ct_eq_u64, ct_select_u64};
use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::FieldElement;


const Q: [u64; 6] = [
    0x8508c00000000001,
    0x170b5d4430000000,
    0x1ef3622fba094800,
    0x1a22d9f300f5138f,
    0xc63b05c06ca1493b,
    0x1ae3a4617c510ea,
];
const Q_R2: [u64; 6] = [
    0xb786686c9400cd22,
    0x329fcaab00431b1,
    0x22a5f11162d6b46d,
    0xbfdf7d03827dc3ac,
    0x837e92f041790bf9,
    0x6dfccb1e914b88,
];
const Q0INV: u64 = 0x8508bfffffffffff;


#[derive(Clone, Copy, Debug)]
pub struct Fq {
    n: [u64; 6],
}

#[inline]
fn mac(a: u64, b: u64, c: u64, acc: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) * (c as u128) + (acc as u128);
    (t as u64, (t >> 64) as u64)
}





fn mont_mul_vartime(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let mut t = [0u64; 12];
    for i in 0..6 {
        let mut carry = 0u64;
        for j in 0..6 {
            let (lo, hi) = mac(t[i + j], a[i], b[j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        t[i + 6] = carry;
    }
    for i in 0..6 {
        let m_i = t[i].wrapping_mul(Q0INV);
        let mut carry = 0u64;
        for j in 0..6 {
            let (lo, hi) = mac(t[i + j], m_i, Q[j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        for tk in t.iter_mut().skip(i + 6) {
            let (lo, hi) = tk.overflowing_add(carry);
            *tk = lo;
            carry = u64::from(hi);
        }
    }
    let r = [t[6], t[7], t[8], t[9], t[10], t[11]];
    if ge_mask(&r, &Q) == 1 {
        sub_limbs(&r, &Q)
    } else {
        r
    }
}

fn mont_mul(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let mut t = [0u64; 12];
    for i in 0..6 {
        let mut carry = 0u64;
        for j in 0..6 {
            let (lo, hi) = mac(t[i + j], a[i], b[j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        t[i + 6] = carry;
    }

    for i in 0..6 {
        let m_i = t[i].wrapping_mul(Q0INV);
        let mut carry = 0u64;
        for j in 0..6 {
            let (lo, hi) = mac(t[i + j], m_i, Q[j], carry);
            t[i + j] = lo;
            carry = hi;
        }

        for tk in t.iter_mut().skip(i + 6) {
            let (lo, hi) = tk.overflowing_add(carry);
            *tk = lo;
            carry = u64::from(hi);
        }
    }
    let r = [t[6], t[7], t[8], t[9], t[10], t[11]];

    sub_branchless(&r, &Q)
}


fn ge_mask(a: &[u64; 6], b: &[u64; 6]) -> u64 {
    let mut borrow: u64 = 0;
    for i in 0..6 {
        let sv = a[i] as u128;
        let pv = b[i] as u128 + borrow as u128;
        borrow = (sv < pv) as u64;
    }
    borrow ^ 1
}


fn sub_branchless(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let mut r = [0u64; 6];
    let mut borrow = 0u64;
    for i in 0..6 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = u64::from(b1 | b2);
    }


    let ge = ge_mask(a, b);
    let m = ge.wrapping_neg();
    [0, 1, 2, 3, 4, 5].map(|i| (r[i] & m) | (a[i] & !m))
}

fn sub_limbs(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let mut borrow = 0u64;
    let mut n = [0u64; 6];
    for i in 0..6 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        n[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    n
}

fn add_limbs(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
    let mut carry = 0u64;
    let mut n = [0u64; 6];
    for i in 0..6 {
        let t = a[i] as u128 + b[i] as u128 + carry as u128;
        n[i] = t as u64;
        carry = (t >> 64) as u64;
    }
    n
}

impl Fq {
    pub const fn zero() -> Self {
        Self { n: [0; 6] }
    }
    pub fn one() -> Self {
        Self {
            n: mont_mul(&[1, 0, 0, 0, 0, 0], &Q_R2),
        }
    }
    pub fn from_u64(v: u64) -> Self {
        Self {
            n: mont_mul(&[v, 0, 0, 0, 0, 0], &Q_R2),
        }
    }

    pub fn from_bytes_be(bytes: &[u8; 48]) -> CurveResult<Self> {
        let mut n = [0u64; 6];
        for (i, ni) in n.iter_mut().enumerate() {
            let o = 40 - i * 8;
            *ni = u64::from_be_bytes(bytes[o..o + 8].try_into().unwrap());
        }
        if ge_mask(&n, &Q) == 1 {
            return Err(CurveError::InvalidEncoding);
        }
        Ok(Self {
            n: mont_mul(&n, &Q_R2),
        })
    }

    pub fn to_bytes_be(&self, out: &mut [u8; 48]) {

        let n = mont_mul(&self.n, &[1, 0, 0, 0, 0, 0]);
        for (i, &ni) in n.iter().enumerate() {
            let o = 40 - i * 8;
            out[o..o + 8].copy_from_slice(&ni.to_be_bytes());
        }
    }




    pub fn to_mont_limbs(&self) -> [u64; 6] {
        self.n
    }





    pub const fn from_mont_limbs(n: [u64; 6]) -> Self {
        Self { n }
    }

    pub fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        let c = core::hint::black_box(choice) & 1;
        let m = (c as u64).wrapping_neg();
        Self {
            n: [
                (a.n[0] & m) | (b.n[0] & !m),
                (a.n[1] & m) | (b.n[1] & !m),
                (a.n[2] & m) | (b.n[2] & !m),
                (a.n[3] & m) | (b.n[3] & !m),
                (a.n[4] & m) | (b.n[4] & !m),
                (a.n[5] & m) | (b.n[5] & !m),
            ],
        }
    }

















    pub fn add(&self, o: &Self) -> Self {
        let mut s = [0u64; 6];
        let mut carry = 0u64;
        for i in 0..6 {
            let t = self.n[i] as u128 + o.n[i] as u128 + carry as u128;
            s[i] = t as u64;
            carry = (t >> 64) as u64;
        }
        let mut d = [0u64; 6];
        let mut borrow = 0u64;
        for i in 0..6 {
            let (d1, b1) = s[i].overflowing_sub(Q[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            d[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        let ge = carry | (borrow ^ 1);
        let m = ge.wrapping_neg();
        let mut n = [0u64; 6];
        for i in 0..6 {
            n[i] = (d[i] & m) | (s[i] & !m);
        }
        Self { n }
    }

    pub fn neg(&self) -> Self {

        let sub = sub_limbs(&Q, &self.n);
        let is_z = (self.n.iter().fold(0u64, |a, &x| a | x) == 0) as u8;
        let c = core::hint::black_box(is_z) & 1;
        let m = (c as u64).wrapping_neg();

        let mut n = [0u64; 6];
        for i in 0..6 {
            n[i] = (self.n[i] & m) | (sub[i] & !m);
        }
        Self { n }
    }












    pub fn sub(&self, o: &Self) -> Self {
        let mut d = [0u64; 6];
        let mut borrow = 0u64;
        for i in 0..6 {
            let (d1, b1) = self.n[i].overflowing_sub(o.n[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            d[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        let mut e = [0u64; 6];
        let mut carry = 0u64;
        for i in 0..6 {
            let t = d[i] as u128 + Q[i] as u128 + carry as u128;
            e[i] = t as u64;
            carry = (t >> 64) as u64;
        }
        let m = borrow.wrapping_neg();
        let mut n = [0u64; 6];
        for i in 0..6 {
            n[i] = (e[i] & m) | (d[i] & !m);
        }
        Self { n }
    }

    pub fn mul(&self, o: &Self) -> Self {
        Self {
            n: mont_mul(&self.n, &o.n),
        }
    }

    pub fn square(&self) -> Self {
        self.mul(self)
    }

    pub fn is_zero(&self) -> bool {

        self.n.iter().fold(0u64, |a, &x| a | x) == 0
    }















    pub fn ct_eq(&self, o: &Self) -> u8 {
        let mut d = 0u64;
        for i in 0..6 {
            d |= self.n[i] ^ o.n[i];
        }
        (((d | d.wrapping_neg()) >> 63) as u8) ^ 1
    }

    pub fn invert(&self) -> CurveResult<Self> {
        if self.is_zero() {
            return Err(CurveError::NotInvertible);
        }


        let mut e = Q;
        let (lo, borrow) = e[0].overflowing_sub(2);
        e[0] = lo;
        let mut b = u64::from(borrow);
        for limb in e.iter_mut().skip(1) {
            let (lo, borrow) = limb.overflowing_sub(b);
            *limb = lo;
            b = u64::from(borrow);
        }
        Ok(self.pow_le(&e))
    }
















    pub fn sqrt(&self) -> CurveResult<Self> {
        const S: u64 = 46;

        const ODD: [u64; 6] = [
            0x7510c00000021423,
            0x88bee82520005c2d,
            0x67cc03d44e3c7bcd,
            0x1701b28524ec688b,
            0xe9185f1443ab18ec,
            0x6b8,
        ];

        const ODD_P1_HALF: [u64; 6] = [
            0xba88600000010a12,
            0xc45f741290002e16,
            0xb3e601ea271e3de6,
            0xb80d94292763445,
            0x748c2f8a21d58c76,
            0x35c,
        ];
        let z = Self::from_u64(5);
        let mut c = z.pow_le(&ODD);
        let mut r = self.pow_le(&ODD_P1_HALF);
        let mut t = self.pow_le(&ODD);
        let mut m: u64 = S;
        for _ in 0..S {
            let one = Self::one();
            let t_is_one = t.ct_eq(&one);
            let active = t_is_one ^ 1;


            let mut i: u64 = 0;
            let mut found = t_is_one;
            let mut cur = t;
            for j in 1..=S {
                cur = cur.square();
                let hit = cur.ct_eq(&one);
                let take = hit & (found ^ 1);
                i = ct_select_u64(take, j, i);
                found |= hit;
            }
            let e = m.saturating_sub(i.saturating_add(1));

            let mut b_pow = c;
            let mut b = one;
            for k in 0..S {
                let eq = ct_eq_u64(k, e);
                b = Self::ct_select(eq, &b_pow, &b);
                b_pow = b_pow.square();
            }
            let b_sq = b.square();
            r = Self::ct_select(active, &r.mul(&b), &r);
            c = Self::ct_select(active, &b_sq, &c);
            t = Self::ct_select(active, &t.mul(&b_sq), &t);
            m = ct_select_u64(active, i, m);
        }
        if r.square().ct_eq(self) == 1 {
            Ok(r)
        } else {
            Err(CurveError::NotInvertible)
        }
    }


    pub(crate) fn pow_le(&self, exp: &[u64; 6]) -> Self {


        let mut base = *self;
        let mut r = Self::one();
        for &limb in exp {
            for i in 0..64 {
                let sq = base.square();
                let mulled = r.mul(&base);
                let bit_set = ((limb >> i) & 1) as u8;
                let c = core::hint::black_box(bit_set) & 1;
                let m = (c as u64).wrapping_neg();
                let mut n = [0u64; 6];
                for ((ni, &mi), &ri) in n.iter_mut().zip(mulled.n.iter()).zip(r.n.iter()) {
                    *ni = (mi & m) | (ri & !m);
                }
                r = Self { n };
                base = sq;
            }
        }
        r
    }





    pub fn add_vartime(&self, o: &Self) -> Self {
        let n = add_limbs(&self.n, &o.n);
        Self {
            n: if ge_mask(&n, &Q) == 1 {
                sub_limbs(&n, &Q)
            } else {
                n
            },
        }
    }




    pub fn sub_vartime(&self, o: &Self) -> Self {
        let mut n = [0u64; 6];
        let mut borrow = 0u64;
        for i in 0..6 {
            let (d1, b1) = self.n[i].overflowing_sub(o.n[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            n[i] = d2;
            borrow = u64::from(b1 | b2);
        }
        Self {
            n: if borrow == 1 {
                add_limbs(&n, &Q)
            } else {
                n
            },
        }
    }



    pub fn mul_vartime(&self, o: &Self) -> Self {
        Self {
            n: mont_mul_vartime(&self.n, &o.n),
        }
    }




    pub fn square_vartime(&self) -> Self {
        self.mul_vartime(self)
    }














    pub fn invert_vartime(&self) -> CurveResult<Self> {
        if self.is_zero() {
            return Err(CurveError::NotInvertible);
        }

        let mut e = Q;
        let (lo, borrow) = e[0].overflowing_sub(2);
        e[0] = lo;
        let mut b = u64::from(borrow);
        for limb in e.iter_mut().skip(1) {
            let (lo, borrow) = limb.overflowing_sub(b);
            *limb = lo;
            b = u64::from(borrow);
        }
        let mut table = [Self::one(); 16];
        for i in 1..16 {
            table[i] = table[i - 1].mul_vartime(self);
        }
        let mut r = Self::one();
        for ni in (0..96).rev() {
            let w = ((e[ni / 16] >> ((ni % 16) * 4)) & 0xf) as usize;
            for _ in 0..4 {
                r = r.square_vartime();
            }
            if w != 0 {
                r = r.mul_vartime(&table[w]);
            }
        }
        Ok(r)
    }
}

impl FieldElement for Fq {
    const BYTES: usize = 48;
    fn zero() -> Self {
        Fq::zero()
    }
    fn one() -> Self {
        Fq::one()
    }
    fn add(&self, rhs: &Self) -> Self {
        Fq::add(self, rhs)
    }
    fn sub(&self, rhs: &Self) -> Self {
        Fq::sub(self, rhs)
    }
    fn neg(&self) -> Self {
        Fq::neg(self)
    }
    fn mul(&self, rhs: &Self) -> Self {
        Fq::mul(self, rhs)
    }
    fn square(&self) -> Self {
        Fq::square(self)
    }
    fn invert(&self) -> CurveResult<Self> {
        Fq::invert(self)
    }
    fn from_bytes(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 48 {
            return Err(CurveError::InvalidLength);
        }
        let mut b = [0u8; 48];
        b.copy_from_slice(bytes);
        Fq::from_bytes_be(&b)
    }
    fn to_bytes(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 48 {
            return Err(CurveError::InvalidLength);
        }
        let mut b = [0u8; 48];
        self.to_bytes_be(&mut b);
        out.copy_from_slice(&b);
        Ok(())
    }
    fn ct_eq(&self, other: &Self) -> u8 {
        Fq::ct_eq(self, other)
    }
    fn is_zero(&self) -> bool {
        Fq::is_zero(self)
    }
}
