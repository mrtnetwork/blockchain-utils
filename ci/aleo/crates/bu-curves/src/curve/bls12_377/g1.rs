




























use super::fq::Fq;
use super::fr::Fr;
use bu_core::ct::{ct_eq_u8, ct_lt_u8, ct_select_u8};
use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::CurvePoint;



const R_MINUS_1_BE: [u8; 32] = [
    0x12, 0xab, 0x65, 0x5e, 0x9a, 0x2c, 0xa5, 0x56, 0x60, 0xb4, 0x4d, 0x1e, 0x5c, 0x37, 0xb0,
    0x01, 0x59, 0xaa, 0x76, 0xfe, 0xd0, 0x00, 0x00, 0x01, 0x0a, 0x11, 0x80, 0x00, 0x00, 0x00,
    0x00, 0x00,
];









const G1_GEN_X_MONT: [u64; 6] = [
    0x1042a645ec301b95,
    0x5a990780c1060f28,
    0x684a8ab3a9007a5b,
    0x1c35a184257ba63f,
    0xb2b2abd2fea8e32e,
    0x017df3a223fb2017,
];

const G1_GEN_Y_MONT: [u64; 6] = [
    0xbc5a1ae8e2801ab9,
    0xd4f3c861cbfe13b0,
    0xecdd5ffc4e949f13,
    0x8f87199b7503667d,
    0x0f0b1b837dc4fe1c,
    0x004bcc7e053eaabe,
];



fn fq_is_lex_larger_than_neg(y: &Fq) -> u8 {
    let neg = y.neg();
    let mut a = [0u8; 48];
    let mut b = [0u8; 48];
    y.to_bytes_be(&mut a);
    neg.to_bytes_be(&mut b);
    let mut gt = 0u8;
    let mut still_eq = 1u8;
    for i in 0..48 {
        let eq = ct_eq_u8(a[i], b[i]);
        let larger = ct_lt_u8(b[i], a[i]);
        gt |= still_eq & (eq ^ 1) & larger;
        still_eq &= eq;
    }
    gt
}





#[derive(Clone, Copy, Debug)]
pub struct Jac {
    pub x: Fq,
    pub y: Fq,
    pub z: Fq,
    pub infinity: u8,
}

impl Jac {
    fn identity() -> Self {
        Self {
            x: Fq::zero(),
            y: Fq::one(),
            z: Fq::zero(),
            infinity: 1,
        }
    }

    fn ct_is_identity(&self) -> u8 {
        self.infinity | self.z.ct_eq(&Fq::zero())
    }

    fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        let c = choice & 1;
        Self {
            x: Fq::ct_select(c, &a.x, &b.x),
            y: Fq::ct_select(c, &a.y, &b.y),
            z: Fq::ct_select(c, &a.z, &b.z),
            infinity: ct_select_u8(c, a.infinity, b.infinity),
        }
    }

    fn double(&self) -> Self {



        let xx = self.x.square();
        let yy = self.y.square();
        let yyyy = yy.square();

        let s = self.x.add(&yy).square().sub(&xx).sub(&yyyy);
        let s = s.add(&s);

        let m = xx.add(&xx).add(&xx);

        let t = m.square().sub(&s).sub(&s);
        let x3 = t;

        let yyyy8 = yyyy.add(&yyyy);
        let yyyy8 = yyyy8.add(&yyyy8);
        let yyyy8 = yyyy8.add(&yyyy8);
        let y3 = m.mul(&s.sub(&t)).sub(&yyyy8);

        let z3 = self.y.add(&self.y).mul(&self.z);
        let computed = Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        };
        let y_zero = self.y.ct_eq(&Fq::zero());
        Self::ct_select(self.ct_is_identity() | y_zero, &Self::identity(), &computed)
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
        let z3_factor = self.z.mul(&other.z);
        let h2 = h.square();
        let h3 = h2.mul(&h);
        let u1h2 = u1.mul(&h2);
        let x3 = r.square().sub(&h3).sub(&u1h2).sub(&u1h2);
        let y3 = r.mul(&u1h2.sub(&x3)).sub(&s1.mul(&h3));
        let z3 = z3_factor.mul(&h);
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
        out = Self::ct_select(self.ct_is_identity(), other, &out);
        out = Self::ct_select(
            other.ct_is_identity() & (self.ct_is_identity() ^ 1),
            self,
            &out,
        );
        out
    }

    fn neg(&self) -> Self {
        let n = Self {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
            infinity: self.infinity,
        };
        Self::ct_select(self.ct_is_identity(), self, &n)
    }



    fn mul(&self, scalar: &Fr) -> Self {
        let mut sb = [0u8; 32];
        scalar.to_bytes_be(&mut sb);
        let bit = |i: usize| -> u8 {
            if i >= 256 {
                0
            } else {
                (sb[31 - i / 8] >> (i & 7)) & 1
            }
        };
        let mut table = [Self::identity(); 32];
        table[1] = *self;
        for i in 2..32 {
            if i & 1 == 0 {
                table[i] = table[i / 2].double();
            } else {
                table[i] = table[i - 1].add(self);
            }
        }
        let mut r = Self::identity();
        for w in (0..51).rev() {
            r = r.double().double().double().double().double();
            let mut bits = 0u8;
            for b in 0..5 {
                bits |= (bit(w * 5 + b) & 1) << b;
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







    fn double_vartime(&self) -> Self {
        if self.infinity == 1 || self.z.is_zero() || self.y.is_zero() {
            return Self::identity();
        }
        let xx = self.x.square_vartime();
        let yy = self.y.square_vartime();
        let yyyy = yy.square_vartime();
        let s = self
            .x
            .add_vartime(&yy)
            .square_vartime()
            .sub_vartime(&xx)
            .sub_vartime(&yyyy);
        let s = s.add_vartime(&s);
        let m = xx.add_vartime(&xx).add_vartime(&xx);
        let t = m.square_vartime().sub_vartime(&s).sub_vartime(&s);
        let yyyy8 = yyyy.add_vartime(&yyyy);
        let yyyy8 = yyyy8.add_vartime(&yyyy8);
        let yyyy8 = yyyy8.add_vartime(&yyyy8);
        let y3 = m.mul_vartime(&s.sub_vartime(&t)).sub_vartime(&yyyy8);
        let z3 = self.y.add_vartime(&self.y).mul_vartime(&self.z);
        Self {
            x: t,
            y: y3,
            z: z3,
            infinity: 0,
        }
    }






    fn add_vartime(&self, other: &Self) -> Self {
        if self.infinity == 1 || self.z.is_zero() {
            return *other;
        }
        if other.infinity == 1 || other.z.is_zero() {
            return *self;
        }
        let z1sq = self.z.square_vartime();
        let z2sq = other.z.square_vartime();
        let u1 = self.x.mul_vartime(&z2sq);
        let u2 = other.x.mul_vartime(&z1sq);
        let s1 = self.y.mul_vartime(&z2sq.mul_vartime(&other.z));
        let s2 = other.y.mul_vartime(&z1sq.mul_vartime(&self.z));
        let h = u2.sub_vartime(&u1);
        let r = s2.sub_vartime(&s1);
        if h.is_zero() {
            if r.is_zero() {
                return self.double_vartime();
            }
            return Self::identity();
        }
        let h2 = h.square_vartime();
        let h3 = h2.mul_vartime(&h);
        let u1h2 = u1.mul_vartime(&h2);
        let x3 = r
            .square_vartime()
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









    fn mul_vartime(&self, scalar: &Fr) -> Self {
        if self.infinity == 1 || self.z.is_zero() {
            return Self::identity();
        }
        let mut sb = [0u8; 32];
        scalar.to_bytes_be(&mut sb);
        let bit = |i: usize| -> u8 {
            if i >= 256 {
                0
            } else {
                (sb[31 - i / 8] >> (i & 7)) & 1
            }
        };
        let mut table = [Self::identity(); 32];
        table[1] = *self;
        for i in 2..32 {
            if i & 1 == 0 {
                table[i] = table[i / 2].double_vartime();
            } else {
                table[i] = table[i - 1].add_vartime(self);
            }
        }
        let mut acc = Self::identity();
        let mut started = false;
        for w in (0..51).rev() {
            let mut digit = 0u8;
            for b in 0..5 {
                digit |= (bit(w * 5 + b) & 1) << b;
            }
            if !started {
                if digit == 0 {
                    continue;
                }
                acc = table[digit as usize];
                started = true;
                continue;
            }
            acc = acc
                .double_vartime()
                .double_vartime()
                .double_vartime()
                .double_vartime()
                .double_vartime();
            if digit != 0 {
                acc = acc.add_vartime(&table[digit as usize]);
            }
        }
        acc
    }

    #[allow(clippy::wrong_self_convention)]
    fn to_affine(&self) -> CurveResult<(Fq, Fq)> {
        if self.ct_is_identity() == 1 {
            return Err(CurveError::InvalidPoint);
        }
        let z_inv = self.z.invert()?;
        let z2 = z_inv.square();
        let z3 = z2.mul(&z_inv);
        Ok((self.x.mul(&z2), self.y.mul(&z3)))
    }
}


#[derive(Clone, Copy, Debug)]
pub struct G1Point {
    pub inner: Jac,
}

impl G1Point {




    pub fn generator() -> Self {
        Self {
            inner: Jac {
                x: Fq::from_mont_limbs(G1_GEN_X_MONT),
                y: Fq::from_mont_limbs(G1_GEN_Y_MONT),
                z: Fq::one(),
                infinity: 0,
            },
        }
    }



    pub fn from_affine(x: Fq, y: Fq) -> Self {
        Self {
            inner: Jac {
                x,
                y,
                z: Fq::one(),
                infinity: 0,
            },
        }
    }


    pub fn to_affine(&self) -> CurveResult<(Fq, Fq)> {
        self.inner.to_affine()
    }















    pub fn mul_vartime(&self, scalar: &Fr) -> Self {
        Self {
            inner: self.inner.mul_vartime(scalar),
        }
    }






    fn in_prime_subgroup(&self) -> bool {
        if self.inner.ct_is_identity() == 1 {
            return true;
        }
        let s = Fr::from_bytes_be(&R_MINUS_1_BE).unwrap_or_else(|_| Fr::zero());
        self.inner.mul(&s).add(&self.inner).ct_is_identity() == 1
    }









    pub fn to_bytes_compressed_official(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 48 {
            return Err(CurveError::InvalidLength);
        }
        let is_id = self.inner.ct_is_identity();
        let zinv = self.inner.z.invert().unwrap_or(Fq::zero());
        let z2 = zinv.square();
        let z3 = z2.mul(&zinv);
        let x = self.inner.x.mul(&z2);
        let y = self.inner.y.mul(&z3);

        let mut be = [0u8; 48];
        x.to_bytes_be(&mut be);
        let mut xb = [0u8; 48];
        for i in 0..48 {
            xb[i] = be[47 - i];
        }
        xb[47] |= ct_select_u8(fq_is_lex_larger_than_neg(&y), 0x80, 0);
        for i in 0..48 {
            let idb = if i == 47 { 0x40 } else { 0 };
            out[i] = ct_select_u8(is_id, idb, xb[i]);
        }
        Ok(())
    }









    pub fn from_bytes_compressed_official(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 48 {
            return Err(CurveError::InvalidLength);
        }
        let mut xb = [0u8; 48];
        xb.copy_from_slice(bytes);
        let flags = xb[47];
        let positive = (flags & 0x80) != 0;
        let infinity = (flags & 0x40) != 0;
        if positive && infinity {
            return Err(CurveError::InvalidPoint);
        }
        xb[47] &= !0xc0;

        let mut be = [0u8; 48];
        for i in 0..48 {
            be[i] = xb[47 - i];
        }
        let x = Fq::from_bytes_be(&be)?;
        if infinity {
            if x.ct_eq(&Fq::zero()) == 1 {
                return Ok(Self::identity());
            }
            return Err(CurveError::InvalidPoint);
        }
        let y2 = x.square().mul(&x).add(&Fq::one());
        let mut y = y2.sqrt().map_err(|_| CurveError::InvalidPoint)?;
        y = Fq::ct_select(
            fq_is_lex_larger_than_neg(&y) ^ u8::from(positive),
            &y.neg(),
            &y,
        );
        if positive && y.ct_eq(&Fq::zero()) == 1 {
            return Err(CurveError::InvalidPoint);
        }
        let p = Self::from_affine(x, y);
        if !p.in_prime_subgroup() {
            return Err(CurveError::InvalidPoint);
        }
        Ok(p)
    }
}

impl CurvePoint for G1Point {
    type Scalar = Fr;
    const COMPRESSED_BYTES: usize = 48;
    const UNCOMPRESSED_BYTES: usize = 96;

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
        if bytes.len() == 48 {

            let mut xb = [0u8; 48];
            xb.copy_from_slice(bytes);
            let flags = xb[0];

            if (flags & 0x80) == 0 {
                return Err(CurveError::InvalidPoint);
            }
            if (flags & 0x40) != 0 {

                if (flags & 0x20) != 0 {
                    return Err(CurveError::InvalidPoint);
                }
                xb[0] &= 0x1f;
                if xb.iter().all(|&b| b == 0) {
                    return Ok(Self::identity());
                }
                return Err(CurveError::InvalidPoint);
            }
            xb[0] &= 0x1f;
            let x = Fq::from_bytes_be(&xb)?;

            let y2 = x.square().mul(&x).add(&Fq::one());
            let mut y = y2.sqrt().map_err(|_| CurveError::InvalidPoint)?;

            let want_large = (flags >> 5) & 1;
            y = Fq::ct_select(
                fq_is_lex_larger_than_neg(&y) ^ want_large,
                &y.neg(),
                &y,
            );
            let p = Self::from_affine(x, y);
            if !p.in_prime_subgroup() {
                return Err(CurveError::InvalidPoint);
            }
            return Ok(p);
        }
        if bytes.len() == 96 {

            if bytes.iter().all(|&b| b == 0) {
                return Ok(Self::identity());
            }
            let mut xb = [0u8; 48];
            let mut yb = [0u8; 48];
            xb.copy_from_slice(&bytes[0..48]);
            yb.copy_from_slice(&bytes[48..96]);
            let x = Fq::from_bytes_be(&xb)?;
            let y = Fq::from_bytes_be(&yb)?;
            let rhs = x.square().mul(&x).add(&Fq::one());
            if y.square().ct_eq(&rhs) == 0 {
                return Err(CurveError::InvalidPoint);
            }
            let p = Self::from_affine(x, y);
            if !p.in_prime_subgroup() {
                return Err(CurveError::InvalidPoint);
            }
            return Ok(p);
        }
        Err(CurveError::InvalidLength)
    }
    fn to_bytes_compressed(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 48 {
            return Err(CurveError::InvalidLength);
        }
        let is_id = self.inner.ct_is_identity();
        let zinv = self.inner.z.invert().unwrap_or(Fq::zero());
        let z2 = zinv.square();
        let z3 = z2.mul(&zinv);
        let x = self.inner.x.mul(&z2);
        let y = self.inner.y.mul(&z3);
        let mut xb = [0u8; 48];
        x.to_bytes_be(&mut xb);
        xb[0] |= 0x80;
        xb[0] |= ct_select_u8(fq_is_lex_larger_than_neg(&y), 0x20, 0);
        for i in 0..48 {
            let idb = if i == 0 { 0xc0 } else { 0 };
            out[i] = ct_select_u8(is_id, idb, xb[i]);
        }
        Ok(())
    }
    fn to_bytes_uncompressed(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 96 {
            return Err(CurveError::InvalidLength);
        }
        let is_id = self.inner.ct_is_identity();
        let zinv = self.inner.z.invert().unwrap_or(Fq::zero());
        let z2 = zinv.square();
        let z3 = z2.mul(&zinv);
        let x = self.inner.x.mul(&z2);
        let y = self.inner.y.mul(&z3);
        let mut xb = [0u8; 48];
        let mut yb = [0u8; 48];
        x.to_bytes_be(&mut xb);
        y.to_bytes_be(&mut yb);
        for i in 0..48 {
            out[i] = ct_select_u8(is_id, 0, xb[i]);
            out[48 + i] = ct_select_u8(is_id, 0, yb[i]);
        }
        Ok(())
    }
}
