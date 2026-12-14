









































use super::fq::Fq;
use super::fp2::Fp2;
use super::fr::Fr;
use bu_core::ct::{ct_eq_u8, ct_lt_u8, ct_select_u8};
use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::CurvePoint;


const R_MINUS_1_BE: [u8; 32] = [
    0x12, 0xab, 0x65, 0x5e, 0x9a, 0x2c, 0xa5, 0x56, 0x60, 0xb4, 0x4d, 0x1e, 0x5c, 0x37, 0xb0,
    0x01, 0x59, 0xaa, 0x76, 0xfe, 0xd0, 0x00, 0x00, 0x01, 0x0a, 0x11, 0x80, 0x00, 0x00, 0x00,
    0x00, 0x00,
];









const G2_GEN_X0_MONT: [u64; 6] = [
    0x135aa022b2cfca6d,
    0x999f96bda0ba2863,
    0x3b258618049d2570,
    0xbac1c55937f7601d,
    0x2c17e3ff160b0eba,
    0x01243de061311156,
];

const G2_GEN_X1_MONT: [u64; 6] = [
    0xafdc38392bf627a2,
    0x2fe64cfbc2169752,
    0x83a7358ef1e17646,
    0x45d36f92e6d52a7e,
    0x88d14c88f6420d6d,
    0x00e0e47c5bd94f8e,
];

const G2_GEN_Y0_MONT: [u64; 6] = [
    0x19c08814fe5b5ef8,
    0x297c67ed43980256,
    0x874aef39cfa274a8,
    0x2c7a13e83ca72dfa,
    0xe54547d6b6e40f15,
    0x00dbfac4a60e9ab3,
];

const G2_GEN_Y1_MONT: [u64; 6] = [
    0x1543371f59f2193c,
    0xc9c52a35b505c4ff,
    0x96480bcebbf1a70f,
    0xcb831ef86668452b,
    0x06b4abbee4c10a6d,
    0x0105fbcdf64e4d98,
];



fn five_mul(x: &Fq) -> Fq {
    let t = x.add(x);
    t.add(&t).add(x)
}




fn twist_b() -> Fp2 {
    let inv5 = Fq::from_u64(5).invert().unwrap_or(Fq::zero());
    Fp2 {
        c0: Fq::zero(),
        c1: inv5.neg(),
    }
}
















fn fp2_sqrt(a: &Fp2) -> CurveResult<Fp2> {
    let norm = a.c0.square().add(&five_mul(&a.c1.square()));
    let delta = norm.sqrt().unwrap_or(Fq::zero());
    let inv2 = Fq::from_u64(2).invert().unwrap_or(Fq::zero());
    let inv5 = Fq::from_u64(5).invert().unwrap_or(Fq::zero());
    let mut result = Fp2::zero();
    let mut found = 0u8;
    for sigma in [delta, delta.neg()] {
        let s2 = a.c0.add(&sigma).mul(&inv2);
        let s = s2.sqrt().unwrap_or(Fq::zero());
        let s_nonzero = s.ct_eq(&Fq::zero()) ^ 1;
        let two_s = s.add(&s);
        let t_div = a.c1.mul(&two_s.invert().unwrap_or(Fq::zero()));
        let t_sq = sigma.sub(&s2).mul(&inv5);
        let t_root = t_sq.sqrt().unwrap_or(Fq::zero());
        let t = Fq::ct_select(s_nonzero, &t_div, &t_root);
        let cand = Fp2 { c0: s, c1: t };
        let valid = cand.square().ct_eq(a);
        let take = valid & (found ^ 1);
        result = Fp2::ct_select(take, &cand, &result);
        found |= valid;
    }
    if found == 1 {
        Ok(result)
    } else {
        Err(CurveError::NotInvertible)
    }
}




fn fp2_is_lex_larger_than_neg(y: &Fp2) -> u8 {
    let neg = y.neg();
    let mut a = [0u8; 96];
    let mut b = [0u8; 96];
    let mut t = [0u8; 48];
    y.c1.to_bytes_be(&mut t);
    a[0..48].copy_from_slice(&t);
    y.c0.to_bytes_be(&mut t);
    a[48..96].copy_from_slice(&t);
    neg.c1.to_bytes_be(&mut t);
    b[0..48].copy_from_slice(&t);
    neg.c0.to_bytes_be(&mut t);
    b[48..96].copy_from_slice(&t);
    let mut gt = 0u8;
    let mut still_eq = 1u8;
    for i in 0..96 {
        let eq = ct_eq_u8(a[i], b[i]);
        let larger = ct_lt_u8(b[i], a[i]);
        gt |= still_eq & (eq ^ 1) & larger;
        still_eq &= eq;
    }
    gt
}


#[derive(Clone, Copy, Debug)]
pub(crate) struct Jac2 {
    pub(crate) x: Fp2,
    pub(crate) y: Fp2,
    pub(crate) z: Fp2,
    pub(crate) infinity: u8,
}

impl Jac2 {
    fn identity() -> Self {
        Self {
            x: Fp2::zero(),
            y: Fp2::one(),
            z: Fp2::zero(),
            infinity: 1,
        }
    }

    fn ct_is_identity(&self) -> u8 {
        self.infinity | self.z.ct_eq(&Fp2::zero())
    }

    fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        let c = choice & 1;
        Self {
            x: Fp2::ct_select(c, &a.x, &b.x),
            y: Fp2::ct_select(c, &a.y, &b.y),
            z: Fp2::ct_select(c, &a.z, &b.z),
            infinity: ct_select_u8(c, a.infinity, b.infinity),
        }
    }

    fn double(&self) -> Self {



        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();

        let d = self.x.add(&b).square().sub(&a).sub(&c);
        let d = d.add(&d);
        let e = a.add(&a).add(&a);
        let f = e.square();
        let x3 = f.sub(&d).sub(&d);

        let eight_c = {
            let t = c.add(&c);
            let t = t.add(&t);
            t.add(&t)
        };
        let y3 = e.mul(&d.sub(&x3)).sub(&eight_c);

        let z3 = self.y.mul(&self.z);
        let z3 = z3.add(&z3);
        let y_zero = self.y.ct_eq(&Fp2::zero());
        let out = Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        };
        Self::ct_select(self.ct_is_identity() | y_zero, &Self::identity(), &out)
    }

    fn add(&self, o: &Self) -> Self {

        let z1sq = self.z.square();
        let z2sq = o.z.square();
        let u1 = self.x.mul(&z2sq);
        let u2 = o.x.mul(&z1sq);
        let z1cu = z1sq.mul(&self.z);
        let z2cu = z2sq.mul(&o.z);
        let s1 = self.y.mul(&z2cu);
        let s2 = o.y.mul(&z1cu);
        let h = u2.sub(&u1);
        let r = s2.sub(&s1);
        let h2 = h.square();
        let h3 = h2.mul(&h);
        let u1h2 = u1.mul(&h2);
        let x3 = r.square().sub(&h3).sub(&u1h2).sub(&u1h2);
        let y3 = r.mul(&u1h2.sub(&x3)).sub(&s1.mul(&h3));
        let z3 = self.z.mul(&o.z).mul(&h);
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
        let self_id = self.ct_is_identity();
        let o_id = o.ct_is_identity();
        out = Self::ct_select(self_id, o, &out);
        out = Self::ct_select(o_id & (self_id ^ 1), self, &out);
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
        let a = self.x.square_vartime();
        let b = self.y.square_vartime();
        let c = b.square_vartime();
        let d = self
            .x
            .add_vartime(&b)
            .square_vartime()
            .sub_vartime(&a)
            .sub_vartime(&c);
        let d = d.add_vartime(&d);
        let e = a.add_vartime(&a).add_vartime(&a);
        let f = e.square_vartime();
        let x3 = f.sub_vartime(&d).sub_vartime(&d);
        let eight_c = {
            let t = c.add_vartime(&c);
            let t = t.add_vartime(&t);
            t.add_vartime(&t)
        };
        let y3 = e.mul_vartime(&d.sub_vartime(&x3)).sub_vartime(&eight_c);
        let z3 = self.y.mul_vartime(&self.z);
        let z3 = z3.add_vartime(&z3);
        Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: 0,
        }
    }







    fn add_vartime(&self, o: &Self) -> Self {
        if self.infinity == 1 || self.z.is_zero() {
            return *o;
        }
        if o.infinity == 1 || o.z.is_zero() {
            return *self;
        }
        let z1sq = self.z.square_vartime();
        let z2sq = o.z.square_vartime();
        let u1 = self.x.mul_vartime(&z2sq);
        let u2 = o.x.mul_vartime(&z1sq);
        let s1 = self.y.mul_vartime(&z2sq.mul_vartime(&o.z));
        let s2 = o.y.mul_vartime(&z1sq.mul_vartime(&self.z));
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
        let z3 = self.z.mul_vartime(&o.z).mul_vartime(&h);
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
    fn to_affine(&self) -> CurveResult<(Fp2, Fp2)> {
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
pub struct G2Point {
    pub(crate) inner: Jac2,
}

impl G2Point {




    pub fn generator() -> Self {
        Self {
            inner: Jac2 {
                x: Fp2 {
                    c0: Fq::from_mont_limbs(G2_GEN_X0_MONT),
                    c1: Fq::from_mont_limbs(G2_GEN_X1_MONT),
                },
                y: Fp2 {
                    c0: Fq::from_mont_limbs(G2_GEN_Y0_MONT),
                    c1: Fq::from_mont_limbs(G2_GEN_Y1_MONT),
                },
                z: Fp2::one(),
                infinity: 0,
            },
        }
    }



    pub fn from_affine(x: Fp2, y: Fp2) -> Self {
        Self {
            inner: Jac2 {
                x,
                y,
                z: Fp2::one(),
                infinity: 0,
            },
        }
    }


    pub fn to_affine(&self) -> CurveResult<(Fp2, Fp2)> {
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
        if out.len() != 96 {
            return Err(CurveError::InvalidLength);
        }
        let is_id = self.ct_is_identity();
        let zinv = self.inner.z.invert().unwrap_or(Fp2::zero());
        let z2 = zinv.square();
        let z3 = z2.mul(&zinv);
        let x = self.inner.x.mul(&z2);
        let y = self.inner.y.mul(&z3);

        let mut be = [0u8; 48];
        x.c0.to_bytes_be(&mut be);
        for i in 0..48 {
            out[i] = be[47 - i];
        }
        x.c1.to_bytes_be(&mut be);
        for i in 0..48 {
            out[48 + i] = be[47 - i];
        }
        out[95] |= ct_select_u8(fp2_is_lex_larger_than_neg(&y), 0x80, 0);
        for i in 0..96 {
            let idb = if i == 95 { 0x40 } else { 0 };
            out[i] = ct_select_u8(is_id, idb, out[i]);
        }
        Ok(())
    }









    pub fn from_bytes_compressed_official(bytes: &[u8]) -> CurveResult<Self> {
        if bytes.len() != 96 {
            return Err(CurveError::InvalidLength);
        }
        let mut xb = [0u8; 96];
        xb.copy_from_slice(bytes);
        let flags = xb[95];
        let positive = (flags & 0x80) != 0;
        let infinity = (flags & 0x40) != 0;
        if positive && infinity {
            return Err(CurveError::InvalidPoint);
        }
        xb[95] &= !0xc0;
        let fq_from_le = |slice: &[u8]| -> CurveResult<Fq> {
            let mut be = [0u8; 48];
            for i in 0..48 {
                be[i] = slice[47 - i];
            }
            Fq::from_bytes_be(&be)
        };
        let x = Fp2 {
            c0: fq_from_le(&xb[0..48])?,
            c1: fq_from_le(&xb[48..96])?,
        };
        if infinity {
            if x.ct_eq(&Fp2::zero()) == 1 {
                return Ok(Self::identity());
            }
            return Err(CurveError::InvalidPoint);
        }
        let rhs = x.square().mul(&x).add(&twist_b());
        let mut y = fp2_sqrt(&rhs).map_err(|_| CurveError::InvalidPoint)?;
        y = Fp2::ct_select(
            fp2_is_lex_larger_than_neg(&y) ^ u8::from(positive),
            &y.neg(),
            &y,
        );
        if positive && y.ct_eq(&Fp2::zero()) == 1 {
            return Err(CurveError::InvalidPoint);
        }
        let p = Self::from_affine(x, y);
        if !p.in_prime_subgroup() {
            return Err(CurveError::InvalidPoint);
        }
        Ok(p)
    }
}

impl CurvePoint for G2Point {
    type Scalar = Fr;
    const COMPRESSED_BYTES: usize = 96;
    const UNCOMPRESSED_BYTES: usize = 192;

    fn identity() -> Self {
        Self {
            inner: Jac2::identity(),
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
        if bytes.len() != 96 && bytes.len() != 192 {
            return Err(CurveError::InvalidLength);
        }
        if bytes.len() == 96 {

            let mut xb1 = [0u8; 48];
            let mut xb0 = [0u8; 48];
            let mut xbytes = [0u8; 96];
            xbytes.copy_from_slice(bytes);
            let flags = xbytes[0];
            if (flags & 0x80) == 0 {
                return Err(CurveError::InvalidPoint);
            }
            if (flags & 0x40) != 0 {

                if (flags & 0x20) != 0 {
                    return Err(CurveError::InvalidPoint);
                }
                xbytes[0] &= 0x1f;
                if xbytes.iter().all(|&b| b == 0) {
                    return Ok(Self::identity());
                }
                return Err(CurveError::InvalidPoint);
            }
            xbytes[0] &= 0x1f;
            xb1.copy_from_slice(&xbytes[0..48]);
            xb0.copy_from_slice(&xbytes[48..96]);
            let x = Fp2 {
                c0: Fq::from_bytes_be(&xb0)?,
                c1: Fq::from_bytes_be(&xb1)?,
            };

            let rhs = x.square().mul(&x).add(&twist_b());
            let mut y = fp2_sqrt(&rhs).map_err(|_| CurveError::InvalidPoint)?;
            let want_large = (flags >> 5) & 1;
            y = Fp2::ct_select(
                fp2_is_lex_larger_than_neg(&y) ^ want_large,
                &y.neg(),
                &y,
            );
            let p = Self::from_affine(x, y);
            if !p.in_prime_subgroup() {
                return Err(CurveError::InvalidPoint);
            }
            return Ok(p);
        }

        if bytes.iter().all(|&b| b == 0) {
            return Ok(Self::identity());
        }
        let mut xb0 = [0u8; 48];
        let mut xb1 = [0u8; 48];
        let mut yb0 = [0u8; 48];
        let mut yb1 = [0u8; 48];
        xb1.copy_from_slice(&bytes[0..48]);
        xb0.copy_from_slice(&bytes[48..96]);
        yb1.copy_from_slice(&bytes[96..144]);
        yb0.copy_from_slice(&bytes[144..192]);
        let x = Fp2 {
            c0: Fq::from_bytes_be(&xb0)?,
            c1: Fq::from_bytes_be(&xb1)?,
        };
        let y = Fp2 {
            c0: Fq::from_bytes_be(&yb0)?,
            c1: Fq::from_bytes_be(&yb1)?,
        };
        let rhs = x.square().mul(&x).add(&twist_b());
        if y.square().ct_eq(&rhs) == 0 {
            return Err(CurveError::InvalidPoint);
        }
        let p = Self::from_affine(x, y);
        if !p.in_prime_subgroup() {
            return Err(CurveError::InvalidPoint);
        }
        Ok(p)
    }
    fn to_bytes_compressed(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 96 {
            return Err(CurveError::InvalidLength);
        }
        let is_id = self.ct_is_identity();
        let zinv = self.inner.z.invert().unwrap_or(Fp2::zero());
        let z2 = zinv.square();
        let z3 = z2.mul(&zinv);
        let x = self.inner.x.mul(&z2);
        let y = self.inner.y.mul(&z3);

        let mut xb0 = [0u8; 48];
        let mut xb1 = [0u8; 48];
        x.c0.to_bytes_be(&mut xb0);
        x.c1.to_bytes_be(&mut xb1);
        xb1[0] |= 0x80;
        xb1[0] |= ct_select_u8(fp2_is_lex_larger_than_neg(&y), 0x20, 0);
        for i in 0..48 {
            let idb = if i == 0 { 0xc0 } else { 0 };
            out[i] = ct_select_u8(is_id, idb, xb1[i]);
        }
        for i in 0..48 {
            out[48 + i] = ct_select_u8(is_id, 0, xb0[i]);
        }
        Ok(())
    }
    fn to_bytes_uncompressed(&self, out: &mut [u8]) -> CurveResult<()> {
        if out.len() != 192 {
            return Err(CurveError::InvalidLength);
        }
        let is_id = self.ct_is_identity();
        let zinv = self.inner.z.invert().unwrap_or(Fp2::zero());
        let z2 = zinv.square();
        let z3 = z2.mul(&zinv);
        let x = self.inner.x.mul(&z2);
        let y = self.inner.y.mul(&z3);
        let mut xb0 = [0u8; 48];
        let mut xb1 = [0u8; 48];
        let mut yb0 = [0u8; 48];
        let mut yb1 = [0u8; 48];
        x.c0.to_bytes_be(&mut xb0);
        x.c1.to_bytes_be(&mut xb1);
        y.c0.to_bytes_be(&mut yb0);
        y.c1.to_bytes_be(&mut yb1);
        for i in 0..48 {
            out[i] = ct_select_u8(is_id, 0, xb1[i]);
            out[48 + i] = ct_select_u8(is_id, 0, xb0[i]);
            out[96 + i] = ct_select_u8(is_id, 0, yb1[i]);
            out[144 + i] = ct_select_u8(is_id, 0, yb0[i]);
        }
        Ok(())
    }
}
