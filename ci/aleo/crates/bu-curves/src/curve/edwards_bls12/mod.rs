





































pub mod scalar;

use bu_core::ct::ct_eq_u8;
use crate::curve::bls12_377::Fr;
use crate::curve::error::{CurveError, CurveResult};
use crate::curve::traits::CurvePoint;



pub use scalar::Scalar as EdwardsBls12Scalar;



const D_MONT: [u64; 4] = [
    0xd047ffffffff5e30,
    0xf0a91026ffff57d2,
    0x09013f560d102582,
    0x09fd242ca7be5700,
];

fn fe_d() -> Fr {
    Fr::from_mont_limbs(D_MONT)
}



const N_MINUS_1_BE: [u8; 32] = [
    0x04, 0xaa, 0xd9, 0x57, 0xa6, 0x8b, 0x29, 0x55, 0x98, 0x2d, 0x13, 0x47, 0x97, 0x0d, 0xec, 0x00,
    0x52, 0x93, 0xa3, 0xaf, 0xc4, 0x3c, 0x8a, 0xfe, 0xb9, 0x5a, 0xee, 0x9a, 0xc3, 0x3f, 0xd9, 0xfe,
];






fn is_in_prime_subgroup(p: &Extended) -> bool {
    let n_minus_1 =
        scalar::Scalar::from_bytes_be(&N_MINUS_1_BE).expect("edwards_bls12 n-1 canonical");
    p.mul(&n_minus_1).add(p).ct_is_identity() == 1
}




fn fr_ct_select(choice: u8, a: &Fr, b: &Fr) -> Fr {
    let c = core::hint::black_box(choice) & 1;
    let m = (c as u64).wrapping_neg();
    let al = a.to_mont_limbs();
    let bl = b.to_mont_limbs();
    Fr::from_mont_limbs([
        (al[0] & m) | (bl[0] & !m),
        (al[1] & m) | (bl[1] & !m),
        (al[2] & m) | (bl[2] & !m),
        (al[3] & m) | (bl[3] & !m),
    ])
}





const TS_S: u32 = 47;

const TS_EXP_HALF: [u64; 4] = [
    0x8508c00000000000,
    0xacd53b7f68000000,
    0x305a268f2e1bd800,
    0x955b2af4d1652ab,
];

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
    0x0f, 0x4f, 0x58, 0xd6, 0xb3, 0x38, 0xdb, 0x36, 0x48, 0x0b, 0x0d, 0xa0, 0x8d, 0x4f, 0xf3, 0x9b,
    0xe5, 0xc1, 0xf1, 0xb8, 0x40, 0x59, 0xd4, 0xcd, 0x72, 0x68, 0x69, 0xaa, 0xa6, 0x23, 0x87, 0x5c,
];




fn sqrt_fr(x: &Fr) -> Option<Fr> {
    let one = Fr::one();
    if x.is_zero() {
        return Some(Fr::zero());
    }
    if x.pow_le(&TS_EXP_HALF).ct_eq(&one) == 0 {
        return None;
    }
    let mut r = x.pow_le(&TS_EXP_Q1H);
    let mut t = x.pow_le(&TS_EXP_Q);
    let mut c = Fr::from_bytes_be(&TS_C0_BE).ok()?;
    let mut m = TS_S;
    while t.ct_eq(&one) == 0 {

        let mut t2i = t.square();
        let mut i: u32 = 1;
        while t2i.ct_eq(&one) == 0 {
            t2i = t2i.square();
            i += 1;
            if i >= m {
                return None;
            }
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
    if r.square().ct_eq(x) == 1 {
        Some(r)
    } else {
        None
    }
}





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


        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().add(&self.z.square());
        let d = a.neg();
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
        let h = b.add(&a);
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







    fn mul(&self, scalar: &scalar::Scalar) -> Self {
        let mut scal_be = [0u8; 32];
        scalar.to_bytes_be(&mut scal_be);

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
                t = Extended {
                    x: fr_ct_select(eq, &ti.x, &t.x),
                    y: fr_ct_select(eq, &ti.y, &t.y),
                    z: fr_ct_select(eq, &ti.z, &t.z),
                    t: fr_ct_select(eq, &ti.t, &t.t),
                };
            }
            r = r.add(&t);
        }
        r
    }

    #[allow(clippy::wrong_self_convention)]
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

    pub fn generator() -> Self {
        Self {
            inner: Extended::generator(),
        }
    }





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


    pub fn affine_xy(&self) -> CurveResult<(Fr, Fr)> {
        self.inner.to_affine()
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






        if bytes.len() == 32 {
            let mut x_be = [0u8; 32];
            for i in 0..32 {
                x_be[i] = bytes[31 - i];
            }

            let x = Fr::from_bytes_be(&x_be).map_err(|_| CurveError::InvalidEncoding)?;
            let x2 = x.square();
            let num = Fr::one().add(&x2);
            let den = Fr::one().sub(&fe_d().mul(&x2));
            let y2 = num.mul(&den.invert().map_err(|_| CurveError::InvalidPoint)?);

            let y = sqrt_fr(&y2).ok_or(CurveError::InvalidPoint)?;


            let try_root = |y: Fr| {
                let p = Extended {
                    x,
                    y,
                    z: Fr::one(),
                    t: x.mul(&y),
                };
                if is_in_prime_subgroup(&p) {
                    Some(p)
                } else {
                    None
                }
            };
            if let Some(p) = try_root(y) {
                return Ok(Self { inner: p });
            }
            if let Some(p) = try_root(y.neg()) {
                return Ok(Self { inner: p });
            }
            return Err(CurveError::InvalidPoint);
        }


        if bytes.len() == 64 {
            let mut x_be = [0u8; 32];
            let mut y_be = [0u8; 32];
            for i in 0..32 {
                x_be[i] = bytes[31 - i];
                y_be[i] = bytes[63 - i];
            }
            let x = Fr::from_bytes_be(&x_be).map_err(|_| CurveError::InvalidEncoding)?;
            let y = Fr::from_bytes_be(&y_be).map_err(|_| CurveError::InvalidEncoding)?;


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
            if !is_in_prime_subgroup(&p) {
                return Err(CurveError::InvalidPoint);
            }
            return Ok(Self { inner: p });
        }
        Err(CurveError::InvalidLength)
    }

    fn to_bytes_compressed(&self, out: &mut [u8]) -> CurveResult<()> {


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
