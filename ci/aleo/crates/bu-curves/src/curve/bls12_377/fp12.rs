














use super::fq::Fq;
use super::fp2::Fp2;
use super::fp6::Fp6;
use crate::curve::error::CurveResult;



const FROB_GAMMA_MONT: [u64; 6] = [
    0x6ec47a04a3f7ca9e,
    0xa42e0cb968c1fa44,
    0x578d5187fbd2bd23,
    0x930eeb0ac79dd4bd,
    0xa24883de1e09a9ee,
    0xdaa7058067d46f,
];


#[derive(Clone, Copy, Debug)]
pub struct Fp12 {
    pub c0: Fp6,
    pub c1: Fp6,
}

impl Fp12 {
    pub fn zero() -> Self {
        Self {
            c0: Fp6::zero(),
            c1: Fp6::zero(),
        }
    }

    pub fn one() -> Self {
        Self {
            c0: Fp6::one(),
            c1: Fp6::zero(),
        }
    }

    pub fn is_zero(&self) -> bool {

        (self.c0.is_zero() as u8 & self.c1.is_zero() as u8) == 1
    }

    pub fn is_one(&self) -> bool {
        (self.c0.ct_eq(&Fp6::one()) & self.c1.is_zero() as u8) == 1
    }

    pub fn add(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.add(&o.c0),
            c1: self.c1.add(&o.c1),
        }
    }

    pub fn neg(&self) -> Self {
        Self {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
        }
    }

    pub fn sub(&self, o: &Self) -> Self {
        self.add(&o.neg())
    }

    pub fn ct_eq(&self, o: &Self) -> u8 {
        self.c0.ct_eq(&o.c0) & self.c1.ct_eq(&o.c1)
    }


    pub(crate) fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        Self {
            c0: Fp6::ct_select(choice, &a.c0, &b.c0),
            c1: Fp6::ct_select(choice, &a.c1, &b.c1),
        }
    }


    pub fn conjugate(&self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }

    pub fn mul(&self, o: &Self) -> Self {

        let aa = self.c0.mul(&o.c0);
        let bb = self.c1.mul(&o.c1);
        let c0 = aa.add(&bb.mul_by_nonresidue());
        let c1 = self
            .c0
            .add(&self.c1)
            .mul(&o.c0.add(&o.c1))
            .sub(&aa)
            .sub(&bb);
        Self { c0, c1 }
    }

    pub fn square(&self) -> Self {

        let ab = self.c0.mul(&self.c1);
        let c0sq = self.c0.square();
        let c1sq = self.c1.square();
        Self {
            c0: c0sq.add(&c1sq.mul_by_nonresidue()),
            c1: ab.add(&ab),
        }
    }





    pub fn mul_by_014(&self, c0: &Fp2, c1: &Fp2, c4: &Fp2) -> Self {
        let aa = self.c0.mul_by_01(c0, c1);
        let bb = self.c1.mul_by_1(c4);
        let t = self.c0.add(&self.c1).mul_by_01(c0, &c1.add(c4));
        Self {
            c0: bb.mul_by_nonresidue().add(&aa),
            c1: t.sub(&aa).sub(&bb),
        }
    }




    pub fn mul_by_034(&self, c0: &Fp2, c3: &Fp2, c4: &Fp2) -> Self {
        let a = self.c0.mul_by_0(c0);
        let b = self.c1.mul_by_01(c3, c4);
        let t2 = self
            .c0
            .add(&self.c1)
            .mul_by_01(&c0.add(c3), c4)
            .sub(&a)
            .sub(&b);
        Self {
            c0: b.mul_by_nonresidue().add(&a),
            c1: t2,
        }
    }


    pub fn invert(&self) -> CurveResult<Self> {
        let t = self
            .c0
            .square()
            .sub(&self.c1.square().mul_by_nonresidue());
        let inv = t.invert()?;
        Ok(Self {
            c0: self.c0.mul(&inv),
            c1: self.c1.neg().mul(&inv),
        })
    }



    pub fn frobenius_map(&self) -> Self {
        let gamma = Fq::from_mont_limbs(FROB_GAMMA_MONT);
        Self {
            c0: self.c0.frobenius_map(),
            c1: self.c1.frobenius_map().mul_by_fq(&gamma),
        }
    }




    pub fn pow_u64(&self, mut e: u64) -> Self {
        let mut base = *self;
        let mut r = Self::one();
        for _ in 0..64 {
            let sq = base.square();
            let mulled = r.mul(&base);
            let bit_set = (e & 1) as u8;
            r = Self::ct_select(bit_set, &mulled, &r);
            base = sq;
            e >>= 1;
        }
        r
    }





    #[inline]
    pub fn mul_vartime(&self, o: &Self) -> Self {
        let aa = self.c0.mul_vartime(&o.c0);
        let bb = self.c1.mul_vartime(&o.c1);
        let c0 = aa.add_vartime(&bb.mul_by_nonresidue());
        let c1 = self
            .c0
            .add_vartime(&self.c1)
            .mul_vartime(&o.c0.add_vartime(&o.c1))
            .sub_vartime(&aa)
            .sub_vartime(&bb);
        Self { c0, c1 }
    }





    #[inline]
    pub fn square_vartime(&self) -> Self {
        let ab = self.c0.mul_vartime(&self.c1);
        let c0sq = self.c0.square_vartime();
        let c1sq = self.c1.square_vartime();
        Self {
            c0: c0sq.add_vartime(&c1sq.mul_by_nonresidue()),
            c1: ab.add_vartime(&ab),
        }
    }





    #[inline]
    pub fn mul_by_034_vartime(&self, c0: &Fp2, c3: &Fp2, c4: &Fp2) -> Self {
        let a = self.c0.mul_by_0_vartime(c0);
        let b = self.c1.mul_by_01_vartime(c3, c4);
        let t2 = self
            .c0
            .add_vartime(&self.c1)
            .mul_by_01_vartime(&c0.add_vartime(c3), c4)
            .sub_vartime(&a)
            .sub_vartime(&b);
        Self {
            c0: b.mul_by_nonresidue().add_vartime(&a),
            c1: t2,
        }
    }












    pub(crate) fn cyclotomic_square_vartime(&self) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        let a2 = self.c0.square_vartime();
        let ab = self.c0.mul_vartime(&self.c1);
        Self {
            c0: a2.add_vartime(&a2).sub_vartime(&Fp6::one()),
            c1: ab.add_vartime(&ab),
        }
    }
}
