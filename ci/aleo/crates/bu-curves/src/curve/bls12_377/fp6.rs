




















use super::fq::Fq;
use super::fp2::Fp2;
use crate::curve::error::CurveResult;




const FROB_G1_MONT: [u64; 6] = [
    0x5892506da58478da,
    0x133366940ac2a74b,
    0x9b64a150cdf726cf,
    0x5cc426090a9c587e,
    0x5cf848adfdcd640c,
    0x4702bf3ac02380,
];




const FROB_G2_MONT: [u64; 6] = [
    0xdacd106da5847973,
    0xd8fe2454bac2a79a,
    0x1ada4fd6fd832edc,
    0xfb9868449d150908,
    0xd63eb8aeea32285e,
    0x167d6a36f873fd0,
];


const FROB_SQ_G2_MONT: [u64; 6] = [
    0x2c766f925a7b8727,
    0x3d7f6b0253d58b5,
    0x838ec0deec122131,
    0xbd5eb3e9f658bb10,
    0x6942bd126ed3e52e,
    0x1673786dd04ed6a,
];


#[derive(Clone, Copy, Debug)]
pub struct Fp6 {
    pub c0: Fp2,
    pub c1: Fp2,
    pub c2: Fp2,
}

impl Fp6 {
    pub fn zero() -> Self {
        Self {
            c0: Fp2::zero(),
            c1: Fp2::zero(),
            c2: Fp2::zero(),
        }
    }

    pub fn one() -> Self {
        Self {
            c0: Fp2::one(),
            c1: Fp2::zero(),
            c2: Fp2::zero(),
        }
    }

    pub fn is_zero(&self) -> bool {

        (self.c0.is_zero() as u8 & self.c1.is_zero() as u8 & self.c2.is_zero() as u8) == 1
    }

    pub fn add(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.add(&o.c0),
            c1: self.c1.add(&o.c1),
            c2: self.c2.add(&o.c2),
        }
    }

    pub fn neg(&self) -> Self {
        Self {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
            c2: self.c2.neg(),
        }
    }

    pub fn sub(&self, o: &Self) -> Self {
        self.add(&o.neg())
    }



    pub fn mul_by_nonresidue(&self) -> Self {
        Self {
            c0: self.c2.mul_by_nonresidue(),
            c1: self.c0,
            c2: self.c1,
        }
    }

    pub fn mul(&self, o: &Self) -> Self {
        let a = self;
        let b = o;
        let aa = a.c0.mul(&b.c0);
        let bb = a.c1.mul(&b.c1);
        let cc = a.c2.mul(&b.c2);
        let t1 = a.c1.add(&a.c2).mul(&b.c1.add(&b.c2)).sub(&bb).sub(&cc);
        let t1 = t1.mul_by_nonresidue().add(&aa);
        let t2 = a
            .c0
            .add(&a.c1)
            .mul(&b.c0.add(&b.c1))
            .sub(&aa)
            .sub(&bb)
            .add(&cc.mul_by_nonresidue());
        let t3 = a
            .c0
            .add(&a.c2)
            .mul(&b.c0.add(&b.c2))
            .sub(&aa)
            .add(&bb)
            .sub(&cc);
        Self {
            c0: t1,
            c1: t2,
            c2: t3,
        }
    }

    pub fn square(&self) -> Self {
        let s0 = self.c0.square();
        let ab = self.c0.mul(&self.c1);
        let s1 = ab.add(&ab);
        let s2 = self.c0.sub(&self.c1).add(&self.c2).square();
        let bc = self.c1.mul(&self.c2);
        let s3 = bc.add(&bc);
        let s4 = self.c2.square();
        Self {
            c0: s3.mul_by_nonresidue().add(&s0),
            c1: s4.mul_by_nonresidue().add(&s1),
            c2: s1.add(&s2).add(&s3).sub(&s0).sub(&s4),
        }
    }

    pub fn invert(&self) -> CurveResult<Self> {


        let c0 = self
            .c0
            .square()
            .sub(&self.c1.mul(&self.c2).mul_by_nonresidue());
        let c1 = self
            .c2
            .square()
            .mul_by_nonresidue()
            .sub(&self.c0.mul(&self.c1));
        let c2 = self.c1.square().sub(&self.c0.mul(&self.c2));
        let t = self
            .c1
            .mul(&c2)
            .add(&self.c2.mul(&c1))
            .mul_by_nonresidue()
            .add(&self.c0.mul(&c0));
        let inv = t.invert()?;
        Ok(Self {
            c0: inv.mul(&c0),
            c1: inv.mul(&c1),
            c2: inv.mul(&c2),
        })
    }




    pub fn frobenius_map(&self) -> Self {
        let gamma1 = Fq::from_mont_limbs(FROB_G1_MONT);
        let gamma2 = Fq::from_mont_limbs(FROB_G2_MONT);
        Self {
            c0: self.c0.frobenius_map(),
            c1: self.c1.frobenius_map().mul_by_fq(&gamma1),
            c2: self.c2.frobenius_map().mul_by_fq(&gamma2),
        }
    }



    pub fn frobenius_map_squared(&self) -> Self {
        let delta1 = Fq::from_mont_limbs(FROB_G2_MONT);
        let delta2 = Fq::from_mont_limbs(FROB_SQ_G2_MONT);
        Self {
            c0: self.c0,
            c1: self.c1.mul_by_fq(&delta1),
            c2: self.c2.mul_by_fq(&delta2),
        }
    }






    pub fn frobenius_map_cubed(&self) -> Self {
        self.frobenius_map().frobenius_map_squared()
    }

    pub fn ct_eq(&self, o: &Self) -> u8 {
        self.c0.ct_eq(&o.c0) & self.c1.ct_eq(&o.c1) & self.c2.ct_eq(&o.c2)
    }


    pub(crate) fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        Self {
            c0: Fp2::ct_select(choice, &a.c0, &b.c0),
            c1: Fp2::ct_select(choice, &a.c1, &b.c1),
            c2: Fp2::ct_select(choice, &a.c2, &b.c2),
        }
    }



    pub(crate) fn mul_by_fq(&self, g: &Fq) -> Self {
        Self {
            c0: self.c0.mul_by_fq(g),
            c1: self.c1.mul_by_fq(g),
            c2: self.c2.mul_by_fq(g),
        }
    }


    pub(crate) fn mul_by_0(&self, c0: &Fp2) -> Self {
        Self {
            c0: self.c0.mul(c0),
            c1: self.c1.mul(c0),
            c2: self.c2.mul(c0),
        }
    }


    pub(crate) fn mul_by_1(&self, c1: &Fp2) -> Self {
        Self {
            c0: self.c2.mul(c1).mul_by_nonresidue(),
            c1: self.c0.mul(c1),
            c2: self.c1.mul(c1),
        }
    }


    pub(crate) fn mul_by_01(&self, c0: &Fp2, c1: &Fp2) -> Self {
        let a = self.c0.mul(c0);
        let b = self.c1.mul(c1);
        let t = self.c0.add(&self.c1).mul(&c0.add(c1)).sub(&a).sub(&b);
        Self {
            c0: a.add(&self.c2.mul(c1).mul_by_nonresidue()),
            c1: t,
            c2: b.add(&self.c2.mul(c0)),
        }
    }




    #[inline]
    pub fn add_vartime(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.add_vartime(&o.c0),
            c1: self.c1.add_vartime(&o.c1),
            c2: self.c2.add_vartime(&o.c2),
        }
    }



    #[inline]
    pub fn sub_vartime(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.sub_vartime(&o.c0),
            c1: self.c1.sub_vartime(&o.c1),
            c2: self.c2.sub_vartime(&o.c2),
        }
    }




    #[inline]
    pub fn mul_vartime(&self, o: &Self) -> Self {
        let a = self;
        let b = o;
        let aa = a.c0.mul_vartime(&b.c0);
        let bb = a.c1.mul_vartime(&b.c1);
        let cc = a.c2.mul_vartime(&b.c2);
        let t1 = a
            .c1
            .add_vartime(&a.c2)
            .mul_vartime(&b.c1.add_vartime(&b.c2))
            .sub_vartime(&bb)
            .sub_vartime(&cc);
        let t1 = t1.mul_by_nonresidue().add_vartime(&aa);
        let t2 = a
            .c0
            .add_vartime(&a.c1)
            .mul_vartime(&b.c0.add_vartime(&b.c1))
            .sub_vartime(&aa)
            .sub_vartime(&bb)
            .add_vartime(&cc.mul_by_nonresidue());
        let t3 = a
            .c0
            .add_vartime(&a.c2)
            .mul_vartime(&b.c0.add_vartime(&b.c2))
            .sub_vartime(&aa)
            .add_vartime(&bb)
            .sub_vartime(&cc);
        Self {
            c0: t1,
            c1: t2,
            c2: t3,
        }
    }




    #[inline]
    pub fn square_vartime(&self) -> Self {
        let s0 = self.c0.square_vartime();
        let ab = self.c0.mul_vartime(&self.c1);
        let s1 = ab.add_vartime(&ab);
        let s2 = self.c0.sub_vartime(&self.c1).add_vartime(&self.c2).square_vartime();
        let bc = self.c1.mul_vartime(&self.c2);
        let s3 = bc.add_vartime(&bc);
        let s4 = self.c2.square_vartime();
        Self {
            c0: s3.mul_by_nonresidue().add_vartime(&s0),
            c1: s4.mul_by_nonresidue().add_vartime(&s1),
            c2: s1.add_vartime(&s2)
                .add_vartime(&s3)
                .sub_vartime(&s0)
                .sub_vartime(&s4),
        }
    }



    pub(crate) fn mul_by_0_vartime(&self, c0: &Fp2) -> Self {
        Self {
            c0: self.c0.mul_vartime(c0),
            c1: self.c1.mul_vartime(c0),
            c2: self.c2.mul_vartime(c0),
        }
    }



    pub(crate) fn mul_by_01_vartime(&self, c0: &Fp2, c1: &Fp2) -> Self {
        let a = self.c0.mul_vartime(c0);
        let b = self.c1.mul_vartime(c1);
        let t = self
            .c0
            .add_vartime(&self.c1)
            .mul_vartime(&c0.add_vartime(c1))
            .sub_vartime(&a)
            .sub_vartime(&b);
        Self {
            c0: a.add_vartime(&self.c2.mul_vartime(c1).mul_by_nonresidue()),
            c1: t,
            c2: b.add_vartime(&self.c2.mul_vartime(c0)),
        }
    }
}
