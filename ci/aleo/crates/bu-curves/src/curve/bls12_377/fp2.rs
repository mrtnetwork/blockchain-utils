














use super::fq::Fq;
use crate::curve::error::CurveResult;


#[derive(Clone, Copy, Debug)]
pub struct Fp2 {
    pub c0: Fq,
    pub c1: Fq,
}



fn five_mul_vartime(x: &Fq) -> Fq {
    let t = x.add_vartime(x);
    t.add_vartime(&t).add_vartime(x)
}


fn five_mul(x: &Fq) -> Fq {
    let t = x.add(x);
    t.add(&t).add(x)
}

impl Fp2 {
    pub fn zero() -> Self {
        Self {
            c0: Fq::zero(),
            c1: Fq::zero(),
        }
    }

    pub fn one() -> Self {
        Self {
            c0: Fq::one(),
            c1: Fq::zero(),
        }
    }

    pub fn is_zero(&self) -> bool {

        (self.c0.is_zero() as u8 & self.c1.is_zero() as u8) == 1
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



    pub fn mul(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.mul(&o.c0).sub(&five_mul(&self.c1.mul(&o.c1))),
            c1: self.c0.mul(&o.c1).add(&self.c1.mul(&o.c0)),
        }
    }


    pub fn square(&self) -> Self {
        let a0a1 = self.c0.mul(&self.c1);
        Self {
            c0: self.c0.square().sub(&five_mul(&self.c1.square())),
            c1: a0a1.add(&a0a1),
        }
    }


    pub fn invert(&self) -> CurveResult<Self> {
        let n = self.c0.square().add(&five_mul(&self.c1.square()));
        let inv = n.invert()?;
        Ok(Self {
            c0: self.c0.mul(&inv),
            c1: self.c1.neg().mul(&inv),
        })
    }


    pub fn conjugate(&self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }




    pub fn mul_by_nonresidue(&self) -> Self {
        Self {
            c0: five_mul(&self.c1).neg(),
            c1: self.c0,
        }
    }




    pub fn frobenius_map(&self) -> Self {
        self.conjugate()
    }

    pub fn ct_eq(&self, o: &Self) -> u8 {
        self.c0.ct_eq(&o.c0) & self.c1.ct_eq(&o.c1)
    }

    pub fn ct_select(choice: u8, a: &Self, b: &Self) -> Self {
        Self {
            c0: Fq::ct_select(choice, &a.c0, &b.c0),
            c1: Fq::ct_select(choice, &a.c1, &b.c1),
        }
    }



    pub(crate) fn mul_by_fq(&self, g: &Fq) -> Self {
        Self {
            c0: self.c0.mul(g),
            c1: self.c1.mul(g),
        }
    }




    #[inline]
    pub fn add_vartime(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.add_vartime(&o.c0),
            c1: self.c1.add_vartime(&o.c1),
        }
    }



    #[inline]
    pub fn sub_vartime(&self, o: &Self) -> Self {
        Self {
            c0: self.c0.sub_vartime(&o.c0),
            c1: self.c1.sub_vartime(&o.c1),
        }
    }





    #[inline]
    pub fn mul_vartime(&self, o: &Self) -> Self {
        let v0 = self.c0.mul_vartime(&o.c0);
        let v1 = self.c1.mul_vartime(&o.c1);
        let c0 = v0.sub_vartime(&five_mul_vartime(&v1));
        let c1 = self
            .c0
            .add_vartime(&self.c1)
            .mul_vartime(&o.c0.add_vartime(&o.c1))
            .sub_vartime(&v0)
            .sub_vartime(&v1);
        Self { c0, c1 }
    }




    #[inline]
    pub fn square_vartime(&self) -> Self {
        let a0a1 = self.c0.mul_vartime(&self.c1);
        Self {
            c0: self
                .c0
                .square_vartime()
                .sub_vartime(&five_mul_vartime(&self.c1.square_vartime())),
            c1: a0a1.add_vartime(&a0a1),
        }
    }









    pub fn invert_vartime(&self) -> CurveResult<Self> {
        let n = self
            .c0
            .square_vartime()
            .add_vartime(&five_mul_vartime(&self.c1.square_vartime()));
        let inv = n.invert_vartime()?;
        Ok(Self {
            c0: self.c0.mul_vartime(&inv),
            c1: self.c1.neg().mul_vartime(&inv),
        })
    }



    pub(crate) fn mul_by_fq_vartime(&self, g: &Fq) -> Self {
        Self {
            c0: self.c0.mul_vartime(g),
            c1: self.c1.mul_vartime(g),
        }
    }
}
