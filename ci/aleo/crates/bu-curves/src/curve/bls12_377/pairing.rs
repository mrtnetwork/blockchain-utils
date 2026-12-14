






































































































use super::fp12::Fp12;
use super::fp2::Fp2;
use super::fq::Fq;
use super::g1::G1Point;
use super::g2::{G2Point, Jac2};
use crate::curve::traits::CurvePoint;






const X_SEED: u64 = 0x8508_c000_0000_0001;
const X_BITLEN: usize = 64;

fn x_bit(i: usize) -> u64 {
    (X_SEED >> i) & 1
}



fn frob_pow(f: &Fp12, k: usize) -> Fp12 {
    let mut out = *f;
    for _ in 0..k {
        out = out.frobenius_map();
    }
    out
}




fn three_mul(x: &Fp2) -> Fp2 {
    let t = x.add_vartime(x);
    t.add_vartime(x)
}










fn doubling_line_and_point_vartime(t: &Jac2, ax: &Fq, ay: &Fq) -> ((Fp2, Fp2, Fp2), Jac2) {
    let x2 = t.x.square_vartime();
    let y2 = t.y.square_vartime();
    let z2 = t.z.square_vartime();
    let z3 = z2.mul_vartime(&t.z);
    let scale = t.y.mul_vartime(&z3);
    let scale = scale.add_vartime(&scale);
    let c0 = scale.mul_by_fq_vartime(ay);
    let three_x2z2 = three_mul(&x2.mul_vartime(&z2));
    let c3 = three_x2z2.mul_by_fq_vartime(ax).neg();
    let x3 = x2.mul_vartime(&t.x);
    let c4 = three_mul(&x3).sub_vartime(&y2.add_vartime(&y2));

    let c = y2.square_vartime();
    let d0 = t
        .x
        .add_vartime(&y2)
        .square_vartime()
        .sub_vartime(&x2)
        .sub_vartime(&c);
    let d = d0.add_vartime(&d0);
    let e = three_mul(&x2);
    let f = e.square_vartime();
    let nx = f.sub_vartime(&d).sub_vartime(&d);
    let eight_c = {
        let t1 = c.add_vartime(&c);
        let t2 = t1.add_vartime(&t1);
        t2.add_vartime(&t2)
    };
    let ny = e.mul_vartime(&d.sub_vartime(&nx)).sub_vartime(&eight_c);
    let nz0 = t.y.mul_vartime(&t.z);
    let nz = nz0.add_vartime(&nz0);
    let infinity = u8::from(t.y.is_zero());
    ((c0, c3, c4), Jac2 { x: nx, y: ny, z: nz, infinity })
}








fn jac2_add_affine_vartime(t: &Jac2, xs: &Fp2, ys: &Fp2) -> Jac2 {


    let z1sq = t.z.square_vartime();
    let u1 = t.x;
    let u2 = xs.mul_vartime(&z1sq);
    let s1 = t.y;
    let s2 = ys.mul_vartime(&z1sq.mul_vartime(&t.z));
    let h = u2.sub_vartime(&u1);
    let r = s2.sub_vartime(&s1);
    let h2 = h.square_vartime();
    let h3 = h2.mul_vartime(&h);
    let u1h2 = u1.mul_vartime(&h2);
    let nx = r.square_vartime()
        .sub_vartime(&h3)
        .sub_vartime(&u1h2)
        .sub_vartime(&u1h2);
    let ny = r.mul_vartime(&u1h2.sub_vartime(&nx))
        .sub_vartime(&s1.mul_vartime(&h3));
    let nz = t.z.mul_vartime(&h);
    Jac2 {
        x: nx,
        y: ny,
        z: nz,
        infinity: 0,
    }
}







fn addition_coeffs(t: &Jac2, xs: &Fp2, ys: &Fp2, ax: &Fq, ay: &Fq) -> (Fp2, Fp2, Fp2) {

    let z2 = t.z.square_vartime();
    let z3 = z2.mul_vartime(&t.z);
    let d = xs.mul_vartime(&z2).sub_vartime(&t.x);
    let n = ys.mul_vartime(&z3).sub_vartime(&t.y);
    let m = z3.mul_vartime(&t.z).mul_vartime(&d);
    let ml = z3.mul_vartime(&n);
    let c0 = m.mul_by_fq_vartime(ay);
    let c3 = ml.mul_by_fq_vartime(ax).neg();
    let c4 = t
        .z
        .mul_vartime(&n.mul_vartime(&t.x))
        .sub_vartime(&t.z.mul_vartime(&d.mul_vartime(&t.y)));
    (c0, c3, c4)
}



struct MillerTerm {
    ax: Fq,
    ay: Fq,
    t: G2Point,
    qx: Fp2,
    qy: Fp2,
}







fn g1_to_affine_vartime(p: &G1Point) -> Option<(Fq, Fq)> {
    if p.ct_is_identity() == 1 {
        return None;
    }
    let z_inv = p.inner.z.invert_vartime().ok()?;
    let z2 = z_inv.square_vartime();
    let z3 = z2.mul_vartime(&z_inv);
    Some((p.inner.x.mul_vartime(&z2), p.inner.y.mul_vartime(&z3)))
}





fn g2_to_affine_vartime(q: &G2Point) -> Option<(Fp2, Fp2)> {
    if q.ct_is_identity() == 1 {
        return None;
    }
    let z_inv = q.inner.z.invert_vartime().ok()?;
    let z2 = z_inv.square_vartime();
    let z3 = z2.mul_vartime(&z_inv);
    Some((q.inner.x.mul_vartime(&z2), q.inner.y.mul_vartime(&z3)))
}

impl MillerTerm {


    fn new(ax: Fq, ay: Fq, q: &G2Point) -> Option<Self> {
        let (qx, qy) = g2_to_affine_vartime(q)?;
        Some(Self {
            ax,
            ay,
            t: *q,
            qx,
            qy,
        })
    }




    fn doubling_line(&mut self, f: Fp12) -> Fp12 {
        if self.t.ct_is_identity() == 1 {
            return f;
        }
        let ((c0, c3, c4), np) =
            doubling_line_and_point_vartime(&self.t.inner, &self.ax, &self.ay);
        let out = f.mul_by_034_vartime(&c0, &c3, &c4);
        self.t = G2Point { inner: np };
        out
    }






    fn addition_line(&mut self, f: Fp12) -> Fp12 {
        let s_pt = G2Point::from_affine(self.qx, self.qy);
        if self.t.ct_is_identity() == 1 {
            self.t = s_pt;
            return f;
        }
        let z2 = self.t.inner.z.square_vartime();
        let d_zero = self.qx.mul_vartime(&z2).sub_vartime(&self.t.inner.x).is_zero();
        if d_zero {
            let z3 = z2.mul_vartime(&self.t.inner.z);
            let y_expected = self.qy.mul_vartime(&z3);
            if self.t.inner.y.ct_eq(&y_expected) == 1 {
                let ((c0, c3, c4), np) =
                    doubling_line_and_point_vartime(&self.t.inner, &self.ax, &self.ay);
                let out = f.mul_by_034_vartime(&c0, &c3, &c4);
                self.t = G2Point { inner: np };
                return out;
            }
            self.t = self.t.add(&s_pt);
            return f;
        }
        let (c0, c3, c4) =
            addition_coeffs(&self.t.inner, &self.qx, &self.qy, &self.ax, &self.ay);
        let out = f.mul_by_034_vartime(&c0, &c3, &c4);
        let np = jac2_add_affine_vartime(&self.t.inner, &self.qx, &self.qy);
        self.t = G2Point { inner: np };
        out
    }
}
















pub fn miller_loop(p: &G1Point, q: &G2Point) -> Fp12 {
    if p.ct_is_identity() == 1 || q.ct_is_identity() == 1 {
        return Fp12::one();
    }
    let (ax, ay) = match g1_to_affine_vartime(p) {
        Some(v) => v,
        None => return Fp12::one(),
    };
    let mut term = match MillerTerm::new(ax, ay, q) {
        Some(t) => t,
        None => return Fp12::one(),
    };
    let mut f = Fp12::one();
    for i in (0..X_BITLEN - 1).rev() {
        f = f.square_vartime();
        f = term.doubling_line(f);
        if x_bit(i) == 1 {
            f = term.addition_line(f);
        }
    }
    f
}










fn pow_x_cyclotomic_vartime(f: &Fp12) -> Fp12 {
    let mut tmp = Fp12::one();
    let mut started = false;
    for i in (0..X_BITLEN).rev() {
        let bit = x_bit(i) == 1;
        if started {
            tmp = tmp.cyclotomic_square_vartime();
        } else {
            started = bit;
        }
        if bit {
            tmp = tmp.mul_vartime(f);
        }
    }
    tmp
}






















pub fn final_exponentiation(f: &Fp12) -> Fp12 {

    let f1 = f.conjugate();
    let f2 = f.invert().unwrap_or(Fp12::one());
    let mut r = f1.mul_vartime(&f2);
    let f2 = r;
    r = frob_pow(&r, 2).mul_vartime(&f2);



    let mut y0 = r.cyclotomic_square_vartime().conjugate();
    let mut y5 = pow_x_cyclotomic_vartime(&r);
    let mut y1 = y5.cyclotomic_square_vartime();
    let mut y3 = y0.mul_vartime(&y5);
    y0 = pow_x_cyclotomic_vartime(&y3);
    let y2 = pow_x_cyclotomic_vartime(&y0);
    let mut y4 = pow_x_cyclotomic_vartime(&y2).mul_vartime(&y1);
    y1 = pow_x_cyclotomic_vartime(&y4);
    y3 = y3.conjugate();
    y1 = y1.mul_vartime(&y3).mul_vartime(&r);
    let y3r = r.conjugate();
    y0 = frob_pow(&y0.mul_vartime(&r), 3);
    y4 = frob_pow(&y4.mul_vartime(&y3r), 1);
    y5 = frob_pow(&y5.mul_vartime(&y2), 2);
    y5.mul_vartime(&y0).mul_vartime(&y4).mul_vartime(&y1)
}





pub fn pairing(p: &G1Point, q: &G2Point) -> Fp12 {
    let f = miller_loop(p, q);
    final_exponentiation(&f)
}
















pub fn multi_miller_loop_vartime(terms: &[(&G1Point, &G2Point)]) -> Fp12 {
    let mut ts: alloc::vec::Vec<MillerTerm> = alloc::vec::Vec::new();
    for (p, q) in terms {
        if p.ct_is_identity() == 1 || q.ct_is_identity() == 1 {
            continue;
        }
        let (ax, ay) = match g1_to_affine_vartime(p) {
            Some(v) => v,
            None => continue,
        };
        match MillerTerm::new(ax, ay, q) {
            Some(t) => ts.push(t),
            None => continue,
        }
    }
    if ts.is_empty() {
        return Fp12::one();
    }
    let mut f = Fp12::one();
    for i in (0..X_BITLEN - 1).rev() {
        f = f.square_vartime();
        for tm in ts.iter_mut() {
            f = tm.doubling_line(f);
        }
        if x_bit(i) == 1 {
            for tm in ts.iter_mut() {
                f = tm.addition_line(f);
            }
        }
    }
    f
}
