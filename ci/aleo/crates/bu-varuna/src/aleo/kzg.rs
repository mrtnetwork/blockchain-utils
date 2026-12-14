

















































































































































use super::error::{AleoError, AleoResult};





use super::msm::msm_g1_dispatch;
use bu_curves::curve::bls12_377::{
    final_exponentiation, multi_miller_loop_vartime, pairing, Fr, G1Point, G2Point,
};
use bu_curves::curve::traits::CurvePoint;
use alloc::vec::Vec;


#[derive(Clone, Copy, Debug)]
pub struct Commitment(pub G1Point);



#[derive(Clone, Copy, Debug)]
pub struct OpeningProof(pub G1Point);





#[derive(Clone, Copy, Debug)]
pub struct KzgVerifierKey {

    pub g2: G2Point,

    pub tau_g2: G2Point,
}



#[derive(Clone, Copy, Debug)]
pub struct OpeningStatement {
    pub commitment: Commitment,

    pub point: Fr,

    pub value: Fr,
    pub proof: OpeningProof,
}



fn trimmed_len(poly: &[Fr]) -> usize {
    let mut n = poly.len();
    while n > 0 && poly[n - 1].is_zero() {
        n -= 1;
    }
    n
}





fn quotient_coeffs(poly: &[Fr], z: &Fr) -> Vec<Fr> {
    let n = poly.len();
    debug_assert!(n >= 2);
    let mut q = alloc::vec![Fr::zero(); n - 1];
    q[n - 2] = poly[n - 1];
    for i in (1..n - 1).rev() {
        q[i - 1] = poly[i].add(&z.mul(&q[i]));
    }
    q
}






















pub fn commit(poly: &[Fr], powers_g1: &[G1Point]) -> Commitment {
    let n = trimmed_len(poly);
    assert!(
        n <= powers_g1.len(),
        "commit: polynomial degree exceeds the supplied SRS powers"
    );
    Commitment(msm_g1_dispatch(&powers_g1[..n], &poly[..n]))
}














pub fn commit_hiding(
    poly: &[Fr],
    blinding: &[Fr],
    powers_g1: &[G1Point],
    gamma_powers_g1: &[G1Point],
) -> AleoResult<Commitment> {
    let n = trimmed_len(poly);
    if n > powers_g1.len() {
        return Err(AleoError::DegreeTooLarge);
    }
    let m = trimmed_len(blinding);
    if m > gamma_powers_g1.len() {
        return Err(AleoError::DegreeTooLarge);
    }




    let plain = msm_g1_dispatch(&powers_g1[..n], &poly[..n]);
    let blinded = msm_g1_dispatch(&gamma_powers_g1[..m], &blinding[..m]);
    Ok(Commitment(plain.add(&blinded)))
}








pub fn open(poly: &[Fr], powers_g1: &[G1Point], z: &Fr) -> OpeningProof {
    let n = trimmed_len(poly);
    assert!(
        n <= powers_g1.len(),
        "open: polynomial degree exceeds the supplied SRS powers"
    );
    if n <= 1 {
        return OpeningProof(G1Point::identity());
    }
    let q = quotient_coeffs(&poly[..n], z);


    OpeningProof(msm_g1_dispatch(&powers_g1[..q.len()], &q))
}




pub fn open_all(poly: &[Fr], powers_g1: &[G1Point], points: &[Fr]) -> Vec<OpeningProof> {
    let mut out = Vec::with_capacity(points.len());
    for z in points {
        out.push(open(poly, powers_g1, z));
    }
    out
}










pub fn check(
    vk: &KzgVerifierKey,
    commitment: &Commitment,
    z: &Fr,
    v: &Fr,
    proof: &OpeningProof,
) -> AleoResult<()> {
    let lhs_g1 = commitment.0.add(&G1Point::generator().mul_vartime(v).neg());
    let rhs_g2 = vk.tau_g2.add(&vk.g2.mul_vartime(z).neg());
    let lhs = pairing(&lhs_g1, &vk.g2);
    let rhs = pairing(&proof.0, &rhs_g2);
    if lhs.ct_eq(&rhs) == 1 {
        Ok(())
    } else {
        Err(AleoError::VerificationFailed)
    }
}














pub fn batch_check(
    vk: &KzgVerifierKey,
    statements: &[OpeningStatement],
    coefficients: &[Fr],
) -> AleoResult<()> {
    assert_eq!(
        statements.len(),
        coefficients.len(),
        "batch_check: statements and coefficients must have equal length"
    );
    let mut a = G1Point::identity();
    let mut b = G1Point::identity();
    for (stmt, r) in statements.iter().zip(coefficients.iter()) {
        if r.is_zero() {
            continue;
        }

        let term = stmt
            .commitment
            .0
            .mul_vartime(r)
            .add(&stmt.proof.0.mul_vartime(&r.mul(&stmt.point)))
            .add(&G1Point::generator().mul_vartime(&r.mul(&stmt.value)).neg());
        a = a.add(&term);

        b = b.add(&stmt.proof.0.mul_vartime(r));
    }

    let prod = multi_miller_loop_vartime(&[(&a, &vk.g2), (&b.neg(), &vk.tau_g2)]);
    let prod = final_exponentiation(&prod);
    if prod.is_one() {
        Ok(())
    } else {
        Err(AleoError::VerificationFailed)
    }
}


fn eval_poly_coeffs(coeffs: &[Fr], x: &Fr) -> Fr {
    let mut acc = Fr::zero();
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}



fn distinct_points(points: &[Fr]) -> Vec<Fr> {
    let mut out: Vec<Fr> = Vec::new();
    for p in points {
        if !out.iter().any(|q| q.ct_eq(p) == 1) {
            out.push(p.clone());
        }
    }
    out
}
















#[derive(Clone, Copy, Debug)]
pub struct SonicOpening {
    pub w: OpeningProof,
    pub random_v: Option<Fr>,
}





#[derive(Clone, Debug)]
pub struct SonicOpeningProof {
    pub openings: Vec<SonicOpening>,
}





#[derive(Clone, Copy, Debug)]
pub struct SonicStatement {
    pub commitment: Commitment,
    pub point: Fr,
    pub value: Fr,
    pub degree_bound: Option<usize>,
}







#[derive(Clone, Debug)]
pub struct SonicVerifierKey {
    pub g2: G2Point,
    pub tau_g2: G2Point,
    pub negative_shifted_h: Vec<(usize, G2Point)>,
}

impl SonicVerifierKey {
    fn shifted_h(&self, bound: usize) -> Option<&G2Point> {
        self.negative_shifted_h.iter().find(|(b, _)| *b == bound).map(|(_, p)| p)
    }
}








































pub fn batch_open_sonic(
    polys: &[Vec<Fr>],
    points: &[Fr],
    values: &[Fr],
    challenges: &[Fr],
    blindings: &[Option<&[Fr]>],
    powers_g1: &[G1Point],
    gamma_powers_g1: &[G1Point],
) -> AleoResult<SonicOpeningProof> {
    let n = polys.len();
    assert_eq!(points.len(), n, "batch_open_sonic: points length");
    assert_eq!(values.len(), n, "batch_open_sonic: values length");
    assert_eq!(challenges.len(), n, "batch_open_sonic: challenges length");
    assert_eq!(blindings.len(), n, "batch_open_sonic: blindings length");
    for p in polys {
        if trimmed_len(p) > powers_g1.len() {
            return Err(AleoError::DegreeTooLarge);
        }
    }
    for b in blindings.iter().flatten() {
        if trimmed_len(b) > gamma_powers_g1.len() {
            return Err(AleoError::DegreeTooLarge);
        }
    }
    let distinct = distinct_points(points);
    let mut openings = Vec::with_capacity(distinct.len());
    for z in &distinct {
        let mut combined: Vec<Fr> = Vec::new();
        let mut combined_blinding: Vec<Fr> = Vec::new();
        for i in 0..n {
            if points[i].ct_eq(z) == 0 {
                continue;
            }
            assert!(
                eval_poly_coeffs(&polys[i], &points[i]).ct_eq(&values[i]) == 1,
                "batch_open_sonic: claimed value does not match the polynomial at its point"
            );
            if combined.len() < polys[i].len() {
                combined.resize(polys[i].len(), Fr::zero());
            }
            for (a, c) in combined.iter_mut().zip(polys[i].iter()) {
                *a = a.add(&challenges[i].mul(c));
            }
            if let Some(b) = blindings[i] {
                if combined_blinding.len() < b.len() {
                    combined_blinding.resize(b.len(), Fr::zero());
                }
                for (a, c) in combined_blinding.iter_mut().zip(b.iter()) {
                    *a = a.add(&challenges[i].mul(c));
                }
            }
        }
        let plain_w = open(&combined, powers_g1, z);
        let bn = trimmed_len(&combined_blinding);
        let (w_pt, random_v) = if bn == 0 {
            (plain_w.0, None)
        } else {



            let hiding_term = if bn <= 1 {
                G1Point::identity()
            } else {
                let q = quotient_coeffs(&combined_blinding[..bn], z);




                msm_g1_dispatch(&gamma_powers_g1[..q.len()], &q)
            };
            (
                plain_w.0.add(&hiding_term),
                Some(eval_poly_coeffs(&combined_blinding[..bn], z)),
            )
        };
        openings.push(SonicOpening {
            w: OpeningProof(w_pt),
            random_v,
        });
    }
    Ok(SonicOpeningProof { openings })
}
































































pub fn batch_check_sonic(
    vk: &SonicVerifierKey,
    statements: &[SonicStatement],
    proof: &SonicOpeningProof,
    challenges: &[Fr],
    gamma_g1: Option<&G1Point>,
) -> AleoResult<()> {
    assert_eq!(
        statements.len(),
        challenges.len(),
        "batch_check_sonic: statements and challenges must have equal length"
    );
    let points: Vec<Fr> = statements.iter().map(|s| s.point.clone()).collect();
    let distinct = distinct_points(&points);
    assert_eq!(
        proof.openings.len(),
        distinct.len(),
        "batch_check_sonic: one opening per distinct point required"
    );
    let g1 = G1Point::generator();
    for (gi, z) in distinct.iter().enumerate() {
        let mut c_none = G1Point::identity();
        let mut bounded: Vec<(usize, G1Point)> = Vec::new();
        let mut v_comb = Fr::zero();
        for (i, stmt) in statements.iter().enumerate() {
            if stmt.point.ct_eq(z) == 0 {
                continue;
            }
            let c = &challenges[i];
            v_comb = v_comb.add(&c.mul(&stmt.value));
            match stmt.degree_bound {
                None => {
                    c_none = c_none.add(&stmt.commitment.0.mul_vartime(c));
                }
                Some(b) => match bounded.iter_mut().find(|(bb, _)| *bb == b) {
                    Some((_, acc)) => *acc = acc.add(&stmt.commitment.0.mul_vartime(c)),
                    None => bounded.push((b, stmt.commitment.0.mul_vartime(c))),
                },
            }
        }



        let mut lhs_none = c_none.add(&g1.mul_vartime(&v_comb).neg());
        if let Some(rv) = proof.openings[gi].random_v {
            match gamma_g1 {
                Some(gamma_pt) => lhs_none = lhs_none.add(&gamma_pt.mul_vartime(&rv).neg()),
                None => return Err(AleoError::VerificationFailed),
            }
        }
        let rhs_g2 = vk.tau_g2.add(&vk.g2.mul_vartime(z).neg());
        let mut pairs: Vec<(G1Point, G2Point)> = Vec::with_capacity(bounded.len() + 2);
        pairs.push((lhs_none, vk.g2));
        for (b, acc) in &bounded {
            let neg_h = match vk.shifted_h(*b) {
                Some(p) => *p,
                None => return Err(AleoError::VerificationFailed),
            };
            pairs.push((*acc, neg_h));
        }
        pairs.push((proof.openings[gi].w.0.neg(), rhs_g2));
        let refs: Vec<(&G1Point, &G2Point)> = pairs.iter().map(|(a, b)| (a, b)).collect();
        let prod = multi_miller_loop_vartime(&refs);
        let prod = final_exponentiation(&prod);
        if !prod.is_one() {
            return Err(AleoError::VerificationFailed);
        }
    }
    Ok(())
}
