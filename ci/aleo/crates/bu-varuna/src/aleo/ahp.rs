



















































































use super::api::AleoVersion;
use super::error::{AleoError, AleoResult};
use super::kzg::{
    batch_check, batch_check_sonic, Commitment, KzgVerifierKey, OpeningProof,
    OpeningStatement, SonicOpeningProof, SonicStatement, SonicVerifierKey,
};
use super::transcript::Transcript;
use bu_curves::curve::bls12_377::{Fr, G1Point};
use bu_curves::curve::traits::CurvePoint;
use alloc::vec::Vec;











#[derive(Clone, Debug)]
pub struct IndexPolys {
    pub row: Vec<Fr>,
    pub col: Vec<Fr>,
    pub rowcol: Vec<Fr>,
    pub rowcolval: Vec<Fr>,
}









#[derive(Clone, Debug)]
pub struct AhpCircuit {

    pub constraint_domain_size: usize,

    pub variable_domain_size: usize,



    pub input_domain: Vec<Fr>,

    pub k_domain_sizes: [usize; 3],

    pub index_polys: [IndexPolys; 3],

    pub rowcolval_commitments: [Commitment; 3],









    pub index_commitments: [Commitment; 12],
}




#[derive(Clone, Debug)]
pub struct AhpProof {

    pub witness_commitments: Vec<Vec<Commitment>>,

    pub mask_commitment: Commitment,

    pub h0_commitment: Commitment,

    pub sigma_ij: Vec<Vec<[Fr; 3]>>,

    pub g1_commitment: Commitment,

    pub h1_commitment: Commitment,

    pub g_commitments: Vec<[Commitment; 3]>,










    pub sigma_i: Vec<[Fr; 3]>,

    pub h2_commitment: Commitment,
}






#[derive(Clone, Debug)]
pub struct AhpChallenges {

    pub taus: Vec<Vec<Fr>>,

    pub nus: Vec<Fr>,

    pub alpha: Fr,

    pub etas: [Fr; 3],

    pub mus: Vec<Fr>,

    pub rhos: Vec<Vec<Fr>>,

    pub beta: Fr,






    pub deltas: Vec<[Fr; 3]>,

    pub gamma: Fr,
}






#[derive(Clone, Debug)]
pub struct AhpClaims {

    pub mask_at_beta: Fr,

    pub witness_at_beta: Vec<Vec<Fr>>,

    pub h0_at_alpha: Fr,

    pub h1_at_beta: Fr,

    pub g1_at_beta: Fr,

    pub g_at_gamma: Vec<[Fr; 3]>,

    pub h2_at_gamma: Fr,
}



#[derive(Clone, Debug)]
pub struct AhpOpeningProofs {

    pub g1: OpeningProof,

    pub gs: Vec<[OpeningProof; 3]>,

    pub rowcheck: OpeningProof,

    pub lincheck: OpeningProof,

    pub matcheck: OpeningProof,
}






fn vanishing_eval(x: &Fr, domain_size: usize) -> Fr {
    x.pow_u64(domain_size as u64).sub(&Fr::one())
}






fn selector_eval(x: &Fr, big: usize, small: usize) -> Fr {
    assert!(small > 0 && big > 0 && big % small == 0, "selector: |D2| must divide |D1|");
    let ratio = Fr::from_u64(small as u64).mul(&Fr::from_u64(big as u64).invert().expect("selector: |D1| invertible"));
    let v_small = vanishing_eval(x, small);
    if !v_small.is_zero() {
        return ratio.mul(&vanishing_eval(x, big)).mul(&v_small.invert().expect("selector: nonzero denominator"));
    }

    let mut acc = Fr::zero();
    let mut term = Fr::one();
    let step = x.pow_u64(small as u64);
    for _ in 0..(big / small) {
        acc = acc.add(&term);
        term = term.mul(&step);
    }
    ratio.mul(&acc)
}


fn eval_poly(coeffs: &[Fr], x: &Fr) -> Fr {
    let mut acc = Fr::zero();
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}





fn eval_interpolant(points: &[Fr], values: &[Fr], x: &Fr) -> Fr {
    assert_eq!(points.len(), values.len(), "eval_interpolant: points/values length mismatch");
    for (p, v) in points.iter().zip(values.iter()) {
        if x.ct_eq(p) == 1 {
            return *v;
        }
    }
    let mut acc = Fr::zero();
    for (j, (pj, vj)) in points.iter().zip(values.iter()).enumerate() {
        let mut num = Fr::one();
        let mut den = Fr::one();
        for (k, pk) in points.iter().enumerate() {
            if k == j {
                continue;
            }
            num = num.mul(&x.sub(pk));
            den = den.mul(&pj.sub(pk));
        }
        let basis = num.mul(&den.invert().expect("eval_interpolant: distinct points"));
        acc = acc.add(&vj.mul(&basis));
    }
    acc
}

fn lcm(a: usize, b: usize) -> usize {
    assert!(a > 0 && b > 0, "lcm: domain sizes must be positive");
    a / gcd(a, b) * b
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}





fn global_sizes(circuits: &[AhpCircuit]) -> (usize, usize, usize) {
    assert!(!circuits.is_empty(), "global_sizes: at least one circuit");
    let (mut r_size, mut c_size, mut k_size) = (1usize, 1usize, 1usize);
    for c in circuits {
        r_size = lcm(r_size, c.constraint_domain_size);
        c_size = lcm(c_size, c.variable_domain_size);
        for &km in &c.k_domain_sizes {
            k_size = lcm(k_size, km);
        }
    }
    (r_size, c_size, k_size)
}




fn validate_shapes(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: Option<&AhpClaims>,
    public_inputs: Option<&[Vec<Vec<Fr>>]>,
) {
    let n = circuits.len();
    assert!(n > 0, "ahp: at least one circuit");
    assert_eq!(proof.witness_commitments.len(), n, "ahp: witness commitments per circuit");
    assert_eq!(proof.sigma_ij.len(), n, "ahp: sigma_ij per circuit");
    assert_eq!(proof.g_commitments.len(), n, "ahp: g commitments per circuit");
    assert_eq!(proof.sigma_i.len(), n, "ahp: sigma_i per circuit");
    assert_eq!(challenges.taus.len(), n, "ahp: taus per circuit");
    assert_eq!(challenges.nus.len(), n, "ahp: nus per circuit");
    assert_eq!(challenges.mus.len(), n, "ahp: mus per circuit");
    assert_eq!(challenges.rhos.len(), n, "ahp: rhos per circuit");
    assert_eq!(challenges.deltas.len(), n, "ahp: deltas per circuit");
    for i in 0..n {
        let d_i = proof.witness_commitments[i].len();
        assert!(d_i > 0, "ahp: each circuit has at least one instance");
        assert_eq!(proof.sigma_ij[i].len(), d_i, "ahp: sigma_ij instances");
        assert_eq!(challenges.taus[i].len(), d_i, "ahp: taus instances");
        assert_eq!(challenges.rhos[i].len(), d_i, "ahp: rhos instances");
        if let Some(claims) = claims {
            assert_eq!(claims.witness_at_beta[i].len(), d_i, "ahp: witness claims instances");
        }
        if let Some(inputs) = public_inputs {
            assert_eq!(inputs[i].len(), d_i, "ahp: public input instances");
            for j in 0..d_i {
                assert_eq!(
                    inputs[i][j].len(),
                    circuits[i].input_domain.len(),
                    "ahp: public input length matches input domain"
                );
            }
        }
    }
    if let Some(claims) = claims {
        assert_eq!(claims.g_at_gamma.len(), n, "ahp: g claims per circuit");
    }
}


fn sigma_total(proof: &AhpProof, challenges: &AhpChallenges) -> Fr {
    let mut acc = Fr::zero();
    for i in 0..proof.sigma_ij.len() {
        for j in 0..proof.sigma_ij[i].len() {
            for m in 0..3 {
                let term = challenges.mus[i]
                    .mul(&challenges.rhos[i][j])
                    .mul(&challenges.etas[m])
                    .mul(&proof.sigma_ij[i][j][m]);
                acc = acc.add(&term);
            }
        }
    }
    acc
}






impl AhpChallenges {















































    pub fn from_transcript(transcript: &mut Transcript, proof: &AhpProof, batch_sizes: &[usize]) -> Self {
        Self::from_transcript_mask(transcript, proof, batch_sizes, true, AleoVersion::V2)
    }





















    pub fn from_transcript_mask(
        transcript: &mut Transcript,
        proof: &AhpProof,
        batch_sizes: &[usize],
        mask_present: bool,
        version: AleoVersion,
    ) -> Self {
        let n = batch_sizes.len();
        assert!(n > 0, "ahp: at least one circuit");
        assert_eq!(proof.witness_commitments.len(), n, "ahp: batch_sizes vs proof circuits");
        for i in 0..n {
            assert_eq!(proof.witness_commitments[i].len(), batch_sizes[i], "ahp: batch_sizes vs instances");
        }


        for i in 0..n {
            for cm in &proof.witness_commitments[i] {
                transcript.absorb_native_g1(&cm.0);
            }
        }
        if mask_present {
            transcript.absorb_native_g1(&proof.mask_commitment.0);
        }
        let mut taus = Vec::with_capacity(n);
        let mut nus = Vec::with_capacity(n);
        for i in 0..n {
            let d = batch_sizes[i];
            let count = (d - 1) + if i > 0 { 1 } else { 0 };
            let elems = transcript.squeeze_nonnative_field_elements(count);
            let mut row = Vec::with_capacity(d);
            row.push(Fr::one());
            row.extend_from_slice(&elems[..d - 1]);
            taus.push(row);
            nus.push(if i > 0 { elems[d - 1] } else { Fr::one() });
        }


        transcript.absorb_native_g1(&proof.h0_commitment.0);
        let alpha = transcript.squeeze_nonnative_field_elements(1)[0];



        for i in 0..n {
            for j in 0..batch_sizes[i] {
                transcript.absorb_nonnative_field_elements(&proof.sigma_ij[i][j]);
            }
        }
        let mut mus = Vec::with_capacity(n);
        let mut rhos = Vec::with_capacity(n);
        for i in 0..n {
            let d = batch_sizes[i];
            let count = (d - 1) + if i > 0 { 1 } else { 0 };
            let elems = transcript.squeeze_nonnative_field_elements(count);
            let mut row = Vec::with_capacity(d);
            row.push(Fr::one());
            row.extend_from_slice(&elems[..d - 1]);
            rhos.push(row);
            mus.push(if i > 0 { elems[d - 1] } else { Fr::one() });
        }


        let etas = match version {
            AleoVersion::V2 => {
                let eta_elems = transcript.squeeze_nonnative_field_elements(2);
                [Fr::one(), eta_elems[0], eta_elems[1]]
            }
            AleoVersion::V3 => {
                let eta_elems = transcript.squeeze_nonnative_field_elements(3);
                [eta_elems[0], eta_elems[1], eta_elems[2]]
            }
        };


        transcript.absorb_native_g1(&proof.g1_commitment.0);
        transcript.absorb_native_g1(&proof.h1_commitment.0);
        let beta = transcript.squeeze_nonnative_field_element();


        for i in 0..n {
            for m in 0..3 {
                transcript.absorb_native_g1(&proof.g_commitments[i][m].0);
            }
        }
        for i in 0..n {
            transcript.absorb_nonnative_field_elements(&proof.sigma_i[i]);
        }
        let mut deltas = Vec::with_capacity(n);
        for i in 0..n {
            let mut row = [Fr::one(); 3];
            if i == 0 {
                let elems = transcript.squeeze_nonnative_field_elements(2);
                row[1] = elems[0];
                row[2] = elems[1];
            } else {
                let elems = transcript.squeeze_nonnative_field_elements(3);
                row[0] = elems[0];
                row[1] = elems[1];
                row[2] = elems[2];
            }
            deltas.push(row);
        }


        transcript.absorb_native_g1(&proof.h2_commitment.0);
        let gamma = transcript.squeeze_nonnative_field_element();

        Self { taus, nus, alpha, etas, mus, rhos, beta, deltas, gamma }
    }
}











pub fn rowcheck_value(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: &AhpClaims,
) -> Fr {
    validate_shapes(circuits, proof, challenges, Some(claims), None);
    let (r_size, _, _) = global_sizes(circuits);
    let alpha = &challenges.alpha;
    let mut acc = Fr::zero();
    for i in 0..circuits.len() {
        let sel = selector_eval(alpha, r_size, circuits[i].constraint_domain_size);
        let mut inner = Fr::zero();
        for j in 0..proof.sigma_ij[i].len() {
            let s = &proof.sigma_ij[i][j];
            let prod = s[0].mul(&s[1]).sub(&s[2]);
            inner = inner.add(&challenges.taus[i][j].mul(&prod));
        }
        acc = acc.add(&challenges.nus[i].mul(&sel).mul(&inner));
    }
    let h0_term = claims.h0_at_alpha.mul(&vanishing_eval(alpha, r_size));
    acc.sub(&h0_term)
}












pub fn lincheck_value(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: &AhpClaims,
    public_inputs: &[Vec<Vec<Fr>>],
) -> Fr {
    validate_shapes(circuits, proof, challenges, Some(claims), Some(public_inputs));
    let (_, c_size, _) = global_sizes(circuits);
    let beta = &challenges.beta;
    let mut acc = claims.mask_at_beta.clone();
    for i in 0..circuits.len() {
        let sel = selector_eval(beta, c_size, circuits[i].variable_domain_size);
        let v_input = vanishing_eval(beta, circuits[i].input_domain.len());
        let mut inner = Fr::zero();
        for j in 0..proof.sigma_ij[i].len() {
            let x_tilde = eval_interpolant(&circuits[i].input_domain, &public_inputs[i][j], beta);
            let z_at_beta = x_tilde.add(&v_input.mul(&claims.witness_at_beta[i][j]));
            let mut m_sum = Fr::zero();
            for m in 0..3 {

                let scaled = proof.sigma_i[i][m]
                    .mul(&Fr::from_u64(circuits[i].k_domain_sizes[m] as u64));
                m_sum = m_sum.add(&challenges.etas[m].mul(&scaled));
            }
            inner = inner.add(&challenges.rhos[i][j].mul(&m_sum.mul(&z_at_beta)));
        }
        acc = acc.add(&challenges.mus[i].mul(&sel).mul(&inner));
    }
    let h1_term = claims.h1_at_beta.mul(&vanishing_eval(beta, c_size));
    let g1_term = beta.mul(&claims.g1_at_beta);
    let sigma_term = sigma_total(proof, challenges)
        .mul(&Fr::from_u64(c_size as u64).invert().expect("lincheck: |C| invertible"));
    acc.sub(&h1_term).sub(&g1_term).sub(&sigma_term)
}














pub fn matcheck_value(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: &AhpClaims,
) -> Fr {
    validate_shapes(circuits, proof, challenges, Some(claims), None);
    let (_, _, k_size) = global_sizes(circuits);
    let (alpha, beta, gamma) = (&challenges.alpha, &challenges.beta, &challenges.gamma);
    let mut acc = Fr::zero();
    for i in 0..circuits.len() {
        let v_r_alpha = vanishing_eval(alpha, circuits[i].constraint_domain_size);
        let v_c_beta = vanishing_eval(beta, circuits[i].variable_domain_size);
        for m in 0..3 {
            let km = circuits[i].k_domain_sizes[m];
            let sel = selector_eval(gamma, k_size, km);
            let idx = &circuits[i].index_polys[m];
            let a_gamma = v_r_alpha.mul(&v_c_beta).mul(&eval_poly(&idx.rowcolval, gamma));
            let b_gamma = matcheck_b_gamma(circuits[i].constraint_domain_size, circuits[i].variable_domain_size, alpha, beta, gamma, idx);

            let inner = gamma.mul(&claims.g_at_gamma[i][m]).add(&proof.sigma_i[i][m]);
            let term = a_gamma.sub(&b_gamma.mul(&inner));
            acc = acc.add(&challenges.deltas[i][m].mul(&sel).mul(&term));
        }
    }
    let h2_term = claims.h2_at_gamma.mul(&vanishing_eval(gamma, k_size));
    acc.sub(&h2_term)
}


fn matcheck_b_gamma(r_size: usize, c_size: usize, alpha: &Fr, beta: &Fr, gamma: &Fr, idx: &IndexPolys) -> Fr {
    let scale = Fr::from_u64(r_size as u64).mul(&Fr::from_u64(c_size as u64));
    let inside = alpha.mul(beta)
        .sub(&alpha.mul(&eval_poly(&idx.col, gamma)))
        .sub(&beta.mul(&eval_poly(&idx.row, gamma)))
        .add(&eval_poly(&idx.rowcol, gamma));
    scale.mul(&inside)
}




pub fn check_identities(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: &AhpClaims,
    public_inputs: &[Vec<Vec<Fr>>],
) -> AleoResult<()> {
    let ok = rowcheck_value(circuits, proof, challenges, claims).is_zero()
        && lincheck_value(circuits, proof, challenges, claims, public_inputs).is_zero()
        && matcheck_value(circuits, proof, challenges, claims).is_zero();
    if ok {
        Ok(())
    } else {
        Err(AleoError::VerificationFailed)
    }
}




















fn scalar_point(scalar: &Fr, point: &G1Point) -> G1Point {
    point.mul_vartime(scalar)
}

fn add_scaled(acc: &mut G1Point, scalar: &Fr, point: &G1Point) {
    if !scalar.is_zero() {
        *acc = acc.add(&scalar_point(scalar, point));
    }
}




pub fn rowcheck_virtual_commitment(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
) -> Commitment {
    validate_shapes(circuits, proof, challenges, None, None);
    let (r_size, _, _) = global_sizes(circuits);
    let alpha = &challenges.alpha;

    let mut const_scalar = Fr::zero();
    for i in 0..circuits.len() {
        let sel = selector_eval(alpha, r_size, circuits[i].constraint_domain_size);
        let mut inner = Fr::zero();
        for j in 0..proof.sigma_ij[i].len() {
            let s = &proof.sigma_ij[i][j];
            inner = inner.add(&challenges.taus[i][j].mul(&s[0].mul(&s[1]).sub(&s[2])));
        }
        const_scalar = const_scalar.add(&challenges.nus[i].mul(&sel).mul(&inner));
    }
    let mut acc = G1Point::identity();
    add_scaled(&mut acc, &vanishing_eval(alpha, r_size).neg(), &proof.h0_commitment.0);
    add_scaled(&mut acc, &const_scalar, &G1Point::generator());
    Commitment(acc)
}









pub fn lincheck_virtual_commitment(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    public_inputs: &[Vec<Vec<Fr>>],
) -> Commitment {
    validate_shapes(circuits, proof, challenges, None, Some(public_inputs));
    let (_, c_size, _) = global_sizes(circuits);
    let beta = &challenges.beta;
    let mut acc = proof.mask_commitment.0.clone();
    let mut const_scalar = Fr::zero();
    for i in 0..circuits.len() {
        let sel = selector_eval(beta, c_size, circuits[i].variable_domain_size);
        let v_input = vanishing_eval(beta, circuits[i].input_domain.len());
        for j in 0..proof.sigma_ij[i].len() {
            let x_tilde = eval_interpolant(&circuits[i].input_domain, &public_inputs[i][j], beta);
            for m in 0..3 {

                let base = challenges.mus[i]
                    .mul(&sel)
                    .mul(&challenges.rhos[i][j])
                    .mul(&challenges.etas[m])
                    .mul(&proof.sigma_i[i][m])
                    .mul(&Fr::from_u64(circuits[i].k_domain_sizes[m] as u64));
                add_scaled(&mut acc, &base.mul(&v_input), &proof.witness_commitments[i][j].0);
                const_scalar = const_scalar.add(&base.mul(&x_tilde));
            }
        }
    }
    add_scaled(&mut acc, &vanishing_eval(beta, c_size).neg(), &proof.h1_commitment.0);
    add_scaled(&mut acc, &beta.neg(), &proof.g1_commitment.0);
    let sigma_term = sigma_total(proof, challenges)
        .mul(&Fr::from_u64(c_size as u64).invert().expect("lincheck virtual: |C| invertible"));
    const_scalar = const_scalar.sub(&sigma_term);
    add_scaled(&mut acc, &const_scalar, &G1Point::generator());
    Commitment(acc)
}











pub fn matcheck_virtual_commitment(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
) -> Commitment {
    validate_shapes(circuits, proof, challenges, None, None);
    let (_, _, k_size) = global_sizes(circuits);
    let (alpha, beta, gamma) = (&challenges.alpha, &challenges.beta, &challenges.gamma);
    let mut acc = G1Point::identity();
    let mut const_scalar = Fr::zero();
    for i in 0..circuits.len() {
        let v_r_alpha = vanishing_eval(alpha, circuits[i].constraint_domain_size);
        let v_c_beta = vanishing_eval(beta, circuits[i].variable_domain_size);
        for m in 0..3 {
            let km = circuits[i].k_domain_sizes[m];
            let sel = selector_eval(gamma, k_size, km);
            let idx = &circuits[i].index_polys[m];
            let delta_sel = challenges.deltas[i][m].mul(&sel);
            let a_coeff = delta_sel.mul(&v_r_alpha).mul(&v_c_beta);
            add_scaled(&mut acc, &a_coeff, &circuits[i].rowcolval_commitments[m].0);
            let b_gamma = matcheck_b_gamma(circuits[i].constraint_domain_size, circuits[i].variable_domain_size, alpha, beta, gamma, idx);
            let g_coeff = delta_sel.mul(&b_gamma).mul(gamma).neg();
            add_scaled(&mut acc, &g_coeff, &proof.g_commitments[i][m].0);

            let const_term = delta_sel.mul(&b_gamma).mul(&proof.sigma_i[i][m]).neg();
            const_scalar = const_scalar.add(&const_term);
        }
    }
    add_scaled(&mut acc, &vanishing_eval(gamma, k_size).neg(), &proof.h2_commitment.0);
    add_scaled(&mut acc, &const_scalar, &G1Point::generator());
    Commitment(acc)
}









pub fn batch_opening_statements(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: &AhpClaims,
    openings: &AhpOpeningProofs,
    public_inputs: &[Vec<Vec<Fr>>],
) -> Vec<OpeningStatement> {
    validate_shapes(circuits, proof, challenges, Some(claims), Some(public_inputs));
    assert_eq!(openings.gs.len(), circuits.len(), "ahp: opening proofs per circuit");
    let mut out = Vec::new();
    out.push(OpeningStatement {
        commitment: proof.g1_commitment,
        point: challenges.beta.clone(),
        value: claims.g1_at_beta.clone(),
        proof: openings.g1,
    });
    for i in 0..circuits.len() {
        for m in 0..3 {
            out.push(OpeningStatement {
                commitment: proof.g_commitments[i][m],
                point: challenges.gamma.clone(),
                value: claims.g_at_gamma[i][m].clone(),
                proof: openings.gs[i][m],
            });
        }
    }
    out.push(OpeningStatement {
        commitment: rowcheck_virtual_commitment(circuits, proof, challenges),
        point: challenges.alpha.clone(),
        value: Fr::zero(),
        proof: openings.rowcheck,
    });
    out.push(OpeningStatement {
        commitment: lincheck_virtual_commitment(circuits, proof, challenges, public_inputs),
        point: challenges.beta.clone(),
        value: Fr::zero(),
        proof: openings.lincheck,
    });
    out.push(OpeningStatement {
        commitment: matcheck_virtual_commitment(circuits, proof, challenges),
        point: challenges.gamma.clone(),
        value: Fr::zero(),
        proof: openings.matcheck,
    });
    out
}







pub fn verify_batch_opening(
    vk: &KzgVerifierKey,
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: &AhpClaims,
    openings: &AhpOpeningProofs,
    public_inputs: &[Vec<Vec<Fr>>],
    coefficients: &[Fr],
) -> AleoResult<()> {
    let statements = batch_opening_statements(circuits, proof, challenges, claims, openings, public_inputs);
    batch_check(vk, &statements, coefficients)
}












pub fn verify_ahp(
    vk: &KzgVerifierKey,
    circuits: &[AhpCircuit],
    public_inputs: &[Vec<Vec<Fr>>],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: &AhpClaims,
    openings: &AhpOpeningProofs,
    coefficients: &[Fr],
) -> AleoResult<()> {
    check_identities(circuits, proof, challenges, claims, public_inputs)?;
    verify_batch_opening(vk, circuits, proof, challenges, claims, openings, public_inputs, coefficients)
}





















































#[derive(Clone, Debug)]
pub struct AhpSonicProof {
    pub ahp: AhpProof,
    pub claims: AhpClaims,
    pub opening: SonicOpeningProof,
}







fn squeeze_short_field_element(transcript: &mut Transcript) -> Fr {
    let elems = transcript.squeeze_native_field_elements(1);
    let mut be = [0u8; 48];
    elems[0].to_bytes_be(&mut be);
    let mut acc = Fr::zero();
    let mut produced = 0usize;
    'bits: for &byte in &be[1..] {
        for shift in (0..8).rev() {
            if produced >= 168 {
                break 'bits;
            }
            acc = acc.add(&acc);
            if (byte >> shift) & 1 == 1 {
                acc = acc.add(&Fr::one());
            }
            produced += 1;
        }
    }
    acc
}










pub(crate) fn sonic_challenges(
    transcript: &mut Transcript,
    claims: &AhpClaims,
    n_circuits: usize,
) -> Vec<Fr> {
    assert_eq!(claims.g_at_gamma.len(), n_circuits, "sonic_challenges: g claims per circuit");
    let mut evals: Vec<Fr> = Vec::with_capacity(1 + 3 * n_circuits);
    evals.push(claims.g1_at_beta.clone());
    for m in 0..3 {
        for i in 0..n_circuits {
            evals.push(claims.g_at_gamma[i][m].clone());
        }
    }
    transcript.absorb_nonnative_field_elements(&evals);
    let group_sizes = [1usize, 2, 1 + 3 * n_circuits];
    let mut out: Vec<Fr> = Vec::with_capacity(1 + 2 + 1 + 3 * n_circuits);
    for &gs in &group_sizes {
        for _ in 0..gs {
            out.push(squeeze_short_field_element(transcript));
        }
        let _ = squeeze_short_field_element(transcript);
    }
    out
}















pub fn lincheck_lc_commitment(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    public_inputs: &[Vec<Vec<Fr>>],
    claims: &AhpClaims,
) -> Commitment {
    validate_shapes(circuits, proof, challenges, Some(claims), Some(public_inputs));
    let (_, c_size, _) = global_sizes(circuits);
    let beta = &challenges.beta;
    let mut acc = proof.mask_commitment.0.clone();
    let mut const_scalar = Fr::zero();
    for i in 0..circuits.len() {
        let sel = selector_eval(beta, c_size, circuits[i].variable_domain_size);
        let v_input = vanishing_eval(beta, circuits[i].input_domain.len());
        for j in 0..proof.sigma_ij[i].len() {
            let x_tilde = eval_interpolant(&circuits[i].input_domain, &public_inputs[i][j], beta);
            for m in 0..3 {

                let base = challenges.mus[i]
                    .mul(&sel)
                    .mul(&challenges.rhos[i][j])
                    .mul(&challenges.etas[m])
                    .mul(&proof.sigma_i[i][m])
                    .mul(&Fr::from_u64(circuits[i].k_domain_sizes[m] as u64));
                add_scaled(&mut acc, &base.mul(&v_input), &proof.witness_commitments[i][j].0);
                const_scalar = const_scalar.add(&base.mul(&x_tilde));
            }
        }
    }
    add_scaled(&mut acc, &vanishing_eval(beta, c_size).neg(), &proof.h1_commitment.0);

    const_scalar = const_scalar.sub(&beta.mul(&claims.g1_at_beta));
    let sigma_term = sigma_total(proof, challenges)
        .mul(&Fr::from_u64(c_size as u64).invert().expect("lincheck LC: |C| invertible"));
    const_scalar = const_scalar.sub(&sigma_term);
    add_scaled(&mut acc, &const_scalar, &G1Point::generator());
    Commitment(acc)
}

















pub fn matcheck_lc_commitment(
    circuits: &[AhpCircuit],
    proof: &AhpProof,
    challenges: &AhpChallenges,
    claims: &AhpClaims,
) -> Commitment {
    validate_shapes(circuits, proof, challenges, Some(claims), None);
    let (_, _, k_size) = global_sizes(circuits);
    let (alpha, beta, gamma) = (&challenges.alpha, &challenges.beta, &challenges.gamma);
    let mut acc = G1Point::identity();
    for i in 0..circuits.len() {
        let v_rc = vanishing_eval(alpha, circuits[i].constraint_domain_size)
            .mul(&vanishing_eval(beta, circuits[i].variable_domain_size));
        let rc = Fr::from_u64(circuits[i].constraint_domain_size as u64)
            .mul(&Fr::from_u64(circuits[i].variable_domain_size as u64));
        for m in 0..3 {
            let km = circuits[i].k_domain_sizes[m];
            let sel = selector_eval(gamma, k_size, km);
            let delta_sel = challenges.deltas[i][m].mul(&sel);
            let ic = &circuits[i].index_commitments;

            add_scaled(&mut acc, &delta_sel.mul(&v_rc), &ic[9 + m].0);

            let b_term = gamma.mul(&claims.g_at_gamma[i][m]).add(&proof.sigma_i[i][m]);
            let coeff = delta_sel.mul(&b_term).mul(&rc).neg();
            add_scaled(&mut acc, &coeff.mul(&alpha.mul(beta)), &G1Point::generator());
            add_scaled(&mut acc, &coeff.mul(&alpha.neg()), &ic[m].0);
            add_scaled(&mut acc, &coeff.mul(&beta.neg()), &ic[3 + m].0);
            add_scaled(&mut acc, &coeff, &ic[6 + m].0);
        }
    }
    add_scaled(&mut acc, &vanishing_eval(gamma, k_size).neg(), &proof.h2_commitment.0);
    Commitment(acc)
}























pub fn verify_ahp_sonic(
    vk: &SonicVerifierKey,
    gamma_g1: Option<&G1Point>,
    circuits: &[AhpCircuit],
    public_inputs: &[Vec<Vec<Fr>>],
    full: &AhpSonicProof,
    challenges: &AhpChallenges,
    transcript: &mut Transcript,
) -> AleoResult<()> {
    validate_shapes(circuits, &full.ahp, challenges, Some(&full.claims), Some(public_inputs));
    let (_, c_size, _) = global_sizes(circuits);
    assert!(c_size >= 2, "verify_ahp_sonic: |C| >= 2 needed for the g1 bound");
    let proof = &full.ahp;
    let claims = &full.claims;


    let mut statements: Vec<SonicStatement> = Vec::new();
    statements.push(SonicStatement {
        commitment: rowcheck_virtual_commitment(circuits, proof, challenges),
        point: challenges.alpha.clone(),
        value: Fr::zero(),
        degree_bound: None,
    });
    statements.push(SonicStatement {
        commitment: proof.g1_commitment,
        point: challenges.beta.clone(),
        value: claims.g1_at_beta.clone(),
        degree_bound: Some(c_size - 2),
    });
    statements.push(SonicStatement {
        commitment: lincheck_lc_commitment(circuits, proof, challenges, public_inputs, claims),
        point: challenges.beta.clone(),
        value: Fr::zero(),
        degree_bound: None,
    });
    for i in 0..circuits.len() {
        for m in 0..3 {
            assert!(circuits[i].k_domain_sizes[m] >= 2, "verify_ahp_sonic: |K| >= 2 needed for its bound");
            statements.push(SonicStatement {
                commitment: proof.g_commitments[i][m],
                point: challenges.gamma.clone(),
                value: claims.g_at_gamma[i][m].clone(),
                degree_bound: Some(circuits[i].k_domain_sizes[m] - 2),
            });
        }
    }
    statements.push(SonicStatement {
        commitment: matcheck_lc_commitment(circuits, proof, challenges, claims),
        point: challenges.gamma.clone(),
        value: Fr::zero(),
        degree_bound: None,
    });

    let challenges_sonic = sonic_challenges(transcript, claims, circuits.len());
    batch_check_sonic(vk, &statements, &full.opening, &challenges_sonic, gamma_g1)
}
