use super::ahp::{
    sonic_challenges, AhpChallenges, AhpCircuit, AhpClaims, AhpProof, AhpSonicProof,
    IndexPolys,
};

use super::api::AleoVersion;


use super::domain::{interpolate_omega, is_omega_order, poly_mul_fft, Domain};
use super::error::{AleoError, AleoResult};
use super::kzg::{batch_open_sonic, commit, commit_hiding, Commitment};
use super::r1cs::{Constraint, LinearCombination, R1cs};
use super::transcript::Transcript;
use bu_curves::curve::bls12_377::{Fr, G1Point};
use bu_curves::curve::traits::CurvePoint;
use bu_core::ct::{ct_is_zero_slice, ct_zeroize};
use bu_core::rng::{try_global_fill, ChaCha20Rng, Rng};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;






struct FrSampler(ChaCha20Rng);

impl FrSampler {
    fn new(seed: Option<&[u8; 32]>) -> AleoResult<Self> {
        let mut global_seed = [0u8; 32];
        let seed = match seed {
            Some(seed) => seed,
            None if try_global_fill(&mut global_seed) => &global_seed,
            None => return Err(AleoError::EntropyUnavailable),
        };
        if ct_is_zero_slice(seed) == 1 {
            return Err(AleoError::EntropyUnavailable);
        }
        let rng = ChaCha20Rng::from_seed(seed);
        ct_zeroize(&mut global_seed);
        Ok(Self(rng))
    }

    fn next_fr(&mut self) -> Fr {
        loop {
            let mut bytes = [0u8; 32];
            Rng::fill_bytes(&mut self.0, &mut bytes);
            let field = Fr::from_bytes_be(&bytes);
            ct_zeroize(&mut bytes);
            if let Ok(v) = field {
                return v;
            }
        }
    }
}










#[derive(Clone, Copy, Debug)]
pub struct MatrixEntry {
    pub row: usize,
    pub col: usize,
    pub value: Fr,
}







#[derive(Clone, Debug)]
pub struct CircuitDomains {
    pub constraint_domain: Vec<Fr>,
    pub variable_domain: Vec<Fr>,
    pub k_domains: [Vec<Fr>; 3],
    pub input_domain_size: usize,
}







#[derive(Clone, Copy, Debug)]
pub struct CircuitInfo {
    pub num_variables: usize,
    pub num_public: usize,
    pub num_constraints: usize,
    pub input_domain_size: usize,
    pub constraint_domain_size: usize,
    pub variable_domain_size: usize,
    pub k_domain_sizes: [usize; 3],
    pub nonzero_counts: [usize; 3],

    pub g_m_max_degree: [usize; 3],
}




#[derive(Clone, Debug)]
pub struct ProverCircuit {
    pub info: CircuitInfo,

    pub input_domain: Vec<Fr>,









    pub variable_positions: Vec<usize>,


    pub matrices: [Vec<MatrixEntry>; 3],

    pub index_polys: [IndexPolys; 3],


    pub constraint_domain: Vec<Fr>,
    pub variable_domain: Vec<Fr>,
    pub k_domains: [Vec<Fr>; 3],
}

impl ProverCircuit {





    pub fn verifier_circuit(&self, rowcolval_commitments: [Commitment; 3]) -> AhpCircuit {





        let mut index_commitments = [Commitment(G1Point::identity()); 12];
        index_commitments[9] = rowcolval_commitments[0];
        index_commitments[10] = rowcolval_commitments[1];
        index_commitments[11] = rowcolval_commitments[2];
        AhpCircuit {
            constraint_domain_size: self.info.constraint_domain_size,
            variable_domain_size: self.info.variable_domain_size,
            input_domain: self.input_domain.clone(),
            k_domain_sizes: self.info.k_domain_sizes,
            index_polys: self.index_polys.clone(),
            rowcolval_commitments,
            index_commitments,
        }
    }







    pub fn verifier_circuit_sonic(
        &self,
        index_commitments: [Commitment; 12],
    ) -> AhpCircuit {
        AhpCircuit {
            constraint_domain_size: self.info.constraint_domain_size,
            variable_domain_size: self.info.variable_domain_size,
            input_domain: self.input_domain.clone(),
            k_domain_sizes: self.info.k_domain_sizes,
            index_polys: self.index_polys.clone(),
            rowcolval_commitments: [
                index_commitments[9],
                index_commitments[10],
                index_commitments[11],
            ],
            index_commitments,
        }
    }
}







fn trimmed_len(p: &[Fr]) -> usize {
    let mut n = p.len();
    while n > 0 && p[n - 1].is_zero() {
        n -= 1;
    }
    n
}

fn trim_poly(mut p: Vec<Fr>) -> Vec<Fr> {
    let n = trimmed_len(&p);
    p.truncate(n);
    p
}

fn coeff_at(p: &[Fr], i: usize) -> Fr {
    if i < p.len() {
        p[i]
    } else {
        Fr::zero()
    }
}

fn poly_add(a: &[Fr], b: &[Fr]) -> Vec<Fr> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(coeff_at(a, i).add(&coeff_at(b, i)));
    }
    trim_poly(out)
}

fn poly_sub(a: &[Fr], b: &[Fr]) -> Vec<Fr> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(coeff_at(a, i).sub(&coeff_at(b, i)));
    }
    trim_poly(out)
}

fn poly_scale(a: &[Fr], s: &Fr) -> Vec<Fr> {


    trim_poly(a.iter().map(|c| c.mul(s)).collect())
}






const POLY_MUL_FFT_THRESHOLD: usize = 4096;





fn poly_mul(a: &[Fr], b: &[Fr]) -> Vec<Fr> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    if a.len().saturating_mul(b.len()) > POLY_MUL_FFT_THRESHOLD {
        return poly_mul_fft(a, b);
    }
    let mut out = alloc::vec![Fr::zero(); a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            let term = x.mul(y);
            out[i + j] = out[i + j].add(&term);
        }
    }
    trim_poly(out)
}


fn eval_poly(coeffs: &[Fr], x: &Fr) -> Fr {
    let mut acc = Fr::zero();
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}


fn vanishing_poly(n: usize) -> Vec<Fr> {
    assert!(n >= 1, "vanishing_poly: size must be positive");
    let mut v = alloc::vec![Fr::zero(); n + 1];
    v[0] = Fr::zero().sub(&Fr::one());
    v[n] = Fr::one();
    v
}


fn vanishing_from_points(points: &[Fr]) -> Vec<Fr> {
    let mut acc = alloc::vec![Fr::one()];
    for p in points {
        let mut next = alloc::vec![Fr::zero(); acc.len() + 1];
        for (i, c) in acc.iter().enumerate() {

            next[i] = next[i].sub(&c.mul(p));
            next[i + 1] = next[i + 1].add(c);
        }
        acc = next;
    }
    trim_poly(acc)
}











fn selector_poly(big: usize, small: usize) -> Vec<Fr> {
    assert!(small > 0 && big > 0 && big % small == 0, "selector_poly: |small| must divide |big|");
    let ratio = Fr::from_u64(small as u64)
        .mul(&Fr::from_u64(big as u64).invert().expect("selector_poly: |big| invertible"));
    let mut out = alloc::vec![Fr::zero(); big - small + 1];
    for t in 0..(big / small) {
        out[t * small] = ratio;
    }
    trim_poly(out)
}


fn divmod_poly(a: &[Fr], divisor: &[Fr]) -> (Vec<Fr>, Vec<Fr>) {
    let dlen = trimmed_len(divisor);
    assert!(dlen >= 1, "divmod_poly: zero divisor");
    let lead_inv = divisor[dlen - 1]
        .invert()
        .expect("divmod_poly: leading coefficient invertible");
    let mut rem: Vec<Fr> = a[..trimmed_len(a)].to_vec();
    if rem.len() < dlen {
        return (Vec::new(), rem);
    }
    let mut q = alloc::vec![Fr::zero(); rem.len() - dlen + 1];
    while !rem.is_empty() {
        let rlen = rem.len();
        if rlen < dlen {
            break;
        }
        let pos = rlen - dlen;
        let coeff = rem[rlen - 1].mul(&lead_inv);
        if pos < q.len() {
            q[pos] = coeff;
        }
        for i in 0..dlen {
            let term = coeff.mul(&divisor[i]);
            rem[pos + i] = rem[pos + i].sub(&term);
        }
        rem = trim_poly(rem);
    }
    (trim_poly(q), rem)
}





fn vanishing_remainder(f: &[Fr], n: usize) -> Vec<Fr> {
    assert!(n >= 1, "vanishing_remainder: size must be positive");
    let mut r = alloc::vec![Fr::zero(); n];
    for (i, c) in f.iter().enumerate() {
        let idx = i % n;
        r[idx] = r[idx].add(c);
    }
    trim_poly(r)
}













fn divmod_vanishing(f: &[Fr], n: usize) -> AleoResult<Vec<Fr>> {
    assert!(n >= 1, "divmod_vanishing: size must be positive");
    let m = trimmed_len(f);
    if m <= n {


        let mut exact: u8 = 1;
        for c in &f[..m] {
            exact &= c.is_zero() as u8;
        }
        if exact == 0 {
            return Err(AleoError::VerificationFailed);
        }
        return Ok(Vec::new());
    }
    let mut q = alloc::vec![Fr::zero(); m - n];
    for i in (n..m).rev() {
        q[i - n] = coeff_at(f, i).add(&coeff_at(&q, i));
    }

    let mut exact: u8 = 1;
    for i in 0..n {
        let r_i = coeff_at(f, i).add(&coeff_at(&q, i));
        exact &= r_i.is_zero() as u8;
    }
    if exact == 0 {
        return Err(AleoError::VerificationFailed);
    }
    Ok(trim_poly(q))
}










fn exact_quotient(a: &[Fr], divisor: &[Fr]) -> AleoResult<Vec<Fr>> {
    let (q, r) = divmod_poly(a, divisor);

    let mut exact: u8 = 1;
    for c in &r {
        exact &= c.is_zero() as u8;
    }
    if exact == 0 {
        return Err(AleoError::VerificationFailed);
    }
    Ok(q)
}




fn lagrange_basis(points: &[Fr]) -> Vec<Vec<Fr>> {
    let n = points.len();
    let mut basis = Vec::with_capacity(n);
    for i in 0..n {
        let mut poly = alloc::vec![Fr::one()];
        let mut den = Fr::one();
        for j in 0..n {
            if j == i {
                continue;
            }
            den = den.mul(&points[i].sub(&points[j]));
            let mut next = alloc::vec![Fr::zero(); poly.len() + 1];
            for (k, c) in poly.iter().enumerate() {
                next[k] = next[k].sub(&c.mul(&points[j]));
                next[k + 1] = next[k + 1].add(c);
            }
            poly = next;
        }
        let scale = den.invert().expect("lagrange_basis: distinct points");
        basis.push(poly_scale(&poly, &scale));
    }
    basis
}



fn interpolate_with_basis(basis: &[Vec<Fr>], values: &[Fr]) -> Vec<Fr> {
    assert_eq!(basis.len(), values.len(), "interpolate: basis/values length mismatch");
    let mut out: Vec<Fr> = Vec::new();
    for (b, v) in basis.iter().zip(values.iter()) {


        let term = poly_scale(b, v);
        out = poly_add(&out, &term);
    }
    out
}






fn is_canonical_omega(points: &[Fr]) -> bool {
    match Domain::new(points.len()) {
        Some(domain) => is_omega_order(points, &domain),
        None => false,
    }
}













fn interpolate_domain(points: &[Fr], values: &[Fr]) -> Vec<Fr> {
    assert_eq!(
        points.len(),
        values.len(),
        "interpolate_domain: points/values length mismatch"
    );
    if is_canonical_omega(points) {
        return interpolate_omega(values);
    }
    let basis = lagrange_basis(points);
    interpolate_with_basis(&basis, values)
}




fn batch_invert(xs: &[Fr]) -> Vec<Fr> {
    let mut prefix: Vec<Fr> = Vec::with_capacity(xs.len());
    let mut running = Fr::one();
    for x in xs {
        running = running.mul(x);
        prefix.push(running);
    }
    let mut out = alloc::vec![Fr::zero(); xs.len()];
    if xs.is_empty() {
        return out;
    }
    let mut acc = prefix[xs.len() - 1]
        .invert()
        .expect("batch_invert: entries must be non-zero");
    for i in (0..xs.len()).rev() {
        let prev = if i == 0 { Fr::one() } else { prefix[i - 1] };
        out[i] = acc.mul(&prev);
        acc = acc.mul(&xs[i]);
    }
    out
}


fn times_x(p: &[Fr]) -> Vec<Fr> {
    if p.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(p.len() + 1);
    out.push(Fr::zero());
    out.extend_from_slice(p);
    out
}



fn un_times_x(p: &[Fr]) -> Vec<Fr> {
    if p.len() <= 1 {
        return Vec::new();
    }
    trim_poly(p[1..].to_vec())
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn lcm(a: usize, b: usize) -> usize {
    assert!(a > 0 && b > 0, "lcm: sizes must be positive");
    a / gcd(a, b) * b
}








fn spec_plain_index(plain_var: usize, public_plain_len: usize, input_size: usize) -> usize {
    if plain_var < public_plain_len {
        plain_var
    } else {
        input_size + (plain_var - public_plain_len)
    }
}














fn validate_subgroup(points: &[Fr], expected_len: usize) -> AleoResult<()> {
    if points.len() != expected_len || expected_len == 0 {
        return Err(AleoError::InvalidLength);
    }
    let n = points.len() as u64;
    for p in points {
        if p.pow_u64(n).ct_eq(&Fr::one()) == 0 {
            return Err(AleoError::InvalidLength);
        }
    }
    let mut encodings: Vec<[u8; 32]> = Vec::with_capacity(points.len());
    for p in points {
        let mut bytes = [0u8; 32];
        p.to_bytes_be(&mut bytes);
        encodings.push(bytes);
    }
    encodings.sort_unstable();
    for adjacent in encodings.windows(2) {
        if adjacent[0] == adjacent[1] {
            return Err(AleoError::InvalidLength);
        }
    }
    Ok(())
}












/// Sizes of the canonical domains before their points are materialized.
pub(crate) struct CanonicalSizes {
    input_size: usize,
    r_size: usize,
    c_size: usize,
    nonzero_counts: [usize; 3],
    k_sizes: [usize; 3],
}

impl CanonicalSizes {
    pub(crate) fn srs_degree_bound(&self) -> usize {
        let largest_k = self.k_sizes.into_iter().max().unwrap_or(2);
        self.c_size.max(largest_k) - 2
    }

    pub(crate) fn mask_powers(&self, extension_degree: usize) -> AleoResult<usize> {
        mask_coefficient_count(self.c_size, extension_degree)
    }

    pub(crate) fn prover_g1_capacity(&self, extension_degree: Option<usize>) -> AleoResult<usize> {
        // Index and matrix-opening polynomials need at most K coefficients.
        // Plain row and column quotients and openings need at most R−1 and C−1.
        let largest_k = self.k_sizes.into_iter().max().unwrap_or(2);
        let column_capacity = match extension_degree {
            Some(degree) => self.mask_powers(degree)?,
            None => self.c_size - 1,
        };
        Ok(largest_k.max(self.r_size - 1).max(column_capacity))
    }
}

const HIDING_VARIABLES: usize = 3;

fn hiding_variable_count(num_variables: usize) -> AleoResult<usize> {
    num_variables
        .checked_add(HIDING_VARIABLES)
        .ok_or(AleoError::InvalidLength)
}

fn domain_size(count: usize) -> AleoResult<usize> {
    count
        .checked_next_power_of_two()
        .filter(|&size| Domain::supports_size(size))
        .ok_or(AleoError::InvalidLength)
}

fn canonical_variable_sizes(num_public: usize, num_variables: usize) -> AleoResult<(usize, usize)> {
    let plain_publics = num_public
        .checked_add(1)
        .filter(|&n| n <= num_variables)
        .ok_or(AleoError::InvalidLength)?;
    let input_size = domain_size(plain_publics)?;
    let padded_variables = input_size
        .checked_add(num_variables - plain_publics)
        .ok_or(AleoError::InvalidLength)?;
    let variable_size = domain_size(padded_variables)?;
    if variable_size < 2 {
        return Err(AleoError::InvalidLength);
    }
    Ok((input_size, variable_size))
}

fn mask_coefficient_count(variable_size: usize, extension_degree: usize) -> AleoResult<usize> {
    variable_size
        .checked_add(extension_degree)
        .and_then(|size| size.checked_sub(1))
        .and_then(|size| size.checked_mul(2))
        .ok_or(AleoError::InvalidLength)
}

/// Merge equal variables in their first nonzero term's order, then discard
/// canceled coefficients. The index commitments depend on this order.
fn coalesce_row(
    combination: &LinearCombination,
    num_variables: usize,
    entries: &mut Vec<(usize, Fr)>,
) -> AleoResult<()> {
    entries.clear();
    let mut positions = BTreeMap::new();
    for &(variable, coefficient) in &combination.terms {
        if variable >= num_variables {
            return Err(AleoError::InvalidLength);
        }
        if coefficient.is_zero() {
            continue;
        }
        let position = *positions.entry(variable).or_insert_with(|| {
            let index = entries.len();
            entries.push((variable, Fr::zero()));
            index
        });
        entries[position].1 = entries[position].1.add(&coefficient);
    }
    entries.retain(|&(_, coefficient)| !coefficient.is_zero());
    Ok(())
}

/// Count coalesced entries directly from the sparse rows. Hiding adds one
/// constraint, three private variables and one nonzero entry to each matrix.
pub(crate) fn canonical_sizes(r1cs: &R1cs, hiding: bool) -> AleoResult<CanonicalSizes> {
    if r1cs.num_public >= r1cs.num_variables {
        return Err(AleoError::InvalidLength);
    }
    let num_variables = if hiding {
        hiding_variable_count(r1cs.num_variables)?
    } else {
        r1cs.num_variables
    };
    let extra_row = usize::from(hiding);
    let num_constraints = r1cs
        .constraints
        .len()
        .checked_add(extra_row)
        .ok_or(AleoError::InvalidLength)?;
    let (input_size, c_size) = canonical_variable_sizes(r1cs.num_public, num_variables)?;
    let r_size = domain_size(num_constraints.max(1))?;
    let mut nonzero_counts = [extra_row; 3];
    let mut entries = Vec::new();
    for constraint in &r1cs.constraints {
        let combinations = [&constraint.a, &constraint.b, &constraint.c];
        for (count, combination) in nonzero_counts.iter_mut().zip(combinations) {
            coalesce_row(combination, r1cs.num_variables, &mut entries)?;
            *count = count
                .checked_add(entries.len())
                .ok_or(AleoError::InvalidLength)?;
        }
    }
    let mut k_sizes = [0usize; 3];
    for (size, count) in k_sizes.iter_mut().zip(nonzero_counts) {
        *size = domain_size(count.max(2))?;
    }
    Ok(CanonicalSizes {
        input_size,
        r_size,
        c_size,
        nonzero_counts,
        k_sizes,
    })
}

/// Enumerate the subgroup in successive powers of the domain root.
fn subgroup_points(size: usize) -> AleoResult<Vec<Fr>> {
    let domain = Domain::new(size).ok_or(AleoError::InvalidLength)?;
    let mut out = Vec::with_capacity(size);
    let mut point = Fr::one();
    for _ in 0..size {
        out.push(point);
        point = point.mul(&domain.omega);
    }
    Ok(out)
}















pub(crate) fn canonical_domains(sizes: &CanonicalSizes) -> AleoResult<CircuitDomains> {
    Ok(CircuitDomains {
        constraint_domain: subgroup_points(sizes.r_size)?,
        variable_domain: subgroup_points(sizes.c_size)?,
        k_domains: [
            subgroup_points(sizes.k_sizes[0])?,
            subgroup_points(sizes.k_sizes[1])?,
            subgroup_points(sizes.k_sizes[2])?,
        ],
        input_domain_size: sizes.input_size,
    })
}












pub(crate) fn augmented_skeleton(r1cs: &R1cs) -> AleoResult<R1cs> {
    let base = r1cs.num_variables;
    let num_variables = hiding_variable_count(base)?;
    let mut a = LinearCombination::new();
    a.add_term(base, Fr::one());
    let mut b = LinearCombination::new();
    b.add_term(base + 1, Fr::one());
    let mut c = LinearCombination::new();
    c.add_term(base + 2, Fr::one());
    let mut constraints = r1cs.constraints.clone();
    constraints.push(Constraint { a, b, c });
    Ok(R1cs {
        num_public: r1cs.num_public,
        num_variables,
        constraints,
    })
}





















pub fn index_circuit(r1cs: &R1cs, domains: &CircuitDomains) -> AleoResult<ProverCircuit> {
    let sizes = canonical_sizes(r1cs, false)?;
    index_circuit_with_sizes(r1cs, domains, &sizes)
}

pub(crate) fn index_circuit_with_sizes(
    r1cs: &R1cs,
    domains: &CircuitDomains,
    sizes: &CanonicalSizes,
) -> AleoResult<ProverCircuit> {
    let &CanonicalSizes {
        input_size,
        r_size,
        c_size,
        nonzero_counts,
        k_sizes,
    } = sizes;
    if domains.input_domain_size != input_size {
        return Err(AleoError::InvalidLength);
    }
    validate_subgroup(&domains.constraint_domain, r_size)?;
    validate_subgroup(&domains.variable_domain, c_size)?;
    for (points, size) in domains.k_domains.iter().zip(k_sizes) {
        validate_subgroup(points, size)?;
    }

    let step = c_size / input_size;
    let input_domain = (0..input_size)
        .map(|t| domains.variable_domain[t * step])
        .collect();
    let mut variable_positions = alloc::vec![0usize; c_size];
    for (t, slot) in variable_positions.iter_mut().take(input_size).enumerate() {
        *slot = t * step;
    }
    let rest = (0..c_size).filter(|p| p % step != 0);
    for (slot, position) in variable_positions.iter_mut().skip(input_size).zip(rest) {
        *slot = position;
    }

    let plain_publics = r1cs.num_public + 1;
    let mut matrices: [Vec<MatrixEntry>; 3] = nonzero_counts.map(Vec::with_capacity);
    let mut entries = Vec::new();
    for (row, constraint) in r1cs.constraints.iter().enumerate() {
        let combinations = [&constraint.a, &constraint.b, &constraint.c];
        for (matrix, combination) in matrices.iter_mut().zip(combinations) {
            coalesce_row(combination, r1cs.num_variables, &mut entries)?;
            matrix.extend(entries.iter().map(|&(variable, value)| MatrixEntry {
                row,
                col: variable_positions[spec_plain_index(variable, plain_publics, input_size)],
                value,
            }));
        }
    }

    let mut index_polys: Vec<IndexPolys> = Vec::with_capacity(3);
    for m in 0..3 {
        let k_size = k_sizes[m];
        let k_points = &domains.k_domains[m];
        let mut row_vals = Vec::with_capacity(k_size);
        let mut col_vals = Vec::with_capacity(k_size);
        let mut rowcol_vals = Vec::with_capacity(k_size);
        let mut rowcolval_vals = Vec::with_capacity(k_size);
        for t in 0..k_size {
            let (rv, cv, val) = if t < matrices[m].len() {
                let e = &matrices[m][t];
                (
                    domains.constraint_domain[e.row],
                    domains.variable_domain[e.col],
                    e.value,
                )
            } else {
                // Pad entry: (R[0], C[0], 0) — toy-derived pin, UNVERIFIED.
                (domains.constraint_domain[0], domains.variable_domain[0], Fr::zero())
            };
            let rc = rv.mul(&cv);
            row_vals.push(rv);
            col_vals.push(cv);
            rowcol_vals.push(rc);
            rowcolval_vals.push(rc.mul(&val));
        }
        index_polys.push(IndexPolys {
            row: interpolate_domain(k_points, &row_vals),
            col: interpolate_domain(k_points, &col_vals),
            rowcol: interpolate_domain(k_points, &rowcol_vals),
            rowcolval: interpolate_domain(k_points, &rowcolval_vals),
        });
    }

    let mut g_m_max_degree = [0usize; 3];
    for m in 0..3 {
        g_m_max_degree[m] = k_sizes[m] - 2;
    }

    Ok(ProverCircuit {
        info: CircuitInfo {
            num_variables: r1cs.num_variables,
            num_public: r1cs.num_public,
            num_constraints: r1cs.constraints.len(),
            input_domain_size: input_size,
            constraint_domain_size: r_size,
            variable_domain_size: c_size,
            k_domain_sizes: k_sizes,
            nonzero_counts,
            g_m_max_degree,
        },
        input_domain,
        variable_positions,
        matrices,
        index_polys: [index_polys[0].clone(), index_polys[1].clone(), index_polys[2].clone()],
        constraint_domain: domains.constraint_domain.clone(),
        variable_domain: domains.variable_domain.clone(),
        k_domains: domains.k_domains.clone(),
    })
}








































#[derive(Clone, Debug)]
pub struct AhpBlindings {

    pub witness: Vec<Vec<Vec<Fr>>>,

    pub g1: Vec<Fr>,
}












#[derive(Clone, Debug)]
pub struct AhpRoundCommitments {

    pub witness_commitments: Vec<Vec<Commitment>>,



    pub mask_commitment: Commitment,

    pub h0_commitment: Commitment,


    pub g1_commitment: Commitment,

    pub h1_commitment: Commitment,

    pub g_commitments: Vec<[Commitment; 3]>,

    pub h2_commitment: Commitment,
}






#[derive(Clone, Debug)]
pub struct AhpPolys {

    pub assignment_polys: Vec<Vec<Vec<Fr>>>,




    pub input_polys: Vec<Vec<Vec<Fr>>>,

    pub witness_polys: Vec<Vec<Vec<Fr>>>,

    pub mask_poly: Vec<Fr>,

    pub evaluation_polys: Vec<Vec<[Vec<Fr>; 3]>>,

    pub h0: Vec<Fr>,

    pub sigma_ij: Vec<Vec<[Fr; 3]>>,

    pub g1: Vec<Fr>,

    pub h1: Vec<Fr>,

    pub g_polys: Vec<[Vec<Fr>; 3]>,



    pub sigma_i: Vec<[Fr; 3]>,


    pub h_polys: Vec<[Vec<Fr>; 3]>,

    pub h2: Vec<Fr>,


    pub public_inputs: Vec<Vec<Vec<Fr>>>,





    pub blindings: Option<AhpBlindings>,








    pub commitments: Option<AhpRoundCommitments>,
}

impl AhpPolys {






    fn stored_commitments(&self) -> Option<&AhpRoundCommitments> {
        let c = self.commitments.as_ref()?;
        if c.witness_commitments.len() != self.witness_polys.len()
            || c.g_commitments.len() != self.g_polys.len()
        {
            return None;
        }
        for (crow, prow) in c.witness_commitments.iter().zip(self.witness_polys.iter()) {
            if crow.len() != prow.len() {
                return None;
            }
        }
        Some(c)
    }





    pub fn claims(&self, challenges: &AhpChallenges) -> AhpClaims {
        AhpClaims {
            mask_at_beta: eval_poly(&self.mask_poly, &challenges.beta),
            witness_at_beta: self
                .witness_polys
                .iter()
                .map(|row| row.iter().map(|w| eval_poly(w, &challenges.beta)).collect())
                .collect(),
            h0_at_alpha: eval_poly(&self.h0, &challenges.alpha),
            h1_at_beta: eval_poly(&self.h1, &challenges.beta),
            g1_at_beta: eval_poly(&self.g1, &challenges.beta),
            g_at_gamma: self
                .g_polys
                .iter()
                .map(|row| {
                    [
                        eval_poly(&row[0], &challenges.gamma),
                        eval_poly(&row[1], &challenges.gamma),
                        eval_poly(&row[2], &challenges.gamma),
                    ]
                })
                .collect(),
            h2_at_gamma: eval_poly(&self.h2, &challenges.gamma),
        }
    }

















    pub fn to_proof(&self, powers_g1: &[G1Point]) -> AhpProof {
        if let Some(c) = self.stored_commitments() {
            return AhpProof {
                witness_commitments: c.witness_commitments.clone(),
                mask_commitment: c.mask_commitment,
                h0_commitment: c.h0_commitment,
                sigma_ij: self.sigma_ij.clone(),
                g1_commitment: c.g1_commitment,
                h1_commitment: c.h1_commitment,
                g_commitments: c.g_commitments.clone(),
                sigma_i: self.sigma_i.clone(),
                h2_commitment: c.h2_commitment,
            };
        }
        AhpProof {
            witness_commitments: self
                .witness_polys
                .iter()
                .map(|row| row.iter().map(|w| commit(w, powers_g1)).collect())
                .collect(),
            mask_commitment: commit(&self.mask_poly, powers_g1),
            h0_commitment: commit(&self.h0, powers_g1),
            sigma_ij: self.sigma_ij.clone(),
            g1_commitment: commit(&self.g1, powers_g1),
            h1_commitment: commit(&self.h1, powers_g1),
            g_commitments: self
                .g_polys
                .iter()
                .map(|row| [commit(&row[0], powers_g1), commit(&row[1], powers_g1), commit(&row[2], powers_g1)])
                .collect(),
            sigma_i: self.sigma_i.clone(),
            h2_commitment: commit(&self.h2, powers_g1),
        }
    }





























    pub fn to_proof_hiding(
        &self,
        circuits: &[ProverCircuit],
        powers_g1: &[G1Point],
        gamma_powers_g1: &[G1Point],
        shifted_powers_g1: &[(usize, Vec<G1Point>)],
        shifted_gamma_powers_g1: &[(usize, Vec<G1Point>)],
    ) -> AleoResult<AhpProof> {
        if let Some(c) = self.stored_commitments() {
            return Ok(AhpProof {
                witness_commitments: c.witness_commitments.clone(),
                mask_commitment: c.mask_commitment,
                h0_commitment: c.h0_commitment,
                sigma_ij: self.sigma_ij.clone(),
                g1_commitment: c.g1_commitment,
                h1_commitment: c.h1_commitment,
                g_commitments: c.g_commitments.clone(),
                sigma_i: self.sigma_i.clone(),
                h2_commitment: c.h2_commitment,
            });
        }
        let blind = self.blindings.as_ref();
        let wit = |i: usize, j: usize| blind.map(|b| b.witness[i][j].as_slice());
        let mut witness_commitments = Vec::with_capacity(self.witness_polys.len());
        for (i, row) in self.witness_polys.iter().enumerate() {
            let mut inner = Vec::with_capacity(row.len());
            for (j, w) in row.iter().enumerate() {
                inner.push(checked_commit_hiding_opt(w, wit(i, j), powers_g1, gamma_powers_g1)?);
            }
            witness_commitments.push(inner);
        }
        let (_, global_c, _) = global_sizes(circuits);
        let mut g_commitments = Vec::with_capacity(self.g_polys.len());
        for (i, row) in self.g_polys.iter().enumerate() {
            let mut grow = Vec::with_capacity(3);
            for m in 0..3 {
                let bound_m = circuits[i].info.k_domain_sizes[m].saturating_sub(2);



                grow.push(checked_commit_bounded(
                    &row[m],
                    powers_g1,
                    shifted_powers_g1,
                    bound_m,
                )?);
            }
            g_commitments.push([grow[0], grow[1], grow[2]]);
        }
        Ok(AhpProof {
            witness_commitments,



            mask_commitment: checked_commit(&self.mask_poly, powers_g1)?,
            h0_commitment: checked_commit(&self.h0, powers_g1)?,
            sigma_ij: self.sigma_ij.clone(),
            g1_commitment: checked_commit_bounded_hiding(
                &self.g1,
                blind.map(|b| b.g1.as_slice()),
                powers_g1,
                gamma_powers_g1,
                shifted_powers_g1,
                shifted_gamma_powers_g1,
                global_c.saturating_sub(2),
            )?,
            h1_commitment: checked_commit(&self.h1, powers_g1)?,
            g_commitments,
            sigma_i: self.sigma_i.clone(),
            h2_commitment: checked_commit(&self.h2, powers_g1)?,
        })
    }
}


fn global_sizes(circuits: &[ProverCircuit]) -> (usize, usize, usize) {
    let (mut r_size, mut c_size, mut k_size) = (1usize, 1usize, 1usize);
    for c in circuits {
        r_size = lcm(r_size, c.info.constraint_domain_size);
        c_size = lcm(c_size, c.info.variable_domain_size);
        for &km in &c.info.k_domain_sizes {
            k_size = lcm(k_size, km);
        }
    }
    (r_size, c_size, k_size)
}
















fn matrix_alpha_poly(circuit: &ProverCircuit, m: usize, alpha: &Fr) -> Vec<Fr> {
    let r_points = &circuit.constraint_domain;
    let c_points = &circuit.variable_domain;
    let canonical = r_points.len() == circuit.info.constraint_domain_size
        && c_points.len() == circuit.info.variable_domain_size
        && !r_points.is_empty()
        && is_canonical_omega(r_points)
        && is_canonical_omega(c_points);
    if canonical {
        let n_r = r_points.len();
        let n_c = c_points.len();
        let mut values = alloc::vec![Fr::zero(); n_c];
        let alpha_row = r_points.iter().position(|p| p.ct_eq(alpha) == 1);
        match alpha_row {
            Some(row_idx) => {
                for e in &circuit.matrices[m] {
                    if e.row == row_idx {
                        values[e.col] = values[e.col].add(&e.value);
                    }
                }
            }
            None => {
                let v_alpha = alpha.pow_u64(n_r as u64).sub(&Fr::one());
                let n_inv = Fr::from_u64(n_r as u64)
                    .invert()
                    .expect("matrix_alpha_poly: |R| invertible");
                let diffs: Vec<Fr> = r_points.iter().map(|p| alpha.sub(p)).collect();
                let inv_diffs = batch_invert(&diffs);
                let scale = v_alpha.mul(&n_inv);
                let lvals: Vec<Fr> = (0..n_r)
                    .map(|idx| r_points[idx].mul(&scale).mul(&inv_diffs[idx]))
                    .collect();
                for e in &circuit.matrices[m] {
                    let term = e.value.mul(&lvals[e.row]);
                    values[e.col] = values[e.col].add(&term);
                }
            }
        }
        return interpolate_domain(c_points, &values);
    }

    let basis_r = lagrange_basis(r_points);
    let basis_c = lagrange_basis(c_points);
    let mut acc: Vec<Fr> = Vec::new();
    for e in &circuit.matrices[m] {
        let coeff = e.value.mul(&eval_poly(&basis_r[e.row], alpha));
        let term = poly_scale(&basis_c[e.col], &coeff);
        acc = poly_add(&acc, &term);
    }
    acc
}








fn checked_commit(poly: &[Fr], powers_g1: &[G1Point]) -> AleoResult<Commitment> {
    if trimmed_len(poly) > powers_g1.len() {
        return Err(AleoError::DegreeTooLarge);
    }
    Ok(commit(poly, powers_g1))
}







fn shifted_slice<'a>(
    shifted_powers_g1: &'a [(usize, Vec<G1Point>)],
    bound: usize,
) -> Option<&'a [G1Point]> {
    shifted_powers_g1
        .iter()
        .find(|(b, _)| *b == bound)
        .map(|(_, slice)| slice.as_slice())
}







fn checked_commit_bounded(
    poly: &[Fr],
    powers_g1: &[G1Point],
    shifted_powers_g1: &[(usize, Vec<G1Point>)],
    bound: usize,
) -> AleoResult<Commitment> {
    match shifted_slice(shifted_powers_g1, bound) {
        Some(slice) => checked_commit(poly, slice),
        None => checked_commit(poly, powers_g1),
    }
}






fn shifted_gamma_slice<'a>(
    shifted_gamma_powers_g1: &'a [(usize, Vec<G1Point>)],
    bound: usize,
) -> Option<&'a [G1Point]> {
    shifted_gamma_powers_g1
        .iter()
        .find(|(b, _)| *b == bound)
        .map(|(_, slice)| slice.as_slice())
}






fn checked_commit_hiding_opt(
    poly: &[Fr],
    blinding: Option<&[Fr]>,
    powers_g1: &[G1Point],
    gamma_powers_g1: &[G1Point],
) -> AleoResult<Commitment> {
    match blinding {
        Some(b) => commit_hiding(poly, b, powers_g1, gamma_powers_g1),
        None => checked_commit(poly, powers_g1),
    }
}












#[allow(clippy::too_many_arguments)]
fn checked_commit_bounded_hiding(
    poly: &[Fr],
    blinding: Option<&[Fr]>,
    powers_g1: &[G1Point],
    gamma_powers_g1: &[G1Point],
    shifted_powers_g1: &[(usize, Vec<G1Point>)],
    shifted_gamma_powers_g1: &[(usize, Vec<G1Point>)],
    bound: usize,
) -> AleoResult<Commitment> {
    match blinding {
        None => checked_commit_bounded(poly, powers_g1, shifted_powers_g1, bound),
        Some(b) => match shifted_slice(shifted_powers_g1, bound) {
            Some(slice) => {
                let gamma_slice = shifted_gamma_slice(shifted_gamma_powers_g1, bound)
                    .ok_or(AleoError::DegreeTooLarge)?;
                commit_hiding(poly, b, slice, gamma_slice)
            }
            None => commit_hiding(poly, b, powers_g1, gamma_powers_g1),
        },
    }
}























pub fn prove_ahp(
    circuits: &[ProverCircuit],
    assignments: &[Vec<Vec<Fr>>],
    mask_poly: &[Fr],
    challenges: &AhpChallenges,
) -> AleoResult<AhpPolys> {
    prove_ahp_inner(circuits, assignments, mask_poly, challenges, &[])
}















fn prove_ahp_inner(
    circuits: &[ProverCircuit],
    assignments: &[Vec<Vec<Fr>>],
    mask_poly: &[Fr],
    challenges: &AhpChallenges,
    witness_extensions: &[Vec<Vec<Fr>>],
) -> AleoResult<AhpPolys> {
    Ok(prove_ahp_inner_impl(
        circuits,
        assignments,
        mask_poly,
        challenges.clone(),
        witness_extensions,
        true,
        &[],


        AleoVersion::V2,
        None,
        None,


        None,
        &[],
        &[],
    )?
    .0)
}




















fn prove_ahp_inner_transcript(
    circuits: &[ProverCircuit],
    assignments: &[Vec<Vec<Fr>>],
    mask_poly: &[Fr],
    witness_extensions: &[Vec<Vec<Fr>>],
    mask_present: bool,
    shifted_powers_g1: &[(usize, Vec<G1Point>)],
    version: AleoVersion,
    powers_g1: &[G1Point],



    blindings: Option<&AhpBlindings>,
    gamma_powers_g1: &[G1Point],
    shifted_gamma_powers_g1: &[(usize, Vec<G1Point>)],
    transcript: &mut Transcript,
) -> AleoResult<(AhpPolys, AhpChallenges)> {
    let n = circuits.len();



    let placeholder = AhpChallenges {
        taus: assignments
            .iter()
            .map(|row| alloc::vec![Fr::one(); row.len()])
            .collect(),
        nus: alloc::vec![Fr::one(); n],
        alpha: Fr::zero(),
        etas: [Fr::one(); 3],
        mus: alloc::vec![Fr::one(); n],
        rhos: assignments
            .iter()
            .map(|row| alloc::vec![Fr::one(); row.len()])
            .collect(),
        beta: Fr::zero(),
        deltas: alloc::vec![[Fr::one(); 3]; n],
        gamma: Fr::zero(),
    };
    prove_ahp_inner_impl(
        circuits,
        assignments,
        mask_poly,
        placeholder,
        witness_extensions,
        mask_present,
        shifted_powers_g1,
        version,
        Some(powers_g1),
        Some(transcript),
        blindings,
        gamma_powers_g1,
        shifted_gamma_powers_g1,
    )
}


























fn prove_ahp_inner_impl(
    circuits: &[ProverCircuit],
    assignments: &[Vec<Vec<Fr>>],
    mask_poly: &[Fr],
    mut challenges: AhpChallenges,
    witness_extensions: &[Vec<Vec<Fr>>],
    mask_present: bool,
    shifted_powers_g1: &[(usize, Vec<G1Point>)],



    version: AleoVersion,
    powers_g1: Option<&[G1Point]>,
    mut transcript: Option<&mut Transcript>,



    blindings: Option<&AhpBlindings>,
    gamma_powers_g1: &[G1Point],
    shifted_gamma_powers_g1: &[(usize, Vec<G1Point>)],
) -> AleoResult<(AhpPolys, AhpChallenges)> {

    if circuits.is_empty() {
        return Err(AleoError::InvalidLength);
    }
    let n = circuits.len();
    if assignments.len() != n
        || challenges.nus.len() != n
        || challenges.mus.len() != n
        || challenges.deltas.len() != n
        || challenges.taus.len() != n
        || challenges.rhos.len() != n
    {
        return Err(AleoError::InvalidLength);
    }
    for i in 0..n {
        let d_i = assignments[i].len();
        if d_i == 0 || challenges.taus[i].len() != d_i || challenges.rhos[i].len() != d_i {
            return Err(AleoError::InvalidLength);
        }
        for j in 0..d_i {
            if assignments[i][j].len() != circuits[i].info.num_variables {
                return Err(AleoError::InvalidLength);
            }
        }
    }
    if !witness_extensions.is_empty() {
        if witness_extensions.len() != n {
            return Err(AleoError::InvalidLength);
        }
        for i in 0..n {
            if witness_extensions[i].len() != assignments[i].len() {
                return Err(AleoError::InvalidLength);
            }
        }
    }




    if let Some(b) = blindings {
        if b.witness.len() != n {
            return Err(AleoError::InvalidLength);
        }
        for i in 0..n {
            if b.witness[i].len() != assignments[i].len() {
                return Err(AleoError::InvalidLength);
            }
        }
    }
    let (global_r, global_c, global_k) = global_sizes(circuits);





    let mut alpha = challenges.alpha;
    let mut beta = challenges.beta;



    let global_c_points = &circuits
        .iter()
        .max_by_key(|c| c.info.variable_domain_size)
        .expect("non-empty batch")
        .variable_domain;





















    let mask_sum = if validate_subgroup(global_c_points, global_c).is_ok() {
        let mut fold = Fr::zero();
        let mut j = 0usize;
        while j < mask_poly.len() {
            fold = fold.add(&mask_poly[j]);
            match j.checked_add(global_c) {
                Some(next) => j = next,
                None => break,
            }
        }
        fold.mul(&Fr::from_u64(global_c as u64))
    } else {
        let mut sum = Fr::zero();
        for kappa in global_c_points {
            sum = sum.add(&eval_poly(mask_poly, kappa));
        }
        sum
    };
    if mask_sum.ct_eq(&Fr::zero()) == 0 {
        return Err(AleoError::VerificationFailed);
    }
    let mask_poly_trimmed = trim_poly(mask_poly.to_vec());


    let mut assignment_polys: Vec<Vec<Vec<Fr>>> = Vec::with_capacity(n);
    let mut input_polys: Vec<Vec<Vec<Fr>>> = Vec::with_capacity(n);
    let mut witness_polys: Vec<Vec<Vec<Fr>>> = Vec::with_capacity(n);
    let mut public_inputs: Vec<Vec<Vec<Fr>>> = Vec::with_capacity(n);
    let mut evaluation_polys: Vec<Vec<[Vec<Fr>; 3]>> = Vec::with_capacity(n);

    let mut satisfied: u8 = 1;
    for i in 0..n {
        let circuit = &circuits[i];





        let v_input = if is_canonical_omega(&circuit.input_domain) {
            vanishing_poly(circuit.input_domain.len())
        } else {
            vanishing_from_points(&circuit.input_domain)
        };
        let mut a_row: Vec<Vec<Fr>> = Vec::new();
        let mut x_row: Vec<Vec<Fr>> = Vec::new();
        let mut w_row: Vec<Vec<Fr>> = Vec::new();
        let mut pub_row: Vec<Vec<Fr>> = Vec::new();
        let mut e_row: Vec<[Vec<Fr>; 3]> = Vec::new();
        for (inst_idx, assignment) in assignments[i].iter().enumerate() {
            satisfied &= assignment[0].ct_eq(&Fr::one());





            let nx = circuit.info.input_domain_size;
            let public_plain_len = circuit.info.num_public + 1;
            let xvals: Vec<Fr> = (0..nx)
                .map(|t| if t < public_plain_len { assignment[t] } else { Fr::zero() })
                .collect();

            let mut z_domain = alloc::vec![Fr::zero(); circuit.info.variable_domain_size];
            for (t, v) in assignment.iter().enumerate() {
                let padded = spec_plain_index(t, public_plain_len, nx);
                z_domain[circuit.variable_positions[padded]] = *v;
            }
            let mut z_poly = interpolate_domain(&circuit.variable_domain, &z_domain);
            let x_poly = interpolate_domain(&circuit.input_domain, &xvals);




            let mut w_poly = if is_canonical_omega(&circuit.input_domain) {
                divmod_vanishing(
                    &poly_sub(&z_poly, &x_poly),
                    circuit.input_domain.len(),
                )?
            } else {
                exact_quotient(&poly_sub(&z_poly, &x_poly), &v_input)?
            };










            let ext_coeffs: &[Fr] = if witness_extensions.is_empty() {
                &[]
            } else {
                &witness_extensions[i][inst_idx]
            };
            if !ext_coeffs.is_empty() {





                let v_witness = if is_canonical_omega(&circuit.variable_domain)
                    && is_canonical_omega(&circuit.input_domain)
                    && !circuit.input_domain.is_empty()
                    && circuit.variable_domain.len() % circuit.input_domain.len() == 0
                {
                    let c_len = circuit.variable_domain.len();
                    let in_len = circuit.input_domain.len();
                    let mut vw = alloc::vec![Fr::zero(); c_len - in_len + 1];
                    let mut idx = 0usize;
                    while idx < c_len {
                        vw[idx] = Fr::one();
                        idx += in_len;
                    }
                    vw
                } else {
                    let witness_points: Vec<Fr> = circuit
                        .variable_domain
                        .iter()
                        .filter(|p| {
                            !circuit.input_domain.iter().any(|q| q.ct_eq(p) == 1)
                        })
                        .cloned()
                        .collect();
                    vanishing_from_points(&witness_points)
                };
                let term_w = poly_mul(&v_witness, ext_coeffs);
                let term_z = poly_mul(&v_input, &term_w);
                w_poly = poly_add(&w_poly, &term_w);
                z_poly = poly_add(&z_poly, &term_z);
            }



            let mut z_m_vals: [Vec<Fr>; 3] = [
                alloc::vec![Fr::zero(); circuit.info.constraint_domain_size],
                alloc::vec![Fr::zero(); circuit.info.constraint_domain_size],
                alloc::vec![Fr::zero(); circuit.info.constraint_domain_size],
            ];
            for m in 0..3 {
                for e in &circuit.matrices[m] {
                    let term = e.value.mul(&z_domain[e.col]);
                    z_m_vals[m][e.row] = z_m_vals[m][e.row].add(&term);
                }
            }
            for r in 0..circuit.info.num_constraints {
                let prod = z_m_vals[0][r].mul(&z_m_vals[1][r]);
                satisfied &= prod.ct_eq(&z_m_vals[2][r]);
            }
            let z_m_polys = [
                interpolate_domain(&circuit.constraint_domain, &z_m_vals[0]),
                interpolate_domain(&circuit.constraint_domain, &z_m_vals[1]),
                interpolate_domain(&circuit.constraint_domain, &z_m_vals[2]),
            ];
            a_row.push(z_poly);
            x_row.push(x_poly);
            w_row.push(w_poly);
            pub_row.push(xvals);
            e_row.push(z_m_polys);
        }
        assignment_polys.push(a_row);
        input_polys.push(x_row);
        witness_polys.push(w_row);
        public_inputs.push(pub_row);
        evaluation_polys.push(e_row);
    }
    if satisfied == 0 {
        return Err(AleoError::VerificationFailed);
    }









    let mut stored_witness_commitments: Vec<Vec<Commitment>> = Vec::new();
    let mut stored_mask_commitment = Commitment(G1Point::identity());
    let mut stored_h0_commitment = Commitment(G1Point::identity());
    let mut stored_g1_commitment = Commitment(G1Point::identity());
    let mut stored_h1_commitment = Commitment(G1Point::identity());
    let mut stored_g_commitments: Vec<[Commitment; 3]> = Vec::new();
    let mut stored_h2_commitment = Commitment(G1Point::identity());





    if let Some(tr) = transcript.as_mut() {
        let powers = powers_g1.expect("prove_ahp_inner_impl: transcript mode requires powers_g1");
        for i in 0..n {
            let mut w_row: Vec<Commitment> = Vec::with_capacity(witness_polys[i].len());
            for j in 0..witness_polys[i].len() {



                let cm_w = checked_commit_hiding_opt(
                    &witness_polys[i][j],
                    blindings.map(|b| b.witness[i][j].as_slice()),
                    powers,
                    gamma_powers_g1,
                )?;
                tr.absorb_native_g1(&cm_w.0);
                w_row.push(cm_w);
            }
            stored_witness_commitments.push(w_row);
        }













        stored_mask_commitment = checked_commit(&mask_poly_trimmed, powers)?;
        if mask_present {
            tr.absorb_native_g1(&stored_mask_commitment.0);
        }
        let mut taus: Vec<Vec<Fr>> = Vec::with_capacity(n);
        let mut nus: Vec<Fr> = Vec::with_capacity(n);
        for i in 0..n {
            let d = assignments[i].len();
            let count = (d - 1) + if i > 0 { 1 } else { 0 };
            let elems = tr.squeeze_nonnative_field_elements(count);
            let mut row = Vec::with_capacity(d);
            row.push(Fr::one());
            row.extend_from_slice(&elems[..d - 1]);
            taus.push(row);
            nus.push(if i > 0 { elems[d - 1] } else { Fr::one() });
        }
        challenges.taus = taus;
        challenges.nus = nus;
    }





    let mut row_poly: Vec<Fr> = Vec::new();
    for i in 0..n {
        let circuit = &circuits[i];
        let sel = selector_poly(global_r, circuit.info.constraint_domain_size);
        let mut inner: Vec<Fr> = Vec::new();
        for j in 0..evaluation_polys[i].len() {
            let prod = poly_mul(&evaluation_polys[i][j][0], &evaluation_polys[i][j][1]);
            let diff = poly_sub(&prod, &evaluation_polys[i][j][2]);
            let term = poly_scale(&diff, &challenges.taus[i][j]);
            inner = poly_add(&inner, &term);
        }
        let weighted = poly_scale(&poly_mul(&sel, &inner), &challenges.nus[i]);
        row_poly = poly_add(&row_poly, &weighted);
    }

    let h0 = divmod_vanishing(&row_poly, global_r)?;





    if let Some(tr) = transcript.as_mut() {
        let powers = powers_g1.expect("prove_ahp_inner_impl: transcript mode requires powers_g1");


        let cm_h0 = checked_commit(&h0, powers)?;

        stored_h0_commitment = cm_h0;
        tr.absorb_native_g1(&cm_h0.0);
        alpha = tr.squeeze_nonnative_field_elements(1)[0];
        challenges.alpha = alpha;
    }


    let mut sigma_ij: Vec<Vec<[Fr; 3]>> = Vec::with_capacity(n);
    for i in 0..n {
        let mut row = Vec::with_capacity(evaluation_polys[i].len());
        for j in 0..evaluation_polys[i].len() {
            row.push([
                eval_poly(&evaluation_polys[i][j][0], &alpha),
                eval_poly(&evaluation_polys[i][j][1], &alpha),
                eval_poly(&evaluation_polys[i][j][2], &alpha),
            ]);
        }
        sigma_ij.push(row);
    }







    if let Some(tr) = transcript.as_mut() {
        for i in 0..n {
            for j in 0..sigma_ij[i].len() {
                tr.absorb_nonnative_field_elements(&sigma_ij[i][j]);
            }
        }
        let mut mus: Vec<Fr> = Vec::with_capacity(n);
        let mut rhos: Vec<Vec<Fr>> = Vec::with_capacity(n);
        for i in 0..n {
            let d = assignments[i].len();
            let count = (d - 1) + if i > 0 { 1 } else { 0 };
            let elems = tr.squeeze_nonnative_field_elements(count);
            let mut row = Vec::with_capacity(d);
            row.push(Fr::one());
            row.extend_from_slice(&elems[..d - 1]);
            rhos.push(row);
            mus.push(if i > 0 { elems[d - 1] } else { Fr::one() });
        }
        challenges.mus = mus;
        challenges.rhos = rhos;



        challenges.etas = match version {
            AleoVersion::V2 => {
                let eta_elems = tr.squeeze_nonnative_field_elements(2);
                [Fr::one(), eta_elems[0], eta_elems[1]]
            }
            AleoVersion::V3 => {
                let eta_elems = tr.squeeze_nonnative_field_elements(3);
                [eta_elems[0], eta_elems[1], eta_elems[2]]
            }
        };
    }


    let mut sigma_total = Fr::zero();
    for i in 0..n {
        for j in 0..sigma_ij[i].len() {
            for m in 0..3 {
                let term = challenges.mus[i]
                    .mul(&challenges.rhos[i][j])
                    .mul(&challenges.etas[m])
                    .mul(&sigma_ij[i][j][m]);
                sigma_total = sigma_total.add(&term);
            }
        }
    }





    let mut s_poly: Vec<Fr> = mask_poly_trimmed.clone();
    for i in 0..n {
        let circuit = &circuits[i];
        let sel = selector_poly(global_c, circuit.info.variable_domain_size);
        let mhat_alpha: [Vec<Fr>; 3] = [
            matrix_alpha_poly(circuit, 0, &alpha),
            matrix_alpha_poly(circuit, 1, &alpha),
            matrix_alpha_poly(circuit, 2, &alpha),
        ];
        for j in 0..assignment_polys[i].len() {
            for m in 0..3 {
                let coeff = challenges.mus[i]
                    .mul(&challenges.rhos[i][j])
                    .mul(&challenges.etas[m]);
                let prod = poly_mul(&mhat_alpha[m], &assignment_polys[i][j]);
                let term = poly_scale(&poly_mul(&sel, &prod), &coeff);
                s_poly = poly_add(&s_poly, &term);
            }
        }
    }
    let sigma_const = sigma_total
        .mul(&Fr::from_u64(global_c as u64).invert().map_err(|_| AleoError::InvalidLength)?);
    let t_poly = poly_sub(&s_poly, &alloc::vec![sigma_const]);



    let rem = vanishing_remainder(&t_poly, global_c);
    if !coeff_at(&rem, 0).is_zero() {
        return Err(AleoError::VerificationFailed);
    }
    let g1 = un_times_x(&rem);
    if trimmed_len(&g1) > global_c.saturating_sub(1) {
        return Err(AleoError::DegreeTooLarge);
    }

    let h1 = divmod_vanishing(&poly_sub(&t_poly, &times_x(&g1)), global_c)?;


    if let Some(tr) = transcript.as_mut() {
        let powers = powers_g1.expect("prove_ahp_inner_impl: transcript mode requires powers_g1");



        let cm_g1 = checked_commit_bounded_hiding(
            &g1,
            blindings.map(|b| b.g1.as_slice()),
            powers,
            gamma_powers_g1,
            shifted_powers_g1,
            shifted_gamma_powers_g1,
            global_c - 2,
        )?;



        stored_g1_commitment = cm_g1;
        tr.absorb_native_g1(&cm_g1.0);


        let cm_h1 = checked_commit(&h1, powers)?;
        stored_h1_commitment = cm_h1;
        tr.absorb_native_g1(&cm_h1.0);
        beta = tr.squeeze_nonnative_field_element();
        challenges.beta = beta;
    }


    let mut g_polys: Vec<[Vec<Fr>; 3]> = Vec::with_capacity(n);
    let mut h_polys: Vec<[Vec<Fr>; 3]> = Vec::with_capacity(n);
    let mut sigma_i: Vec<[Fr; 3]> = Vec::with_capacity(n);
    for i in 0..n {
        let circuit = &circuits[i];
        let v_alpha_i = alpha
            .pow_u64(circuit.info.constraint_domain_size as u64)
            .sub(&Fr::one());
        let v_beta_i = beta
            .pow_u64(circuit.info.variable_domain_size as u64)
            .sub(&Fr::one());
        let rc_scale = Fr::from_u64(circuit.info.constraint_domain_size as u64)
            .mul(&Fr::from_u64(circuit.info.variable_domain_size as u64));
        let mut g_row: [Vec<Fr>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut h_row: [Vec<Fr>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut sig_row = [Fr::zero(); 3];
        for m in 0..3 {
            let k_size = circuit.info.k_domain_sizes[m];

            let mhat_alpha = matrix_alpha_poly(circuit, m, &alpha);
            let sigma_mi = eval_poly(&mhat_alpha, &beta);



            let idx = &circuit.index_polys[m];
            let a_poly = poly_scale(&idx.rowcolval, &v_alpha_i.mul(&v_beta_i));
            let mut b_poly: Vec<Fr> = alloc::vec![alpha.mul(&beta)];
            b_poly = poly_sub(&b_poly, &poly_scale(&idx.col, &alpha));
            b_poly = poly_sub(&b_poly, &poly_scale(&idx.row, &beta));
            b_poly = poly_add(&b_poly, &idx.rowcol);
            b_poly = poly_scale(&b_poly, &rc_scale);











            let mut a_vals: Vec<Fr> = Vec::with_capacity(k_size);
            let mut b_vals: Vec<Fr> = Vec::with_capacity(k_size);
            for t in 0..k_size {
                let (rv, cv, val) = if t < circuit.matrices[m].len() {
                    let e = &circuit.matrices[m][t];
                    (circuit.constraint_domain[e.row], circuit.variable_domain[e.col], e.value)
                } else {
                    (circuit.constraint_domain[0], circuit.variable_domain[0], Fr::zero())
                };
                let b_val = rc_scale.mul(&alpha.sub(&rv)).mul(&beta.sub(&cv));
                if b_val.is_zero() {
                    return Err(AleoError::VerificationFailed);
                }
                let a_val = v_alpha_i.mul(&v_beta_i).mul(&rv).mul(&cv).mul(&val);
                a_vals.push(a_val);
                b_vals.push(b_val);
            }
            let inv_b_vals = batch_invert(&b_vals);
            let p_vals: Vec<Fr> = a_vals
                .iter()
                .zip(&inv_b_vals)
                .map(|(a_val, inv_b)| a_val.mul(inv_b))
                .collect();

            let p_poly = interpolate_domain(&circuit.k_domains[m], &p_vals);


            let expected_const = sigma_mi
                .mul(&Fr::from_u64(k_size as u64).invert().map_err(|_| AleoError::InvalidLength)?);
            if coeff_at(&p_poly, 0).ct_eq(&expected_const) == 0 {
                return Err(AleoError::VerificationFailed);
            }





            sig_row[m] = coeff_at(&p_poly, 0);
            let g_poly = un_times_x(&p_poly);
            if trimmed_len(&g_poly) > k_size.saturating_sub(1) {
                return Err(AleoError::DegreeTooLarge);
            }
            let d_poly = poly_sub(&a_poly, &poly_mul(&b_poly, &p_poly));

            let h_poly = divmod_vanishing(&d_poly, k_size)?;
            g_row[m] = g_poly;
            h_row[m] = h_poly;
        }
        g_polys.push(g_row);
        h_polys.push(h_row);
        sigma_i.push(sig_row);
    }





    if let Some(tr) = transcript.as_mut() {
        let powers = powers_g1.expect("prove_ahp_inner_impl: transcript mode requires powers_g1");
        for i in 0..n {

            let mut g_row = [Commitment(G1Point::identity()); 3];
            for m in 0..3 {



                let bound_m = circuits[i].info.k_domain_sizes[m].saturating_sub(2);



                let cm_g = checked_commit_bounded(
                    &g_polys[i][m],
                    powers,
                    shifted_powers_g1,
                    bound_m,
                )?;
                tr.absorb_native_g1(&cm_g.0);

                g_row[m] = cm_g;
            }
            stored_g_commitments.push(g_row);
        }
        for i in 0..n {
            tr.absorb_nonnative_field_elements(&sigma_i[i]);
        }
        let mut deltas: Vec<[Fr; 3]> = Vec::with_capacity(n);
        for i in 0..n {
            let mut row = [Fr::one(); 3];
            if i == 0 {
                let elems = tr.squeeze_nonnative_field_elements(2);
                row[1] = elems[0];
                row[2] = elems[1];
            } else {
                let elems = tr.squeeze_nonnative_field_elements(3);
                row[0] = elems[0];
                row[1] = elems[1];
                row[2] = elems[2];
            }
            deltas.push(row);
        }
        challenges.deltas = deltas;
    }


    let mut h2: Vec<Fr> = Vec::new();
    for i in 0..n {
        for m in 0..3 {
            let k_size = circuits[i].info.k_domain_sizes[m];
            let ratio = Fr::from_u64(k_size as u64)
                .mul(&Fr::from_u64(global_k as u64).invert().map_err(|_| AleoError::InvalidLength)?);
            let coeff = challenges.deltas[i][m].mul(&ratio);
            let term = poly_scale(&h_polys[i][m], &coeff);
            h2 = poly_add(&h2, &term);
        }
    }


    if let Some(tr) = transcript.as_mut() {
        let powers = powers_g1.expect("prove_ahp_inner_impl: transcript mode requires powers_g1");


        let cm_h2 = checked_commit(&h2, powers)?;

        stored_h2_commitment = cm_h2;
        tr.absorb_native_g1(&cm_h2.0);
        challenges.gamma = tr.squeeze_nonnative_field_element();
    }

    let polys = AhpPolys {
        assignment_polys,
        input_polys,
        witness_polys,
        mask_poly: mask_poly_trimmed,
        evaluation_polys,
        h0,
        sigma_ij,
        g1,
        h1,
        g_polys,
        sigma_i,
        h_polys,
        h2,
        public_inputs,

        blindings: blindings.cloned(),


        commitments: if transcript.is_some() {
            Some(AhpRoundCommitments {
                witness_commitments: stored_witness_commitments,
                mask_commitment: stored_mask_commitment,
                h0_commitment: stored_h0_commitment,
                g1_commitment: stored_g1_commitment,
                h1_commitment: stored_h1_commitment,
                g_commitments: stored_g_commitments,
                h2_commitment: stored_h2_commitment,
            })
        } else {
            None
        },
    };
    Ok((polys, challenges))
}






































#[allow(clippy::type_complexity)]
fn zk_setup(
    r1cs_list: &[R1cs],
    domains_list: &[CircuitDomains],
    assignments: &[Vec<Vec<Fr>>],
    extension_degree: usize,
    seed: Option<&[u8; 32]>,
    sample_blindings: bool,
) -> AleoResult<(
    Vec<ProverCircuit>,
    Vec<Vec<Vec<Fr>>>,
    Vec<Fr>,
    Vec<Vec<Vec<Fr>>>,
    Option<AhpBlindings>,
)> {






    let circuits = index_zk_augmented(r1cs_list, domains_list, assignments)?;
    let (augmented_assignments, mask_poly, extensions, blindings) = zk_setup_from_indexed(
        &circuits,
        assignments,
        extension_degree,
        seed,
        sample_blindings,
    )?;
    Ok((
        circuits,
        augmented_assignments,
        mask_poly,
        extensions,
        blindings,
    ))
}










fn index_zk_augmented(
    r1cs_list: &[R1cs],
    domains_list: &[CircuitDomains],
    assignments: &[Vec<Vec<Fr>>],
) -> AleoResult<Vec<ProverCircuit>> {
    if r1cs_list.is_empty() || domains_list.len() != r1cs_list.len() || assignments.len() != r1cs_list.len() {
        return Err(AleoError::InvalidLength);
    }

    let mut augmented_r1cs: Vec<R1cs> = Vec::with_capacity(r1cs_list.len());
    for (idx, plain) in r1cs_list.iter().enumerate() {
        if plain.num_variables == 0 {
            return Err(AleoError::InvalidLength);
        }
        for row in &assignments[idx] {
            if row.len() != plain.num_variables {
                return Err(AleoError::InvalidLength);
            }
        }
        augmented_r1cs.push(augmented_skeleton(plain)?);
    }

    let mut circuits: Vec<ProverCircuit> = Vec::with_capacity(augmented_r1cs.len());
    for idx in 0..augmented_r1cs.len() {
        circuits.push(index_circuit(&augmented_r1cs[idx], &domains_list[idx])?);
    }
    Ok(circuits)
}















#[allow(clippy::type_complexity)]
fn zk_setup_from_indexed(
    indexed_list: &[ProverCircuit],
    assignments: &[Vec<Vec<Fr>>],
    extension_degree: usize,
    seed: Option<&[u8; 32]>,
    sample_blindings: bool,
) -> AleoResult<(
    Vec<Vec<Vec<Fr>>>,
    Vec<Fr>,
    Vec<Vec<Vec<Fr>>>,
    Option<AhpBlindings>,
)> {
    if indexed_list.is_empty() || assignments.len() != indexed_list.len() {
        return Err(AleoError::InvalidLength);
    }
    let mut sampler = FrSampler::new(seed)?;

    let mut augmented_assignments: Vec<Vec<Vec<Fr>>> = Vec::with_capacity(indexed_list.len());
    for (idx, circuit) in indexed_list.iter().enumerate() {
        let plain_len = circuit
            .info
            .num_variables
            .checked_sub(HIDING_VARIABLES)
            .filter(|&n| n > 0)
            .ok_or(AleoError::InvalidLength)?;
        for row in &assignments[idx] {
            if row.len() != plain_len {
                return Err(AleoError::InvalidLength);
            }
        }
        let mut rows: Vec<Vec<Fr>> = Vec::with_capacity(assignments[idx].len());
        for row in &assignments[idx] {
            let rho_a = sampler.next_fr();
            let rho_b = sampler.next_fr();
            let rho_c = rho_a.mul(&rho_b);
            let mut extended = row.clone();
            extended.push(rho_a);
            extended.push(rho_b);
            extended.push(rho_c);
            rows.push(extended);
        }
        augmented_assignments.push(rows);
    }
    let (_, global_c, _) = global_sizes(indexed_list);


    let mask_bound = mask_coefficient_count(global_c, extension_degree)?;
    let mut mask_poly = alloc::vec![Fr::zero(); mask_bound.max(1)];
    for j in 1..mask_bound {
        mask_poly[j] = sampler.next_fr();
    }
    let mut multiple_sum = Fr::zero();
    let mut j = global_c;
    while j < mask_bound {
        multiple_sum = multiple_sum.add(&mask_poly[j]);
        match j.checked_add(global_c) {
            Some(next) => j = next,
            None => break,
        }
    }
    mask_poly[0] = multiple_sum.neg();

    let mut extensions: Vec<Vec<Vec<Fr>>> = Vec::with_capacity(indexed_list.len());
    for idx in 0..indexed_list.len() {
        let mut rows: Vec<Vec<Fr>> = Vec::with_capacity(augmented_assignments[idx].len());
        for _ in 0..augmented_assignments[idx].len() {
            let mut coeffs = Vec::with_capacity(extension_degree);
            for _ in 0..extension_degree {
                coeffs.push(sampler.next_fr());
            }
            rows.push(coeffs);
        }
        extensions.push(rows);
    }

    let blindings = if sample_blindings {

        let sample_poly = |sampler: &mut FrSampler| -> Vec<Fr> {
            (0..3).map(|_| sampler.next_fr()).collect()
        };
        let mut bwit: Vec<Vec<Vec<Fr>>> = Vec::with_capacity(indexed_list.len());
        for idx in 0..indexed_list.len() {
            let mut rows = Vec::with_capacity(augmented_assignments[idx].len());
            for _ in 0..augmented_assignments[idx].len() {
                rows.push(sample_poly(&mut sampler));
            }
            bwit.push(rows);
        }



        let bg1 = sample_poly(&mut sampler);
        Some(AhpBlindings {
            witness: bwit,
            g1: bg1,
        })
    } else {
        None
    };
    Ok((augmented_assignments, mask_poly, extensions, blindings))
}






























pub fn prove_ahp_zk(
    r1cs_list: &[R1cs],
    domains_list: &[CircuitDomains],
    assignments: &[Vec<Vec<Fr>>],
    challenges: &AhpChallenges,
    extension_degree: usize,
    seed: Option<&[u8; 32]>,
) -> AleoResult<(Vec<ProverCircuit>, AhpPolys)> {
    let (circuits, augmented_assignments, mask_poly, extensions, _blindings) =
        zk_setup(r1cs_list, domains_list, assignments, extension_degree, seed, false)?;
    let polys = prove_ahp_inner(
        &circuits,
        &augmented_assignments,
        &mask_poly,
        challenges,
        &extensions,
    )?;
    Ok((circuits, polys))
}


































#[allow(dead_code)]
pub(crate) fn prove_ahp_zk_transcript(
    r1cs_list: &[R1cs],
    domains_list: &[CircuitDomains],
    assignments: &[Vec<Vec<Fr>>],
    powers_g1: &[G1Point],
    shifted_powers_g1: &[(usize, Vec<G1Point>)],
    version: AleoVersion,
    transcript: &mut Transcript,
    extension_degree: usize,
    seed: Option<&[u8; 32]>,


    gamma_powers_g1: &[G1Point],
    shifted_gamma_powers_g1: &[(usize, Vec<G1Point>)],
) -> AleoResult<(Vec<ProverCircuit>, AhpPolys, AhpChallenges)> {

    let circuits = index_zk_augmented(r1cs_list, domains_list, assignments)?;
    let (_indexed, polys, challenges) = prove_ahp_zk_transcript_indexed(
        &circuits,
        assignments,
        powers_g1,
        shifted_powers_g1,
        version,
        transcript,
        extension_degree,
        seed,
        gamma_powers_g1,
        shifted_gamma_powers_g1,
    )?;
    Ok((circuits, polys, challenges))
}























pub(crate) fn prove_ahp_zk_transcript_indexed<'a>(
    indexed_list: &'a [ProverCircuit],
    assignments: &[Vec<Vec<Fr>>],
    powers_g1: &[G1Point],
    shifted_powers_g1: &[(usize, Vec<G1Point>)],
    version: AleoVersion,
    transcript: &mut Transcript,
    extension_degree: usize,
    seed: Option<&[u8; 32]>,


    gamma_powers_g1: &[G1Point],
    shifted_gamma_powers_g1: &[(usize, Vec<G1Point>)],
) -> AleoResult<(&'a [ProverCircuit], AhpPolys, AhpChallenges)> {
    let (augmented_assignments, mask_poly, extensions, blindings) =
        zk_setup_from_indexed(indexed_list, assignments, extension_degree, seed, true)?;
    let (polys, challenges) = prove_ahp_inner_transcript(
        indexed_list,
        &augmented_assignments,
        &mask_poly,
        &extensions,
        true,
        shifted_powers_g1,
        version,
        powers_g1,
        blindings.as_ref(),
        gamma_powers_g1,
        shifted_gamma_powers_g1,
        transcript,
    )?;
    Ok((indexed_list, polys, challenges))
}






























#[allow(dead_code)]
pub(crate) fn prove_ahp_plain_transcript(
    r1cs_list: &[R1cs],
    domains_list: &[CircuitDomains],
    assignments: &[Vec<Vec<Fr>>],
    powers_g1: &[G1Point],
    shifted_powers_g1: &[(usize, Vec<G1Point>)],
    version: AleoVersion,
    transcript: &mut Transcript,
) -> AleoResult<(Vec<ProverCircuit>, AhpPolys, AhpChallenges)> {
    if r1cs_list.is_empty() || domains_list.len() != r1cs_list.len() || assignments.len() != r1cs_list.len() {
        return Err(AleoError::InvalidLength);
    }

    let mut circuits: Vec<ProverCircuit> = Vec::with_capacity(r1cs_list.len());
    for idx in 0..r1cs_list.len() {
        circuits.push(index_circuit(&r1cs_list[idx], &domains_list[idx])?);
    }
    let (_indexed, polys, challenges) = prove_ahp_plain_transcript_indexed(
        &circuits,
        assignments,
        powers_g1,
        shifted_powers_g1,
        version,
        transcript,
    )?;
    Ok((circuits, polys, challenges))
}




















pub(crate) fn prove_ahp_plain_transcript_indexed<'a>(
    indexed_list: &'a [ProverCircuit],
    assignments: &[Vec<Vec<Fr>>],
    powers_g1: &[G1Point],
    shifted_powers_g1: &[(usize, Vec<G1Point>)],
    version: AleoVersion,
    transcript: &mut Transcript,
) -> AleoResult<(&'a [ProverCircuit], AhpPolys, AhpChallenges)> {
    if indexed_list.is_empty() || assignments.len() != indexed_list.len() {
        return Err(AleoError::InvalidLength);
    }
    let (polys, challenges) = prove_ahp_inner_transcript(
        indexed_list,
        assignments,
        &[],
        &[],
        false,
        shifted_powers_g1,
        version,
        powers_g1,

        None,
        &[],
        &[],
        transcript,
    )?;
    Ok((indexed_list, polys, challenges))
}

impl AhpPolys {


    fn selector_at(big: usize, small: usize, point: &Fr) -> Fr {
        eval_poly(&selector_poly(big, small), point)
    }








    fn row_virtual_poly(&self, circuits: &[ProverCircuit], challenges: &AhpChallenges) -> Vec<Fr> {
        let (global_r, _, _) = global_sizes(circuits);
        let alpha = &challenges.alpha;
        let mut const_scalar = Fr::zero();
        for i in 0..circuits.len() {
            let sel = Self::selector_at(global_r, circuits[i].info.constraint_domain_size, alpha);
            let mut inner = Fr::zero();
            for j in 0..self.sigma_ij[i].len() {
                let s = &self.sigma_ij[i][j];
                let prod = s[0].mul(&s[1]).sub(&s[2]);
                inner = inner.add(&challenges.taus[i][j].mul(&prod));
            }
            const_scalar = const_scalar.add(&challenges.nus[i].mul(&sel).mul(&inner));
        }
        let v_r = alpha.pow_u64(global_r as u64).sub(&Fr::one());
        let mut out = poly_scale(&self.h0, &v_r.neg());
        if out.is_empty() {
            out.push(Fr::zero());
        }
        out[0] = out[0].add(&const_scalar);
        trim_poly(out)
    }









    fn lin_lc_poly(&self, circuits: &[ProverCircuit], challenges: &AhpChallenges) -> Vec<Fr> {
        let (_, global_c, _) = global_sizes(circuits);
        let beta = &challenges.beta;
        let mut out: Vec<Fr> = self.mask_poly.clone();
        let mut const_scalar = Fr::zero();
        for i in 0..circuits.len() {
            let circuit = &circuits[i];
            let sel = Self::selector_at(global_c, circuit.info.variable_domain_size, beta);
            let v_input = beta
                .pow_u64(circuit.info.input_domain_size as u64)
                .sub(&Fr::one());
            for j in 0..self.witness_polys[i].len() {
                let x_tilde = eval_poly(&self.input_polys[i][j], beta);
                for m in 0..3 {
                    let base = challenges.mus[i]
                        .mul(&sel)
                        .mul(&challenges.rhos[i][j])
                        .mul(&challenges.etas[m])
                        .mul(&self.sigma_i[i][m])
                        .mul(&Fr::from_u64(circuit.info.k_domain_sizes[m] as u64));
                    let term = poly_scale(&self.witness_polys[i][j], &base.mul(&v_input));
                    out = poly_add(&out, &term);
                    const_scalar = const_scalar.add(&base.mul(&x_tilde));
                }
            }
        }
        let v_c = beta.pow_u64(global_c as u64).sub(&Fr::one());
        out = poly_add(&out, &poly_scale(&self.h1, &v_c.neg()));

        const_scalar = const_scalar.sub(&beta.mul(&eval_poly(&self.g1, beta)));
        let mut sigma_total = Fr::zero();
        for i in 0..self.sigma_ij.len() {
            for j in 0..self.sigma_ij[i].len() {
                for m in 0..3 {
                    let term = challenges.mus[i]
                        .mul(&challenges.rhos[i][j])
                        .mul(&challenges.etas[m])
                        .mul(&self.sigma_ij[i][j][m]);
                    sigma_total = sigma_total.add(&term);
                }
            }
        }
        let sigma_term = sigma_total
            .mul(&Fr::from_u64(global_c as u64).invert().expect("lin LC poly: |C| invertible"));
        const_scalar = const_scalar.sub(&sigma_term);
        out = poly_add(&out, &[const_scalar]);
        trim_poly(out)
    }









    fn mat_lc_poly(&self, circuits: &[ProverCircuit], challenges: &AhpChallenges) -> Vec<Fr> {
        let (_, _, global_k) = global_sizes(circuits);
        let (alpha, beta, gamma) = (&challenges.alpha, &challenges.beta, &challenges.gamma);
        let mut out: Vec<Fr> = Vec::new();
        for i in 0..circuits.len() {
            let circuit = &circuits[i];
            let v_r_alpha = alpha
                .pow_u64(circuit.info.constraint_domain_size as u64)
                .sub(&Fr::one());
            let v_c_beta = beta
                .pow_u64(circuit.info.variable_domain_size as u64)
                .sub(&Fr::one());
            let rc_scale = Fr::from_u64(circuit.info.constraint_domain_size as u64)
                .mul(&Fr::from_u64(circuit.info.variable_domain_size as u64));
            for m in 0..3 {
                let km = circuit.info.k_domain_sizes[m];
                let sel = Self::selector_at(global_k, km, gamma);
                let delta_sel = challenges.deltas[i][m].mul(&sel);
                let idx = &circuit.index_polys[m];

                let a_coeff = delta_sel.mul(&v_r_alpha).mul(&v_c_beta);
                out = poly_add(&out, &poly_scale(&idx.rowcolval, &a_coeff));

                let mut b_poly: Vec<Fr> = alloc::vec![alpha.mul(beta)];
                b_poly = poly_sub(&b_poly, &poly_scale(&idx.col, alpha));
                b_poly = poly_sub(&b_poly, &poly_scale(&idx.row, beta));
                b_poly = poly_add(&b_poly, &idx.rowcol);
                b_poly = poly_scale(&b_poly, &rc_scale);
                let b_term = gamma
                    .mul(&eval_poly(&self.g_polys[i][m], gamma))
                    .add(&self.sigma_i[i][m]);
                let coeff = delta_sel.mul(&b_term).neg();
                out = poly_add(&out, &poly_scale(&b_poly, &coeff));
            }
        }
        let v_k = gamma.pow_u64(global_k as u64).sub(&Fr::one());
        out = poly_add(&out, &poly_scale(&self.h2, &v_k.neg()));
        trim_poly(out)
    }




























    pub(crate) fn open_sonic_transcript(
        &self,
        circuits: &[ProverCircuit],
        challenges: &AhpChallenges,
        powers_g1: &[G1Point],
        shifted_powers_g1: &[(usize, Vec<G1Point>)],


        gamma_powers_g1: &[G1Point],
        shifted_gamma_powers_g1: &[(usize, Vec<G1Point>)],
        transcript: &mut Transcript,
    ) -> AleoResult<AhpSonicProof> {
        if circuits.is_empty() {
            return Err(AleoError::InvalidLength);
        }



        let (_, global_c, _) = global_sizes(circuits);
        if global_c < 2 {
            return Err(AleoError::InvalidLength);
        }

        let degree_ok = |poly: &[Fr], bound: usize| -> bool {
            let tl = trimmed_len(poly);
            tl == 0 || tl - 1 <= bound
        };
        if !degree_ok(&self.g1, global_c - 2) {
            return Err(AleoError::DegreeTooLarge);
        }
        for i in 0..circuits.len() {
            for m in 0..3 {
                let bound = circuits[i].info.k_domain_sizes[m].saturating_sub(2);
                if !degree_ok(&self.g_polys[i][m], bound) {
                    return Err(AleoError::DegreeTooLarge);
                }
            }
        }
        let claims = self.claims(challenges);
        let sonic_ch = sonic_challenges(transcript, &claims, circuits.len());

        let mut polys: Vec<Vec<Fr>> = Vec::with_capacity(3 + 3 * circuits.len());
        let mut points: Vec<Fr> = Vec::with_capacity(3 + 3 * circuits.len());
        let mut values: Vec<Fr> = Vec::with_capacity(3 + 3 * circuits.len());
        polys.push(self.row_virtual_poly(circuits, challenges));
        points.push(challenges.alpha.clone());
        values.push(Fr::zero());
        polys.push(self.g1.clone());
        points.push(challenges.beta.clone());
        values.push(claims.g1_at_beta.clone());
        polys.push(self.lin_lc_poly(circuits, challenges));
        points.push(challenges.beta.clone());
        values.push(Fr::zero());
        for i in 0..circuits.len() {
            for m in 0..3 {
                polys.push(self.g_polys[i][m].clone());
                points.push(challenges.gamma.clone());
                values.push(claims.g_at_gamma[i][m].clone());
            }
        }
        polys.push(self.mat_lc_poly(circuits, challenges));
        points.push(challenges.gamma.clone());
        values.push(Fr::zero());





















        let blindings_vec: Vec<Option<Vec<Fr>>> = match self.blindings.as_ref() {
            None => alloc::vec![None; polys.len()],
            Some(b) => {
                let mut out: Vec<Option<Vec<Fr>>> = Vec::with_capacity(polys.len());
                out.push(None);
                out.push(Some(b.g1.clone()));

                let beta = &challenges.beta;
                let mut lin_b: Vec<Fr> = Vec::new();
                for i in 0..circuits.len() {
                    let circuit = &circuits[i];
                    let sel = Self::selector_at(global_c, circuit.info.variable_domain_size, beta);
                    let v_input = beta
                        .pow_u64(circuit.info.input_domain_size as u64)
                        .sub(&Fr::one());
                    for j in 0..self.witness_polys[i].len() {
                        for m in 0..3 {
                            let base = challenges.mus[i]
                                .mul(&sel)
                                .mul(&challenges.rhos[i][j])
                                .mul(&challenges.etas[m])
                                .mul(&self.sigma_i[i][m])
                                .mul(&Fr::from_u64(circuit.info.k_domain_sizes[m] as u64));
                            let term = poly_scale(&b.witness[i][j], &base.mul(&v_input));
                            lin_b = poly_add(&lin_b, &term);
                        }
                    }
                }
                out.push(Some(lin_b));
                for _ in 0..circuits.len() {
                    for _ in 0..3 {
                        out.push(None);
                    }
                }
                out.push(None);
                out
            }
        };
        let blindings_refs: Vec<Option<&[Fr]>> =
            blindings_vec.iter().map(|o| o.as_deref()).collect();
        let opening = batch_open_sonic(
            &polys,
            &points,
            &values,
            &sonic_ch,
            &blindings_refs,
            powers_g1,
            gamma_powers_g1,
        )?;










        let ahp = self.to_proof_hiding(
            circuits,
            powers_g1,
            gamma_powers_g1,
            shifted_powers_g1,
            shifted_gamma_powers_g1,
        )?;
        Ok(AhpSonicProof {
            ahp,
            claims,
            opening,
        })
    }
}
