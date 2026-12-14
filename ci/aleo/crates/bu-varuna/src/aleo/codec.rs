





















































































use super::api::{AleoParams, AleoVersion};
use super::ahp::{AhpClaims, AhpProof, AhpSonicProof};
use super::error::{AleoError, AleoResult};
use super::kzg::{Commitment, OpeningProof, SonicOpening, SonicOpeningProof};


use super::r1cs::{Constraint, LinearCombination, R1cs};
use bu_curves::curve::bls12_377::{Fr, G1Point, G2Point};
use bu_curves::curve::error::CurveError;
use bu_curves::curve::traits::CurvePoint;
use alloc::vec::Vec;






#[derive(Clone, Debug)]
pub struct AleoVerifyingKey {

    pub num_public_inputs: usize,

    pub num_public_and_private_variables: usize,

    pub num_constraints: usize,

    pub num_nonzero: [usize; 3],

    pub commitments: Vec<G1Point>,

    pub id: [u8; 32],
}

impl AleoVerifyingKey {



    pub fn circuit_info(&self) -> (usize, usize, usize, [usize; 3]) {
        (
            self.num_public_inputs,
            self.num_public_and_private_variables,
            self.num_constraints,
            self.num_nonzero,
        )
    }




    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + 8 + 48 * self.commitments.len() + 32);
        for v in [
            self.num_public_inputs,
            self.num_public_and_private_variables,
            self.num_constraints,
            self.num_nonzero[0],
            self.num_nonzero[1],
            self.num_nonzero[2],
            self.commitments.len(),
        ] {
            out.extend_from_slice(&(v as u64).to_le_bytes());
        }
        let mut buf = [0u8; 48];
        for c in &self.commitments {

            let _ = c.to_bytes_compressed_official(&mut buf);
            out.extend_from_slice(&buf);
        }
        out.extend_from_slice(&self.id);
        out
    }








    pub fn from_bytes(bytes: &[u8]) -> AleoResult<Self> {
        let mut r = Reader::new(bytes);
        let num_public_inputs = r.u64_usize()?;
        let num_public_and_private_variables = r.u64_usize()?;
        let num_constraints = r.u64_usize();
        let num_constraints = num_constraints?;
        let mut num_nonzero = [0usize; 3];
        for v in num_nonzero.iter_mut() {
            *v = r.u64_usize()?;
        }
        let n_commit = r.u64()?;
        if n_commit > 12 {
            return Err(AleoError::InvalidLength);
        }
        r.expect_count(n_commit as usize, 48)?;
        let mut commitments = Vec::with_capacity(n_commit as usize);
        for _ in 0..n_commit {
            commitments.push(r.g1()?);
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(r.take(32)?);
        r.finish()?;
        Ok(Self {
            num_public_inputs,
            num_public_and_private_variables,
            num_constraints,
            num_nonzero,
            commitments,
            id,
        })
    }
}








pub fn sonic_proof_to_bytes(proof: &AhpSonicProof, mask_present: bool) -> AleoResult<Vec<u8>> {
    let ahp = &proof.ahp;
    let n = ahp.witness_commitments.len();
    if ahp.sigma_ij.len() != n
        || ahp.g_commitments.len() != n
        || ahp.sigma_i.len() != n
        || proof.claims.g_at_gamma.len() != n
    {
        return Err(AleoError::InvalidLength);
    }
    for i in 0..n {
        if ahp.sigma_ij[i].len() != ahp.witness_commitments[i].len() {
            return Err(AleoError::InvalidLength);
        }
    }
    let mut out = Vec::new();
    let push_u64 = |out: &mut Vec<u8>, v: u64| out.extend_from_slice(&v.to_le_bytes());
    let push_g1 = |out: &mut Vec<u8>, p: &G1Point| -> AleoResult<()> {
        let mut buf = [0u8; 48];
        p.to_bytes_compressed_official(&mut buf).map_err(curve_to_aleo)?;
        out.extend_from_slice(&buf);
        Ok(())
    };
    let push_fr = |out: &mut Vec<u8>, v: &Fr| {
        let mut buf = [0u8; 32];
        v.to_bytes_le(&mut buf);
        out.extend_from_slice(&buf);
    };

    push_u64(&mut out, n as u64);
    for w in &ahp.witness_commitments {
        push_u64(&mut out, w.len() as u64);
    }

    for w in &ahp.witness_commitments {
        for c in w {
            push_g1(&mut out, &c.0)?;
        }
    }
    out.push(u8::from(mask_present));
    if mask_present {
        push_g1(&mut out, &ahp.mask_commitment.0)?;
    }
    push_g1(&mut out, &ahp.h0_commitment.0)?;
    push_g1(&mut out, &ahp.g1_commitment.0)?;
    push_g1(&mut out, &ahp.h1_commitment.0)?;
    for m in 0..3 {
        for gc in &ahp.g_commitments {
            push_g1(&mut out, &gc[m].0)?;
        }
    }
    push_g1(&mut out, &ahp.h2_commitment.0)?;

    push_fr(&mut out, &proof.claims.g1_at_beta);
    for m in 0..3 {
        for i in 0..n {
            push_fr(&mut out, &proof.claims.g_at_gamma[i][m]);
        }
    }

    for i in 0..n {
        for j in 0..ahp.witness_commitments[i].len() {
            for m in 0..3 {
                push_fr(&mut out, &ahp.sigma_ij[i][j][m]);
            }
        }
    }
    for i in 0..n {
        for m in 0..3 {
            push_fr(&mut out, &ahp.sigma_i[i][m]);
        }
    }


    push_u64(&mut out, proof.opening.openings.len() as u64);
    for op in &proof.opening.openings {
        push_g1(&mut out, &op.w.0)?;
        match op.random_v {
            Some(rv) => {
                out.push(1);
                push_fr(&mut out, &rv);
            }
            None => out.push(0),
        }
    }
    Ok(out)
}










pub fn sonic_proof_from_bytes(bytes: &[u8]) -> AleoResult<(AhpSonicProof, bool)> {
    let mut r = Reader::new(bytes);

    let n_circuits = r.u64_usize()?;
    r.expect_count(n_circuits, 8)?;
    let mut batch_sizes: Vec<usize> = Vec::with_capacity(n_circuits);
    let mut total_instances: usize = 0;
    for _ in 0..n_circuits {
        let b = r.u64_usize()?;
        total_instances = total_instances
            .checked_add(b)
            .ok_or(AleoError::InvalidLength)?;
        batch_sizes.push(b);
    }
    r.expect_count(total_instances, 48)?;


    let mut witness_commitments: Vec<Vec<Commitment>> = Vec::with_capacity(n_circuits);
    for &b in &batch_sizes {
        let mut inner: Vec<Commitment> = Vec::with_capacity(b);
        for _ in 0..b {
            inner.push(Commitment(r.g1()?));
        }
        witness_commitments.push(inner);
    }
    let mask_present = r.bool_tag()?;
    let mask_commitment = if mask_present {
        Commitment(r.g1()?)
    } else {
        Commitment(G1Point::identity())
    };
    let h0_commitment = Commitment(r.g1()?);
    let g1_commitment = Commitment(r.g1()?);
    let h1_commitment = Commitment(r.g1()?);
    r.expect_count(n_circuits, 48)?;
    let mut g_commitments: Vec<[Commitment; 3]> =
        alloc::vec![[Commitment(G1Point::identity()); 3]; n_circuits];
    for m in 0..3 {
        for i in 0..n_circuits {
            g_commitments[i][m] = Commitment(r.g1()?);
        }
    }
    let h2_commitment = Commitment(r.g1()?);

    let g1_at_beta = r.fr()?;
    r.expect_count(n_circuits, 32)?;
    let mut g_at_gamma: Vec<[Fr; 3]> = alloc::vec![[Fr::zero(); 3]; n_circuits];
    for m in 0..3 {
        for i in 0..n_circuits {
            g_at_gamma[i][m] = r.fr()?;
        }
    }

    let mut sigma_ij: Vec<Vec<[Fr; 3]>> = Vec::with_capacity(n_circuits);
    for &b in &batch_sizes {
        r.expect_count(b, 32)?;
        let mut inner: Vec<[Fr; 3]> = Vec::with_capacity(b);
        for _ in 0..b {
            inner.push([r.fr()?, r.fr()?, r.fr()?]);
        }
        sigma_ij.push(inner);
    }

    let mut sigma_i: Vec<[Fr; 3]> = Vec::with_capacity(n_circuits);
    for _ in 0..n_circuits {
        sigma_i.push([r.fr()?, r.fr()?, r.fr()?]);
    }

    let n_openings = r.u64_usize()?;
    r.expect_count(n_openings, 49)?;
    let mut openings: Vec<SonicOpening> = Vec::with_capacity(n_openings);
    for _ in 0..n_openings {
        let w = r.g1()?;

        let random_v = if r.bool_tag()? { Some(r.fr()?) } else { None };
        openings.push(SonicOpening {
            w: OpeningProof(w),
            random_v,
        });
    }
    r.finish()?;



    let witness_at_beta: Vec<Vec<Fr>> = batch_sizes
        .iter()
        .map(|&b| alloc::vec![Fr::zero(); b])
        .collect();
    Ok((
        AhpSonicProof {
            ahp: AhpProof {
                witness_commitments,
                mask_commitment,
                h0_commitment,
                sigma_ij,
                g1_commitment,
                h1_commitment,
                g_commitments,
                sigma_i,
                h2_commitment,
            },
            claims: AhpClaims {
                mask_at_beta: Fr::zero(),
                witness_at_beta,
                h0_at_alpha: Fr::zero(),
                h1_at_beta: Fr::zero(),
                g1_at_beta,
                g_at_gamma,
                h2_at_gamma: Fr::zero(),
            },
            opening: SonicOpeningProof { openings },
        },
        mask_present,
    ))
}


































pub fn params_to_bytes(params: &AleoParams) -> Vec<u8> {
    let vk = &params.sonic_verifier_key;
    let mut out = Vec::new();

    out.extend_from_slice(&2u32.to_le_bytes());
    let aleo_version: u64 = match params.version {
        AleoVersion::V2 => 2,
        AleoVersion::V3 => 3,
    };
    out.extend_from_slice(&aleo_version.to_le_bytes());
    out.extend_from_slice(&(params.powers_g1.len() as u64).to_le_bytes());
    let mut buf48 = [0u8; 48];
    for p in &params.powers_g1 {


        p.to_bytes_compressed_official(&mut buf48).expect("params G1 encodes");
        out.extend_from_slice(&buf48);
    }
    let mut buf96 = [0u8; 96];
    vk.g2.to_bytes_compressed_official(&mut buf96).expect("params h encodes");
    out.extend_from_slice(&buf96);
    vk.tau_g2
        .to_bytes_compressed_official(&mut buf96)
        .expect("params beta_h encodes");
    out.extend_from_slice(&buf96);
    out.extend_from_slice(&(vk.negative_shifted_h.len() as u64).to_le_bytes());
    for (bound, point) in &vk.negative_shifted_h {
        out.extend_from_slice(&(*bound as u64).to_le_bytes());
        point
            .to_bytes_compressed_official(&mut buf96)
            .expect("params neg-shift encodes");
        out.extend_from_slice(&buf96);
    }
    out.extend_from_slice(&(params.shifted_powers_g1.len() as u64).to_le_bytes());
    for (bound, slice) in &params.shifted_powers_g1 {
        out.extend_from_slice(&(*bound as u64).to_le_bytes());
        out.extend_from_slice(&(slice.len() as u64).to_le_bytes());
        for p in slice {
            p.to_bytes_compressed_official(&mut buf48).expect("params shifted G1 encodes");
            out.extend_from_slice(&buf48);
        }
    }


    out.extend_from_slice(&(params.gamma_powers_g1.len() as u64).to_le_bytes());
    for p in &params.gamma_powers_g1 {
        p.to_bytes_compressed_official(&mut buf48).expect("params gamma G1 encodes");
        out.extend_from_slice(&buf48);
    }
    out.extend_from_slice(&(params.shifted_gamma_powers_g1.len() as u64).to_le_bytes());
    for (bound, slice) in &params.shifted_gamma_powers_g1 {
        out.extend_from_slice(&(*bound as u64).to_le_bytes());
        out.extend_from_slice(&(slice.len() as u64).to_le_bytes());
        for p in slice {
            p.to_bytes_compressed_official(&mut buf48).expect("params shifted gamma G1 encodes");
            out.extend_from_slice(&buf48);
        }
    }
    out
}

















#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
pub fn params_from_bytes(bytes: &[u8]) -> AleoResult<AleoParams> {
    params_from_bytes_parallel(bytes)
}




#[cfg(not(all(feature = "aleo-prover", feature = "multicore")))]
pub fn params_from_bytes(bytes: &[u8]) -> AleoResult<AleoParams> {
    params_from_bytes_serial(bytes)
}






#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
fn params_from_bytes_parallel(bytes: &[u8]) -> AleoResult<AleoParams> {
    let mut r = Reader::new(bytes);
    let format_version = r.u32()?;
    if format_version != 1 && format_version != 2 {
        return Err(AleoError::UnsupportedVersion);
    }
    let version = match r.u64()? {
        2 => AleoVersion::V2,
        3 => AleoVersion::V3,
        _ => return Err(AleoError::UnsupportedVersion),
    };
    let count_g1 = r.u64_usize()?;
    r.expect_count(count_g1, 48)?;
    let powers_bytes = r.take(count_g1 * 48)?;
    let powers_g1 = decode_g1_slice(powers_bytes)?;
    let h = G2Point::from_bytes_compressed_official(r.take(96)?).map_err(curve_to_aleo)?;
    let beta_h = G2Point::from_bytes_compressed_official(r.take(96)?).map_err(curve_to_aleo)?;
    let count_neg = r.u64_usize()?;
    r.expect_count(count_neg, 104)?;
    let mut neg_raw: Vec<(usize, &[u8])> = Vec::with_capacity(count_neg);
    for _ in 0..count_neg {
        let bound = r.u64_usize()?;
        let point = r.take(96)?;
        neg_raw.push((bound, point));
    }
    let negative_shifted_h = parallel_map_points(&neg_raw, |&(bound, point)| {
        Ok((
            bound,
            G2Point::from_bytes_compressed_official(point).map_err(curve_to_aleo)?,
        ))
    })?;
    let count_groups = r.u64_usize()?;
    r.expect_count(count_groups, 16)?;
    let mut shifted_powers_g1 = Vec::with_capacity(count_groups);
    for _ in 0..count_groups {
        let bound = r.u64_usize()?;
        let count_points = r.u64_usize()?;
        r.expect_count(count_points, 48)?;
        let slice = r.take(count_points * 48)?;
        shifted_powers_g1.push((bound, decode_g1_slice(slice)?));
    }


    let (gamma_powers_g1, shifted_gamma_powers_g1) = if format_version == 2 {
        let count_gamma = r.u64_usize()?;
        r.expect_count(count_gamma, 48)?;
        let gamma_bytes = r.take(count_gamma * 48)?;
        let gamma_powers_g1 = decode_g1_slice(gamma_bytes)?;
        let count_sgamma = r.u64_usize()?;
        r.expect_count(count_sgamma, 16)?;
        let mut shifted_gamma_powers_g1 = Vec::with_capacity(count_sgamma);
        for _ in 0..count_sgamma {
            let bound = r.u64_usize()?;
            let count_points = r.u64_usize()?;
            r.expect_count(count_points, 48)?;
            let slice = r.take(count_points * 48)?;
            shifted_gamma_powers_g1.push((bound, decode_g1_slice(slice)?));
        }
        (gamma_powers_g1, shifted_gamma_powers_g1)
    } else {
        (Vec::new(), Vec::new())
    };
    r.finish()?;
    let params = AleoParams::from_official_parts(
        powers_g1,
        h,
        beta_h,
        negative_shifted_h,
        gamma_powers_g1,
        shifted_gamma_powers_g1,
    )?;
    Ok(params
        .with_shifted_powers_g1(shifted_powers_g1)?
        .with_version(version))
}



#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
fn decode_g1_slice(bytes: &[u8]) -> AleoResult<Vec<G1Point>> {
    let chunks: Vec<&[u8]> = bytes.chunks_exact(48).collect();
    parallel_map_points(&chunks, |c| {
        G1Point::from_bytes_compressed_official(c).map_err(curve_to_aleo)
    })
}











#[cfg(all(feature = "aleo-prover", feature = "multicore"))]
fn parallel_map_points<T, R, F>(items: &[T], decode: F) -> AleoResult<Vec<R>>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> AleoResult<R> + Sync,
{
    const SERIAL_CUTOFF: usize = 32;
    let n = items.len();
    let nthreads = bu_core::multicore::num_threads();
    if n < SERIAL_CUTOFF || nthreads <= 1 {
        let mut out = Vec::with_capacity(n);
        for item in items {
            out.push(decode(item)?);
        }
        return Ok(out);
    }
    let nworkers = nthreads.min(16).min(n.div_ceil(SERIAL_CUTOFF)).max(1);
    let per_worker = n.div_ceil(nworkers);
    let decode_ref = &decode;
    let parts: Vec<Vec<AleoResult<R>>> = bu_core::multicore::scope(|s| {
        let mut guards = Vec::new();
        for chunk in items.chunks(per_worker) {
            let chunk_ref = chunk;
            guards.push(s.spawn(move || chunk_ref.iter().map(|item| decode_ref(item)).collect()));
        }
        let mut parts = Vec::with_capacity(guards.len());
        for g in guards {
            parts.push(bu_core::multicore::Scope::join(g));
        }
        parts
    });
    let mut out = Vec::with_capacity(n);
    for part in parts {
        for result in part {
            out.push(result?);
        }
    }
    Ok(out)
}












#[cfg(not(all(feature = "aleo-prover", feature = "multicore")))]
fn params_from_bytes_serial(bytes: &[u8]) -> AleoResult<AleoParams> {
    let mut r = Reader::new(bytes);
    let format_version = r.u32()?;
    if format_version != 1 && format_version != 2 {
        return Err(AleoError::UnsupportedVersion);
    }
    let version = match r.u64()? {
        2 => AleoVersion::V2,
        3 => AleoVersion::V3,
        _ => return Err(AleoError::UnsupportedVersion),
    };
    let count_g1 = r.u64_usize()?;
    r.expect_count(count_g1, 48)?;
    let mut powers_g1 = Vec::with_capacity(count_g1);
    for _ in 0..count_g1 {
        powers_g1.push(r.g1()?);
    }
    let h = r.g2()?;
    let beta_h = r.g2()?;
    let count_neg = r.u64_usize()?;
    r.expect_count(count_neg, 104)?;
    let mut negative_shifted_h = Vec::with_capacity(count_neg);
    for _ in 0..count_neg {
        let bound = r.u64_usize()?;
        let point = r.g2()?;
        negative_shifted_h.push((bound, point));
    }
    let count_groups = r.u64_usize()?;
    r.expect_count(count_groups, 16)?;
    let mut shifted_powers_g1 = Vec::with_capacity(count_groups);
    for _ in 0..count_groups {
        let bound = r.u64_usize()?;
        let count_points = r.u64_usize()?;
        r.expect_count(count_points, 48)?;
        let mut slice = Vec::with_capacity(count_points);
        for _ in 0..count_points {
            slice.push(r.g1()?);
        }
        shifted_powers_g1.push((bound, slice));
    }

    let (gamma_powers_g1, shifted_gamma_powers_g1) = if format_version == 2 {
        let count_gamma = r.u64_usize()?;
        r.expect_count(count_gamma, 48)?;
        let mut gamma_powers_g1 = Vec::with_capacity(count_gamma);
        for _ in 0..count_gamma {
            gamma_powers_g1.push(r.g1()?);
        }
        let count_sgamma = r.u64_usize()?;
        r.expect_count(count_sgamma, 16)?;
        let mut shifted_gamma_powers_g1 = Vec::with_capacity(count_sgamma);
        for _ in 0..count_sgamma {
            let bound = r.u64_usize()?;
            let count_points = r.u64_usize()?;
            r.expect_count(count_points, 48)?;
            let mut slice = Vec::with_capacity(count_points);
            for _ in 0..count_points {
                slice.push(r.g1()?);
            }
            shifted_gamma_powers_g1.push((bound, slice));
        }
        (gamma_powers_g1, shifted_gamma_powers_g1)
    } else {
        (Vec::new(), Vec::new())
    };
    r.finish()?;
    let params = AleoParams::from_official_parts(
        powers_g1,
        h,
        beta_h,
        negative_shifted_h,
        gamma_powers_g1,
        shifted_gamma_powers_g1,
    )?;
    Ok(params
        .with_shifted_powers_g1(shifted_powers_g1)?
        .with_version(version))
}






pub fn r1cs_to_bytes(r1cs: &R1cs) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(r1cs.num_public as u64).to_le_bytes());
    out.extend_from_slice(&(r1cs.num_variables as u64).to_le_bytes());
    out.extend_from_slice(&(r1cs.constraints.len() as u64).to_le_bytes());
    for c in &r1cs.constraints {
        for lc in [&c.a, &c.b, &c.c] {
            out.extend_from_slice(&(lc.terms.len() as u64).to_le_bytes());
            for &(var, ref coeff) in &lc.terms {
                out.extend_from_slice(&(var as u32).to_le_bytes());
                let mut b = [0u8; 32];
                coeff.to_bytes_be(&mut b);
                out.extend_from_slice(&b);
            }
        }
    }
    out
}











pub fn r1cs_from_bytes(bytes: &[u8]) -> AleoResult<R1cs> {
    let mut r = Reader::new(bytes);
    let num_public = r.u64_usize()?;
    let num_variables = r.u64_usize()?;
    let num_constraints = r.u64_usize()?;
    if num_variables == 0 {
        return Err(AleoError::InvalidLength);
    }
    match num_public.checked_add(1) {
        Some(v) if v <= num_variables => {}
        _ => return Err(AleoError::InvalidLength),
    }
    r.expect_count(num_constraints, 24)?;
    let mut constraints = Vec::with_capacity(num_constraints);
    for _ in 0..num_constraints {
        let mut lcs = [
            LinearCombination::new(),
            LinearCombination::new(),
            LinearCombination::new(),
        ];
        for lc in lcs.iter_mut() {
            let n_terms = r.u64_usize()?;
            r.expect_count(n_terms, 36)?;
            let mut terms = Vec::with_capacity(n_terms);
            for _ in 0..n_terms {
                let var = r.u32()? as usize;
                let coeff = r.fr_be()?;
                if var >= num_variables {
                    return Err(AleoError::InvalidLength);
                }
                terms.push((var, coeff));
            }
            lc.terms = terms;
        }
        let [a, b, c] = lcs;
        constraints.push(Constraint { a, b, c });
    }
    r.finish()?;
    Ok(R1cs {
        num_public,
        num_variables,
        constraints,
    })
}




pub fn assignment_to_bytes(assignment: &[Fr]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(assignment.len() as u64).to_le_bytes());
    let mut b = [0u8; 32];
    for v in assignment {
        v.to_bytes_be(&mut b);
        out.extend_from_slice(&b);
    }
    out
}





pub fn assignment_from_bytes(bytes: &[u8]) -> AleoResult<Vec<Fr>> {
    let mut r = Reader::new(bytes);
    let count = r.u64_usize()?;
    r.expect_count(count, 32)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(r.fr_be()?);
    }
    r.finish()?;
    Ok(out)
}






fn curve_to_aleo(e: CurveError) -> AleoError {
    match e {
        CurveError::InvalidLength => AleoError::InvalidLength,
        CurveError::InvalidScalar => AleoError::InvalidScalar,
        _ => AleoError::InvalidPoint,
    }
}




struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize) -> AleoResult<&'a [u8]> {
        if self.remaining() < n {
            return Err(AleoError::InvalidLength);
        }
        let s = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }



    fn expect_count(&self, count: usize, min_each: usize) -> AleoResult<()> {
        match count.checked_mul(min_each) {
            Some(need) if need <= self.remaining() => Ok(()),
            _ => Err(AleoError::InvalidLength),
        }
    }


    fn u32(&mut self) -> AleoResult<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }

    fn u64(&mut self) -> AleoResult<u64> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }

    fn u64_usize(&mut self) -> AleoResult<usize> {
        usize::try_from(self.u64()?).map_err(|_| AleoError::InvalidLength)
    }

    fn bool_tag(&mut self) -> AleoResult<bool> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(AleoError::InvalidLength),
        }
    }

    fn fr(&mut self) -> AleoResult<Fr> {
        let s: &[u8; 32] = self.take(32)?.try_into().unwrap();
        Fr::from_bytes_le(s).map_err(curve_to_aleo)
    }


    fn fr_be(&mut self) -> AleoResult<Fr> {
        let s: &[u8; 32] = self.take(32)?.try_into().unwrap();
        Fr::from_bytes_be(s).map_err(curve_to_aleo)
    }

    fn g1(&mut self) -> AleoResult<G1Point> {
        let s = self.take(48)?;
        G1Point::from_bytes_compressed_official(s).map_err(curve_to_aleo)
    }




    #[cfg(not(all(feature = "aleo-prover", feature = "multicore")))]
    fn g2(&mut self) -> AleoResult<G2Point> {
        let s = self.take(96)?;
        G2Point::from_bytes_compressed_official(s).map_err(curve_to_aleo)
    }

    fn finish(&self) -> AleoResult<()> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(AleoError::TrailingBytes)
        }
    }
}
