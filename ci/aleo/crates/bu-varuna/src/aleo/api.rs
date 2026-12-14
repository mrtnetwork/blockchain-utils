use super::ahp::{verify_ahp_sonic, AhpSonicProof};
use super::error::{AleoError, AleoResult};
use super::kzg::{commit, Commitment, SonicVerifierKey};
use super::r1cs::R1cs;
use super::transcript::Transcript;





use super::varuna_prover::{
    augmented_skeleton, canonical_domains, canonical_sizes, index_circuit_with_sizes,
    prove_ahp_plain_transcript_indexed, prove_ahp_zk_transcript_indexed, ProverCircuit,
};
use bu_curves::curve::bls12_377::{Fr, G1Point, G2Point};
use bu_curves::curve::traits::CurvePoint;

use alloc::borrow::Cow;
use alloc::sync::Arc;
use alloc::vec::Vec;









#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AleoVersion {
    V2,
    V3,
}








#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AleoMode {
    Hiding,
    NonHiding,
}

















#[derive(Clone, Debug)]
pub struct AleoParams {
    pub powers_g1: Vec<G1Point>,
    pub powers_g2: Vec<G2Point>,
    pub srs_degree_bound: usize,

    pub sonic_verifier_key: SonicVerifierKey,







    pub shifted_powers_g1: Vec<(usize, Vec<G1Point>)>,




    pub version: AleoVersion,







    pub gamma_powers_g1: Vec<G1Point>,









    pub shifted_gamma_powers_g1: Vec<(usize, Vec<G1Point>)>,
}



fn is_g1_generator(p: &G1Point) -> bool {
    p.add(&G1Point::generator().neg()).ct_is_identity() == 1
}


fn is_g2_generator(p: &G2Point) -> bool {
    p.add(&G2Point::generator().neg()).ct_is_identity() == 1
}







fn index_commitments_12(indexed: &ProverCircuit, powers_g1: &[G1Point]) -> Vec<Commitment> {
    let mut out = Vec::with_capacity(12);
    for m in 0..3 {
        out.push(commit(&indexed.index_polys[m].col, powers_g1));
    }
    for m in 0..3 {
        out.push(commit(&indexed.index_polys[m].row, powers_g1));
    }
    for m in 0..3 {
        out.push(commit(&indexed.index_polys[m].rowcol, powers_g1));
    }
    for m in 0..3 {
        out.push(commit(&indexed.index_polys[m].rowcolval, powers_g1));
    }
    out
}




fn protocol_name(version: AleoVersion) -> &'static [u8] {
    match version {
        AleoVersion::V2 => b"VARUNA-2023",
        AleoVersion::V3 => b"VARUNA-2026-V3",
    }
}








fn preprocessing_transcript(
    version: AleoVersion,
    padded_inputs: &[Fr],
    index_commitments: &[Commitment],
) -> Transcript {
    let mut transcript = Transcript::new_with_parameters();
    transcript.absorb_bytes(protocol_name(version));
    transcript.absorb_bytes(&1u64.to_le_bytes());
    transcript.absorb_nonnative_field_elements(padded_inputs);
    for cm in index_commitments {
        transcript.absorb_native_g1(&cm.0);
    }
    transcript
}



fn trimmed_len(poly: &[Fr]) -> usize {
    let mut n = poly.len();
    while n > 0 && poly[n - 1].is_zero() {
        n -= 1;
    }
    n
}

impl AleoParams {

















    pub fn new(powers_g1: Vec<G1Point>, powers_g2: Vec<G2Point>) -> AleoResult<Self> {
        if powers_g1.len() < 2 || powers_g2.len() < 2 {
            return Err(AleoError::InvalidLength);
        }
        if !is_g1_generator(&powers_g1[0]) || !is_g2_generator(&powers_g2[0]) {
            return Err(AleoError::InvalidPoint);
        }
        let srs_degree_bound = powers_g1.len().min(powers_g2.len()) - 1;
        let negative_shifted_h: Vec<(usize, G2Point)> =
            (0..=srs_degree_bound).map(|b| (b, powers_g2[0].clone())).collect();
        let sonic_verifier_key = SonicVerifierKey {
            g2: powers_g2[0].clone(),
            tau_g2: powers_g2[1].clone(),
            negative_shifted_h,
        };
        Ok(Self {
            powers_g1,
            powers_g2,
            srs_degree_bound,
            sonic_verifier_key,
            shifted_powers_g1: Vec::new(),
            version: AleoVersion::V2,

            gamma_powers_g1: Vec::new(),
            shifted_gamma_powers_g1: Vec::new(),
        })
    }






















    pub fn from_official_parts(
        powers_g1: Vec<G1Point>,
        h: G2Point,
        beta_h: G2Point,
        negative_shifted_h: Vec<(usize, G2Point)>,




        gamma_powers_g1: Vec<G1Point>,
        shifted_gamma_powers_g1: Vec<(usize, Vec<G1Point>)>,
    ) -> AleoResult<Self> {
        if powers_g1.len() < 2 {
            return Err(AleoError::InvalidLength);
        }
        if !is_g1_generator(&powers_g1[0]) {
            return Err(AleoError::InvalidPoint);
        }
        if !is_g2_generator(&h) {
            return Err(AleoError::InvalidPoint);
        }
        if beta_h.ct_is_identity() == 1 {
            return Err(AleoError::InvalidPoint);
        }
        for (i, (bound, point)) in negative_shifted_h.iter().enumerate() {
            if point.ct_is_identity() == 1 {
                return Err(AleoError::InvalidPoint);
            }
            if negative_shifted_h[..i].iter().any(|(b, _)| b == bound) {
                return Err(AleoError::InvalidLength);
            }
        }




        for p in &gamma_powers_g1 {
            if p.ct_is_identity() == 1 {
                return Err(AleoError::InvalidPoint);
            }
        }
        for (i, (bound, slice)) in shifted_gamma_powers_g1.iter().enumerate() {
            if slice.is_empty() {
                return Err(AleoError::InvalidLength);
            }
            if slice.iter().any(|p| p.ct_is_identity() == 1) {
                return Err(AleoError::InvalidPoint);
            }
            if shifted_gamma_powers_g1[..i].iter().any(|(b, _)| b == bound) {
                return Err(AleoError::InvalidLength);
            }
        }
        let srs_degree_bound = powers_g1.len() - 1;
        let sonic_verifier_key = SonicVerifierKey {
            g2: h.clone(),
            tau_g2: beta_h.clone(),
            negative_shifted_h,
        };
        Ok(Self {
            powers_g1,
            powers_g2: vec![h, beta_h],
            srs_degree_bound,
            sonic_verifier_key,
            shifted_powers_g1: Vec::new(),
            version: AleoVersion::V2,
            gamma_powers_g1,
            shifted_gamma_powers_g1,
        })
    }












    pub fn with_shifted_powers_g1(
        mut self,
        shifted_powers_g1: Vec<(usize, Vec<G1Point>)>,
    ) -> AleoResult<Self> {
        for (i, (bound, slice)) in shifted_powers_g1.iter().enumerate() {
            if slice.len() != bound + 1 {
                return Err(AleoError::InvalidLength);
            }
            if shifted_powers_g1[..i].iter().any(|(b, _)| b == bound) {
                return Err(AleoError::InvalidLength);
            }
        }
        self.shifted_powers_g1 = shifted_powers_g1;
        Ok(self)
    }







    pub fn with_gamma_powers_g1(
        mut self,
        gamma_powers_g1: Vec<G1Point>,
    ) -> AleoResult<Self> {
        if gamma_powers_g1.iter().any(|p| p.ct_is_identity() == 1) {
            return Err(AleoError::InvalidPoint);
        }
        self.gamma_powers_g1 = gamma_powers_g1;
        Ok(self)
    }







    pub fn with_shifted_gamma_powers_g1(
        mut self,
        shifted_gamma_powers_g1: Vec<(usize, Vec<G1Point>)>,
    ) -> AleoResult<Self> {
        for (i, (bound, slice)) in shifted_gamma_powers_g1.iter().enumerate() {
            if slice.is_empty() {
                return Err(AleoError::InvalidLength);
            }
            if slice.iter().any(|p| p.ct_is_identity() == 1) {
                return Err(AleoError::InvalidPoint);
            }
            if shifted_gamma_powers_g1[..i].iter().any(|(b, _)| b == bound) {
                return Err(AleoError::InvalidLength);
            }
        }
        self.shifted_gamma_powers_g1 = shifted_gamma_powers_g1;
        Ok(self)
    }




    pub fn gamma_g1(&self) -> Option<&G1Point> {
        self.gamma_powers_g1.first()
    }





    pub fn with_version(mut self, version: AleoVersion) -> Self {
        self.version = version;
        self
    }












    pub fn with_srs_degree_bound(mut self, bound: usize) -> AleoResult<Self> {
        if bound == 0 || bound >= self.powers_g1.len() {
            return Err(AleoError::DegreeTooLarge);
        }
        self.srs_degree_bound = bound;
        Ok(self)
    }
}












#[allow(dead_code)]
pub fn validate_sonic_proof_1x1(
    proof: &AhpSonicProof,
    mask_present: bool,
    mode: AleoMode,
) -> AleoResult<()> {
    let shapes_ok = matches!(proof.ahp.witness_commitments.as_slice(), [row] if row.len() == 1)
        && matches!(proof.ahp.sigma_ij.as_slice(), [row] if row.len() == 1)
        && proof.ahp.g_commitments.len() == 1
        && proof.ahp.sigma_i.len() == 1
        && matches!(proof.claims.witness_at_beta.as_slice(), [row] if row.len() == 1)
        && proof.claims.g_at_gamma.len() == 1
        && proof.opening.openings.len() == 3;
    if !shapes_ok {
        return Err(AleoError::InvalidLength);
    }
    let mask_ok = matches!(
        (mode, mask_present),
        (AleoMode::Hiding, true) | (AleoMode::NonHiding, false)
    );
    if !mask_ok {
        return Err(AleoError::InvalidLength);
    }
    Ok(())
}













pub fn verify(
    params: &AleoParams,
    r1cs: &R1cs,
    proof: &AhpSonicProof,
    public_inputs: &[Fr],
) -> AleoResult<()> {
    verify_mode(params, AleoMode::Hiding, r1cs, proof, public_inputs)
}


















pub fn verify_mode(
    params: &AleoParams,
    mode: AleoMode,
    r1cs: &R1cs,
    proof: &AhpSonicProof,
    public_inputs: &[Fr],
) -> AleoResult<()> {
    verify_mode_inner(params, mode, None, r1cs, proof, public_inputs)
}























pub fn verify_with_index_commitments(
    params: &AleoParams,
    mode: AleoMode,
    index_commitments: &[Commitment; 12],
    r1cs: &R1cs,
    proof: &AhpSonicProof,
    public_inputs: &[Fr],
) -> AleoResult<()> {
    verify_mode_inner(
        params,
        mode,
        Some(index_commitments),
        r1cs,
        proof,
        public_inputs,
    )
}









fn validate_verify_call(
    mode: AleoMode,
    num_public: usize,
    proof: &AhpSonicProof,
    public_inputs: &[Fr],
) -> AleoResult<()> {

    if public_inputs.len() != num_public {
        return Err(AleoError::InputLength);
    }






    let shape_ok = proof.ahp.witness_commitments.len() == 1
        && proof.ahp.witness_commitments[0].len() == 1
        && proof.ahp.sigma_ij.len() == 1
        && proof.ahp.sigma_ij[0].len() == 1
        && proof.ahp.g_commitments.len() == 1
        && proof.ahp.sigma_i.len() == 1
        && proof.claims.witness_at_beta.len() == 1
        && proof.claims.witness_at_beta[0].len() == 1
        && proof.claims.g_at_gamma.len() == 1;
    if !shape_ok {
        return Err(AleoError::InvalidLength);
    }





    if mode == AleoMode::NonHiding && proof.ahp.mask_commitment.0.ct_is_identity() != 1 {
        return Err(AleoError::VerificationFailed);
    }
    Ok(())
}










fn mode_r1cs(r1cs: &R1cs, mode: AleoMode) -> AleoResult<Cow<'_, R1cs>> {
    match mode {
        AleoMode::Hiding => augmented_skeleton(r1cs).map(Cow::Owned),
        AleoMode::NonHiding => Ok(Cow::Borrowed(r1cs)),
    }
}

fn index_for_mode(
    params: &AleoParams,
    r1cs: &R1cs,
    mode: AleoMode,
    require_hiding_mask: bool,
) -> AleoResult<ProverCircuit> {
    let hiding = mode == AleoMode::Hiding;
    let sizes = canonical_sizes(r1cs, hiding)?;
    if hiding
        && require_hiding_mask
        && params.powers_g1.len() < sizes.mask_powers(ALEO_EXTENSION_DEGREE)?
    {
        return Err(AleoError::DegreeTooLarge);
    }
    if params.srs_degree_bound < sizes.srs_degree_bound() {
        return Err(AleoError::DegreeTooLarge);
    }

    let indexed_r1cs = mode_r1cs(r1cs, mode)?;
    let domains = canonical_domains(&sizes)?;
    index_circuit_with_sizes(&indexed_r1cs, &domains, &sizes)
}





pub fn required_prover_g1_powers(mode: AleoMode, r1cs: &R1cs) -> AleoResult<usize> {
    let hiding = mode == AleoMode::Hiding;
    let sizes = canonical_sizes(r1cs, hiding)?;
    sizes.prover_g1_capacity(hiding.then_some(ALEO_EXTENSION_DEGREE))
}












fn check_index_polys_fit(params: &AleoParams, indexed: &ProverCircuit) -> AleoResult<()> {
    for m in 0..3 {
        let idx = &indexed.index_polys[m];
        for poly in [&idx.row, &idx.col, &idx.rowcol, &idx.rowcolval] {
            if trimmed_len(poly) > params.powers_g1.len() {
                return Err(AleoError::DegreeTooLarge);
            }
        }
    }
    Ok(())
}











fn verify_mode_inner(
    params: &AleoParams,
    mode: AleoMode,
    supplied_index_commitments: Option<&[Commitment; 12]>,
    r1cs: &R1cs,
    proof: &AhpSonicProof,
    public_inputs: &[Fr],
) -> AleoResult<()> {


    validate_verify_call(mode, r1cs.num_public, proof, public_inputs)?;








    validate_circuit_shape(r1cs)?;





    let indexed = index_for_mode(params, r1cs, mode, false)?;












    if supplied_index_commitments.is_none() {
        check_index_polys_fit(params, &indexed)?;
    }







    let index12 = match supplied_index_commitments {
        Some(supplied) => *supplied,
        None => {
            let recomputed = index_commitments_12(&indexed, &params.powers_g1);
            let mut arr = [Commitment(G1Point::identity()); 12];
            arr.copy_from_slice(&recomputed);
            arr
        }
    };



    verify_prepared_inner(params, mode, &indexed, index12, proof, public_inputs)
}

















fn verify_prepared_inner(
    params: &AleoParams,
    mode: AleoMode,
    indexed: &ProverCircuit,
    index12: [Commitment; 12],
    proof: &AhpSonicProof,
    public_inputs: &[Fr],
) -> AleoResult<()> {
    let vcircuit = indexed.verifier_circuit_sonic(index12);




    let mut padded_inputs: Vec<Fr> = Vec::with_capacity(indexed.info.input_domain_size);
    padded_inputs.push(Fr::one());
    padded_inputs.extend_from_slice(public_inputs);
    padded_inputs.resize(indexed.info.input_domain_size, Fr::zero());



    let mut transcript =
        preprocessing_transcript(params.version, &padded_inputs, &index12);





    let challenges = match mode {
        AleoMode::Hiding => super::ahp::AhpChallenges::from_transcript_mask(
            &mut transcript,
            &proof.ahp,
            &[1],
            true,
            params.version,
        ),
        AleoMode::NonHiding => super::ahp::AhpChallenges::from_transcript_mask(
            &mut transcript,
            &proof.ahp,
            &[1],
            false,
            params.version,
        ),
    };










    let verifier_public_inputs = vec![vec![padded_inputs]];




    let gamma_g1 = match mode {
        AleoMode::Hiding => params.gamma_g1(),
        AleoMode::NonHiding => None,
    };
    verify_ahp_sonic(
        &params.sonic_verifier_key,
        gamma_g1,
        &[vcircuit],
        &verifier_public_inputs,
        proof,
        &challenges,
        &mut transcript,
    )
}







































































pub struct AleoVerifyingKey {


    params: Arc<AleoParams>,


    mode: AleoMode,



    r1cs: Arc<R1cs>,








    indexed: ProverCircuit,




    index_commitments: [Commitment; 12],
}




















pub fn prepare_verifying_key(
    params: &AleoParams,
    r1cs: &R1cs,
    mode: AleoMode,
) -> AleoResult<AleoVerifyingKey> {




    let prepared = prepare_cached_inner(params, r1cs, mode, false)?;
    Ok(AleoVerifyingKey {
        params: Arc::new(params.clone()),
        mode,
        r1cs: Arc::new(r1cs.clone()),
        indexed: prepared.indexed,
        index_commitments: prepared.index_commitments,
    })
}
























pub fn verify_with_key(
    vk: &AleoVerifyingKey,
    proof: &AhpSonicProof,
    public_inputs: &[Fr],
) -> AleoResult<()> {
    validate_verify_call(vk.mode, vk.r1cs.num_public, proof, public_inputs)?;
    verify_prepared_inner(
        &vk.params,
        vk.mode,
        &vk.indexed,
        vk.index_commitments,
        proof,
        public_inputs,
    )
}




pub const ALEO_EXTENSION_DEGREE: usize = 2;













pub struct AleoProveOutput {
    pub proof: AhpSonicProof,
    pub public_inputs: Vec<Fr>,


    pub index_commitments: [Commitment; 12],
}










































pub struct AleoProvingKey {


    params: Arc<AleoParams>,


    mode: AleoMode,



    r1cs: Arc<R1cs>,








    indexed: ProverCircuit,



    index_commitments: [Commitment; 12],
}

impl AleoProvingKey {
    /// Index commitments in the order used by the proof transcript.
    pub fn index_commitments(&self) -> &[Commitment; 12] {
        &self.index_commitments
    }
}









struct PreparedProving {
    indexed: ProverCircuit,
    index_commitments: [Commitment; 12],
}





fn validate_circuit_shape(r1cs: &R1cs) -> AleoResult<()> {
    if r1cs.num_variables == 0 {
        return Err(AleoError::InvalidLength);
    }
    match r1cs.num_public.checked_add(1) {
        Some(v) if v <= r1cs.num_variables => {}
        _ => return Err(AleoError::InvalidLength),
    }
    for c in &r1cs.constraints {
        for lc in [&c.a, &c.b, &c.c] {
            if lc.terms.iter().any(|&(i, _)| i >= r1cs.num_variables) {
                return Err(AleoError::InvalidLength);
            }
        }
    }
    Ok(())
}









fn validate_prove_assignment(
    params: &AleoParams,
    mode: AleoMode,
    r1cs: &R1cs,
    assignment: &[Fr],
) -> AleoResult<()> {
    if assignment.len() != r1cs.num_variables {
        return Err(AleoError::InvalidLength);
    }
    if assignment[0].ct_eq(&Fr::one()) == 0 {
        return Err(AleoError::InvalidLength);
    }









    if mode == AleoMode::Hiding && params.gamma_powers_g1.is_empty() {
        return Err(AleoError::InvalidLength);
    }
    if !r1cs.is_satisfied(assignment) {
        return Err(AleoError::VerificationFailed);
    }
    Ok(())
}










fn prepare_cached(
    params: &AleoParams,
    r1cs: &R1cs,
    mode: AleoMode,
) -> AleoResult<PreparedProving> {
    prepare_cached_inner(params, r1cs, mode, true)
}










fn prepare_cached_inner(
    params: &AleoParams,
    r1cs: &R1cs,
    mode: AleoMode,
    require_gamma: bool,
) -> AleoResult<PreparedProving> {
    validate_circuit_shape(r1cs)?;
    if require_gamma && mode == AleoMode::Hiding && params.gamma_powers_g1.is_empty() {
        return Err(AleoError::InvalidLength);
    }
    let indexed = index_for_mode(params, r1cs, mode, require_gamma)?;
    check_index_polys_fit(params, &indexed)?;
    let index_commitments_vec = index_commitments_12(&indexed, &params.powers_g1);
    let mut index_commitments = [Commitment(G1Point::identity()); 12];
    index_commitments.copy_from_slice(&index_commitments_vec);
    Ok(PreparedProving {
        indexed,
        index_commitments,
    })
}














pub fn prepare_proving_key(
    params: &AleoParams,
    r1cs: &R1cs,
    mode: AleoMode,
) -> AleoResult<AleoProvingKey> {
    let prepared = prepare_cached(params, r1cs, mode)?;
    Ok(AleoProvingKey {
        params: Arc::new(params.clone()),
        mode,
        r1cs: Arc::new(r1cs.clone()),
        indexed: prepared.indexed,
        index_commitments: prepared.index_commitments,
    })
}


















pub fn prove_with_key(
    pk: &AleoProvingKey,
    assignment: &[Fr],
    seed: Option<&[u8; 32]>,
) -> AleoResult<AleoProveOutput> {
    validate_prove_assignment(&pk.params, pk.mode, &pk.r1cs, assignment)?;
    prove_rounds_inner(
        &pk.params,
        pk.mode,
        &pk.r1cs,
        &pk.indexed,
        pk.index_commitments,
        assignment,
        seed,
    )
}
















fn prove_rounds_inner(
    params: &AleoParams,
    mode: AleoMode,
    r1cs: &R1cs,
    indexed: &ProverCircuit,
    index_commitments: [Commitment; 12],
    assignment: &[Fr],
    seed: Option<&[u8; 32]>,
) -> AleoResult<AleoProveOutput> {

    let public_inputs: Vec<Fr> = assignment[1..r1cs.num_public + 1].to_vec();
    let mut padded_inputs: Vec<Fr> = Vec::with_capacity(indexed.info.input_domain_size);
    padded_inputs.push(Fr::one());
    padded_inputs.extend_from_slice(&public_inputs);
    padded_inputs.resize(indexed.info.input_domain_size, Fr::zero());

    let mut transcript =
        preprocessing_transcript(params.version, &padded_inputs, &index_commitments);















    let indexed_list = core::slice::from_ref(indexed);
    let assignments = vec![vec![assignment.to_vec()]];
    let (circuits, polys, challenges) = match mode {
        AleoMode::Hiding => prove_ahp_zk_transcript_indexed(
            indexed_list,
            &assignments,
            &params.powers_g1,
            &params.shifted_powers_g1,
            params.version,
            &mut transcript,
            ALEO_EXTENSION_DEGREE,
            seed,

            &params.gamma_powers_g1,
            &params.shifted_gamma_powers_g1,
        )?,
        AleoMode::NonHiding => prove_ahp_plain_transcript_indexed(
            indexed_list,
            &assignments,
            &params.powers_g1,
            &params.shifted_powers_g1,
            params.version,
            &mut transcript,
        )?,
    };
    let proof = polys.open_sonic_transcript(
        circuits,
        &challenges,
        &params.powers_g1,
        &params.shifted_powers_g1,


        &params.gamma_powers_g1,
        &params.shifted_gamma_powers_g1,
        &mut transcript,
    )?;
    Ok(AleoProveOutput {
        proof,
        public_inputs,
        index_commitments,
    })
}








































pub fn prove(
    params: &AleoParams,
    r1cs: &R1cs,
    assignment: &[Fr],
    seed: Option<&[u8; 32]>,
) -> AleoResult<AleoProveOutput> {
    prove_mode(params, AleoMode::Hiding, r1cs, assignment, seed)
}

























pub fn prove_mode(
    params: &AleoParams,
    mode: AleoMode,
    r1cs: &R1cs,
    assignment: &[Fr],
    seed: Option<&[u8; 32]>,
) -> AleoResult<AleoProveOutput> {






    validate_circuit_shape(r1cs)?;
    validate_prove_assignment(params, mode, r1cs, assignment)?;


    let prepared = prepare_cached(params, r1cs, mode)?;


    prove_rounds_inner(
        params,
        mode,
        r1cs,
        &prepared.indexed,
        prepared.index_commitments,
        assignment,
        seed,
    )
}
































#[derive(Clone, Debug)]
pub struct BatchInstance {
    pub assignment: Vec<Fr>,
    pub publics: Vec<Fr>,
}



#[derive(Clone, Debug)]
pub struct BatchCircuit {
    pub r1cs: R1cs,
    pub instances: Vec<BatchInstance>,
}




#[derive(Clone, Debug)]
pub struct BatchCircuitView {
    pub r1cs: R1cs,
    pub publics: Vec<Vec<Fr>>,
}





pub struct AleoBatchProveOutput {
    pub proof: AhpSonicProof,
    pub index_commitments: Vec<[Commitment; 12]>,
}












fn preprocessing_transcript_batch(
    version: AleoVersion,
    padded: &[Vec<Vec<Fr>>],
    index_commitments: &[[Commitment; 12]],
) -> Transcript {
    let mut transcript = Transcript::new_with_parameters();
    transcript.absorb_bytes(protocol_name(version));
    for instances in padded.iter() {
        transcript.absorb_bytes(&(instances.len() as u64).to_le_bytes());
        for padded_inputs in instances {
            transcript.absorb_nonnative_field_elements(padded_inputs);
        }
    }
    for twelve in index_commitments {
        for cm in twelve.iter() {
            transcript.absorb_native_g1(&cm.0);
        }
    }
    transcript
}





fn padded_inputs_for(publics: &[Fr], input_size: usize) -> Vec<Fr> {
    let mut padded: Vec<Fr> = Vec::with_capacity(input_size);
    padded.push(Fr::one());
    padded.extend_from_slice(publics);
    padded.resize(input_size, Fr::zero());
    padded
}








fn r1cs_structurally_eq(a: &R1cs, b: &R1cs) -> bool {
    if a.num_public != b.num_public
        || a.num_variables != b.num_variables
        || a.constraints.len() != b.constraints.len()
    {
        return false;
    }
    for (ca, cb) in a.constraints.iter().zip(b.constraints.iter()) {
        for (la, lb) in [&ca.a, &ca.b, &ca.c]
            .iter()
            .zip([&cb.a, &cb.b, &cb.c].iter())
        {
            if la.terms.len() != lb.terms.len() {
                return false;
            }
            for ((ia, fa), (ib, fb)) in la.terms.iter().zip(lb.terms.iter()) {
                if ia != ib || fa.ct_eq(fb) == 0 {
                    return false;
                }
            }
        }
    }
    true
}











fn validate_batch_instance(
    params: &AleoParams,
    mode: AleoMode,
    r1cs: &R1cs,
    instance: &BatchInstance,
) -> AleoResult<()> {
    validate_prove_assignment(params, mode, r1cs, &instance.assignment)?;
    if instance.publics.len() != r1cs.num_public {
        return Err(AleoError::InputLength);
    }
    for (p, a) in instance
        .publics
        .iter()
        .zip(instance.assignment[1..1 + r1cs.num_public].iter())
    {
        if p.ct_eq(a) == 0 {
            return Err(AleoError::InputLength);
        }
    }
    Ok(())
}








fn validate_batch_prove_circuits(
    params: &AleoParams,
    mode: AleoMode,
    circuits: &[BatchCircuit],
) -> AleoResult<()> {
    if circuits.is_empty() {
        return Err(AleoError::InvalidLength);
    }
    for circuit in circuits {
        if circuit.instances.is_empty() {
            return Err(AleoError::InvalidLength);
        }
        for instance in &circuit.instances {
            validate_batch_instance(params, mode, &circuit.r1cs, instance)?;
        }
    }
    Ok(())
}











fn prove_batch_rounds_inner(
    params: &AleoParams,
    mode: AleoMode,
    indexed: &[ProverCircuit],
    index_commitments: Vec<[Commitment; 12]>,
    circuits: &[BatchCircuit],
    seed: &[u8; 32],
) -> AleoResult<AleoBatchProveOutput> {
    let padded: Vec<Vec<Vec<Fr>>> = circuits
        .iter()
        .zip(indexed.iter())
        .map(|(circuit, idx)| {
            circuit
                .instances
                .iter()
                .map(|inst| padded_inputs_for(&inst.publics, idx.info.input_domain_size))
                .collect()
        })
        .collect();
    let mut transcript =
        preprocessing_transcript_batch(params.version, &padded, &index_commitments);
    let assignments: Vec<Vec<Vec<Fr>>> = circuits
        .iter()
        .map(|c| c.instances.iter().map(|i| i.assignment.clone()).collect())
        .collect();
    let (circuits_indexed, polys, challenges) = match mode {
        AleoMode::Hiding => prove_ahp_zk_transcript_indexed(
            indexed,
            &assignments,
            &params.powers_g1,
            &params.shifted_powers_g1,
            params.version,
            &mut transcript,
            ALEO_EXTENSION_DEGREE,
            Some(seed),
            &params.gamma_powers_g1,
            &params.shifted_gamma_powers_g1,
        )?,
        AleoMode::NonHiding => prove_ahp_plain_transcript_indexed(
            indexed,
            &assignments,
            &params.powers_g1,
            &params.shifted_powers_g1,
            params.version,
            &mut transcript,
        )?,
    };
    let proof = polys.open_sonic_transcript(
        circuits_indexed,
        &challenges,
        &params.powers_g1,
        &params.shifted_powers_g1,
        &params.gamma_powers_g1,
        &params.shifted_gamma_powers_g1,
        &mut transcript,
    )?;
    Ok(AleoBatchProveOutput {
        proof,
        index_commitments,
    })
}






















pub fn prove_batch_mode(
    params: &AleoParams,
    mode: AleoMode,
    circuits: &[BatchCircuit],
    seed: &[u8; 32],
) -> AleoResult<AleoBatchProveOutput> {
    if circuits.is_empty() {
        return Err(AleoError::InvalidLength);
    }



    for circuit in circuits {
        validate_circuit_shape(&circuit.r1cs)?;
    }
    validate_batch_prove_circuits(params, mode, circuits)?;


    let mut indexed: Vec<ProverCircuit> = Vec::with_capacity(circuits.len());
    let mut index_commitments: Vec<[Commitment; 12]> = Vec::with_capacity(circuits.len());
    for circuit in circuits {
        let prepared = prepare_cached(params, &circuit.r1cs, mode)?;
        indexed.push(prepared.indexed);
        index_commitments.push(prepared.index_commitments);
    }
    prove_batch_rounds_inner(params, mode, &indexed, index_commitments, circuits, seed)
}















fn validate_batch_verify_call(
    mode: AleoMode,
    circuits: &[BatchCircuitView],
    proof: &AhpSonicProof,
) -> AleoResult<Vec<usize>> {
    if circuits.is_empty() {
        return Err(AleoError::InvalidLength);
    }
    let mut batch_sizes: Vec<usize> = Vec::with_capacity(circuits.len());
    for view in circuits {
        if view.publics.is_empty() {
            return Err(AleoError::InvalidLength);
        }
        for publics in &view.publics {
            if publics.len() != view.r1cs.num_public {
                return Err(AleoError::InputLength);
            }
        }
        batch_sizes.push(view.publics.len());
    }
    let n = circuits.len();
    let shape_ok = proof.ahp.witness_commitments.len() == n
        && proof.ahp.sigma_ij.len() == n
        && proof.ahp.g_commitments.len() == n
        && proof.ahp.sigma_i.len() == n
        && proof.claims.witness_at_beta.len() == n
        && proof.claims.g_at_gamma.len() == n
        && proof.opening.openings.len() == 3
        && (0..n).all(|i| {
            proof.ahp.witness_commitments[i].len() == batch_sizes[i]
                && proof.ahp.sigma_ij[i].len() == batch_sizes[i]
                && proof.claims.witness_at_beta[i].len() == batch_sizes[i]
        });
    if !shape_ok {
        return Err(AleoError::InvalidLength);
    }
    if mode == AleoMode::NonHiding && proof.ahp.mask_commitment.0.ct_is_identity() != 1 {
        return Err(AleoError::VerificationFailed);
    }
    Ok(batch_sizes)
}










fn verify_batch_prepared_inner(
    params: &AleoParams,
    mode: AleoMode,
    indexed_list: &[&ProverCircuit],
    index12_list: &[[Commitment; 12]],
    circuits: &[BatchCircuitView],
    batch_sizes: &[usize],
    proof: &AhpSonicProof,
) -> AleoResult<()> {
    let vcircuits: Vec<super::ahp::AhpCircuit> = indexed_list
        .iter()
        .zip(index12_list.iter())
        .map(|(indexed, twelve)| indexed.verifier_circuit_sonic(*twelve))
        .collect();
    let padded: Vec<Vec<Vec<Fr>>> = circuits
        .iter()
        .zip(indexed_list.iter())
        .map(|(view, indexed)| {
            view.publics
                .iter()
                .map(|publics| padded_inputs_for(publics, indexed.info.input_domain_size))
                .collect()
        })
        .collect();
    let mut transcript = preprocessing_transcript_batch(params.version, &padded, index12_list);
    let challenges = super::ahp::AhpChallenges::from_transcript_mask(
        &mut transcript,
        &proof.ahp,
        batch_sizes,
        mode == AleoMode::Hiding,
        params.version,
    );
    let gamma_g1 = match mode {
        AleoMode::Hiding => params.gamma_g1(),
        AleoMode::NonHiding => None,
    };
    verify_ahp_sonic(
        &params.sonic_verifier_key,
        gamma_g1,
        &vcircuits,
        &padded,
        proof,
        &challenges,
        &mut transcript,
    )
}
















pub fn verify_batch_mode(
    params: &AleoParams,
    mode: AleoMode,
    circuits: &[BatchCircuitView],
    proof: &AhpSonicProof,
) -> AleoResult<()> {
    let batch_sizes = validate_batch_verify_call(mode, circuits, proof)?;
    for view in circuits {
        validate_circuit_shape(&view.r1cs)?;
    }
    let mut indexed_owned: Vec<ProverCircuit> = Vec::with_capacity(circuits.len());
    let mut index12_list: Vec<[Commitment; 12]> = Vec::with_capacity(circuits.len());
    for view in circuits {
        let indexed = index_for_mode(params, &view.r1cs, mode, false)?;
        check_index_polys_fit(params, &indexed)?;
        let recomputed = index_commitments_12(&indexed, &params.powers_g1);
        let mut twelve = [Commitment(G1Point::identity()); 12];
        twelve.copy_from_slice(&recomputed);
        indexed_owned.push(indexed);
        index12_list.push(twelve);
    }
    let indexed_refs: Vec<&ProverCircuit> = indexed_owned.iter().collect();
    verify_batch_prepared_inner(
        params,
        mode,
        &indexed_refs,
        &index12_list,
        circuits,
        &batch_sizes,
        proof,
    )
}












pub struct AleoBatchProvingKey {
    params: Arc<AleoParams>,
    mode: AleoMode,
    keys: Vec<AleoProvingKey>,
}

impl AleoBatchProvingKey {
    /// Index commitments in prepared circuit order, each in transcript order.
    pub fn index_commitments(&self) -> impl ExactSizeIterator<Item = &[Commitment; 12]> {
        self.keys.iter().map(AleoProvingKey::index_commitments)
    }
}












pub fn prepare_batch_proving_key(
    params: &AleoParams,
    mode: AleoMode,
    r1cs_list: &[R1cs],
) -> AleoResult<AleoBatchProvingKey> {
    if r1cs_list.is_empty() {
        return Err(AleoError::InvalidLength);
    }
    let params_arc = Arc::new(params.clone());
    let mut keys = Vec::with_capacity(r1cs_list.len());
    for r1cs in r1cs_list {
        let prepared = prepare_cached(params, r1cs, mode)?;
        keys.push(AleoProvingKey {
            params: params_arc.clone(),
            mode,
            r1cs: Arc::new(r1cs.clone()),
            indexed: prepared.indexed,
            index_commitments: prepared.index_commitments,
        });
    }
    Ok(AleoBatchProvingKey {
        params: params_arc,
        mode,
        keys,
    })
}












pub fn prove_batch_with_keys(
    key: &AleoBatchProvingKey,
    circuits: &[BatchCircuit],
    seed: &[u8; 32],
) -> AleoResult<AleoBatchProveOutput> {
    if circuits.len() != key.keys.len() {
        return Err(AleoError::InvalidLength);
    }
    for (circuit, prepared) in circuits.iter().zip(key.keys.iter()) {
        if !r1cs_structurally_eq(&circuit.r1cs, &prepared.r1cs) {
            return Err(AleoError::InvalidLength);
        }
    }
    if circuits.is_empty() {
        return Err(AleoError::InvalidLength);
    }
    for circuit in circuits {
        if circuit.instances.is_empty() {
            return Err(AleoError::InvalidLength);
        }
    }


    for (circuit, prepared) in circuits.iter().zip(key.keys.iter()) {
        for instance in &circuit.instances {
            validate_batch_instance(&key.params, key.mode, &prepared.r1cs, instance)?;
        }
    }
    let indexed: Vec<ProverCircuit> = key.keys.iter().map(|k| k.indexed.clone()).collect();
    let index_commitments: Vec<[Commitment; 12]> =
        key.keys.iter().map(|k| k.index_commitments).collect();
    prove_batch_rounds_inner(
        &key.params,
        key.mode,
        &indexed,
        index_commitments,
        circuits,
        seed,
    )
}








pub struct AleoBatchVerifyingKey {
    params: Arc<AleoParams>,
    mode: AleoMode,
    keys: Vec<AleoVerifyingKey>,
}











pub fn prepare_batch_verifying_key(
    params: &AleoParams,
    mode: AleoMode,
    r1cs_list: &[R1cs],
) -> AleoResult<AleoBatchVerifyingKey> {
    if r1cs_list.is_empty() {
        return Err(AleoError::InvalidLength);
    }
    let params_arc = Arc::new(params.clone());
    let mut keys = Vec::with_capacity(r1cs_list.len());
    for r1cs in r1cs_list {
        let prepared = prepare_cached_inner(params, r1cs, mode, false)?;
        keys.push(AleoVerifyingKey {
            params: params_arc.clone(),
            mode,
            r1cs: Arc::new(r1cs.clone()),
            indexed: prepared.indexed,
            index_commitments: prepared.index_commitments,
        });
    }
    Ok(AleoBatchVerifyingKey {
        params: params_arc,
        mode,
        keys,
    })
}











pub fn verify_batch_with_key(
    key: &AleoBatchVerifyingKey,
    circuits: &[BatchCircuitView],
    proof: &AhpSonicProof,
) -> AleoResult<()> {
    if circuits.len() != key.keys.len() {
        return Err(AleoError::InvalidLength);
    }
    for (view, prepared) in circuits.iter().zip(key.keys.iter()) {
        if !r1cs_structurally_eq(&view.r1cs, &prepared.r1cs) {
            return Err(AleoError::InvalidLength);
        }
    }
    let batch_sizes = validate_batch_verify_call(key.mode, circuits, proof)?;
    let indexed_refs: Vec<&ProverCircuit> = key.keys.iter().map(|k| &k.indexed).collect();
    let index12_list: Vec<[Commitment; 12]> =
        key.keys.iter().map(|k| k.index_commitments).collect();
    verify_batch_prepared_inner(
        &key.params,
        key.mode,
        &indexed_refs,
        &index12_list,
        circuits,
        &batch_sizes,
        proof,
    )
}
