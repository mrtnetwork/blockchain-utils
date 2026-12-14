//! Reconstruct and verify the archived Step transcript.

use alloc::{vec, vec::Vec};
use bu_curves::curve::vesta::{Scalar as VestaScalar, VestaPoint};

use crate::kimchi::constants::{vesta_endo_scalar, FieldOps, Fp, Fq};
use crate::kimchi::expr::{EvalEnv, Expr};
use crate::kimchi::fft::Domain;
use crate::kimchi::gates::{self, GateType};
use crate::kimchi::step::{ProverProofWire, StepEvals, StepProof, StepVk, STEP_SELECTOR_GATES};
use crate::kimchi::vesta::{b_poly, shift_scalar, FqSponge, IpaOpening, SvdwMap, VestaSrs};
use crate::pickles::step_index::{step_index_digest, STEP_ROUNDS};
use crate::pickles::vk::StepVkWire;

pub const COMMAND_STEP_DOMAIN: usize = 2048;
pub const COMMAND_STEP_MAX_POLY: usize = 65536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandProvingError {
    /// The supplied step VK does not match the fixed command circuit shape.
    StepVkMismatch(&'static str),
    /// The step proof's public input does not match the statement.
    StepPublicMismatch,
    /// The step proof does not verify under the supplied step VK.
    StepProofMismatch,
    Kimchi(crate::kimchi::KimchiError),
}

impl From<crate::kimchi::KimchiError> for CommandProvingError {
    fn from(err: crate::kimchi::KimchiError) -> Self {
        Self::Kimchi(err)
    }
}

fn fp_raw(limbs: [u64; 2]) -> Fp {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&limbs[0].to_le_bytes());
    bytes[8..16].copy_from_slice(&limbs[1].to_le_bytes());
    <Fp as FieldOps>::from_bytes_le(&bytes).unwrap_or_else(|_| Fp::zero())
}

fn fq_from_fp(value: &Fp) -> Fq {
    <Fq as FieldOps>::from_bytes_le(&<Fp as FieldOps>::to_bytes_le(value))
        .unwrap_or_else(|_| Fq::zero())
}

fn fp_from_fq(value: &Fq) -> Fp {
    <Fp as FieldOps>::from_bytes_le(&<Fq as FieldOps>::to_bytes_le(value))
        .unwrap_or_else(|_| Fp::zero())
}

fn low_limbs(value: &[u8; 32]) -> [u64; 2] {
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&value[..8]);
    hi.copy_from_slice(&value[8..16]);
    [u64::from_le_bytes(lo), u64::from_le_bytes(hi)]
}

fn fp_limbs(value: &Fp) -> [u64; 2] {
    low_limbs(&<Fp as FieldOps>::to_bytes_le(value))
}

fn fq_limbs(value: &Fq) -> [u64; 2] {
    low_limbs(&<Fq as FieldOps>::to_bytes_le(value))
}

fn fq_high_limbs(value: &Fq) -> [u64; 2] {
    let bytes = <Fq as FieldOps>::to_bytes_le(value);
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&bytes[16..24]);
    hi.copy_from_slice(&bytes[24..32]);
    [u64::from_le_bytes(lo), u64::from_le_bytes(hi)]
}

fn bit(limbs: [u64; 2], index: usize) -> u64 {
    if index < 64 {
        (limbs[0] >> index) & 1
    } else if index < 128 {
        (limbs[1] >> (index - 64)) & 1
    } else {
        0
    }
}

/// `Scalar_challenge.to_field` for the step (Vesta) endomorphism in `Fp`.
fn map_step_challenge(limbs: [u64; 2]) -> Fp {
    let lambda_bytes =
        <bu_curves::curve::vesta::Scalar as FieldOps>::to_bytes_le(&vesta_endo_scalar());
    let lambda = <Fp as FieldOps>::from_bytes_le(&lambda_bytes).unwrap_or_else(|_| Fp::zero());
    let one = <Fp as FieldOps>::one();
    let neg_one = one.neg();
    let mut a = <Fp as FieldOps>::from_u64(2);
    let mut b = a;
    for i in (0..64u32).rev() {
        a = a.add(&a);
        b = b.add(&b);
        let low = bit(limbs, 2 * i as usize);
        let sign = if low == 0 { neg_one } else { one };
        if bit(limbs, 2 * i as usize + 1) == 0 {
            b = b.add(&sign);
        } else {
            a = a.add(&sign);
        }
    }
    a.mul(&lambda).add(&b)
}

fn fp_to_vesta_scalar(value: &Fp) -> VestaScalar {
    VestaScalar::from_bytes_le(&<Fp as FieldOps>::to_bytes_le(value))
        .unwrap_or_else(|_| VestaScalar::zero())
}

/// Convert the wire step VK into the crate's step VK.
pub fn step_vk_from_wire(wire: &StepVkWire) -> Result<StepVk, CommandProvingError> {
    let point = |coords: &[Fq; 2]| -> Result<VestaPoint, CommandProvingError> {
        if coords[0].is_zero() && coords[1].is_zero() {
            return Ok(VestaPoint::identity());
        }
        let x = <Fq as FieldOps>::to_bytes_le(&coords[0]);
        let y = <Fq as FieldOps>::to_bytes_le(&coords[1]);
        VestaPoint::from_affine_le(&x, &y)
            .map_err(|_| CommandProvingError::StepVkMismatch("point"))
    };
    let mut sigma = [VestaPoint::identity(); 7];
    for (dst, src) in sigma.iter_mut().zip(wire.sigma.iter()) {
        *dst = point(src)?;
    }
    let mut coefficients = [VestaPoint::identity(); 15];
    for (dst, src) in coefficients.iter_mut().zip(wire.coefficients.iter()) {
        *dst = point(src)?;
    }
    let mut selectors = [VestaPoint::identity(); 6];
    for (dst, src) in selectors.iter_mut().zip(wire.selectors.iter()) {
        *dst = point(src)?;
    }
    Ok(StepVk {
        domain_size: wire.domain_size as usize,
        max_poly_size: wire.max_poly_size as usize,
        zk_rows: wire.zk_rows as usize,
        public: wire.public as usize,
        prev_challenges: wire.prev_challenges as usize,
        sigma,
        coefficients,
        selectors,
        shifts: wire.shifts,
    })
}

/// Convert the reference-shape wire proof into the crate step proof shape.
pub fn step_proof_from_wire(
    wire: &ProverProofWire,
    public: &[Fp],
) -> Result<StepProof, CommandProvingError> {
    if wire.w_comm.len() != 15 || wire.t_comm.len() != 7 {
        return Err(CommandProvingError::StepVkMismatch(
            "proof commitment count",
        ));
    }
    if wire.lr.len() != STEP_ROUNDS {
        return Err(CommandProvingError::StepVkMismatch("step IPA rounds"));
    }
    let mut w_comm = [VestaPoint::identity(); 15];
    w_comm.copy_from_slice(&wire.w_comm[..15]);
    let mut t_comm = [VestaPoint::identity(); 7];
    t_comm.copy_from_slice(&wire.t_comm[..7]);
    Ok(StepProof {
        w_comm,
        z_comm: wire.z_comm,
        t_comm,
        evals: wire.evals.clone(),
        ft_comm: VestaPoint::identity(),
        ft_eval1: wire.ft_eval1,
        ft_eval0: Fp::zero(),
        combined_inner_product: Fp::zero(),
        opening: IpaOpening {
            lr: wire.lr.clone(),
            delta: wire.delta,
            z1: wire.z1,
            z2: wire.z2,
            sg: wire.sg,
        },
        public_input: public.to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Reference step transcript state (no recursion challenges for a base proof)
// ---------------------------------------------------------------------------

const SPONGE_RATE: usize = crate::mina_poseidon::RATE;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpongeMode {
    Absorbed,
    Squeezed,
}

/// A local copy of the crate `FqSponge` state machine. It exposes the
/// pre-permutation state needed by the wrap `5567` Poseidon row.
#[derive(Clone)]
struct FqStateSponge {
    state: [Fq; 3],
    mode: SpongeMode,
    n: usize,
}

impl FqStateSponge {
    fn new() -> Self {
        Self {
            state: [Fq::zero(); 3],
            mode: SpongeMode::Absorbed,
            n: 0,
        }
    }

    fn absorb(&mut self, value: &Fq) {
        match self.mode {
            SpongeMode::Absorbed => {
                if self.n == SPONGE_RATE {
                    crate::mina_poseidon::Fq::new().permute(&mut self.state);
                    self.n = 1;
                    self.state[0] = self.state[0].add(value);
                } else {
                    self.state[self.n] = self.state[self.n].add(value);
                    self.n += 1;
                }
            }
            SpongeMode::Squeezed => {
                self.state[0] = self.state[0].add(value);
                self.mode = SpongeMode::Absorbed;
                self.n = 1;
            }
        }
    }

    fn squeeze(&mut self) -> Fq {
        match self.mode {
            SpongeMode::Absorbed => {
                crate::mina_poseidon::Fq::new().permute(&mut self.state);
                self.mode = SpongeMode::Squeezed;
                self.n = 1;
                self.state[0]
            }
            SpongeMode::Squeezed => {
                if self.n == SPONGE_RATE {
                    crate::mina_poseidon::Fq::new().permute(&mut self.state);
                    self.n = 1;
                    self.state[0]
                } else {
                    let out = self.state[self.n.min(2)];
                    self.n += 1;
                    out
                }
            }
        }
    }

    fn digest(&self) -> Fp {
        let mut copy = self.clone();
        fp_from_fq(&copy.squeeze())
    }

    fn absorb_point(&mut self, point: &VestaPoint) {
        if point.is_identity() {
            self.absorb(&Fq::zero());
            self.absorb(&Fq::zero());
        } else if let Ok((x, y)) = point.to_affine_coords() {
            self.absorb(&x);
            self.absorb(&y);
        }
    }
}

/// Replay the step-verifier Fq transcript up to (and including) `zeta`.
///
/// The base Pickles wrap verifier absorbs the step-index digest, the blinded
/// public-input commitment `x_hat`, the 15 witness commitments, squeezes
/// `beta`/`gamma`, absorbs `z_comm`, squeezes `alpha`, absorbs the seven
/// quotient commitments and squeezes `zeta`. A base proof has no recursion
/// accumulator entries, so no `sg_old` values are absorbed.
fn replay_transcript_state(
    vk: &StepVkWire,
    proof: &ProverProofWire,
    step_public: &[Fp],
    srs: &VestaSrs,
) -> Result<(FqStateSponge, Fq, [u64; 2], [u64; 2], [u64; 2], [u64; 2], VestaPoint, VestaPoint), CommandProvingError>
{
    let n = vk.domain_size as usize;
    let domain = Domain::<Fp>::new(n)?;
    let mut values = vec![Fp::zero(); n];
    for (i, value) in step_public.iter().enumerate() {
        if i < n {
            values[i] = value.neg();
        }
    }
    let coeffs = domain.ifft(&values)?;
    let public_comm = srs.commit(&coeffs, &Fp::zero())?;
    let x_hat = srs.commit(&coeffs, &Fp::one())?;
    let index_digest = step_index_digest(vk);

    let mut state = FqStateSponge::new();
    state.absorb(&index_digest);
    state.absorb_point(&x_hat);
    for point in proof.w_comm.iter() {
        state.absorb_point(point);
    }
    let beta_limbs = fq_limbs(&state.squeeze());
    let gamma_limbs = fq_limbs(&state.squeeze());
    state.absorb_point(&proof.z_comm);
    let alpha_limbs = fq_limbs(&state.squeeze());
    for point in proof.t_comm.iter() {
        state.absorb_point(point);
    }
    let zeta_limbs = fq_limbs(&state.squeeze());
    Ok((
        state,
        index_digest,
        beta_limbs,
        gamma_limbs,
        alpha_limbs,
        zeta_limbs,
        public_comm,
        x_hat,
    ))
}

// ---------------------------------------------------------------------------
// Step verifier trace
// ---------------------------------------------------------------------------

/// Values the in-circuit step verifier leaves for the wrap tail.
#[derive(Clone, Debug)]
pub struct StepVerifierTrace {
    /// Recomputed step `ft_comm` (Vesta point).
    pub ft_comm: VestaPoint,
    /// Recomputed step `ft(ζ)`.
    pub ft_eval0: Fp,
    /// Step proof's combined commitment (`p`).
    pub combined_polynomial: VestaPoint,
    /// IPA base `u = group_map(t)`.
    pub u: VestaPoint,
    /// `(value >> 1, value & 1)` state absorbed before the `c` squeeze.
    pub poseidon_5567_input: [Fq; 3],
    /// Step opening `z_1`.
    pub z1: Fp,
    /// Step opening `z_2`.
    pub z2: Fp,
    /// Raw deferred `beta` limbs.
    pub beta_limbs: [u64; 2],
    /// Raw deferred `gamma` limbs.
    pub gamma_limbs: [u64; 2],
    /// Raw deferred `alpha` limbs.
    pub alpha_limbs: [u64; 2],
    /// Raw deferred `zeta` limbs.
    pub zeta_limbs: [u64; 2],
    /// `sponge_digest_before_evaluations`.
    pub digest: Fp,
    /// Raw `xi` prechallenge.
    pub xi_raw: Fp,
    /// Mapped `xi` (the IPA `v`).
    pub xi: Fp,
    /// Mapped `r` (the IPA `u`).
    pub r: Fp,
    /// Step combined inner product.
    pub cip: Fp,
    /// Deferred `b`.
    pub b: Fp,
    /// Shifted `ζ^{2^16}`.
    pub zsrs: Fp,
    /// Shifted `ζ^{domain}`.
    pub zdom: Fp,
    /// Permutation linearization scalar.
    pub perm: Fp,
    /// Raw 128-bit IPA folding challenges (the statement bp values).
    pub bp_raw: Vec<[u64; 2]>,
    /// Upper 128 bits of the IPA folding challenges (EndoMulScalar inputs).
    pub endo_scalars: Vec<[u64; 2]>,
}

fn zkp_at(x: &Fp, omega: &Fp, n: usize, zk: usize) -> Fp {
    let r1 = omega.pow_u64((n - zk) as u64);
    let r2 = r1.mul(omega);
    let r3 = omega.pow_u64((n - 1) as u64);
    x.sub(&r1).mul(&x.sub(&r2)).mul(&x.sub(&r3))
}

fn perm_scalars(evals: &StepEvals, beta: &Fp, gamma: &Fp, alpha0: &Fp, zkp_zeta: &Fp) -> Fp {
    let init = evals.z.1.mul(beta).mul(alpha0).mul(zkp_zeta);
    let mut res = init;
    for col in 0..6 {
        let factor = gamma
            .add(&beta.mul(&evals.s[col].0))
            .add(&evals.w[col].0);
        res = res.mul(&factor);
    }
    res.neg()
}

fn perm_left_at(evals: &StepEvals, zeta: &Fp, beta: &Fp, gamma: &Fp, shifts: &[Fp; 7]) -> Fp {
    let mut left = evals.z.0;
    for col in 0..7 {
        let shift_term = beta.mul(&shifts[col]).mul(zeta);
        left = left.mul(&evals.w[col].0.add(&shift_term).add(gamma));
    }
    left
}

fn perm_right_without_last_sigma(evals: &StepEvals, beta: &Fp, gamma: &Fp) -> Fp {
    let mut right = evals.z.1;
    for col in 0..6 {
        right = right.mul(&evals.w[col].0.add(&beta.mul(&evals.s[col].0)).add(gamma));
    }
    right.mul(&evals.w[6].0.add(gamma))
}

fn step_gate_expression() -> Expr {
    let cells = gates::Cells::new(Fp::zero());
    let mut acc = Expr::zero();
    for gate in [
        GateType::Generic,
        GateType::Poseidon,
        GateType::CompleteAdd,
        GateType::VarBaseMul,
        GateType::EndoMul,
        GateType::EndoMulScalar,
    ] {
        acc = acc.add(&gates::constraint(gate, &cells));
    }
    acc
}

fn step_gate_eval_at_zeta(evals: &StepEvals, zeta: &Fp, challenges: [Fp; 5]) -> Fp {
    let mut env = EvalEnv::new(0).at(*zeta, 0).with_challenges(challenges);
    for col in 0..crate::kimchi::COLUMNS {
        env.curr[col] = evals.w[col].0;
        env.next[col] = evals.w[col].1;
    }
    env.coeffs = evals.coefficients.iter().map(|pair| pair.0).collect();
    env.selectors = vec![Fp::zero(); GateType::SELECTOR_COUNT];
    for (i, gate) in STEP_SELECTOR_GATES.iter().enumerate() {
        env.selectors[gate.selector_index()] = evals.selectors[i].0;
    }
    env.z = [evals.z.0, evals.z.1];
    step_gate_expression().evaluate(&env)
}

/// Reference Maller `ft_comm`/`ft_eval0` from the step proof evaluations.
fn reference_step_ft(
    vk: &StepVk,
    proof: &StepProof,
    zeta: &Fp,
    omega: &Fp,
    beta: &Fp,
    gamma: &Fp,
    alpha: &Fp,
) -> Result<(VestaPoint, Fp), CommandProvingError> {
    let n = vk.domain_size;
    let mut alpha_powers = vec![Fp::one(); 24];
    for i in 1..alpha_powers.len() {
        alpha_powers[i] = alpha_powers[i - 1].mul(alpha);
    }
    let zkp_zeta = zkp_at(zeta, omega, n, vk.zk_rows);
    let perm_scalar = perm_scalars(
        &proof.evals,
        beta,
        gamma,
        &alpha_powers[21],
        &zkp_zeta,
    );
    let f_comm = vk.sigma[6].mul_vartime(&fp_to_vesta_scalar(&perm_scalar));
    let zeta_max = zeta.pow_u64(vk.max_poly_size as u64);
    let mut t_folded = VestaPoint::identity();
    let mut power = Fp::one();
    for chunk in proof.t_comm.iter() {
        t_folded = t_folded.add_vartime(&chunk.mul_vartime(&fp_to_vesta_scalar(&power)));
        power = power.mul(&zeta_max);
    }
    let z_to_n = zeta.pow_u64(n as u64).sub(&<Fp as FieldOps>::one());
    let ft_comm =
        f_comm.add_vartime(&t_folded.mul_vartime(&fp_to_vesta_scalar(&z_to_n.neg())));

    let gate_zeta = step_gate_eval_at_zeta(
        &proof.evals,
        zeta,
        [*alpha, *beta, *gamma, Fp::zero(), Fp::zero()],
    );
    let left = perm_left_at(&proof.evals, zeta, beta, gamma, &vk.shifts);
    let right = perm_right_without_last_sigma(&proof.evals, beta, gamma);
    let r1 = omega.pow_u64((n - vk.zk_rows) as u64);
    let denom1 = zeta
        .sub(&Fp::one())
        .inverse()
        .map_err(|_| CommandProvingError::StepProofMismatch)?;
    let denom2 = zeta
        .sub(&r1)
        .inverse()
        .map_err(|_| CommandProvingError::StepProofMismatch)?;
    let bnd = proof.evals.z.0.sub(&Fp::one()).mul(
        &alpha_powers[22]
            .mul(&denom1)
            .add(&alpha_powers[23].mul(&denom2)),
    );
    let ft_eval0 = alpha_powers[21]
        .mul(&zkp_zeta)
        .mul(&right.sub(&left))
        .sub(&gate_zeta)
        .sub(&proof.evals.public.0)
        .sub(&z_to_n.mul(&bnd));
    Ok((ft_comm, ft_eval0))
}

/// A raw `Fp` sponge state used for the evaluation transcript.
#[derive(Clone)]
struct FpStateSponge {
    state: [Fp; 3],
    mode: SpongeMode,
    n: usize,
}

impl FpStateSponge {
    fn new() -> Self {
        Self {
            state: [Fp::zero(); 3],
            mode: SpongeMode::Absorbed,
            n: 0,
        }
    }

    fn absorb(&mut self, value: &Fp) {
        match self.mode {
            SpongeMode::Absorbed => {
                if self.n == SPONGE_RATE {
                    crate::mina_poseidon::Fp::new().permute(&mut self.state);
                    self.n = 1;
                    self.state[0] = self.state[0].add(value);
                } else {
                    self.state[self.n] = self.state[self.n].add(value);
                    self.n += 1;
                }
            }
            SpongeMode::Squeezed => {
                self.state[0] = self.state[0].add(value);
                self.mode = SpongeMode::Absorbed;
                self.n = 1;
            }
        }
    }

    fn squeeze(&mut self) -> Fp {
        match self.mode {
            SpongeMode::Absorbed => {
                crate::mina_poseidon::Fp::new().permute(&mut self.state);
                self.mode = SpongeMode::Squeezed;
                self.n = 1;
                self.state[0]
            }
            SpongeMode::Squeezed => {
                if self.n == SPONGE_RATE {
                    crate::mina_poseidon::Fp::new().permute(&mut self.state);
                    self.n = 1;
                    self.state[0]
                } else {
                    let out = self.state[self.n.min(2)];
                    self.n += 1;
                    out
                }
            }
        }
    }
}

fn combined_inner_product_from_evals(
    evals: &StepEvals,
    ft_eval1: &Fp,
    ft_eval0: &Fp,
    v: &Fp,
    u: &Fp,
) -> Fp {
    let mut terms: Vec<(Fp, Fp)> = Vec::new();
    terms.push(evals.public);
    terms.push((*ft_eval0, *ft_eval1));
    terms.push(evals.z);
    terms.extend(evals.selectors.iter().copied());
    terms.extend(evals.w.iter().copied());
    terms.extend(evals.coefficients.iter().copied());
    terms.extend(evals.s.iter().copied());
    let mut result = Fp::zero();
    let mut scale = Fp::one();
    for (zeta, omega) in terms {
        result = result.add(&scale.mul(&zeta.add(&u.mul(&omega))));
        scale = scale.mul(v);
    }
    result
}

fn absorb_step_evaluations_fp(fr: &mut FpStateSponge, evals: &StepEvals) {
    for pair in [evals.z]
        .iter()
        .chain(evals.selectors.iter())
        .chain(evals.w.iter())
        .chain(evals.coefficients.iter())
        .chain(evals.s.iter())
    {
        fr.absorb(&pair.0);
        fr.absorb(&pair.1);
    }
}

/// Recompute the native step-verifier trace from a step proof + step VK.
pub fn step_verifier_trace(
    step_proof: &ProverProofWire,
    step_public: &[Fp],
    step_vk: &StepVkWire,
    srs: &VestaSrs,
) -> Result<StepVerifierTrace, CommandProvingError> {
    let vk = step_vk_from_wire(step_vk)?;
    if vk.domain_size as usize != COMMAND_STEP_DOMAIN
        || vk.public != 1
        || vk.prev_challenges != 0
        || vk.zk_rows != 3
        || vk.max_poly_size != COMMAND_STEP_MAX_POLY
    {
        return Err(CommandProvingError::StepVkMismatch(
            "step VK shape is not the command step circuit",
        ));
    }
    if step_public.len() != vk.public {
        return Err(CommandProvingError::StepPublicMismatch);
    }
    let proof = step_proof_from_wire(step_proof, step_public)?;
    let n = vk.domain_size;
    let domain = Domain::<Fp>::new(n)?;
    let omega = domain.root();

    let (
        mut ipa_state,
        index_digest,
        beta_limbs,
        gamma_limbs,
        alpha_limbs,
        zeta_limbs,
        _public_comm,
        x_hat,
    ) = replay_transcript_state(step_vk, step_proof, step_public, srs)?;
    let beta = fp_raw(beta_limbs);
    let gamma = fp_raw(gamma_limbs);
    let alpha = map_step_challenge(alpha_limbs);
    let zeta = map_step_challenge(zeta_limbs);
    let zeta_omega = zeta.mul(&omega);

    // The evaluation transcript absorbs the Fq digest and every step eval.
    let digest = ipa_state.digest();
    let mut fr = FpStateSponge::new();
    fr.absorb(&digest);
    fr.absorb(&crate::kimchi::vesta::FrSponge::new().digest());
    fr.absorb(&proof.ft_eval1);
    fr.absorb(&proof.evals.public.0);
    fr.absorb(&proof.evals.public.1);
    absorb_step_evaluations_fp(&mut fr, &proof.evals);
    let xi_squeeze = fr.squeeze();
    let xi_raw = fp_raw(fp_limbs(&xi_squeeze));
    let xi = map_step_challenge(fp_limbs(&xi_squeeze));
    let r_raw = fr.squeeze();
    let r = map_step_challenge(fp_limbs(&r_raw));

    let (ft_comm, ft_eval0) = reference_step_ft(&vk, &proof, &zeta, &omega, &beta, &gamma, &alpha)?;
    let cip = combined_inner_product_from_evals(
        &proof.evals,
        &proof.ft_eval1,
        &ft_eval0,
        &xi,
        &r,
    );

    // Combined commitment list, in the reference opening order.
    let mut commitments: Vec<VestaPoint> = Vec::new();
    commitments.push(x_hat);
    commitments.push(ft_comm);
    commitments.push(proof.z_comm);
    commitments.extend(vk.selectors.iter().copied());
    commitments.extend(proof.w_comm.iter().copied());
    commitments.extend(vk.coefficients.iter().copied());
    commitments.extend(vk.sigma[..6].iter().copied());
    let mut combined = VestaPoint::identity();
    let mut scale = Fp::one();
    for commitment in commitments {
        combined = combined.add_vartime(&commitment.mul_vartime(&fp_to_vesta_scalar(&scale)));
        scale = scale.mul(&xi);
    }

    // Verify the reference IPA opening. This binds the supplied step proof
    // and VK: a tampered commitment/evaluation/lr value fails closed here.
    let mut verify_sponge = FqSponge::new();
    verify_sponge.absorb_fq(&[index_digest]);
    verify_sponge.absorb_g(&[x_hat]);
    verify_sponge.absorb_g(&proof.w_comm);
    let _ = verify_sponge.challenge_limbs();
    let _ = verify_sponge.challenge_limbs();
    verify_sponge.absorb_g(&[proof.z_comm]);
    let _ = verify_sponge.challenge_limbs();
    verify_sponge.absorb_g(&proof.t_comm);
    let _ = verify_sponge.challenge_limbs();
    if !crate::kimchi::vesta::verify_opening(
        srs,
        &SvdwMap::new()?,
        &proof.opening,
        &combined,
        &cip,
        &zeta,
        &zeta_omega,
        &r,
        &mut verify_sponge,
    )? {
        return Err(CommandProvingError::StepProofMismatch);
    }

    // `u = group_map(t)` and the Poseidon-5567 pre-permutation state.
    ipa_state.absorb(&fq_from_fp(&shift_scalar(&cip)));
    let u_base_t = ipa_state.squeeze();
    let u = SvdwMap::new()?
        .to_group(u_base_t)
        .map_err(|_| CommandProvingError::StepProofMismatch)?;
    let mut bp_raw = Vec::with_capacity(STEP_ROUNDS);
    let mut endo_scalars = Vec::with_capacity(STEP_ROUNDS);
    for (left, right) in proof.opening.lr.iter() {
        ipa_state.absorb_point(left);
        ipa_state.absorb_point(right);
        let challenge = ipa_state.squeeze();
        bp_raw.push(fq_limbs(&challenge));
        endo_scalars.push(fq_high_limbs(&challenge));
    }
    ipa_state.absorb_point(&proof.opening.delta);
    let poseidon_5567_input = ipa_state.state;
    let _ = ipa_state.squeeze();

    let mut chals = Vec::with_capacity(STEP_ROUNDS);
    for limbs in bp_raw.iter() {
        chals.push(map_step_challenge(*limbs));
    }
    let b = b_poly(&chals, &zeta).add(&r.mul(&b_poly(&chals, &zeta_omega)));
    let zkp_zeta = zkp_at(&zeta, &omega, n, vk.zk_rows);
    let perm = perm_scalars(
        &proof.evals,
        &beta,
        &gamma,
        &alpha.pow_u64(21),
        &zkp_zeta,
    );

    Ok(StepVerifierTrace {
        ft_comm,
        ft_eval0,
        combined_polynomial: combined,
        u,
        poseidon_5567_input,
        z1: proof.opening.z1,
        z2: proof.opening.z2,
        beta_limbs,
        gamma_limbs,
        alpha_limbs,
        zeta_limbs,
        digest,
        xi_raw,
        xi,
        r,
        cip,
        b,
        zsrs: shift_scalar(&zeta.pow_u64(1 << 16)),
        zdom: shift_scalar(&zeta.pow_u64(n as u64)),
        perm,
        bp_raw,
        endo_scalars,
    })
}
