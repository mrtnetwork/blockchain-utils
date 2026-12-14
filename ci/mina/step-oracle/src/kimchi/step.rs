//! Native Step verification.

use alloc::vec::Vec;

use super::constants::{FieldOps, Fp, Fq};
use super::expr::{EvalEnv, Expr};
use super::fft::Domain;
use super::gates::{self, GateType, Cells};
use super::vesta::{FqSponge, FrSponge, IpaOpening, SvdwMap, VestaSrs, verify_opening};
use super::{KimchiError, Result, COLUMNS, PERMUTS};
use bu_curves::curve::vesta::{Scalar as VestaScalar, VestaPoint};

/// Domain size of the reference step circuit.
pub const STEP_DOMAIN: usize = 2048;
/// Maximum polynomial size of the reference step circuit.
pub const STEP_MAX_POLY_SIZE: usize = 65536;
/// Zero-knowledge rows of the reference step circuit.  The step
/// formulas use this fixed value (the VK field is carried for
/// format compatibility).
pub const STEP_ZK_ROWS: usize = 3;
/// Log2 of the reference step SRS size (the number of IPA rounds
/// for a full-size step proof).
pub const STEP_SRS_DEPTH: usize = 16;

/// Gate types whose selector columns the step VK commits, in
/// commitment order.
pub const STEP_SELECTOR_GATES: [GateType; 6] = [
    GateType::Generic,
    GateType::Poseidon,
    GateType::CompleteAdd,
    GateType::VarBaseMul,
    GateType::EndoMul,
    GateType::EndoMulScalar,
];

/// Number of coefficient columns.
const COEFF_COLUMNS: usize = 15;
/// Number of quotient chunks carried by a step proof.
const T_CHUNKS: usize = 7;

/// Step verification key: commitments to the permutation,
/// coefficient and base-gate selector columns, plus the
/// permutation separators and shape metadata.
#[derive(Clone, Debug)]
pub struct StepVk {
    /// Circuit domain size.
    pub domain_size: usize,
    /// Maximum polynomial size.
    pub max_poly_size: usize,
    /// Zero-knowledge rows (carried; the step formulas use the
    /// fixed [`STEP_ZK_ROWS`]).
    pub zk_rows: usize,
    /// Number of public inputs.
    pub public: usize,
    /// Number of previous-proof challenges (carried; unused by
    /// the base step transcript).
    pub prev_challenges: usize,
    /// Permutation commitments, one per permutation column.
    pub sigma: [VestaPoint; PERMUTS],
    /// Gate coefficient commitments.
    pub coefficients: [VestaPoint; COEFF_COLUMNS],
    /// Base-gate selector commitments, in
    /// [`STEP_SELECTOR_GATES`] order.
    pub selectors: [VestaPoint; 6],
    /// Permutation separators.
    pub shifts: [Fp; PERMUTS],
}

/// Step proving index: a verification key bound to its SRS.
#[derive(Clone, Debug)]
pub struct StepIndex {
    /// The step verification key.
    pub vk: StepVk,
    /// The reference Vesta SRS.
    pub srs: VestaSrs,
}

/// Column evaluations of a step proof at the challenge point
/// and its shift: `(at zeta, at zeta*omega)` per column.
#[derive(Clone, Debug)]
pub struct StepEvals {
    /// Public-input polynomial evaluations.
    pub public: (Fp, Fp),
    /// Witness column evaluations.
    pub w: [(Fp, Fp); COLUMNS],
    /// Permutation accumulator evaluations.
    pub z: (Fp, Fp),
    /// Permutation (sigma) evaluations for the first six columns.
    pub s: [(Fp, Fp); 6],
    /// Coefficient column evaluations.
    pub coefficients: [(Fp, Fp); COEFF_COLUMNS],
    /// Base-gate selector evaluations.
    pub selectors: [(Fp, Fp); 6],
}

/// A step proof.
#[derive(Clone, Debug)]
pub struct StepProof {
    /// Witness commitments.
    pub w_comm: [VestaPoint; COLUMNS],
    /// Permutation accumulator commitment.
    pub z_comm: VestaPoint,
    /// Quotient chunk commitments.
    pub t_comm: [VestaPoint; T_CHUNKS],
    /// Column evaluations.
    pub evals: StepEvals,
    /// Linearised polynomial commitment (recomputed by the
    /// verifier from the evaluations).
    pub ft_comm: VestaPoint,
    /// `ft(zeta*omega)`.
    pub ft_eval1: Fp,
    /// `ft(zeta)` (recomputed by the verifier).
    pub ft_eval0: Fp,
    /// Combined inner product of the batched opening.
    pub combined_inner_product: Fp,
    /// Batched opening argument.
    pub opening: IpaOpening,
    /// Public inputs.
    pub public_input: Vec<Fp>,
}

/// Reference-shape step proof wire form: the commitments and
/// opening of a [`StepProof`] without the verifier-recomputable
/// `ft_comm`/`ft_eval0`/combined-inner-product fields, plus the
/// previous-challenge count carried by the wire format.
#[derive(Clone, Debug)]
pub struct ProverProofWire {
    /// Witness commitments.
    pub w_comm: Vec<VestaPoint>,
    /// Permutation accumulator commitment.
    pub z_comm: VestaPoint,
    /// Quotient chunk commitments.
    pub t_comm: Vec<VestaPoint>,
    /// Opening folding pairs.
    pub lr: Vec<(VestaPoint, VestaPoint)>,
    /// Opening delta commitment.
    pub delta: VestaPoint,
    /// Opening `z1`.
    pub z1: Fp,
    /// Opening `z2`.
    pub z2: Fp,
    /// Opening challenge-polynomial commitment.
    pub sg: VestaPoint,
    /// Column evaluations.
    pub evals: StepEvals,
    /// `ft(zeta*omega)`.
    pub ft_eval1: Fp,
    /// Previous-challenge count.
    pub prev_challenges: usize,
}

/// Interpolate domain values to coefficients.
fn interpolate(domain: &Domain<Fp>, values: &[Fp]) -> Result<Vec<Fp>> {
    Ok(domain.ifft(values)?)
}

/// Commit to a polynomial given in coefficient form.
fn commit_coeffs(srs: &VestaSrs, coeffs: &[Fp], blinder: &Fp) -> Result<VestaPoint> {
    srs.commit(coeffs, blinder)
}

/// The public-input polynomial: its domain values are the
/// negated public inputs in the first rows and zero elsewhere.
fn public_coeffs(domain: &Domain<Fp>, public_input: &[Fp]) -> Result<Vec<Fp>> {
    let n = domain.size();
    let mut values = alloc::vec![Fp::zero(); n];
    for (i, value) in public_input.iter().enumerate() {
        if i < n {
            values[i] = value.neg();
        }
    }
    interpolate(domain, &values)
}

/// Index digest: absorb the sigma, coefficient and selector
/// commitments (in that order) into a fresh Fq sponge and take
/// the raw Fq squeeze.
fn index_digest(vk: &StepVk) -> Fq {
    let mut sponge = FqSponge::new();
    sponge.absorb_g(&vk.sigma);
    sponge.absorb_g(&vk.coefficients);
    sponge.absorb_g(&vk.selectors);
    sponge.challenge_fq()
}

/// Raw 128-bit challenge as a circuit field element.
fn fp_raw(limbs: [u64; 2]) -> Fp {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&limbs[0].to_le_bytes());
    bytes[8..16].copy_from_slice(&limbs[1].to_le_bytes());
    <Fp as FieldOps>::from_bytes_le(&bytes).unwrap_or_else(|_| Fp::zero())
}

/// Reinterpret a circuit field element as a Vesta scalar (the
/// Vesta scalar field is the circuit field).
fn fp_to_vesta_scalar(value: &Fp) -> VestaScalar {
    VestaScalar::from_bytes_le(&<Fp as FieldOps>::to_bytes_le(value))
        .unwrap_or_else(|_| VestaScalar::zero())
}

/// Evaluate a coefficient vector at `x`.

fn zkp_roots(omega: &Fp, n: usize) -> [Fp; 3] {
    if n >= STEP_ZK_ROWS {
        let r1 = omega.pow_u64((n - STEP_ZK_ROWS) as u64);
        let r2 = r1.mul(omega);
        let r3 = omega.pow_u64((n - 1) as u64);
        [r1, r2, r3]
    } else {
        [Fp::one(), Fp::one(), Fp::one()]
    }
}

/// `Zkp(x) = prod (x - r_i)` over the zk roots.
fn zkp_at(x: &Fp, roots: &[Fp; 3]) -> Fp {
    x.sub(&roots[0])
        .mul(&x.sub(&roots[1]))
        .mul(&x.sub(&roots[2]))
}

/// The selector-weighted sum of the six base-gate constraint
/// expressions (each gate's constraints combined with successive
/// powers of `alpha`, as in the crate gate expressions).
fn step_gate_expression() -> Expr {
    let cells = Cells::new(Fp::zero());
    let mut acc = Expr::zero();
    for gate in STEP_SELECTOR_GATES {
        acc = acc.add(&gates::constraint(gate, &cells));
    }
    acc
}

/// Environment for gate evaluation from column evaluations at
/// `x` (curr) and `omega*x` (next), as used by the verifier.
fn gate_env(
    x: &Fp,
    challenges: [Fp; 5],
    w: &[(Fp, Fp); COLUMNS],
    coefficients: &[(Fp, Fp); COEFF_COLUMNS],
    selectors: &[(Fp, Fp); 6],
    z: &(Fp, Fp),
) -> EvalEnv {
    let mut env = EvalEnv::new(0).at(*x, 0).with_challenges(challenges);
    for col in 0..COLUMNS {
        env.curr[col] = w[col].0;
        env.next[col] = w[col].1;
    }
    env.coeffs = coefficients.iter().map(|pair| pair.0).collect();
    env.selectors = alloc::vec![Fp::zero(); GateType::SELECTOR_COUNT];
    for (i, gate) in STEP_SELECTOR_GATES.iter().enumerate() {
        env.selectors[gate.selector_index()] = selectors[i].0;
    }
    env.z = [z.0, z.1];
    env
}

/// Permutation left side at `zeta`:
/// `z(zeta) * prod_i (w_i(zeta) + beta*shift_i*zeta + gamma)`.
fn perm_left_at(evals: &StepEvals, zeta: &Fp, beta: &Fp, gamma: &Fp, shifts: &[Fp; PERMUTS]) -> Fp {
    let mut left = evals.z.0;
    for col in 0..PERMUTS {
        let shift_term = beta.mul(&shifts[col]).mul(zeta);
        left = left.mul(&evals.w[col].0.add(&shift_term).add(gamma));
    }
    left
}

/// Permutation right side without the last sigma factor:
/// `z(zeta*omega) * prod_{i<6} (w_i + beta*s_i + gamma) * (w_6 + gamma)`.
fn perm_right_without_last_sigma(evals: &StepEvals, beta: &Fp, gamma: &Fp) -> Fp {
    let mut right = evals.z.1;
    for col in 0..PERMUTS - 1 {
        right = right.mul(&evals.w[col].0.add(&beta.mul(&evals.s[col].0)).add(gamma));
    }
    right.mul(&evals.w[PERMUTS - 1].0.add(gamma))
}

/// The Maller permutation scalar at `zeta`:
/// `-beta * alpha^21 * Zkp(zeta) * z(zeta*omega) *
///  prod_{i<6} (w_i(zeta) + beta*s_i(zeta) + gamma)`.
fn perm_scalar(
    evals: &StepEvals,
    beta: &Fp,
    gamma: &Fp,
    alpha21: &Fp,
    zkp_zeta: &Fp,
) -> Fp {
    let mut res = evals
        .z
        .1
        .mul(beta)
        .mul(alpha21)
        .mul(zkp_zeta);
    for col in 0..PERMUTS - 1 {
        let factor = gamma
            .add(&beta.mul(&evals.s[col].0))
            .add(&evals.w[col].0);
        res = res.mul(&factor);
    }
    res.neg()
}

/// Full verifier-side trace at the evaluation point.
struct Trace {
    sponge: FqSponge,
    zeta: Fp,
    zeta_omega: Fp,
    digest: Fp,
    x_hat: VestaPoint,
    ft_comm: VestaPoint,
    ft_eval0: Fp,
}

/// Replay the Fq transcript through the zeta squeeze and
/// recompute `ft(zeta)` / `ft_comm` from the proof evaluations.
fn trace(index: &StepIndex, proof: &StepProof) -> Result<Trace> {
    let vk = &index.vk;
    let n = vk.domain_size;
    let domain = Domain::<Fp>::new(n)?;
    let omega = domain.root();
    let pub_coeffs = public_coeffs(&domain, &proof.public_input)?;
    let x_hat = commit_coeffs(&index.srs, &pub_coeffs, &Fp::one())?;
    let mut sponge = FqSponge::new();
    sponge.absorb_fq(&[index_digest(vk)]);
    sponge.absorb_g(&[x_hat]);
    sponge.absorb_g(&proof.w_comm);
    let beta = fp_raw(sponge.challenge_limbs().1);
    let gamma = fp_raw(sponge.challenge_limbs().1);
    sponge.absorb_g(&[proof.z_comm]);
    let alpha = sponge.challenge_limbs().0;
    sponge.absorb_g(&proof.t_comm);
    let zeta = sponge.challenge_limbs().0;
    let zeta_omega = zeta.mul(&omega);
    let digest = sponge.digest();

    let roots = zkp_roots(&omega, n);
    let r1 = roots[0];
    let zkp_zeta = zkp_at(&zeta, &roots);
    let alpha21 = alpha.pow_u64(21);
    let alpha22 = alpha.pow_u64(22);
    let alpha23 = alpha.pow_u64(23);
    let evals = &proof.evals;
    let env = gate_env(
        &zeta,
        [alpha, beta, gamma, Fp::zero(), Fp::zero()],
        &evals.w,
        &evals.coefficients,
        &evals.selectors,
        &evals.z,
    );
    let gate_zeta = step_gate_expression().evaluate(&env);
    let left = perm_left_at(evals, &zeta, &beta, &gamma, &vk.shifts);
    let right = perm_right_without_last_sigma(evals, &beta, &gamma);
    let inv1 = zeta
        .sub(&Fp::one())
        .inverse()
        .map_err(|_| KimchiError::NotInvertible)?;
    let invr = zeta
        .sub(&r1)
        .inverse()
        .map_err(|_| KimchiError::NotInvertible)?;
    let bnd = evals
        .z
        .0
        .sub(&Fp::one())
        .mul(&alpha22.mul(&inv1).add(&alpha23.mul(&invr)));
    let vanishing_z = zeta.pow_u64(n as u64).sub(&Fp::one());
    let ft_eval0 = alpha21
        .mul(&zkp_zeta)
        .mul(&right.sub(&left))
        .sub(&gate_zeta)
        .sub(&evals.public.0)
        .sub(&vanishing_z.mul(&bnd));

    let perm = perm_scalar(evals, &beta, &gamma, &alpha21, &zkp_zeta);
    let zeta_max = zeta.pow_u64(vk.max_poly_size as u64);
    let mut t_folded = VestaPoint::identity();
    let mut power = Fp::one();
    for chunk in proof.t_comm.iter() {
        t_folded = t_folded.add_vartime(&chunk.mul_vartime(&fp_to_vesta_scalar(&power)));
        power = power.mul(&zeta_max);
    }
    let ft_comm = vk.sigma[PERMUTS - 1]
        .mul_vartime(&fp_to_vesta_scalar(&perm))
        .add_vartime(&t_folded.mul_vartime(&fp_to_vesta_scalar(&vanishing_z.neg())));

    Ok(Trace {
        sponge,
        zeta,
        zeta_omega,
        digest,
        x_hat,
        ft_comm,
        ft_eval0,
    })
}

/// Combined inner product over the canonical evaluation order:
/// public, ft, z, selectors, witness, coefficients, sigma,
/// scaled by successive powers of `v` and folded with `u`.
fn combined_inner_product(
    pub_ev: &(Fp, Fp),
    ft_ev: &(Fp, Fp),
    z_ev: &(Fp, Fp),
    selectors: &[(Fp, Fp); 6],
    w: &[(Fp, Fp); COLUMNS],
    coefficients: &[(Fp, Fp); COEFF_COLUMNS],
    s: &[(Fp, Fp); 6],
    v: &Fp,
    u: &Fp,
) -> Fp {
    let mut result = Fp::zero();
    let mut scale = Fp::one();
    let accumulate = |pair: &(Fp, Fp), result: &mut Fp, scale: &mut Fp| {
        *result = result.add(&scale.mul(&pair.0.add(&u.mul(&pair.1))));
        *scale = scale.mul(v);
    };
    accumulate(pub_ev, &mut result, &mut scale);
    accumulate(ft_ev, &mut result, &mut scale);
    accumulate(z_ev, &mut result, &mut scale);
    for pair in selectors.iter() {
        accumulate(pair, &mut result, &mut scale);
    }
    for pair in w.iter() {
        accumulate(pair, &mut result, &mut scale);
    }
    for pair in coefficients.iter() {
        accumulate(pair, &mut result, &mut scale);
    }
    for pair in s.iter() {
        accumulate(pair, &mut result, &mut scale);
    }
    result
}

/// Verify a step proof under `index`.
pub fn verify(index: &StepIndex, proof: &StepProof) -> Result<bool> {
    if proof.public_input.len() != index.vk.public {
        return Ok(false);
    }
    let mut trace = trace(index, proof)?;
    let evals = &proof.evals;

    // Evaluation transcript: digest, fresh-sponge digest,
    // ft(zeta*omega), public pair, then z / selectors /
    // witness / coefficients / sigma pairs.
    let mut fr = FrSponge::new();
    fr.absorb(&trace.digest);
    fr.absorb(&FrSponge::new().digest());
    fr.absorb(&proof.ft_eval1);
    fr.absorb(&evals.public.0);
    fr.absorb(&evals.public.1);
    let absorb_pair = |fr: &mut FrSponge, pair: &(Fp, Fp)| {
        fr.absorb(&pair.0);
        fr.absorb(&pair.1);
    };
    absorb_pair(&mut fr, &evals.z);
    for pair in evals.selectors.iter() {
        absorb_pair(&mut fr, pair);
    }
    for pair in evals.w.iter() {
        absorb_pair(&mut fr, pair);
    }
    for pair in evals.coefficients.iter() {
        absorb_pair(&mut fr, pair);
    }
    for pair in evals.s.iter() {
        absorb_pair(&mut fr, pair);
    }
    let xi = fr.challenge();
    let r = fr.challenge();

    let cip = combined_inner_product(
        &evals.public,
        &(trace.ft_eval0, proof.ft_eval1),
        &evals.z,
        &evals.selectors,
        &evals.w,
        &evals.coefficients,
        &evals.s,
        &xi,
        &r,
    );
    if !cip.equals(&proof.combined_inner_product) {
        return Ok(false);
    }

    // Combined commitment in the reference opening order.
    let mut commitments: Vec<VestaPoint> = Vec::with_capacity(45);
    commitments.push(trace.x_hat);
    commitments.push(trace.ft_comm);
    commitments.push(proof.z_comm);
    commitments.extend(index.vk.selectors.iter().copied());
    commitments.extend(proof.w_comm.iter().copied());
    commitments.extend(index.vk.coefficients.iter().copied());
    commitments.extend(index.vk.sigma[..PERMUTS - 1].iter().copied());
    let mut combined = VestaPoint::identity();
    let mut scale = Fp::one();
    for commitment in commitments {
        combined = combined.add_vartime(&commitment.mul_vartime(&fp_to_vesta_scalar(&scale)));
        scale = scale.mul(&xi);
    }

    Ok(verify_opening(
        &index.srs,
        &SvdwMap::new()?,
        &proof.opening,
        &combined,
        &cip,
        &trace.zeta,
        &trace.zeta_omega,
        &r,
        &mut trace.sponge,
    )?)
}
