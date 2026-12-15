//! Native Sapling witness decoding and parameter-backed proving delegates.

use alloc::vec::Vec;

use bu_curves::curve::bls::Scalar;
use bu_curves::curve::jubjub::JubJubPoint;
use bu_curves::curve::traits::CurvePoint;
use bu_groth16::groth16::{
    draw_bls_prover_randomness, Groth16Error, Groth16Result, Proof, ProvingKeyBls, VerifyingKey,
    ZcashParameters, ZcashProofBytes,
};

use super::prove_keys::{compute_ivk, compute_nk, compute_pk_d};
use super::prover::{
    prove_output_under_ceremony_params_with_randomness, prove_output_with_proving_key_and_randomness,
    prove_spend_under_ceremony_params_with_randomness, prove_spend_with_proving_key_and_randomness,
};
use super::spend::{OutputWitness, SpendWitness};
use super::{GROTH_PROOF_SIZE, MAX_OUTPUT_VERIFY_INPUTS, MAX_SPEND_VERIFY_INPUTS};

pub const MAX_AUTH_PATH: usize = 32;
pub const SPEND_FULL_DEPTH: usize = 32;
pub const SPEND_WITNESS_PACKED_LEN: usize = 8 + 32 * 6 + MAX_AUTH_PATH * 32 + MAX_AUTH_PATH + 32;
pub const OUTPUT_WITNESS_PACKED_LEN: usize = 8 + 32 * 5;

/// Spend witness bytes (controller `SaplingSpendBytes`).
#[derive(Clone, Debug)]
pub struct SaplingSpendBytes {
    pub value: u64,
    /// Value-commitment randomness `rcv` (LE 32 Fr).
    pub randomness: [u8; 32],
    /// Spend authorizing key `ak` (compressed point, 32).
    pub ak: [u8; 32],
    /// Nullifier spending key `nsk` (LE 32 scalar).
    pub nsk: [u8; 32],
    /// Diversified base `g_d` (compressed point, 32).
    pub payment_address_diversify_hash: [u8; 32],
    /// Note commitment trapdoor `rcm` (LE 32 Fr).
    pub commitment_randomness: [u8; 32],
    /// Re-randomization `ar` (LE 32 scalar).
    pub ar: [u8; 32],
    /// Merkle siblings (compressed points / hashes, 32).
    pub auth_path: [[u8; 32]; MAX_AUTH_PATH],
    /// Per-level side (`true` = sibling on the right).
    pub auth_path_pos: [bool; MAX_AUTH_PATH],
    /// Merkle root / anchor (LE 32).
    pub anchor: [u8; 32],
}

/// Output witness bytes (controller `SaplingOutputBytes`).
#[derive(Clone, Debug)]
pub struct SaplingOutputBytes {
    pub value: u64,
    /// Value-commitment randomness `rcv` (LE 32 Fr).
    pub randomness: [u8; 32],
    /// Recipient diversifier base `g_d` (compressed point, 32).
    pub recipient_address_diversify_hash: [u8; 32],
    /// Recipient transmission key `pk_d` (compressed point, 32).
    pub recipient_address_pk_d: [u8; 32],
    /// Note commitment trapdoor `rcm` (LE 32 Fr).
    pub commitment_randomness: [u8; 32],
    /// Ephemeral secret `esk` (LE 32 scalar).
    pub esk: [u8; 32],
}

/// Typed prove output: compressed proof + public inputs (both needed).
#[derive(Clone, Debug)]
pub struct SaplingProveOutput {
    pub proof: [u8; GROTH_PROOF_SIZE],
    pub public_inputs: Vec<Scalar>,
}

fn point_bytes(p: &JubJubPoint) -> [u8; 32] {
    let mut out = [0u8; 32];
    // Encoding failures cannot happen for derived points; fall back keeps
    // types total (prove fails later at synthesis if degenerate).
    if p.to_bytes_compressed(&mut out).is_err() {
        out = [0u8; 32];
    }
    out
}

/// Build a full [`SpendWitness`] from controller bytes.
///
/// `pk_d` is not carried on the wire: it is derived as
/// `pk_d = [ivk]·g_d` with `ivk = CRH(ak, nk)`, `nk = [nsk]·G_proofgen`
/// via the native helpers (same math as the circuit checks).
pub fn build_spend_witness(s: &SaplingSpendBytes) -> Groth16Result<SpendWitness> {
    let ak = JubJubPoint::from_bytes(&s.ak).map_err(|_| Groth16Error::InvalidPoint)?;
    let g_d = JubJubPoint::from_bytes(&s.payment_address_diversify_hash)
        .map_err(|_| Groth16Error::InvalidPoint)?;
    let nk = compute_nk(&s.nsk).map_err(|_| Groth16Error::InvalidScalar)?;
    let ivk = compute_ivk(&ak, &nk).map_err(|_| Groth16Error::InvalidScalar)?;
    let pk_d = compute_pk_d(&g_d, &ivk).map_err(|_| Groth16Error::InvalidScalar)?;
    let mut auth_path = [([0u8; 32], false); MAX_AUTH_PATH];
    for (i, slot) in auth_path.iter_mut().enumerate() {
        *slot = (s.auth_path[i], s.auth_path_pos[i]);
    }
    Ok(SpendWitness {
        value: s.value,
        rcv: s.randomness,
        ak: s.ak,
        nsk: s.nsk,
        g_d: s.payment_address_diversify_hash,
        pk_d: point_bytes(&pk_d),
        rcm: s.commitment_randomness,
        ar: s.ar,
        auth_path,
        anchor: s.anchor,
    })
}

/// Build a full [`OutputWitness`] from controller bytes (direct map).
pub fn build_output_witness(o: &SaplingOutputBytes) -> OutputWitness {
    OutputWitness {
        value: o.value,
        rcv: o.randomness,
        g_d: o.recipient_address_diversify_hash,
        pk_d: o.recipient_address_pk_d,
        rcm: o.commitment_randomness,
        esk: o.esk,
    }
}

/// Prove Spend under loaded ceremony `params` (full depth).
/// Returns compressed proof + public Frs (both required to verify).
pub fn prove_spend_with_params(
    params: &ZcashParameters,
    w: &SpendWitness,
) -> Groth16Result<(SaplingProveOutput, [Scalar; MAX_SPEND_VERIFY_INPUTS])> {
    let (r, s) = draw_bls_prover_randomness()?;
    let (proof, public) = prove_spend_under_ceremony_params_with_randomness(
        params.clone(),
        w,
        SPEND_FULL_DEPTH,
        &r,
        &s,
    )?;
    encode_proof(&proof, public)
}

/// Prove Output under loaded ceremony `params`.
/// Returns compressed proof + public Frs (both required to verify).
pub fn prove_output_with_params(
    params: &ZcashParameters,
    w: &OutputWitness,
) -> Groth16Result<(SaplingProveOutput, [Scalar; MAX_OUTPUT_VERIFY_INPUTS])> {
    let (r, s) = draw_bls_prover_randomness()?;
    let (proof, public) =
        prove_output_under_ceremony_params_with_randomness(params.clone(), w, &r, &s)?;
    encode_proof(&proof, public)
}

/// Reusable full Sapling proving parameters. The query tables move from the
/// decoded parameters into one proving key that can serve multiple proofs.
pub struct SaplingProvingParameters {
    key: ProvingKeyBls,
}

impl SaplingProvingParameters {
    /// Prepare parameters after the caller has applied the desired loading
    /// policy, such as authenticating a published ceremony file.
    pub fn from_decoded(params: ZcashParameters) -> Self {
        Self {
            key: params.into_proving_key(),
        }
    }

    /// Borrow the verifying key for proofs made with these parameters.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.key.vk
    }

    /// Prove a full-depth Spend with fresh blinders and the stored queries.
    pub fn prove_spend(
        &self,
        witness: &SpendWitness,
    ) -> Groth16Result<(SaplingProveOutput, [Scalar; MAX_SPEND_VERIFY_INPUTS])> {
        let (r, s) = draw_bls_prover_randomness()?;
        let (proof, public) =
            prove_spend_with_proving_key_and_randomness(&self.key, witness, SPEND_FULL_DEPTH, &r, &s)?;
        encode_proof(&proof, public)
    }

    /// Prove an Output with fresh blinders and the stored queries.
    pub fn prove_output(
        &self,
        witness: &OutputWitness,
    ) -> Groth16Result<(SaplingProveOutput, [Scalar; MAX_OUTPUT_VERIFY_INPUTS])> {
        let (r, s) = draw_bls_prover_randomness()?;
        let (proof, public) =
            prove_output_with_proving_key_and_randomness(&self.key, witness, &r, &s)?;
        encode_proof(&proof, public)
    }
}

fn encode_proof<const N: usize>(
    proof: &Proof,
    public: Vec<Scalar>,
) -> Groth16Result<(SaplingProveOutput, [Scalar; N])> {
    if public.len() != N {
        return Err(Groth16Error::InputLength);
    }
    let bytes = ZcashProofBytes::encode(proof)?;
    let mut inputs =
        [Scalar::from_bytes_le(&[0u8; 32]).map_err(|_| Groth16Error::InvalidScalar)?; N];
    inputs.copy_from_slice(&public);
    Ok((
        SaplingProveOutput {
            proof: bytes,
            public_inputs: public,
        },
        inputs,
    ))
}
