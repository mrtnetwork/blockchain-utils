//! Step verification index digest and field ordering.

use alloc::vec::Vec;
use crate::kimchi::constants::Fq;
use crate::mina_poseidon::{self, Sponge};

const STEP_VK_SIGMA: usize = crate::pickles::vk::STEP_PERMUTS;
const STEP_VK_COEFFS: usize = crate::pickles::vk::STEP_COEFFICIENTS;

/// Number of IPA rounds in the step (Tick) proof.
pub const STEP_ROUNDS: usize = 16;

/// Number of step-index commitments absorbed by `index_to_field_elements`
/// (7 sigma + 15 coefficients + 6 base selectors).
pub const STEP_INDEX_COMMITMENTS: usize = STEP_VK_SIGMA + STEP_VK_COEFFS + 6;
/// Number of step-index field elements absorbed (`2` per commitment).
pub const STEP_INDEX_FIELD_ELEMENTS: usize = STEP_INDEX_COMMITMENTS * 2;

/// The full step-index field elements in the exact `index_to_field_elements`
/// absorption order: `sigma[0..7]`, `coefficients[0..15]`, then the six base
/// selectors `[generic, psm, complete_add, mul, emul, endomul_scalar]`, each as
/// `(x, y)`.
///
/// This is the absorption order of `Types.index_to_field_elements`
/// (`side_loaded_verification_key.ml` / `wrap_verifier.ml`) restricted to the
/// non-optional base commitments of the M4c step index.
pub fn step_index_to_field_elements(vk: &crate::pickles::vk::StepVkWire) -> Vec<Fq> {
    let mut out = Vec::with_capacity(STEP_INDEX_FIELD_ELEMENTS);
    for point in vk.sigma.iter().chain(vk.coefficients.iter()).chain(vk.selectors.iter()) {
        out.push(point[0]);
        out.push(point[1]);
    }
    out
}

/// The `index_digest` the wrap step verifier absorbs first: a fresh Fq sponge
/// over the full step-index field elements ([`step_index_to_field_elements`]),
/// squeezed once.
///
/// Mirrors `wrap_verifier.ml`:
/// ```text
/// let index_sponge = Sponge.create sponge_params in
/// List.iter (index_to_field_elements ~g:... m) ~f:(fun x -> absorb index_sponge x);
/// Sponge.squeeze_field index_sponge
/// ```
pub fn step_index_digest(vk: &crate::pickles::vk::StepVkWire) -> Fq {
    let params = mina_poseidon::Fq::new();
    let mut sponge = Sponge::<Fq>::new(&params);
    sponge.absorb_slice(&step_index_to_field_elements(vk));
    sponge.squeeze()
}
