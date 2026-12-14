//! Wire values used by the archived Step verification key.

use crate::kimchi::constants::{Fp, Fq};

/// Number of permutation commitments in a step verification key.
pub const STEP_PERMUTS: usize = 7;
/// Number of coefficient commitments in a step verification key.
pub const STEP_COEFFICIENTS: usize = 15;
/// Number of base-gate selector commitments in a step verification key.
pub const STEP_SELECTORS: usize = 6;

/// The step verification key in its `KSVK` wire form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepVkWire {
    /// Base-gate selector commitments.
    pub selectors: [[Fq; 2]; STEP_SELECTORS],
    /// Gate coefficient commitments.
    pub coefficients: [[Fq; 2]; STEP_COEFFICIENTS],
    /// Permutation commitments.
    pub sigma: [[Fq; 2]; STEP_PERMUTS],
    /// Permutation separators.
    pub shifts: [Fp; STEP_PERMUTS],
    /// Circuit domain size.
    pub domain_size: u32,
    /// Maximum polynomial size.
    pub max_poly_size: u32,
    /// Zero-knowledge rows.
    pub zk_rows: u8,
    /// Number of public inputs.
    pub public: u8,
    /// Number of previous-proof challenges.
    pub prev_challenges: u8,
}
