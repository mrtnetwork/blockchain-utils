//! Sapling Output witness and ordered public fields.

use bu_curves::curve::bls::Scalar;
use alloc::vec;
use alloc::vec::Vec;

/// Sapling Output statement public values (5 Fr after packing).
///
/// Order matches the reference implementation.synthesize`:
/// `cv.u, cv.v, epk.u, epk.v, cm.u`.
#[derive(Clone, Debug)]
pub struct OutputPublicInputs {
    pub cv_u: [u8; 32],
    pub cv_v: [u8; 32],
    pub epk_u: [u8; 32],
    pub epk_v: [u8; 32],
    /// Note commitment u-coordinate only.
    pub cm_u: [u8; 32],
}

/// Number of Fr public inputs for Sapling Output.
pub const OUTPUT_NUM_PUBLIC: usize = 5;

#[cfg(feature = "published-sapling-loader")]
pub const SPEND_NUM_PUBLIC: usize = 7;

/// Private witness for Output — mirrors the reference implementation
#[derive(Clone, Debug)]
pub struct OutputWitness {
    pub value: u64,
    pub rcv: [u8; 32],
    pub g_d: [u8; 32],
    pub pk_d: [u8; 32],
    pub rcm: [u8; 32],
    pub esk: [u8; 32],
}

fn fr_from_le32(bytes: &[u8; 32]) -> Scalar {
    let mut be = *bytes;
    be.reverse();
    Scalar::from_bytes_be(&be).unwrap_or_else(|_| Scalar::zero())
}

/// Pack Output public inputs: `cv_u, cv_v, epk_u, epk_v, cm_u`.
pub fn pack_output_public_inputs(pi: &OutputPublicInputs) -> Vec<Scalar> {
    vec![
        fr_from_le32(&pi.cv_u),
        fr_from_le32(&pi.cv_v),
        fr_from_le32(&pi.epk_u),
        fr_from_le32(&pi.epk_v),
        fr_from_le32(&pi.cm_u),
    ]
}

/// Private witness for Spend — fields mirror `SaplingSpendCircuit`.
#[derive(Clone, Debug)]
pub struct SpendWitness {
    /// Note value (≤ 2^64).
    pub value: u64,
    /// Value-commitment randomness `rcv` (LE 32 Fr).
    pub rcv: [u8; 32],
    /// Spend authorizing key point `ak` compressed (32).
    pub ak: [u8; 32],
    /// Nullifier spending key scalar `nsk` (LE 32).
    pub nsk: [u8; 32],
    /// Payment address: diversifier → `g_d` compressed (32).
    pub g_d: [u8; 32],
    /// Payment address: `pk_d` compressed (32).
    pub pk_d: [u8; 32],
    /// Note commitment trapdoor `rcm` (LE 32).
    pub rcm: [u8; 32],
    /// Re-randomization `ar` for `rk = ak + [ar]G_spend` (LE 32).
    pub ar: [u8; 32],
    /// Merkle authentication path: 32 × (sibling Fq LE32, is_right).
    pub auth_path: [([u8; 32], bool); 32],
    /// Merkle root / anchor (also public).
    pub anchor: [u8; 32],
}
