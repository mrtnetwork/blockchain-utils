//! Sapling Spend Merkle authentication path.

use bu_curves::curve::bls::Scalar;
use crate::hash::pedersen::Personalization;
use crate::sapling::boolean::Boolean;
use crate::sapling::cs::Cs;
use crate::sapling::num::{scalar_from_fe_le, AllocatedNum};
use crate::sapling::pedersen_circuit::pedersen_hash_cs;
use alloc::vec::Vec;

fn sibling_le_to_scalar(le: &[u8; 32]) -> Scalar {
    scalar_from_fe_le(le)
}

/// One Merkle layer: returns updated `cur` (u-coordinate as Fr).
pub fn merkle_layer_cs(
    cs: &mut Cs,
    cur: &AllocatedNum,
    sibling_le: &[u8; 32],
    is_right: bool,
    layer: u8,
) -> (AllocatedNum, Boolean) {
    let is_right_b = Boolean::alloc(cs, is_right);
    let sibling = AllocatedNum::alloc(cs, sibling_le_to_scalar(sibling_le));
    let (ul, ur) = AllocatedNum::conditional_reverse(cs, cur, &sibling, &is_right_b);

    // 255-bit LE unpack with pack-equality (soundness: bits must equal Fr)
    // Non-strict bits (sapling-crypto): collision-resistant so congruency is ok.
    let ul_bits = ul.to_bits_le(cs, 255);
    let ur_bits = ur.to_bits_le(cs, 255);
    let mut preimage = Vec::with_capacity(510);
    preimage.extend(ul_bits);
    preimage.extend(ur_bits);

    let h = pedersen_hash_cs(cs, Personalization::MerkleTree { layer }, &preimage);
    // cur ← h.u
    (h.u, is_right_b)
}

/// Full path starting from an already-allocated field element (`cm.u`).
///
/// Returns `(anchor_u, position_bits)`.
pub fn merkle_path_from_u_cs(
    cs: &mut Cs,
    cm_u: &AllocatedNum,
    auth_path: &[([u8; 32], bool)],
) -> (AllocatedNum, Vec<Boolean>) {
    let mut cur = cm_u.clone();
    let mut position_bits = Vec::with_capacity(auth_path.len());
    for (layer, (sib, is_right)) in auth_path.iter().enumerate() {
        let (next, bit) = merkle_layer_cs(cs, &cur, sib, *is_right, layer as u8);
        position_bits.push(bit);
        cur = next;
    }
    (cur, position_bits)
}
