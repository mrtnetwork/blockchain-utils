//! Native Sapling Spend constraint synthesis.

use bu_curves::curve::bls::Scalar;
use bu_curves::curve::jubjub::JubJubPoint;
use bu_curves::curve::traits::CurvePoint;
use bu_groth16::groth16::R1csBls;
use crate::sapling::blake2s_circuit::{blake2s_zcash_ivk, blake2s_zcash_nf};
use crate::sapling::boolean::{fr_to_bits, u64_to_bits, Boolean};
use crate::sapling::constants::{
    nullifier_position_generator, proof_generation_key_generator, spending_key_generator,
    value_commitment_randomness_generator, value_commitment_value_generator,
};
use crate::sapling::cs::Cs;
use crate::sapling::edwards::{fixed_base_mul, EdwardsPoint};
use crate::sapling::merkle_circuit::merkle_path_from_u_cs;
use crate::sapling::native::position_bits_from_path;
use crate::sapling::num::AllocatedNum;
use crate::sapling::spend::SpendWitness;
use alloc::vec::Vec;

fn parse_point(b: &[u8; 32]) -> JubJubPoint {
    JubJubPoint::from_bytes(b).unwrap_or_else(|_| JubJubPoint::identity())
}

fn multipack_inputize_bits(cs: &mut Cs, bits: &[Boolean]) {
    // Bellman multipack::pack_into_inputs: each public Fr is Σ bit·2^i
    // with a single equality constraint (no private intermediate).
    // Bits may carry free NOT polarity — always use add_to_lc.
    use crate::sapling::cs::{lc_one, lc_var, Lc};
    const CAP: usize = 254; // bls12-381 Scalar::CAPACITY
    let mut i = 0;
    while i < bits.len() {
        let end = core::cmp::min(i + CAP, bits.len());
        let mut acc = Scalar::zero();
        let mut coeff = Scalar::one();
        let mut lc = Lc::new();
        for b in &bits[i..end] {
            if b.value {
                acc = acc.add(&coeff);
            }
            b.add_to_lc(&mut lc, cs.one(), coeff);
            coeff = coeff.add(&coeff);
        }
        let input = cs.alloc_input(|| acc);
        cs.enforce_lc(lc, lc_one(), lc_var(input, Scalar::one()));
        i = end;
    }
}

/// Full constrained Spend for a **short** Merkle path (`auth_path[..depth]`).
///
/// Stages:
/// 1. cv, rk, nk (fixed-base)
/// 2. ivk = BLAKE2s(Zcashivk, ak‖nk)[0..255]
/// 3. pk_d = [ivk]·g_d (variable-base)
/// 4. note commitment (Pedersen + rcm)
/// 5. Merkle path → anchor
/// 6. rho, nf = BLAKE2s(Zcash_nf, nk‖rho); multipack
pub fn synthesize_spend_depth(w: &SpendWitness, depth: usize) -> (R1csBls, Vec<Scalar>) {
    // Match sapling-crypto Spend::synthesize constraint / input order.
    let mut cs = Cs::new();
    let depth = depth.min(w.auth_path.len());

    // 1. ak witness + not small order
    let ak_pt = parse_point(&w.ak);
    let ak = EdwardsPoint::witness(&mut cs, &ak_pt);
    ak.assert_not_small_order(&mut cs);

    // 2. rk = ak + [ar]G → inputize FIRST (public 0,1)
    let ar_bits = fr_to_bits(&mut cs, &w.ar, 252);
    let ar_p = fixed_base_mul(&mut cs, &spending_key_generator(), &ar_bits);
    let rk = EdwardsPoint::add(&mut cs, &ak, &ar_p);
    rk.inputize(&mut cs);

    // 3. nk = [nsk] PGK
    let nsk_bits = fr_to_bits(&mut cs, &w.nsk, 252);
    let nk = fixed_base_mul(&mut cs, &proof_generation_key_generator(), &nsk_bits);

    // 4. ivk preimage = ak.repr ‖ nk.repr; nf preimage starts with nk.repr
    let mut ivk_pre = ak.repr(&mut cs);
    let repr_nk = nk.repr(&mut cs);
    ivk_pre.extend(repr_nk.iter().cloned());
    let mut nf_pre = repr_nk;
    assert_eq!(ivk_pre.len(), 512);
    assert_eq!(nf_pre.len(), 256);

    // 5. ivk = BLAKE2s; truncate to Fr capacity (251)
    let ivk_bits_full = blake2s_zcash_ivk(&mut cs, &ivk_pre);
    // Keep free NOT polarity; conditionally_select / mul_bits handle inverted bits.
    let ivk_bits: Vec<Boolean> = ivk_bits_full.into_iter().take(251).collect();

    // 6. g_d + not small order; pk_d = [ivk] g_d
    let g_d_pt = parse_point(&w.g_d);
    let g_d = EdwardsPoint::witness(&mut cs, &g_d_pt);
    g_d.assert_not_small_order(&mut cs);
    let pk_d = EdwardsPoint::mul_bits(&mut cs, &g_d, &ivk_bits);

    // 7. value commitment (cv) exposed here — public 2,3; returns value_bits for note
    let value_bits = u64_to_bits(&mut cs, w.value);
    let value_p = fixed_base_mul(&mut cs, &value_commitment_value_generator(), &value_bits);
    let rcv_bits = fr_to_bits(&mut cs, &w.rcv, 252);
    let rcv_p = fixed_base_mul(&mut cs, &value_commitment_randomness_generator(), &rcv_bits);
    let cv = EdwardsPoint::add(&mut cs, &value_p, &rcv_p);
    cv.inputize(&mut cs);

    // value as Num for conditional anchor: Σ value_bits * 2^i
    // (we use bitness-enforced bits; linear combo without extra constraints)
    // 8. note contents = value ‖ g_d.repr ‖ pk_d.repr
    let mut note_contents = value_bits.clone();
    // Pad with structural constant false (0 constraints) — not Boolean::alloc.
    while note_contents.len() < 64 {
        note_contents.push(Boolean::constant(&mut cs, false));
    }
    note_contents.truncate(64);
    note_contents.extend(g_d.repr(&mut cs));
    note_contents.extend(pk_d.repr(&mut cs));
    assert_eq!(note_contents.len(), 64 + 256 + 256);

    // 9. cm = NoteCommit + [rcm]
    // sapling-crypto order: pedersen_hash(contents) FIRST, then rcm bits → fixed_base → add
    // (allocating rcm before the hash shifts dens-set / breaks ceremony)
    let cm_base = crate::sapling::pedersen_circuit::pedersen_hash_cs(
        &mut cs,
        crate::hash::pedersen::Personalization::NoteCommitment,
        &note_contents,
    );
    let rcm_bits = fr_to_bits(&mut cs, &w.rcm, 252);
    let rcm_p = fixed_base_mul(
        &mut cs,
        &crate::sapling::constants::note_commitment_randomness_generator(),
        &rcm_bits,
    );
    let cm = EdwardsPoint::add(&mut cs, &cm_base, &rcm_p);

    // 10. Merkle path (non-strict bits, matching sapling-crypto)
    let path = &w.auth_path[..depth];
    let (anchor_u, position_bits) = merkle_path_from_u_cs(&mut cs, &cm.u, path);

    // 11. Conditional anchor (sapling-crypto): (cur - rt) * value = 0; inputize rt.
    // Witness rt from circuit-recomputed cur so assignment is consistent when value ≠ 0.
    {
        use bu_curves::curve::bls::Scalar;
        use crate::sapling::cs::{lc_var, Lc};
        let rt = AllocatedNum::alloc(&mut cs, anchor_u.value);
        let mut value_lc = Lc::new();
        let mut coeff = Scalar::one();
        for bit in &value_bits {
            bit.add_to_lc(&mut value_lc, cs.one(), coeff);
            coeff = coeff.add(&coeff);
        }
        let mut diff = lc_var(anchor_u.var, Scalar::one());
        diff.add(rt.var, Scalar::one().neg());
        cs.enforce_lc(diff, value_lc, Lc::new());
        rt.inputize(&mut cs);
    }

    // 12. rho = cm + [position] J
    let pos_p = fixed_base_mul(&mut cs, &nullifier_position_generator(), &position_bits);
    let rho = EdwardsPoint::add(&mut cs, &cm, &pos_p);

    // 13. nf = BLAKE2s(nk ‖ rho); pack into inputs
    nf_pre.extend(rho.repr(&mut cs));
    assert_eq!(nf_pre.len(), 512);
    let nf_bits = blake2s_zcash_nf(&mut cs, &nf_pre);
    multipack_inputize_bits(&mut cs, &nf_bits);

    let _ = position_bits_from_path;
    cs.into_r1cs()
}
