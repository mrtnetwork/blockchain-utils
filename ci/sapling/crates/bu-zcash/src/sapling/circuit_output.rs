//! Sapling Output circuit synthesis (`SaplingOutputCircuit`).
//!
//! Public inputs (5 Fr): `cv.u, cv.v, epk.u, epk.v, cm.u`.

use bu_curves::curve::bls::Scalar;
use bu_curves::curve::jubjub::JubJubPoint;
use bu_curves::curve::traits::CurvePoint;
use bu_groth16::groth16::R1csBls;
use crate::sapling::boolean::{fr_to_bits, u64_to_bits, Boolean};
use crate::sapling::constants::{
    value_commitment_randomness_generator, value_commitment_value_generator,
};
use crate::sapling::cs::Cs;
use crate::sapling::edwards::{fixed_base_mul, EdwardsPoint};
use crate::sapling::spend::OutputWitness;
use alloc::vec::Vec;

fn parse_point(b: &[u8; 32]) -> JubJubPoint {
    JubJubPoint::from_bytes(b).unwrap_or_else(|_| JubJubPoint::identity())
}

/// Synthesize Sapling Output R1CS for witness `w`.
///
/// Stages (reference order):
/// 1. `cv` fixed-base value commitment → public
/// 2. `g_d` witness + not-small-order; `epk = [esk]·g_d` → public
/// 3. `pk_d` representation into note contents
/// 4. note commitment + `[rcm]`; expose **cm.u** only
pub fn synthesize_output(w: &OutputWitness) -> (R1csBls, Vec<Scalar>) {
    let mut cs = Cs::new();

    // --- sapling-crypto Output::synthesize order (exact for ceremony LC identity) ---
    // 1. value commitment → cv public + value_bits for note
    let value_bits = u64_to_bits(&mut cs, w.value);
    let value_p = fixed_base_mul(&mut cs, &value_commitment_value_generator(), &value_bits);
    let rcv_bits = fr_to_bits(&mut cs, &w.rcv, 252);
    let rcv_p = fixed_base_mul(&mut cs, &value_commitment_randomness_generator(), &rcv_bits);
    let cv = EdwardsPoint::add(&mut cs, &value_p, &rcv_p);
    cv.inputize(&mut cs);

    let mut note_contents = value_bits;
    while note_contents.len() < 64 {
        note_contents.push(Boolean::constant(&mut cs, false));
    }
    note_contents.truncate(64);

    // 2. g_d witness → not-small-order → g_d.repr into note → esk → epk → inputize epk
    let g_d_pt = parse_point(&w.g_d);
    let g_d = EdwardsPoint::witness(&mut cs, &g_d_pt);
    g_d.assert_not_small_order(&mut cs);
    note_contents.extend(g_d.repr(&mut cs));

    let esk_bits = fr_to_bits(&mut cs, &w.esk, 252);
    let epk = EdwardsPoint::mul_bits(&mut cs, &g_d, &esk_bits);
    epk.inputize(&mut cs);

    // 3. pk_d: v LE 255 bits + u sign (no on-curve)
    {
        let pk_d_pt = parse_point(&w.pk_d);
        let (ule, vle) = pk_d_pt
            .affine_uv_le_bytes()
            .unwrap_or(([0u8; 32], [0u8; 32]));
        note_contents.extend(fr_to_bits(&mut cs, &vle, 255));
        let u_odd = (ule[0] & 1) == 1;
        note_contents.push(Boolean::alloc(&mut cs, u_odd));
    }
    assert_eq!(note_contents.len(), 64 + 256 + 256);

    // 4. note commitment: sapling-crypto order = pedersen_hash(contents) FIRST,
    //    THEN rcm bits → fixed_base → add → cm.u public.
    //    (Allocating rcm before the hash shifts dens-set and breaks ceremony.)
    let cm_base = crate::sapling::pedersen_circuit::pedersen_hash_cs(
        &mut cs,
        crate::hash::pedersen::Personalization::NoteCommitment,
        &note_contents,
    );
    let rcm_bits = fr_to_bits(&mut cs, &w.rcm, 252);
    let rcm_p = crate::sapling::edwards::fixed_base_mul(
        &mut cs,
        &crate::sapling::constants::note_commitment_randomness_generator(),
        &rcm_bits,
    );
    let cm = EdwardsPoint::add(&mut cs, &cm_base, &rcm_p);
    cm.u.inputize(&mut cs);

    cs.into_r1cs()
}
