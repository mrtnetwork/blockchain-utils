//! Pedersen hash R1CS gadget (Edwards form, matching native digit algebra).
//!
//! Each 3-bit window `(a,b,c)` contributes
//! `(-1)^c · (1+a+2b) · 2^{4k} · G_seg` via a 4-point lookup + conditional
//! negation, then Edwards accumulation — same value as
//! the Sapling Pedersen hash.

use bu_curves::curve::bls::Scalar;
use bu_curves::curve::jubjub::JubJubPoint;
use crate::hash::pedersen::Personalization;
use crate::sapling::boolean::Boolean;
use crate::sapling::cs::{lc_var, Cs, Lc};
use crate::sapling::edwards::EdwardsPoint;
use crate::sapling::num::AllocatedNum;
use alloc::vec::Vec;

/// Chunk/segment counts now live with the shared builder
/// ([`crate::hash::pedersen`]); kept out of this module to avoid a second
/// source of truth.
/// One segment: 63 windows × 4 Edwards points (1G…4G at that 2^{4k} scale).
type SegmentWindows = Vec<[JubJubPoint; 4]>;

/// One chunk's 4 Montgomery constants: (x_m, y_m) Scalars per point.
pub type MontWindow = [(Scalar, Scalar); 4];
/// 6 segments × 63 chunks of precomputed Montgomery lookup constants.
pub type MontSegments = Vec<Vec<MontWindow>>;

#[cfg(feature = "std")]
fn pedersen_windows_cached() -> MontSegments {
    use std::sync::OnceLock;
    static CACHE: OnceLock<MontSegments> = OnceLock::new();
    // Generator set is fixed (personalization enters as input prefix bits),
    // so one process-wide table serves all call sites — built once, sourced
    // from the generated constants (no regeneration).
    CACHE
        .get_or_init(|| build_mont_segments(&generate_pedersen_windows()))
        .clone()
}
#[cfg(not(feature = "std"))]
fn pedersen_windows_cached() -> MontSegments {
    build_mont_segments(&generate_pedersen_windows())
}

/// Precompute Montgomery (x, y) lookup constants for every window point.
///
/// Replaces per-chunk `affine_uv` + `edwards_to_mont_vals` (12 inversions per
/// 3-bit chunk on the hot path) with a single batch inversion for all 1512
/// points. Constraint output is unchanged (same constants, same enforces).
fn build_mont_segments(segs: &[SegmentWindows]) -> MontSegments {
    use bu_curves::curve::jubjub::JubJubPoint;
    // Flatten in segment/chunk/point order for one batch conversion.
    let mut flat: Vec<JubJubPoint> = Vec::new();
    for seg in segs {
        for window in seg.iter() {
            for p in window.iter() {
                flat.push(*p);
            }
        }
    }
    let affines = JubJubPoint::batch_to_affine(&flat);
    let mut it = affines.into_iter();
    let mut out: MontSegments = Vec::with_capacity(segs.len());
    for seg in segs {
        let mut mseg = Vec::with_capacity(seg.len());
        for _ in 0..seg.len() {
            let mut w: MontWindow = [(Scalar::zero(), Scalar::zero()); 4];
            for slot in w.iter_mut() {
                let (u, v) = it.next().expect("mont gen count");
                *slot = edwards_to_mont_vals(&jubjub_fe_to_scalar(&u), &jubjub_fe_to_scalar(&v));
            }
            mseg.push(w);
        }
        out.push(mseg);
    }
    out
}

/// JubJub Fe → BLS Scalar via BE bytes (same as lookup-time conversion).
fn jubjub_fe_to_scalar(u: &bu_curves::curve::jubjub::Fe) -> Scalar {
    let mut be = [0u8; 32];
    u.to_bytes_be(&mut be);
    Scalar::from_bytes_be(&be).unwrap_or_else(|_| Scalar::zero())
}

/// Window multiples come from the single `@generated` home
/// ([`crate::hash::pedersen_tables`], the same multiples the native table
/// fast path selects from); this function only keeps the local
/// `SegmentWindows` shape. Montgomery conversion + caching below are
/// unchanged.
fn generate_pedersen_windows() -> Vec<SegmentWindows> {
    use bu_curves::curve::jubjub::JubJubPoint;
    use crate::hash::pedersen_tables::PEDERSEN_SEG_TABLES;
    PEDERSEN_SEG_TABLES
        .iter()
        .map(|seg| {
            seg.iter()
                .map(|w| {
                    // w[j] = j-th point's [x, y, z, t] limb arrays.
                    [
                        JubJubPoint::from_extended_limbs(w[0][0], w[0][1], w[0][2], w[0][3]),
                        JubJubPoint::from_extended_limbs(w[1][0], w[1][1], w[1][2], w[1][3]),
                        JubJubPoint::from_extended_limbs(w[2][0], w[2][1], w[2][2], w[2][3]),
                        JubJubPoint::from_extended_limbs(w[3][0], w[3][1], w[3][2], w[3][3]),
                    ]
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Montgomery affine point (Jubjub): B=1 form `y² = x³ + A x² + x` with A = 40962.
#[derive(Clone, Debug)]
struct MontPoint {
    /// Linear combination for x (Bellman `Num`) — may not be a single variable.
    x_lc: Lc,
    x_val: Scalar,
    y: AllocatedNum,
}

fn jubjub_a() -> Scalar {
    Scalar::from_u64(40962)
}

fn jubjub_mont_scale() -> Scalar {
    // sqrt(4 / (a - d)) with a=-1 — from sapling-crypto / franklin-crypto Jubjub params
    let be: [u8; 32] = [
        0x27, 0x4d, 0xb2, 0x99, 0xd3, 0x41, 0xbd, 0x16, 0x00, 0x00, 0x00, 0x01, 0xa4, 0x5e, 0x7d,
        0x05, 0x4d, 0x24, 0x8a, 0xb6, 0x69, 0x8d, 0x7e, 0xa6, 0x6e, 0x23, 0xfe, 0x9c, 0xee, 0x05,
        0x67, 0x79,
    ];
    // Use decimal string form via bytes of known scale constant
    // scale = 17814886934372412843466061268024708274627479829237077604635722030778476050649
    let s = b"17814886934372412843466061268024708274627479829237077604635722030778476050649";
    // parse decimal into Scalar via big-endian limbs
    let mut acc = Scalar::zero();
    let ten = Scalar::from_u64(10);
    for &c in s {
        let d = (c - b'0') as u64;
        acc = acc.mul(&ten).add(&Scalar::from_u64(d));
    }
    let _ = be;
    acc
}

fn edwards_to_mont_vals(u: &Scalar, v: &Scalar) -> (Scalar, Scalar) {
    // sapling-crypto: u_m = (1+y)/(1-y), v_m = scale * u_m / x
    // with Edwards (x,y) = (u,v)
    let one = Scalar::one();
    let den = one.sub(v);
    let inv = den.invert().unwrap_or_else(|_| Scalar::zero());
    let x_m = one.add(v).mul(&inv);
    let y_m = if u.is_zero() {
        Scalar::zero()
    } else {
        let scale = jubjub_mont_scale();
        x_m.mul(&u.invert().unwrap_or_else(|_| Scalar::zero()))
            .mul(&scale)
    };
    (x_m, y_m)
}

fn mont_to_edwards_vals(x: &Scalar, y: &Scalar) -> (Scalar, Scalar) {
    // sapling-crypto: u = scale * x / y,  v = (x-1)/(x+1)
    let one = Scalar::one();
    let scale = jubjub_mont_scale();
    let u = if y.is_zero() {
        Scalar::zero()
    } else {
        scale
            .mul(x)
            .mul(&y.invert().unwrap_or_else(|_| Scalar::zero()))
    };
    let den = x.add(&one);
    let inv = den.invert().unwrap_or_else(|_| Scalar::zero());
    let v = x.sub(&one).mul(&inv);
    (u, v)
}

fn mont_add(cs: &mut Cs, p: &MontPoint, q: &MontPoint) -> MontPoint {
    // Incomplete Montgomery addition (3 constraints), matching sapling-crypto.
    // x coordinates may be LCs (Bellman Num).
    let a = jubjub_a();
    let dy_val = q.y.value.sub(&p.y.value);
    // dx as value only for witness
    let dx_val = q.x_val.sub(&p.x_val);
    let lambda_val = dy_val.mul(&dx_val.invert().unwrap_or_else(|_| Scalar::zero()));
    let lambda = AllocatedNum::alloc(cs, lambda_val);

    // sapling-crypto mont_add operand order:
    // 1: A=dx, B=λ, C=dy   (λ on B, not A)
    let mut dx_lc = q.x_lc.clone();
    for (v, c) in p.x_lc.terms.iter() {
        dx_lc.add(*v, c.clone().neg());
    }
    let mut dy_lc = lc_var(q.y.var, Scalar::one());
    dy_lc.add(p.y.var, Scalar::one().neg());
    cs.enforce_lc(dx_lc, lc_var(lambda.var, Scalar::one()), dy_lc);

    // 2: λ·λ = A + p.x + q.x + x3  (same both sides)
    let x3_val = lambda_val
        .mul(&lambda_val)
        .sub(&a)
        .sub(&p.x_val)
        .sub(&q.x_val);
    let x3 = AllocatedNum::alloc(cs, x3_val);
    let mut rhs = Lc::new();
    rhs.add(cs.one(), a);
    for (v, c) in p.x_lc.terms.iter() {
        rhs.add(*v, *c);
    }
    for (v, c) in q.x_lc.terms.iter() {
        rhs.add(*v, *c);
    }
    rhs.add(x3.var, Scalar::one());
    cs.enforce_lc(
        lc_var(lambda.var, Scalar::one()),
        lc_var(lambda.var, Scalar::one()),
        rhs,
    );

    // 3: A=(p.x - x3), B=λ, C=y3+p.y  (λ on B)
    let y3_val = lambda_val.mul(&p.x_val.sub(&x3_val)).sub(&p.y.value);
    let y3 = AllocatedNum::alloc(cs, y3_val);
    let mut xdiff = p.x_lc.clone();
    xdiff.add(x3.var, Scalar::one().neg());
    let mut yrhs = lc_var(y3.var, Scalar::one());
    yrhs.add(p.y.var, Scalar::one());
    cs.enforce_lc(xdiff, lc_var(lambda.var, Scalar::one()), yrhs);

    MontPoint {
        x_lc: lc_var(x3.var, Scalar::one()),
        x_val: x3_val,
        y: y3,
    }
}

/// 3-bit window → Montgomery point among ±{1,2,3,4}·G.
/// Cost: **3 constraints** (1 AND + x-enforce + y-enforce), same as `lookup3_xy`.
fn lookup8_mont(
    cs: &mut Cs,
    a: &Boolean,
    b: &Boolean,
    c: &Boolean,
    consts: &MontWindow,
) -> MontPoint {
    // Precomputed Montgomery (x, y) constants — no per-chunk inversions.
    // (Previously converted the 4 JubJubPoints here: 4 affine_uv + 8
    // edwards_to_mont inversions per chunk on the hot path.)
    let mut xm = [Scalar::zero(); 4];
    let mut ym = [Scalar::zero(); 4];
    for i in 0..4 {
        xm[i] = consts[i].0;
        ym[i] = consts[i].1;
    }
    let mut idx = 0usize;
    if a.value {
        idx += 1;
    }
    if b.value {
        idx += 2;
    }
    let x_val = xm[idx];
    let mut y_val = ym[idx];
    if c.value {
        y_val = y_val.neg();
    }

    // Bellman order: allocate y FIRST, then precomp AND (var index dens-set).
    let y = AllocatedNum::alloc(cs, y_val);

    let synth4 = |constants: &[Scalar; 4]| -> [Scalar; 4] {
        let mut assignment = [Scalar::zero(); 4];
        for i in 0..4 {
            let cur = assignment[i].neg().add(&constants[i]);
            assignment[i] = cur;
            for (j, slot) in assignment.iter_mut().enumerate().skip(i + 1) {
                if (j & i) == i {
                    *slot = slot.add(&cur);
                }
            }
        }
        assignment
    };
    let cx = synth4(&xm);
    let cy = synth4(&ym);

    // Keep polarity; Constant(false)=Not(ONE) stays free (Bellman).
    let precomp = Boolean::and(cs, a, b);

    let mut x_lc = Lc::new();
    x_lc.add(cs.one(), cx[0]);
    a.add_to_lc(&mut x_lc, cs.one(), cx[1]);
    b.add_to_lc(&mut x_lc, cs.one(), cx[2]);
    precomp.add_to_lc(&mut x_lc, cs.one(), cx[3]);
    let mut y_lc = Lc::new();
    y_lc.add(cs.one(), cy[0]);
    a.add_to_lc(&mut y_lc, cs.one(), cy[1]);
    b.add_to_lc(&mut y_lc, cs.one(), cy[2]);
    precomp.add_to_lc(&mut y_lc, cs.one(), cy[3]);
    // (2 * y_lc) * c = y_lc - y
    let mut y_lc2 = y_lc.clone();
    for (v, coeff) in y_lc.terms.iter() {
        y_lc2.add(*v, *coeff);
    }
    let mut rhs = y_lc.clone();
    rhs.add(y.var, Scalar::one().neg());
    // c may be inverted constant; build B-side LC with polarity
    let mut c_lc = Lc::new();
    c.add_to_lc(&mut c_lc, cs.one(), Scalar::one());
    cs.enforce_lc(y_lc2, c_lc, rhs);

    MontPoint { x_lc, x_val, y }
}

fn mont_to_edwards(cs: &mut Cs, p: &MontPoint) -> EdwardsPoint {
    let (u_val, v_val) = mont_to_edwards_vals(&p.x_val, &p.y.value);
    let u = AllocatedNum::alloc(cs, u_val);
    let v = AllocatedNum::alloc(cs, v_val);
    let scale = jubjub_mont_scale();
    // y * u = scale * x  (x may be LC)
    let mut rhs = p.x_lc.clone();
    for (_var, c) in rhs.terms.iter_mut() {
        *c = c.clone().mul(&scale);
    }
    // Actually scale * x means multiply each coeff
    let mut scaled = Lc::new();
    for (var, c) in p.x_lc.terms.iter() {
        scaled.add(*var, c.clone().mul(&scale));
    }
    cs.enforce_lc(
        lc_var(p.y.var, Scalar::one()),
        lc_var(u.var, Scalar::one()),
        scaled,
    );
    // (x+1)*v = x-1
    let mut xp1 = p.x_lc.clone();
    xp1.add(cs.one(), Scalar::one());
    let mut xm1 = p.x_lc.clone();
    xm1.add(cs.one(), Scalar::one().neg());
    cs.enforce_lc(xp1, lc_var(v.var, Scalar::one()), xm1);
    EdwardsPoint { u, v }
}

fn next_bit(bits: &[Boolean], i: &mut usize, cs: &mut Cs) -> Boolean {
    if *i < bits.len() {
        let b = bits[*i].clone();
        *i += 1;
        b
    } else {
        Boolean::constant(cs, false)
    }
}

/// Circuit Pedersen hash: `personalization ‖ msg` → Edwards point.
pub fn pedersen_hash_cs(
    cs: &mut Cs,
    personal: Personalization,
    msg_bits: &[Boolean],
) -> EdwardsPoint {
    // Match sapling-crypto `circuit::pedersen_hash::pedersen_hash`:
    // per-segment Montgomery accumulation → into_edwards → Edwards segment sum.
    let segments = pedersen_windows_cached();

    let mut all: Vec<Boolean> = personal
        .bits()
        .iter()
        .map(|&b| Boolean::constant(cs, b))
        .collect();
    all.extend_from_slice(msg_bits);

    let mut bit_i = 0usize;
    let mut edwards_result: Option<EdwardsPoint> = None;

    for seg in &segments {
        if bit_i >= all.len() {
            break;
        }
        let mut segment_result: Option<MontPoint> = None;
        for window in seg.iter() {
            if bit_i >= all.len() {
                break;
            }
            let a = next_bit(&all, &mut bit_i, cs);
            let b = next_bit(&all, &mut bit_i, cs);
            let c = next_bit(&all, &mut bit_i, cs);
            // lookup3_xy_with_conditional_negation style (currently 3-constraint lookup8)
            let signed = lookup8_mont(cs, &a, &b, &c, window);
            segment_result = Some(match segment_result {
                None => signed,
                // sapling-crypto: tmp.add(segment_result) → self=new, other=acc
                Some(acc) => mont_add(cs, &signed, &acc),
            });
        }
        let Some(seg_mont) = segment_result else {
            break;
        };
        // Convert segment to Edwards (2 constraints) — sapling-crypto into_edwards
        let seg_ed = mont_to_edwards(cs, &seg_mont);
        edwards_result = Some(match edwards_result {
            None => seg_ed,
            // sapling-crypto: segment_result.add(edwards_result)
            // → self=new segment, other=accumulator (A/B dens orientation)
            Some(acc) => EdwardsPoint::add(cs, &seg_ed, &acc),
        });
    }

    edwards_result.unwrap_or_else(|| EdwardsPoint::identity(cs))
}
