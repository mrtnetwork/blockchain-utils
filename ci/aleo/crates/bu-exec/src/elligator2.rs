//! Circuit `Elligator2::encode` gadget, mirroring
//! snarkvm-circuit-algorithms 4.12.0 `elligator2/encode.rs`
//! operation-for-operation over [`Builder`] primitives:
//!
//! - `E::assert_neq` is the *environment* gadget (snarkVM
//!   `Environment::assert_neq`): witness the inverse multiplier
//!   (constant iff both sides are constant, constant zero when the
//!   difference is zero) and enforce `(a - b) * multiplier == 1`.
//!   That is 1 private / 1 constraint for variable inputs, not the
//!   field `is_not_equal` gadget (2/2) plus an assert (1) — only the
//!   environment form reproduces snarkVM's published encode counts
//!   (875 privates / 880 constraints for a private input, see the
//!   tests).
//! - Field division (`/`) is the checked `Div` gadget:
//!   `self * other.inverse()` (inverse witness + one enforcement,
//!   then a multiplication) — not `div_unchecked`.
//! - `E::assert_eq(a, b)` is `enforce(a, 1, b)` ([`Builder::enforce_equal`]);
//!   `E::assert(b)` is `enforce(b, 1, 1)`.
//! - The Legendre exponentiation `pow((r - 1) / 2)` is the
//!   constant-exponent `Field::pow` loop: square first, then
//!   multiply when the exponent bit is set, over the 253 BE bits.
//! - The square root is a value-level witness (even root, zero on
//!   non-residues); evenness is asserted through the unique
//!   253-bit decomposition of the witness (LSB is the last BE bit).
//!
//! Variable-input costs (private input): 875 privates / 880
//! constraints; constant inputs fold to zero.

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::{edwards_bls12::EdwardsBls12Point, CurvePoint};
use bu_varuna::hash::AleoPoseidon;

use crate::bhp_circuit::{inverse_field, witness_field, MONTGOMERY_A, MONTGOMERY_B};
use crate::builder::{le_bits_of_fr, Builder, CField, ExecError};
use crate::values::CGroup;

/// Environment `assert_neq`: enforce `(a - b) * multiplier == 1`
/// with a witnessed inverse multiplier (constant iff both inputs
/// are constant; a constant zero multiplier when `a == b`, leaving
/// the enforcement unsatisfied). Variable inputs: 1p/1c.
fn assert_neq(b: &mut Builder, a: &CField, c: &CField) -> Result<(), ExecError> {
    let constant = a.is_constant() && c.is_constant();
    let delta = a.sub(c);
    let multiplier = match delta.value().invert() {
        Ok(inverse) => witness_field(b, inverse, constant),
        Err(_) => b.constant(Fr::zero()),
    };
    let one = b.one();
    b.enforce(&delta, &multiplier, &one)
}

/// Checked field division mirroring snarkVM `Div`:
/// `numer * denom.inverse()`. A constant zero denominator errors
/// (snarkVM halts); a constant denominator folds free; a constant
/// numerator pays only the inverse gadget (1p/1c); variable over
/// variable pays inverse plus multiplication (2p/2c).
fn field_div(b: &mut Builder, numer: &CField, denom: &CField) -> Result<CField, ExecError> {
    if denom.is_constant() && denom.value().is_zero() {
        return Err(ExecError::ConstraintUnsatisfied);
    }
    let inverse = inverse_field(b, denom)?;
    b.mul(numer, &inverse)
}

/// Constant-exponent power mirroring snarkVM `Field::pow` with a
/// constant exponent: for each of the 253 BE exponent bits, square
/// the output, then multiply by `base` when the bit is set.
fn pow_const(b: &mut Builder, base: &CField, exponent: &Fr) -> Result<CField, ExecError> {
    let bits_le = le_bits_of_fr(exponent);
    let mut output = b.one();
    for i in (0..253).rev() {
        output = b.square(&output)?;
        if bits_le[i] {
            output = b.mul(&output, base)?;
        }
    }
    Ok(output)
}

// Tonelli-Shanks constants for `Fr` (r - 1 = Q * 2^47).

const TS_S: u32 = 47;
const TS_EXP_HALF: [u64; 4] = [
    0x8508c00000000000,
    0xacd53b7f68000000,
    0x305a268f2e1bd800,
    0x955b2af4d1652ab,
];
const TS_EXP_Q: [u64; 4] = [
    0xedfda00000021423,
    0x9a3cb86f6002b354,
    0xcabd34594aacc168,
    0x0000000000002556,
];
const TS_EXP_Q1H: [u64; 4] = [
    0x76fed00000010a12,
    0x4d1e5c37b00159aa,
    0x655e9a2ca55660b4,
    0x00000000000012ab,
];
const TS_C0_BE: [u8; 32] = [
    0x0f, 0x4f, 0x58, 0xd6, 0xb3, 0x38, 0xdb, 0x36, 0x48, 0x0b, 0x0d, 0xa0, 0x8d, 0x4f, 0xf3, 0x9b,
    0xe5, 0xc1, 0xf1, 0xb8, 0x40, 0x59, 0xd4, 0xcd, 0x72, 0x68, 0x69, 0xaa, 0xa6, 0x23, 0x87, 0x5c,
];

/// Fixed-schedule Tonelli-Shanks. For nonzero squares, `t` starts
/// with order at most 2^(S-1). At level k, `c` has order 2^(k+1);
/// multiplying by `c²` conditionally lowers the order of `t` below
/// 2^k while preserving `root² = input * t`.
fn even_sqrt_fr(input: &Fr) -> (Fr, u8) {
    let one = Fr::one();
    let mut root = input.pow_le(&TS_EXP_Q1H);
    let mut t = input.pow_le(&TS_EXP_Q);
    let mut c = Fr::from_bytes_be(&TS_C0_BE).expect("canonical root of unity");

    for level in (1..TS_S).rev() {
        let mut probe = t;
        for _ in 1..level {
            probe = probe.square();
        }
        let update = probe.ct_eq(&one) ^ 1;
        root = Fr::ct_select(update, &root.mul(&c), &root);
        c = c.square();
        t = Fr::ct_select(update, &t.mul(&c), &t);
    }

    let valid = root.square().ct_eq(input);
    let mut bytes = [0; 32];
    root.to_bytes_le(&mut bytes);
    (Fr::ct_select(bytes[0] & 1, &root.neg(), &root), valid)
}

/// Even root witness, or zero when the input is a non-residue.
fn even_sqrt_value(input: &Fr) -> Fr {
    let (root, valid) = even_sqrt_fr(input);
    Fr::ct_select(valid, &root, &Fr::zero())
}

/// Value-level network hash to group. Elligator2 uses a fixed field-operation
/// schedule and reports degenerate encodings after computing the point.
pub(crate) fn hash_to_group_value<const RATE: usize>(
    inputs: &[Fr],
) -> Result<EdwardsBls12Point, ExecError> {
    if inputs.is_empty() {
        return Err(ExecError::InvalidLength);
    }
    let hashes = AleoPoseidon::<RATE>::network_hash_many(inputs, 2)
        .map_err(|_| ExecError::Unsupported)?;
    let h1 = elligator2_encode_value(&hashes[1]).ok_or(ExecError::InvalidLength)?;
    let h0 = elligator2_encode_value(&hashes[0]).ok_or(ExecError::InvalidLength)?;
    Ok(h1.add(&h0))
}

fn elligator2_encode_value(input: &Fr) -> Option<EdwardsBls12Point> {
    let zero = Fr::zero();
    let one = Fr::one();
    let b_inv = MONTGOMERY_B.invert_or_zero();
    let a_w = MONTGOMERY_A.mul(&b_inv);
    let b_w = b_inv.square();
    let curve_rhs = |x: &Fr| x.mul(&x.square().add(&a_w.mul(x)).add(&b_w));

    let denominator = one.add(&Fr::from_u64(3021).mul(&input.square()));
    let v = a_w.mul(&denominator.invert_or_zero()).neg();
    let rhs_v = curve_rhs(&v);
    let residue = rhs_v.pow_le(&TS_EXP_HALF).ct_eq(&one);
    let x_w = Fr::ct_select(residue, &v, &v.neg().sub(&a_w));
    let (root, square) = even_sqrt_fr(&curve_rhs(&x_w));
    let y_w = Fr::ct_select(residue, &root.neg(), &root);

    let u = x_w.mul(&MONTGOMERY_B);
    let v = y_w.mul(&MONTGOMERY_B);
    let u_plus_one = u.add(&one);
    let x = u.mul(&v.invert_or_zero());
    let y = u.sub(&one).mul(&u_plus_one.invert_or_zero());
    let point = EdwardsBls12Point::from_affine_coords(x, y).double().double();
    let degenerate = input.ct_eq(&zero)
        | denominator.ct_eq(&zero)
        | rhs_v.ct_eq(&zero)
        | x_w.ct_eq(&zero)
        | v.ct_eq(&zero)
        | u_plus_one.ct_eq(&zero);
    if (square & (degenerate ^ 1)) == 1 {
        Some(point)
    } else {
        None
    }
}

/// Circuit `Elligator2::encode`: map a field element to a subgroup
/// point, mirroring snarkvm-circuit-algorithms `elligator2/encode.rs`
/// exactly (see the module docs for the gadget shapes).
pub fn elligator2_encode(b: &mut Builder, input: &CField) -> Result<CGroup, ExecError> {
    // Ensure the input is nonzero.
    let zero = b.zero();
    assert_neq(b, input, &zero)?;

    let one = b.one();

    // Montgomery coefficients and derived Weierstrass coefficients
    // (all constants, so every operation here folds free).
    let montgomery_a = b.constant(MONTGOMERY_A);
    let montgomery_b = b.constant(MONTGOMERY_B);
    let montgomery_b_inverse = inverse_field(b, &montgomery_b)?;
    let montgomery_b2 = b.square(&montgomery_b)?;
    let montgomery_b3 = b.mul(&montgomery_b2, &montgomery_b)?;
    let edwards_d = b.constant(Fr::from_u64(3021));
    let a = b.mul(&montgomery_a, &montgomery_b_inverse)?;
    let half_fr = Fr::from_u64(2).invert().expect("2 is invertible in Fr");
    let a_half = b.mul(&a, &b.constant(half_fr))?;
    let bw = b.square(&montgomery_b_inverse)?;

    // (r - 1) / 2 as a constant field value.
    let modulus_minus_one_div_two = Fr::zero().sub(&Fr::one()).mul(&half_fr);

    // ur2 = D * input^2.
    let input_square = b.square(input)?;
    let ur2 = b.mul(&edwards_d, &input_square)?;
    let one_plus_ur2 = one.add(&ur2);

    // Verify A^2 * ur^2 != B * (1 + ur^2)^2 (left operand first).
    let a_square = b.square(&a)?;
    let lhs = b.mul(&a_square, &ur2)?;
    let one_plus_ur2_square = b.square(&one_plus_ur2)?;
    let rhs = b.mul(&bw, &one_plus_ur2_square)?;
    assert_neq(b, &lhs, &rhs)?;

    // v = -A / (1 + ur^2).
    let v = field_div(b, &a.neg(), &one_plus_ur2)?;

    // e = (v^3 + A v^2 + B v) ^ ((r - 1) / 2).
    let v2 = b.square(&v)?;
    let v3 = b.mul(&v2, &v)?;
    let a_v2 = b.mul(&a, &v2)?;
    let b_v = b.mul(&bw, &v)?;
    let legendre_base = v3.add(&a_v2).add(&b_v);
    let e = pow_const(b, &legendre_base, &modulus_minus_one_div_two)?;

    // x = e*v - (1 - e) * (A/2).
    let e_v = b.mul(&e, &v)?;
    let one_minus_e = one.sub(&e);
    let x_term = b.mul(&one_minus_e, &a_half)?;
    let x = e_v.sub(&x_term);

    // rhs = x^3 + A x^2 + B x.
    let x2 = b.square(&x)?;
    let x3 = b.mul(&x2, &x)?;
    let a_x2 = b.mul(&a, &x2)?;
    let b_x = b.mul(&bw, &x)?;
    let rhs_weierstrass = x3.add(&a_x2).add(&b_x);

    // Witness the even square root of rhs (constant iff rhs is).
    let sqrt_value = even_sqrt_value(&rhs_weierstrass.value());
    let rhs_square_root = witness_field(b, sqrt_value, rhs_weierstrass.is_constant());

    // Verify that the square root is even: the last BE bit (LSB,
    // index 0 in LE) must be false; `E::assert(!bit)` is
    // `enforce(!bit, 1, 1)`.
    let sqrt_bits_le = b.field_to_bits_le(&rhs_square_root)?;
    let not_lsb = sqrt_bits_le[0].not();
    b.enforce_equal(&not_lsb.to_field(), &one)?;

    // y = -e * sqrt.
    let y = b.mul(&e.neg(), &rhs_square_root)?;

    // Ensure v * e * x * y != 0 (left-associative products).
    let v_e = b.mul(&v, &e)?;
    let v_e_x = b.mul(&v_e, &x)?;
    let v_e_x_y = b.mul(&v_e_x, &y)?;
    assert_neq(b, &v_e_x_y, &b.zero())?;

    // Ensure (x, y) is on the Weierstrass curve: y^2 == rhs.
    let y2 = b.square(&y)?;
    b.enforce_equal(&y2, &rhs_weierstrass)?;

    // Convert to Montgomery: u = x*B, v_mont = y*B (constant scales).
    let u = b.mul(&x, &montgomery_b)?;
    let v_mont = b.mul(&y, &montgomery_b)?;

    // Ensure B * v_mont^2 == u^3 + A*u^2 + u in Montgomery form,
    // reusing the Weierstrass powers scaled by B^2 / B^3.
    let u2 = b.mul(&x2, &montgomery_b2)?;
    let u3 = b.mul(&x3, &montgomery_b3)?;
    let v2_mont = b.mul(&y2, &montgomery_b3)?;
    let montgomery_a_u2 = b.mul(&montgomery_a, &u2)?;
    let montgomery_rhs = u3.add(&montgomery_a_u2).add(&u);
    b.enforce_equal(&v2_mont, &montgomery_rhs)?;

    // Convert Montgomery (u, v) to Edwards: x = u/v, y = (u-1)/(u+1).
    let edwards_x = field_div(b, &u, &v_mont)?;
    let u_minus_one = u.sub(&one);
    let u_plus_one = u.add(&one);
    let edwards_y = field_div(b, &u_minus_one, &u_plus_one)?;

    let encoding = CGroup::from_xy_unchecked(edwards_x, edwards_y);
    CGroup::enforce_on_curve(b, &encoding)?;
    encoding.mul_by_cofactor(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_schedule_root_handles_squares_and_nonsquares() {
        let (zero, valid) = even_sqrt_fr(&Fr::zero());
        assert_eq!(valid, 1);
        assert!(zero.is_zero());

        let mut bytes = [0; 32];
        for n in [1, 2, 7, 42, 1_000, u64::MAX] {
            let square = Fr::from_u64(n).square();
            let (root, valid) = even_sqrt_fr(&square);
            assert_eq!(valid, 1);
            assert_eq!(root.square().ct_eq(&square), 1);
            root.to_bytes_le(&mut bytes);
            assert_eq!(bytes[0] & 1, 0);

            let nonsquare = Fr::from_u64(11).mul(&square);
            assert_eq!(even_sqrt_fr(&nonsquare).1, 0);
        }
    }

    const TVK_BE: &str = "0de72c2a6180d62f686dbd6ad7bd0d2d493e7312c67fc857e9c8b94d4366e45b";

    // Console-oracle expectations (snarkVM 4.12.0
    // `Elligator2::<MainnetV0>::encode`, BE hex of affine x/y),
    // produced by the reference implementation.
    const CASES: [(&str, &str, &str); 4] = [
        (
            "1",
            "10dcdac5957ef24a08932625008a7e4ffe27a02d871d4cc5f5f81aaf0c7215d4",
            "0049046015c1c28e5824f406cedbcc289d34d6404bd8a290b3762145d1cd2443",
        ),
        (
            "2",
            "118ed8484014ac55cf60b1ec4ad89bc5f42785f3f40bbec29847ae64059d3425",
            "030249c7188b284be57dd4000f48bdcad0352a010389b0ed4df1a4bd47930341",
        ),
        (
            "12345",
            "09293c8d0a1fbd0791cc3150c7620f5a834d08e30a6db44367fc80aac8d2eadc",
            "09230ea1335b680180b1ce10fd2581da9170f0443ab65ecf03c6b0fbcfbf7cc0",
        ),
        (
            TVK_BE,
            "027ec3612a37e20340f4b8fd9b06dd997660810c0b7d4524685bb5466a32f885",
            "0704b754f59e9b96b90de0622c50adcb877831f939563e5d45a027b1256f02e8",
        ),
    ];

    fn counts(b: &Builder) -> (usize, usize, usize) {
        (
            b.num_private(),
            b.num_public_excl_one(),
            b.num_constraints(),
        )
    }

    fn assert_satisfied(b: Builder) {
        let built = b.finish();
        assert!(
            built.r1cs.is_satisfied(&built.assignment),
            "circuit must be satisfied"
        );
    }

    fn hex_be(v: &Fr) -> String {
        let mut buf = [0u8; 32];
        v.to_bytes_be(&mut buf);
        buf.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn fr_from_be_hex(s: &str) -> Fr {
        let mut bytes = [0u8; 32];
        let raw = s.as_bytes();
        assert_eq!(raw.len(), 64);
        for i in 0..32 {
            let hi = (raw[2 * i] as char).to_digit(16).expect("hex") as u8;
            let lo = (raw[2 * i + 1] as char).to_digit(16).expect("hex") as u8;
            bytes[i] = (hi << 4) | lo;
        }
        Fr::from_bytes_be(&bytes).expect("fixture value is canonical in Fr")
    }

    fn input_fr(label: &str) -> Fr {
        match label {
            TVK_BE => fr_from_be_hex(TVK_BE),
            "1" => Fr::one(),
            "2" => Fr::from_u64(2),
            _ => Fr::from_u64(12345),
        }
    }

    /// Simulated cost of the constant-exponent `pow` loop over
    /// `(r - 1) / 2`: the output starts as the constant 1, so
    /// squares are free until the first set bit, whose
    /// multiplication by the variable base is a free constant
    /// scaling that turns the output variable; every later square
    /// and set-bit multiplication costs 1p/1c.
    fn pow_cost() -> usize {
        let exponent = Fr::zero()
            .sub(&Fr::one())
            .mul(&Fr::from_u64(2).invert().expect("2 invertible"));
        let bits_le = le_bits_of_fr(&exponent);
        let mut output_variable = false;
        let mut cost = 0usize;
        let mut first_set = true;
        for i in (0..253).rev() {
            if output_variable {
                cost += 1; // square of a variable output
            }
            if bits_le[i] {
                if output_variable {
                    cost += 1; // multiply into a variable output
                }
                if first_set {
                    first_set = false;
                    assert_eq!(i, 251, "first set bit of (r-1)/2 is bit 251");
                }
                output_variable = true;
            }
        }
        cost
    }

    /// Derived private-input encode totals (see module docs):
    /// - assert_neq(input, 0): 1/1
    /// - ur2 square: 1/1
    /// - assert_neq #2 block: square 1/1 + multiplier/enforce 1/1
    /// - v = -A / (1 + ur2): inverse gadget 1/1
    /// - v^2 square: 1/1; v^3 term mul: 1/1; pow loop: `pow_cost`
    /// - e*v mul: 1/1; x^2, x^3: 2/2
    /// - sqrt witness: 1 private; decomposition 505/507 + evenness
    ///   assert 0/1
    /// - y = -e*sqrt mul: 1/1
    /// - assert_neq #3 block: 3 muls + multiplier/enforce = 4/4
    /// - y^2 square: 1/1; Weierstrass assert_eq: 0/1
    /// - Montgomery assert_eq: 0/1 (all constant scales)
    /// - two Edwards divisions (var/var): 2/2 each
    /// - enforce_on_curve: 2/3
    /// - mul_by_cofactor (double twice): 10/10
    /// Totals: 538 + pow (337) = 875 privates; 543 + 337 = 880
    /// constraints — snarkVM's published encode scope counts.
    fn expected_private_counts() -> (usize, usize) {
        let pow = pow_cost();
        assert_eq!(pow, 337, "pow loop: 251 squares + 86 muls after bit 251");
        let privates = 1 + 1 + 2 + 1 + 1 + 1 + pow + 1 + 2 + 1 + 505 + 1 + 4 + 1 + 4 + 2 + 10;
        let constraints = 1 + 1 + 2 + 1 + 1 + 1 + pow + 1 + 2 + 508 + 1 + 4 + 2 + 1 + 4 + 3 + 10;
        assert_eq!((privates, constraints), (875, 880));
        (privates, constraints)
    }

    #[test]
    fn encode_private_matches_oracle_and_counts() {
        let (exp_p, exp_c) = expected_private_counts();
        for (label, exp_x, exp_y) in CASES {
            let mut b = Builder::new();
            let input = b.new_private(input_fr(label));
            let before = counts(&b);
            let point = elligator2_encode(&mut b, &input).expect("encode private");
            assert_eq!(b.num_private() - before.0, exp_p, "private delta ({label})");
            assert_eq!(b.num_public_excl_one() - before.1, 0, "public delta");
            assert_eq!(
                b.num_constraints() - before.2,
                exp_c,
                "constraint delta ({label})"
            );
            assert_eq!(hex_be(&point.x().value()), exp_x, "encode x ({label})");
            assert_eq!(hex_be(&point.y().value()), exp_y, "encode y ({label})");
            assert_satisfied(b);
        }
    }

    #[test]
    fn encode_public_matches_oracle_and_counts() {
        let (exp_p, exp_c) = expected_private_counts();
        let mut b = Builder::new();
        let input = b.new_public(input_fr("12345"));
        let before = counts(&b);
        let point = elligator2_encode(&mut b, &input).expect("encode public");
        assert_eq!(b.num_private() - before.0, exp_p, "private delta");
        assert_eq!(b.num_public_excl_one() - before.1, 0, "public delta");
        assert_eq!(b.num_constraints() - before.2, exp_c, "constraint delta");
        assert_eq!(
            hex_be(&point.x().value()),
            CASES[2].1,
            "public encode x must match the private oracle value"
        );
        assert_satisfied(b);
    }

    #[test]
    fn encode_constant_folds_free() {
        for (label, exp_x, exp_y) in CASES {
            let mut b = Builder::new();
            let input = b.constant(input_fr(label));
            let before = counts(&b);
            let point = elligator2_encode(&mut b, &input).expect("encode constant");
            assert_eq!(counts(&b), before, "constant encode must allocate nothing");
            assert!(point.is_constant(), "constant encode must stay constant");
            assert_eq!(
                hex_be(&point.x().value()),
                exp_x,
                "const encode x ({label})"
            );
            assert_eq!(
                hex_be(&point.y().value()),
                exp_y,
                "const encode y ({label})"
            );
            assert_satisfied(b);
        }
    }
}
