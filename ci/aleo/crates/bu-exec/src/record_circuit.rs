//! Record-identity circuit gadgets, mirroring snarkVM 4.12.0:
//!
//! - [`hash_to_group_psd2`]: `Poseidon2::hash_to_group` =
//!   `Elligator2::encode(h1) + Elligator2::encode(h0)` over the
//!   network-domain (`"AleoPoseidon2"`) `HashMany(_, 2)` squeezes.
//!   These outputs are the two rate lanes of the final permuted block.
//! - [`serial_number_from_gamma`]:
//!   `sn_nonce = HashToScalar_PSD2([serial_domain,
//!   (4·gamma).x])`, `serial = Commit_BHP512((serial_domain,
//!   commitment).to_bits_le(), sn_nonce).x`, with
//!   `serial_domain = EncodeToF("AleoSerialNumber0")`.

use bu_curves::curve::{bls12_377::Fr, edwards_bls12::EdwardsBls12Point, CurvePoint};

use crate::bhp::bhp512_commit_value;
use crate::bhp_circuit::bhp512_commit_circuit;
use crate::builder::{Builder, CField, ExecError};
use crate::credits_record::point_x;
use crate::elligator2::elligator2_encode;
use crate::ids::field_bits_le;
use crate::poseidon::{
    domain_fr_from_bytes, hash_many_psd, hash_to_scalar_psd2, network_hash_to_scalar_value,
};
use crate::values::CGroup;

pub(crate) const SERIAL_NUMBER_DOMAIN: &[u8] = b"AleoSerialNumber0";

/// Circuit `Poseidon2::hash_to_group` at rate 2 (network domain
/// `"AleoPoseidon2"`): `Elligator2::encode(h1) +
/// Elligator2::encode(h0)` over `HashMany(inputs, 2)`, with the
/// `h1` encoding allocated first (left operand of the source
/// addition). Empty inputs error with
/// [`ExecError::InvalidLength`] (snarkVM halts).
pub fn hash_to_group_psd2(b: &mut Builder, inputs: &[CField]) -> Result<CGroup, ExecError> {
    if inputs.is_empty() {
        return Err(ExecError::InvalidLength);
    }
    let hashes = hash_many_psd::<2>(b, inputs, 2)?;
    let encode_h1 = elligator2_encode(b, &hashes[1])?;
    let encode_h0 = elligator2_encode(b, &hashes[0])?;
    encode_h1.add(b, &encode_h0)
}

/// Circuit `Record::serial_number_from_gamma` (see the module
/// docs): the serial number field element for `gamma` and a
/// record `commitment`.
pub fn serial_number_from_gamma(
    b: &mut Builder,
    gamma: &CGroup,
    commitment: &CField,
) -> Result<CField, ExecError> {
    let domain = b.constant(domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN));
    let cofactor_gamma = gamma.mul_by_cofactor(b)?;
    let sn_nonce = hash_to_scalar_psd2(b, &[domain.clone(), cofactor_gamma.to_x_coordinate()])?;
    let mut bits = b.field_to_bits_le(&domain)?;
    bits.extend(b.field_to_bits_le(commitment)?);
    let serial_group = bhp512_commit_circuit(b, &bits, &sn_nonce)?;
    Ok(serial_group.to_x_coordinate())
}

pub(crate) fn serial_number_from_gamma_value(
    gamma: &EdwardsBls12Point,
    commitment: &Fr,
) -> Result<Fr, ExecError> {
    let domain = domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN);
    let cofactor_gamma_x = point_x(&gamma.double().double())?;
    let randomizer = network_hash_to_scalar_value::<2>(&[domain, cofactor_gamma_x])?;
    let mut bits = field_bits_le(&domain);
    bits.extend(field_bits_le(commitment));
    Ok(bhp512_commit_value(&bits, &randomizer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use bu_curves::curve::bls12_377::Fr;
    use bu_curves::curve::edwards_bls12::{EdwardsBls12Point, EdwardsBls12Scalar};
    use bu_curves::curve::traits::CurvePoint;

    // Console-oracle expectations (snarkVM 4.12.0, BE hex),
    // produced by the reference implementation.
    const HASH_TO_GROUP_7_9_X: &str =
        "0ed2d2d14dfcdb3504f3ee3dad3652d8364d96f378e5f0c32ef41715d16370c6";
    const HASH_TO_GROUP_7_9_Y: &str =
        "00aa7b47543c8cc98cd1b577fb3f19c470acc02c7eae21e7c29162a67d1c414b";
    const HASH_TO_GROUP_DOMAIN_42_X: &str =
        "031ed3f058b90adfda7ea30b8a55c081fce4fd564fe5f8eb3a2d745f69a8bbb7";
    const HASH_TO_GROUP_DOMAIN_42_Y: &str =
        "0840b1194531bca4f6789dab7ad059981992fa2cc53ff68d34ee979826b6e2bc";
    const GAMMA5_X: &str = "01a2dd396f840315999d948b5582f0f01d8a4759adcb1e609066936f230ded7c";
    const GAMMA5_Y: &str = "0383c5a882123e0f3a64b23aa14ae54cc0b981ab31e62ff73db0de069dc7061b";
    const SERIAL_42_BE: &str = "0ad3b4f606be968be09cbe0ac6365ce5d95de31404fb495102b087923fa08066";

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

    /// Encode cost for a variable input (snarkVM's published
    /// `Elligator2::encode` scope counts; derived in
    /// `elligator2.rs` tests).
    const ENCODE_P: usize = 875;
    const ENCODE_C: usize = 880;

    /// Cost of one non-trivial rate-2 permutation whose round-0
    /// state has `k` variable lanes: `5k` in round 0, then every
    /// lane is variable after the first MDS layer, giving
    /// `7 full rounds * 3 lanes * 5 + 31 partial * 5` more.
    fn permute2_cost(k: usize) -> usize {
        5 * k + 7 * 3 * 5 + 31 * 5
    }

    #[test]
    fn hash_to_group_psd2_two_private_matches_oracle_and_counts() {
        // HashMany over [7, 9]: the framing permute is constant
        // (free); the input block permutes with 2 variable lanes
        // (270p/270c). Squeezes are both lanes of that block.
        // Then two encodes (875/880 each) and a variable/variable
        // group add (6/6): 2026p/2036c total — snarkVM's published
        // Poseidon2 hash-to-group private counts for 2 inputs.
        assert_eq!(permute2_cost(2), 270);
        let exp_p = permute2_cost(2) + 2 * ENCODE_P + 6;
        let exp_c = permute2_cost(2) + 2 * ENCODE_C + 6;
        assert_eq!((exp_p, exp_c), (2026, 2036));

        let mut b = Builder::new();
        let inputs = [
            b.new_private(Fr::from_u64(7)),
            b.new_private(Fr::from_u64(9)),
        ];
        let before = counts(&b);
        let point = hash_to_group_psd2(&mut b, &inputs).expect("hash_to_group [7,9]");
        assert_eq!(b.num_private() - before.0, exp_p, "private delta");
        assert_eq!(b.num_public_excl_one() - before.1, 0, "public delta");
        assert_eq!(b.num_constraints() - before.2, exp_c, "constraint delta");
        assert_eq!(hex_be(&point.x().value()), HASH_TO_GROUP_7_9_X, "x");
        assert_eq!(hex_be(&point.y().value()), HASH_TO_GROUP_7_9_Y, "y");
        assert_satisfied(b);
    }

    #[test]
    fn hash_to_group_psd2_domain_commitment_matches_oracle() {
        // Inputs [serial domain (constant), 42 (private)]: the
        // input-block permute has 1 variable lane (265p/265c);
        // the squeezed lanes are variable, so both encodes cost
        // the full 875/880; final add 6/6. Total 2021p/2031c.
        assert_eq!(permute2_cost(1), 265);
        let exp_p = permute2_cost(1) + 2 * ENCODE_P + 6;
        let exp_c = permute2_cost(1) + 2 * ENCODE_C + 6;
        assert_eq!((exp_p, exp_c), (2021, 2031));

        let mut b = Builder::new();
        let domain = b.constant(domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN));
        let commitment = b.new_private(Fr::from_u64(42));
        let inputs = [domain, commitment];
        let before = counts(&b);
        let point = hash_to_group_psd2(&mut b, &inputs).expect("hash_to_group [domain, 42]");
        assert_eq!(b.num_private() - before.0, exp_p, "private delta");
        assert_eq!(b.num_public_excl_one() - before.1, 0, "public delta");
        assert_eq!(b.num_constraints() - before.2, exp_c, "constraint delta");
        assert_eq!(hex_be(&point.x().value()), HASH_TO_GROUP_DOMAIN_42_X, "x");
        assert_eq!(hex_be(&point.y().value()), HASH_TO_GROUP_DOMAIN_42_Y, "y");
        assert_satisfied(b);
    }

    #[test]
    fn hash_to_group_psd2_single_private_matches_oracle() {
        // One private input: the squeeze permutes the partial
        // block with 1 variable lane (265p/265c), then two
        // encodes and the final add: 2021p/2031c.
        let exp_p = permute2_cost(1) + 2 * ENCODE_P + 6;
        let exp_c = permute2_cost(1) + 2 * ENCODE_C + 6;
        assert_eq!((exp_p, exp_c), (2021, 2031));

        let mut b = Builder::new();
        let inputs = [b.new_private(Fr::from_u64(7))];
        let before = counts(&b);
        let point = hash_to_group_psd2(&mut b, &inputs).expect("hash_to_group [7]");
        assert_eq!(b.num_private() - before.0, exp_p, "private delta");
        assert_eq!(b.num_public_excl_one() - before.1, 0, "public delta");
        assert_eq!(b.num_constraints() - before.2, exp_c, "constraint delta");
        assert_eq!(
            hex_be(&point.x().value()),
            "0e34f627912118d2e70dc14dc267b95812b4cf505e5ce6ab691e26825540c06a",
            "x"
        );
        assert_eq!(
            hex_be(&point.y().value()),
            "04b0502ab3cb0eb00d29eb376e800bf99cb23d35a95d31e509898c8e2de530c4",
            "y"
        );
        assert_satisfied(b);
    }

    #[test]
    fn hash_to_group_psd2_empty_rejected() {
        let mut b = Builder::new();
        let before = counts(&b);
        let err = hash_to_group_psd2(&mut b, &[]).unwrap_err();
        assert_eq!(err, ExecError::InvalidLength);
        assert_eq!(counts(&b), before, "empty input must allocate nothing");
    }

    #[test]
    fn hash_to_group_psd2_constant_folds_free() {
        // Both squeezed lanes are then constant inputs to the
        // encodes, and the final add folds: zero delta.
        let mut b = Builder::new();
        let inputs = [b.constant(Fr::from_u64(7)), b.constant(Fr::from_u64(9))];
        let before = counts(&b);
        let point = hash_to_group_psd2(&mut b, &inputs).expect("hash_to_group const");
        assert_eq!(
            counts(&b),
            before,
            "constant hash_to_group must allocate nothing"
        );
        assert!(point.is_constant());
        assert_eq!(hex_be(&point.x().value()), HASH_TO_GROUP_7_9_X, "x");
        assert_eq!(hex_be(&point.y().value()), HASH_TO_GROUP_7_9_Y, "y");
        assert_satisfied(b);
    }

    /// Simulated BHP512 hash cost (both counters equal) for a
    /// preimage of `(is_constant, value)` bits: per variable
    /// chunk, the `bit0 & bit1` AND costs 1 unless either operand
    /// is constant (the builder's short-circuit clones a side
    /// free), the conditional-negation witness/enforce costs 1,
    /// and accumulating into a non-initial window sum costs 3
    /// (first chunk of a window instead initializes the sum).
    /// The Montgomery-to-Edwards conversion costs 2 when the
    /// window sum is variable, and the accumulator fold costs
    /// 0 (zero base / both constant), 3 (one side constant) or
    /// 6 (both variable).
    fn bhp512_hash_cost_simulated(bits: &[(bool, bool)]) -> usize {
        let mut padded: Vec<(bool, bool)> = bits.to_vec();
        while padded.len() % 3 != 0 {
            padded.push((true, false)); // constant pad bits
        }
        let window_bits = 43 * 3;
        let mut total = 0usize;
        let mut acc_is_zero = true;
        let mut acc_const = true;
        for window in padded.chunks(window_bits) {
            let mut window_cost = 0usize;
            let mut window_const = true;
            for (i, chunk) in window.chunks(3).enumerate() {
                if chunk.iter().any(|&(is_const, _)| !is_const) {
                    window_const = false;
                    let and_cost = if chunk[0].0 || chunk[1].0 { 0 } else { 1 };
                    let negate_cost = 1;
                    let add_cost = if i == 0 { 0 } else { 3 };
                    window_cost += and_cost + negate_cost + add_cost;
                }
            }
            if !window_const {
                window_cost += 2; // conversion divisions
            }
            // Fold into the accumulator.
            let fold = if acc_is_zero {
                0
            } else if window_const && acc_const {
                0
            } else if window_const || acc_const {
                3
            } else {
                6
            };
            total += window_cost + fold;
            acc_is_zero = false;
            acc_const = acc_const && window_const;
        }
        total
    }

    #[test]
    fn serial_number_from_gamma_matches_oracle_and_counts() {
        // gamma = 5 * generator (oracle point asserted below);
        // commitment = 42 (private). Derivation of the delta
        // after allocating gamma/commitment:
        // - mul_by_cofactor: two variable doubles = 10p/10c.
        // - hash_to_scalar_psd2([domain const, cofactor-x var]):
        //   hash 265p/265c (one variable lane in the nontrivial
        //   permute) + lossy decomposition 505p/507c = 770/772.
        // - (domain, commitment).to_bits_le(): domain constant
        //   bits free; commitment decomposition 505p/507c.
        // - commit_bhp512 over the 506-bit preimage (253 constant
        //   domain bits + 253 variable commitment bits):
        //   BHP512 hash simulated below = 439p/439c (the boundary
        //   chunk at bits 504..506 has a constant bit0 — domain
        //   bit 252, value false — so its `bit0 & bit1` AND
        //   short-circuits free, one less than the generic
        //   later-chunk cost of 5); randomizer bits served free
        //   from the lossy scalar's cache; 250 variable-bit folds
        //   of ternary (free, constant branches) + group add
        //   (6/6) = 1500, and the top constant-false bit folds
        //   the zero term free. Commit total 1939p/1939c.
        // Grand total: 3224p / 3228c.
        use crate::bhp::domain_bits_for;
        use crate::builder::le_bits_of_fr;
        let mut preimage: Vec<(bool, bool)> = Vec::with_capacity(252 + 506);
        for &value in domain_bits_for("AleoBHP512").iter() {
            preimage.push((true, value));
        }
        for j in 0..64 {
            preimage.push((true, (506u64 >> j) & 1 == 1));
        }
        for &value in le_bits_of_fr(&domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN)).iter() {
            preimage.push((true, value));
        }
        for &value in le_bits_of_fr(&Fr::from_u64(42)).iter() {
            preimage.push((false, value));
        }
        assert_eq!(preimage.len(), 252 + 506);
        assert!(
            preimage[504] == (true, false),
            "boundary chunk bit0 is the constant-false domain bit 252"
        );
        let hash_cost = bhp512_hash_cost_simulated(&preimage);
        assert_eq!(hash_cost, 439, "simulated BHP512 hash cost");
        let commit_p = hash_cost + 250 * 6;
        let commit_c = hash_cost + 250 * 6;
        let exp_p = 10 + 770 + 505 + commit_p;
        let exp_c = 10 + 772 + 507 + commit_c;
        assert_eq!((exp_p, exp_c), (3224, 3228));

        let gamma_point = EdwardsBls12Point::generator().mul(&EdwardsBls12Scalar::from_u64(5));
        let (gx, gy) = gamma_point.affine_xy().expect("gamma affine");
        assert_eq!(hex_be(&gx), GAMMA5_X, "gamma x must match the oracle");
        assert_eq!(hex_be(&gy), GAMMA5_Y, "gamma y must match the oracle");

        let mut b = Builder::new();
        let gamma = CGroup::new_private(&mut b, &gamma_point).expect("gamma private");
        let commitment = b.new_private(Fr::from_u64(42));
        let before = counts(&b);
        let serial = serial_number_from_gamma(&mut b, &gamma, &commitment).expect("serial");
        assert_eq!(b.num_private() - before.0, exp_p, "private delta");
        assert_eq!(b.num_public_excl_one() - before.1, 0, "public delta");
        assert_eq!(b.num_constraints() - before.2, exp_c, "constraint delta");
        assert_eq!(hex_be(&serial.value()), SERIAL_42_BE, "serial value");
        assert_satisfied(b);
    }

    #[test]
    fn serial_number_domain_matches_oracle() {
        assert_eq!(
            hex_be(&domain_fr_from_bytes(SERIAL_NUMBER_DOMAIN)),
            "000000000000000000000000000000307265626d754e6c61697265536f656c41",
            "serial domain field (EncodeToF LE integer)"
        );
    }
}
