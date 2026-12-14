//! Circuit Poseidon sponge over BLS12-377 `Fr`, mirroring the
//! console sponge in `bu_varuna::hash::aleo_poseidon` exactly:
//! state `[capacity, rate...]`, S-box `x^17` addition chain
//! `x^2, x^4, x^8, x^16, x^17`, `R_F = 8` full rounds (4 + 4) around
//! `R_P = 31` partial rounds, round constants and the MDS matrix from
//! `bu_varuna::hash::aleo_poseidon_tables` (`t = RATE + 1`,
//! Montgomery limbs via `Fr::from_mont_limbs`). Absorb permutes when
//! a block fills (and permute-first after a squeeze); squeeze
//! permutes a partial block and between successive squeezes.
//! [`CSponge::hash`] frames inputs as in the console sponge: domain
//! separator field (little-endian byte integer of the generic
//! `"Poseidon{RATE}"`), input length, zero padding to a rate
//! boundary, the inputs, then one squeeze. The free wrappers
//! [`hash_psd2`] / [`hash_psd4`] / [`hash_psd8`] (and the
//! `hash_to_scalar_psd*` variants built on them) instead use the
//! snarkVM network domain `"AleoPoseidon{RATE}"`, mirroring
//! snarkVM's `Aleo::hash_psd*`.

use alloc::vec::Vec;

use bu_curves::curve::bls12_377::Fr;
use bu_curves::curve::edwards_bls12::EdwardsBls12Scalar;
use bu_varuna::hash::aleo_poseidon_tables::{mds_matrix, round_constants};
use bu_varuna::hash::AleoPoseidon;
use bu_varuna::keys::aleo::network_hash_to_scalar;

use crate::builder::{Builder, CField, ExecError};
use crate::values::CScalar;

/// Full rounds.
const R_F: usize = 8;
/// Partial rounds.
const R_P: usize = 31;

/// S-box `x^17`: `x2 = square(x)`, `x4 = square(x2)`,
/// `x8 = square(x4)`, `x16 = square(x8)`, multiplied by `x`. A
/// variable input costs exactly 5 privates / 5 constraints; a
/// constant input folds free.
pub fn sbox17(b: &mut Builder, x: &CField) -> Result<CField, ExecError> {
    let x2 = b.square(x)?;
    let x4 = b.square(&x2)?;
    let x8 = b.square(&x4)?;
    let x16 = b.square(&x8)?;
    b.mul(&x16, x)
}

/// Little-endian byte-integer encoding of a domain string:
/// `sum byte * 256^i`, computed with value-level `Fr` arithmetic.
pub(crate) fn domain_fr_from_bytes(domain: &[u8]) -> Fr {
    let mut value = Fr::zero();
    let mut place = Fr::one();
    let base = Fr::from_u64(256);
    for &byte in domain {
        value = value.add(&Fr::from_u64(u64::from(byte)).mul(&place));
        place = place.mul(&base);
    }
    value
}

pub(crate) fn network_hash_value<const RATE: usize>(inputs: &[Fr]) -> Result<Fr, ExecError> {
    AleoPoseidon::<RATE>::network_hash(inputs).map_err(|_| ExecError::Unsupported)
}

pub(crate) fn network_hash_to_scalar_value<const RATE: usize>(
    inputs: &[Fr],
) -> Result<EdwardsBls12Scalar, ExecError> {
    network_hash_to_scalar::<RATE>(inputs).map_err(|_| ExecError::Unsupported)
}

pub(crate) fn scalar_to_field(scalar: &EdwardsBls12Scalar) -> Result<Fr, ExecError> {
    let mut bytes = [0; 32];
    scalar.to_bytes_be(&mut bytes);
    Fr::from_bytes_be(&bytes).map_err(|_| ExecError::InvalidLength)
}

/// Generic-domain field encoding of `"Poseidon{RATE}"` for
/// [`CSponge::hash`] (the console mirror). Widths without generated
/// tables return zero; [`CSponge::hash`] rejects those widths
/// before this value is ever absorbed.
pub fn domain_separator_fr<const RATE: usize>() -> Fr {
    let domain: &[u8] = match RATE {
        2 => b"Poseidon2",
        4 => b"Poseidon4",
        8 => b"Poseidon8",
        _ => return Fr::zero(),
    };
    domain_fr_from_bytes(domain)
}

/// Network-domain field encoding of `"AleoPoseidon{RATE}"` for the
/// [`hash_psd2`] / [`hash_psd4`] / [`hash_psd8`] wrappers (snarkVM
/// `Aleo::hash_psd*`). Widths without generated tables return zero;
/// unreachable through the wrappers, whose rates are all supported.
pub fn network_domain_separator_fr<const RATE: usize>() -> Fr {
    let domain: &[u8] = match RATE {
        2 => b"AleoPoseidon2",
        4 => b"AleoPoseidon4",
        8 => b"AleoPoseidon8",
        _ => return Fr::zero(),
    };
    domain_fr_from_bytes(domain)
}

/// Duplex sponge with `RATE` rate lanes and one capacity lane
/// (state length `RATE + 1`, lane 0 is the capacity).
pub struct CSponge<const RATE: usize> {
    state: Vec<CField>,
    pos: usize,
    squeezed: bool,
}

impl<const RATE: usize> CSponge<RATE> {
    /// A sponge with all-zero constant state.
    pub fn new(b: &Builder) -> Self {
        Self {
            state: (0..RATE + 1).map(|_| b.constant(Fr::zero())).collect(),
            pos: 0,
            squeezed: false,
        }
    }

    /// Absorb one element into the next rate lane, permuting when
    /// the block fills; absorbing after a squeeze permutes first
    /// (duplex rule).
    pub fn absorb(&mut self, b: &mut Builder, input: &CField) -> Result<(), ExecError> {
        if self.squeezed {
            self.permute(b)?;
            self.squeezed = false;
            self.pos = 0;
        }
        self.state[self.pos + 1] = self.state[self.pos + 1].add(input);
        self.pos += 1;
        if self.pos == RATE {
            self.permute(b)?;
            self.pos = 0;
        }
        Ok(())
    }

    /// Squeeze one element: permute a partial absorbed block and
    /// return the first rate lane; successive squeezes permute
    /// between outputs.
    pub fn squeeze(&mut self, b: &mut Builder) -> Result<CField, ExecError> {
        self.prepare_squeeze(b)?;
        Ok(self.state[1].clone())
    }

    fn prepare_squeeze(&mut self, b: &mut Builder) -> Result<(), ExecError> {
        if self.squeezed || self.pos != 0 {
            self.permute(b)?;
            self.pos = 0;
        }
        self.squeezed = true;
        Ok(())
    }

    /// The Poseidon permutation. Unlike the console sponge, which
    /// silently no-ops on widths without generated tables, the
    /// circuit permutation errors with
    /// [`ExecError::InvalidLength`] there: a silent no-op would
    /// build a wrong-but-satisfied circuit.
    pub fn permute(&mut self, b: &mut Builder) -> Result<(), ExecError> {
        let t = RATE + 1;
        let rc = round_constants(t);
        let mds = mds_matrix(t);
        if rc.is_empty() || mds.is_empty() {
            return Err(ExecError::InvalidLength);
        }
        for round in 0..(R_F + R_P) {
            let full = round < R_F / 2 || round >= R_F / 2 + R_P;
            // Add round constants (free LC operations).
            for i in 0..t {
                let shifted =
                    self.state[i].add(&b.constant(Fr::from_mont_limbs(rc[round * t + i])));
                self.state[i] = shifted;
            }
            // S-box: every lane in full rounds, lane 0 only in
            // partial rounds.
            if full {
                for i in 0..t {
                    let v = sbox17(b, &self.state[i])?;
                    self.state[i] = v;
                }
            } else {
                let v = sbox17(b, &self.state[0])?;
                self.state[0] = v;
            }
            // MDS mixing: row i dotted with the state, accumulated
            // left-to-right from the constant zero (free LC ops).
            let mut new_state: Vec<CField> = Vec::with_capacity(t);
            for i in 0..t {
                let mut acc = b.zero();
                for j in 0..t {
                    let term = self.state[j].scale(Fr::from_mont_limbs(mds[i * t + j]));
                    acc = acc.add(&term);
                }
                new_state.push(acc);
            }
            self.state = new_state;
        }
        Ok(())
    }

    /// One-shot framed hash mirroring the console sponge, with the
    /// generic domain `"Poseidon{RATE}"` (see
    /// [`domain_separator_fr`]). Delegates to
    /// [`CSponge::hash_with_domain`].
    pub fn hash(b: &mut Builder, inputs: &[CField]) -> Result<CField, ExecError> {
        let domain = b.constant(domain_separator_fr::<RATE>());
        Self::hash_with_domain(b, &domain, inputs)
    }

    /// One-shot framed hash with an explicit domain field: absorb
    /// `[domain, len, 0...]` zero-padded to a rate boundary, then
    /// the inputs, then squeeze one element. Unsupported widths
    /// (no generated tables) error before anything is absorbed.
    pub fn hash_with_domain(
        b: &mut Builder,
        domain: &CField,
        inputs: &[CField],
    ) -> Result<CField, ExecError> {
        Self::absorb_framed(b, domain, inputs)?.squeeze(b)
    }

    fn absorb_framed(
        b: &mut Builder,
        domain: &CField,
        inputs: &[CField],
    ) -> Result<Self, ExecError> {
        if round_constants(RATE + 1).is_empty() {
            return Err(ExecError::InvalidLength);
        }
        let mut sponge = Self::new(b);
        sponge.absorb(b, domain)?;
        let len_field = b.constant(Fr::from_u64(inputs.len() as u64));
        sponge.absorb(b, &len_field)?;
        let zero = b.constant(Fr::zero());
        while sponge.pos != 0 {
            sponge.absorb(b, &zero)?;
        }
        for input in inputs {
            sponge.absorb(b, input)?;
        }
        Ok(sponge)
    }
}

/// Network-domain Poseidon hash with sequential rate-lane outputs.
///
/// Each permuted block supplies its rate lanes in order. A new permutation is
/// needed only after a block's lanes are exhausted.
pub(crate) fn hash_many_psd<const RATE: usize>(
    b: &mut Builder,
    inputs: &[CField],
    outputs: usize,
) -> Result<Vec<CField>, ExecError> {
    if !matches!(RATE, 2 | 4 | 8) {
        return Err(ExecError::InvalidLength);
    }
    let domain = b.constant(network_domain_separator_fr::<RATE>());
    let mut sponge = CSponge::<RATE>::absorb_framed(b, &domain, inputs)?;
    let mut result = Vec::with_capacity(outputs);
    while result.len() < outputs {
        sponge.prepare_squeeze(b)?;
        let take = (outputs - result.len()).min(RATE);
        result.extend_from_slice(&sponge.state[1..=take]);
    }
    Ok(result)
}

/// Network-domain Poseidon hash at rate 2 (domain
/// `"AleoPoseidon2"`, mirroring snarkVM `Aleo::hash_psd*`; see
/// [`network_domain_separator_fr`]). For the generic-domain console
/// mirror use [`CSponge::<2>::hash`].
pub fn hash_psd2(b: &mut Builder, inputs: &[CField]) -> Result<CField, ExecError> {
    let domain = b.constant(network_domain_separator_fr::<2>());
    CSponge::<2>::hash_with_domain(b, &domain, inputs)
}

/// Network-domain Poseidon hash at rate 4 (domain
/// `"AleoPoseidon4"`; see [`hash_psd2`]).
pub fn hash_psd4(b: &mut Builder, inputs: &[CField]) -> Result<CField, ExecError> {
    let domain = b.constant(network_domain_separator_fr::<4>());
    CSponge::<4>::hash_with_domain(b, &domain, inputs)
}

/// Network-domain Poseidon hash at rate 8 (domain
/// `"AleoPoseidon8"`; see [`hash_psd2`]).
pub fn hash_psd8(b: &mut Builder, inputs: &[CField]) -> Result<CField, ExecError> {
    let domain = b.constant(network_domain_separator_fr::<8>());
    CSponge::<8>::hash_with_domain(b, &domain, inputs)
}

/// Rate-2 network-domain Poseidon hash lossily truncated to a
/// scalar (the snarkVM `HashToScalar` semantics: keep the low 250
/// bits).
pub fn hash_to_scalar_psd2(b: &mut Builder, inputs: &[CField]) -> Result<CScalar, ExecError> {
    let f = hash_psd2(b, inputs)?;
    CScalar::from_field_lossy(b, &f)
}

/// Rate-4 network-domain Poseidon hash lossily truncated to a scalar.
pub fn hash_to_scalar_psd4(b: &mut Builder, inputs: &[CField]) -> Result<CScalar, ExecError> {
    let f = hash_psd4(b, inputs)?;
    CScalar::from_field_lossy(b, &f)
}

/// Rate-8 network-domain Poseidon hash lossily truncated to a scalar.
pub fn hash_to_scalar_psd8(b: &mut Builder, inputs: &[CField]) -> Result<CScalar, ExecError> {
    let f = hash_psd8(b, inputs)?;
    CScalar::from_field_lossy(b, &f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bu_curves::curve::edwards_bls12::EdwardsBls12Scalar;
    use bu_varuna::hash::AleoPoseidon;

    use crate::builder::r_minus_one_bits_le;

    const TVK_BE: &str = "0de72c2a6180d62f686dbd6ad7bd0d2d493e7312c67fc857e9c8b94d4366e45b";
    const TCM_BE: &str = "0d91827aaf6f9f6062a35abd6a4cc02b2124a0a8064757964a9e72ac84bc1976";
    const SCM_BE: &str = "0292aad9c3a9b9e62ac3cf049fb02a3a5c8b8d04ca0927abe453a35728a283e6";

    fn fr(v: u64) -> Fr {
        Fr::from_u64(v)
    }

    fn fr_from_be_hex(s: &str) -> Fr {
        let mut nibbles: Vec<u8> = Vec::new();
        for &ch in s.as_bytes() {
            let v = match ch {
                b'0'..=b'9' => ch - b'0',
                b'a'..=b'f' => ch - b'a' + 10,
                b'A'..=b'F' => ch - b'A' + 10,
                _ => panic!("non-hex character in fixture"),
            };
            nibbles.push(v);
        }
        assert!(!nibbles.is_empty() && nibbles.len() <= 64, "hex width");
        let mut out = [0u8; 32];
        let mut idx = nibbles.len();
        let mut pos = 0usize;
        while idx > 0 {
            let lo = nibbles[idx - 1];
            idx -= 1;
            let hi = if idx > 0 {
                idx -= 1;
                nibbles[idx]
            } else {
                0
            };
            out[31 - pos] = (hi << 4) | lo;
            pos += 1;
        }
        Fr::from_bytes_be(&out).expect("fixture value is canonical in Fr")
    }

    fn assert_fr_eq(a: &Fr, b: &Fr) {
        assert_eq!(a.ct_eq(b), 1, "field values differ");
    }

    fn counts(b: &Builder) -> (usize, usize, usize) {
        (
            b.num_private(),
            b.num_public_excl_one(),
            b.num_constraints(),
        )
    }

    fn assert_delta(
        b: &Builder,
        before: (usize, usize, usize),
        d_private: usize,
        d_constraints: usize,
    ) {
        assert_eq!(b.num_private() - before.0, d_private, "private delta");
        assert_eq!(b.num_public_excl_one() - before.1, 0, "public delta");
        assert_eq!(
            b.num_constraints() - before.2,
            d_constraints,
            "constraint delta"
        );
    }

    fn assert_satisfied(b: Builder) {
        let built = b.finish();
        assert!(
            built.r1cs.is_satisfied(&built.assignment),
            "circuit must be satisfied"
        );
    }

    fn mixed_value(i: usize) -> Fr {
        match i % 4 {
            0 => fr(i as u64 + 1),
            1 => fr(1_234_567 + i as u64),
            2 => fr_from_be_hex(TVK_BE),
            _ => fr(987_654_321 - i as u64),
        }
    }

    /// Simulated counters for `assert_less_than_or_equal_constant`
    /// over variable bits (mirrors the `bool_and`/`bool_or` constant
    /// short-circuits, as in the `values` tests): returns (extra
    /// privates, extra constraints) including the final equality
    /// enforce when the rest value is variable.
    fn comparator_var_counts(const_bits: &[bool]) -> (usize, usize) {
        enum Rest {
            Const(bool),
            Var,
        }
        let mut rest = Rest::Const(false);
        let (mut p, mut c) = (0usize, 0usize);
        for &cbit in const_bits {
            rest = match rest {
                Rest::Var => {
                    p += 1;
                    c += 1;
                    Rest::Var
                }
                Rest::Const(rv) => {
                    if cbit {
                        if rv {
                            Rest::Var
                        } else {
                            Rest::Const(false)
                        }
                    } else if rv {
                        Rest::Const(true)
                    } else {
                        Rest::Var
                    }
                }
            };
        }
        if matches!(rest, Rest::Var) {
            c += 1;
        }
        (p, c)
    }

    /// Value-level lossy truncation of a field element to a scalar:
    /// keep the low 250 bits (mask the top byte to `0x03`).
    fn scalar_from_fr_lossy_test(v: &Fr) -> EdwardsBls12Scalar {
        let mut le = [0u8; 32];
        v.to_bytes_le(&mut le);
        le[31] &= 0x03;
        let mut be = [0u8; 32];
        for i in 0..32 {
            be[i] = le[31 - i];
        }
        EdwardsBls12Scalar::from_bytes_be(&be).expect("truncated value < 2^250 < n")
    }

    #[test]
    fn sbox17_counts_and_values() {
        // Variable input: exactly 5 privates / 5 constraints.
        let mut b = Builder::new();
        let x_val = fr_from_be_hex(TVK_BE);
        let x = b.new_private(x_val);
        let before = counts(&b);
        let y = sbox17(&mut b, &x).expect("sbox17 var");
        assert_delta(&b, before, 5, 5);
        assert_fr_eq(&y.value(), &x_val.pow_u64(17));
        assert_satisfied(b);

        // Constant input: folds free, same value.
        let mut b = Builder::new();
        let xc = b.constant(x_val);
        let before = counts(&b);
        let y = sbox17(&mut b, &xc).expect("sbox17 const");
        assert_delta(&b, before, 0, 0);
        assert_fr_eq(&y.value(), &x_val.pow_u64(17));
        assert_satisfied(b);
    }

    fn check_permute_all_var<const RATE: usize>(expected: usize) {
        let mut b = Builder::new();
        let mut sponge = CSponge::<RATE>::new(&b);
        for i in 0..(RATE + 1) {
            sponge.state[i] = b.new_private(fr(100 + i as u64));
        }
        let before = counts(&b);
        sponge.permute(&mut b).expect("permute all-var");
        // Full round: 5 muls per lane; each mul is 1p/1c. Partial
        // rounds: lane 0 only. ARK and MDS are free LC operations.
        assert_delta(&b, before, expected, expected);
        drop(sponge);
        assert_satisfied(b);
    }

    #[test]
    fn permute_counts_all_var() {
        // RATE2: 8 full rounds * 3 lanes * 5 + 31 * 5 = 275.
        check_permute_all_var::<2>(275);
        // RATE4: 8 * 5 * 5 + 155 = 355.
        check_permute_all_var::<4>(355);
        // RATE8: 8 * 9 * 5 + 155 = 515.
        check_permute_all_var::<8>(515);
    }

    fn check_hash_values<const RATE: usize>() {
        for len in [0usize, 1, RATE, RATE + 1, 2 * RATE] {
            let vals: Vec<Fr> = (0..len).map(mixed_value).collect();
            let expected = AleoPoseidon::<RATE>::hash(&vals).expect("console hash");
            let mut b = Builder::new();
            let inputs: Vec<CField> = vals.iter().map(|v| b.new_private(*v)).collect();
            let out = CSponge::<RATE>::hash(&mut b, &inputs).expect("circuit hash");
            assert_fr_eq(&out.value(), &expected);
            assert_satisfied(b);
        }
    }

    #[test]
    fn hash_values_match_console_all_rates() {
        check_hash_values::<2>();
        check_hash_values::<4>();
        check_hash_values::<8>();
    }

    fn check_hash_counts<const RATE: usize>(cases: &[(usize, usize)]) {
        for &(len, expected) in cases {
            let vals: Vec<Fr> = (0..len).map(mixed_value).collect();
            let mut b = Builder::new();
            // Inputs are pre-allocated by the caller; only the hash
            // call itself is measured.
            let inputs: Vec<CField> = vals.iter().map(|v| b.new_private(*v)).collect();
            let before = counts(&b);
            let out = CSponge::<RATE>::hash(&mut b, &inputs).expect("circuit hash");
            assert_delta(&b, before, expected, expected);
            let expected_val = AleoPoseidon::<RATE>::hash(&vals).expect("console hash");
            assert_fr_eq(&out.value(), &expected_val);
            assert_satisfied(b);
        }
    }

    #[test]
    fn hash_counts_private_inputs() {
        // The framing permute runs on constant state and is free.
        // A later permute with `k` variable lanes in round 0 costs
        // 5k in that round, then every lane is variable after the
        // MDS layer: RATE2 rest = 45 + 155 + 60 = 260, RATE4 rest =
        // 75 + 155 + 100 = 330, RATE8 rest = 135 + 155 + 180 = 470.
        check_hash_counts::<2>(&[(0, 0), (1, 265), (2, 270)]);
        check_hash_counts::<4>(&[(0, 0), (1, 335), (2, 340), (3, 345), (4, 350), (5, 705)]);
        // RATE8 n=1: 5 (one variable lane) + 470 = 475.
        check_hash_counts::<8>(&[(1, 475)]);
    }

    /// `EncodeToF` for the network-domain fixture hashes: string
    /// bytes as a little-endian integer, reduced mod `Fr`.
    fn encode_to_f_test(domain: &str) -> Fr {
        let mut value = Fr::zero();
        let mut place = Fr::one();
        let base = Fr::from_u64(256);
        for &byte in domain.as_bytes() {
            value = value.add(&Fr::from_u64(u64::from(byte)).mul(&place));
            place = place.mul(&base);
        }
        value
    }

    /// Network-domain (`"AleoPoseidon{RATE}"`) hash on the raw
    /// console sponge (`AleoPoseidon::new`/`absorb`/`squeeze` with
    /// an independently encoded domain string), mirroring
    /// `bu_varuna::keys::aleo::account`'s `network_hash_psd2`/`4`.
    /// This is the independent console anchor for the network-domain
    /// circuit wrappers; the auth-fixture `tcm`/`scm` values use
    /// this domain, not the generic `"Poseidon{RATE}"` domain of
    /// [`AleoPoseidon::hash`]. The first two absorbs (domain, len)
    /// leave `RATE - 2` lanes to zero-pad to the rate boundary.
    fn network_hash_console<const RATE: usize>(inputs: &[Fr]) -> Fr {
        network_sponge_console::<RATE>(inputs).squeeze()
    }

    fn network_sponge_console<const RATE: usize>(inputs: &[Fr]) -> AleoPoseidon<RATE> {
        let domain = match RATE {
            2 => "AleoPoseidon2",
            4 => "AleoPoseidon4",
            8 => "AleoPoseidon8",
            _ => panic!("unsupported network test rate"),
        };
        let mut sponge = AleoPoseidon::<RATE>::new();
        sponge.absorb(&encode_to_f_test(domain));
        sponge.absorb(&Fr::from_u64(inputs.len() as u64));
        for _ in 2..RATE {
            sponge.absorb(&Fr::zero());
        }
        for input in inputs {
            sponge.absorb(input);
        }
        sponge
    }

    fn check_hash_many_output_blocks<const RATE: usize>(first_cost: usize, block_cost: usize) {
        let value = mixed_value(0);
        let mut native = network_sponge_console::<RATE>(&[value]);
        let first = native.squeeze();
        let second_block = native.squeeze();

        let mut b = Builder::new();
        let input = b.new_private(value);
        let before = counts(&b);
        let outputs = hash_many_psd::<RATE>(&mut b, &[input], RATE + 1).unwrap();
        assert_eq!(outputs.len(), RATE + 1);
        assert_fr_eq(&outputs[0].value(), &first);
        assert_fr_eq(&outputs[RATE].value(), &second_block);
        assert_delta(&b, before, first_cost + block_cost, first_cost + block_cost);
        assert_satisfied(b);

        let mut b = Builder::new();
        let input = b.new_private(value);
        let domain = b.constant(network_domain_separator_fr::<RATE>());
        let mut circuit = CSponge::<RATE>::absorb_framed(&mut b, &domain, &[input]).unwrap();
        assert_fr_eq(&circuit.squeeze(&mut b).unwrap().value(), &first);
        assert_fr_eq(&circuit.squeeze(&mut b).unwrap().value(), &second_block);
        assert_satisfied(b);
    }

    #[test]
    fn hash_many_psd_reads_rate_lanes_before_permuting() {
        check_hash_many_output_blocks::<2>(265, 275);
        check_hash_many_output_blocks::<4>(335, 355);
        check_hash_many_output_blocks::<8>(475, 515);
    }

    #[test]
    fn fixture_kats_tcm_and_scm() {
        let tvk = fr_from_be_hex(TVK_BE);
        let tcm = fr_from_be_hex(TCM_BE);
        let scm = fr_from_be_hex(SCM_BE);

        // The auth-fixture `tcm`/`scm` values are hashes under the
        // snarkVM *network* Poseidon domain `"AleoPoseidon2"` (as in
        // `network_hash_psd2` in bu-varuna's account derivation),
        // NOT under the generic `"Poseidon2"` domain of
        // `AleoPoseidon::<2>::hash`. The circuit wrappers
        // `hash_psd*` are network-domain (see module docs), so the
        // fixture KATs assert directly on `hash_psd2`; the generic
        // domain remains on `CSponge::hash` and is covered against
        // the generic console hash in the value/count tests above.
        // Console anchor first: raw console sponge, network framing.
        let console_tcm_network = network_hash_console::<2>(&[tvk]);
        assert_fr_eq(&console_tcm_network, &tcm);
        // Direct wrapper KAT: one private input costs 265p/265c.
        let mut b = Builder::new();
        let tvk_field = b.new_private(tvk);
        let inputs = [tvk_field];
        let before = counts(&b);
        let out = hash_psd2(&mut b, &inputs).expect("circuit tcm");
        assert_delta(&b, before, 265, 265);
        assert_fr_eq(&out.value(), &tcm);
        assert_satisfied(b);

        // signer_x: affine x of the seed-1 account address,
        // derived through the public bu-varuna account API
        // (seed Fr = 1, so seed_le is 01 followed by 31 zero bytes).
        let mut seed_le = [0u8; 32];
        seed_le[0] = 1;
        let private_key = bu_varuna::keys::aleo::AleoPrivateKey::from_seed_le(&seed_le)
            .expect("seed-1 private key derivation");
        let address = private_key.address().expect("seed-1 address derivation");
        let mut addr_bytes = [0u8; 63];
        address
            .to_bech32m(&mut addr_bytes)
            .expect("seed-1 address encoding");
        assert_eq!(
            &addr_bytes,
            b"aleo1tmr2hjn0dplqxfw2j0z7eh6tn58ftmwh654gk64nx92qp02a8ygq55av4w"
        );
        let (signer_x, _signer_y) = address
            .point()
            .affine_xy()
            .expect("signer point affine coordinates");

        // scm: two private inputs fill the rate-2 block, so the
        // single nontrivial permute has two variable lanes in
        // round 0: 10 + 260 = 270p/270c. Console anchor (raw sponge,
        // network framing) first, then the direct wrapper KAT.
        let console_scm_network = network_hash_console::<2>(&[signer_x, tvk]);
        assert_fr_eq(&console_scm_network, &scm);
        let mut b = Builder::new();
        let signer_field = b.new_private(signer_x);
        let tvk_field = b.new_private(tvk);
        let inputs = [signer_field, tvk_field];
        let before = counts(&b);
        let out = hash_psd2(&mut b, &inputs).expect("circuit scm");
        assert_delta(&b, before, 270, 270);
        assert_fr_eq(&out.value(), &scm);
        assert_satisfied(b);
    }

    #[test]
    fn hash_to_scalar_psd8_counts_and_value() {
        // Nine private inputs at rate 8. Hash trace: the framing
        // permute is constant/free; absorbing 8 inputs fills the
        // block and permutes with lane 0 constant and lanes 1..=8
        // variable (round 0: 8 * 5 = 40, then 135 + 155 + 180), for
        // 510; the 9th input then forces an all-variable squeeze
        // permute (515). Hash delta: 1025p/1025c. The wrapper is
        // network-domain, so the expected value is the lossy
        // truncation of the network-domain console hash (raw sponge
        // absorb framing, as in the fixture test); the domain value
        // differs from the generic-domain hash but is a constant
        // field either way, so every count above is unchanged.
        let vals: Vec<Fr> = (0..9).map(mixed_value).collect();
        let console_hash = network_hash_console::<8>(&vals);
        let expected = scalar_from_fr_lossy_test(&console_hash);

        // Lossy conversion trace: `field_to_bits_le` on the variable
        // hash output allocates 253 private bools (253p/253c), one
        // accumulator equality (1c), and the comparator against
        // r - 1 (simulated below; r - 1 is even, so step 0 clones
        // bit 0 free and steps 1..=252 each cost 1p/1c, plus the
        // final enforce: 252p/253c). `from_bits_le` on the low 250
        // bits is free. Lossy delta: 505p/507c.
        let (sim_p, sim_c) = comparator_var_counts(&r_minus_one_bits_le());
        assert_eq!((sim_p, sim_c), (252, 253), "comparator simulation");
        let expected_p = 1025 + 253 + sim_p;
        let expected_c = 1025 + 253 + 1 + sim_c;
        assert_eq!((expected_p, expected_c), (1530, 1532));

        let mut b = Builder::new();
        let inputs: Vec<CField> = vals.iter().map(|v| b.new_private(*v)).collect();
        let before = counts(&b);
        let s = hash_to_scalar_psd8(&mut b, &inputs).expect("hash_to_scalar_psd8");
        assert_delta(&b, before, expected_p, expected_c);
        assert_eq!(s.value().ct_eq(&expected), 1, "scalar values differ");
        assert_satisfied(b);
    }

    #[test]
    fn hash_constant_inputs_free() {
        let vals = [fr(7), fr_from_be_hex(TVK_BE), fr(0)];
        // `hash_psd4` is network-domain; compare against the raw
        // console sponge under the network framing.
        let expected = network_hash_console::<4>(&vals);
        let mut b = Builder::new();
        let inputs: Vec<CField> = vals.iter().map(|v| b.constant(*v)).collect();
        let before = counts(&b);
        let out = hash_psd4(&mut b, &inputs).expect("hash_psd4 const");
        assert_delta(&b, before, 0, 0);
        assert_fr_eq(&out.value(), &expected);
        assert_satisfied(b);
    }

    #[test]
    fn hash_unsupported_rate_rejected() {
        let mut b = Builder::new();
        let input = b.new_private(fr(42));
        let inputs = [input];
        let before = counts(&b);
        let err = CSponge::<3>::hash(&mut b, &inputs).unwrap_err();
        assert_eq!(err, ExecError::InvalidLength);
        assert_delta(&b, before, 0, 0);
    }
}
