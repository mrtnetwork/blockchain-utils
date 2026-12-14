//! Aleo Poseidon sponge over BLS12-377 `Fr` (rates 2/4/8, capacity 1).
//!
//! Permutation parameters:
//! S-box `x^17`, `R_F = 8` full rounds, `R_P = 31` partial rounds,
//! 0 skipped MDS matrices. Round constants and the Cauchy MDS matrix
//! live in [`super::aleo_poseidon_tables`] (`@generated` by
//! `examples/gen_aleo_poseidon_tables.rs` from the Poseidon paper's
//! Grain LFSR, ePrint 2019/458 Appendix E).
//!
//! State layout: the permutation vector is `[capacity, rate...]`
//! (`t = RATE + 1` lanes; lane 0 is the capacity element and is the
//! only lane S-boxed in partial rounds). This module stores the rate
//! lanes and the capacity element separately, which needs no generic
//! const expressions.
//!
//! Sponge framing for [`AleoPoseidon::hash`]: absorb the domain
//! separator (the field encoding of `"Poseidon{RATE}"` as a
//! little-endian byte integer, i.e. `from_bits_le` of the string
//! bytes), then the input length as a field element, then zero
//! padding up to a rate boundary, then the inputs, with the final
//! partial block zero-padded to the rate by [`AleoPoseidon::squeeze`].
//! [`AleoPoseidon::new`] / [`AleoPoseidon::absorb`] /
//! [`AleoPoseidon::squeeze`] expose the raw duplex sponge without
//! this framing: `absorb` fills the rate lanes (permuting when a
//! block fills), `squeeze` permutes a partial final block and then
//! returns the first rate lane, permuting between successive
//! squeezes. Only rates 2, 4 and 8 have generated tables; `hash`
//! rejects other widths with [`HashError::Unsupported`].

use bu_curves::curve::bls12_377::Fr;

use super::aleo_poseidon_tables::{mds_matrix, round_constants};
use bu_core::hash::error::{HashError, HashResult};

/// Full rounds.
const R_F: usize = 8;
/// Partial rounds.
const R_P: usize = 31;

/// S-box `x^17` (straight-line addition chain 2 -> 4 -> 8 -> 16 -> 17).
fn sbox17(x: &Fr) -> Fr {
    let x2 = x.square();
    let x4 = x2.square();
    let x8 = x4.square();
    let x16 = x8.square();
    x16.mul(x)
}

/// Field encoding of the domain string for `hash`: the string bytes
/// interpreted as a little-endian integer (`from_bits_le`), reduced
/// naturally (the value is below the modulus for every supported
/// width). Public input only (the string is a constant per rate).
fn domain_separator<const RATE: usize>(network: bool) -> HashResult<Fr> {
    let domain: &[u8] = match (RATE, network) {
        (2, false) => b"Poseidon2",
        (4, false) => b"Poseidon4",
        (8, false) => b"Poseidon8",
        (2, true) => b"AleoPoseidon2",
        (4, true) => b"AleoPoseidon4",
        (8, true) => b"AleoPoseidon8",
        _ => return Err(HashError::Unsupported),
    };
    let mut value = Fr::zero();
    let mut place = Fr::one();
    let base = Fr::from_u64(256);
    for &byte in domain {
        value = value.add(&Fr::from_u64(u64::from(byte)).mul(&place));
        place = place.mul(&base);
    }
    Ok(value)
}

/// Poseidon duplex sponge over `Fr` with `RATE` rate lanes and one
/// capacity element (`t = RATE + 1`).
pub struct AleoPoseidon<const RATE: usize> {
    /// Rate lanes (permutation lanes `1..=RATE`).
    rate: [Fr; RATE],
    /// Capacity element (permutation lane 0).
    capacity: Fr,
    /// Next rate lane to absorb into (`0..RATE`; 0 right after a
    /// permutation or on a fresh sponge).
    pos: usize,
    /// Whether the sponge is in the squeezing phase (the last
    /// operation was a squeeze).
    squeezed: bool,
}

impl<const RATE: usize> AleoPoseidon<RATE> {
    /// New sponge with zero state (single construction path). Domain
    /// separation and length framing are applied by
    /// [`Self::hash`], not here.
    pub fn new() -> Self {
        Self {
            rate: [Fr::zero(); RATE],
            capacity: Fr::zero(),
            pos: 0,
            squeezed: false,
        }
    }

    /// Absorb one field element into the next rate lane, permuting
    /// when the block fills. Absorbing after a squeeze first
    /// permutes (duplex rule).
    pub fn absorb(&mut self, input: &Fr) {
        if self.squeezed {
            self.permute();
            self.squeezed = false;
            self.pos = 0;
        }
        self.rate[self.pos] = self.rate[self.pos].add(input);
        self.pos += 1;
        if self.pos == RATE {
            self.permute();
            self.pos = 0;
        }
    }

    /// Squeeze one field element: permute a partial absorbed block
    /// (zero padding is implicit in the untouched rate lanes) and
    /// return the first rate lane. Successive squeezes permute
    /// between outputs; a squeeze right after a full absorbed block
    /// returns the already-permuted lane without permuting again.
    pub fn squeeze(&mut self) -> Fr {
        if self.squeezed {
            self.permute();
            return self.rate[0];
        }
        if self.pos != 0 {
            self.permute();
            self.pos = 0;
        }
        self.squeezed = true;
        self.rate[0]
    }

    /// One-shot framed hash of `inputs` (see module docs): absorbs
    /// `[domain_separator, len(inputs), 0...]` (padded to a rate
    /// boundary), then `inputs`, then squeezes one element. Only
    /// rates 2, 4 and 8 are supported.
    pub fn hash(inputs: &[Fr]) -> HashResult<Fr> {
        let domain = domain_separator::<RATE>(false)?;
        Ok(Self::absorb_framed(&domain, &[inputs]).squeeze())
    }

    /// One-shot hash with the Aleo network domain for rates 2, 4 and 8.
    pub fn network_hash(inputs: &[Fr]) -> HashResult<Fr> {
        Self::network_hash_parts(&[inputs])
    }

    /// One-shot network hash with sequential outputs from each rate block.
    pub fn network_hash_many(inputs: &[Fr], outputs: usize) -> HashResult<alloc::vec::Vec<Fr>> {
        let domain = domain_separator::<RATE>(true)?;
        if outputs == 0 {
            return Ok(alloc::vec::Vec::new());
        }
        let mut sponge = Self::absorb_framed(&domain, &[inputs]);
        let mut values = alloc::vec::Vec::with_capacity(outputs);
        while values.len() < outputs {
            sponge.squeeze();
            let available = (outputs - values.len()).min(RATE);
            values.extend_from_slice(&sponge.rate[..available]);
        }
        Ok(values)
    }

    /// Hash one network-framed message supplied as disjoint slices.
    pub(crate) fn network_hash_parts(parts: &[&[Fr]]) -> HashResult<Fr> {
        let domain = domain_separator::<RATE>(true)?;
        Ok(Self::absorb_framed(&domain, parts).squeeze())
    }

    fn absorb_framed(domain: &Fr, parts: &[&[Fr]]) -> Self {
        let mut sponge = Self::new();
        let len: usize = parts.iter().map(|part| part.len()).sum();
        sponge.absorb(domain);
        sponge.absorb(&Fr::from_u64(len as u64));
        while sponge.pos != 0 {
            sponge.absorb(&Fr::zero());
        }
        for input in parts.iter().copied().flatten() {
            sponge.absorb(input);
        }
        sponge
    }

    /// Poseidon permutation over `[capacity, rate...]` (`R_F = 8`
    /// full rounds split 4 + 4 around `R_P = 31` partial rounds,
    /// MDS applied every round). No-op for widths without generated
    /// tables (only [`Self::hash`] rejects those loudly).
    fn permute(&mut self) {
        let t = RATE + 1;
        let rc = round_constants(t);
        let mds = mds_matrix(t);
        if rc.is_empty() || mds.is_empty() {
            return;
        }
        let mut capacity = self.capacity;
        let mut rate = self.rate;
        for round in 0..(R_F + R_P) {
            let full = round < R_F / 2 || round >= R_F / 2 + R_P;
            // Add round constants; S-box every lane in full rounds
            // and lane 0 (the capacity) in partial rounds.
            capacity = capacity.add(&Fr::from_mont_limbs(rc[round * t]));
            capacity = sbox17(&capacity);
            for (i, lane) in rate.iter_mut().enumerate() {
                *lane = lane.add(&Fr::from_mont_limbs(rc[round * t + 1 + i]));
                if full {
                    *lane = sbox17(lane);
                }
            }
            // MDS mixing: lane i of the result is row i dot the state.
            let mut mixed_capacity = Fr::zero();
            let mut mixed_rate = [Fr::zero(); RATE];
            for i in 0..t {
                let mut acc = Fr::zero();
                for j in 0..t {
                    let value = if j == 0 { capacity } else { rate[j - 1] };
                    acc = acc.add(&Fr::from_mont_limbs(mds[i * t + j]).mul(&value));
                }
                if i == 0 {
                    mixed_capacity = acc;
                } else {
                    mixed_rate[i - 1] = acc;
                }
            }
            capacity = mixed_capacity;
            rate = mixed_rate;
        }
        self.capacity = capacity;
        self.rate = rate;
    }
}

/// Poseidon over `Fr` with rate 2.
pub type Poseidon2 = AleoPoseidon<2>;
/// Poseidon over `Fr` with rate 4.
pub type Poseidon4 = AleoPoseidon<4>;
/// Poseidon over `Fr` with rate 8.
pub type Poseidon8 = AleoPoseidon<8>;

#[cfg(test)]
mod tests {
    use super::*;
    use bu_core::encoding::hex;

    fn check_lanes<const RATE: usize>(expected: [&str; 3]) {
        let input: [Fr; RATE] = core::array::from_fn(|i| Fr::from_u64(i as u64 + 1));
        assert!(AleoPoseidon::<RATE>::network_hash_many(&input, 0).unwrap().is_empty());
        let outputs = AleoPoseidon::<RATE>::network_hash_many(&input, RATE + 1).unwrap();
        assert_eq!(
            outputs[0].ct_eq(&AleoPoseidon::<RATE>::network_hash(&input).unwrap()),
            1
        );
        for (index, value) in [0, 1, RATE].into_iter().zip(expected) {
            let mut bytes = [0; 32];
            outputs[index].to_bytes_be(&mut bytes);
            assert_eq!(bytes.as_slice(), hex::decode(value).unwrap());
        }
    }

    #[test]
    fn official_network_poseidon_squeezes_all_rate_lanes() {
        // Cross-check the first two lanes and the next rate block against pure Dart.
        check_lanes::<2>([
            "00bbb5c47d36eb374809f329f8d421d94d07bcf45d644002a1ac202420d0cb3f",
            "075c1d8c80353eac95c48727f2bb13ec1727d2aa0e858bc77114f59b12e7759a",
            "05030cb3b39f1d15b7fca3aadb7833cc60e036026153cb9f5d24031b53c2ee66",
        ]);
        check_lanes::<4>([
            "07e4ceda8989306992c30d0490da9b983a3e0ba7c682fa28cf508be4769f3ef3",
            "0c6be264e0f1faee36b2e441084587e03fdd699ef95d0e3eaa9b290173c0190c",
            "0a7ec2061cbf629d1ea05daf9459c736f618d3d83284dd5a7d262e70f19e6d36",
        ]);
        check_lanes::<8>([
            "0f74632a58b8bfb14ea45effdd5708ce9fe9db9ff7698a85b7b2bd642ed8fb83",
            "0718be90a9c0906dbf871eceecc296d285f147464894939af857222bbce2d9a0",
            "0050912861624f1e46d0a5cd3ad51e6dc74f0921211204264f250daa6b83af2d",
        ]);
    }
}
